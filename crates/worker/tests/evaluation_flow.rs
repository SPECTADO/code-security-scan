//! The evaluation queue (`docs/design/stage2.md` § 34.12-34.14) against a real database (the
//! worker runs as `scanner_worker`) and a local fake provider:
//!
//! - `llm.evaluate` evaluates queued models one at a time (run `origin = auto`, the model's
//!   ceiling), maps each run to `evaluated` (versions, `evaluated_at`) or `not_evaluated` with
//!   reason and class (never a score), settles a model no group can use without a run;
//! - a decision model gets the decision task set and its version;
//! - a crashed attempt's run is resumed (and a cancel requested meanwhile ends it `cancelled`);
//!   a job yields while another `llm.evaluate` job owns the active run;
//! - when the queue drains after an `evaluated` model, a rule-only proposal is stored `ready`
//!   with `better_groups`, never while an admin's proposal is active, and nothing is written to
//!   `agent_group_configs`;
//! - `kick_evaluation` keeps at most one queued job and one follow-up while a job runs.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster and drops it afterwards.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use api_types::llm::{
    AgentGroup, EvaluationDepth, EvaluationReason, EvaluationStatus, LlmErrorClass,
};
use api_types::llm_setup::{ProbeOrigin, ProbeOutcome, ProbeRunStatus};
use app_core::crypto::Keyring;
use app_core::domain::jobs as k;
use app_core::jobs::Job;
use app_core::repo::llm_setup::{self as repo, NewProbeRun};
use app_core::repo::{llm_models, llm_schedule};
use app_core::secrets::{self, SecretPurpose};
use llm::{RetryPolicy, StackAddresses};
use serde_json::{Value, json};
use sqlx::postgres::{PgListener, PgPoolOptions};
use sqlx::{Connection, Executor, PgConnection, PgPool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;
use worker::handlers::{JobContext, JobHandler};
use worker::llm_setup::Setup;
use worker::llm_setup::evaluate::Evaluate;

const ROLES: [&str; 3] = ["scanner_owner", "scanner_app", "scanner_worker"];
const KEY: &str = "sk-test-NOT-A-REAL-KEY-b1flow-77c3";
const KEY_ID: &str = "b1test";
const KEY_B64: &str = "HefBh4+gAlRmTE7/uT//JCS8q3O4c98MiuhKoSSTOkA=";

// ---------------------------------------------------------------------------------------------
// Database

struct TempDb {
    admin_url: String,
    name: String,
    pool: PgPool,
    worker: PgPool,
    _slot: tokio::sync::SemaphorePermit<'static>,
}

static DB_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(3);

impl TempDb {
    async fn create() -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let slot = DB_SLOTS.acquire().await.expect("semaphore open");
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        for role in ROLES {
            let sql = format!(
                "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') \
                 THEN CREATE ROLE {role} NOLOGIN; END IF; END $$"
            );
            let _ = admin.execute(sqlx::AssertSqlSafe(sql)).await;
        }
        let name = format!("ev_{}", Uuid::new_v4().simple());
        admin
            .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .expect("create database");
        let mut url = url::Url::parse(&admin_url).expect("url");
        url.set_path(&format!("/{name}"));
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(url.as_str())
            .await
            .expect("connect");
        app_core::db::migrate(&pool).await.expect("migrate");
        let worker = PgPoolOptions::new()
            .max_connections(12)
            .after_connect(|c, _| {
                Box::pin(async move {
                    c.execute("SET ROLE scanner_worker").await?;
                    Ok(())
                })
            })
            .connect(url.as_str())
            .await
            .expect("connect worker pool");
        Some(Self {
            admin_url,
            name,
            pool,
            worker,
            _slot: slot,
        })
    }

    async fn drop_db(self) {
        self.worker.close().await;
        self.pool.close().await;
        let mut admin = PgConnection::connect(&self.admin_url)
            .await
            .expect("connect");
        admin
            .execute(sqlx::AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                self.name
            )))
            .await
            .expect("drop database");
    }

    fn ctx(&self) -> JobContext {
        JobContext {
            pool: self.worker.clone(),
            worker_id: "ev-test".into(),
        }
    }
}

macro_rules! db_or_skip {
    () => {
        match TempDb::create().await {
            Some(db) => db,
            None => {
                eprintln!("SKIPPED: TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn keyring() -> Arc<Keyring> {
    Arc::new(Keyring::new(KEY_ID, KEY_B64, &[]).unwrap())
}

fn setup() -> Setup {
    Setup {
        keyring: Some(keyring()),
        stack: StackAddresses::default(),
        retry: Some(RetryPolicy {
            attempts_per_model: 1,
            backoff_base: Duration::from_millis(1),
            backoff_cap: Duration::from_millis(2),
            retry_after_cap: Duration::from_millis(2),
            budget_poll: Duration::from_millis(5),
            budget_max_wait: Duration::from_millis(20),
        }),
        lookup: None,
    }
}

fn job(kind: &str, payload: Value) -> Job {
    Job {
        id: Uuid::new_v4(),
        queue: "agent".into(),
        kind: kind.into(),
        payload,
        attempts: 1,
        max_attempts: 3,
        created_at: time::OffsetDateTime::now_utc(),
    }
}

/// A connector with the fake key, allowed to reach the local fake server.
async fn connector(db: &TempDb, kind: &str, base: &str) -> Uuid {
    let mut conn = db.pool.acquire().await.unwrap();
    let sid = secrets::create(
        &mut conn,
        &keyring(),
        SecretPurpose::LlmApiKey,
        KEY.as_bytes(),
    )
    .await
    .unwrap();
    sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url, key_secret_id, key_hint, \
           allow_private_network, max_concurrency) \
         VALUES ($1, $2, $3, $4, '77c3', true, 4) RETURNING id",
    )
    .bind(format!("c-{}", Uuid::new_v4().simple()))
    .bind(kind)
    .bind(base)
    .bind(sid)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

async fn model(db: &TempDb, connector: Uuid, name: &str, family: Option<&str>) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
           max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
           supports_seed, price_input, price_output, family, tier, tier_source) \
         VALUES ($1, $2, $2, 200000, 16000, true, true, true, false, 1000000, 4000000, $3, \
                 'strong', 'catalogue') RETURNING id",
    )
    .bind(connector)
    .bind(name)
    .bind(family)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

// ---------------------------------------------------------------------------------------------
// Fake provider

#[derive(Clone, Debug)]
struct Seen {
    path: String,
    headers: HashMap<String, String>,
    body: Value,
}

type Handler = Arc<dyn Fn(&str, &Value) -> (u16, String) + Send + Sync>;

struct Fake {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Fake {
    async fn start(h: Handler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(Mutex::new(h));
        let (s2, h2) = (seen.clone(), handler.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let (seen, handler) = (s2.clone(), h2.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 16384];
                    let head_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let mut lines = head.split("\r\n");
                    let mut first = lines.next().unwrap_or("").split(' ');
                    let _method = first.next();
                    let path = first.next().unwrap_or("").to_owned();
                    let mut headers = HashMap::new();
                    for l in lines {
                        if let Some((k, v)) = l.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let len: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    while buf.len() < head_end + len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body: Value =
                        serde_json::from_slice(&buf[head_end..(head_end + len).min(buf.len())])
                            .unwrap_or(Value::Null);
                    let h = handler.lock().unwrap().clone();
                    let (status, answer) = h(&path, &body);
                    seen.lock().unwrap().push(Seen {
                        path,
                        headers,
                        body,
                    });
                    let out = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        answer.len()
                    );
                    let _ = sock.write_all(out.as_bytes()).await;
                    let _ = sock.write_all(answer.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        Self { addr, seen }
    }

    fn base(&self) -> String {
        format!("http://{}/v1", self.addr)
    }

    fn chat_calls(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.path.ends_with("/chat/completions"))
            .cloned()
            .collect()
    }
}

fn text_of(body: &Value) -> String {
    body["messages"]
        .as_array()
        .map(|ms| {
            ms.iter()
                .map(|m| m["content"].as_str().unwrap_or("").to_owned())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

fn chat(content: Value) -> (u16, String) {
    (
        200,
        json!({"choices": [{"message": {"role": "assistant", "content": content.to_string()},
                            "finish_reason": "stop"}],
               "usage": {"prompt_tokens": 400, "completion_tokens": 60}})
        .to_string(),
    )
}

/// A competent model: answers every probe task right; the judge prompt with P = 0.9 for M1 and
/// 0.2 for the others.
fn competent(path: &str, body: &Value) -> (u16, String) {
    if !path.ends_with("/chat/completions") {
        return (404, "{}".into());
    }
    let t = text_of(body);
    if t.contains("You help an administrator choose language models") {
        let mut answers = Vec::new();
        let mut i = 1;
        while t.contains(&format!("\\\"label\\\":\\\"M{i}\\\""))
            || t.contains(&format!("\"label\":\"M{i}\""))
        {
            answers.push(json!({"label": format!("M{i}"), "p": if i == 1 { 0.9 } else { 0.2 }}));
            i += 1;
        }
        return chat(json!({ "answers": answers }));
    }
    if t.contains("service record") {
        return chat(
            json!({"service": "billing", "port": 8443, "tls": true, "owners": ["alice", "bob"]}),
        );
    }
    if t.contains("`read_file`") {
        let has_result = body["messages"]
            .as_array()
            .is_some_and(|ms| ms.iter().any(|m| m["role"] == "tool"));
        if has_result {
            return chat(json!({"value": 37}));
        }
        return (
            200,
            json!({"choices": [{"message": {"role": "assistant", "content": null, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "read_file",
                 "arguments": "{\"path\":\"config/limits.txt\"}"}}]},
                "finish_reason": "tool_calls"}],
                "usage": {"prompt_tokens": 300, "completion_tokens": 20}})
            .to_string(),
        );
    }
    if t.contains("review one file") {
        if t.contains("invoices/handler.go") {
            return chat(
                json!({"findings": [{"cwe": "CWE-639", "line": 28, "function": "GetInvoice"}]}),
            );
        }
        if t.contains("customer = $1") {
            return chat(json!({"findings": []}));
        }
        return chat(json!({"findings": [{"cwe": "CWE-89", "line": 23, "function": "anonymous"}]}));
    }
    if t.contains("map the entry") {
        return chat(json!({"routes": [{"method": "GET", "path": "/health"},
            {"method": "POST", "path": "/login"}, {"method": "GET", "path": "/orders/:id"}]}));
    }
    if t.contains("order units") {
        return chat(json!({"order": ["U4", "U2", "U1", "U3", "U5"]}));
    }
    if t.contains("yes/no question") {
        return chat(
            json!({"answers": [{"unit": "U1", "p_yes": 0.95}, {"unit": "U2", "p_yes": 0.03}]}),
        );
    }
    if t.contains("write the report") {
        return chat(
            json!({"title": "SQL injekce", "description": "Parametr se vkládá přímo do SQL dotazu, který databáze spustí.",
            "impact": "Útočník čte a mění data.", "fix": "Předávejte hodnotu jako parametr."}),
        );
    }
    if t.contains("write a test") {
        return chat(json!({"file_name": "handler_test.go", "code":
            "package invoices\n\nimport \"testing\"\n\nfunc TestOtherUser(t *testing.T) {\n\tt.Log(\"x\")\n}\n"}));
    }
    (
        500,
        json!({"error": {"message": format!("unknown prompt; key {KEY}")}}).to_string(),
    )
}

async fn queue(db: &TempDb, ids: &[Uuid]) {
    let mut conn = db.pool.acquire().await.unwrap();
    let q = llm_models::queue_evaluation(&mut conn, ids, 1_000_000, EvaluationDepth::Quick)
        .await
        .unwrap();
    assert_eq!(q.len(), ids.len());
}

async fn status(db: &TempDb, id: Uuid) -> llm_models::EvaluationRow {
    llm_models::get(&db.pool, id)
        .await
        .unwrap()
        .unwrap()
        .evaluation
}

async fn evaluate(db: &TempDb, attempts: i32) -> Value {
    let mut j = job(k::LLM_EVALUATE, json!({}));
    j.attempts = attempts;
    Evaluate(setup()).run(&db.ctx(), &j).await.unwrap().unwrap()
}

async fn count(db: &TempDb, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_queue_is_evaluated_one_model_at_a_time_and_proposes() {
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(competent)).await;
    let c = connector(&db, "openai_compat", &fake.base()).await;
    let a = model(&db, c, "model-a", Some("qwen")).await;
    let b = model(&db, c, "model-b", Some("deepseek")).await;
    queue(&db, &[a, b]).await;
    let mut listener = PgListener::connect_with(&db.pool).await.unwrap();
    listener.listen(app_core::events::CHANNEL).await.unwrap();
    let out = evaluate(&db, 1).await;
    assert_eq!(out["evaluated"], 2, "{out}");
    // Every state change is published; the event names the connector (its spec requires it,
    // an event without it is dropped).
    let mut seen = Vec::new();
    while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(300), listener.recv()).await {
        seen.push(n.payload().to_owned());
    }
    // The listener holds a pooled connection: give it back before the pool is closed.
    drop(listener);
    let updated: Vec<&String> = seen
        .iter()
        .filter(|e| e.contains("llm_model.updated"))
        .collect();
    assert!(
        updated.len() >= 4,
        "running and evaluated for two models: {seen:?}"
    );
    assert!(
        updated.iter().all(|e| e.contains(&c.to_string())),
        "{updated:?}"
    );
    assert_eq!(out["not_evaluated"], 0, "{out}");
    let auto = out["auto_proposal_id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    for id in [a, b] {
        let e = status(&db, id).await;
        assert_eq!(e.status, EvaluationStatus::Evaluated, "{e:?}");
        assert_eq!(e.version, Some(1));
        assert_eq!(e.decision_version, None, "not a decision model");
        assert!(e.evaluated_at.is_some());
        let run = repo::get_probe_run(&db.pool, e.run_id.unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.origin, ProbeOrigin::Auto);
        assert_eq!(run.model_ids, vec![id]);
        assert_eq!(run.cost_ceiling_micros, 1_000_000);
        // The fake answers only some chat tasks (the others fail): still measured.
        assert!(
            matches!(
                run.status,
                ProbeRunStatus::Completed | ProbeRunStatus::Partial
            ),
            "{run:?}"
        );
        assert!(!run.groups.contains(&AgentGroup::Decision));
    }
    assert!(!fake.chat_calls().is_empty());
    assert!(
        fake.chat_calls()
            .iter()
            .all(|s| s.path.ends_with("/chat/completions")
                && s.headers.contains_key("authorization")
                && !s.body.is_null())
    );
    // One run per model, never two at a time (the unique index would refuse it).
    assert_eq!(count(&db, "SELECT count(*) FROM llm_probe_runs").await, 2);
    // The automatic proposal: rule only, ready, every group fills an empty place.
    let p = repo::get_proposal(&db.pool, auto).await.unwrap().unwrap();
    assert_eq!(p.status, api_types::llm_setup::ProposalStatus::Ready);
    assert_eq!(p.origin, api_types::llm_setup::ProposalOrigin::Auto);
    assert_eq!(
        p.method_applied,
        Some(api_types::llm_setup::RankMethod::Rule)
    );
    assert_eq!(p.cost_spent_micros, 0);
    assert!(p.better_groups.contains(&AgentGroup::Hunters), "{p:?}");
    assert!(!p.better_groups.contains(&AgentGroup::Decision));
    let content = p.content.unwrap();
    assert_eq!(content["schema"], "llm_setup_proposal.v2");
    assert_eq!(content["groups"][0]["seats"].as_array().unwrap().len(), 2);
    assert_eq!(
        count(&db, "SELECT count(*) FROM agent_group_configs").await,
        0,
        "nothing is applied until the admin applies"
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM audit_log WHERE action = 'llm_assignment.auto_propose'"
        )
        .await,
        1
    );
    assert_eq!(
        repo::better_proposal_id(&db.pool).await.unwrap(),
        Some(auto)
    );
    // An empty queue: nothing to do, no second proposal.
    let out = evaluate(&db, 1).await;
    assert_eq!(out["evaluated"], 0);
    assert!(out["auto_proposal_id"].is_null());
    // The admin discards it: the same inputs give the same proposal, which is not written again.
    let mut conn = db.pool.acquire().await.unwrap();
    assert!(repo::mark_discarded(&mut conn, auto).await.unwrap());
    drop(conn);
    assert_eq!(repo::better_proposal_id(&db.pool).await.unwrap(), None);
    assert_eq!(
        worker::llm_setup::evaluate::auto_propose(&db.pool)
            .await
            .unwrap(),
        None,
        "a discarded proposal does not come back while nothing changed"
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM llm_setup_proposals").await,
        1
    );
    // A changed input (a model is switched off) gives another proposal, which is written.
    sqlx::query("UPDATE llm_models SET enabled = false WHERE id = $1")
        .bind(a)
        .execute(&db.pool)
        .await
        .unwrap();
    let again = worker::llm_setup::evaluate::auto_propose(&db.pool)
        .await
        .unwrap();
    assert!(again.is_some(), "changed inputs give a new proposal");
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_and_unusable_models_end_not_evaluated_without_a_score() {
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(|path: &str, _: &Value| {
        if !path.ends_with("/chat/completions") {
            return (404, "{}".into());
        }
        (
            402,
            json!({"error": {"code": 402, "message": "Insufficient credits"}}).to_string(),
        )
    }))
    .await;
    let c = connector(&db, "openai_compat", &fake.base()).await;
    let refused = model(&db, c, "model-broke", None).await;
    // No group can use a model with a tiny context and no tools.
    let useless = model(&db, c, "model-tiny", None).await;
    sqlx::query(
        "UPDATE llm_models SET context_tokens = 1000, max_output_tokens = 100, \
           supports_tools = false, supports_json_schema = false WHERE id = $1",
    )
    .bind(useless)
    .execute(&db.pool)
    .await
    .unwrap();
    queue(&db, &[refused, useless]).await;
    let out = evaluate(&db, 1).await;
    assert_eq!(out["evaluated"], 0, "{out}");
    assert_eq!(out["not_evaluated"], 2, "{out}");
    assert!(
        out["auto_proposal_id"].is_null(),
        "no proposal without an evaluated model"
    );
    let e = status(&db, refused).await;
    assert_eq!(e.status, EvaluationStatus::NotEvaluated);
    assert_eq!(e.reason, Some(EvaluationReason::ProviderRefused));
    assert_eq!(e.error_class, Some(LlmErrorClass::InsufficientCredit));
    assert!(e.evaluated_at.is_none() && e.version.is_none());
    let e = status(&db, useless).await;
    assert_eq!(e.reason, Some(EvaluationReason::NoApplicableGroup));
    assert_eq!(e.error_class, None);
    assert_eq!(e.run_id, None, "settled without a run");
    assert_eq!(count(&db, "SELECT count(*) FROM llm_probe_runs").await, 1);
    db.drop_db().await;
}

/// A decision model on an ordinary connector: answers every decision question right on the
/// decision endpoint (`/decisions` or `/systemone`) and refuses chat/completions the way
/// OpenRouter does for `typesafe/jev-1.16` (HTTP 400).
fn decider(path: &str, body: &Value) -> (u16, String) {
    if path.ends_with("/chat/completions") {
        return (
            400,
            json!({"error": {"code": 400, "message": format!("{} is a decisions model and \
                   cannot be used with the chat/completions endpoint. Use the /api/v1/decisions \
                   endpoint instead.", body["model"].as_str().unwrap_or("x"))}})
            .to_string(),
        );
    }
    if !(path.ends_with("/decisions") || path.ends_with("/systemone")) {
        return (404, "{}".into());
    }
    let mut answers = serde_json::Map::new();
    for (name, q) in body["questions"].as_object().cloned().unwrap_or_default() {
        assert_eq!(q["type"], "noul", "{q}");
        let p = if name.starts_with("u1_") {
            0.95
        } else if name.starts_with("u2_") {
            0.05
        } else {
            0.0
        };
        answers.insert(name, json!({"type": "noul", "noul": p, "confidence": 0.8}));
    }
    (
        200,
        json!({"id": "gen-1", "model": body["model"], "answers": answers,
               "usage": {"input_tokens": 300, "output_tokens": 0, "cost": 0.0000063}})
        .to_string(),
    )
}

/// Every host name resolves to the loopback address of the fake server, so a connector can name
/// `openrouter.ai` (OpenRouter-flavoured) and still reach it.
struct Loopback;

impl llm::Lookup for Loopback {
    fn lookup(
        &self,
        _host: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<Vec<std::net::IpAddr>>> + Send>,
    > {
        Box::pin(async { Ok(vec!["127.0.0.1".parse().unwrap()]) })
    }
}

/// The owner's model as the bug left it: `typesafe/jev-1.16` on an `openai_compat` OpenRouter
/// connector, no catalogue entry, no tier, no mark.
async fn owners_model(db: &TempDb, fake: &Fake) -> (Uuid, Uuid) {
    let c = connector(
        db,
        "openai_compat",
        &format!("http://openrouter.ai:{}/api/v1", fake.addr.port()),
    )
    .await;
    let m: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
           max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
           supports_seed, price_input, price_output, price_source) \
         VALUES ($1, 'typesafe/jev-1.16', 'TypeSafe: Jev 1.16', 32768, 16, false, false, false, \
                 false, 21000, 0, 'openrouter') RETURNING id",
    )
    .bind(c)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    (c, m)
}

async fn evaluate_via_openrouter(db: &TempDb) -> Value {
    let mut s = setup();
    s.lookup = Some(Arc::new(Loopback));
    Evaluate(s)
        .run(&db.ctx(), &job(k::LLM_EVALUATE, json!({})))
        .await
        .unwrap()
        .unwrap()
}

/// Asserts the model was evaluated with the decision task set only, all of it measured.
async fn assert_decision_only(db: &TempDb, m: Uuid) {
    let e = status(db, m).await;
    assert_eq!(e.status, EvaluationStatus::Evaluated, "{e:?}");
    assert_eq!(e.decision_version, Some(1));
    assert_eq!(e.version, None, "no chat task set for a decision model");
    let run = repo::get_probe_run(&db.pool, e.run_id.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.groups, vec![AgentGroup::Decision]);
    let results = repo::probe_results(&db.pool, run.id).await.unwrap();
    let mut tasks: Vec<&str> = results.iter().map(|r| r.task_id.as_str()).collect();
    tasks.sort_unstable();
    assert_eq!(
        tasks,
        ["decision.classify", "decision.reach", "decision.suspicion"]
    );
    for r in &results {
        assert_eq!(r.agent_group, AgentGroup::Decision);
        assert_eq!(r.outcome, ProbeOutcome::Passed, "{r:?}");
    }
}

/// § 34.14 (correction of 2026-12-21), the owner's bug: adding `typesafe/jev-1.16` and running
/// its evaluation ends `evaluated` with the decision tasks only, asked on OpenRouter's
/// `/api/v1/decisions`; no request reaches `/chat/completions` (which answers 400 for it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_openrouter_decision_model_is_evaluated_on_the_decisions_endpoint() {
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(decider)).await;
    let (_, m) = owners_model(&db, &fake).await;
    queue(&db, &[m]).await;
    let out = evaluate_via_openrouter(&db).await;
    assert_eq!(out["evaluated"], 1, "{out}");
    assert_decision_only(&db, m).await;
    assert!(fake.chat_calls().is_empty(), "no chat call at all");
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "one decision request per task");
    for s in &seen {
        assert_eq!(s.path, "/api/v1/decisions");
        assert_eq!(s.body["model"], "typesafe/jev-1.16");
        assert_eq!(s.headers["authorization"], format!("Bearer {KEY}"));
    }
    db.drop_db().await;
}

/// The upgrade: the owner's model was evaluated as a chat model before the correction and ended
/// `not_evaluated` / `provider_failed` / `bad_request`. The worker's start-up reconciliation
/// queues it again (no delete needed), and it is then evaluated on the decision endpoint. A chat
/// model and a System One model evaluated under the right rule are left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_model_evaluated_as_chat_is_reset_and_evaluated_again() {
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(decider)).await;
    let (c, m) = owners_model(&db, &fake).await;
    let chat = model(&db, c, "openai/gpt-5.5", Some("gpt")).await;
    let so = connector(&db, "openai_compat", &format!("http://{}", fake.addr)).await;
    sqlx::query(
        "UPDATE llm_connectors SET kind = 'systemone', systemone_path = '/v1/systemone' \
         WHERE id = $1",
    )
    .bind(so)
    .execute(&db.pool)
    .await
    .unwrap();
    let engine = model(&db, so, "nimble", None).await;
    // Runs as the old rule planned them, each settled.
    let mut conn = db.pool.acquire().await.unwrap();
    for (id, groups, status) in [
        (
            m,
            vec![AgentGroup::Mapping, AgentGroup::Hunters, AgentGroup::Critic],
            "not_evaluated",
        ),
        (chat, vec![AgentGroup::Hunters], "not_evaluated"),
        (engine, vec![AgentGroup::Decision], "not_evaluated"),
    ] {
        let run = repo::insert_probe_run(
            &mut conn,
            &NewProbeRun {
                model_ids: vec![id],
                decision_version: None,
                groups,
                depth: api_types::llm::EvaluationDepth::Quick,
                probe_version: 1,
                origin: ProbeOrigin::Auto,
                cost_ceiling_micros: 500_000,
                requested_by: None,
            },
        )
        .await
        .unwrap();
        repo::finish_probe_run(
            &mut conn,
            run.id,
            ProbeRunStatus::Partial,
            &["tasks_failed"],
            None,
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE llm_models SET evaluation_status = $2, evaluation_reason = 'provider_failed', \
               evaluation_error_class = 'bad_request', evaluation_run_id = $3 WHERE id = $1",
        )
        .bind(id)
        .bind(status)
        .bind(run.id)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    drop(conn);
    // Start-up, as the worker role.
    let reset = llm_models::requeue_changed_decision_models(&db.worker)
        .await
        .unwrap();
    assert_eq!(reset, vec![m], "only the decision model evaluated as chat");
    let e = status(&db, m).await;
    assert_eq!(e.status, EvaluationStatus::Queued);
    assert_eq!((e.reason, e.error_class), (None, None));
    assert_eq!(
        status(&db, chat).await.status,
        EvaluationStatus::NotEvaluated
    );
    assert_eq!(
        status(&db, engine).await.status,
        EvaluationStatus::NotEvaluated
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM jobs WHERE kind = 'llm.evaluate'").await,
        1,
        "the evaluation job is kicked"
    );
    // A second start-up changes nothing.
    assert!(
        llm_models::requeue_changed_decision_models(&db.worker)
            .await
            .unwrap()
            .is_empty()
    );
    let out = evaluate_via_openrouter(&db).await;
    assert_eq!(out["evaluated"], 1, "{out}");
    assert_decision_only(&db, m).await;
    assert!(fake.chat_calls().is_empty());
    db.drop_db().await;
}

/// A model the provider's chat endpoint calls a decision model, unknown to the catalogue and not
/// marked, ends `not_evaluated` / `decision_model` (no class), so the settings page asks the admin
/// to mark it; that 400 counts against neither model nor connector health.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_providers_decision_model_answer_asks_for_the_mark() {
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(decider)).await;
    let c = connector(&db, "openai_compat", &fake.base()).await;
    let m = model(&db, c, "acme/unknown-decider", None).await;
    queue(&db, &[m]).await;
    let out = evaluate(&db, 1).await;
    assert_eq!(out["not_evaluated"], 1, "{out}");
    let e = status(&db, m).await;
    assert_eq!(e.status, EvaluationStatus::NotEvaluated);
    assert_eq!(e.reason, Some(EvaluationReason::DecisionModel));
    assert_eq!(e.error_class, None);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM llm_model_health WHERE state <> 'healthy'"
        )
        .await,
        0
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM llm_connector_health").await,
        0
    );
    // The admin marks it (as `llm_models.update` does): reset, then evaluated on `/v1/systemone`.
    sqlx::query("UPDATE llm_models SET marked_decision = true WHERE id = $1")
        .bind(m)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        llm_models::requeue_changed_decision_models(&db.worker)
            .await
            .unwrap(),
        vec![m]
    );
    let chat_before = fake.chat_calls().len();
    let out = evaluate(&db, 1).await;
    assert_eq!(out["evaluated"], 1, "{out}");
    assert_decision_only(&db, m).await;
    assert_eq!(
        fake.chat_calls().len(),
        chat_before,
        "no chat call after the mark"
    );
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.path == "/v1/systemone")
    );
    db.drop_db().await;
}

/// An Ollama model imported before its decision capability was read (`/api/show`, 2026-12-22)
/// sits `not_evaluated` / `no_applicable_group`; the next listing flags it and the post-listing
/// reconcile (the worker's `llm.list_models` and start-up step) queues it as a decision model.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relisted_ollama_decision_model_is_evaluated_as_one() {
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(decider)).await;
    let c = connector(&db, "ollama", &fake.base()).await;
    let m = model(&db, c, "mystery-decider:latest", None).await;
    sqlx::query(
        "UPDATE llm_models SET evaluation_status = 'not_evaluated', \
           evaluation_reason = 'no_applicable_group' WHERE id = $1",
    )
    .bind(m)
    .execute(&db.pool)
    .await
    .unwrap();
    let listing = |extra: Value| repo::ProviderModel {
        model_name: "mystery-decider:latest".into(),
        extra,
        ..Default::default()
    };
    let mut conn = db.worker.acquire().await.unwrap();
    // The old listing (tags only): nothing changes.
    repo::replace_provider_models(&mut conn, c, &[listing(json!({"family": "x"}))])
        .await
        .unwrap();
    assert!(
        llm_models::requeue_changed_decision_models(&db.worker)
            .await
            .unwrap()
            .is_empty()
    );
    // The new listing carries the decision flag from `/api/show`.
    repo::replace_provider_models(
        &mut conn,
        c,
        &[listing(
            json!({"decision": true, "capabilities": ["decision"]}),
        )],
    )
    .await
    .unwrap();
    drop(conn);
    assert_eq!(
        llm_models::requeue_changed_decision_models(&db.worker)
            .await
            .unwrap(),
        vec![m]
    );
    assert_eq!(status(&db, m).await.status, EvaluationStatus::Queued);
    let out = evaluate(&db, 1).await;
    assert_eq!(out["evaluated"], 1, "{out}");
    assert_decision_only(&db, m).await;
    assert!(fake.chat_calls().is_empty());
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_model_gets_the_decision_task_set() {
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(decider)).await;
    let c = connector(&db, "openai_compat", &fake.base()).await;
    let m = model(&db, c, "marked-decider", None).await;
    sqlx::query("UPDATE llm_models SET marked_decision = true WHERE id = $1")
        .bind(m)
        .execute(&db.pool)
        .await
        .unwrap();
    queue(&db, &[m]).await;
    let out = evaluate(&db, 1).await;
    assert_eq!(out["evaluated"], 1, "{out}");
    let e = status(&db, m).await;
    assert_eq!(e.status, EvaluationStatus::Evaluated);
    assert_eq!(e.decision_version, Some(1));
    assert_eq!(
        e.version, None,
        "a marked model is a decision model: no chat groups (§ 34.14, corrected 2026-12-21)"
    );
    assert!(fake.chat_calls().is_empty());
    let run = repo::get_probe_run(&db.pool, e.run_id.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(run.groups.contains(&AgentGroup::Decision));
    assert_eq!(run.decision_version, Some(1));
    let results = repo::probe_results(&db.pool, run.id).await.unwrap();
    let decision: Vec<_> = results
        .iter()
        .filter(|r| r.agent_group == AgentGroup::Decision)
        .collect();
    let mut tasks: Vec<&str> = decision.iter().map(|r| r.task_id.as_str()).collect();
    tasks.sort_unstable();
    assert_eq!(
        tasks,
        ["decision.classify", "decision.reach", "decision.suspicion"]
    );
    for r in decision {
        assert_eq!(r.outcome, ProbeOutcome::Passed, "{r:?}");
    }
    // The chat set no longer plans `classify` for the decision group.
    assert!(
        results
            .iter()
            .all(|r| r.agent_group != AgentGroup::Decision || r.task_id.starts_with("decision."))
    );
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crashed_attempt_is_resumed_and_a_busy_job_yields() {
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(competent)).await;
    let c = connector(&db, "openai_compat", &fake.base()).await;
    let m = model(&db, c, "model-a", None).await;
    let other = model(&db, c, "model-b", None).await;
    queue(&db, &[m, other]).await;
    // A crashed attempt left `m` running with an active run; then the admin cancelled.
    let mut conn = db.pool.acquire().await.unwrap();
    let run = repo::insert_probe_run(
        &mut conn,
        &NewProbeRun {
            model_ids: vec![m],
            groups: vec![AgentGroup::Reporter],
            depth: api_types::llm::EvaluationDepth::Quick,
            probe_version: 1,
            decision_version: None,
            origin: ProbeOrigin::Auto,
            cost_ceiling_micros: 1_000_000,
            requested_by: None,
        },
    )
    .await
    .unwrap();
    llm_models::set_running(&mut conn, m, run.id).await.unwrap();
    // Another evaluation job holds a live lease: this one yields.
    let busy: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (queue, kind, status, locked_by, locked_at, lease_expires_at) \
         VALUES ('agent', 'llm.evaluate', 'running', 'other', now(), now() + interval '5 min') \
         RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    drop(conn);
    let out = evaluate(&db, 2).await;
    assert_eq!(out["skipped"], "another_evaluation_running", "{out}");
    assert_eq!(status(&db, m).await.status, EvaluationStatus::Running);
    // The other job is gone (its worker died and the lease ran out): resume.
    sqlx::query("UPDATE jobs SET status = 'failed', locked_by = NULL, lease_expires_at = NULL WHERE id = $1")
        .bind(busy)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE llm_probe_runs SET cancel_requested_at = now() WHERE id = $1")
        .bind(run.id)
        .execute(&db.pool)
        .await
        .unwrap();
    let out = evaluate(&db, 2).await;
    assert_eq!(out["not_evaluated"], 1, "{out}");
    assert_eq!(out["evaluated"], 1, "{out}");
    let e = status(&db, m).await;
    assert_eq!(e.status, EvaluationStatus::NotEvaluated);
    assert_eq!(e.reason, Some(EvaluationReason::Cancelled));
    let r = repo::get_probe_run(&db.pool, run.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.status, ProbeRunStatus::Cancelled);
    assert_eq!(status(&db, other).await.status, EvaluationStatus::Evaluated);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_auto_proposal_while_an_admin_proposal_is_active() {
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(competent)).await;
    let c = connector(&db, "openai_compat", &fake.base()).await;
    let m = model(&db, c, "model-a", None).await;
    sqlx::query(
        "INSERT INTO llm_setup_proposals (method, groups, rank_rule_version, catalogue_version, \
           cost_ceiling_micros) VALUES ('rule', '{hunters}', 2, '2026-12-20', 0)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    queue(&db, &[m]).await;
    let out = evaluate(&db, 1).await;
    assert_eq!(out["evaluated"], 1, "{out}");
    assert!(out["auto_proposal_id"].is_null(), "{out}");
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM llm_setup_proposals WHERE origin = 'auto'"
        )
        .await,
        0
    );
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kick_keeps_one_queued_job_and_one_follow_up() {
    let db = db_or_skip!();
    let jobs = |db: &TempDb| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_as::<_, (Option<String>, String)>(
                "SELECT dedupe_key, status FROM jobs WHERE kind = 'llm.evaluate' ORDER BY created_at",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    llm_models::kick_evaluation(&db.worker).await.unwrap();
    llm_models::kick_evaluation(&db.worker).await.unwrap();
    assert_eq!(jobs(&db).await.len(), 1);
    // The job runs: a follow-up is queued once.
    sqlx::query(
        "UPDATE jobs SET status = 'running', locked_by = 'w', lease_expires_at = now() + interval '1 min' \
         WHERE kind = 'llm.evaluate'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    llm_models::kick_evaluation(&db.worker).await.unwrap();
    llm_models::kick_evaluation(&db.worker).await.unwrap();
    let all = jobs(&db).await;
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all[1].0.as_deref(), Some("llm.evaluate:next"));
    assert_eq!(all[1].1, "queued");
    db.drop_db().await;
}

/// Records nothing (the scan's recorder writes `llm_calls`; not under test here).
struct NullRecorder;

#[async_trait::async_trait]
impl llm::CallRecorder for NullRecorder {
    async fn record(
        &self,
        _: app_core::repo::scans::NewLlmCall,
        _: Option<(Value, Option<Value>)>,
    ) -> Result<i64, llm::LlmError> {
        Ok(1)
    }
}

/// § 18 / § 34.14: the scan's decision layer resolves the configured decision model through the
/// scan's model provider (`DbModelProvider`, as at scan start) and asks it through
/// `LlmClient::decide`: for the owner's `typesafe/jev-1.16` on an OpenRouter connector that is
/// `POST /api/v1/decisions`, never chat.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scan_decision_layer_asks_the_decisions_endpoint() {
    use worker::scan::models::{DbModelProvider, ModelProvider};
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(decider)).await;
    let (_, m) = owners_model(&db, &fake).await;
    sqlx::query(
        "INSERT INTO agent_group_configs (agent_group, primary_model_id, decision_engine) \
         VALUES ('decision', $1, 'systemone')",
    )
    .bind(m)
    .execute(&db.pool)
    .await
    .unwrap();
    let provider = DbModelProvider {
        keyring: Some(keyring()),
        stack: StackAddresses::default(),
        lookup: Some(Arc::new(Loopback)),
    };
    let snapshot = provider.snapshot(&db.worker, Uuid::new_v4()).await.unwrap();
    let groups = provider.groups(&db.worker, &snapshot).await.unwrap();
    let decision = groups
        .iter()
        .find(|g| g.group == AgentGroup::Decision)
        .expect("decision group resolved");
    assert_eq!(decision.models.len(), 1);
    assert!(matches!(
        decision.models[0].handle,
        llm::ModelHandle::Decision(_)
    ));
    let client = llm::LlmClient::new(
        groups,
        Arc::new(llm::budget::InMemoryBudget::new(1_000_000, None)),
        Arc::new(NullRecorder),
        tokio_util::sync::CancellationToken::new(),
    );
    let (req, prompt) =
        agents::probe::decision::decision_request(agents::probe::decision::DecisionTask::Reach);
    let (resp, model) = client.decide(req, prompt).await.unwrap();
    assert_eq!(model, m);
    assert_eq!(resp.answers.len(), 2);
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, "/api/v1/decisions");
    assert!(fake.chat_calls().is_empty());
    db.drop_db().await;
}

// ---------------------------------------------------------------------------------------------
// The thorough evaluation (§ 38)

fn agent_prompt(body: &Value) -> bool {
    !text_of(body).contains("aptitude check")
        && !text_of(body).contains("You help an administrator choose language models")
}

/// A model that is right as Critic, finds nothing as Hunter and fails every other agent; the
/// quick tasks are answered like [`competent`].
fn good_critic(path: &str, body: &Value) -> (u16, String) {
    if !agent_prompt(body) {
        return competent(path, body);
    }
    let t = text_of(body);
    if t.contains("You are the Critic") {
        let real = [
            "SQL injection in the parcel list",
            "OS command injection when a label is printed",
            "Path traversal in the attachment download",
            "Predictable password reset token",
            "A customer reads the parcels of others",
        ]
        .iter()
        .any(|title| t.contains(title));
        let f = |v: &str| json!({"value": v, "reason": "r"});
        let facts = json!({
            "reachability": f("network"), "attack_complexity": f("low"),
            "attack_requirements": f("none"), "privileges_required": f("user"),
            "user_interaction": f("none"), "confidentiality": f("high"), "integrity": f("high"),
            "availability": f("low"), "subsequent_confidentiality": f("none"),
            "subsequent_integrity": f("none"), "subsequent_availability": f("none"),
            "sensitive_data": {"value": "none", "reason": "r", "asset_id": null},
        });
        return chat(json!({
            "verdict": if real { "exploitable" } else { "refuted" },
            "undecided_reason": null, "note": null, "exploit_path": null, "controls": [],
            "facts": if real { facts } else { Value::Null }, "fixed": null,
        }));
    }
    if t.contains("You are a Hunter") {
        return chat(json!({"candidates": [], "dismissed_hits": []}));
    }
    (500, json!({"error": {"message": "no answer"}}).to_string())
}

async fn queue_deep(db: &TempDb, id: Uuid) {
    let mut conn = db.pool.acquire().await.unwrap();
    let q = llm_models::queue_evaluation(&mut conn, &[id], 5_000_000, EvaluationDepth::Deep)
        .await
        .unwrap();
    assert_eq!(q, vec![id]);
}

async fn suitability_of(db: &TempDb, id: Uuid) -> Option<api_types::llm::ModelSuitability> {
    let m = llm_models::get(&db.pool, id).await.unwrap().unwrap();
    let runs = repo::deep_runs(&db.pool, &[id]).await.unwrap();
    let kind = api_types::llm::LlmConnectorKind::OpenaiCompat;
    app_core::llm_setup::suitability::from_runs(
        runs.get(&id).map_or(&[][..], Vec::as_slice),
        &app_core::llm_setup::plan::candidate(&m, kind, true),
    )
}

fn agent_calls(fake: &Fake) -> usize {
    let seen = fake.seen.lock().unwrap();
    seen.iter().filter(|s| agent_prompt(&s.body)).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thorough_evaluation_follows_the_quick_one_and_scores_each_agent() {
    use api_types::llm::SuitabilityGap;
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(good_critic)).await;
    let c = connector(&db, "openai_compat", &fake.base()).await;
    let m = model(&db, c, "model-a", None).await;
    queue_deep(&db, m).await;
    let out = evaluate(&db, 1).await;
    assert_eq!(
        out["evaluated"], 2,
        "the quick run, then the thorough one: {out}"
    );

    let e = status(&db, m).await;
    assert_eq!(e.status, EvaluationStatus::Evaluated);
    assert_eq!((e.version, e.depth), (Some(1), EvaluationDepth::Quick));
    let depths: Vec<String> =
        sqlx::query_scalar("SELECT depth FROM llm_probe_runs ORDER BY created_at")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(depths, ["quick", "deep"]);

    let s = suitability_of(&db, m).await.expect("measured");
    let of = |g: AgentGroup| s.groups.iter().find(|x| x.agent_group == g).unwrap();
    let critic = of(AgentGroup::Critic);
    assert_eq!(
        (critic.score, critic.answered),
        (Some(100), 10),
        "{critic:?}"
    );
    let hunters = of(AgentGroup::Hunters);
    assert_eq!((hunters.score, hunters.missed), (Some(0), 5), "{hunters:?}");
    for g in [AgentGroup::Mapping, AgentGroup::Reporter] {
        assert_eq!(of(g).gap, Some(SuitabilityGap::ProviderFailed), "{g}");
    }
    assert!(s.groups.iter().all(|g| g.warnings.is_empty()));
    // The quick scores did not change.
    let quick = repo::latest_results(&db.pool, &[m], None).await.unwrap();
    assert!(quick.iter().all(|r| !r.task_id.starts_with("deep.")));
    assert!(!quick.is_empty());
    // Tokens of a case are stored although an agent makes the calls.
    let tokens = count(
        &db,
        "SELECT count(*) FROM llm_probe_results
          WHERE task_id LIKE 'deep.critic.%' AND input_tokens > 0 AND output_tokens > 0",
    )
    .await;
    assert_eq!(tokens, 10);
    // The proposal uses the thorough score.
    let content: Value = sqlx::query_scalar(
        "SELECT content FROM llm_setup_proposals ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let text = content.to_string();
    assert!(text.contains("thorough_score"), "{text}");
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_model_below_the_minimum_is_scored_with_a_warning_and_never_loses_its_state() {
    use api_types::llm::SuitabilityWarning;
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(good_critic)).await;
    let c = connector(&db, "openai_compat", &fake.base()).await;
    let m = model(&db, c, "model-small", None).await;
    sqlx::query("UPDATE llm_models SET max_output_tokens = 2048 WHERE id = $1")
        .bind(m)
        .execute(&db.pool)
        .await
        .unwrap();
    queue_deep(&db, m).await;
    evaluate(&db, 1).await;
    let s = suitability_of(&db, m).await.expect("measured");
    let critic = s
        .groups
        .iter()
        .find(|g| g.agent_group == AgentGroup::Critic)
        .unwrap();
    assert_eq!(critic.score, Some(100), "{critic:?}");
    assert_eq!(critic.warnings, [SuitabilityWarning::OutputTooSmall]);

    // Without tools the agents that need them have no score; a refused run keeps the old scores.
    sqlx::query("UPDATE llm_models SET supports_tools = false WHERE id = $1")
        .bind(m)
        .execute(&db.pool)
        .await
        .unwrap();
    let calls = agent_calls(&fake);
    queue_deep(&db, m).await;
    evaluate(&db, 1).await;
    let skipped = count(
        &db,
        "SELECT count(*) FROM llm_probe_results
          WHERE outcome = 'skipped_capability' AND task_id LIKE 'deep.critic.%'",
    )
    .await;
    assert_eq!(skipped, 10);
    assert!(agent_calls(&fake) - calls < 25);
    assert_eq!(status(&db, m).await.status, EvaluationStatus::Evaluated);
    let s = suitability_of(&db, m).await.unwrap();
    assert!(s.groups.iter().any(|g| g.score == Some(100)));
    db.drop_db().await;
}

/// A thorough run that a scan stopped during its first Critic case: provider, model and scan.
async fn stopped_by_a_scan(db: &TempDb) -> (Fake, Uuid, Uuid) {
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) \
         VALUES ('app', 'app', 'https://github.com/acme/app') RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, status, cost_ceiling_micros) \
         VALUES ($1, 'full', 'manual', 'main', 'queued', 1000) RETURNING id",
    )
    .bind(project)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    // The scan asks for the provider while the first Critic case is being answered.
    let pool = db.pool.clone();
    let once = std::sync::atomic::AtomicBool::new(false);
    let fake = Fake::start(Arc::new(move |path: &str, body: &Value| {
        if agent_prompt(body)
            && text_of(body).contains("You are the Critic")
            && !once.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let pool = pool.clone();
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async move {
                    let c = sqlx::query_scalar("SELECT id FROM llm_connectors")
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                    let started = llm_schedule::admit_scan(&pool, scan, &[c]).await.unwrap();
                    assert!(!started, "a case is under way");
                });
            });
        }
        good_critic(path, body)
    }))
    .await;
    let c = connector(db, "openai_compat", &fake.base()).await;
    sqlx::query("UPDATE llm_connectors SET max_models = 1 WHERE id = $1")
        .bind(c)
        .execute(&db.pool)
        .await
        .unwrap();
    let m = model(db, c, "model-a", None).await;
    queue_deep(db, m).await;

    let j = job(k::LLM_EVALUATE, json!({}));
    let e = Evaluate(setup()).run(&db.ctx(), &j).await.unwrap_err();
    assert!(e.downcast_ref::<worker::runner::Defer>().is_some(), "{e:#}");
    // The scan does not wait for the rest of the evaluation.
    assert!(
        llm_schedule::admit_scan(&db.pool, scan, &[c])
            .await
            .unwrap()
    );
    (fake, m, scan)
}

const CRITIC_DONE: &str =
    "SELECT count(*) FROM llm_probe_results WHERE task_id LIKE 'deep.critic.%'";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paused_thorough_evaluation_can_be_cancelled() {
    let db = db_or_skip!();
    let (fake, m, _scan) = stopped_by_a_scan(&db).await;
    let run = status(&db, m).await.run_id.unwrap();
    sqlx::query("UPDATE llm_probe_runs SET cancel_requested_at = now() WHERE id = $1")
        .bind(run)
        .execute(&db.pool)
        .await
        .unwrap();
    // The scan still runs: the run ends without another call.
    let calls = agent_calls(&fake);
    evaluate(&db, 1).await;
    assert_eq!(agent_calls(&fake), calls);
    let ended = count(
        &db,
        "SELECT count(*) FROM llm_probe_runs WHERE depth = 'deep' AND status = 'cancelled'",
    )
    .await;
    assert_eq!(ended, 1);
    let e = status(&db, m).await;
    assert_eq!(
        e.status,
        EvaluationStatus::Evaluated,
        "the quick score stays"
    );
    let s = suitability_of(&db, m).await.unwrap();
    let critic = s
        .groups
        .iter()
        .find(|g| g.agent_group == AgentGroup::Critic)
        .unwrap();
    assert_eq!(critic.score, None);
    assert_eq!(critic.gap, Some(api_types::llm::SuitabilityGap::Cancelled));
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thorough_evaluation_stops_for_a_scan_and_continues_after_it() {
    let db = db_or_skip!();
    let (fake, m, scan) = stopped_by_a_scan(&db).await;
    let j = job(k::LLM_EVALUATE, json!({}));
    assert_eq!(
        count(&db, CRITIC_DONE).await,
        1,
        "the case under way was finished"
    );
    assert_eq!(status(&db, m).await.status, EvaluationStatus::Running);
    // Nothing is called while the scan runs.
    let calls = agent_calls(&fake);
    let e = Evaluate(setup()).run(&db.ctx(), &j).await.unwrap_err();
    assert!(e.downcast_ref::<worker::runner::Defer>().is_some(), "{e:#}");
    assert_eq!(agent_calls(&fake), calls);

    sqlx::query("UPDATE scans SET status = 'completed' WHERE id = $1")
        .bind(scan)
        .execute(&db.pool)
        .await
        .unwrap();
    evaluate(&db, 1).await;
    assert_eq!(count(&db, CRITIC_DONE).await, 10);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM llm_probe_runs WHERE depth = 'deep'"
        )
        .await,
        1,
        "the same run was continued"
    );
    let s = suitability_of(&db, m).await.unwrap();
    let critic = s
        .groups
        .iter()
        .find(|g| g.agent_group == AgentGroup::Critic)
        .unwrap();
    assert_eq!(critic.score, Some(100));
    assert_eq!(status(&db, m).await.status, EvaluationStatus::Evaluated);
    db.drop_db().await;
}

/// Measures real local models: the thorough evaluation against an Ollama server. By hand only; it
/// takes minutes to hours and needs a free machine.
///
/// ```sh
/// MEASURE_MODELS=gemma4:e4b,mimo-v2.6:latest TEST_DATABASE_URL=... \
///   cargo test -p worker --test evaluation_flow measure_local_models -- --ignored --nocapture
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs an Ollama server and a long time"]
async fn measure_local_models() {
    let models = std::env::var("MEASURE_MODELS").expect("MEASURE_MODELS=model[,model]");
    let base = std::env::var("MEASURE_BASE").unwrap_or("http://127.0.0.1:11434".into());
    let context: i32 =
        std::env::var("MEASURE_CONTEXT").map_or(32768, |v| v.parse().expect("MEASURE_CONTEXT"));
    let db = db_or_skip!();
    let c = connector(&db, "ollama", &base).await;
    for name in models.split(',') {
        let m = model(&db, c, name, None).await;
        sqlx::query(
            "UPDATE llm_models SET price_input = 0, price_output = 0, context_tokens = $2, \
             max_output_tokens = NULL, evaluation_status = 'evaluated', evaluated_at = now(), \
             evaluation_version = $3 WHERE id = $1",
        )
        .bind(m)
        .bind(context)
        .bind(i16::MAX) // the quick result counts as current: only the thorough cases run
        .execute(&db.pool)
        .await
        .unwrap();
        queue_deep(&db, m).await;
        let started = std::time::Instant::now();
        let mut s = setup();
        s.retry = None;
        Evaluate(s)
            .run(&db.ctx(), &job(k::LLM_EVALUATE, json!({})))
            .await
            .unwrap();
        println!("\n{name}: {:.0} s", started.elapsed().as_secs_f64());
        type Row = (String, String, Option<i16>, Value, Option<i32>);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT task_id, outcome, score, checks, latency_ms FROM llm_probe_results \
              WHERE model_id = $1 AND task_id LIKE 'deep.%' ORDER BY created_at",
        )
        .bind(m)
        .fetch_all(&db.pool)
        .await
        .unwrap();
        for r in rows {
            println!("  {r:?}");
        }
        for g in suitability_of(&db, m).await.map_or(vec![], |s| s.groups) {
            println!("  {g:?}");
        }
    }
    db.drop_db().await;
}
