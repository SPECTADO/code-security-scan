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

use api_types::llm::{AgentGroup, EvaluationReason, EvaluationStatus, LlmErrorClass};
use api_types::llm_setup::{ProbeOrigin, ProbeOutcome, ProbeRunStatus};
use app_core::crypto::Keyring;
use app_core::domain::jobs as k;
use app_core::jobs::Job;
use app_core::repo::llm_models;
use app_core::repo::llm_setup::{self as repo, NewProbeRun};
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

/// The competent model of the probe tests, plus the decision suspicion task.
fn competent_decider(path: &str, body: &Value) -> (u16, String) {
    if path.ends_with("/chat/completions") && text_of(body).contains("rate how suspicious") {
        return chat(
            json!({"scores": [{"unit": "U1", "score": 4}, {"unit": "U2", "score": 1},
                                      {"unit": "U3", "score": 0}]}),
        );
    }
    competent(path, body)
}

async fn queue(db: &TempDb, ids: &[Uuid]) {
    let mut conn = db.pool.acquire().await.unwrap();
    let q = llm_models::queue_evaluation(&mut conn, ids, 1_000_000)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_model_gets_the_decision_task_set() {
    let db = db_or_skip!();
    let fake = Fake::start(Arc::new(competent_decider)).await;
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
        e.version,
        Some(1),
        "a marked chat model also serves chat groups"
    );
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
