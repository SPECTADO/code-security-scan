// Shared support of the scan flow tests (`scan_flow.rs`, `scan_continuation_flow.rs`): the
// temporary database, the fixture, the fakes (sandbox, source, visibility, chat model, model
// provider, scripted agents), the harness and the queue driver. Included with `include!` so
// each test crate keeps private items and its own `db_or_skip!`.

use std::collections::HashMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agents::*;
use api_types::llm::AgentGroup;
use api_types::projects::RepoVisibility;
use api_types::scans::AgentClass;
use api_types::threat_models::{ThreatModelContent, TmApplication};
use app_core::config::{ScanWorkerConfig, WorkerConfig};
use app_core::domain::ScanTrigger;
use app_core::jobs;
use app_core::repo::llm_models::Prices;
use app_core::repo::scans::SubmoduleRow;
use app_core::repo::scans::{self, NewScan};
use broker::client::{
    BrokerError, ByteStream, Profile, SandboxClient, StartedStep, Step, StepStatus,
};
use llm::{
    Capabilities, ChatModel, ChatRequest, ChatResponse, ContentBlock, LlmError, ModelHandle,
    ResolvedGroup, ResolvedModel, StopReason, Usage,
};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;
use worker::handlers::{self, JobHandler};
use worker::scan::models::{GroupSnapshot, ModelProvider, ModelRef, ModelSnapshot};
use worker::scan::source::{Fetched, SourceError, SourceProvider, SourceRequest, VisibilityCheck};
use worker::scan::task::AgentsFactory;
use worker::scan::{ScanEnv, Timing};

const ROLES: [&str; 3] = ["scanner_owner", "scanner_app", "scanner_worker"];
/// The secret planted in the fixture (a fake AWS-style key; gitleaks reports its span only).
const SECRET: &str = concat!("AKIA", "QWERTYUIOPASDFGH");
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

// ---------------------------------------------------------------------------------------------
// Database

struct TempDb {
    admin_url: String,
    name: String,
    /// Superuser pool (seeding and assertions).
    pool: PgPool,
    /// The worker's pool: every connection runs as `scanner_worker`.
    worker: PgPool,
    /// One of [`DB_SLOTS`]: held for the test's lifetime.
    _slot: tokio::sync::SemaphorePermit<'static>,
}

/// Tests that may hold a database at once. Each opens up to [`WORKER_CONNECTIONS`] worker and
/// five superuser connections; unbounded, the test threads together exceed the server's
/// `max_connections` (100 by default) and fail with `PoolTimedOut`.
static DB_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(3);
const WORKER_CONNECTIONS: u32 = 20;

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
        let name = format!("wp5_{}", Uuid::new_v4().simple());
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
            .max_connections(WORKER_CONNECTIONS)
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
}

async fn seed_project(db: &TempDb, slug: &str, visibility: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url, repo_visibility, repo_visibility_checked_at) \
         VALUES ($1, $1, $2, $3, CASE WHEN $3 = 'unknown' THEN NULL ELSE now() END) RETURNING id",
    )
    .bind(slug)
    .bind(format!("https://github.com/acme/{slug}"))
    .bind(visibility)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

async fn settings(db: &TempDb, project: Uuid) -> app_core::repo::settings::EffectiveSettings {
    let mut c = db.pool.acquire().await.unwrap();
    app_core::repo::settings::effective(&mut c, project)
        .await
        .unwrap()
}

/// Creates a quick scan the way `scans.start {kind: "quick"}` does.
async fn start_quick_scan(db: &TempDb, project: Uuid) -> Uuid {
    let s = settings(db, project).await;
    let new = NewScan::full(project, ScanTrigger::Manual, None, None, None, &s)
        .with_kind(app_core::domain::ScanKind::Quick);
    let mut c = db.pool.acquire().await.unwrap();
    scans::create(&mut c, &new).await.unwrap().id
}

/// Creates a targeted scan the way `scans.start {kind: "targeted"}` does (the ceiling is the
/// targeted one of the settings snapshot, ADR 0048).
#[allow(dead_code)]
async fn start_targeted_scan(db: &TempDb, project: Uuid, ceiling: Option<i64>) -> Uuid {
    let mut s = settings(db, project).await;
    if let Some(c) = ceiling {
        s.targeted_cost_ceiling_micros = c;
    }
    let new = NewScan::full(project, ScanTrigger::Manual, None, None, None, &s)
        .with_kind(app_core::domain::ScanKind::Targeted);
    let mut c = db.pool.acquire().await.unwrap();
    scans::create(&mut c, &new).await.unwrap().id
}

/// Creates a tools-only scan the way `scans.start {kind: "tools_only"}` does.
async fn start_tools_only_scan(db: &TempDb, project: Uuid) -> Uuid {
    let s = settings(db, project).await;
    let new = NewScan::full(project, ScanTrigger::Manual, None, None, None, &s)
        .with_kind(app_core::domain::ScanKind::ToolsOnly);
    let mut c = db.pool.acquire().await.unwrap();
    scans::create(&mut c, &new).await.unwrap().id
}

/// One enabled connector with one priced model configured for every agent group (what an
/// administrator sets up before the first full scan).
async fn seed_models(db: &TempDb) {
    let connector: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url) \
         VALUES ('Test', 'openai_compat', 'https://llm.example.com/v1') RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let model: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
           max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
           supports_seed, price_input, price_output) \
         VALUES ($1, 'm', 'm', 8000, 1000, true, true, false, false, 1, 1) RETURNING id",
    )
    .bind(connector)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id) \
         SELECT NULL, g, $1 FROM unnest(ARRAY['mapping', 'planner', 'first_pass', \
           'hunters', 'critic', 'reporter', 'test_writer']) AS g \
         ON CONFLICT (project_id, agent_group) DO UPDATE SET primary_model_id = EXCLUDED.primary_model_id",
    )
    .bind(model)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// Creates a full scan the way `scans.start` does (insert, first job, event).
async fn start_scan(db: &TempDb, project: Uuid, ceiling: Option<i64>) -> Uuid {
    start_scan_with(db, project, |s| {
        if let Some(c) = ceiling {
            s.cost_ceiling_micros = c;
        }
    })
    .await
}

async fn start_scan_with(
    db: &TempDb,
    project: Uuid,
    tweak: impl FnOnce(&mut app_core::repo::settings::EffectiveSettings),
) -> Uuid {
    let mut s = settings(db, project).await;
    tweak(&mut s);
    let new = NewScan::full(project, ScanTrigger::Manual, None, None, None, &s);
    let mut c = db.pool.acquire().await.unwrap();
    scans::create(&mut c, &new).await.unwrap().id
}

// ---------------------------------------------------------------------------------------------
// Fixture

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("css-wp5-fixture-{}", Uuid::new_v4().simple()));
        let src =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../indexer/tests/fixtures/ts-express");
        copy_dir(&src, &dir);
        std::fs::write(
            dir.join("src/lib/config.ts"),
            format!("export const KEY = \"{SECRET}\";\n"),
        )
        .unwrap();
        Self { dir }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), &t).unwrap();
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Fakes

#[derive(Default)]
struct SandboxLog {
    created: Vec<String>,
    destroyed: Vec<String>,
    killed: Vec<String>,
    steps: Vec<String>,
    uploads: usize,
}

struct FakeSandbox {
    fixture: PathBuf,
    log: Mutex<SandboxLog>,
    next: AtomicUsize,
    outputs: Mutex<HashMap<String, (Vec<u8>, i64)>>,
    /// Steps (by name) that exit with code 1.
    failing: Mutex<Vec<&'static str>>,
    /// More semgrep results (targeted scan tests: pack rule hits).
    semgrep_extra: Mutex<Vec<serde_json::Value>>,
}

impl FakeSandbox {
    fn new(fixture: &Path) -> Arc<Self> {
        Arc::new(Self {
            fixture: fixture.to_owned(),
            log: Mutex::default(),
            next: AtomicUsize::new(0),
            outputs: Mutex::default(),
            failing: Mutex::default(),
            semgrep_extra: Mutex::default(),
        })
    }

    fn output(&self, step: &Step) -> (Vec<u8>, i64) {
        match step {
            Step::Index => {
                let mut out = Vec::new();
                indexer::index_tree(&self.fixture, &mut out).expect("index fixture");
                (out, 0)
            }
            Step::Semgrep => {
                let mut results = vec![json!({
                    "check_id": "css.js.sql-injection-template",
                    "path": "/work/src/src/controllers/users.ts",
                    "start": {"line": 10, "col": 3}, "end": {"line": 10, "col": 80},
                    "extra": {"message": "Query built from a template literal.", "severity": "ERROR",
                              "metadata": {"cwe": ["CWE-89: SQL Injection"], "confidence": "HIGH"}}
                })];
                results.extend(self.semgrep_extra.lock().unwrap().iter().cloned());
                (
                    json!({"version": "1.188.0", "results": results, "errors": [],
                           "paths": {"scanned": ["src/controllers/users.ts"]}})
                    .to_string()
                    .into_bytes(),
                    0,
                )
            }
            Step::Gitleaks => (
                json!([{
                    "RuleID": "aws-access-token", "Description": "AWS key",
                    "StartLine": 1, "EndLine": 1, "StartColumn": 21, "EndColumn": 40,
                    "Match": "REDACTED", "Secret": "REDACTED", "File": "/work/src/src/lib/config.ts"
                }])
                .to_string()
                .into_bytes(),
                0,
            ),
            Step::Trivy => (br#"{"SchemaVersion":2,"Results":[]}"#.to_vec(), 0),
            Step::OsvScanner => (
                json!({"results": [{
                    "source": {"path": "/work/src/package-lock.json", "type": "lockfile"},
                    "packages": [{
                        "package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                        "groups": [{"ids": ["GHSA-p6mc-m468-83gw"], "aliases": ["CVE-2020-8203"],
                                    "max_severity": "7.4"}],
                        "vulnerabilities": [{"id": "GHSA-p6mc-m468-83gw",
                            "summary": "Prototype pollution in lodash",
                            "database_specific": {"cwe_ids": ["CWE-770"]},
                            "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}]}]}]
                    }]
                }]})
                .to_string()
                .into_bytes(),
                1,
            ),
            Step::Gosec => (br#"{"Issues":[],"Stats":{}}"#.to_vec(), 0),
            _ => (Vec::new(), 0),
        }
    }
}

fn step_name(step: &Step) -> String {
    serde_json::to_value(step).unwrap()["step"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[async_trait::async_trait]
impl SandboxClient for FakeSandbox {
    async fn create(&self, scan_id: Uuid, _: Profile) -> Result<String, BrokerError> {
        let id = format!("css-sbx-{}", scan_id.simple());
        self.log.lock().unwrap().created.push(id.clone());
        Ok(id)
    }
    async fn upload_source(&self, _: &str, mut tar: ByteStream) -> Result<(), BrokerError> {
        let mut sink = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut tar, &mut sink)
            .await
            .map_err(|e| BrokerError::Unreachable(e.to_string()))?;
        assert!(!sink.is_empty(), "an empty source tarball");
        self.log.lock().unwrap().uploads += 1;
        Ok(())
    }
    async fn start_step(&self, sandbox: &str, step: &Step) -> Result<StartedStep, BrokerError> {
        let n = self.next.fetch_add(1, Ordering::SeqCst);
        let id = format!("step-{n}");
        self.log.lock().unwrap().steps.push(step_name(step));
        let mut out = self.output(step);
        if self
            .failing
            .lock()
            .unwrap()
            .contains(&step_name(step).as_str())
        {
            out.1 = 1;
        }
        self.outputs
            .lock()
            .unwrap()
            .insert(format!("{sandbox}/{id}"), out);
        Ok(StartedStep {
            step_id: id,
            proof_nonce: None,
        })
    }
    async fn step_output(&self, sandbox: &str, step_id: &str) -> Result<ByteStream, BrokerError> {
        let out = self
            .outputs
            .lock()
            .unwrap()
            .get(&format!("{sandbox}/{step_id}"))
            .map(|o| o.0.clone())
            .ok_or(BrokerError::NotFound)?;
        Ok(Box::pin(Cursor::new(out)))
    }
    async fn step_status(&self, sandbox: &str, step_id: &str) -> Result<StepStatus, BrokerError> {
        let code = self
            .outputs
            .lock()
            .unwrap()
            .get(&format!("{sandbox}/{step_id}"))
            .map(|o| o.1)
            .ok_or(BrokerError::NotFound)?;
        Ok(StepStatus {
            state: "exited".into(),
            exit_code: Some(code),
            oom_killed: false,
            timed_out: false,
            stdout_truncated: false,
            stderr_tail: String::new(),
            duration_ms: 5,
        })
    }
    async fn put_test_file(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: Vec<u8>,
    ) -> Result<(), BrokerError> {
        Ok(())
    }
    async fn kill(&self, sandbox: &str) -> Result<(), BrokerError> {
        self.log.lock().unwrap().killed.push(sandbox.into());
        Ok(())
    }
    async fn destroy(&self, sandbox: &str) -> Result<(), BrokerError> {
        self.log.lock().unwrap().destroyed.push(sandbox.into());
        Ok(())
    }
    async fn health(&self) -> Result<(), BrokerError> {
        Ok(())
    }
}

struct FakeSource {
    fixture: PathBuf,
    fetches: AtomicUsize,
    pinned: AtomicUsize,
    /// The pinned commit can no longer be fetched (force-push; § 32.6).
    pinned_gone: std::sync::atomic::AtomicBool,
    /// The pinned commit fetches a different tree than the one first scanned (§ 32.6).
    pinned_changed: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl SourceProvider for FakeSource {
    async fn fetch(&self, _: &SourceRequest, dest: &Path) -> Result<Fetched, SourceError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        copy_dir(&self.fixture, dest);
        Ok(Fetched {
            commit_sha: COMMIT.into(),
            submodules: Vec::new(),
        })
    }
    async fn fetch_pinned(
        &self,
        _: &SourceRequest,
        commit: &str,
        _: &[SubmoduleRow],
        dest: &Path,
    ) -> Result<(), SourceError> {
        assert_eq!(
            commit, COMMIT,
            "another replica must fetch the pinned commit"
        );
        self.pinned.fetch_add(1, Ordering::SeqCst);
        if self.pinned_gone.load(Ordering::SeqCst) {
            return Err(SourceError::Failed("reference is not a tree".into()));
        }
        copy_dir(&self.fixture, dest);
        if self.pinned_changed.load(Ordering::SeqCst) {
            std::fs::write(dest.join("src/extra.ts"), "export const x = 1;\n").unwrap();
        }
        Ok(())
    }
}

struct FakeVisibility(Mutex<RepoVisibility>);

#[async_trait::async_trait]
impl VisibilityCheck for FakeVisibility {
    async fn check(&self, pool: &PgPool, project: Uuid) -> anyhow::Result<Option<RepoVisibility>> {
        let v = *self.0.lock().unwrap();
        sqlx::query("UPDATE projects SET repo_visibility = $2, repo_visibility_checked_at = now() WHERE id = $1")
            .bind(project)
            .bind(v.as_str())
            .execute(pool)
            .await?;
        Ok(Some(v))
    }
}

/// A chat model that answers every request with a short text and fixed usage, or (when
/// `down`) cannot be reached at all, or refuses as [`Behaviour`] says.
struct FakeChat {
    caps: Capabilities,
    down: bool,
    calls: Arc<AtomicUsize>,
    behaviour: Arc<Behaviour>,
}

/// Provider refusals of the fake connector (§ 33): after `refuse_after_task_calls` successful
/// Hunter or Critic calls every call is answered with HTTP 402 (the credit ran out) until
/// `top_up`; `rate_limit_burst` calls from now on are answered with HTTP 429 first.
struct Behaviour {
    refuse_after_task_calls: AtomicUsize,
    task_calls_ok: AtomicUsize,
    refusing: std::sync::atomic::AtomicBool,
    /// Calls answered with 402.
    refused: AtomicUsize,
    rate_limit_burst: AtomicUsize,
    /// Calls answered with 429.
    rate_limited: AtomicUsize,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            refuse_after_task_calls: AtomicUsize::new(usize::MAX),
            task_calls_ok: AtomicUsize::new(0),
            refusing: Default::default(),
            refused: AtomicUsize::new(0),
            rate_limit_burst: AtomicUsize::new(0),
            rate_limited: AtomicUsize::new(0),
        }
    }
}

impl Behaviour {
    /// The credit was topped up: no more refusals.
    fn top_up(&self) {
        self.refuse_after_task_calls
            .store(usize::MAX, Ordering::SeqCst);
        self.refusing.store(false, Ordering::SeqCst);
    }

    /// `Some(error)` when this call is refused (what the adapters produce for the answer).
    fn refusal(&self, group: AgentGroup) -> Option<LlmError> {
        if self
            .rate_limit_burst
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            self.rate_limited.fetch_add(1, Ordering::SeqCst);
            return Some(LlmError::RateLimited {
                retry_after_ms: None,
                message: "Rate limit exceeded".into(),
            });
        }
        if matches!(group, AgentGroup::Hunters | AgentGroup::Critic)
            && self.task_calls_ok.load(Ordering::SeqCst)
                >= self.refuse_after_task_calls.load(Ordering::SeqCst)
        {
            self.refusing.store(true, Ordering::SeqCst);
        }
        if self.refusing.load(Ordering::SeqCst) {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Some(LlmError::Rejected {
                status: 402,
                message:
                    "Insufficient credits. Add more using https://openrouter.ai/settings/credits"
                        .into(),
            });
        }
        if matches!(group, AgentGroup::Hunters | AgentGroup::Critic) {
            self.task_calls_ok.fetch_add(1, Ordering::SeqCst);
        }
        None
    }
}

#[async_trait::async_trait]
impl ChatModel for FakeChat {
    fn capabilities(&self) -> &Capabilities {
        &self.caps
    }
    async fn complete(
        &self,
        _: &ChatRequest,
        cx: &llm::CallContext,
    ) -> Result<ChatResponse, LlmError> {
        if cx.cancel.is_cancelled() {
            return Err(LlmError::Cancelled);
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.down {
            return Err(LlmError::Transient("connection failed".into()));
        }
        if let Some(e) = self.behaviour.refusal(cx.group) {
            return Err(e);
        }
        Ok(ChatResponse {
            content: vec![ContentBlock::Text { text: "ok".into() }],
            stop_reason: StopReason::End,
            usage: Some(Usage {
                input_tokens: 1000,
                output_tokens: 500,
                ..Default::default()
            }),
            temperature_applied: false,
            seed_applied: false,
        })
    }
}

const CHAT_GROUPS: [AgentGroup; 7] = [
    AgentGroup::Mapping,
    AgentGroup::Planner,
    AgentGroup::FirstPass,
    AgentGroup::Hunters,
    AgentGroup::Critic,
    AgentGroup::Reporter,
    AgentGroup::TestWriter,
];

/// One more model of the chain (backup 1, backup 2) with its own behaviour.
struct FakeEntry {
    model: ModelRef,
    down: bool,
    calls: Arc<AtomicUsize>,
    behaviour: Arc<Behaviour>,
}

/// The fake models of every chat group: the primary `model` and optional backups
/// ([`FakeModels::with_backup`]), each with its own behaviour. [`register_models`] stores them
/// in the database (instance-wide health and scan model events refer to real rows, § 34).
struct FakeModels {
    model: ModelRef,
    down: bool,
    calls: Arc<AtomicUsize>,
    behaviour: Arc<Behaviour>,
    /// Model resolutions (snapshot or groups) asked of the provider.
    resolutions: AtomicUsize,
    backups: Vec<FakeEntry>,
}

impl FakeModels {
    fn new() -> Self {
        Self {
            model: ModelRef {
                id: Uuid::new_v4(),
                connector_id: Uuid::new_v4(),
                model_name: "fake-model".into(),
                role: None,
            },
            down: false,
            calls: Arc::default(),
            behaviour: Arc::default(),
            resolutions: AtomicUsize::new(0),
            backups: Vec::new(),
        }
    }

    /// A connector that refuses every connection.
    fn unreachable() -> Self {
        Self {
            down: true,
            ..Self::new()
        }
    }

    /// Adds a backup on a connector of its own (or on the primary's with `same_connector`).
    #[allow(dead_code)]
    fn with_backup(mut self, same_connector: bool) -> Self {
        let n = self.backups.len() + 1;
        self.backups.push(FakeEntry {
            model: ModelRef {
                id: Uuid::new_v4(),
                connector_id: if same_connector {
                    self.model.connector_id
                } else {
                    Uuid::new_v4()
                },
                model_name: format!("fake-backup-{n}"),
                role: None,
            },
            down: false,
            calls: Arc::default(),
            behaviour: Arc::default(),
        });
        self
    }

    /// The chain: primary first.
    fn chain(&self) -> Vec<FakeEntry> {
        std::iter::once(FakeEntry {
            model: self.model.clone(),
            down: self.down,
            calls: self.calls.clone(),
            behaviour: self.behaviour.clone(),
        })
        .chain(self.backups.iter().map(|b| FakeEntry {
            model: b.model.clone(),
            down: b.down,
            calls: b.calls.clone(),
            behaviour: b.behaviour.clone(),
        }))
        .collect()
    }
}

/// Stores the fake connectors and models with their ids (priced, enabled) and configures the
/// chain for every chat group (primary, backups), replacing what [`seed_models`] set.
#[allow(dead_code)]
async fn register_models(db: &TempDb, m: &FakeModels) {
    let chain = m.chain();
    for e in &chain {
        sqlx::query(
            "INSERT INTO llm_connectors (id, name, kind, base_url) \
             VALUES ($1, 'Fake ' || left($1::text, 8), 'openai_compat', 'https://llm.example.com/v1') \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(e.model.connector_id)
        .execute(&db.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO llm_models (id, connector_id, model_name, display_name, context_tokens, \
               max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
               supports_seed, price_input, price_output) \
             VALUES ($1, $2, $3, $3, 8000, 1000, true, true, false, false, 10000000, 10000000)",
        )
        .bind(e.model.id)
        .bind(e.model.connector_id)
        .bind(&e.model.model_name)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let ids: Vec<Option<Uuid>> = (0..3).map(|i| chain.get(i).map(|e| e.model.id)).collect();
    sqlx::query(
        "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id, \
           backup1_model_id, backup2_model_id) \
         SELECT NULL, g, $1, $2, $3 FROM unnest(ARRAY['mapping', 'planner', 'first_pass', \
           'hunters', 'critic', 'reporter', 'test_writer']) AS g \
         ON CONFLICT (project_id, agent_group) DO UPDATE SET \
           primary_model_id = EXCLUDED.primary_model_id, \
           backup1_model_id = EXCLUDED.backup1_model_id, \
           backup2_model_id = EXCLUDED.backup2_model_id",
    )
    .bind(ids[0])
    .bind(ids[1])
    .bind(ids[2])
    .execute(&db.pool)
    .await
    .unwrap();
}

#[async_trait::async_trait]
impl ModelProvider for FakeModels {
    async fn snapshot(&self, _: &PgPool, _: Uuid) -> anyhow::Result<ModelSnapshot> {
        self.resolutions.fetch_add(1, Ordering::SeqCst);
        let fallback: Vec<ModelRef> = self
            .chain()
            .into_iter()
            .enumerate()
            .map(|(i, e)| ModelRef {
                role: api_types::llm::ModelRole::at(i),
                ..e.model
            })
            .collect();
        Ok(ModelSnapshot {
            groups: CHAT_GROUPS
                .iter()
                .map(|g| GroupSnapshot {
                    group: *g,
                    fallback: fallback.clone(),
                    ensemble: Vec::new(),
                    max_iterations: 10,
                    max_output_tokens: Some(1000),
                })
                .collect(),
        })
    }
    async fn groups(&self, _: &PgPool, s: &ModelSnapshot) -> anyhow::Result<Vec<ResolvedGroup>> {
        self.resolutions.fetch_add(1, Ordering::SeqCst);
        let caps = Capabilities {
            tools: true,
            json_schema: true,
            sampling: false,
            seed: false,
            context_tokens: 8000,
            max_output_tokens: 1000,
        };
        let chain = self.chain();
        let resolve = |r: &ModelRef| -> Option<ResolvedModel> {
            let e = chain.iter().find(|e| e.model.id == r.id)?;
            Some(ResolvedModel {
                id: e.model.id,
                connector_id: e.model.connector_id,
                model_name: e.model.model_name.clone(),
                // 10 USD per million tokens: one call (1000 in, 500 out) costs 15,000 micros.
                prices: Prices {
                    input: Some(10_000_000),
                    output: Some(10_000_000),
                    cache_read: Some(0),
                    cache_write: Some(0),
                },
                capabilities: caps.clone(),
                handle: ModelHandle::Chat(Arc::new(FakeChat {
                    caps: caps.clone(),
                    down: e.down,
                    calls: e.calls.clone(),
                    behaviour: e.behaviour.clone(),
                })),
            })
        };
        Ok(s.groups
            .iter()
            .map(|g| ResolvedGroup {
                group: g.group,
                models: g.fallback.iter().filter_map(resolve).collect(),
                ensemble: Vec::new(),
                max_iterations: 10,
                max_output_tokens: Some(1000),
            })
            .collect())
    }
}

/// Scripted agents: every call goes through the LLM client once (so budget, recording and
/// cancellation are real), then returns a fixed answer.
#[derive(Default)]
struct Script {
    calls: Mutex<Vec<String>>,
    /// The hunt sleeps this long (cancellation during the hunt).
    hunt_delay: Mutex<Duration>,
    /// Every masking needle the factory was given.
    needles: Mutex<Vec<String>>,
    /// Re-examinations (a critic call with a finding) refute the finding as fixed.
    reexamine_fixed: std::sync::atomic::AtomicBool,
    /// Every Critic call refutes (not a real flaw, nothing fixed).
    refute_all: std::sync::atomic::AtomicBool,
    /// Every Critic call fails: the model's output does not match the schema.
    critic_fails: std::sync::atomic::AtomicBool,
    /// Targeted scans: the question tasks asked (check id, target units), in call order.
    pack_hunts: Mutex<Vec<(String, Vec<String>)>>,
    /// Targeted scans: check id -> the CWE the fake Hunter answers with (one candidate in
    /// `src/controllers/users.ts` line 10); checks not listed get no candidate.
    pack_answers: Mutex<HashMap<String, String>>,
}

struct FakeAgents {
    script: Arc<Script>,
}

struct FakeFactory {
    script: Arc<Script>,
}

impl AgentsFactory for FakeFactory {
    fn for_scan(&self, _: Uuid, _: AgentSettings, needles: Vec<String>) -> Arc<dyn Agents> {
        // Once the analysers ran, the masking set holds the planted secret.
        self.script.needles.lock().unwrap().extend(needles);
        Arc::new(FakeAgents {
            script: self.script.clone(),
        })
    }
}

fn prompt(id: &str) -> llm::PromptRef {
    llm::PromptRef {
        id: id.into(),
        version: "1.0".into(),
        hash: "0".repeat(64),
    }
}

impl FakeAgents {
    async fn call(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        group: AgentGroup,
        what: &str,
    ) -> Result<(), AgentError> {
        self.script.calls.lock().unwrap().push(what.to_owned());
        if cx.cancel.is_cancelled() {
            return Err(AgentError::Cancelled);
        }
        llm.run(
            group,
            ChatRequest {
                // About 1,000 input tokens by the layer's estimate (bytes / 3), matching the usage the
                // fake model reports, so the worst-case reservation covers the real cost.
                system: "s".repeat(3000),
                messages: vec![llm::Message {
                    role: llm::Role::User,
                    content: vec![ContentBlock::Text { text: what.into() }],
                }],
                tools: Vec::new(),
                output_schema: None,
                max_output_tokens: 500,
                prompt: prompt(&format!("{what}/test")),
            },
        )
        .await?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl Agents for FakeAgents {
    async fn mapping(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        _: MappingInput,
    ) -> Result<MappingOutput, AgentError> {
        self.call(cx, llm, AgentGroup::Mapping, "mapping").await?;
        Ok(MappingOutput {
            app_map: json!({"summary": "users API"}),
            draft: ThreatModelContent {
                application: TmApplication {
                    r#type: "web_api".into(),
                    purpose: "user management".into(),
                },
                assets: Vec::new(),
                trust_boundaries: Vec::new(),
                entry_surfaces: Vec::new(),
                roles: Vec::new(),
                attacker_profiles: Vec::new(),
                security_controls: Vec::new(),
                not_a_vulnerability: Vec::new(),
                assumptions: Vec::new(),
            },
            changes: Vec::new(),
            promoted_entry_points: Vec::new(),
        })
    }
    async fn planner(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        _: PlannerInput,
    ) -> Result<PlannerOutput, AgentError> {
        self.call(cx, llm, AgentGroup::Planner, "planner").await?;
        Ok(PlannerOutput { flows: Vec::new() })
    }
    async fn first_pass(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: FirstPassInput,
    ) -> Result<FirstPassOutput, AgentError> {
        self.call(cx, llm, AgentGroup::FirstPass, "first_pass")
            .await?;
        Ok(FirstPassOutput {
            units: input
                .unit_refs
                .into_iter()
                .map(|u| UnitRelevance {
                    unit_ref: u,
                    relevant_classes: vec![AgentClass::Injection],
                    attacker_input_reaches: true,
                    suspicion: 50,
                })
                .collect(),
            decision: None,
        })
    }
    async fn hunt(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: HuntInput,
    ) -> Result<HuntOutput, AgentError> {
        let delay = *self.script.hunt_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = cx.cancel.cancelled() => return Err(AgentError::Cancelled),
            }
        }
        if let Some(q) = &input.pack_check {
            self.call(
                cx,
                llm,
                AgentGroup::Hunters,
                &format!("pack:{}", q.check_id),
            )
            .await?;
            self.script
                .pack_hunts
                .lock()
                .unwrap()
                .push((q.check_id.clone(), input.target_units.clone()));
            let answer = self
                .script
                .pack_answers
                .lock()
                .unwrap()
                .get(&q.check_id)
                .cloned();
            return Ok(HuntOutput {
                candidates: answer
                    .map(|cwe| CandidateClaim {
                        cwe,
                        title: format!("{} in show", q.title),
                        location: CodeLocation {
                            file_path: "src/controllers/users.ts".into(),
                            start_line: Some(10),
                            end_line: Some(10),
                            unit_ref: None,
                        },
                        path: Vec::new(),
                        claim: "req.params.id reaches the call".into(),
                        preconditions: Vec::new(),
                        confidence: Some(70),
                        analyser_hit_ids: Vec::new(),
                    })
                    .into_iter()
                    .collect(),
                dismissed_hits: Vec::new(),
            });
        }
        self.call(
            cx,
            llm,
            AgentGroup::Hunters,
            &format!("hunt:{}", input.class),
        )
        .await?;
        let hits_show = input
            .target_units
            .iter()
            .any(|u| u.starts_with("src/controllers/users.ts#") && u.contains("show"));
        let candidates = if input.class == AgentClass::Injection && hits_show {
            vec![CandidateClaim {
                cwe: "CWE-89".into(),
                title: "SQL injection in show".into(),
                location: CodeLocation {
                    file_path: "src/controllers/users.ts".into(),
                    start_line: Some(10),
                    end_line: Some(10),
                    unit_ref: None,
                },
                path: Vec::new(),
                // Model output that repeats the secret: it must be masked before storage.
                claim: format!(
                    "req.params.id reaches the query; the config key {SECRET} is unrelated"
                ),
                preconditions: Vec::new(),
                confidence: Some(80),
                analyser_hit_ids: input.analyser_hit_ids.clone(),
            }]
        } else {
            Vec::new()
        };
        Ok(HuntOutput {
            candidates,
            dismissed_hits: Vec::new(),
        })
    }
    async fn critic(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: CriticInput,
    ) -> Result<CriticOutput, AgentError> {
        self.call(cx, llm, AgentGroup::Critic, "critic").await?;
        if self.script.critic_fails.load(Ordering::SeqCst) {
            return Err(AgentError::Llm(llm::LlmError::SchemaInvalid("x".into())));
        }
        if self.script.refute_all.load(Ordering::SeqCst) {
            return Ok(CriticOutput {
                verdict: Verdict::Refuted,
                undecided_reason: None,
                note: Some("the value never reaches a sink".into()),
                exploit_path: None,
                controls: Vec::new(),
                facts: None,
                fixed: None,
            });
        }
        if input.finding_id.is_some() && self.script.reexamine_fixed.load(Ordering::SeqCst) {
            return Ok(CriticOutput {
                verdict: Verdict::Refuted,
                undecided_reason: None,
                note: Some("the query now uses placeholders".into()),
                exploit_path: None,
                controls: Vec::new(),
                facts: None,
                fixed: Some(true),
            });
        }
        Ok(CriticOutput {
            verdict: Verdict::Exploitable,
            undecided_reason: None,
            note: Some(format!("confirmed; never print {SECRET}")),
            exploit_path: None,
            controls: Vec::new(),
            facts: Some(worker::scan::verdicts::default_facts()),
            fixed: None,
        })
    }
    async fn test_write(
        &self,
        _: &AgentContext,
        _: &llm::LlmClient,
        _: TestWriteInput,
    ) -> Result<TestWriteOutput, AgentError> {
        Err(AgentError::Tool(
            "isolated tests are off in these tests".into(),
        ))
    }
    async fn report(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        _: ReportInput,
    ) -> Result<ReportOutput, AgentError> {
        self.call(cx, llm, AgentGroup::Reporter, "report").await?;
        Ok(ReportOutput {
            title: "SQL injection in GET /users/:id".into(),
            description: format!("The id parameter is concatenated. Key seen: {SECRET}"),
            impact: "Read any row.".into(),
            fix_proposal: "Use placeholders.".into(),
            language: "en".into(),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Harness

struct Harness {
    env: Arc<ScanEnv>,
    sandbox: Arc<FakeSandbox>,
    source: Arc<FakeSource>,
    visibility: Arc<FakeVisibility>,
    script: Arc<Script>,
    scratch: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.scratch);
    }
}

fn harness(
    db: &TempDb,
    fixture: &Fixture,
    models: Arc<FakeModels>,
    script: Arc<Script>,
) -> Harness {
    harness_with_attempts(db, fixture, models, script, 1)
}

/// [`harness`] with `attempts` attempts per model for 429, 5xx and connection failures.
fn harness_with_attempts(
    db: &TempDb,
    fixture: &Fixture,
    models: Arc<FakeModels>,
    script: Arc<Script>,
    attempts: u32,
) -> Harness {
    let scratch = std::env::temp_dir().join(format!("css-wp5-scratch-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&scratch).unwrap();
    let sandbox = FakeSandbox::new(&fixture.dir);
    let source = Arc::new(FakeSource {
        fixture: fixture.dir.clone(),
        fetches: AtomicUsize::new(0),
        pinned: AtomicUsize::new(0),
        pinned_gone: Default::default(),
        pinned_changed: Default::default(),
    });
    let visibility = Arc::new(FakeVisibility(Mutex::new(RepoVisibility::Public)));
    let env = Arc::new(ScanEnv {
        pool: db.worker.clone(),
        cfg: ScanWorkerConfig {
            broker_url: "http://unused".into(),
            broker_token_file: "/nonexistent".into(),
            scratch_dir: scratch.clone(),
            max_repo_bytes: 64 * 1024 * 1024,
            max_files: 10_000,
            agent_concurrency: 4,
            bench_apps_dir: None,
        },
        keyring: None,
        sandbox: sandbox.clone(),
        agents: Arc::new(FakeFactory {
            script: script.clone(),
        }),
        models,
        sources: source.clone(),
        visibility: visibility.clone(),
        timing: Timing {
            dispatch_tick: Duration::from_millis(50),
            step_poll: Duration::from_millis(10),
            progress_throttle: Duration::from_millis(0),
            cancel_poll: Duration::from_millis(50),
            max_parallel_tasks: 4,
            step_timeout: Duration::from_secs(30),
            clone_timeout: Duration::from_secs(30),
            retry_policy: Some(llm::RetryPolicy {
                attempts_per_model: attempts,
                backoff_base: Duration::from_millis(1),
                backoff_cap: Duration::from_millis(5),
                retry_after_cap: Duration::from_millis(5),
                budget_poll: Duration::from_millis(20),
                budget_max_wait: Duration::from_millis(500),
            }),
            // Every call reads the health tables (two replicas see each other's outs at once).
            health_refresh: Duration::ZERO,
            model_switch: app_core::repo::llm_schedule::SwitchRule {
                idle: Duration::from_millis(50),
                max_hold: Duration::from_secs(600),
            },
            scan_wait: Duration::from_millis(100),
        },
        runtime: Default::default(),
    });
    Harness {
        env,
        sandbox,
        source,
        visibility,
        script,
        scratch,
    }
}

fn h_needles(h: &Harness) -> Vec<String> {
    h.script.needles.lock().unwrap().clone()
}

fn worker_cfg(id: &str) -> WorkerConfig {
    WorkerConfig {
        worker_id: id.into(),
        queues: vec!["scan".into(), "agent".into(), "default".into()],
        concurrency: 8,
        poll_interval: Duration::from_millis(20),
        lease: Duration::from_secs(30),
    }
}

async fn scan_status(db: &TempDb, scan: Uuid) -> (String, Option<String>, String) {
    let (status, error, phase): (String, Option<String>, String) =
        sqlx::query_as("SELECT status, error_code, phase FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    (status, error, phase)
}

async fn cleanup_ended(db: &TempDb, scan: Uuid) -> bool {
    let s: Option<String> = sqlx::query_scalar(
        "SELECT status FROM scan_phases WHERE scan_id = $1 AND phase = 'cleanup'",
    )
    .bind(scan)
    .fetch_optional(&db.pool)
    .await
    .unwrap();
    matches!(s.as_deref(), Some("done" | "failed" | "skipped"))
}

/// Runs the queues like `main` does (each job in its own task) until the scan ended and its
/// cleanup ran, or `stop_before` names the next job's kind (that job is then left claimed and
/// returned, as if the replica crashed while running it). `before` runs before each job.
async fn drive(
    db: &TempDb,
    h: &Harness,
    worker_id: &str,
    scan: Uuid,
    stop_before: Option<&str>,
    before: &(dyn Fn(&str) -> Option<Hook> + Sync),
) -> Option<jobs::Job> {
    let cfg = worker_cfg(worker_id);
    let registry: Arc<HashMap<&'static str, Arc<dyn JobHandler>>> = Arc::new(
        handlers::stage2_registry(h.env.clone(), llm::StackAddresses::new(Vec::new())),
    );
    let mut running = tokio::task::JoinSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    loop {
        if tokio::time::Instant::now() >= deadline {
            let jobs: Vec<(String, String, i32, Option<String>)> = sqlx::query_as(
                "SELECT kind, status, attempts, last_error FROM jobs ORDER BY created_at",
            )
            .fetch_all(&db.pool)
            .await
            .unwrap();
            let tasks: Vec<(String, String, Option<String>)> =
                sqlx::query_as("SELECT task_key, status, error FROM scan_tasks WHERE scan_id = $1")
                    .bind(scan)
                    .fetch_all(&db.pool)
                    .await
                    .unwrap_or_default();
            panic!(
                "scan did not finish in time: {:?}\nphases {:?}\njobs {jobs:#?}\ntasks {tasks:#?}",
                scan_status(db, scan).await,
                phases(db, scan).await
            );
        }
        if cleanup_ended(db, scan).await && running.is_empty() {
            return None;
        }
        let mut got = false;
        for q in ["scan", "agent", "default"] {
            if let Some(job) = jobs::dequeue(&h.env.pool, q, &cfg.worker_id, cfg.lease)
                .await
                .unwrap()
            {
                got = true;
                if stop_before == Some(job.kind.as_str()) {
                    running.abort_all();
                    return Some(job);
                }
                match before(&job.kind) {
                    Some(Hook::ScanSql(sql)) => {
                        sqlx::query(sql).bind(scan).execute(&db.pool).await.unwrap();
                    }
                    Some(Hook::FailJob) => {
                        // The job dies for good without touching its task (e.g. an
                        // unrecoverable panic on every attempt): only reconciliation helps.
                        sqlx::query(
                            "UPDATE jobs SET status = 'failed', attempts = max_attempts, \
                               locked_by = NULL, locked_at = NULL, lease_expires_at = NULL, \
                               last_error = 'killed by the test', finished_at = now() WHERE id = $1",
                        )
                        .bind(job.id)
                        .execute(&db.pool)
                        .await
                        .unwrap();
                        continue;
                    }
                    None => {}
                }
                let (pool, cfg, registry) = (h.env.pool.clone(), cfg.clone(), registry.clone());
                running.spawn(async move {
                    worker::runner::process(&pool, &cfg, &registry, job).await;
                });
            }
        }
        while let Some(r) = running.try_join_next() {
            r.unwrap();
        }
        if !got {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// What the driver does before a job of a given kind.
enum Hook {
    /// Runs this statement with the scan id as `$1`, then the job.
    ScanSql(&'static str),
    /// Fails the job permanently instead of running it.
    FailJob,
}

fn no_hook(_: &str) -> Option<Hook> {
    None
}

async fn phases(db: &TempDb, scan: Uuid) -> HashMap<String, String> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT phase, status FROM scan_phases WHERE scan_id = $1",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap()
    .into_iter()
    .collect()
}

/// Every table row (as text) that contains `needle`, outside the tables that legitimately hold
/// source text or secrets: `secrets` (encrypted), the index of the source tree.
async fn tables_containing(db: &TempDb, needle: &str) -> Vec<String> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    let mut out = Vec::new();
    for t in tables {
        let sql = format!("SELECT count(*) FROM {t} x WHERE x::text LIKE '%' || $1 || '%'");
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(needle)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        if n > 0 {
            out.push(t);
        }
    }
    out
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
