//! Scan orchestration (WP5, `docs/design/stage2.md` § 6, § 29) against a real database with a
//! fake sandbox, a fake source provider, scripted agents and a fake chat model:
//! a whole scan through every phase, cancellation before each phase and during the hunt, a
//! budget stop with exact coverage, a crash with lease takeover by a second replica (which
//! materialises the source at the pinned commit), a re-verification scan, the visibility
//! re-check at scan start, the scheduler tick and the masking of gitleaks spans in stored text.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster (superuser), runs the
//! worker as `scanner_worker` and drops the database afterwards. Without `TEST_DATABASE_URL`
//! every test prints `SKIPPED` (fails with `REQUIRE_TEST_DATABASE=1` or `CI=true`).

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
        "INSERT INTO agent_group_configs (project_id, agent_group, fallback_models) \
         SELECT NULL, g, ARRAY[$1]::uuid[] FROM unnest(ARRAY['mapping', 'planner', 'first_pass', \
           'hunters', 'critic', 'reporter', 'test_writer']) AS g \
         ON CONFLICT (project_id, agent_group) DO UPDATE SET fallback_models = EXCLUDED.fallback_models",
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
}

impl FakeSandbox {
    fn new(fixture: &Path) -> Arc<Self> {
        Arc::new(Self {
            fixture: fixture.to_owned(),
            log: Mutex::default(),
            next: AtomicUsize::new(0),
            outputs: Mutex::default(),
            failing: Mutex::default(),
        })
    }

    fn output(&self, step: &Step) -> (Vec<u8>, i64) {
        match step {
            Step::Index => {
                let mut out = Vec::new();
                indexer::index_tree(&self.fixture, &mut out).expect("index fixture");
                (out, 0)
            }
            Step::Semgrep => (
                json!({"version": "1.188.0", "results": [{
                    "check_id": "css.js.sql-injection-template",
                    "path": "/work/src/src/controllers/users.ts",
                    "start": {"line": 10, "col": 3}, "end": {"line": 10, "col": 80},
                    "extra": {"message": "Query built from a template literal.", "severity": "ERROR",
                              "metadata": {"cwe": ["CWE-89: SQL Injection"], "confidence": "HIGH"}}
                }], "errors": [], "paths": {"scanned": ["src/controllers/users.ts"]}})
                .to_string()
                .into_bytes(),
                0,
            ),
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
        copy_dir(&self.fixture, dest);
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
/// `down`) cannot be reached at all.
struct FakeChat {
    caps: Capabilities,
    down: bool,
    calls: Arc<AtomicUsize>,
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

struct FakeModels {
    model: ModelRef,
    down: bool,
    calls: Arc<AtomicUsize>,
    /// Model resolutions (snapshot or groups) asked of the provider.
    resolutions: AtomicUsize,
}

impl FakeModels {
    fn new() -> Self {
        Self {
            model: ModelRef {
                id: Uuid::new_v4(),
                connector_id: Uuid::new_v4(),
                model_name: "fake-model".into(),
            },
            down: false,
            calls: Arc::default(),
            resolutions: AtomicUsize::new(0),
        }
    }

    /// A connector that refuses every connection.
    fn unreachable() -> Self {
        Self {
            down: true,
            ..Self::new()
        }
    }
}

#[async_trait::async_trait]
impl ModelProvider for FakeModels {
    async fn snapshot(&self, _: &PgPool, _: Uuid) -> anyhow::Result<ModelSnapshot> {
        self.resolutions.fetch_add(1, Ordering::SeqCst);
        Ok(ModelSnapshot {
            groups: CHAT_GROUPS
                .iter()
                .map(|g| GroupSnapshot {
                    group: *g,
                    fallback: vec![self.model.clone()],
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
        Ok(s.groups
            .iter()
            .map(|g| ResolvedGroup {
                group: g.group,
                models: vec![ResolvedModel {
                    id: self.model.id,
                    connector_id: self.model.connector_id,
                    model_name: self.model.model_name.clone(),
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
                        down: self.down,
                        calls: self.calls.clone(),
                    })),
                }],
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
    let scratch = std::env::temp_dir().join(format!("css-wp5-scratch-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&scratch).unwrap();
    let sandbox = FakeSandbox::new(&fixture.dir);
    let source = Arc::new(FakeSource {
        fixture: fixture.dir.clone(),
        fetches: AtomicUsize::new(0),
        pinned: AtomicUsize::new(0),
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
                attempts_per_model: 1,
                backoff_base: Duration::from_millis(1),
                backoff_cap: Duration::from_millis(5),
                retry_after_cap: Duration::from_millis(5),
                budget_poll: Duration::from_millis(20),
                budget_max_wait: Duration::from_millis(500),
            }),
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

// ---------------------------------------------------------------------------------------------
// Tests

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_scan_runs_through_every_phase() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, error, phase) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "phases: {:?}",
        phases(&db, scan).await
    );
    assert_eq!(phase, "done");
    let ph = phases(&db, scan).await;
    for p in [
        "source",
        "sandbox",
        "index",
        "analysers",
        "mapping",
        "plan",
        "hunt",
        "report",
        "finalise",
        "cleanup",
    ] {
        assert_eq!(
            ph.get(p).map(String::as_str),
            Some("done"),
            "phase {p}: {ph:?}"
        );
    }
    // Isolated tests are off by default: prepare and isotest are skipped, not failed.
    assert_eq!(ph.get("prepare").map(String::as_str), Some("skipped"));
    assert_eq!(ph.get("isotest").map(String::as_str), Some("skipped"));

    // The sandbox ran the index and the three analysers and was destroyed.
    {
        let log = h.sandbox.log.lock().unwrap();
        assert_eq!(log.created.len(), 1);
        assert_eq!(log.destroyed, log.created);
        assert_eq!(log.uploads, 1);
        for s in ["index", "semgrep", "gitleaks", "trivy"] {
            assert!(
                log.steps.iter().any(|x| x == s),
                "step {s}: {:?}",
                log.steps
            );
        }
    }
    assert_eq!(h.source.fetches.load(Ordering::SeqCst), 1);

    // One verified finding with the reporter's text; the candidate was verified.
    let findings: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT state, outcome, title, coalesce(description, '') FROM findings WHERE project_id = $1",
    )
    .bind(project)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].1, "exploitable");
    assert_eq!(findings[0].2, "SQL injection in GET /users/:id");
    assert!(findings[0].3.contains("[REDACTED]"), "{}", findings[0].3);
    let statuses: Vec<String> =
        sqlx::query_scalar("SELECT status FROM candidates WHERE scan_id = $1")
            .bind(scan)
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(statuses, vec!["verified".to_owned()]);

    // Every planned unit was scanned (exact coverage, no gap).
    let gaps: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1 AND classes_done <> classes_planned",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(gaps, 0);
    let planned: i64 =
        sqlx::query_scalar("SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(planned > 0);

    // Costs were recorded and settled; nothing is left reserved.
    let (spent, reserved): (i64, i64) =
        sqlx::query_as("SELECT cost_spent_micros, cost_reserved_micros FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(spent > 0);
    assert_eq!(reserved, 0);

    // The summary and estimate carry the keys the web reads (§ 29.1, WP10 record).
    let (summary, estimate): (serde_json::Value, serde_json::Value) =
        sqlx::query_as("SELECT summary, estimate FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(summary["new"], 1, "{summary}");
    assert_eq!(summary["open"], 1);
    assert_eq!(summary["findings_delta"]["new"], 1);
    assert!(summary["by_severity"].get("critical").is_some());
    assert!(estimate["cost_micros"].as_i64().unwrap() > 0, "{estimate}");
    assert_eq!(estimate["units"].as_i64(), Some(planned));

    // The gitleaks span was masked everywhere it could have been stored (§ 6.6).
    assert!(
        h_needles(&h).iter().any(|n| n == SECRET),
        "the agents receive the secret in their masking set"
    );
    let leaks = tables_containing(&db, SECRET).await;
    assert!(leaks.is_empty(), "the secret was stored in {leaks:?}");

    // A re-run of a finished phase is a no-op (exactly-once phase guard).
    let mut c = db.pool.acquire().await.unwrap();
    let job = jobs::NewJob {
        dedupe_key: Some(format!("scan:{scan}:hunt:again")),
        queue: "scan".into(),
        ..jobs::NewJob::new("scan.hunt", json!({"scan_id": scan}))
    };
    jobs::enqueue(&mut *c, &job).await.unwrap();
    drop(c);
    let before_tasks: i64 =
        sqlx::query_scalar("SELECT count(*) FROM scan_tasks WHERE scan_id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    let cfg = worker_cfg("w2");
    let registry = handlers::stage2_registry(h.env.clone(), llm::StackAddresses::new(Vec::new()));
    let j = jobs::dequeue(&h.env.pool, "scan", "w2", cfg.lease)
        .await
        .unwrap()
        .unwrap();
    worker::runner::process(&h.env.pool, &cfg, &registry, j).await;
    let after_tasks: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_tasks WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(before_tasks, after_tasks);
    assert_eq!(scan_status(&db, scan).await.0, "completed");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_before_each_phase_and_during_the_hunt() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    let project = seed_project(&db, "app", "public").await;
    const CANCEL: &str = "UPDATE scans SET cancel_requested_at = now() WHERE id = $1";
    for phase in [
        "scan.sandbox",
        "scan.index",
        "scan.analysers",
        "scan.mapping",
        "scan.plan",
        "scan.hunt",
        "scan.report",
    ] {
        let h = harness(&db, &fixture, models.clone(), Arc::default());
        let scan = start_scan(&db, project, None).await;
        let hook = move |kind: &str| (kind == phase).then_some(Hook::ScanSql(CANCEL));
        drive(&db, &h, "w1", scan, None, &hook).await;
        let (status, _, _) = scan_status(&db, scan).await;
        assert_eq!(
            status,
            "cancelled",
            "cancel before {phase}: {:?}",
            phases(&db, scan).await
        );
        let ph = phases(&db, scan).await;
        assert_eq!(
            ph.get("finalise").map(String::as_str),
            Some("done"),
            "{phase}: {ph:?}"
        );
        assert_eq!(
            ph.get("cleanup").map(String::as_str),
            Some("done"),
            "{phase}: {ph:?}"
        );
        // Cleanup always destroys the sandbox that was created.
        let log = h.sandbox.log.lock().unwrap();
        assert_eq!(log.destroyed, log.created, "{phase}");
    }

    // During the hunt: the hunters are slow, the cancellation lands while tasks run.
    let script = Arc::new(Script::default());
    *script.hunt_delay.lock().unwrap() = Duration::from_millis(400);
    let h = harness(&db, &fixture, models.clone(), script);
    let scan = start_scan(&db, project, None).await;
    let pool = db.pool.clone();
    let canceller = tokio::spawn(async move {
        loop {
            let running: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'hunt' AND status = 'running'",
            )
            .bind(scan)
            .fetch_one(&pool)
            .await
            .unwrap();
            if running > 0 {
                sqlx::query(CANCEL).bind(scan).execute(&pool).await.unwrap();
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    canceller.await.unwrap();
    assert_eq!(scan_status(&db, scan).await.0, "cancelled");
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(open, 0, "no task stays open after a cancellation");
    let unexplained: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1 \
           AND classes_done <> classes_planned AND reason IS NULL",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(unexplained, 0);
    let reserved: i64 = sqlx::query_scalar("SELECT cost_reserved_micros FROM scans WHERE id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(reserved, 0);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_budget_stop_ends_partial_with_exact_coverage() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    // Room for mapping, planner, the first pass and very few hunts (15,000 micros a call).
    let scan = start_scan(&db, project, Some(80_000)).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;

    let (status, _, _) = scan_status(&db, scan).await;
    let reasons: Vec<String> =
        sqlx::query_scalar("SELECT partial_reasons FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(status, "partial", "phases {:?}", phases(&db, scan).await);
    assert!(
        reasons.iter().any(|r| r == "budget_exhausted"),
        "{reasons:?}"
    );

    // Exact coverage (D1): every gap has a reason, and the gaps are exactly the units whose
    // planned classes were not all hunted.
    let rows: Vec<(String, i16, i16, Option<String>)> = sqlx::query_as(
        "SELECT unit_ref, classes_planned, classes_done, reason FROM scan_unit_coverage WHERE scan_id = $1",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert!(!rows.is_empty());
    let gaps: Vec<_> = rows.iter().filter(|r| r.1 != r.2).collect();
    assert!(!gaps.is_empty(), "a budget stop leaves units not scanned");
    for g in &gaps {
        assert_eq!(g.3.as_deref(), Some("budget"), "{g:?}");
    }
    for r in rows.iter().filter(|r| r.1 == r.2) {
        assert_eq!(r.3, None, "{r:?}");
    }
    let skipped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'hunt' AND status = 'skipped_budget'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(skipped > 0);
    let (spent, reserved, ceiling): (i64, i64, i64) = sqlx::query_as(
        "SELECT cost_spent_micros, cost_reserved_micros, cost_ceiling_micros FROM scans WHERE id = $1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(spent <= ceiling, "spent {spent} over the ceiling {ceiling}");
    assert_eq!(reserved, 0);
    assert!(cleanup_ended(&db, scan).await);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crashed_replica_is_taken_over_after_its_lease_expires() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    let a = harness(&db, &fixture, models.clone(), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    // Replica A runs until it claims `scan.mapping`, starts the phase and dies.
    let job = drive(&db, &a, "replica-a", scan, Some("scan.mapping"), &no_hook)
        .await
        .expect("stopped before mapping");
    {
        let mut c = a.env.pool.acquire().await.unwrap();
        scans::start_phase(&mut c, scan, app_core::domain::ScanPhase::Mapping)
            .await
            .unwrap();
    }
    drop(a);
    // The lease expires; the reaper requeues the job.
    sqlx::query("UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(job.id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(jobs::requeue_expired(&db.worker).await.unwrap(), 1);

    // Replica B has no copy of the source: it fetches the pinned commit and verifies it.
    let b = harness(&db, &fixture, models, Arc::default());
    drive(&db, &b, "replica-b", scan, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "{:?}",
        phases(&db, scan).await
    );
    assert_eq!(b.source.fetches.load(Ordering::SeqCst), 0);
    assert_eq!(b.source.pinned.load(Ordering::SeqCst), 1);
    // The phase ran exactly once to completion and the job is done.
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM jobs WHERE id = $1")
        .bind(job.id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(attempts, 2);
    let mapping_tasks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'mapping'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(mapping_tasks, 1);
    // B destroyed the sandbox A created (the broker knows it by id).
    assert_eq!(b.sandbox.log.lock().unwrap().destroyed.len(), 1);
    let findings: i64 = sqlx::query_scalar("SELECT count(*) FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(findings, 1);
    drop(b);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverify_scan_rechecks_one_finding() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, models, script.clone());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    let finding: Uuid = sqlx::query_scalar("SELECT id FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    script.calls.lock().unwrap().clear();

    let s = settings(&db, project).await;
    let new = NewScan::reverify(project, finding, None, None, &s);
    let rv = {
        let mut c = db.pool.acquire().await.unwrap();
        scans::create(&mut c, &new).await.unwrap().id
    };
    drive(&db, &h, "w1", rv, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, rv).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "{:?}",
        phases(&db, rv).await
    );
    let ph = phases(&db, rv).await;
    for p in [
        "prepare",
        "analysers",
        "mapping",
        "plan",
        "isotest",
        "report",
    ] {
        assert_eq!(
            ph.get(p).map(String::as_str),
            Some("skipped"),
            "{p}: {ph:?}"
        );
    }
    let calls = script.calls.lock().unwrap().clone();
    assert_eq!(calls, vec!["critic".to_owned()], "only the Critic runs");
    let last: Option<Uuid> =
        sqlx::query_scalar("SELECT last_verified_scan_id FROM findings WHERE id = $1")
            .bind(finding)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(last, Some(rv));
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anonymous_repository_that_turned_private_fails_at_scan_start() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    *h.visibility.0.lock().unwrap() = RepoVisibility::PrivateOrMissing;
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!(status, "failed");
    assert_eq!(error.as_deref(), Some("repository_not_public"));
    assert_eq!(
        h.source.fetches.load(Ordering::SeqCst),
        0,
        "nothing is cloned"
    );
    assert!(h.sandbox.log.lock().unwrap().created.is_empty());
    let vis: String = sqlx::query_scalar("SELECT repo_visibility FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(vis, "private_or_missing");
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduler_starts_due_scans_and_skips_busy_projects() {
    let db = db_or_skip!();
    seed_models(&db).await;
    let project = seed_project(&db, "app", "public").await;
    let other = seed_project(&db, "other", "unknown").await;
    let now = time::OffsetDateTime::now_utc();
    for p in [project, other] {
        sqlx::query(
            "INSERT INTO scan_schedules (project_id, cron, time_zone, next_run_at) \
             VALUES ($1, '0 3 * * *', 'Europe/Prague', $2)",
        )
        .bind(p)
        .bind(now - time::Duration::minutes(1))
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let r = worker::scheduler::tick(&db.worker, now).await.unwrap();
    assert_eq!(r.started.len(), 1, "the ready project starts");
    assert_eq!(
        r.skipped, 1,
        "the project without a verified public repository is skipped"
    );
    let (trigger, schedule): (String, Option<Uuid>) =
        sqlx::query_as("SELECT trigger, schedule_id FROM scans WHERE id = $1")
            .bind(r.started[0])
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(trigger, "schedule");
    assert!(schedule.is_some());
    let job: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = 'scan.source'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(job, 1);
    let next: Vec<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT next_run_at FROM scan_schedules ORDER BY project_id")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert!(next.iter().all(|n| *n > now), "next runs advance: {next:?}");
    // Not due any more: a second tick does nothing.
    let r2 = worker::scheduler::tick(&db.worker, now).await.unwrap();
    assert_eq!(r2, worker::scheduler::TickReport::default());

    // Due again while the scheduled scan is still active: skipped and audited.
    sqlx::query("UPDATE scan_schedules SET next_run_at = $2 WHERE project_id = $1")
        .bind(project)
        .bind(now - time::Duration::minutes(1))
        .execute(&db.pool)
        .await
        .unwrap();
    let r3 = worker::scheduler::tick(&db.worker, now).await.unwrap();
    assert_eq!((r3.started.len(), r3.skipped), (0, 1));
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'scan.schedule_skipped'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(audited, 2);

    // Daily maintenance is enqueued once per day.
    worker::scheduler::enqueue_daily(&db.worker, now)
        .await
        .unwrap();
    worker::scheduler::enqueue_daily(&db.worker, now)
        .await
        .unwrap();
    let maint: i64 =
        sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind LIKE 'maintenance.%'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(maint, 3, "trivy, osv-scanner and prune");
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wall_clock_limit_ends_the_hunt_partial() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    *script.hunt_delay.lock().unwrap() = Duration::from_millis(1500);
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script);
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan_with(&db, project, |s| s.wall_clock_limit_secs = 2).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    let (status, _, _) = scan_status(&db, scan).await;
    let reasons: Vec<String> =
        sqlx::query_scalar("SELECT partial_reasons FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(status, "partial", "{:?}", phases(&db, scan).await);
    assert!(reasons.iter().any(|r| r == "time_limit"), "{reasons:?}");
    let reasons: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT DISTINCT reason FROM scan_unit_coverage WHERE scan_id = $1 AND classes_done <> classes_planned",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(reasons, vec![Some("time_limit".to_owned())]);
    let skipped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND status = 'skipped_time'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(skipped > 0);
    assert!(cleanup_ended(&db, scan).await);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_preparation_does_not_stop_the_scan() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    std::fs::write(
        fixture.dir.join("package-lock.json"),
        "{\"lockfileVersion\": 3}\n",
    )
    .unwrap();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    h.sandbox.failing.lock().unwrap().push("prepare_node");
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan_with(&db, project, |s| {
        s.isolated_tests = true;
        s.install_mode = app_core::domain::CommandMode::Auto;
    })
    .await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "{:?}",
        phases(&db, scan).await
    );
    let ph = phases(&db, scan).await;
    assert_eq!(
        ph.get("prepare").map(String::as_str),
        Some("failed"),
        "{ph:?}"
    );
    // Without a prepared tree no isolated test runs.
    assert_eq!(
        ph.get("isotest").map(String::as_str),
        Some("skipped"),
        "{ph:?}"
    );
    assert!(
        h.sandbox
            .log
            .lock()
            .unwrap()
            .steps
            .iter()
            .any(|s| s == "prepare_node")
    );
    let findings: i64 = sqlx::query_scalar("SELECT count(*) FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(findings, 1);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dispatcher_reconciles_a_task_whose_job_failed_for_good() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;
    let killed = AtomicUsize::new(0);
    let hook = |kind: &str| {
        (kind == "scan.task" && killed.fetch_add(1, Ordering::SeqCst) == 0).then_some(Hook::FailJob)
    };
    drive(&db, &h, "w1", scan, None, &hook).await;
    let (status, _, _) = scan_status(&db, scan).await;
    let reasons: Vec<String> =
        sqlx::query_scalar("SELECT partial_reasons FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(status, "partial");
    assert_eq!(reasons, vec!["tasks_failed".to_owned()]);
    let failed: Vec<(String, Option<String>, i64)> = sqlx::query_as(
        "SELECT task_key, error, reserved_micros FROM scan_tasks WHERE scan_id = $1 AND status = 'failed'",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0].1.as_deref(), Some("task job failed"));
    assert_eq!(failed[0].2, 0, "the reservation is released");
    let unexplained: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1 \
           AND classes_done <> classes_planned AND reason IS DISTINCT FROM 'task_failed'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(unexplained, 0);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_role_can_create_a_scan_and_the_worker_creates_its_phases() {
    let db = db_or_skip!();
    let project = seed_project(&db, "app", "public").await;
    let s = settings(&db, project).await;
    let new = NewScan::full(project, ScanTrigger::Manual, None, None, None, &s);
    let mut c = db.pool.acquire().await.unwrap().detach();
    c.execute("SET ROLE scanner_app").await.unwrap();
    let scan = scans::create(&mut c, &new)
        .await
        .expect("scanner_app creates a scan")
        .id;
    drop(c);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_phases WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    let mut w = db.worker.acquire().await.unwrap();
    scans::ensure_phases(&mut w, scan).await.unwrap();
    scans::ensure_phases(&mut w, scan).await.unwrap();
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_phases WHERE scan_id = $1 AND status = 'pending'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(n, 12);
    drop(w);
    db.drop_db().await;
}

// ---------------------------------------------------------------------------------------------
// Quick scan (ADR 0040) and the LLM circuit breaker

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quick_scan_verifies_analyser_hits_without_mapping_or_hunters() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_quick_scan(&db, project).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, error, phase) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "phases: {:?}",
        phases(&db, scan).await
    );
    assert_eq!(phase, "done");
    let ph = phases(&db, scan).await;
    for p in [
        "source",
        "sandbox",
        "index",
        "analysers",
        "plan",
        "hunt",
        "report",
        "finalise",
        "cleanup",
    ] {
        assert_eq!(ph.get(p).map(String::as_str), Some("done"), "{p}: {ph:?}");
    }
    for p in ["prepare", "mapping", "isotest"] {
        assert_eq!(
            ph.get(p).map(String::as_str),
            Some("skipped"),
            "{p}: {ph:?}"
        );
    }
    // Only the Critic and the Reporter were called: no mapping, Planner, first pass or Hunter.
    let calls = script.calls.lock().unwrap().clone();
    assert!(!calls.is_empty());
    assert!(
        calls.iter().all(|c| c == "critic" || c == "report"),
        "{calls:?}"
    );
    // No install step ran; gosec was skipped (no go.mod), osv-scanner ran.
    {
        let log = h.sandbox.log.lock().unwrap();
        assert!(
            !log.steps.iter().any(|s| s.starts_with("prepare_")),
            "{:?}",
            log.steps
        );
        assert!(
            log.steps.iter().any(|s| s == "osv_scanner"),
            "{:?}",
            log.steps
        );
        assert!(!log.steps.iter().any(|s| s == "gosec"), "{:?}", log.steps);
        assert_eq!(log.destroyed, log.created);
    }
    let runs: HashMap<String, String> =
        sqlx::query_as("SELECT tool, status FROM analyser_runs WHERE scan_id = $1")
            .bind(scan)
            .fetch_all(&db.pool)
            .await
            .unwrap()
            .into_iter()
            .collect();
    assert_eq!(runs.get("gosec").map(String::as_str), Some("skipped"));
    assert_eq!(runs.get("osv_scanner").map(String::as_str), Some("done"));

    // One candidate per identity: the semgrep SQL injection, the gitleaks secret and the
    // vulnerable package; each verified into a finding that records its analyser rule.
    let findings: Vec<(String, String, Option<String>, Vec<String>)> = sqlx::query_as(
        "SELECT cwe_class, agent_class, symbol, analyser_rules FROM findings \
         WHERE project_id = $1 ORDER BY cwe_class",
    )
    .bind(project)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    let classes: Vec<&str> = findings.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(
        classes,
        vec!["hardcoded_secret", "sql_injection", "vulnerable_dependency"],
        "{findings:?}"
    );
    let dep = &findings[2];
    assert_eq!(dep.1, "dependencies");
    assert_eq!(dep.2.as_deref(), Some("pkg:lodash"));
    assert_eq!(dep.3, vec!["osv_scanner:GHSA-p6mc-m468-83gw".to_owned()]);
    assert_eq!(
        findings[1].3,
        vec!["semgrep:css.js.sql-injection-template".to_owned()]
    );
    let cand: Vec<(String, Option<Uuid>)> =
        sqlx::query_as("SELECT status, task_id FROM candidates WHERE scan_id = $1")
            .bind(scan)
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(cand.len(), 3, "{cand:?}");
    assert!(cand.iter().all(|(s, t)| s == "verified" && t.is_none()));
    // No coverage rows: a quick scan plans no unit x class work.
    let cov: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(cov, 0);

    // The summary says what was and was not looked for.
    let (kind, summary): (String, serde_json::Value) =
        sqlx::query_as("SELECT kind, summary FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(kind, "quick");
    let q = &summary["quick"];
    assert_eq!(q["candidates"], 3, "{summary}");
    assert_eq!(q["tools"]["gosec"], "skipped");
    assert_eq!(q["not_looked_for"], json!(["authz", "business_logic"]));
    let statement = q["statement"].as_str().unwrap();
    assert!(statement.contains("not looked for"), "{statement}");
    assert!(statement.contains("gosec"), "{statement}");
    assert_eq!(summary["new"], 3);

    // Masking holds in a quick scan too.
    let leaks = tables_containing(&db, SECRET).await;
    assert!(leaks.is_empty(), "the secret was stored in {leaks:?}");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// D6 for quick scans: a finding the scan's analysers do not cover (no analyser rule of a tool
/// that completed in this scan) is never re-examined, closed or even marked seen, however the
/// Critic would judge it; the same finding covered by a completed tool is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quick_scan_never_closes_a_finding_its_analysers_do_not_cover() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    // A full scan creates the finding (the Hunters' SQL injection).
    let full = start_scan(&db, project, None).await;
    drive(&db, &h, "w1", full, None, &no_hook).await;
    let finding: Uuid = sqlx::query_scalar("SELECT id FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    // Make it a finding the analysers never reported (another identity, so no hit merges into
    // it) whose code changed since its verdict, and let every re-examination say "fixed".
    script.reexamine_fixed.store(true, Ordering::SeqCst);
    let prepare = |rules: &'static [&'static str]| {
        let pool = db.pool.clone();
        async move {
            sqlx::query(
                "UPDATE findings SET analyser_rules = $2, fingerprint = md5(random()::text), \
                   code_context_fingerprint = repeat('0', 64) WHERE id = $1",
            )
            .bind(finding)
            .bind(rules.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let state = |scan: Uuid| {
        let pool = db.pool.clone();
        async move {
            let (st, seen): (String, Option<Uuid>) =
                sqlx::query_as("SELECT state, last_seen_scan_id FROM findings WHERE id = $1")
                    .bind(finding)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let tasks: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND task_key LIKE '%' || $2",
            )
            .bind(scan)
            .bind(finding.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
            (st, seen == Some(scan), tasks)
        }
    };

    // 1. Found by Hunters only (no analyser rule): untouched.
    prepare(&[]).await;
    let q1 = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", q1, None, &no_hook).await;
    assert_eq!(scan_status(&db, q1).await.0, "completed");
    assert_eq!(state(q1).await, ("new".to_owned(), false, 0));

    // 2. Reported only by a tool that did not complete here (gosec: no go.mod): untouched.
    prepare(&["gosec:G201"]).await;
    let q2 = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", q2, None, &no_hook).await;
    assert_eq!(scan_status(&db, q2).await.0, "completed");
    assert_eq!(state(q2).await, ("new".to_owned(), false, 0));
    let fixed_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'finding.fixed' AND target_id = $1::text",
    )
    .bind(finding)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(fixed_events, 0);

    // 3. The control: covered by semgrep, which completed, the same verdict closes it.
    prepare(&["semgrep:css.js.sql-injection-template"]).await;
    let q3 = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", q3, None, &no_hook).await;
    assert_eq!(scan_status(&db, q3).await.0, "completed");
    let (st, _, tasks) = state(q3).await;
    assert_eq!((st.as_str(), tasks), ("fixed", 1));

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_llm_connector_opens_the_circuit_and_ends_the_scan_partial() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::unreachable());
    let connector = models.model.connector_id;
    let calls = models.calls.clone();
    let h = harness(&db, &fixture, models, Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, partial, snapshot): (String, Vec<String>, serde_json::Value) =
        sqlx::query_as("SELECT status, partial_reasons, config_snapshot FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(status, "partial", "{:?}", phases(&db, scan).await);
    assert!(
        partial.contains(&"llm_unreachable".to_owned()),
        "{partial:?}"
    );
    assert_eq!(snapshot["llm_unreachable"], json!([connector.to_string()]));
    // The connector stopped being called once its circuit opened (5 consecutive connection
    // failures, plus at most the calls already in flight on parallel tasks).
    let tasks: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_tasks WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let n = calls.load(Ordering::SeqCst);
    assert!(
        (5..=5 + 4).contains(&n),
        "{n} connection attempts for {tasks} tasks"
    );
    assert!(tasks > n as i64, "{tasks} tasks, {n} calls");
    // Each failed call was recorded; nothing stays reserved.
    let reserved: i64 = sqlx::query_scalar("SELECT cost_reserved_micros FROM scans WHERE id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(reserved, 0);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

// ---------------------------------------------------------------------------------------------
// Tools-only scans (§ 6.9, ADR 0042, ADR 0043)

type FindingState6 = (
    String,
    String,
    String,
    String,
    bool,
    Option<Uuid>,
    Option<serde_json::Value>,
);

/// Per class: state, outcome, level, severity_source, counted, last_seen_scan_id, estimate.
async fn findings_by_class(db: &TempDb, project: Uuid) -> HashMap<String, FindingState6> {
    #[derive(sqlx::FromRow)]
    struct Row {
        cwe_class: String,
        state: String,
        outcome: String,
        level: String,
        severity_source: String,
        counted: bool,
        last_seen_scan_id: Option<Uuid>,
        severity_estimate: Option<serde_json::Value>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT cwe_class, state, outcome, level, severity_source, counted, last_seen_scan_id, \
           severity_estimate FROM findings WHERE project_id = $1",
    )
    .bind(project)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|r| {
            (
                r.cwe_class,
                (
                    r.state,
                    r.outcome,
                    r.level,
                    r.severity_source,
                    r.counted,
                    r.last_seen_scan_id,
                    r.severity_estimate,
                ),
            )
        })
        .collect()
}

/// A tools-only scan runs without any model (nothing configured in the database, the provider
/// never asked), skips every model phase, stores the analysers' hits as unverified findings
/// with the tool's severity estimate and counts only the leaked secret and the vulnerable
/// dependency among the regular findings. A second run only marks them seen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tools_only_scan_stores_unverified_findings_without_any_model() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let models = Arc::new(FakeModels::new());
    let h = harness(&db, &fixture, models.clone(), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let connectors: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_connectors")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(connectors, 0, "no LLM provider is configured");
    let scan = start_tools_only_scan(&db, project).await;
    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "phases: {:?}",
        phases(&db, scan).await
    );
    let ph = phases(&db, scan).await;
    for p in [
        "source",
        "sandbox",
        "index",
        "analysers",
        "plan",
        "finalise",
        "cleanup",
    ] {
        assert_eq!(ph.get(p).map(String::as_str), Some("done"), "{p}: {ph:?}");
    }
    for p in ["prepare", "mapping", "hunt", "isotest", "report"] {
        assert_eq!(
            ph.get(p).map(String::as_str),
            Some("skipped"),
            "{p}: {ph:?}"
        );
    }
    // No model of any kind: no agent, no chat call, not even a model resolution.
    assert!(script.calls.lock().unwrap().is_empty());
    assert_eq!(models.calls.load(Ordering::SeqCst), 0);
    assert_eq!(models.resolutions.load(Ordering::SeqCst), 0);
    let (tokens, cost, snapshot): (i64, i64, serde_json::Value) = sqlx::query_as(
        "SELECT COALESCE(sum(input_tokens + output_tokens), 0)::bigint, \
           (SELECT cost_spent_micros FROM scans WHERE id = $1), \
           (SELECT config_snapshot FROM scans WHERE id = $1) \
         FROM llm_calls WHERE scan_id = $1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!((tokens, cost), (0, 0));
    assert!(
        snapshot.get("models").is_none_or(|m| m.is_null()),
        "{snapshot}"
    );
    let tasks: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_tasks WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(tasks, 0);
    let cand: i64 = sqlx::query_scalar("SELECT count(*) FROM candidates WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(cand, 0, "no candidate is registered for a Critic");

    let f = findings_by_class(&db, project).await;
    let mut classes: Vec<&str> = f.keys().map(String::as_str).collect();
    classes.sort();
    assert_eq!(
        classes,
        vec!["hardcoded_secret", "sql_injection", "vulnerable_dependency"]
    );
    for (class, (state, outcome, level, source, counted, seen, estimate)) in &f {
        assert_eq!(
            (state.as_str(), outcome.as_str(), level.as_str()),
            ("new", "unverified", "code_only"),
            "{class}"
        );
        assert_eq!(source, "tool", "{class}");
        assert_eq!(*seen, Some(scan));
        let est = estimate.as_ref().expect("a tool estimate");
        assert!(
            est["tool"].is_string() && est["rule_id"].is_string(),
            "{est}"
        );
        assert_eq!(
            *counted,
            class != "sql_injection",
            "{class}: only secrets and dependencies count"
        );
    }
    // The secret's estimate is the gitleaks default; the title and description come from the
    // tool rule (no Reporter) and are masked.
    let (sev, title, description): (String, String, Option<String>) = sqlx::query_as(
        "SELECT severity, title, description FROM findings \
         WHERE project_id = $1 AND cwe_class = 'hardcoded_secret'",
    )
    .bind(project)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(sev, "high");
    assert!(!title.is_empty());
    assert!(
        description
            .as_deref()
            .is_some_and(|d| d.contains("not verified by a model")),
        "{description:?}"
    );
    let leaks = tables_containing(&db, SECRET).await;
    assert!(leaks.is_empty(), "the secret was stored in {leaks:?}");

    let summary: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let t = &summary["tools_only"];
    assert_eq!(t["unverified_created"], 3, "{summary}");
    assert_eq!(t["counted_created"], 2, "{summary}");
    assert!(
        t["statement"]
            .as_str()
            .unwrap()
            .contains("without any model verification")
    );
    assert_eq!(summary["new"], 2, "only counted findings are new findings");
    assert_eq!(summary["unverified_new"], 3, "{summary}");
    let created: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'finding.created' \
           AND summary->>'outcome' = 'unverified'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(created, 3);

    // A second run creates nothing: the same hits only mark the findings seen.
    let again = start_tools_only_scan(&db, project).await;
    assert!(drive(&db, &h, "w1", again, None, &no_hook).await.is_none());
    assert_eq!(scan_status(&db, again).await.0, "completed");
    let f2 = findings_by_class(&db, project).await;
    assert_eq!(f2.len(), 3);
    assert!(
        f2.values()
            .all(|v| v.5 == Some(again) && v.1 == "unverified")
    );
    let summary: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(again)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(summary["tools_only"]["seen_existing"], 3, "{summary}");
    assert_eq!(summary["tools_only"]["unverified_created"], 0);
    assert!(script.calls.lock().unwrap().is_empty());

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// D6 for tools-only scans: a verified finding the tools report again is only marked seen (never
/// downgraded to unverified), a fixed one is not reopened, and a finding the tools do not
/// report is left untouched (not closed, not even marked seen).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tools_only_scan_never_closes_reopens_or_downgrades() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    // A quick scan verifies the three analyser identities (Critic: exploitable).
    let quick = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", quick, None, &no_hook).await;
    assert_eq!(scan_status(&db, quick).await.0, "completed");
    let before = findings_by_class(&db, project).await;
    assert_eq!(before.len(), 3);
    assert!(
        before
            .values()
            .all(|v| v.1 == "exploitable" && v.3 == "rule")
    );
    let snapshot = |class: &'static str| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_as::<_, (String, String, String, String, i64)>(
                "SELECT state, outcome, severity, level, \
                   (SELECT count(*) FROM finding_events e WHERE e.finding_id = f.id \
                      AND e.kind <> 'seen') FROM findings f \
                 WHERE project_id = $1 AND cwe_class = $2",
            )
            .bind(project)
            .bind(class)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let sqli_before = snapshot("sql_injection").await;
    // The secret was fixed meanwhile (by the rules: a Critic verdict), the dependency finding
    // becomes one no tool reports any more (another identity).
    sqlx::query(
        "UPDATE findings SET state = 'fixed' WHERE project_id = $1 AND cwe_class = 'hardcoded_secret'",
    )
    .bind(project)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE findings SET fingerprint = md5(random()::text) \
         WHERE project_id = $1 AND cwe_class = 'vulnerable_dependency'",
    )
    .bind(project)
    .execute(&db.pool)
    .await
    .unwrap();
    let calls_before = script.calls.lock().unwrap().len();

    let tools = start_tools_only_scan(&db, project).await;
    drive(&db, &h, "w1", tools, None, &no_hook).await;
    assert_eq!(scan_status(&db, tools).await.0, "completed");
    assert_eq!(
        script.calls.lock().unwrap().len(),
        calls_before,
        "no model call"
    );
    let after = findings_by_class(&db, project).await;

    // The verified SQL injection: seen, otherwise unchanged (no downgrade).
    let sqli = &after["sql_injection"];
    assert_eq!(sqli.5, Some(tools));
    assert_eq!((sqli.1.as_str(), sqli.3.as_str()), ("exploitable", "rule"));
    let sqli_after = snapshot("sql_injection").await;
    assert_eq!(sqli_after, sqli_before, "only marked seen");
    // The fixed secret: not reopened, not even seen.
    let secret = &after["hardcoded_secret"];
    assert_eq!(secret.0, "fixed");
    assert_ne!(secret.5, Some(tools));
    let regressions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('finding.regression', 'finding.fixed')",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(regressions, 0);
    // The finding no tool reports: untouched (no close, not seen). The tools' dependency hit is
    // a new identity now; the Critic's verdict for that identity and code is cached (the quick
    // scan), so it is stored with that verdict, without a model call.
    let deps: Vec<(String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT state, outcome, last_seen_scan_id FROM findings \
         WHERE project_id = $1 AND cwe_class = 'vulnerable_dependency' ORDER BY number",
    )
    .bind(project)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(deps.len(), 2, "{deps:?}");
    assert_eq!(
        (deps[0].0.as_str(), deps[0].1.as_str()),
        ("new", "exploitable")
    );
    assert_eq!(deps[0].2, Some(quick));
    assert_eq!(
        (deps[1].0.as_str(), deps[1].1.as_str(), deps[1].2),
        ("new", "exploitable", Some(tools))
    );
    let summary: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(tools)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let t = &summary["tools_only"];
    assert_eq!(
        (
            &t["seen_existing"],
            &t["fixed_not_reopened"],
            &t["reused_verdicts"]
        ),
        (&json!(1), &json!(1), &json!(1)),
        "{summary}"
    );

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// A later quick scan picks unverified findings up for the Critic: confirmed ones become
/// regular findings (severity by the rule, counted), refuted ones are dismissed as false
/// positives by the scanner; a tools-only scan never reopens a dismissed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quick_scan_verifies_or_dismisses_unverified_findings() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());

    // 1. Confirmed.
    let project = seed_project(&db, "app", "public").await;
    let tools = start_tools_only_scan(&db, project).await;
    drive(&db, &h, "w1", tools, None, &no_hook).await;
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(ids.len(), 3);
    let quick = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", quick, None, &no_hook).await;
    assert_eq!(scan_status(&db, quick).await.0, "completed");
    let f = findings_by_class(&db, project).await;
    assert_eq!(f.len(), 3, "verified in place, no duplicates: {f:?}");
    for (class, v) in &f {
        assert_eq!(
            (v.0.as_str(), v.1.as_str(), v.3.as_str(), v.4),
            ("new", "exploitable", "rule", true),
            "{class}"
        );
        assert_eq!(v.5, Some(quick));
    }
    let after: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_all(&db.pool)
        .await
        .unwrap();
    let mut a = after.clone();
    a.sort();
    let mut b = ids.clone();
    b.sort();
    assert_eq!(a, b, "the same findings");

    // 2. Refuted.
    let other = seed_project(&db, "other", "public").await;
    let tools2 = start_tools_only_scan(&db, other).await;
    drive(&db, &h, "w1", tools2, None, &no_hook).await;
    script.refute_all.store(true, Ordering::SeqCst);
    let quick2 = start_quick_scan(&db, other).await;
    drive(&db, &h, "w1", quick2, None, &no_hook).await;
    assert_eq!(scan_status(&db, quick2).await.0, "completed");
    let rows: Vec<(String, String, Option<String>, Option<Uuid>)> = sqlx::query_as(
        "SELECT state, outcome, false_positive_reason, state_changed_by FROM findings \
         WHERE project_id = $1",
    )
    .bind(other)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 3);
    for (state, _, reason, by) in &rows {
        assert_eq!(state, "false_positive", "{rows:?}");
        assert!(
            reason
                .as_deref()
                .is_some_and(|r| r.contains("Refuted by the Critic")),
            "{reason:?}"
        );
        assert!(by.is_none(), "dismissed by the scanner, not a user");
    }
    let dismissed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'finding.dismissed'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(dismissed, 3);
    let summary: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(quick2)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(summary["unverified_dismissed"], 3, "{summary}");

    // A tools-only scan reporting them again: seen, still dismissed.
    script.refute_all.store(false, Ordering::SeqCst);
    let tools3 = start_tools_only_scan(&db, other).await;
    drive(&db, &h, "w1", tools3, None, &no_hook).await;
    let states: Vec<String> =
        sqlx::query_scalar("SELECT state FROM findings WHERE project_id = $1")
            .bind(other)
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(states.len(), 3);
    assert!(states.iter().all(|s| s == "false_positive"), "{states:?}");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// A schedule of a scan type whose models are not configured is skipped and audited with the
/// typed reason `scans.start` refuses with; a tools-only schedule needs no model and starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn schedules_of_a_scan_type_without_models_are_skipped() {
    let db = db_or_skip!();
    let full = seed_project(&db, "full", "public").await;
    let tools = seed_project(&db, "tools", "public").await;
    let now = time::OffsetDateTime::now_utc();
    for (p, kind) in [(full, "full"), (tools, "tools_only")] {
        sqlx::query(
            "INSERT INTO scan_schedules (project_id, cron, time_zone, next_run_at, kind) \
             VALUES ($1, '0 3 * * *', 'UTC', $2, $3)",
        )
        .bind(p)
        .bind(now - time::Duration::minutes(1))
        .bind(kind)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let r = worker::scheduler::tick(&db.worker, now).await.unwrap();
    assert_eq!((r.started.len(), r.skipped), (1, 1));
    let kind: String = sqlx::query_scalar("SELECT kind FROM scans WHERE id = $1")
        .bind(r.started[0])
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(kind, "tools_only");
    let skipped: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT summary FROM audit_log WHERE action = 'scan.schedule_skipped'")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["reason"], "no_connector");
    assert_eq!(skipped[0]["kind"], "full");

    // A connector without a usable critic model: still skipped, now for the group.
    seed_models(&db).await;
    sqlx::query("UPDATE llm_models SET price_input = NULL")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE scan_schedules SET next_run_at = $2 WHERE project_id = $1")
        .bind(full)
        .bind(now - time::Duration::minutes(1))
        .execute(&db.pool)
        .await
        .unwrap();
    let r = worker::scheduler::tick(&db.worker, now).await.unwrap();
    assert_eq!((r.started.len(), r.skipped), (0, 1));
    let reason: String = sqlx::query_scalar(
        "SELECT summary->>'reason' FROM audit_log WHERE action = 'scan.schedule_skipped' \
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(reason, "no_usable_models");
    db.drop_db().await;
}

/// A full scan re-examines open unverified findings (never reuses a verdict into them): the
/// Critic's confirmation verifies them in place, its refutation dismisses them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_scan_reexamines_unverified_findings() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let tools = start_tools_only_scan(&db, project).await;
    drive(&db, &h, "w1", tools, None, &no_hook).await;
    let unverified: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM findings WHERE project_id = $1 AND outcome = 'unverified'",
    )
    .bind(project)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(unverified.len(), 3);
    let full = start_scan(&db, project, None).await;
    drive(&db, &h, "w1", full, None, &no_hook).await;
    assert_eq!(scan_status(&db, full).await.0, "completed");
    let rows: Vec<(String, String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT state, outcome, severity_source, last_verified_scan_id FROM findings \
         WHERE id = ANY($1)",
    )
    .bind(&unverified)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    for r in &rows {
        assert_eq!(
            (r.0.as_str(), r.1.as_str(), r.2.as_str(), r.3),
            ("new", "exploitable", "rule", Some(full)),
            "{rows:?}"
        );
    }
    let reexamined: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'reexamine'",
    )
    .bind(full)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(reexamined >= 3, "{reexamined}");

    // Refuted in another project: dismissed by the scanner.
    let other = seed_project(&db, "other", "public").await;
    let tools2 = start_tools_only_scan(&db, other).await;
    drive(&db, &h, "w1", tools2, None, &no_hook).await;
    script.refute_all.store(true, Ordering::SeqCst);
    let full2 = start_scan(&db, other, None).await;
    drive(&db, &h, "w1", full2, None, &no_hook).await;
    assert_eq!(scan_status(&db, full2).await.0, "completed");
    let states: Vec<String> = sqlx::query_scalar(
        "SELECT state FROM findings WHERE project_id = $1 AND outcome = 'unverified'",
    )
    .bind(other)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(states.len(), 3);
    assert!(states.iter().all(|s| s == "false_positive"), "{states:?}");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}
