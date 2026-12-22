//! `scan-broker` (`docs/design/stage2.md` § 7.2): the HTTP API on `sandbox_ctl`, the step
//! runner and the sweeper. It is the only component with Docker access; every container comes
//! from [`crate::templates`].
//!
//! State is in memory. A broker restart forgets every sandbox and, at start, removes everything
//! this deployment left behind (containers, per-scan networks, volumes labelled `css.scan`); the
//! worker recreates a sandbox in an idempotent `scan.sandbox` re-run.

use std::collections::HashMap;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body as AxumBody, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use futures_util::StreamExt as _;
use hyper::Method;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::watch;
use tokio_util::io::{ReaderStream, StreamReader, SyncIoBridge};
use uuid::Uuid;

use crate::client::{Profile, StartedStep, Step, StepStatus};
use crate::docker::{Demux, Docker, DockerError};
use crate::egress::RegistrationRequest;
use crate::http::{self, Endpoint};
use crate::images::ImageRole;
use crate::registry::Masker;
use crate::tarball::{self, ExtraFile, TarLimits};
use crate::templates::{self, Helper, NetworkKind, OutputMode, Settings, StepContext};
use crate::validate;

/// Longest kept stderr tail.
pub const STDERR_TAIL: usize = 8 * 1024;
/// Largest isolated test file.
pub const MAX_TEST_FILE: usize = 64 * 1024;

/// Broker configuration (`docs/design/stage2.md` § 25).
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub listen: SocketAddr,
    pub token: String,
    pub docker_host: String,
    pub settings: Settings,
    /// `EGRESS_CTL_URL` (default `http://css-egress-ctl:3129`).
    pub egress_ctl_url: String,
    pub egress_token: String,
    /// Container name of css-egress, connected to each per-scan network.
    pub egress_container: String,
    /// Host and port the sandboxes use for the proxy (the network alias).
    pub egress_proxy: String,
    pub max_volume_bytes: u64,
    pub tar_limits: TarLimits,
    /// Bundled semgrep rules (`SANDBOX_SEMGREP_RULES_DIR`, default `/etc/css/semgrep-rules`).
    pub rules_dir: Option<PathBuf>,
    pub sweep_after: Duration,
    pub sweep_every: Duration,
}

/// The `{error, message}` body of every refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
    pub message: String,
}

#[derive(Debug)]
pub struct Failure {
    status: StatusCode,
    code: &'static str,
    message: String,
}

/// The two database volumes the broker initialises at start-up.
#[derive(Debug, Clone, Copy)]
enum DbVolume {
    Trivy,
    Osv,
}

impl Failure {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
    fn not_found() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "sandbox or step not found",
        )
    }
}

impl From<DockerError> for Failure {
    fn from(e: DockerError) -> Self {
        tracing::error!(error = %e, "docker call failed");
        Failure::new(StatusCode::BAD_GATEWAY, "docker", e.to_string())
    }
}

impl From<validate::Invalid> for Failure {
    fn from(e: validate::Invalid) -> Self {
        Failure::new(StatusCode::BAD_REQUEST, "invalid", e.to_string())
    }
}

impl From<templates::TemplateError> for Failure {
    fn from(e: templates::TemplateError) -> Self {
        let status = match e {
            templates::TemplateError::ImageUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        tracing::error!(error = %e, "template refused");
        Failure::new(status, "template", e.to_string())
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiError {
                error: self.code.into(),
                message: self.message,
            }),
        )
            .into_response()
    }
}

type R<T> = Result<T, Failure>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Done {
    exit_code: Option<i64>,
    oom_killed: bool,
    timed_out: bool,
    stderr_tail: String,
    duration_ms: u64,
}

#[derive(Debug)]
struct StepRun {
    name: &'static str,
    container: String,
    output: OutputMode,
    cap: u64,
    writes_volume: bool,
    started: Instant,
    done: watch::Sender<Option<Done>>,
    truncated: AtomicBool,
    buffered: Mutex<Vec<u8>>,
}

#[derive(Debug, Default)]
struct SandboxInner {
    source_uploaded: bool,
    network_users: usize,
}

#[derive(Debug)]
struct Sandbox {
    scan_id: Uuid,
    inner: tokio::sync::Mutex<SandboxInner>,
    steps: Mutex<HashMap<String, Arc<StepRun>>>,
    /// Every registry token any step of this sandbox received: masked in every output.
    tokens: Mutex<Vec<String>>,
}

impl Sandbox {
    fn masker(&self) -> Masker {
        Masker::new(&self.tokens.lock().expect("lock"))
    }
    fn running_writers(&self) -> bool {
        self.steps
            .lock()
            .expect("lock")
            .values()
            .any(|s| s.writes_volume && s.done.borrow().is_none())
    }
}

/// The control client of css-egress.
#[derive(Debug, Clone)]
struct EgressCtl {
    ep: Endpoint,
    token: String,
}

impl EgressCtl {
    async fn register(&self, id: &str, req: &RegistrationRequest) -> R<()> {
        let auth = format!("Bearer {}", self.token);
        let resp = self
            .ep
            .send(
                Method::PUT,
                &format!("/v1/sandboxes/{id}"),
                &[
                    ("authorization", &auth),
                    ("content-type", "application/json"),
                ],
                http::json(req),
                Some(Duration::from_secs(10)),
            )
            .await
            .map_err(|e| Failure::new(StatusCode::BAD_GATEWAY, "egress", e.to_string()))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            let (s, m) = http::error_text(resp).await;
            Err(Failure::new(
                StatusCode::BAD_GATEWAY,
                "egress",
                format!("{s}: {m}"),
            ))
        }
    }

    async fn revoke(&self, id: &str) {
        let auth = format!("Bearer {}", self.token);
        if let Err(e) = self
            .ep
            .send(
                Method::DELETE,
                &format!("/v1/sandboxes/{id}"),
                &[("authorization", &auth)],
                http::empty(),
                Some(Duration::from_secs(10)),
            )
            .await
        {
            tracing::warn!(registration = id, error = %e, "egress revoke failed (it expires on its own)");
        }
    }

    async fn healthy(&self) -> bool {
        matches!(
            self.ep.send(Method::GET, "/health", &[], http::empty(), Some(Duration::from_secs(5))).await,
            Ok(r) if r.status().is_success()
        )
    }
}

/// The broker.
pub struct Broker {
    cfg: BrokerConfig,
    docker: Docker,
    egress: EgressCtl,
    sandboxes: Mutex<HashMap<String, Arc<Sandbox>>>,
    rules: Vec<ExtraFile>,
    /// The allow-list with the local indexer image resolved (start-up).
    images: std::sync::RwLock<crate::images::Images>,
    /// (deployment label, css-egress container), see [`Broker::discover`].
    discovered: std::sync::RwLock<(String, String)>,
}

fn load_rules(dir: &std::path::Path) -> Vec<ExtraFile> {
    fn walk(base: &std::path::Path, dir: &std::path::Path, out: &mut Vec<ExtraFile>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                walk(base, &p, out);
            } else if ft.is_file()
                && matches!(p.extension().and_then(|x| x.to_str()), Some("yaml" | "yml"))
                && let (Ok(rel), Ok(data)) = (p.strip_prefix(base), std::fs::read(&p))
            {
                out.push(ExtraFile {
                    path: rel.to_string_lossy().into(),
                    data,
                });
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out
}

impl Broker {
    pub fn new(cfg: BrokerConfig) -> anyhow::Result<Arc<Self>> {
        let docker = Docker::new(&cfg.docker_host)?;
        let egress = EgressCtl {
            ep: Endpoint::parse(&cfg.egress_ctl_url)?,
            token: cfg.egress_token.clone(),
        };
        let rules = cfg.rules_dir.as_deref().map(load_rules).unwrap_or_default();
        let images = std::sync::RwLock::new(cfg.settings.images.clone());
        let discovered = std::sync::RwLock::new((
            if cfg.settings.deployment.is_empty() {
                "code-security-scan".to_string()
            } else {
                cfg.settings.deployment.clone()
            },
            if cfg.egress_container.is_empty() {
                "css-egress".to_string()
            } else {
                cfg.egress_container.clone()
            },
        ));
        Ok(Arc::new(Self {
            images,
            discovered,
            cfg,
            docker,
            egress,
            sandboxes: Mutex::new(HashMap::new()),
            rules,
        }))
    }

    /// The `css.deployment` label value (configured, or the broker's compose project).
    fn deployment(&self) -> String {
        self.discovered.read().expect("lock").0.clone()
    }

    /// The css-egress container connected to each per-scan network.
    fn egress_container(&self) -> String {
        self.discovered.read().expect("lock").1.clone()
    }

    /// Fills in what the configuration left empty: the deployment label defaults to the compose
    /// project of the broker's own container, and css-egress is that project's `css-egress`
    /// service container. Without compose labels: `code-security-scan` and `css-egress`.
    async fn discover(&self) {
        let mut deployment = self.cfg.settings.deployment.clone();
        let mut egress = self.cfg.egress_container.clone();
        if deployment.is_empty() || egress.is_empty() {
            let host = match std::env::var("HOSTNAME") {
                Ok(h) => Some(h),
                Err(_) => tokio::fs::read_to_string("/etc/hostname").await.ok(),
            };
            let host = host.map(|h| h.trim().to_string()).filter(|h| {
                !h.is_empty()
                    && h.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
            });
            let project = match host {
                Some(h) => self
                    .docker
                    .container_labels(&h)
                    .await
                    .ok()
                    .and_then(|l| l.get("com.docker.compose.project").cloned()),
                None => None,
            };
            if deployment.is_empty() {
                deployment = project
                    .clone()
                    .unwrap_or_else(|| "code-security-scan".into());
            }
            if egress.is_empty() {
                let found = match &project {
                    Some(p) => self
                        .docker
                        .containers(
                            &[
                                ("com.docker.compose.project", p.as_str()),
                                ("com.docker.compose.service", "css-egress"),
                            ],
                            false,
                        )
                        .await
                        .ok()
                        .and_then(|c| c.into_iter().next().map(|c| c.id)),
                    None => None,
                };
                egress = found.unwrap_or_else(|| "css-egress".into());
            }
        }
        tracing::info!(%deployment, egress_container = %egress, "broker identity");
        *self.discovered.write().expect("lock") = (deployment, egress);
    }

    fn base_labels(&self, scan_id: Option<Uuid>) -> std::collections::BTreeMap<String, String> {
        let mut l = std::collections::BTreeMap::from([(
            "css.deployment".to_string(),
            self.deployment().to_string(),
        )]);
        if let Some(s) = scan_id {
            l.insert("css.scan".into(), s.to_string());
        }
        l
    }

    /// Start-up: wait for Docker, make the images available, resolve the indexer image, remove
    /// what a previous run left, and initialise the trivy and osv-scanner DB volumes.
    pub async fn startup(self: &Arc<Self>) -> anyhow::Result<()> {
        let mut tries = 0;
        while let Err(e) = self.docker.ping().await {
            tries += 1;
            if tries > 60 {
                anyhow::bail!("docker unreachable: {e}");
            }
            tracing::warn!(error = %e, "waiting for docker");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        self.discover().await;
        self.ensure_images().await;
        self.sweep(true).await;
        if let Err(e) = self.init_db_volume(DbVolume::Trivy).await {
            tracing::error!(error = %e.message, "trivy DB volume initialisation failed");
        }
        if let Err(e) = self.init_db_volume(DbVolume::Osv).await {
            tracing::error!(error = %e.message, "osv-scanner DB volume initialisation failed");
        }
        Ok(())
    }

    async fn ensure_images(self: &Arc<Self>) {
        let mut images = self.cfg.settings.images.clone();
        for (role, entry) in self.cfg.settings.images.roles() {
            if entry.local {
                match self.docker.image_id(&entry.reference).await {
                    Ok(Some(id)) => {
                        if let Err(e) = images.resolve_local(role, &id) {
                            tracing::error!(image = %entry.reference, error = %e, "local image");
                        } else {
                            tracing::info!(image = %entry.reference, id = %id, "local image resolved");
                        }
                    }
                    Ok(None) => {
                        tracing::error!(image = %entry.reference, "local image missing; build it (docker compose build)")
                    }
                    Err(e) => {
                        tracing::error!(image = %entry.reference, error = %e, "local image lookup failed")
                    }
                }
                continue;
            }
            match self.docker.image_id(&entry.reference).await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    tracing::info!(image = %entry.reference, "pulling sandbox image");
                    if let Err(e) = self.docker.pull(&entry.reference).await {
                        tracing::error!(image = %entry.reference, error = %e, "pull failed");
                    }
                }
                Err(e) => {
                    tracing::error!(image = %entry.reference, error = %e, "image lookup failed")
                }
            }
        }
        *self.images.write().expect("lock") = images;
    }

    /// The template settings with the images as resolved at start-up.
    fn settings(&self) -> Settings {
        let mut s = self.cfg.settings.clone();
        s.images = self.images.read().expect("lock").clone();
        s.deployment = self.deployment();
        s
    }

    /// Creates a database volume if missing and places its `db` directory, owned by the
    /// sandbox user (the update step writes there, scans read it).
    async fn init_db_volume(&self, which: DbVolume) -> R<()> {
        let s = self.settings();
        let (volume, role, helper, dir, name) = match which {
            DbVolume::Trivy => (
                s.trivy_db_volume.clone(),
                "trivy-db",
                Helper::TrivyLoader,
                templates::TRIVY_DIR,
                "css-trivy-init",
            ),
            DbVolume::Osv => (
                s.osv_db_volume.clone(),
                "osv-db",
                Helper::OsvLoader,
                templates::OSV_DIR,
                "css-osv-init",
            ),
        };
        let mut labels = self.base_labels(None);
        labels.insert("css.role".into(), role.into());
        if !self.docker.volume_exists(&volume).await? {
            self.docker.volume_create(&volume, &labels).await?;
        }
        let ctx = StepContext {
            scan_id: Uuid::nil(),
            step_id: crate::random_hex(8),
            ..Default::default()
        };
        let spec = templates::helper(&helper, &s, &ctx)?;
        let id = self
            .docker
            .create(&format!("{name}-{}", ctx.step_id), &spec)
            .await?;
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Directory);
        // The database directory: writable only by its owner, the sandbox user (the update
        // step), readable and traversable by the scans that read the database.
        h.set_mode(0o755);
        h.set_uid(tarball::SANDBOX_UID);
        h.set_gid(tarball::SANDBOX_UID);
        h.set_size(0);
        b.append_data(&mut h, "db", std::io::empty())
            .map_err(|e| Failure::new(StatusCode::INTERNAL_SERVER_ERROR, "tar", e.to_string()))?;
        let data = b
            .into_inner()
            .map_err(|e| Failure::new(StatusCode::INTERNAL_SERVER_ERROR, "tar", e.to_string()))?;
        let r = self.docker.put_archive(&id, dir, http::full(data)).await;
        self.docker.remove(&id).await?;
        r?;
        Ok(())
    }

    /// Removes this deployment's sandbox objects: all of them (`everything`, at start) or those
    /// older than `sweep_after`.
    pub async fn sweep(&self, everything: bool) {
        let d = self.deployment().to_string();
        let filter = [("css.deployment", d.as_str()), ("css.scan", "")];
        let cutoff = time::OffsetDateTime::now_utc().unix_timestamp()
            - self.cfg.sweep_after.as_secs() as i64;
        let old = |created: i64| everything || created < cutoff;
        let mut removed = 0usize;
        match self.docker.containers(&filter, true).await {
            Ok(cs) => {
                for c in cs.into_iter().filter(|c| old(c.created)) {
                    if self.docker.remove(&c.id).await.is_ok() {
                        removed += 1;
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "sweep: listing containers failed"),
        }
        match self.docker.networks(&filter).await {
            Ok(ns) => {
                for n in ns.into_iter().filter(|n| old(n.created)) {
                    let _ = self
                        .docker
                        .network_disconnect(&n.name, &self.egress_container())
                        .await;
                    if self.docker.network_remove(&n.name).await.is_ok() {
                        removed += 1;
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "sweep: listing networks failed"),
        }
        match self.docker.volumes(&filter).await {
            Ok(vs) => {
                for v in vs.into_iter().filter(|v| old(v.created)) {
                    if let Some(scan) = v.labels.get("css.scan") {
                        self.sandboxes.lock().expect("lock").remove(scan);
                    }
                    if self.docker.volume_remove(&v.name).await.is_ok() {
                        removed += 1;
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "sweep: listing volumes failed"),
        }
        if removed > 0 {
            tracing::info!(removed, everything, "sandbox sweep");
        }
    }

    pub async fn sweep_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(self.cfg.sweep_every).await;
            self.sweep(false).await;
        }
    }

    fn sandbox(&self, id: &str) -> R<Arc<Sandbox>> {
        self.sandboxes
            .lock()
            .expect("lock")
            .get(id)
            .cloned()
            .ok_or_else(Failure::not_found)
    }

    // --- endpoints --------------------------------------------------------------------------

    async fn create(&self, scan_id: Uuid) -> R<String> {
        let id = scan_id.to_string();
        if self.sandboxes.lock().expect("lock").contains_key(&id) {
            return Ok(id);
        }
        let volume = templates::volume_name(scan_id);
        if !self.docker.volume_exists(&volume).await? {
            self.docker
                .volume_create(&volume, &self.base_labels(Some(scan_id)))
                .await?;
        }
        let sb = Arc::new(Sandbox {
            scan_id,
            inner: tokio::sync::Mutex::new(SandboxInner::default()),
            steps: Mutex::new(HashMap::new()),
            tokens: Mutex::new(Vec::new()),
        });
        self.sandboxes
            .lock()
            .expect("lock")
            .entry(id.clone())
            .or_insert(sb);
        tracing::info!(scan = %scan_id, "sandbox created");
        Ok(id)
    }

    async fn remove_containers(&self, scan_id: Uuid) -> R<()> {
        let s = scan_id.to_string();
        let d = self.deployment().to_string();
        for c in self
            .docker
            .containers(
                &[("css.scan", s.as_str()), ("css.deployment", d.as_str())],
                true,
            )
            .await?
        {
            self.docker.remove(&c.id).await?;
        }
        Ok(())
    }

    async fn upload(&self, id: &str, body: AxumBody) -> R<tarball::TarStats> {
        let sb = self.sandbox(id)?;
        let mut inner = sb.inner.lock().await;
        if sb.running_writers()
            || sb
                .steps
                .lock()
                .expect("lock")
                .values()
                .any(|s| s.done.borrow().is_none())
        {
            return Err(Failure::new(
                StatusCode::CONFLICT,
                "busy",
                "steps are running",
            ));
        }
        let volume = templates::volume_name(sb.scan_id);
        if inner.source_uploaded {
            // A re-run of scan.sandbox: start from an empty volume.
            self.remove_containers(sb.scan_id).await?;
            self.docker.volume_remove(&volume).await?;
            self.docker
                .volume_create(&volume, &self.base_labels(Some(sb.scan_id)))
                .await?;
            sb.steps.lock().expect("lock").clear();
            inner.source_uploaded = false;
        }
        let settings = self.settings();
        let ctx = StepContext {
            scan_id: sb.scan_id,
            step_id: crate::random_hex(8),
            ..Default::default()
        };
        let spec = templates::helper(&Helper::Loader, &settings, &ctx)?;
        let loader = self
            .docker
            .create(
                &format!("css-{}-loader-{}", short(sb.scan_id), ctx.step_id),
                &spec,
            )
            .await?;

        let limits = self.cfg.tar_limits;
        let cap = limits.max_bytes + limits.max_entries * 1536 + 1024 * 1024;
        let stream = body
            .into_data_stream()
            .map(|r| r.map_err(std::io::Error::other));
        let reader = SyncIoBridge::new(StreamReader::new(stream));
        let (w, r) = tokio::io::duplex(256 * 1024);
        let writer = SyncIoBridge::new(w);
        let rules = self.rules.clone();
        let normaliser = tokio::task::spawn_blocking(move || {
            let capped = CappedRead {
                inner: reader,
                left: cap,
            };
            tarball::normalise(capped, writer, limits, &rules)
        });
        let put = self
            .docker
            .put_archive(&loader, templates::WORK, http::reader(r))
            .await;
        let normalised = normaliser.await.map_err(|e| {
            Failure::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
        })?;
        let _ = self.docker.remove(&loader).await;
        match (normalised, put) {
            (Ok(stats), Ok(())) => {
                inner.source_uploaded = true;
                tracing::info!(scan = %sb.scan_id, files = stats.files, bytes = stats.bytes, "source uploaded");
                Ok(stats)
            }
            (Err(e), _) => {
                // Discard a partial extraction.
                self.docker.volume_remove(&volume).await.ok();
                self.docker
                    .volume_create(&volume, &self.base_labels(Some(sb.scan_id)))
                    .await?;
                Err(Failure::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_source",
                    e.to_string(),
                ))
            }
            (Ok(_), Err(e)) => {
                self.docker.volume_remove(&volume).await.ok();
                self.docker
                    .volume_create(&volume, &self.base_labels(Some(sb.scan_id)))
                    .await?;
                Err(e.into())
            }
        }
    }

    /// Runs a helper container to completion; returns (exit code, stdout).
    async fn run_helper(&self, scan_id: Uuid, h: &Helper, timeout: Duration) -> R<(i64, Vec<u8>)> {
        let settings = self.settings();
        let ctx = StepContext {
            scan_id,
            step_id: crate::random_hex(8),
            ..Default::default()
        };
        let spec = templates::helper(h, &settings, &ctx)?;
        let id = self
            .docker
            .create(
                &format!("css-{}-helper-{}", short(scan_id), ctx.step_id),
                &spec,
            )
            .await?;
        let result = async {
            self.docker.start(&id).await?;
            let code = match tokio::time::timeout(timeout, self.docker.wait(&id)).await {
                Ok(r) => r?,
                Err(_) => {
                    self.docker.kill(&id).await?;
                    return Err(Failure::new(
                        StatusCode::GATEWAY_TIMEOUT,
                        "timeout",
                        "helper timed out",
                    ));
                }
            };
            let mut logs = self.docker.logs(&id, true, false, false, None).await?;
            let mut raw = Vec::new();
            (&mut logs)
                .take(2 * 1024 * 1024)
                .read_to_end(&mut raw)
                .await
                .map_err(|e| Failure::new(StatusCode::BAD_GATEWAY, "docker", e.to_string()))?;
            let mut d = Demux::default();
            let out: Vec<u8> = d
                .push(&raw)
                .into_iter()
                .filter(|p| !p.stderr)
                .flat_map(|p| p.data)
                .collect();
            Ok((code, out))
        }
        .await;
        let _ = self.docker.remove(&id).await;
        result
    }

    async fn volume_bytes(&self, scan_id: Uuid) -> R<Option<u64>> {
        let (code, out) = self
            .run_helper(scan_id, &Helper::VolumeSize, Duration::from_secs(300))
            .await?;
        if code != 0 {
            // Unreadable directories (a step can chmod its own files): fail closed.
            return Ok(None);
        }
        Ok(String::from_utf8_lossy(&out)
            .split_whitespace()
            .next()
            .and_then(|n| n.parse().ok()))
    }

    async fn start_step(self: &Arc<Self>, id: &str, step: Step) -> R<StartedStep> {
        validate::step(&step)?;
        let sb = self.sandbox(id)?;
        let mut inner = sb.inner.lock().await;
        let is_db_update = matches!(step, Step::TrivyDbUpdate | Step::OsvDbUpdate);
        if !is_db_update {
            if !inner.source_uploaded {
                return Err(Failure::new(
                    StatusCode::CONFLICT,
                    "no_source",
                    "upload the source first",
                ));
            }
            if self.cfg.max_volume_bytes > 0 {
                match self.volume_bytes(sb.scan_id).await? {
                    Some(n) if n <= self.cfg.max_volume_bytes => {}
                    measured => {
                        tracing::warn!(scan = %sb.scan_id, ?measured, "volume limit");
                        return Err(Failure::new(
                            StatusCode::CONFLICT,
                            "volume_limit",
                            "sandbox volume exceeds SANDBOX_MAX_VOLUME_BYTES",
                        ));
                    }
                }
            }
        }
        let settings = self.settings();
        let step_id = crate::random_hex(16);
        let proof_nonce = matches!(step, Step::TestRunNode { .. } | Step::TestRunGo { .. })
            .then(|| crate::random_hex(16));
        let mut ctx = StepContext {
            scan_id: sb.scan_id,
            step_id: step_id.clone(),
            proxy_url: None,
            proof_nonce: proof_nonce.clone(),
        };
        // Network and egress registration (one credential per step).
        let hosts = templates::egress_hosts(&step);
        let mut registration = None;
        if let Some(hosts) = hosts {
            let net_kind = if is_db_update {
                NetworkKind::Trivy
            } else {
                NetworkKind::Scan
            };
            if net_kind == NetworkKind::Scan {
                if inner.network_users == 0 {
                    let net = templates::network_name(sb.scan_id);
                    self.docker
                        .network_create_internal(&net, &self.base_labels(Some(sb.scan_id)))
                        .await?;
                    self.docker
                        .network_connect(&net, &self.egress_container(), &["css-egress"])
                        .await?;
                }
                inner.network_users += 1;
            }
            let secret = crate::random_hex(32);
            let reg_id = step_id.clone();
            let timeout = templates::plan(
                &step,
                &settings,
                &StepContext {
                    proxy_url: Some(String::new()),
                    ..ctx.clone()
                },
            )?
            .timeout;
            let expires_at =
                time::OffsetDateTime::now_utc().unix_timestamp() + timeout.as_secs() as i64 + 60;
            let req = RegistrationRequest {
                credential_hash: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                    secret.as_bytes(),
                )),
                hosts,
                expires_at,
            };
            if let Err(e) = self.egress.register(&reg_id, &req).await {
                if net_kind == NetworkKind::Scan {
                    self.release_network(&sb, &mut inner).await;
                }
                return Err(e);
            }
            ctx.proxy_url = Some(format!(
                "http://{reg_id}:{secret}@{}",
                self.cfg.egress_proxy
            ));
            registration = Some((reg_id, net_kind));
        }
        let plan = match templates::plan(&step, &settings, &ctx) {
            Ok(p) => p,
            Err(e) => {
                if let Some((reg, kind)) = &registration {
                    self.egress.revoke(reg).await;
                    if *kind == NetworkKind::Scan {
                        self.release_network(&sb, &mut inner).await;
                    }
                }
                return Err(e.into());
            }
        };
        let tokens: Vec<String> = step.registry_tokens().map(str::to_owned).collect();
        if !tokens.is_empty() {
            let mut t = sb.tokens.lock().expect("lock");
            for tok in tokens {
                if !t.contains(&tok) {
                    t.push(tok);
                }
            }
        }
        let name = format!(
            "css-{}-{}-{}",
            short(sb.scan_id),
            plan.name.replace('_', "-"),
            &step_id[..8]
        );
        let created = self.docker.create(&name, &plan.spec).await;
        let container = match created {
            Ok(c) => c,
            Err(e) => {
                if let Some((reg, kind)) = &registration {
                    self.egress.revoke(reg).await;
                    if *kind == NetworkKind::Scan {
                        self.release_network(&sb, &mut inner).await;
                    }
                }
                return Err(e.into());
            }
        };
        if let Err(e) = self.docker.start(&container).await {
            let _ = self.docker.remove(&container).await;
            if let Some((reg, kind)) = &registration {
                self.egress.revoke(reg).await;
                if *kind == NetworkKind::Scan {
                    self.release_network(&sb, &mut inner).await;
                }
            }
            return Err(e.into());
        }
        let (tx, _) = watch::channel(None);
        let run = Arc::new(StepRun {
            name: plan.name,
            container: container.clone(),
            output: plan.output,
            cap: plan.output_cap,
            writes_volume: plan.writes_volume,
            started: Instant::now(),
            done: tx,
            truncated: AtomicBool::new(false),
            buffered: Mutex::new(Vec::new()),
        });
        sb.steps
            .lock()
            .expect("lock")
            .insert(step_id.clone(), run.clone());
        drop(inner);
        tracing::info!(
            scan = %sb.scan_id, step = plan.name, step_id = %step_id, image = %plan.spec.image,
            memory = plan.spec.host_config.memory, network = %plan.spec.host_config.network_mode,
            "step started"
        );
        let this = self.clone();
        let sb2 = sb.clone();
        tokio::spawn(async move {
            this.watch_step(sb2, run, plan.timeout, registration).await;
        });
        Ok(StartedStep {
            step_id,
            proof_nonce,
        })
    }

    async fn release_network(&self, sb: &Sandbox, inner: &mut SandboxInner) {
        inner.network_users = inner.network_users.saturating_sub(1);
        if inner.network_users == 0 {
            let net = templates::network_name(sb.scan_id);
            if let Err(e) = self
                .docker
                .network_disconnect(&net, &self.egress_container())
                .await
            {
                tracing::warn!(error = %e, "disconnecting css-egress failed");
            }
            if let Err(e) = self.docker.network_remove(&net).await {
                tracing::warn!(error = %e, "removing the scan network failed");
            }
        }
    }

    async fn watch_step(
        self: Arc<Self>,
        sb: Arc<Sandbox>,
        run: Arc<StepRun>,
        timeout: Duration,
        registration: Option<(String, NetworkKind)>,
    ) {
        // Buffered steps: collect stdout (capped) and the stderr tail while they run.
        let collector = (run.output == OutputMode::Buffered).then(|| {
            let this = self.clone();
            let run = run.clone();
            tokio::spawn(async move { this.collect(&run).await })
        });
        let mut timed_out = false;
        match tokio::time::timeout(timeout, self.docker.wait(&run.container)).await {
            Ok(_) => {}
            Err(_) => {
                timed_out = true;
                let _ = self.docker.kill(&run.container).await;
                let _ =
                    tokio::time::timeout(Duration::from_secs(30), self.docker.wait(&run.container))
                        .await;
            }
        }
        let state = self.docker.inspect(&run.container).await.ok();
        let mut stderr = Vec::new();
        if let Some(c) = collector {
            match tokio::time::timeout(Duration::from_secs(30), c).await {
                Ok(Ok(tail)) => stderr = tail,
                _ => tracing::warn!(step = run.name, "output collection did not finish"),
            }
        } else if let Ok(mut logs) = self
            .docker
            .logs(&run.container, false, true, false, Some(200))
            .await
        {
            let mut raw = Vec::new();
            let _ = (&mut logs).take(1024 * 1024).read_to_end(&mut raw).await;
            stderr = Demux::default()
                .push(&raw)
                .into_iter()
                .flat_map(|p| p.data)
                .collect();
        }
        if stderr.len() > STDERR_TAIL {
            stderr.drain(..stderr.len() - STDERR_TAIL);
        }
        let stderr_tail = String::from_utf8_lossy(&sb.masker().mask_all(&stderr)).into_owned();
        if let Some((reg, kind)) = registration {
            self.egress.revoke(&reg).await;
            if kind == NetworkKind::Scan {
                let mut inner = sb.inner.lock().await;
                self.release_network(&sb, &mut inner).await;
            }
        }
        if run.output == OutputMode::Buffered {
            // The install step (and every small step) never outlives its run.
            let _ = self.docker.remove(&run.container).await;
        }
        let done = Done {
            exit_code: state.as_ref().map(|s| s.exit_code),
            oom_killed: state.as_ref().is_some_and(|s| s.oom_killed),
            timed_out,
            stderr_tail,
            duration_ms: run.started.elapsed().as_millis() as u64,
        };
        tracing::info!(
            scan = %sb.scan_id, step = run.name, exit_code = ?done.exit_code, oom_killed = done.oom_killed,
            timed_out, duration_ms = done.duration_ms, "step finished"
        );
        // `send_replace`: the value must change even when nobody is subscribed yet.
        run.done.send_replace(Some(done));
    }

    /// Follows both streams of a buffered step; stores stdout (capped) and returns the stderr
    /// tail.
    async fn collect(&self, run: &StepRun) -> Vec<u8> {
        let Ok(mut logs) = self
            .docker
            .logs(&run.container, true, true, true, None)
            .await
        else {
            return Vec::new();
        };
        let mut demux = Demux::default();
        let mut stderr = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match logs.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            for p in demux.push(&buf[..n]) {
                if p.stderr {
                    stderr.extend_from_slice(&p.data);
                    if stderr.len() > 4 * STDERR_TAIL {
                        stderr.drain(..stderr.len() - STDERR_TAIL);
                    }
                } else {
                    let mut out = run.buffered.lock().expect("lock");
                    let room = (run.cap as usize).saturating_sub(out.len());
                    if p.data.len() > room {
                        out.extend_from_slice(&p.data[..room]);
                        run.truncated.store(true, Ordering::SeqCst);
                    } else {
                        out.extend_from_slice(&p.data);
                    }
                }
            }
        }
        stderr
    }

    fn step(&self, id: &str, step_id: &str) -> R<(Arc<Sandbox>, Arc<StepRun>)> {
        let sb = self.sandbox(id)?;
        let run = sb
            .steps
            .lock()
            .expect("lock")
            .get(step_id)
            .cloned()
            .ok_or_else(Failure::not_found)?;
        Ok((sb, run))
    }

    async fn output(&self, id: &str, step_id: &str) -> R<AxumBody> {
        let (sb, run) = self.step(id, step_id)?;
        match run.output {
            OutputMode::Buffered => {
                let mut rx = run.done.subscribe();
                let _ = rx.wait_for(|d| d.is_some()).await;
                let data = run.buffered.lock().expect("lock").clone();
                Ok(AxumBody::from(sb.masker().mask_all(&data)))
            }
            OutputMode::Streamed => {
                let mut logs = self
                    .docker
                    .logs(&run.container, true, false, true, None)
                    .await?;
                let (mut w, r) = tokio::io::duplex(256 * 1024);
                let mut masker = sb.masker();
                let cap = run.cap as usize;
                tokio::spawn(async move {
                    let mut demux = Demux::default();
                    let mut sent = 0usize;
                    let mut buf = vec![0u8; 64 * 1024];
                    'outer: loop {
                        let n = match logs.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        for p in demux.push(&buf[..n]) {
                            if p.stderr {
                                continue;
                            }
                            let masked = masker.push(&p.data);
                            let room = cap - sent;
                            let take = masked.len().min(room);
                            if w.write_all(&masked[..take]).await.is_err() {
                                break 'outer;
                            }
                            sent += take;
                            if take < masked.len() {
                                run.truncated.store(true, Ordering::SeqCst);
                                break 'outer;
                            }
                        }
                    }
                    let rest = masker.finish();
                    let take = rest.len().min(cap - sent);
                    let _ = w.write_all(&rest[..take]).await;
                    if take < rest.len() {
                        run.truncated.store(true, Ordering::SeqCst);
                    }
                    let _ = w.shutdown().await;
                });
                Ok(AxumBody::from_stream(ReaderStream::new(r)))
            }
        }
    }

    fn status(&self, id: &str, step_id: &str) -> R<StepStatus> {
        let (_, run) = self.step(id, step_id)?;
        let done = run.done.borrow().clone();
        Ok(match done {
            None => StepStatus {
                state: "running".into(),
                exit_code: None,
                oom_killed: false,
                timed_out: false,
                stdout_truncated: run.truncated.load(Ordering::SeqCst),
                stderr_tail: String::new(),
                duration_ms: run.started.elapsed().as_millis() as u64,
            },
            Some(d) => StepStatus {
                state: "exited".into(),
                exit_code: d.exit_code,
                oom_killed: d.oom_killed,
                timed_out: d.timed_out,
                stdout_truncated: run.truncated.load(Ordering::SeqCst),
                stderr_tail: d.stderr_tail,
                duration_ms: d.duration_ms,
            },
        })
    }

    async fn put_file(&self, id: &str, relative_dir: &str, file_name: &str, body: &[u8]) -> R<()> {
        validate::relative_dir("relative_dir", relative_dir)?;
        validate::proof_file_name(file_name)?;
        if body.len() > MAX_TEST_FILE {
            return Err(Failure::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_large",
                "test file larger than 64 KiB",
            ));
        }
        let sb = self.sandbox(id)?;
        let inner = sb.inner.lock().await;
        if !inner.source_uploaded {
            return Err(Failure::new(
                StatusCode::CONFLICT,
                "no_source",
                "upload the source first",
            ));
        }
        if sb.running_writers() {
            return Err(Failure::new(
                StatusCode::CONFLICT,
                "busy",
                "a step that writes the volume is running",
            ));
        }
        let h = Helper::WriteFile {
            relative_dir: relative_dir.into(),
            file_name: file_name.into(),
            content_b64: base64::engine::general_purpose::STANDARD.encode(body),
        };
        let (code, _) = self
            .run_helper(sb.scan_id, &h, Duration::from_secs(60))
            .await?;
        drop(inner);
        match code {
            0 => Ok(()),
            3 | 4 => Err(Failure::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "relative_dir: not a directory in /work/build (or a symlink)",
            )),
            c => Err(Failure::new(
                StatusCode::BAD_GATEWAY,
                "write_failed",
                format!("writing the test file failed ({c})"),
            )),
        }
    }

    async fn kill(&self, id: &str) -> R<()> {
        let sb = self.sandbox(id)?;
        let s = sb.scan_id.to_string();
        let d = self.deployment().to_string();
        for c in self
            .docker
            .containers(
                &[("css.scan", s.as_str()), ("css.deployment", d.as_str())],
                false,
            )
            .await?
        {
            self.docker.kill(&c.id).await?;
        }
        tracing::info!(scan = %sb.scan_id, "sandbox containers killed");
        Ok(())
    }

    async fn destroy(&self, id: &str) -> R<()> {
        let scan_id: Uuid = id.parse().map_err(|_| Failure::not_found())?;
        let sb = self.sandboxes.lock().expect("lock").remove(id);
        if let Some(sb) = &sb {
            // Kill first, then revoke every registration (the step id is the registration id;
            // revoking twice is harmless), then remove everything.
            let steps: Vec<(String, Arc<StepRun>)> = sb
                .steps
                .lock()
                .expect("lock")
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (_, s) in &steps {
                let _ = self.docker.kill(&s.container).await;
            }
            for (reg, _) in &steps {
                self.egress.revoke(reg).await;
            }
        }
        self.remove_containers(scan_id).await?;
        let net = templates::network_name(scan_id);
        let _ = self
            .docker
            .network_disconnect(&net, &self.egress_container())
            .await;
        self.docker.network_remove(&net).await?;
        self.docker
            .volume_remove(&templates::volume_name(scan_id))
            .await?;
        tracing::info!(scan = %scan_id, "sandbox destroyed");
        Ok(())
    }

    async fn doctor(&self) -> DoctorReport {
        let docker = self.docker.ping().await.is_ok();
        let settings = self.settings();
        let mut images = Vec::new();
        for role in ImageRole::ALL {
            let e = settings.images.entry(role);
            let id = if docker {
                self.docker.image_id(&e.reference).await.ok().flatten()
            } else {
                None
            };
            images.push(DoctorImage {
                role: role.as_str().into(),
                reference: e.reference.clone(),
                local: e.local,
                published: e.published.clone(),
                present: id.is_some(),
                id,
                usable: settings.images.create_ref(role).is_some(),
            });
        }
        let trivy_db = if docker {
            match self
                .run_helper(Uuid::nil(), &Helper::TrivyMetadata, Duration::from_secs(60))
                .await
            {
                Ok((0, out)) => serde_json::from_slice::<serde_json::Value>(&out).ok(),
                _ => None,
            }
        } else {
            None
        };
        let osv_db = if docker {
            match self
                .run_helper(Uuid::nil(), &Helper::OsvMetadata, Duration::from_secs(60))
                .await
            {
                Ok((0, out)) => serde_json::from_slice::<serde_json::Value>(&out).ok(),
                _ => None,
            }
        } else {
            None
        };
        DoctorReport {
            docker,
            egress: self.egress.healthy().await,
            images,
            trivy_db,
            osv_db,
            runtime: settings.runtime.clone(),
            max_volume_bytes: self.cfg.max_volume_bytes,
        }
    }
}

fn short(scan_id: Uuid) -> String {
    scan_id.simple().to_string()[..12].to_string()
}

struct CappedRead<R> {
    inner: R,
    left: u64,
}

impl<R: Read> Read for CappedRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n as u64 > self.left {
            return Err(std::io::Error::other("upload larger than the limit"));
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// `GET /v1/doctor` (`scanctl doctor`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub docker: bool,
    pub egress: bool,
    pub images: Vec<DoctorImage>,
    /// `/trivy/db/metadata.json` of the DB volume (`UpdatedAt`, `DownloadedAt`, ...).
    pub trivy_db: Option<serde_json::Value>,
    /// The osv-scanner database archives of the DB volume: `{"<ecosystem>": <mtime epoch>}`.
    /// Missing in reports of older brokers.
    #[serde(default)]
    pub osv_db: Option<serde_json::Value>,
    pub runtime: Option<String>,
    pub max_volume_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorImage {
    pub role: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub local: bool,
    pub published: Option<String>,
    pub present: bool,
    pub id: Option<String>,
    /// The broker can create containers from it (a local image is resolved).
    pub usable: bool,
}

// --- HTTP layer -------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    scan_id: Uuid,
    profile: Profile,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreatedSandbox {
    pub sandbox_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileQuery {
    relative_dir: String,
    file_name: String,
}

fn check_auth(b: &Broker, headers: &HeaderMap) -> R<()> {
    let ok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| crate::token_matches(t, &b.cfg.token));
    if ok {
        Ok(())
    } else {
        Err(Failure::new(
            StatusCode::UNAUTHORIZED,
            "unauthorised",
            "missing or wrong bearer token",
        ))
    }
}

type St = State<Arc<Broker>>;

async fn h_create(
    State(b): St,
    headers: HeaderMap,
    body: Result<Json<CreateBody>, axum::extract::rejection::JsonRejection>,
) -> R<Json<CreatedSandbox>> {
    check_auth(&b, &headers)?;
    let Json(body) =
        body.map_err(|e| Failure::new(StatusCode::BAD_REQUEST, "invalid", e.body_text()))?;
    let Profile::Default = body.profile;
    Ok(Json(CreatedSandbox {
        sandbox_id: b.create(body.scan_id).await?,
    }))
}

async fn h_source(
    State(b): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: AxumBody,
) -> R<StatusCode> {
    check_auth(&b, &headers)?;
    b.upload(&id, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn h_start(
    State(b): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<Json<Step>, axum::extract::rejection::JsonRejection>,
) -> R<Json<StartedStep>> {
    check_auth(&b, &headers)?;
    let Json(step) =
        body.map_err(|e| Failure::new(StatusCode::BAD_REQUEST, "invalid", e.body_text()))?;
    Ok(Json(b.start_step(&id, step).await?))
}

async fn h_output(
    State(b): St,
    headers: HeaderMap,
    Path((id, step_id)): Path<(String, String)>,
) -> R<Response> {
    check_auth(&b, &headers)?;
    let body = b.output(&id, &step_id).await?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], body).into_response())
}

async fn h_status(
    State(b): St,
    headers: HeaderMap,
    Path((id, step_id)): Path<(String, String)>,
) -> R<Json<StepStatus>> {
    check_auth(&b, &headers)?;
    Ok(Json(b.status(&id, &step_id)?))
}

async fn h_files(
    State(b): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    q: Result<Query<FileQuery>, axum::extract::rejection::QueryRejection>,
    body: Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> R<StatusCode> {
    check_auth(&b, &headers)?;
    let Query(q) =
        q.map_err(|e| Failure::new(StatusCode::BAD_REQUEST, "invalid", e.body_text()))?;
    let body = body.map_err(|_| {
        Failure::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "test file larger than 64 KiB",
        )
    })?;
    b.put_file(&id, &q.relative_dir, &q.file_name, &body)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn h_kill(State(b): St, headers: HeaderMap, Path(id): Path<String>) -> R<StatusCode> {
    check_auth(&b, &headers)?;
    b.kill(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn h_destroy(State(b): St, headers: HeaderMap, Path(id): Path<String>) -> R<StatusCode> {
    check_auth(&b, &headers)?;
    b.destroy(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn h_doctor(State(b): St, headers: HeaderMap) -> R<Json<DoctorReport>> {
    check_auth(&b, &headers)?;
    Ok(Json(b.doctor().await))
}

/// The broker API.
pub fn router(b: Arc<Broker>) -> Router {
    Router::new()
        .route(
            "/health",
            get(|| async { Json(serde_json::json!({ "status": "ok" })) }),
        )
        .route("/v1/doctor", get(h_doctor))
        .route("/v1/sandboxes", post(h_create))
        .route("/v1/sandboxes/{id}", axum::routing::delete(h_destroy))
        .route("/v1/sandboxes/{id}/source", put(h_source))
        .route("/v1/sandboxes/{id}/steps", post(h_start))
        .route("/v1/sandboxes/{id}/steps/{step_id}", get(h_status))
        .route("/v1/sandboxes/{id}/steps/{step_id}/output", get(h_output))
        .route(
            "/v1/sandboxes/{id}/files",
            put(h_files).layer(axum::extract::DefaultBodyLimit::max(MAX_TEST_FILE)),
        )
        .route("/v1/sandboxes/{id}/kill", post(h_kill))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .with_state(b)
}
