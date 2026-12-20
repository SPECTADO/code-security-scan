//! The worker's view of the broker HTTP API (§ 7.2). One method per endpoint;
//! [`HttpSandboxClient`] implements it over HTTP (bearer token, capped bodies) and WP5 uses fakes
//! in tests.

use std::pin::Pin;

use app_core::NotImplemented;
use app_core::domain::{RegistryKind, TestFramework};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncRead;
use uuid::Uuid;

/// A byte stream (tar upload, streamed step output).
pub type ByteStream = Pin<Box<dyn AsyncRead + Send>>;

/// Resource profile of a sandbox (limits of § 7.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Default,
}

/// Package manager of a Node prepare step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageManager {
    Npm,
    Pnpm,
    Yarn,
}

/// A private registry token (ADR 0038 D9). Serialised as the plain string (it must reach the
/// broker), but `Debug` never prints it, so a logged step shows `«redacted»`. No `Display`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretToken(pub String);

impl std::fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("«redacted»")
    }
}

/// A private package registry for the **install** step only (ADR 0038 D9, § 7.8). The broker
/// adds the URL's host to the install step's egress registration, passes the token to that one
/// container as an environment variable (never on the volume, never in a later step), and masks
/// the token in everything the step returns (stdout, `stderr_tail`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryAuth {
    pub kind: RegistryKind,
    /// Canonical https URL.
    pub url: String,
    /// npm scope (`@acme`) or Go module path pattern (GONOSUMDB).
    pub scope: Option<String>,
    pub token: Option<SecretToken>,
}

/// A step from a fixed template with typed parameters (§ 7.2). The broker builds the whole
/// container request; the worker never names an image, a mount or a network.
///
/// The `prepare_*` (install) and `build_*` steps carry the egress allow-list of the scan (global
/// `egress_hosts` plus the project's `extra_egress_hosts`, § 7.5): the broker has no database
/// access, so the worker passes the hosts and the broker registers them with `css-egress` for
/// this sandbox only. Only the install steps carry private registries (§ 7.8): install and build
/// run in separate containers, so the build (and every later step) never sees a registry token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "step",
    content = "params",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Step {
    /// Install dependencies (`npm ci` / `pnpm install --frozen-lockfile` / `yarn install
    /// --immutable`).
    PrepareNode {
        package_manager: PackageManager,
        ignore_scripts: bool,
        egress_hosts: Vec<String>,
        registries: Vec<RegistryAuth>,
    },
    /// `go mod download`.
    PrepareGo {
        egress_hosts: Vec<String>,
        registries: Vec<RegistryAuth>,
    },
    /// Admin-entered install command (re-auth protected), run in the install template.
    PrepareCustom {
        command: String,
        egress_hosts: Vec<String>,
        registries: Vec<RegistryAuth>,
    },
    /// Build after a successful install (the project's `build` script), without registry tokens.
    BuildNode {
        package_manager: PackageManager,
        egress_hosts: Vec<String>,
    },
    /// `go build ./...`, without registry tokens.
    BuildGo {
        egress_hosts: Vec<String>,
    },
    /// Admin-entered build command (re-auth protected), without registry tokens.
    BuildCustom {
        command: String,
        egress_hosts: Vec<String>,
    },
    Index,
    Semgrep,
    Gitleaks,
    Trivy,
    /// `gosec` over the root Go module (ADR 0040; network none).
    Gosec,
    /// `osv-scanner` against the offline vulnerability database (ADR 0040; network none).
    OsvScanner,
    /// Runs the isolated test `/work/build/<relative_dir>/<file_name>` (§ 13): `relative_dir` is
    /// a normalised relative path without `..`, `file_name` matches the `css_proof_` pattern of
    /// `PUT /files`. The broker sets a fresh `CSS_PROOF_NONCE` for the run (see [`StartedStep`]).
    TestRunNode {
        relative_dir: String,
        file_name: String,
        framework: TestFramework,
    },
    /// `go test -run '^TestCSSProof' ./<package_dir>`.
    TestRunGo {
        package_dir: String,
    },
    TrivyDbUpdate,
    /// Refreshes the offline osv-scanner database volume (`maintenance.osv_db`, ADR 0040).
    OsvDbUpdate,
}

impl Step {
    /// The registry tokens this step carries (install steps only), so the worker can add them to
    /// the scan's masking set (§ 5.4 item 12) before it stores anything derived from the output.
    pub fn registry_tokens(&self) -> impl Iterator<Item = &str> {
        let registries: &[RegistryAuth] = match self {
            Step::PrepareNode { registries, .. }
            | Step::PrepareGo { registries, .. }
            | Step::PrepareCustom { registries, .. } => registries,
            _ => &[],
        };
        registries
            .iter()
            .filter_map(|r| r.token.as_ref().map(|t| t.0.as_str()))
    }
}

/// `POST /v1/sandboxes/{id}/steps` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartedStep {
    pub step_id: String,
    /// `test_run_*` only: the random value the broker put into `CSS_PROOF_NONCE` for this run.
    /// The worker accepts a demonstration only when the output contains `CSS-PROOF:<nonce>`;
    /// the nonce never appears in a prompt or in the stored test (§ 13).
    pub proof_nonce: Option<String>,
}

/// `GET /v1/sandboxes/{id}/steps/{step_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepStatus {
    /// `running`, `exited`.
    pub state: String,
    pub exit_code: Option<i64>,
    pub oom_killed: bool,
    pub timed_out: bool,
    pub stdout_truncated: bool,
    pub stderr_tail: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BrokerError {
    #[error(transparent)]
    NotImplemented(#[from] NotImplemented),
    #[error("broker unreachable: {0}")]
    Unreachable(String),
    #[error("broker refused ({status}): {message}")]
    Refused { status: u16, message: String },
    #[error("sandbox not found")]
    NotFound,
    #[error("volume limit exceeded")]
    VolumeLimit,
}

/// The broker endpoints the worker uses.
#[async_trait::async_trait]
pub trait SandboxClient: Send + Sync {
    /// `POST /v1/sandboxes {scan_id, profile}` -> sandbox id. Returns the existing sandbox of the
    /// scan when there is one (idempotent `scan.sandbox`).
    async fn create(&self, scan_id: Uuid, profile: Profile) -> Result<String, BrokerError>;
    /// `PUT /v1/sandboxes/{id}/source` with a normalised tar of the working tree.
    async fn upload_source(&self, sandbox: &str, tar: ByteStream) -> Result<(), BrokerError>;
    /// `POST /v1/sandboxes/{id}/steps` -> step id (and the proof nonce of a test run).
    async fn start_step(&self, sandbox: &str, step: &Step) -> Result<StartedStep, BrokerError>;
    /// `GET .../steps/{step_id}/output`: the capped stdout, streamed while the step runs.
    async fn step_output(&self, sandbox: &str, step_id: &str) -> Result<ByteStream, BrokerError>;
    /// `GET .../steps/{step_id}`.
    async fn step_status(&self, sandbox: &str, step_id: &str) -> Result<StepStatus, BrokerError>;
    /// `PUT /v1/sandboxes/{id}/files`: the isolated test file (capped 64 KiB).
    async fn put_test_file(
        &self,
        sandbox: &str,
        relative_dir: &str,
        file_name: &str,
        body: Vec<u8>,
    ) -> Result<(), BrokerError>;
    /// `POST /v1/sandboxes/{id}/kill`.
    async fn kill(&self, sandbox: &str) -> Result<(), BrokerError>;
    /// `DELETE /v1/sandboxes/{id}`.
    async fn destroy(&self, sandbox: &str) -> Result<(), BrokerError>;
    /// `GET /health`.
    async fn health(&self) -> Result<(), BrokerError>;
}

/// Skeleton client: every call answers `NotImplemented` (WP3).
#[derive(Debug, Clone, Default)]
pub struct Unimplemented;

fn ni(item: &'static str) -> BrokerError {
    NotImplemented::new("WP3", item).into()
}

#[async_trait::async_trait]
impl SandboxClient for Unimplemented {
    async fn create(&self, _: Uuid, _: Profile) -> Result<String, BrokerError> {
        Err(ni("broker::SandboxClient::create"))
    }
    async fn upload_source(&self, _: &str, _: ByteStream) -> Result<(), BrokerError> {
        Err(ni("broker::SandboxClient::upload_source"))
    }
    async fn start_step(&self, _: &str, _: &Step) -> Result<StartedStep, BrokerError> {
        Err(ni("broker::SandboxClient::start_step"))
    }
    async fn step_output(&self, _: &str, _: &str) -> Result<ByteStream, BrokerError> {
        Err(ni("broker::SandboxClient::step_output"))
    }
    async fn step_status(&self, _: &str, _: &str) -> Result<StepStatus, BrokerError> {
        Err(ni("broker::SandboxClient::step_status"))
    }
    async fn put_test_file(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: Vec<u8>,
    ) -> Result<(), BrokerError> {
        Err(ni("broker::SandboxClient::put_test_file"))
    }
    async fn kill(&self, _: &str) -> Result<(), BrokerError> {
        Err(ni("broker::SandboxClient::kill"))
    }
    async fn destroy(&self, _: &str) -> Result<(), BrokerError> {
        Err(ni("broker::SandboxClient::destroy"))
    }
    async fn health(&self) -> Result<(), BrokerError> {
        Err(ni("broker::SandboxClient::health"))
    }
}

/// The HTTP client of the broker API (`BROKER_URL`, bearer token from `BROKER_TOKEN_FILE`).
#[derive(Clone)]
pub struct HttpSandboxClient {
    ep: crate::http::Endpoint,
    auth: String,
}

impl std::fmt::Debug for HttpSandboxClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSandboxClient")
            .field("ep", &self.ep)
            .finish_non_exhaustive()
    }
}

/// Timeout of the short calls (everything but source upload and output streaming).
const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

impl HttpSandboxClient {
    /// `base_url` is `http://host:port`; `token` the shared bearer token.
    pub fn new(base_url: &str, token: &str) -> Result<Self, BrokerError> {
        Ok(Self {
            ep: crate::http::Endpoint::parse(base_url)
                .map_err(|e| BrokerError::Unreachable(e.to_string()))?,
            auth: format!("Bearer {token}"),
        })
    }

    /// From the worker configuration (`BROKER_URL`, `BROKER_TOKEN_FILE`).
    pub fn from_config(cfg: &app_core::config::ScanWorkerConfig) -> anyhow::Result<Self> {
        let token = crate::read_token_file(&cfg.broker_token_file)?;
        Ok(Self::new(&cfg.broker_url, &token)?)
    }

    async fn send(
        &self,
        method: hyper::Method,
        path: &str,
        content_type: Option<&str>,
        body: crate::http::Body,
        timeout: Option<std::time::Duration>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, BrokerError> {
        let mut headers = vec![("authorization", self.auth.as_str())];
        if let Some(ct) = content_type {
            headers.push(("content-type", ct));
        }
        let resp = self
            .ep
            .send(method, path, &headers, body, timeout)
            .await
            .map_err(|e| BrokerError::Unreachable(e.to_string()))?;
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status().as_u16();
        let body = crate::http::read_capped(resp, 64 * 1024)
            .await
            .unwrap_or_default();
        let err: Option<crate::server::ApiError> = serde_json::from_slice(&body).ok();
        Err(match (status, err) {
            (404, _) => BrokerError::NotFound,
            (409, Some(e)) if e.error == "volume_limit" => BrokerError::VolumeLimit,
            (_, Some(e)) => BrokerError::Refused {
                status,
                message: format!("{}: {}", e.error, e.message),
            },
            (_, None) => BrokerError::Refused {
                status,
                message: String::from_utf8_lossy(&body).chars().take(512).collect(),
            },
        })
    }

    async fn json<T: for<'de> Deserialize<'de>>(
        &self,
        method: hyper::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, BrokerError> {
        let (ct, b) = match body {
            Some(v) => (Some("application/json"), crate::http::json(&v)),
            None => (None, crate::http::empty()),
        };
        let resp = self.send(method, path, ct, b, Some(CALL_TIMEOUT)).await?;
        let bytes = crate::http::read_capped(resp, 4 * 1024 * 1024)
            .await
            .map_err(|e| BrokerError::Unreachable(e.to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| BrokerError::Unreachable(format!("invalid broker response: {e}")))
    }

    async fn unit(&self, method: hyper::Method, path: &str) -> Result<(), BrokerError> {
        let resp = self
            .send(method, path, None, crate::http::empty(), Some(CALL_TIMEOUT))
            .await?;
        crate::http::read_capped(resp, 64 * 1024)
            .await
            .map_err(|e| BrokerError::Unreachable(e.to_string()))?;
        Ok(())
    }

    /// `GET /v1/doctor` (`scanctl doctor`).
    pub async fn doctor(&self) -> Result<crate::server::DoctorReport, BrokerError> {
        self.json(hyper::Method::GET, "/v1/doctor", None).await
    }
}

fn seg(s: &str) -> Result<&str, BrokerError> {
    // Sandbox and step ids are uuids / hex; refuse anything that could change the path.
    if !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Ok(s)
    } else {
        Err(BrokerError::NotFound)
    }
}

#[async_trait::async_trait]
impl SandboxClient for HttpSandboxClient {
    async fn create(&self, scan_id: Uuid, profile: Profile) -> Result<String, BrokerError> {
        let r: crate::server::CreatedSandbox = self
            .json(
                hyper::Method::POST,
                "/v1/sandboxes",
                Some(serde_json::json!({ "scan_id": scan_id, "profile": profile })),
            )
            .await?;
        Ok(r.sandbox_id)
    }

    async fn upload_source(&self, sandbox: &str, tar: ByteStream) -> Result<(), BrokerError> {
        let path = format!("/v1/sandboxes/{}/source", seg(sandbox)?);
        let resp = self
            .send(
                hyper::Method::PUT,
                &path,
                Some("application/x-tar"),
                crate::http::reader(tar),
                None,
            )
            .await?;
        crate::http::read_capped(resp, 64 * 1024)
            .await
            .map_err(|e| BrokerError::Unreachable(e.to_string()))?;
        Ok(())
    }

    async fn start_step(&self, sandbox: &str, step: &Step) -> Result<StartedStep, BrokerError> {
        let path = format!("/v1/sandboxes/{}/steps", seg(sandbox)?);
        let body =
            serde_json::to_value(step).map_err(|e| BrokerError::Unreachable(e.to_string()))?;
        self.json(hyper::Method::POST, &path, Some(body)).await
    }

    async fn step_output(&self, sandbox: &str, step_id: &str) -> Result<ByteStream, BrokerError> {
        let path = format!(
            "/v1/sandboxes/{}/steps/{}/output",
            seg(sandbox)?,
            seg(step_id)?
        );
        let resp = self
            .send(hyper::Method::GET, &path, None, crate::http::empty(), None)
            .await?;
        Ok(Box::pin(crate::http::body_reader(resp)))
    }

    async fn step_status(&self, sandbox: &str, step_id: &str) -> Result<StepStatus, BrokerError> {
        let path = format!("/v1/sandboxes/{}/steps/{}", seg(sandbox)?, seg(step_id)?);
        self.json(hyper::Method::GET, &path, None).await
    }

    async fn put_test_file(
        &self,
        sandbox: &str,
        relative_dir: &str,
        file_name: &str,
        body: Vec<u8>,
    ) -> Result<(), BrokerError> {
        let path = format!(
            "/v1/sandboxes/{}/files?relative_dir={}&file_name={}",
            seg(sandbox)?,
            crate::http::enc(relative_dir),
            crate::http::enc(file_name)
        );
        let resp = self
            .send(
                hyper::Method::PUT,
                &path,
                Some("application/octet-stream"),
                crate::http::full(body),
                Some(CALL_TIMEOUT),
            )
            .await?;
        crate::http::read_capped(resp, 64 * 1024)
            .await
            .map_err(|e| BrokerError::Unreachable(e.to_string()))?;
        Ok(())
    }

    async fn kill(&self, sandbox: &str) -> Result<(), BrokerError> {
        self.unit(
            hyper::Method::POST,
            &format!("/v1/sandboxes/{}/kill", seg(sandbox)?),
        )
        .await
    }

    async fn destroy(&self, sandbox: &str) -> Result<(), BrokerError> {
        self.unit(
            hyper::Method::DELETE,
            &format!("/v1/sandboxes/{}", seg(sandbox)?),
        )
        .await
    }

    async fn health(&self) -> Result<(), BrokerError> {
        self.unit(hyper::Method::GET, "/health").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_serialise_as_template_name_and_typed_params() {
        let s = Step::PrepareNode {
            package_manager: PackageManager::Pnpm,
            ignore_scripts: true,
            egress_hosts: vec!["registry.npmjs.org".into()],
            registries: vec![RegistryAuth {
                kind: RegistryKind::Npm,
                url: "https://npm.pkg.example.com".into(),
                scope: Some("@acme".into()),
                token: Some(SecretToken("npm_secret".into())),
            }],
        };
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            serde_json::json!({"step": "prepare_node", "params": {
                "package_manager": "pnpm", "ignore_scripts": true,
                "egress_hosts": ["registry.npmjs.org"],
                "registries": [{"kind": "npm", "url": "https://npm.pkg.example.com",
                                "scope": "@acme", "token": "npm_secret"}]}})
        );
        // A logged step never shows the token; only install steps carry tokens.
        assert!(!format!("{s:?}").contains("npm_secret"));
        assert_eq!(s.registry_tokens().collect::<Vec<_>>(), ["npm_secret"]);
        let b = Step::BuildNode {
            package_manager: PackageManager::Pnpm,
            egress_hosts: vec![],
        };
        assert_eq!(b.registry_tokens().count(), 0);
        let t = Step::TestRunNode {
            relative_dir: "src/routes".into(),
            file_name: "css_proof_0a1b2c3d.test.ts".into(),
            framework: TestFramework::Vitest,
        };
        assert_eq!(
            serde_json::to_value(&t).unwrap(),
            serde_json::json!({"step": "test_run_node", "params": {
                "relative_dir": "src/routes", "file_name": "css_proof_0a1b2c3d.test.ts",
                "framework": "vitest"}})
        );
        assert_eq!(
            serde_json::to_value(Step::Index).unwrap(),
            serde_json::json!({"step": "index"})
        );
    }
}
