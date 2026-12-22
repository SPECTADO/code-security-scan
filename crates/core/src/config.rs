//! Typed configuration loaded from environment variables (see `.env.example`).
//!
//! Each binary loads only the sections it needs: [`DatabaseConfig`] everywhere, [`ApiConfig`] in
//! the API, [`WorkerConfig`] in the worker. The master keyring is loaded separately via
//! [`crate::crypto::Keyring::from_env`] so that secrets never sit in a `Debug`-printable struct.

use std::net::SocketAddr;
use std::time::Duration;

use url::Url;

use crate::error::{AppError, AppResult};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn required(name: &str) -> AppResult<String> {
    var(name).ok_or_else(|| AppError::Config(format!("{name} is required")))
}

fn parse_or<T: std::str::FromStr>(name: &str, default: T) -> AppResult<T> {
    match var(name) {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse()
            .map_err(|_| AppError::Config(format!("{name} has an invalid value"))),
    }
}

fn bool_or(name: &str, default: bool) -> AppResult<bool> {
    match var(name).as_deref().map(str::to_ascii_lowercase).as_deref() {
        None => Ok(default),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "no" | "off") => Ok(false),
        Some(_) => Err(AppError::Config(format!("{name} must be true or false"))),
    }
}

/// `LLM_LOCALHOST_IS_DOCKER_HOST` (default false; ADR 0056): when the stack runs in Docker, an
/// LLM connector address whose host is `localhost`, `127.0.0.1` or `[::1]` is dialled at
/// `host.docker.internal`, the machine that runs Docker. Only LLM connectors, never stage URLs,
/// git or registries. Read by the worker (which dials) and the API (which tells the UI).
pub fn llm_localhost_is_docker_host() -> AppResult<bool> {
    bool_or("LLM_LOCALHOST_IS_DOCKER_HOST", false)
}

fn secs_or(name: &str, default_secs: u64) -> AppResult<Duration> {
    parse_or(name, default_secs).map(Duration::from_secs)
}

/// `DATABASE_URL`, `DATABASE_MAX_CONNECTIONS`.
#[derive(Clone)]
pub struct DatabaseConfig {
    pub url: String,
    pub max_connections: u32,
    pub acquire_timeout: Duration,
}

impl std::fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The URL may contain a password.
        f.debug_struct("DatabaseConfig")
            .field("url", &"<redacted>")
            .field("max_connections", &self.max_connections)
            .field("acquire_timeout", &self.acquire_timeout)
            .finish()
    }
}

impl DatabaseConfig {
    pub fn from_env() -> AppResult<Self> {
        Ok(Self {
            url: required("DATABASE_URL")?,
            max_connections: parse_or("DATABASE_MAX_CONNECTIONS", 10)?,
            acquire_timeout: secs_or("DATABASE_ACQUIRE_TIMEOUT_SECS", 5)?,
        })
    }
}

/// Login throttling and lockout policy.
#[derive(Debug, Clone)]
pub struct LoginPolicy {
    /// Consecutive failures before a lockout counter locks (each account has two counters:
    /// first-factor password failures, and failures of steps that need a proven first factor or
    /// a session; see `auth::throttle`).
    pub max_failures: u32,
    /// Lock duration after `max_failures`; doubles on each further lock up to `max_lockout`.
    pub lockout: Duration,
    pub max_lockout: Duration,
    /// Max failed attempts per client IP in `ip_window` before `too_many_requests`.
    pub ip_max_failures: u32,
    pub ip_window: Duration,
    /// Max passwordless challenges (`POST /auth/passkey/start`) per client IP in `ip_window`.
    pub ip_max_passkey_starts: u32,
}

/// Session lifetimes.
#[derive(Debug, Clone)]
pub struct SessionPolicy {
    /// Full sessions end after this much inactivity.
    pub idle_timeout: Duration,
    /// Full sessions end at the latest after this long.
    pub absolute_timeout: Duration,
    /// Pending (half-authenticated) sessions end after this long.
    pub pending_ttl: Duration,
}

/// Per-socket WebSocket limits (`docs/api/ws-protocol.md` § 6).
#[derive(Debug, Clone)]
pub struct WsLimits {
    /// `WS_MAX_MESSAGE_BYTES` (default 64 KiB): larger client messages close the socket (1009).
    pub max_message_bytes: usize,
    /// `WS_MAX_SOCKETS_PER_USER` (default 10): further upgrades answer `429`.
    pub max_sockets_per_user: usize,
    /// `WS_MAX_IN_FLIGHT` (default 16): concurrent requests per socket.
    pub max_in_flight: usize,
    /// `WS_RATE_PER_SEC` (default 20) and `WS_RATE_BURST` (default 40): request token bucket.
    pub rate_per_sec: u32,
    pub rate_burst: u32,
    /// `WS_MAX_SUBSCRIPTIONS` (default 64).
    pub max_subscriptions: usize,
}

impl Default for WsLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: 64 * 1024,
            max_sockets_per_user: 10,
            max_in_flight: 16,
            rate_per_sec: 20,
            rate_burst: 40,
            max_subscriptions: 64,
        }
    }
}

impl WsLimits {
    fn from_env() -> AppResult<Self> {
        let d = Self::default();
        let l = Self {
            max_message_bytes: parse_or("WS_MAX_MESSAGE_BYTES", d.max_message_bytes)?,
            max_sockets_per_user: parse_or("WS_MAX_SOCKETS_PER_USER", d.max_sockets_per_user)?,
            max_in_flight: parse_or("WS_MAX_IN_FLIGHT", d.max_in_flight)?,
            rate_per_sec: parse_or("WS_RATE_PER_SEC", d.rate_per_sec)?,
            rate_burst: parse_or("WS_RATE_BURST", d.rate_burst)?,
            max_subscriptions: parse_or("WS_MAX_SUBSCRIPTIONS", d.max_subscriptions)?,
        };
        if l.max_message_bytes < 1024
            || l.max_sockets_per_user == 0
            || l.max_in_flight == 0
            || l.rate_per_sec == 0
            || l.rate_burst == 0
        {
            return Err(AppError::Config(
                "WS_* limits must be positive (WS_MAX_MESSAGE_BYTES at least 1024)".into(),
            ));
        }
        Ok(l)
    }
}

/// Transport rules of ADR 0025. With `allow_unsecure_web = false` (the default) the API only
/// runs behind a TLS-terminating proxy: `PUBLIC_ORIGIN` must be `https` (no localhost exception),
/// `COOKIE_SECURE` and `TRUST_PROXY_HEADERS` must be on. With `true` (local development only)
/// plain HTTP is accepted; secure cookies over `http` are still refused except on `localhost`.
pub fn validate_transport(
    allow_unsecure_web: bool,
    public_origin: &Url,
    cookie_secure: bool,
    trust_proxy_headers: bool,
) -> AppResult<()> {
    let https = public_origin.scheme() == "https";
    if !allow_unsecure_web {
        if !https {
            return Err(AppError::Config(
                "PUBLIC_ORIGIN must be https unless ALLOW_UNSECURE_WEB=true".into(),
            ));
        }
        if !cookie_secure {
            return Err(AppError::Config(
                "COOKIE_SECURE=false requires ALLOW_UNSECURE_WEB=true".into(),
            ));
        }
        if !trust_proxy_headers {
            return Err(AppError::Config(
                "TRUST_PROXY_HEADERS=false requires ALLOW_UNSECURE_WEB=true (the API needs \
                 X-Forwarded-Proto from the TLS proxy)"
                    .into(),
            ));
        }
        return Ok(());
    }
    if cookie_secure && !https && public_origin.host_str() != Some("localhost") {
        return Err(AppError::Config(
            "COOKIE_SECURE=true requires an https PUBLIC_ORIGIN (or localhost)".into(),
        ));
    }
    Ok(())
}

/// API service configuration.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// `API_BIND_ADDR`, default `0.0.0.0:8080`.
    pub bind_addr: SocketAddr,
    /// `PUBLIC_ORIGIN`: the exact origin users open in the browser, e.g.
    /// `https://scanner.example.com`. Used for the Origin check, WebAuthn and links.
    pub public_origin: Url,
    /// `COOKIE_SECURE` (default true). Only set false for local HTTP development.
    pub cookie_secure: bool,
    /// `ALLOW_UNSECURE_WEB` (default false): accept plain HTTP/ws (local development only; the
    /// UI shows a permanent warning). When false, every request except `/health` and `/config`
    /// must carry `X-Forwarded-Proto: https` from the proxy (ADR 0025).
    pub allow_unsecure_web: bool,
    /// `TRUST_PROXY_HEADERS` (default true): take the client IP from `X-Forwarded-For` as set
    /// by the bundled reverse proxy. Set false when the API is reachable directly.
    pub trust_proxy_headers: bool,
    /// `RUN_MIGRATIONS` (default true): apply pending migrations at startup.
    pub run_migrations: bool,
    /// `MFA_REQUIRED_FOR_USERS` (default false). Admins always need TOTP.
    pub mfa_required_for_users: bool,
    /// `WEBAUTHN_RP_ID` (default: host of `PUBLIC_ORIGIN`).
    pub webauthn_rp_id: String,
    /// `WEBAUTHN_RP_NAME` (default `Code Security Scan`).
    pub webauthn_rp_name: String,
    /// `TOTP_ISSUER` (default `Code Security Scan`).
    pub totp_issuer: String,
    pub sessions: SessionPolicy,
    pub login: LoginPolicy,
    /// `REQUEST_BODY_LIMIT_BYTES` (default 1 MiB).
    pub body_limit_bytes: usize,
    /// `REQUEST_TIMEOUT_SECS` (default 30).
    pub request_timeout: Duration,
    /// `WS_*` limits.
    pub ws: WsLimits,
    /// [`llm_localhost_is_docker_host`], passed to the UI in the public configuration so the
    /// connector form can say where a loopback address goes.
    pub llm_localhost_is_docker_host: bool,
}

impl ApiConfig {
    pub fn from_env() -> AppResult<Self> {
        let public_origin: Url = required("PUBLIC_ORIGIN")?
            .parse()
            .map_err(|_| AppError::Config("PUBLIC_ORIGIN must be an absolute URL".into()))?;
        if public_origin.path() != "/" || public_origin.query().is_some() {
            return Err(AppError::Config(
                "PUBLIC_ORIGIN must be an origin without path".into(),
            ));
        }
        let host = public_origin
            .host_str()
            .ok_or_else(|| AppError::Config("PUBLIC_ORIGIN must have a host".into()))?
            .to_owned();
        let cookie_secure = bool_or("COOKIE_SECURE", true)?;
        let allow_unsecure_web = bool_or("ALLOW_UNSECURE_WEB", false)?;
        let trust_proxy_headers = bool_or("TRUST_PROXY_HEADERS", true)?;
        validate_transport(
            allow_unsecure_web,
            &public_origin,
            cookie_secure,
            trust_proxy_headers,
        )?;
        Ok(Self {
            bind_addr: parse_or("API_BIND_ADDR", SocketAddr::from(([0, 0, 0, 0], 8080)))?,
            webauthn_rp_id: var("WEBAUTHN_RP_ID").unwrap_or(host),
            public_origin,
            cookie_secure,
            allow_unsecure_web,
            trust_proxy_headers,
            run_migrations: bool_or("RUN_MIGRATIONS", true)?,
            mfa_required_for_users: bool_or("MFA_REQUIRED_FOR_USERS", false)?,
            webauthn_rp_name: var("WEBAUTHN_RP_NAME")
                .unwrap_or_else(|| "Code Security Scan".into()),
            totp_issuer: var("TOTP_ISSUER").unwrap_or_else(|| "Code Security Scan".into()),
            sessions: SessionPolicy {
                idle_timeout: secs_or("SESSION_IDLE_TIMEOUT_SECS", 30 * 60)?,
                absolute_timeout: secs_or("SESSION_ABSOLUTE_TIMEOUT_SECS", 12 * 60 * 60)?,
                pending_ttl: secs_or("SESSION_PENDING_TTL_SECS", 10 * 60)?,
            },
            login: LoginPolicy {
                max_failures: parse_or("LOGIN_MAX_FAILURES", 5)?,
                lockout: secs_or("LOGIN_LOCKOUT_SECS", 15 * 60)?,
                max_lockout: secs_or("LOGIN_MAX_LOCKOUT_SECS", 24 * 60 * 60)?,
                ip_max_failures: parse_or("LOGIN_IP_MAX_FAILURES", 30)?,
                ip_window: secs_or("LOGIN_IP_WINDOW_SECS", 15 * 60)?,
                ip_max_passkey_starts: parse_or("LOGIN_IP_MAX_PASSKEY_STARTS", 60)?,
            },
            body_limit_bytes: parse_or("REQUEST_BODY_LIMIT_BYTES", 1024 * 1024)?,
            request_timeout: secs_or("REQUEST_TIMEOUT_SECS", 30)?,
            ws: WsLimits::from_env()?,
            llm_localhost_is_docker_host: llm_localhost_is_docker_host()?,
        })
    }

    /// The `Origin` header value browsers send for this deployment, e.g. `https://host:8443`.
    pub fn origin_header_value(&self) -> String {
        self.public_origin.origin().ascii_serialization()
    }

    /// Session cookie name for the configured security mode.
    pub fn session_cookie_name(&self) -> &'static str {
        if self.cookie_secure {
            api_types::SESSION_COOKIE_SECURE
        } else {
            api_types::SESSION_COOKIE_INSECURE
        }
    }
}

/// Worker configuration.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// `WORKER_ID` (default: hostname-pid), stored in `jobs.locked_by`.
    pub worker_id: String,
    /// `WORKER_QUEUES` comma-separated. Unset: `default` here; the worker binary serves
    /// `default,scan,agent` when the variable is unset (`crates/worker/src/main.rs`).
    pub queues: Vec<String>,
    /// `WORKER_CONCURRENCY` (default 2).
    pub concurrency: usize,
    /// `WORKER_POLL_INTERVAL_MS` (default 1000).
    pub poll_interval: Duration,
    /// `WORKER_LEASE_SECS` (default 300). Running jobs must heartbeat within the lease.
    pub lease: Duration,
}

impl WorkerConfig {
    pub fn from_env() -> AppResult<Self> {
        let default_id = format!(
            "{}-{}",
            var("HOSTNAME").unwrap_or_else(|| "worker".into()),
            std::process::id()
        );
        Self {
            worker_id: var("WORKER_ID").unwrap_or(default_id),
            queues: var("WORKER_QUEUES")
                .unwrap_or_else(|| "default".into())
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect(),
            concurrency: parse_or("WORKER_CONCURRENCY", 2)?,
            poll_interval: Duration::from_millis(parse_or("WORKER_POLL_INTERVAL_MS", 1000)?),
            lease: secs_or("WORKER_LEASE_SECS", 300)?,
        }
        .validated()
    }

    /// Shortest accepted `WORKER_LEASE_SECS` (the heartbeat runs every lease / 3).
    pub const MIN_LEASE: Duration = Duration::from_secs(10);

    /// Rejects values the worker cannot run with: a lease under [`Self::MIN_LEASE`], a zero
    /// poll interval, no queue.
    pub fn validated(self) -> AppResult<Self> {
        if self.lease < Self::MIN_LEASE {
            return Err(AppError::Config(format!(
                "WORKER_LEASE_SECS must be at least {}",
                Self::MIN_LEASE.as_secs()
            )));
        }
        if self.poll_interval.is_zero() {
            return Err(AppError::Config(
                "WORKER_POLL_INTERVAL_MS must be positive".into(),
            ));
        }
        if self.queues.is_empty() {
            return Err(AppError::Config("WORKER_QUEUES names no queue".into()));
        }
        Ok(self)
    }
}

/// Stage-2 worker settings for scans (`docs/design/stage2.md` § 25). Read only by a worker that
/// runs scan queues; stage-1 maintenance jobs need none of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanWorkerConfig {
    /// `BROKER_URL` (default `http://scan-broker:8090`).
    pub broker_url: String,
    /// `BROKER_TOKEN_FILE` (default `/run/secrets/broker_token`): shared bearer token.
    pub broker_token_file: std::path::PathBuf,
    /// `SCAN_SCRATCH_DIR` (default `/var/lib/css/scratch`): clones and per-replica copies.
    pub scratch_dir: std::path::PathBuf,
    /// `SCAN_MAX_REPO_BYTES` (default 2 GiB).
    pub max_repo_bytes: u64,
    /// `SCAN_MAX_FILES` (default 200000).
    pub max_files: u64,
    /// `WORKER_AGENT_CONCURRENCY` (default 8): parallel `scan.task` jobs.
    pub agent_concurrency: usize,
    /// `BENCH_APPS_DIR` (unset outside benchmark runs).
    pub bench_apps_dir: Option<std::path::PathBuf>,
}

impl ScanWorkerConfig {
    pub const DEFAULT_MAX_REPO_BYTES: u64 = 2 * 1024 * 1024 * 1024;

    pub fn from_env() -> AppResult<Self> {
        let cfg = Self {
            broker_url: var("BROKER_URL").unwrap_or_else(|| "http://scan-broker:8090".into()),
            broker_token_file: var("BROKER_TOKEN_FILE")
                .unwrap_or_else(|| "/run/secrets/broker_token".into())
                .into(),
            scratch_dir: var("SCAN_SCRATCH_DIR")
                .unwrap_or_else(|| "/var/lib/css/scratch".into())
                .into(),
            max_repo_bytes: parse_or("SCAN_MAX_REPO_BYTES", Self::DEFAULT_MAX_REPO_BYTES)?,
            max_files: parse_or("SCAN_MAX_FILES", 200_000)?,
            agent_concurrency: parse_or("WORKER_AGENT_CONCURRENCY", 8)?,
            bench_apps_dir: var("BENCH_APPS_DIR").map(Into::into),
        };
        if cfg.agent_concurrency == 0 || cfg.max_files == 0 || cfg.max_repo_bytes == 0 {
            return Err(AppError::Config(
                "WORKER_AGENT_CONCURRENCY, SCAN_MAX_FILES and SCAN_MAX_REPO_BYTES must be positive"
                    .into(),
            ));
        }
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker(lease_secs: u64, poll_ms: u64) -> WorkerConfig {
        WorkerConfig {
            worker_id: "w".into(),
            queues: vec!["default".into()],
            concurrency: 1,
            poll_interval: Duration::from_millis(poll_ms),
            lease: Duration::from_secs(lease_secs),
        }
    }

    #[test]
    fn transport_requires_tls_unless_allow_unsecure_web() {
        let https: Url = "https://scanner.example.com".parse().unwrap();
        let local_http: Url = "http://localhost:8080".parse().unwrap();
        let lan_http: Url = "http://scanner.lan".parse().unwrap();
        // ALLOW_UNSECURE_WEB=false: https + secure cookies + proxy headers, nothing else.
        assert!(validate_transport(false, &https, true, true).is_ok());
        assert!(validate_transport(false, &local_http, true, true).is_err());
        assert!(validate_transport(false, &local_http, false, true).is_err());
        assert!(validate_transport(false, &https, false, true).is_err());
        assert!(validate_transport(false, &https, true, false).is_err());
        // ALLOW_UNSECURE_WEB=true: plain HTTP allowed; secure cookies over http only on localhost.
        assert!(validate_transport(true, &local_http, false, false).is_ok());
        assert!(validate_transport(true, &lan_http, false, true).is_ok());
        assert!(validate_transport(true, &local_http, true, true).is_ok());
        assert!(validate_transport(true, &lan_http, true, true).is_err());
        assert!(validate_transport(true, &https, true, true).is_ok());
    }

    #[test]
    fn worker_config_rejects_unusable_lease_and_poll_interval() {
        assert!(worker(300, 1000).validated().is_ok());
        assert!(worker(10, 1).validated().is_ok());
        assert!(worker(0, 1000).validated().is_err());
        assert!(worker(9, 1000).validated().is_err());
        assert!(worker(300, 0).validated().is_err());
        let mut no_queue = worker(300, 1000);
        no_queue.queues.clear();
        assert!(no_queue.validated().is_err());
    }
}
