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
        if cookie_secure && public_origin.scheme() != "https" && host != "localhost" {
            return Err(AppError::Config(
                "COOKIE_SECURE=true requires an https PUBLIC_ORIGIN (or localhost)".into(),
            ));
        }
        Ok(Self {
            bind_addr: parse_or("API_BIND_ADDR", SocketAddr::from(([0, 0, 0, 0], 8080)))?,
            webauthn_rp_id: var("WEBAUTHN_RP_ID").unwrap_or(host),
            public_origin,
            cookie_secure,
            trust_proxy_headers: bool_or("TRUST_PROXY_HEADERS", true)?,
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
    /// `WORKER_QUEUES` comma-separated (default `default`).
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
