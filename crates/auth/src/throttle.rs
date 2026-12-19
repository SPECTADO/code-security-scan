//! Login throttling and account lockout.
//!
//! Guards, checked **before** verifying the credential they protect:
//! 1. **Per IP**: more than `ip_max_failures` failed attempts (any step, any username) within
//!    `ip_window` -> `429 too_many_requests` (counted in `login_attempts`). Passwordless
//!    challenges (`POST /auth/passkey/start`) are capped separately per IP
//!    (`ip_max_passkey_starts`), because starting one never fails.
//! 2. **Per account, two counters** ([`Counter`]), each locking at every `max_failures`
//!    failures for `lockout`, doubling per further lock up to `max_lockout` (`423
//!    account_locked`):
//!    - [`Counter::Password`] (`users.failed_login_count` / `locked_until`): wrong passwords at
//!      `POST /auth/login`. Anyone who knows a username can drive it, so it blocks only that
//!      endpoint: a user-verified passkey (passwordless), a pending second factor and the
//!      session-bound steps are not blocked by it.
//!    - [`Counter::Factor`] (`factor_failed_count` / `factor_locked_until`): failures that need
//!      a proven first factor or a session (second factor, step-up re-authentication, password
//!      change, passwordless assertion of a known credential), so a stolen password cannot be
//!      used to brute-force TOTP. It blocks those steps and, after a *correct* password, the
//!      password login.
//!
//!    A completed login (all factors) resets both counters; admins (and `scanctl`) can unlock.
//!
//! A login name's existence is never revealed: names that do not resolve to an enabled local
//! account have a **shadow** password counter (`login_shadow_lockouts`, keyed by an HMAC of the
//! name) with the same policy, so they lock and answer `423` exactly like a real account, and
//! every answer of `POST /auth/login` (401 or 423, known or unknown name) costs one argon2
//! verification (`password::verify_dummy` where no real hash is checked).

use std::net::IpAddr;
use std::time::Duration;

use api_types::ErrorCode;
use app_core::config::LoginPolicy;
use app_core::{AppError, AppResult};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

/// `login_attempts.step` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptStep {
    Password,
    Totp,
    RecoveryCode,
    Passkey,
    Passwordless,
    /// `POST /auth/passkey/start` (always recorded as succeeded; capped per IP).
    PasswordlessStart,
    Setup,
}

/// Which per-account failure counter an attempt counts against (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    Password,
    Factor,
}

impl Counter {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Factor => "factor",
        }
    }
}

impl AttemptStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
            Self::Passkey => "passkey",
            Self::Passwordless => "passwordless",
            Self::PasswordlessStart => "passwordless_start",
            Self::Setup => "setup",
        }
    }
}

/// Per-IP guard: fails with `429 too_many_requests` when `ip` has at least
/// `policy.ip_max_failures` failed attempts within `policy.ip_window`. Requests without a known
/// client IP are not limited here (the account lockout still applies).
pub async fn check_ip(
    conn: &mut PgConnection,
    policy: &LoginPolicy,
    ip: Option<IpAddr>,
) -> AppResult<()> {
    let Some(ip) = ip else {
        return Ok(());
    };
    let (failures, retry_after): (i64, Option<f64>) = sqlx::query_as(
        "SELECT count(*),
                EXTRACT(EPOCH FROM (min(created_at) + make_interval(secs => $2) - now()))::float8
         FROM login_attempts
         WHERE ip = $1::inet AND NOT succeeded AND created_at > now() - make_interval(secs => $2)",
    )
    .bind(ip.to_string())
    .bind(policy.ip_window.as_secs_f64())
    .fetch_one(conn)
    .await?;
    if failures >= i64::from(policy.ip_max_failures.max(1)) {
        let secs = retry_after.unwrap_or(1.0).ceil().max(1.0) as u64;
        return Err(AppError::throttled(ErrorCode::TooManyRequests, secs));
    }
    Ok(())
}

/// Per-IP cap on passwordless challenges: `429 too_many_requests` when `ip` started at least
/// `policy.ip_max_passkey_starts` within `policy.ip_window`. Requests without a known client IP
/// are not limited here.
pub async fn check_passkey_starts(
    conn: &mut PgConnection,
    policy: &LoginPolicy,
    ip: Option<IpAddr>,
) -> AppResult<()> {
    let Some(ip) = ip else {
        return Ok(());
    };
    let (starts, retry_after): (i64, Option<f64>) = sqlx::query_as(
        "SELECT count(*),
                EXTRACT(EPOCH FROM (min(created_at) + make_interval(secs => $2) - now()))::float8
         FROM login_attempts
         WHERE ip = $1::inet AND step = 'passwordless_start'
           AND created_at > now() - make_interval(secs => $2)",
    )
    .bind(ip.to_string())
    .bind(policy.ip_window.as_secs_f64())
    .fetch_one(conn)
    .await?;
    if starts >= i64::from(policy.ip_max_passkey_starts.max(1)) {
        let secs = retry_after.unwrap_or(1.0).ceil().max(1.0) as u64;
        return Err(AppError::throttled(ErrorCode::TooManyRequests, secs));
    }
    Ok(())
}

/// Appends a row to `login_attempts` (per-IP throttling and forensics). `username` is the real
/// username of a resolved account, or the keyed-hash label of an unknown login name: raw login
/// input is never stored (it is often a mistyped password).
pub async fn record_attempt(
    conn: &mut PgConnection,
    username: Option<&str>,
    user_id: Option<Uuid>,
    ip: Option<IpAddr>,
    step: AttemptStep,
    succeeded: bool,
) -> AppResult<()> {
    let username_lower = username.map(|u| {
        u.trim()
            .to_lowercase()
            .chars()
            .take(128)
            .collect::<String>()
    });
    sqlx::query(
        "INSERT INTO login_attempts (username_lower, user_id, ip, step, succeeded)
         VALUES ($1, $2, $3::inet, $4, $5)",
    )
    .bind(username_lower)
    .bind(user_id)
    .bind(ip.map(|ip| ip.to_string()))
    .bind(step.as_str())
    .bind(succeeded)
    .execute(conn)
    .await?;
    Ok(())
}

/// `423 account_locked` when `locked_until` lies in the future.
pub fn ensure_not_locked(
    locked_until: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> AppResult<()> {
    match locked_for(locked_until, now) {
        Some(secs) => Err(AppError::throttled(ErrorCode::AccountLocked, secs)),
        None => Ok(()),
    }
}

/// Decision for an account that just failed an attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureOutcome {
    /// Increment the counter, no lock yet.
    Count { new_count: i32 },
    /// Lock until the given time.
    Lock {
        new_count: i32,
        until: OffsetDateTime,
    },
}

/// Computes what to do after a failed attempt given the current counter.
/// The lock duration doubles for every `max_failures` further failures.
pub fn on_failure(policy: &LoginPolicy, current_count: i32, now: OffsetDateTime) -> FailureOutcome {
    let new_count = current_count.saturating_add(1);
    let max = policy.max_failures.max(1) as i32;
    if new_count < max || new_count % max != 0 {
        return FailureOutcome::Count { new_count };
    }
    let exponent = (new_count / max - 1).clamp(0, 16) as u32;
    let secs = policy
        .lockout
        .as_secs()
        .saturating_mul(1u64 << exponent)
        .min(policy.max_lockout.as_secs());
    FailureOutcome::Lock {
        new_count,
        until: now + Duration::from_secs(secs),
    }
}

/// Seconds the caller must wait if the account is currently locked.
pub fn locked_for(locked_until: Option<OffsetDateTime>, now: OffsetDateTime) -> Option<u64> {
    locked_until
        .filter(|t| *t > now)
        .map(|t| (t - now).whole_seconds().max(1) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> LoginPolicy {
        LoginPolicy {
            max_failures: 3,
            lockout: Duration::from_secs(60),
            max_lockout: Duration::from_secs(200),
            ip_max_failures: 10,
            ip_window: Duration::from_secs(60),
            ip_max_passkey_starts: 10,
        }
    }

    #[test]
    fn locks_and_backs_off() {
        let now = OffsetDateTime::UNIX_EPOCH;
        assert_eq!(
            on_failure(&policy(), 0, now),
            FailureOutcome::Count { new_count: 1 }
        );
        assert_eq!(
            on_failure(&policy(), 2, now),
            FailureOutcome::Lock {
                new_count: 3,
                until: now + Duration::from_secs(60)
            }
        );
        assert_eq!(
            on_failure(&policy(), 3, now),
            FailureOutcome::Count { new_count: 4 }
        );
        assert_eq!(
            on_failure(&policy(), 5, now),
            FailureOutcome::Lock {
                new_count: 6,
                until: now + Duration::from_secs(120)
            }
        );
        assert_eq!(
            on_failure(&policy(), 8, now),
            FailureOutcome::Lock {
                new_count: 9,
                until: now + Duration::from_secs(200)
            }
        );
    }

    #[test]
    fn locked_for_reports_remaining() {
        let now = OffsetDateTime::UNIX_EPOCH;
        assert_eq!(
            locked_for(Some(now + Duration::from_secs(30)), now),
            Some(30)
        );
        assert_eq!(locked_for(Some(now), now), None);
        assert_eq!(locked_for(None, now), None);
    }
}
