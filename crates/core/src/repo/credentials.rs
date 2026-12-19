//! Deletion of a user's credentials across the authentication tables.
//!
//! The `auth` crate owns reading and writing credentials; these helpers exist so every path that
//! removes credentials (TOTP disable and enrolment restart, admin MFA reset, `scanctl reset-mfa`,
//! user deletion) removes the same set of rows and never leaves an orphaned `secrets` row
//! (ADR 0011). The TOTP seed's secret is deleted by the `totp_credentials_secret_cleanup`
//! trigger in the same statement, so it can never outlive its credential row.

use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::error::AppResult;

/// What [`delete_mfa`] or [`delete_all`] removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemovedCredentials {
    pub password: bool,
    pub totp: bool,
    pub recovery_codes: u64,
    pub passkeys: u64,
    pub webauthn_challenges: u64,
}

/// Deletes the user's TOTP credential (confirmed or not) together with its `secrets` row.
/// Recovery codes are left alone. Returns `false` if the user had no TOTP credential.
///
/// Used for an enrolment restart (after checking the credential is unconfirmed).
pub async fn delete_totp(conn: &mut PgConnection, user_id: Uuid) -> AppResult<bool> {
    let res = sqlx::query("DELETE FROM totp_credentials WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    Ok(res.rows_affected() > 0)
}

/// Deletes the TOTP credential (with its secret) and all recovery codes, atomically.
/// Returns `false` if the user had no TOTP credential (recovery codes are deleted regardless).
///
/// Used by `POST /me/totp/disable`.
pub async fn delete_totp_and_recovery_codes(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> AppResult<bool> {
    let mut tx = conn.begin().await?;
    let had_totp = delete_totp(&mut tx, user_id).await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(had_totp)
}

/// Deletes every second factor of the user: TOTP (with its secret), recovery codes, passkeys and
/// pending WebAuthn challenges, atomically. The password is kept.
///
/// Used by `POST /users/{id}/reset-mfa` and `scanctl reset-mfa`; sessions are revoked by the
/// caller.
pub async fn delete_mfa(conn: &mut PgConnection, user_id: Uuid) -> AppResult<RemovedCredentials> {
    let mut tx = conn.begin().await?;
    let removed = delete_mfa_inner(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(removed)
}

/// Deletes every credential of the user (password hash plus everything [`delete_mfa`] removes),
/// atomically. Used by user deletion.
pub async fn delete_all(conn: &mut PgConnection, user_id: Uuid) -> AppResult<RemovedCredentials> {
    let mut tx = conn.begin().await?;
    let mut removed = delete_mfa_inner(&mut tx, user_id).await?;
    removed.password = sqlx::query("DELETE FROM password_credentials WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        > 0;
    tx.commit().await?;
    Ok(removed)
}

async fn delete_mfa_inner(conn: &mut PgConnection, user_id: Uuid) -> AppResult<RemovedCredentials> {
    let totp = delete_totp(conn, user_id).await?;
    let recovery_codes = sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    let passkeys = sqlx::query("DELETE FROM passkey_credentials WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    let webauthn_challenges = sqlx::query("DELETE FROM webauthn_challenges WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    Ok(RemovedCredentials {
        password: false,
        totp,
        recovery_codes,
        passkeys,
        webauthn_challenges,
    })
}
