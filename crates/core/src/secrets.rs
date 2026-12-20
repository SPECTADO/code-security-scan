//! Encrypted values in the `secrets` table.
//!
//! Every encrypted value in the database lives here, referenced by id from the owning row
//! (`totp_credentials.secret_id`, `github_credentials.token_secret_id`, later LLM keys and test
//! accounts). The AAD is `"<purpose>:<secret id>"`, so a ciphertext copied to another row or
//! purpose fails to decrypt. Plaintext never leaves the server through the API.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::RequestContext;
use crate::audit::{self, Actor, AuditEvent};
use crate::crypto::{Keyring, Sealed};
use crate::error::{AppError, AppResult};

/// Rows re-encrypted per transaction by [`reencrypt_all`].
pub const REENCRYPT_BATCH: i64 = 100;

/// What a secret is used for (`secrets.purpose`). Extend together with the CHECK constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPurpose {
    TotpSeed,
    GithubToken,
    /// An LLM connector's API key (stage 2, `llm_connectors.key_secret_id`). Written by the API,
    /// decrypted only by the worker for the duration of a call (`docs/design/stage2.md` § 4.8).
    LlmApiKey,
    /// A private package registry token (stage 2, `project_registries.token_secret_id`, ADR 0038
    /// D9). Written by the API (admin + step-up), decrypted only by the worker for the install
    /// step of a scan (`docs/design/stage2.md` § 7.8).
    RegistryToken,
}

impl SecretPurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TotpSeed => "totp_seed",
            Self::GithubToken => "github_token",
            Self::LlmApiKey => "llm_api_key",
            Self::RegistryToken => "registry_token",
        }
    }

    fn parse(s: &str) -> AppResult<Self> {
        match s {
            "totp_seed" => Ok(Self::TotpSeed),
            "github_token" => Ok(Self::GithubToken),
            "llm_api_key" => Ok(Self::LlmApiKey),
            "registry_token" => Ok(Self::RegistryToken),
            other => Err(AppError::Internal(format!(
                "unknown secret purpose {other}"
            ))),
        }
    }
}

fn aad(purpose: SecretPurpose, id: Uuid) -> Vec<u8> {
    format!("{}:{}", purpose.as_str(), id).into_bytes()
}

/// Encrypts and inserts a new secret, returning its id. Use inside the transaction that also
/// writes the owning row.
pub async fn create(
    conn: &mut PgConnection,
    keyring: &Keyring,
    purpose: SecretPurpose,
    plaintext: &[u8],
) -> AppResult<Uuid> {
    let id = Uuid::new_v4();
    let sealed = keyring.seal(plaintext, &aad(purpose, id))?;
    sqlx::query("INSERT INTO secrets (id, purpose, key_id, ciphertext) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(purpose.as_str())
        .bind(&sealed.key_id)
        .bind(&sealed.ciphertext)
        .execute(conn)
        .await?;
    Ok(id)
}

/// Decrypts a secret. Fails with `not_found` if the id does not exist for this purpose.
pub async fn read(
    conn: &mut PgConnection,
    keyring: &Keyring,
    purpose: SecretPurpose,
    id: Uuid,
) -> AppResult<Vec<u8>> {
    let row: Option<(String, Vec<u8>)> =
        sqlx::query_as("SELECT key_id, ciphertext FROM secrets WHERE id = $1 AND purpose = $2")
            .bind(id)
            .bind(purpose.as_str())
            .fetch_optional(conn)
            .await?;
    let (key_id, ciphertext) = row.ok_or_else(AppError::not_found)?;
    Ok(keyring.open(&Sealed { key_id, ciphertext }, &aad(purpose, id))?)
}

/// Replaces the plaintext of an existing secret (re-encrypted with the active key).
pub async fn replace(
    conn: &mut PgConnection,
    keyring: &Keyring,
    purpose: SecretPurpose,
    id: Uuid,
    plaintext: &[u8],
) -> AppResult<()> {
    let sealed = keyring.seal(plaintext, &aad(purpose, id))?;
    let res = sqlx::query(
        "UPDATE secrets SET key_id = $3, ciphertext = $4 WHERE id = $1 AND purpose = $2",
    )
    .bind(id)
    .bind(purpose.as_str())
    .bind(&sealed.key_id)
    .bind(&sealed.ciphertext)
    .execute(conn)
    .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found());
    }
    Ok(())
}

/// Deletes a secret. The owning row must be deleted first (FK is `ON DELETE RESTRICT`).
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM secrets WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Re-encrypts every secret not sealed with the active key. Returns the number re-encrypted.
/// Processes rows in small transactions so it can run while the system is live; every committed
/// batch writes its own `secrets.reencrypted` audit entry (count, source key ids, target key id)
/// in the same transaction, so a run that fails half-way still leaves an exact trail of what it
/// changed. Stops at the first secret it cannot open (unknown key id or wrong key).
pub async fn reencrypt_all(
    pool: &PgPool,
    keyring: &Keyring,
    actor: &Actor,
    ctx: &RequestContext,
) -> AppResult<u64> {
    reencrypt_all_in_batches(pool, keyring, actor, ctx, REENCRYPT_BATCH).await
}

/// [`reencrypt_all`] with a custom batch size (tests).
pub async fn reencrypt_all_in_batches(
    pool: &PgPool,
    keyring: &Keyring,
    actor: &Actor,
    ctx: &RequestContext,
    batch_size: i64,
) -> AppResult<u64> {
    let mut total = 0u64;
    loop {
        let mut tx = pool.begin().await?;
        let rows: Vec<(Uuid, String, String, Vec<u8>)> = sqlx::query_as(
            "SELECT id, purpose, key_id, ciphertext FROM secrets WHERE key_id <> $1
             ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED",
        )
        .bind(keyring.active_key_id())
        .bind(batch_size.max(1))
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            tx.commit().await?;
            return Ok(total);
        }
        let mut from_key_ids: Vec<String> = Vec::new();
        let count = rows.len();
        for (id, purpose_str, key_id, ciphertext) in rows {
            let purpose = SecretPurpose::parse(&purpose_str)?;
            let a = aad(purpose, id);
            if !from_key_ids.contains(&key_id) {
                from_key_ids.push(key_id.clone());
            }
            let plain = keyring.open(&Sealed { key_id, ciphertext }, &a)?;
            let sealed = keyring.seal(&plain, &a)?;
            sqlx::query("UPDATE secrets SET key_id = $2, ciphertext = $3 WHERE id = $1")
                .bind(id)
                .bind(&sealed.key_id)
                .bind(&sealed.ciphertext)
                .execute(&mut *tx)
                .await?;
        }
        from_key_ids.sort();
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(
                actor.clone(),
                api_types::audit::actions::SECRETS_REENCRYPTED,
            )
            .summary(serde_json::json!({
                "count": count,
                "from_key_ids": from_key_ids,
                "key_id": keyring.active_key_id(),
            })),
        )
        .await?;
        tx.commit().await?;
        total += count as u64;
    }
}

const KEY_CHECK_PLAINTEXT: &[u8] = b"code-security-scan master key check v1";

fn key_check_aad(key_id: &str) -> Vec<u8> {
    format!("master-key-check:{key_id}").into_bytes()
}

fn key_mismatch(key_id: &str) -> AppError {
    AppError::Config(format!(
        "master key {key_id:?} does not match the key this database was encrypted with \
         (wrong MASTER_KEY / MASTER_KEYS_RETIRED for this id?)"
    ))
}

/// Startup check of the keyring against the database (api and `scanctl reencrypt-secrets` call
/// it before using any secret):
/// 1. every key id used by a row in `secrets` must be in the keyring;
/// 2. every key in the keyring must open its check value in `master_key_checks`. The check value
///    is written the first time a key id is seen; for a key id that already sealed secrets before
///    the check existed, one of those secrets must decrypt first.
///
/// Fails with a configuration error, so a wrong key under a known id (restored from the wrong
/// backup, regenerated) stops the service instead of failing every decryption and sealing new
/// secrets with a different key under the same id.
pub async fn verify_keyring(pool: &PgPool, keyring: &Keyring) -> AppResult<()> {
    let mut conn = pool.acquire().await?;
    let used: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT key_id FROM secrets ORDER BY key_id")
            .fetch_all(&mut *conn)
            .await?;
    let missing: Vec<&String> = used.iter().filter(|id| !keyring.has_key(id)).collect();
    if !missing.is_empty() {
        return Err(AppError::Config(format!(
            "secrets are sealed with key ids {missing:?} that are not configured \
             (add them to MASTER_KEYS_RETIRED)"
        )));
    }
    for key_id in keyring.key_ids() {
        if let Some(stored) = load_key_check(&mut conn, key_id).await? {
            check_key(keyring, key_id, stored)?;
            continue;
        }
        let legacy: Option<(Uuid, String, Vec<u8>)> = sqlx::query_as(
            "SELECT id, purpose, ciphertext FROM secrets WHERE key_id = $1 ORDER BY id LIMIT 1",
        )
        .bind(key_id)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some((id, purpose, ciphertext)) = legacy {
            let sealed = Sealed {
                key_id: key_id.to_owned(),
                ciphertext,
            };
            keyring
                .open(&sealed, &aad(SecretPurpose::parse(&purpose)?, id))
                .map_err(|_| key_mismatch(key_id))?;
        }
        let check = keyring.seal_with(key_id, KEY_CHECK_PLAINTEXT, &key_check_aad(key_id))?;
        sqlx::query(
            "INSERT INTO master_key_checks (key_id, check_value) VALUES ($1, $2)
             ON CONFLICT (key_id) DO NOTHING",
        )
        .bind(key_id)
        .bind(&check.ciphertext)
        .execute(&mut *conn)
        .await?;
        // Another process may have written it first: verify whatever is stored now.
        let stored = load_key_check(&mut conn, key_id)
            .await?
            .ok_or_else(|| AppError::Internal("master key check value vanished".into()))?;
        check_key(keyring, key_id, stored)?;
    }
    Ok(())
}

async fn load_key_check(conn: &mut PgConnection, key_id: &str) -> AppResult<Option<Vec<u8>>> {
    Ok(
        sqlx::query_scalar("SELECT check_value FROM master_key_checks WHERE key_id = $1")
            .bind(key_id)
            .fetch_optional(conn)
            .await?,
    )
}

fn check_key(keyring: &Keyring, key_id: &str, ciphertext: Vec<u8>) -> AppResult<()> {
    let sealed = Sealed {
        key_id: key_id.to_owned(),
        ciphertext,
    };
    match keyring.open(&sealed, &key_check_aad(key_id)) {
        Ok(plain) if plain == KEY_CHECK_PLAINTEXT => Ok(()),
        _ => Err(key_mismatch(key_id)),
    }
}
