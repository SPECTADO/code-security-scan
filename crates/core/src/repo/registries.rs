//! `project_registries`: private package registries of a project (ADR 0038 D9,
//! `docs/design/stage2.md` § 3.3, § 7.8). WP8 implements the CRUD behind
//! `projects.registries.*` (admin + step-up; the token is written through `secrets` with
//! [`crate::secrets::SecretPurpose::RegistryToken`] and never returned); WP5 implements
//! [`for_scan`], which decrypts the tokens for the install step of one scan.

use sqlx::{Connection, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Keyring;
use crate::domain::RegistryKind;
use crate::error::{self, AppError, AppResult};
use crate::secrets::{self, SecretPurpose};

/// Most registries per project (checked by the API).
pub const MAX_PER_PROJECT: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub kind: RegistryKind,
    /// Canonical https URL (`net_policy::validate_base_url` without private networks).
    pub url: String,
    pub scope: Option<String>,
    pub token_secret_id: Option<Uuid>,
    pub token_hint: Option<String>,
    pub updated_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// A validated `projects.registries.put` (the API checked URL, scope and limits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryInput {
    /// `None` creates a registry.
    pub id: Option<Uuid>,
    pub project_id: Uuid,
    pub kind: RegistryKind,
    pub url: String,
    pub scope: Option<String>,
    /// `None`: keep the stored token, unless `kind`, `url` or `scope` changes, which clears it;
    /// `Some(None)`: remove it; `Some(Some(t))`: store `t` (encrypted, purpose `registry_token`).
    pub token: Option<Option<String>>,
    pub by: Uuid,
}

/// A token for the install step. `Debug` never prints the token.
#[derive(Clone, PartialEq, Eq)]
pub struct RegistryToken(pub String);

impl std::fmt::Debug for RegistryToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RegistryToken(«redacted»)")
    }
}

/// One registry as the install step of a scan needs it (decrypted token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRegistry {
    pub kind: RegistryKind,
    pub url: String,
    pub scope: Option<String>,
    pub token: Option<RegistryToken>,
}

const COLUMNS: &str = "id, project_id, kind, url, scope, token_secret_id, token_hint, \
    updated_by, created_at, updated_at";

#[derive(FromRow)]
struct RegistryDb {
    id: Uuid,
    project_id: Uuid,
    kind: String,
    url: String,
    scope: Option<String>,
    token_secret_id: Option<Uuid>,
    token_hint: Option<String>,
    updated_by: Option<Uuid>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl RegistryDb {
    fn into_row(self) -> AppResult<RegistryRow> {
        Ok(RegistryRow {
            id: self.id,
            project_id: self.project_id,
            kind: RegistryKind::parse(&self.kind).ok_or_else(|| {
                AppError::Internal(format!("unknown registry kind {:?} in database", self.kind))
            })?,
            url: self.url,
            scope: self.scope,
            token_secret_id: self.token_secret_id,
            token_hint: self.token_hint,
            updated_by: self.updated_by,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// Last four characters of a token (the API requires tokens of at least 8 characters).
pub fn token_hint(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    chars[chars.len().saturating_sub(4)..].iter().collect()
}

/// The project's registries by kind, then creation time.
pub async fn list(pool: &PgPool, project_id: Uuid) -> AppResult<Vec<RegistryRow>> {
    sqlx::query_as::<_, RegistryDb>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM project_registries WHERE project_id = $1 \
         ORDER BY kind, created_at, id"
    )))
    .bind(project_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(RegistryDb::into_row)
    .collect()
}

fn map_write(e: sqlx::Error) -> AppError {
    if error::is_unique_violation(&e, Some("project_registries_uq")) {
        return AppError::invalid_field("scope", "taken");
    }
    if error::is_check_violation(&e, Some("project_registries_scope")) {
        return AppError::invalid_field("scope", "invalid_format");
    }
    if error::is_check_violation(&e, None) {
        return AppError::invalid_field("url", "invalid_format");
    }
    if error::is_foreign_key_violation(&e) {
        return AppError::not_found();
    }
    e.into()
}

/// Creates or replaces a registry; returns the row before (if any) and after. `not_found` when
/// `input.id` names a registry of another project; `validation_failed` (`scope` `taken`) for a
/// second registry with the same kind and scope; `validation_failed` (`registries`
/// `too_many`) beyond [`MAX_PER_PROJECT`] (counted under a per-project lock). The token is
/// sealed in the same transaction; the cleanup trigger deletes a replaced or cleared secret.
pub async fn upsert(
    conn: &mut PgConnection,
    keyring: &Keyring,
    input: &RegistryInput,
) -> AppResult<(Option<RegistryRow>, RegistryRow)> {
    let mut tx = conn.begin().await?;
    super::findings::advisory_lock(&mut tx, "project_registries", input.project_id).await?;
    let before = match input.id {
        None => {
            let n: i64 =
                sqlx::query_scalar("SELECT count(*) FROM project_registries WHERE project_id = $1")
                    .bind(input.project_id)
                    .fetch_one(&mut *tx)
                    .await?;
            if n >= MAX_PER_PROJECT as i64 {
                return Err(AppError::invalid_field("registries", "too_many"));
            }
            None
        }
        Some(id) => Some(
            sqlx::query_as::<_, RegistryDb>(sqlx::AssertSqlSafe(format!(
                "SELECT {COLUMNS} FROM project_registries WHERE id = $1 AND project_id = $2 \
                 FOR UPDATE"
            )))
            .bind(id)
            .bind(input.project_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(AppError::not_found)?
            .into_row()?,
        ),
    };
    // The token never follows a changed address (§ 7.8).
    let address_changed = before
        .as_ref()
        .is_some_and(|b| b.kind != input.kind || b.url != input.url || b.scope != input.scope);
    let token: Option<(Option<Uuid>, Option<String>)> = match &input.token {
        Some(Some(t)) => {
            let id = secrets::create(&mut tx, keyring, SecretPurpose::RegistryToken, t.as_bytes())
                .await?;
            Some((Some(id), Some(token_hint(t))))
        }
        Some(None) => Some((None, None)),
        None if address_changed => Some((None, None)),
        None => None,
    };
    let after = match &before {
        None => {
            let (secret, hint) = token.unwrap_or((None, None));
            sqlx::query_as::<_, RegistryDb>(sqlx::AssertSqlSafe(format!(
                "INSERT INTO project_registries (project_id, kind, url, scope, token_secret_id, \
                   token_hint, created_by, updated_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $7) \
                 RETURNING {COLUMNS}"
            )))
            .bind(input.project_id)
            .bind(input.kind.as_str())
            .bind(&input.url)
            .bind(&input.scope)
            .bind(secret)
            .bind(hint)
            .bind(input.by)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_write)?
        }
        Some(b) => {
            let (set_token, secret, hint) = match token {
                Some((s, h)) => (true, s, h),
                None => (false, b.token_secret_id, b.token_hint.clone()),
            };
            sqlx::query_as::<_, RegistryDb>(sqlx::AssertSqlSafe(format!(
                "UPDATE project_registries SET kind = $2, url = $3, scope = $4, \
                   token_secret_id = CASE WHEN $5 THEN $6 ELSE token_secret_id END, \
                   token_hint = CASE WHEN $5 THEN $7 ELSE token_hint END, updated_by = $8 \
                 WHERE id = $1 RETURNING {COLUMNS}"
            )))
            .bind(b.id)
            .bind(input.kind.as_str())
            .bind(&input.url)
            .bind(&input.scope)
            .bind(set_token)
            .bind(secret)
            .bind(hint)
            .bind(input.by)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_write)?
        }
    }
    .into_row()?;
    tx.commit().await?;
    Ok((before, after))
}

/// Deletes a registry (the trigger deletes its token); returns the deleted row.
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<RegistryRow>> {
    sqlx::query_as::<_, RegistryDb>(sqlx::AssertSqlSafe(format!(
        "DELETE FROM project_registries WHERE id = $1 RETURNING {COLUMNS}"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .map(RegistryDb::into_row)
    .transpose()
}

/// The project's registries with decrypted tokens, for the install step of one scan (worker).
pub async fn for_scan(
    conn: &mut PgConnection,
    keyring: &Keyring,
    project_id: Uuid,
) -> AppResult<Vec<ScanRegistry>> {
    // WP5: decrypts each token (secret purpose `registry_token`, readable by the worker under
    // RLS, § 3.9). Ordered by kind, scope and id so the install step is deterministic.
    let rows: Vec<(String, String, Option<String>, Option<Uuid>)> = sqlx::query_as(
        "SELECT kind, url, scope, token_secret_id FROM project_registries WHERE project_id = $1 \
         ORDER BY kind, scope NULLS FIRST, id",
    )
    .bind(project_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (kind, url, scope, secret) in rows {
        let kind = RegistryKind::parse(&kind).ok_or_else(|| {
            crate::AppError::Internal(format!("unknown registry kind {kind:?} in database"))
        })?;
        let token = match secret {
            Some(id) => {
                let plain = crate::secrets::read(
                    conn,
                    keyring,
                    crate::secrets::SecretPurpose::RegistryToken,
                    id,
                )
                .await?;
                Some(RegistryToken(String::from_utf8(plain).map_err(|_| {
                    crate::AppError::Internal("stored registry token is not valid UTF-8".into())
                })?))
            }
            None => None,
        };
        out.push(ScanRegistry {
            kind,
            url,
            scope,
            token,
        });
    }
    Ok(out)
}
