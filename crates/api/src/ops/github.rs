//! GitHub credentials (admin only). The token is write-only: it is stored encrypted and never
//! returned, logged or audited (only its last 4 characters, `token_hint`). Every request that
//! carries a token, and every delete, needs a recent step-up re-authentication (ADR 0012).

use api_types::audit::actions;
use api_types::github::{
    CreateGithubCredentialRequest, GithubCredential, UpdateGithubCredentialParams,
};
use api_types::{IdParams, NoParams, OkResponse};
use app_core::audit::{self, AuditEvent};
use app_core::domain::jobs::credential_check_job;
use app_core::repo::github_credentials::{self, GithubCredentialPatch};
use app_core::{AppError, AppResult, RequestContext};
use sqlx::PgConnection;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::extract::Authenticated;
use crate::github_check::{self, CheckResult};
use crate::state::{AppState, Audience};
use crate::{dto, validate};

/// Plausibility check of the token format (fine-grained `github_pat_…` and classic `ghp_…`
/// tokens are alphanumeric plus `_`). The optional live check is in [`github_check`].
fn token_ok(t: &str) -> bool {
    (20..=255).contains(&t.len()) && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn ts(t: Option<OffsetDateTime>) -> serde_json::Value {
    t.and_then(|t| t.format(&Rfc3339).ok()).into()
}

/// Runs the optional live check (outside any transaction; it does network I/O).
async fn live_check(state: &AppState, token: &str) -> Option<CheckResult> {
    let cfg = state.github_check.clone()?;
    let result = github_check::check_token(cfg, token.to_owned()).await;
    if let CheckResult::Inconclusive(reason) = &result {
        tracing::info!(%reason, "GitHub token check inconclusive; credential stays unchecked");
    }
    Some(result)
}

/// Stores a conclusive check result on the credential (same transaction as the write).
async fn store_check(
    conn: &mut PgConnection,
    id: Uuid,
    result: Option<&CheckResult>,
) -> app_core::AppResult<Option<&'static str>> {
    let Some(CheckResult::Checked { status, details }) = result else {
        return Ok(None);
    };
    sqlx::query(
        "UPDATE github_credentials
         SET check_status = $2, check_details = $3, last_checked_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(*status)
    .bind(details)
    .execute(conn)
    .await?;
    Ok(Some(status))
}

async fn load_dto(state: &AppState, id: Uuid) -> AppResult<GithubCredential> {
    let v = github_credentials::get(&state.pool, id)
        .await?
        .ok_or_else(AppError::not_found)?;
    Ok(dto::github_credential(&v))
}

/// `github_credentials.list` (admin).
pub async fn list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<Vec<GithubCredential>> {
    who.require_admin()?;
    let views = github_credentials::list(&state.pool).await?;
    Ok(views.iter().map(dto::github_credential).collect())
}

/// `github_credentials.get` (admin).
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: IdParams,
) -> AppResult<GithubCredential> {
    who.require_admin()?;
    load_dto(state, p.id).await
}

/// `github_credentials.create` (admin+reauth).
pub async fn create(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    req: CreateGithubCredentialRequest,
) -> AppResult<GithubCredential> {
    who.require_admin()?;
    who.require_recent_auth(state).await?;
    let mut v = validate::Validator::new();
    v.check(validate::label(&req.name, 128), "name", "invalid_format")
        .check(token_ok(&req.token), "token", "invalid_format")
        .check(
            req.description
                .as_deref()
                .is_none_or(|d| d.chars().count() <= 2000),
            "description",
            "too_long",
        )
        .check(
            req.description
                .as_deref()
                .is_none_or(|d| validate::free_text(d, usize::MAX)),
            "description",
            "invalid_format",
        );
    v.finish()?;

    let check = live_check(state, &req.token).await;
    let mut tx = state.pool.begin().await?;
    let row = github_credentials::insert(
        &mut tx,
        &state.keyring,
        req.name.trim(),
        req.description.as_deref().unwrap_or_default(),
        &req.token,
        req.expires_at,
        who.user.id,
    )
    .await?;
    let checked = store_check(&mut tx, row.id, check.as_ref()).await?;
    // ADR 0052 (§ 35.1): the worker checks the token (`GET /user`) and every project using it.
    app_core::jobs::enqueue(&mut *tx, &credential_check_job(row.id)).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::GITHUB_CREDENTIAL_CREATED)
            .target("github_credential", row.id)
            .summary(serde_json::json!({
                "name": row.name,
                "token_hint": row.token_hint,
                "expires_at": ts(row.expires_at),
                "check_status": checked.unwrap_or("unchecked"),
            })),
    )
    .await?;
    tx.commit().await?;
    state.publish(
        Audience::Admins,
        "github_credential.created",
        serde_json::json!({ "github_credential_id": row.id }),
    );
    load_dto(state, row.id).await
}

/// `github_credentials.update` (admin; step-up when `token` is sent). A new token replaces
/// the stored one (the old `secrets` row is deleted) and resets `check_status`.
pub async fn update(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: UpdateGithubCredentialParams,
) -> AppResult<GithubCredential> {
    who.require_admin()?;
    let (id, req) = (p.id, p.patch);
    if req.token.is_some() {
        who.require_recent_auth(state).await?;
    }
    let mut v = validate::Validator::new();
    v.check(
        req.name.as_deref().is_none_or(|n| validate::label(n, 128)),
        "name",
        "invalid_format",
    )
    .check(
        req.token.as_deref().is_none_or(token_ok),
        "token",
        "invalid_format",
    )
    .check(
        req.description
            .as_deref()
            .is_none_or(|d| d.chars().count() <= 2000),
        "description",
        "too_long",
    )
    .check(
        req.description
            .as_deref()
            .is_none_or(|d| validate::free_text(d, usize::MAX)),
        "description",
        "invalid_format",
    );
    v.finish()?;

    let check = match req.token.as_deref() {
        Some(token) => live_check(state, token).await,
        None => None,
    };
    let token_sent = req.token.is_some();
    let patch = GithubCredentialPatch {
        name: req.name.map(|n| n.trim().to_owned()),
        description: req.description,
        token: req.token,
        expires_at: req.expires_at,
    };
    let mut tx = state.pool.begin().await?;
    let change = github_credentials::update(&mut tx, &state.keyring, id, &patch).await?;
    let (b, a) = (&change.before, &change.after);
    let mut before = serde_json::Map::new();
    let mut after = serde_json::Map::new();
    if b.name != a.name {
        before.insert("name".into(), b.name.clone().into());
        after.insert("name".into(), a.name.clone().into());
    }
    if b.description != a.description {
        before.insert("description".into(), b.description.clone().into());
        after.insert("description".into(), a.description.clone().into());
    }
    if b.expires_at != a.expires_at {
        before.insert("expires_at".into(), ts(b.expires_at));
        after.insert("expires_at".into(), ts(a.expires_at));
    }
    if !after.is_empty() {
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::GITHUB_CREDENTIAL_UPDATED)
                .target("github_credential", id)
                .summary(serde_json::json!({ "before": before, "after": after })),
        )
        .await?;
    }
    if token_sent {
        let checked = store_check(&mut tx, id, check.as_ref()).await?;
        // ADR 0052 (§ 35.1): the old access results were about another token.
        app_core::repo_access::token_replaced(&mut tx, id).await?;
        app_core::jobs::enqueue(&mut *tx, &credential_check_job(id)).await?;
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::GITHUB_CREDENTIAL_TOKEN_REPLACED)
                .target("github_credential", id)
                .summary(serde_json::json!({
                    "name": a.name,
                    "before": { "token_hint": b.token_hint },
                    "after": { "token_hint": a.token_hint },
                    "check_status": checked.unwrap_or("unchecked"),
                })),
        )
        .await?;
    }
    tx.commit().await?;
    if token_sent || !after.is_empty() {
        state.publish(
            Audience::Admins,
            "github_credential.updated",
            serde_json::json!({ "github_credential_id": id }),
        );
    }
    load_dto(state, id).await
}

/// `github_credentials.delete` (admin+reauth). `409 conflict` while a non-archived project
/// uses the credential. Deletes the token's `secrets` row in the same transaction.
pub async fn delete(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_admin()?;
    who.require_recent_auth(state).await?;
    let id = p.id;
    let mut tx = state.pool.begin().await?;
    let row = github_credentials::delete(&mut tx, id).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::GITHUB_CREDENTIAL_DELETED)
            .target("github_credential", id)
            .summary(serde_json::json!({ "name": row.name, "token_hint": row.token_hint })),
    )
    .await?;
    tx.commit().await?;
    state.publish(
        Audience::Admins,
        "github_credential.deleted",
        serde_json::json!({ "github_credential_id": id }),
    );
    Ok(OkResponse::OK)
}
