//! Private package registries of a project (ADR 0038 D9; docs/design/stage2.md § 3.3, § 7.8).
//!
//! Project-admin only (registry addresses are part of the admin-only scan configuration). The
//! token is write-only: no operation ever returns, logs or audits it (only `token_hint`); it is
//! sealed under the secret purpose `registry_token`. A changed `url`, `kind` or `scope` clears
//! the stored token unless a new one is sent, so a token never follows a changed address. The URL
//! is validated like any admin-entered endpoint (`https` only, no credentials, query or
//! fragment, no private host). Guard order: session -> role -> project access -> step-up ->
//! validation -> write.

use std::net::IpAddr;

use api_types::audit::actions;
use api_types::members::ProjectIdParams;
use api_types::settings::{ProjectRegistry, PutRegistryParams, RegistryKind};
use api_types::ws::stage2_events as ev;
use api_types::{IdParams, OkResponse};
use app_core::audit::{self, AuditEvent};
use app_core::net_policy::{self, AddressClass};
use app_core::repo::registries::{self, RegistryInput, RegistryRow};
use app_core::repo::{self, ProjectOf};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::{Value, json};

use super::common::{user_ref, user_refs};
use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::AppState;

/// Shortest and longest accepted token.
const TOKEN_LEN: std::ops::RangeInclusive<usize> = 8..=4096;

/// The canonical registry URL, or the field reason: the § 4.8 endpoint rules without private
/// networks, plus: no explicit port other than 443 and no IP literal outside public space (the
/// host joins the install step's egress allow-list).
pub(crate) fn registry_url(input: &str) -> Result<String, String> {
    let canonical = net_policy::validate_base_url(input, false).map_err(|e| e.to_string())?;
    let url = url::Url::parse(&canonical).map_err(|_| "invalid".to_owned())?;
    if url.scheme() != "https" {
        return Err("scheme".into());
    }
    if url.port().is_some_and(|p| p != 443) {
        return Err("port".into());
    }
    let host = url.host_str().unwrap_or_default();
    let ip: Option<IpAddr> = match url.host() {
        Some(url::Host::Ipv4(v4)) => Some(v4.into()),
        Some(url::Host::Ipv6(v6)) => Some(v6.into()),
        _ => None,
    };
    match ip {
        Some(ip) if net_policy::classify(ip) != AddressClass::Public => {
            return Err("private_address".into());
        }
        Some(_) => {}
        None if host == "localhost" || host.ends_with(".localhost") || !host.contains('.') => {
            return Err("private_address".into());
        }
        None => {}
    }
    Ok(canonical)
}

fn host_of(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

fn dto(
    r: &RegistryRow,
    users: &std::collections::HashMap<uuid::Uuid, api_types::UserRef>,
) -> ProjectRegistry {
    ProjectRegistry {
        id: r.id,
        project_id: r.project_id,
        kind: r.kind,
        url: r.url.clone(),
        scope: r.scope.clone(),
        token_hint: r.token_hint.clone(),
        updated_by: user_ref(users, r.updated_by),
        updated_at: r.updated_at,
    }
}

/// Audit view: kind, host and scope, never the token.
fn audit_view(r: &RegistryRow) -> Value {
    json!({ "kind": r.kind, "host": host_of(&r.url), "scope": r.scope })
}

/// `projects.registries.list` — project-admin (registry addresses are part of the admin-only
/// scan configuration, like install commands and egress hosts).
pub async fn list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ProjectIdParams,
) -> AppResult<Vec<ProjectRegistry>> {
    who.require_full()?;
    rbac::require_project(state, who, p.project_id, Need::Admin).await?;
    let rows = registries::list(&state.pool, p.project_id).await?;
    let users = user_refs(&state.pool, rows.iter().map(|r| r.updated_by)).await?;
    Ok(rows.iter().map(|r| dto(r, &users)).collect())
}

/// `projects.registries.put` — project-admin + step-up (it sets or redirects a credential).
pub async fn put(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: PutRegistryParams,
) -> AppResult<ProjectRegistry> {
    who.require_full()?;
    rbac::require_project(state, who, p.project_id, Need::Admin).await?;
    who.require_recent_auth(state).await?;
    let url = registry_url(&p.url).map_err(|r| AppError::invalid_field("url", &r))?;
    let scope = p
        .scope
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if p.kind == RegistryKind::GoProxy && scope.is_none() {
        return Err(AppError::invalid_field("scope", "required"));
    }
    if let Some(Some(t)) = &p.token
        && (!TOKEN_LEN.contains(&t.len()) || !t.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(AppError::invalid_field("token", "invalid_format"));
    }
    let input = RegistryInput {
        id: p.id,
        project_id: p.project_id,
        kind: p.kind,
        url,
        scope,
        token: p.token.clone(),
        by: who.user.id,
    };
    let mut tx = state.pool.begin().await?;
    let (before, after) = registries::upsert(&mut tx, &state.keyring, &input).await?;
    let token = match (&p.token, before.as_ref().and_then(|b| b.token_secret_id)) {
        (Some(Some(_)), None) => "set",
        (Some(Some(_)), Some(_)) => "replaced",
        (Some(None), Some(_)) => "removed",
        (None, Some(_)) if after.token_secret_id.is_none() => "cleared_by_address_change",
        _ => "unchanged",
    };
    let action = if before.is_some() {
        actions::PROJECT_REGISTRY_UPDATE
    } else {
        actions::PROJECT_REGISTRY_CREATE
    };
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), action)
            .target("project_registry", after.id)
            .summary(json!({
                "project_id": p.project_id,
                "before": before.as_ref().map(audit_view),
                "after": audit_view(&after),
                "token": token,
            })),
    )
    .await?;
    // § 21.2: `project.scan_config.updated` also after a registry change.
    let pending = state
        .notify(
            &mut tx,
            ev::PROJECT_SCAN_CONFIG_UPDATED,
            Some(p.project_id),
            json!({}),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    let users = user_refs(&state.pool, [after.updated_by]).await?;
    Ok(dto(&after, &users))
}

/// `projects.registries.delete` — project-admin. The cleanup trigger deletes the secret.
pub async fn delete(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Registry, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    let mut tx = state.pool.begin().await?;
    let row = registries::delete(&mut tx, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::PROJECT_REGISTRY_DELETE)
            .target("project_registry", row.id)
            .summary(json!({
                "project_id": project_id,
                "before": audit_view(&row),
                "token": if row.token_secret_id.is_some() { "removed" } else { "unchanged" },
            })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::PROJECT_SCAN_CONFIG_UPDATED,
            Some(project_id),
            json!({}),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    Ok(OkResponse::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_urls_are_public_https_endpoints() {
        assert_eq!(
            registry_url("https://npm.pkg.acme.example/").as_deref(),
            Ok("https://npm.pkg.acme.example")
        );
        assert!(registry_url("https://npm.acme.example:443/api/npm").is_ok());
        for bad in [
            "http://npm.acme.example",
            "https://user:pw@npm.acme.example",
            "https://npm.acme.example?x=1",
            "https://npm.acme.example:8443",
            "https://10.0.0.5",
            "https://169.254.169.254",
            "https://[::1]",
            "https://localhost",
            "https://intranet",
            "ftp://npm.acme.example",
        ] {
            assert!(registry_url(bad).is_err(), "{bad}");
        }
    }
}
