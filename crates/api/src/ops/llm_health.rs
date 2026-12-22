//! Model and connector health operations (`docs/design/stage2.md` § 34.5, § 34.16; ADR 0049
//! D26). Admin only, no step-up (no key or base URL is changed).
//!
//! `llm_models.put_back` / `llm_connectors.put_back` return a model or connector to rotation:
//! the health row becomes `healthy` with `back_via = admin`, counters reset, one audit entry
//! (`llm_model.put_back` / `llm_connector.put_back`) and one `llm_health.changed` event in the
//! same transaction. A model that is out because of its connector is refused (`conflict`,
//! reason `connector_out`); a row that is already healthy (or missing) is a `conflict`.

use api_types::audit::actions;
use api_types::llm::{ConnectorHealth, ModelHealth};
use api_types::ws::stage2_events as ev;
use api_types::{ErrorCode, FieldError, IdParams};
use app_core::audit::{self, AuditEvent};
use app_core::llm_health::Kind;
use app_core::repo::llm_health as health;
use app_core::repo::{llm_connectors, llm_models};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::json;

use super::common::{user_ref, user_refs};
use crate::extract::Authenticated;
use crate::state::AppState;

/// Methods of this module that still answer `not_implemented` (see `ws::methods::is_pending`).
pub const PENDING: &[&str] = &[];

fn already_healthy(what: &str) -> AppError {
    AppError::conflict(format!("the {what} is not out of rotation"))
}

/// `llm_models.put_back` — admin (§ 34.5). Returns the model's effective health afterwards.
pub async fn model_put_back(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<ModelHealth> {
    who.require_admin()?;
    let model = llm_models::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let connector = health::get(&state.pool, Kind::Connector, model.connector_id).await?;
    let own = health::get(&state.pool, Kind::Model, model.id).await?;
    if !connector.is_healthy() && own.is_healthy() {
        // § 34.16: the model is out because of its connector; the UI offers that put back.
        return Err(AppError::Client {
            code: ErrorCode::Conflict,
            message: "the model is out because of its connector; put the connector back".into(),
            fields: vec![FieldError {
                field: "id".into(),
                reason: "connector_out".into(),
            }],
            retry_after_seconds: None,
        });
    }
    let mut tx = state.pool.begin().await?;
    let Some(row) = health::put_back(&mut tx, Kind::Model, model.id, who.user.id).await? else {
        return Err(already_healthy("model"));
    };
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_MODEL_PUT_BACK)
            .target("llm_model", model.id)
            .summary(json!({
                "model_id": model.id,
                "connector_id": model.connector_id,
                "before": own.state.as_str(),
                "class": own.reason.as_ref().map(|r| r.class.as_str()),
            })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::LLM_HEALTH_CHANGED,
            None,
            json!({"connector_id": model.connector_id, "model_id": model.id}),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    let users = user_refs(&state.pool, [Some(who.user.id)]).await?;
    Ok(health::model_health(Some(&row), Some(&connector), |id| {
        user_ref(&users, Some(id))
    }))
}

/// `llm_connectors.put_back` — admin (§ 34.5, § 34.6). Returns the connector's health
/// afterwards; the rows of its models keep their own state. It also resets the connector's
/// error (`failure_cleared_at`, § 34.29) and sends `llm_connector.updated`. Its models do not
/// return to the places they left (§ 34.29.6).
pub async fn connector_put_back(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<ConnectorHealth> {
    who.require_admin()?;
    llm_connectors::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let before = health::get(&state.pool, Kind::Connector, p.id).await?;
    let mut tx = state.pool.begin().await?;
    let Some(row) = health::put_back(&mut tx, Kind::Connector, p.id, who.user.id).await? else {
        return Err(already_healthy("connector"));
    };
    llm_connectors::clear_failure(&mut tx, p.id, who.user.id).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_CONNECTOR_PUT_BACK)
            .target("llm_connector", p.id)
            .summary(json!({
                "connector_id": p.id,
                "before": before.state.as_str(),
                "class": before.reason.as_ref().map(|r| r.class.as_str()),
                "failure_cleared": true,
            })),
    )
    .await?;
    let pending = vec![
        state
            .notify(
                &mut tx,
                ev::LLM_HEALTH_CHANGED,
                None,
                json!({"connector_id": p.id}),
            )
            .await?,
        state
            .notify(
                &mut tx,
                ev::LLM_CONNECTOR_UPDATED,
                None,
                json!({"connector_id": p.id}),
            )
            .await?,
    ];
    tx.commit().await?;
    state.emit(pending);
    // § 34.12: the connector's return resumes the evaluation queue of its models.
    if let Err(e) = llm_models::kick_evaluation_for_connector(&state.pool, p.id).await {
        tracing::warn!(error = %e, connector_id = %p.id, "evaluation queue not resumed");
    }
    let users = user_refs(&state.pool, [Some(who.user.id)]).await?;
    Ok(health::connector_health(Some(&row), |id| {
        user_ref(&users, Some(id))
    }))
}
