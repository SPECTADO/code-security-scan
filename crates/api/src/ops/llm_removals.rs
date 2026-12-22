//! Removals from the global assignment and the provider error reset (`docs/design/stage2.md`
//! § 34.29, ADR 0057, D33). Admin only, no step-up.
//!
//! - `llm_assignment.removals`: the open removals (places of the global assignment or the global
//!   decision model that lost their model because it is out for good, and that no person has
//!   written since), newest first, at most 200.
//! - `llm_connectors.clear_failure`: "Reset error" for a connector that is back in rotation; sets
//!   `failure_cleared_at`, so the older `last_failure` and a failed test no longer carry a label.
//!   `conflict` (`connector_out`) while the connector row is not healthy (`put_back` instead).
//!   Nothing to clear: the connector is returned unchanged, without an audit entry or event.

use api_types::audit::actions;
use api_types::llm::{ConnectorTestStatus, LlmConnector};
use api_types::llm_setup::{AssignmentRemoval, AssignmentRemovals};
use api_types::ws::stage2_events as ev;
use api_types::{ErrorCode, FieldError, IdParams, NoParams};
use app_core::audit::{self, AuditEvent};
use app_core::llm_health::Kind;
use app_core::repo::{llm_connectors, llm_health, llm_removals};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::json;

use super::common::{user_ref, user_refs};
use crate::extract::Authenticated;
use crate::state::AppState;

/// Methods of this module that still answer `not_implemented` (see `ws::methods::is_pending`).
/// None: both are built.
pub const PENDING: &[&str] = &[];

/// `llm_assignment.removals` — admin (§ 34.29.7).
pub async fn removals(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<AssignmentRemovals> {
    who.require_admin()?;
    let rows = llm_removals::list_open(&state.pool).await?;
    let users = user_refs(&state.pool, rows.iter().map(|r| r.removed_by)).await?;
    Ok(AssignmentRemovals {
        removals: rows
            .into_iter()
            .map(|r| AssignmentRemoval {
                id: r.id,
                agent_group: r.agent_group,
                place: r.place,
                model_id: r.model_id,
                model_name: r.model_name,
                connector_id: r.connector_id,
                connector_name: r.connector_name,
                reason: r.reason,
                removed_at: r.removed_at,
                removed_by: user_ref(&users, r.removed_by),
            })
            .collect(),
    })
}

/// `llm_connectors.clear_failure` — admin (§ 34.29.7).
pub async fn clear_failure(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<LlmConnector> {
    who.require_admin()?;
    let row = llm_connectors::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    // The health row is read in the reset's own transaction with a share lock: a refusal the
    // worker is recording right now (it holds the row) is waited for and then refuses the reset,
    // instead of being hidden behind it (gate of § 34.29).
    let mut tx = state.pool.begin().await?;
    // Once the share lock is held the row cannot change until this transaction ends, so the
    // repository's read (a later snapshot) sees what the lock protects.
    sqlx::query("SELECT 1 FROM llm_connector_health WHERE connector_id = $1 FOR SHARE")
        .bind(p.id)
        .execute(&mut *tx)
        .await?;
    let health = llm_health::get(&state.pool, Kind::Connector, p.id).await?;
    if !health.is_healthy() {
        return Err(AppError::Client {
            code: ErrorCode::Conflict,
            message: "the connector is out of rotation; put it back instead".into(),
            fields: vec![FieldError {
                field: "id".into(),
                reason: "connector_out".into(),
            }],
            retry_after_seconds: None,
        });
    }
    // `last_failures` already hides a failure older than the last reset.
    let failure = llm_connectors::last_failures(&state.pool, &[p.id])
        .await?
        .remove(&p.id);
    let test_failed = row.last_test_status == ConnectorTestStatus::Failed
        && row
            .last_tested_at
            .is_some_and(|t| row.failure_cleared_at.is_none_or(|c| t > c));
    if failure.is_none() && !test_failed {
        drop(tx);
        return super::llm::connector_view(state, &row).await;
    }
    llm_connectors::clear_failure(&mut tx, p.id, who.user.id).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_CONNECTOR_CLEAR_FAILURE)
            .target("llm_connector", p.id)
            .summary(json!({
                "error_class": failure.as_ref().map(|f| f.error_class.as_str()),
                "http_status": failure.as_ref().and_then(|f| f.http_status),
                "failure_at": failure.as_ref().and_then(|f| {
                    f.at.format(&time::format_description::well_known::Rfc3339).ok()
                }),
                "test_failed": test_failed,
            })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::LLM_CONNECTOR_UPDATED,
            None,
            json!({ "connector_id": p.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    let row = llm_connectors::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    super::llm::connector_view(state, &row).await
}
