//! Removals from the global assignment (`docs/design/stage2.md` § 34.29, ADR 0057, D33).
//!
//! A model that is out for good (its provider disabled or deleted, the model deleted, or a hard
//! refusal: `insufficient_credit`, `auth`, `model_not_found`) leaves every place of the **global**
//! agent group configurations (`project_id IS NULL`), the global decision row included. Each
//! removed place is recorded in `llm_assignment_removals` and stays open until a person writes
//! that group again ([`resolve`]). Project overrides are never changed.
//!
//! One procedure, [`remove_models`], used by the API (disable, delete) and the worker (a health
//! transition into `out_hard`, the start-up reconciliation), always inside the caller's
//! transaction. Every write of global places takes the same advisory lock first
//! ([`lock_assignment`]), so a removal and a person's write never interleave: either the removal
//! waits and then removes the model again, or the write waits and then sees the model out
//! ([`hard_out_among`], refused as `out_of_rotation`).
//!
//! Lock order, to stay free of deadlocks: the API takes the advisory lock before it locks a
//! connector or model row; the worker takes it before it locks a health row whenever the signal
//! can take the row out for good (`repo::llm_health::record`).

use std::collections::{HashMap, HashSet};

use api_types::audit::actions;
use api_types::llm_setup::{AssignmentPlace, RemovalReason, RemovalResolvedVia};
use api_types::ws::stage2_events as ev;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::RequestContext;
use crate::audit::{self, Actor, AuditEvent};
use crate::domain::AgentGroup;
use crate::error::{AppError, AppResult};
use crate::llm_setup::proposal::StoredProposal;
use crate::repo::agent_configs;
use crate::repo::scans::parse_db;

/// Most open removals [`list_open`] returns.
pub const LIST_LIMIT: i64 = 200;

/// Takes the transaction-scoped advisory lock every write of global places shares (§ 34.29.3
/// step 1): this module's procedure, the global `agent_configs.put`, `llm_assignment.apply` and
/// `llm_decision_model.set`.
pub async fn lock_assignment(conn: &mut PgConnection) -> AppResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('llm_assignment', 0))")
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// One place that lost its model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedPlace {
    pub agent_group: AgentGroup,
    pub place: AssignmentPlace,
    pub model_id: Uuid,
}

/// What [`remove_models`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Removed {
    pub places: Vec<RemovedPlace>,
    /// Global rows deleted because their chain became empty (the decision row included).
    pub deleted_groups: Vec<AgentGroup>,
    pub superseded_proposals: Vec<Uuid>,
}

impl Removed {
    /// Nothing was removed and no proposal superseded: nothing was written.
    pub fn is_empty(&self) -> bool {
        self.places.is_empty() && self.superseded_proposals.is_empty()
    }

    /// The events the change needs (§ 34.29.9), in the caller's transaction: the assignment
    /// always, the global configurations when a row changed, the settings when the decision row
    /// went. Empty when nothing was written.
    pub fn events(&self) -> Vec<(&'static str, Value)> {
        let mut out = Vec::new();
        if self.is_empty() {
            return out;
        }
        out.push((ev::LLM_ASSIGNMENT_UPDATED, json!({})));
        if !self.places.is_empty() {
            out.push((ev::AGENT_CONFIG_UPDATED, json!({})));
        }
        if self.deleted_groups.contains(&AgentGroup::Decision) {
            out.push((ev::LLM_SETTINGS_UPDATED, json!({})));
        }
        out
    }
}

/// Publishes [`Removed::events`] with `pg_notify` in the transaction (the worker's way; the API
/// uses its own `notify` so it delivers in-process).
pub async fn publish_events(conn: &mut PgConnection, removed: &Removed) -> AppResult<()> {
    for (name, data) in removed.events() {
        crate::events::publish(conn, name, None, data).await?;
    }
    Ok(())
}

fn place_at(i: usize) -> AssignmentPlace {
    match i {
        0 => AssignmentPlace::Primary,
        1 => AssignmentPlace::Backup1,
        _ => AssignmentPlace::Backup2,
    }
}

/// The plan for one global row: which places go and what remains.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RowPlan {
    leaving: Vec<RemovedPlace>,
    /// `None`: the chain is empty and the row is deleted.
    remaining: Option<(Vec<Uuid>, Vec<Uuid>)>,
}

/// Pure: the remaining models keep their order and move up; a row whose chain is empty is
/// deleted with its ensemble (§ 34.29.3 step 3, § 34.29.11 items 1 and 3).
fn plan_row(
    group: AgentGroup,
    chain: &[Uuid],
    ensemble: &[Uuid],
    out: &HashSet<Uuid>,
) -> Option<RowPlan> {
    let mut leaving = Vec::new();
    let mut kept_chain = Vec::new();
    for (i, id) in chain.iter().enumerate() {
        if out.contains(id) {
            leaving.push(RemovedPlace {
                agent_group: group,
                place: place_at(i),
                model_id: *id,
            });
        } else {
            kept_chain.push(*id);
        }
    }
    let deleted = kept_chain.is_empty();
    let mut kept_ensemble = Vec::new();
    for id in ensemble {
        if deleted || out.contains(id) {
            leaving.push(RemovedPlace {
                agent_group: group,
                place: AssignmentPlace::Ensemble,
                model_id: *id,
            });
        } else {
            kept_ensemble.push(*id);
        }
    }
    if leaving.is_empty() {
        return None;
    }
    Some(RowPlan {
        leaving,
        remaining: (!deleted).then_some((kept_chain, kept_ensemble)),
    })
}

/// Takes `models` out of every place of the global assignment for `reason` (§ 34.29.3), in the
/// caller's transaction. `actor` is the admin (`removed_by`) or the system; `connector_id` goes
/// into the audit summary when one provider is concerned. Idempotent: models no longer in a
/// place are skipped, and nothing is written when nothing changes.
pub async fn remove_models(
    conn: &mut PgConnection,
    ctx: &RequestContext,
    models: &[Uuid],
    reason: RemovalReason,
    actor: &Actor,
    connector_id: Option<Uuid>,
) -> AppResult<Removed> {
    let mut removed = Removed::default();
    if models.is_empty() {
        return Ok(removed);
    }
    lock_assignment(conn).await?;
    let out: HashSet<Uuid> = models.iter().copied().collect();
    let rows = agent_configs::lock_global_using(conn, models).await?;
    let mut plans = Vec::new();
    for r in &rows {
        if let Some(p) = plan_row(r.agent_group, &r.chain(), &r.ensemble_models, &out) {
            plans.push((r, p));
        }
    }
    // Names are snapshots read now (the ids become NULL once a model or provider is deleted).
    let mut leaving_ids: Vec<Uuid> = plans
        .iter()
        .flat_map(|(_, p)| p.leaving.iter().map(|l| l.model_id))
        .collect();
    leaving_ids.sort_unstable();
    leaving_ids.dedup();
    let names: HashMap<Uuid, (String, Uuid, String)> = if leaving_ids.is_empty() {
        HashMap::new()
    } else {
        let rows: Vec<(Uuid, String, Uuid, String)> = sqlx::query_as(
            "SELECT m.id, left(m.model_name, 200), c.id, left(c.name, 128) \
               FROM llm_models m JOIN llm_connectors c ON c.id = m.connector_id \
              WHERE m.id = ANY($1)",
        )
        .bind(&leaving_ids)
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter()
            .map(|(id, m, c, cn)| (id, (m, c, cn)))
            .collect()
    };
    for (row, plan) in &plans {
        match &plan.remaining {
            Some((chain, ensemble)) => {
                agent_configs::shrink_global(conn, row.id, chain, ensemble).await?;
            }
            None => {
                agent_configs::delete_global_by_id(conn, row.id).await?;
                removed.deleted_groups.push(row.agent_group);
            }
        }
        for l in &plan.leaving {
            let Some((model_name, connector, connector_name)) = names.get(&l.model_id) else {
                // A model without a row (cannot happen with the foreign keys and the row locks).
                return Err(AppError::Internal(format!(
                    "model {} of a global configuration not found",
                    l.model_id
                )));
            };
            sqlx::query(
                "INSERT INTO llm_assignment_removals (agent_group, place, model_id, model_name, \
                   connector_id, connector_name, reason, removed_by) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(l.agent_group.as_str())
            .bind(l.place.as_str())
            .bind(l.model_id)
            .bind(model_name)
            .bind(connector)
            .bind(connector_name)
            .bind(reason.as_str())
            .bind(actor.user_id)
            .execute(&mut *conn)
            .await?;
            removed.places.push(l.clone());
        }
    }
    removed.superseded_proposals = supersede_naming(conn, &out).await?;
    if removed.is_empty() {
        return Ok(removed);
    }
    let mut model_ids: Vec<Uuid> = removed.places.iter().map(|p| p.model_id).collect();
    model_ids.sort_unstable();
    model_ids.dedup();
    audit::record(
        &mut *conn,
        ctx,
        &AuditEvent::new(actor.clone(), actions::LLM_ASSIGNMENT_REMOVE)
            .target("llm_assignment", "global")
            .summary(json!({
                "reason": reason.as_str(),
                "connector_id": connector_id,
                "model_ids": model_ids,
                "places": removed.places.iter().map(|p| json!({
                    "agent_group": p.agent_group.as_str(),
                    "place": p.place.as_str(),
                    "model_id": p.model_id,
                })).collect::<Vec<_>>(),
                "deleted_groups": removed.deleted_groups.iter().map(|g| g.as_str()).collect::<Vec<_>>(),
                "superseded_proposals": removed.superseded_proposals,
            })),
    )
    .await?;
    Ok(removed)
}

/// Marks every `ready` proposal whose chosen places name one of `out` `superseded`
/// (§ 34.29.3 step 4); returns their ids.
async fn supersede_naming(conn: &mut PgConnection, out: &HashSet<Uuid>) -> AppResult<Vec<Uuid>> {
    let ready: Vec<(Uuid, Option<Value>)> = sqlx::query_as(
        "SELECT id, content FROM llm_setup_proposals WHERE status = 'ready' ORDER BY id FOR UPDATE",
    )
    .fetch_all(&mut *conn)
    .await?;
    let ids: Vec<Uuid> = ready
        .into_iter()
        .filter(|(_, content)| {
            content
                .as_ref()
                .and_then(StoredProposal::parse)
                .is_some_and(|p| {
                    p.groups
                        .iter()
                        .flat_map(|g| g.seats.iter())
                        .any(|s| out.contains(&s.model_id))
                })
        })
        .map(|(id, _)| id)
        .collect();
    if !ids.is_empty() {
        sqlx::query(
            "UPDATE llm_setup_proposals SET status = 'superseded' \
              WHERE id = ANY($1) AND status = 'ready'",
        )
        .bind(&ids)
        .execute(&mut *conn)
        .await?;
    }
    Ok(ids)
}

/// Every model of a connector (the models a disabled or deleted provider takes out).
pub async fn models_of_connector(conn: &mut PgConnection, connector: Uuid) -> AppResult<Vec<Uuid>> {
    Ok(
        sqlx::query_scalar("SELECT id FROM llm_models WHERE connector_id = $1 ORDER BY id")
            .bind(connector)
            .fetch_all(&mut *conn)
            .await?,
    )
}

/// The reason a hard refusal class gives (`None` for a class that is not a hard refusal).
pub fn reason_for_class(class: api_types::llm::LlmErrorClass) -> Option<RemovalReason> {
    use api_types::llm::LlmErrorClass as C;
    match class {
        C::InsufficientCredit => Some(RemovalReason::InsufficientCredit),
        C::Auth => Some(RemovalReason::Auth),
        C::ModelNotFound => Some(RemovalReason::ModelNotFound),
        _ => None,
    }
}

/// The models of `ids` whose own health row or connector row is out for good: `out_hard`, or a
/// trial after a hard refusal (§ 34.29.5). Read in the caller's transaction, after
/// [`lock_assignment`].
pub async fn hard_out_among(conn: &mut PgConnection, ids: &[Uuid]) -> AppResult<HashSet<Uuid>> {
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    let found: Vec<Uuid> = sqlx::query_scalar(
        "SELECT m.id FROM llm_models m \
           LEFT JOIN llm_model_health mh ON mh.model_id = m.id \
           LEFT JOIN llm_connector_health ch ON ch.connector_id = m.connector_id \
          WHERE m.id = ANY($1) AND ( \
                mh.state = 'out_hard' \
             OR (mh.state = 'trial' AND mh.reason_class IN ('insufficient_credit', 'auth', 'model_not_found')) \
             OR ch.state = 'out_hard' \
             OR (ch.state = 'trial' AND ch.reason_class IN ('insufficient_credit', 'auth', 'model_not_found')))",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?;
    Ok(found.into_iter().collect())
}

/// The models of `ids` that are disabled, or whose connector is disabled, read in the caller's
/// transaction after [`lock_assignment`] (§ 34.29.5). A global write validates its models before
/// it takes the lock; a provider disabled while it waited must still refuse the write.
pub async fn disabled_among(conn: &mut PgConnection, ids: &[Uuid]) -> AppResult<HashSet<Uuid>> {
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    let found: Vec<Uuid> = sqlx::query_scalar(
        "SELECT m.id FROM llm_models m JOIN llm_connectors c ON c.id = m.connector_id \
          WHERE m.id = ANY($1) AND NOT (m.enabled AND c.enabled)",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?;
    Ok(found.into_iter().collect())
}

/// Resolves every open removal of `groups` (a person wrote those groups' global configuration,
/// § 34.29.2); returns how many were resolved.
pub async fn resolve(
    conn: &mut PgConnection,
    groups: &[AgentGroup],
    by: Uuid,
    via: RemovalResolvedVia,
) -> AppResult<u64> {
    if groups.is_empty() {
        return Ok(0);
    }
    let names: Vec<&str> = groups.iter().map(|g| g.as_str()).collect();
    Ok(sqlx::query(
        "UPDATE llm_assignment_removals \
            SET resolved_at = now(), resolved_by = $2, resolved_via = $3 \
          WHERE resolved_at IS NULL AND agent_group = ANY($1)",
    )
    .bind(&names)
    .bind(by)
    .bind(via.as_str())
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

/// One open removal as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovalRow {
    pub id: Uuid,
    pub agent_group: AgentGroup,
    pub place: AssignmentPlace,
    pub model_id: Option<Uuid>,
    pub model_name: String,
    pub connector_id: Option<Uuid>,
    pub connector_name: String,
    pub reason: RemovalReason,
    pub removed_at: OffsetDateTime,
    pub removed_by: Option<Uuid>,
}

type RawRemoval = (
    Uuid,
    String,
    String,
    Option<Uuid>,
    String,
    Option<Uuid>,
    String,
    String,
    OffsetDateTime,
    Option<Uuid>,
);

/// The open removals, newest first, at most [`LIST_LIMIT`].
pub async fn list_open(pool: &PgPool) -> AppResult<Vec<RemovalRow>> {
    let rows: Vec<RawRemoval> = sqlx::query_as(
        "SELECT id, agent_group, place, model_id, model_name, connector_id, connector_name, \
                reason, removed_at, removed_by \
           FROM llm_assignment_removals WHERE resolved_at IS NULL \
          ORDER BY removed_at DESC, id LIMIT $1",
    )
    .bind(LIST_LIMIT)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(RemovalRow {
                id: r.0,
                agent_group: parse_db(&r.1, AgentGroup::parse, "removal agent group")?,
                place: parse_db(&r.2, AssignmentPlace::parse, "removal place")?,
                model_id: r.3,
                model_name: r.4,
                connector_id: r.5,
                connector_name: r.6,
                reason: parse_db(&r.7, RemovalReason::parse, "removal reason")?,
                removed_at: r.8,
                removed_by: r.9,
            })
        })
        .collect()
}

/// `(model, connector enabled, model state, model class, connector state, connector class)`.
type PlacedHealth = (
    Uuid,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Start-up reconciliation (§ 34.29.4, worker, actor system): removes the models of disabled
/// connectors and the models out for good from the global places, for places written before
/// § 34.29 and any place a race or crash left. Idempotent. Returns the removals per reason.
pub async fn reconcile(pool: &PgPool) -> AppResult<Vec<(RemovalReason, Removed)>> {
    let mut done = Vec::new();
    let mut tx = pool.begin().await?;
    lock_assignment(&mut tx).await?;
    // The models still placed globally, with what could take them out.
    let rows: Vec<PlacedHealth> =
        sqlx::query_as(
            "SELECT m.id, c.enabled, mh.state, mh.reason_class, ch.state, ch.reason_class \
               FROM llm_models m \
               JOIN llm_connectors c ON c.id = m.connector_id \
               LEFT JOIN llm_model_health mh ON mh.model_id = m.id \
               LEFT JOIN llm_connector_health ch ON ch.connector_id = m.connector_id \
              WHERE EXISTS (SELECT 1 FROM agent_group_configs g \
                             WHERE g.project_id IS NULL \
                               AND (m.id IN (g.primary_model_id, g.backup1_model_id, g.backup2_model_id) \
                                    OR m.id = ANY (g.ensemble_models)))",
        )
        .fetch_all(&mut *tx)
        .await?;
    let hard_class = |state: &Option<String>, class: &Option<String>| -> Option<RemovalReason> {
        let class = class
            .as_deref()
            .and_then(api_types::llm::LlmErrorClass::parse)?;
        let reason = reason_for_class(class)?;
        match state.as_deref() {
            Some("out_hard") | Some("trial") => Some(reason),
            _ => None,
        }
    };
    let mut by_reason: Vec<(RemovalReason, Vec<Uuid>)> = Vec::new();
    for (id, enabled, ms, mc, cs, cc) in rows {
        let reason = if !enabled {
            Some(RemovalReason::ProviderDisabled)
        } else {
            hard_class(&cs, &cc).or_else(|| hard_class(&ms, &mc))
        };
        if let Some(r) = reason {
            match by_reason.iter_mut().find(|(x, _)| *x == r) {
                Some((_, v)) => v.push(id),
                None => by_reason.push((r, vec![id])),
            }
        }
    }
    for (reason, ids) in by_reason {
        let removed = remove_models(
            &mut tx,
            &RequestContext::default(),
            &ids,
            reason,
            &Actor::system(),
            None,
        )
        .await?;
        publish_events(&mut tx, &removed).await?;
        done.push((reason, removed));
    }
    tx.commit().await?;
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(n: usize) -> Vec<Uuid> {
        (0..n).map(|_| Uuid::new_v4()).collect()
    }

    #[test]
    fn the_remaining_models_move_up_and_keep_their_order() {
        let m = ids(3);
        let out: HashSet<Uuid> = [m[0]].into();
        let p = plan_row(AgentGroup::Hunters, &m, &[], &out).unwrap();
        assert_eq!(p.remaining, Some((vec![m[1], m[2]], vec![])));
        assert_eq!(
            p.leaving,
            vec![RemovedPlace {
                agent_group: AgentGroup::Hunters,
                place: AssignmentPlace::Primary,
                model_id: m[0]
            }]
        );
        let out: HashSet<Uuid> = [m[1]].into();
        let p = plan_row(AgentGroup::Mapping, &m, &[], &out).unwrap();
        assert_eq!(p.remaining, Some((vec![m[0], m[2]], vec![])));
        assert_eq!(p.leaving[0].place, AssignmentPlace::Backup1);
    }

    #[test]
    fn an_emptied_chain_deletes_the_row_with_its_ensemble() {
        let m = ids(4);
        let out: HashSet<Uuid> = [m[0], m[1]].into();
        let p = plan_row(AgentGroup::Critic, &m[..2], &[m[2], m[3]], &out).unwrap();
        assert_eq!(p.remaining, None);
        let places: Vec<AssignmentPlace> = p.leaving.iter().map(|l| l.place).collect();
        assert_eq!(
            places,
            vec![
                AssignmentPlace::Primary,
                AssignmentPlace::Backup1,
                AssignmentPlace::Ensemble,
                AssignmentPlace::Ensemble
            ]
        );
    }

    #[test]
    fn an_ensemble_member_leaves_alone_and_an_untouched_row_has_no_plan() {
        let m = ids(3);
        let out: HashSet<Uuid> = [m[2]].into();
        let p = plan_row(AgentGroup::Hunters, &m[..1], &[m[1], m[2]], &out).unwrap();
        assert_eq!(p.remaining, Some((vec![m[0]], vec![m[1]])));
        assert_eq!(p.leaving.len(), 1);
        assert!(plan_row(AgentGroup::Hunters, &m[..2], &[], &out).is_none());
    }

    #[test]
    fn events_follow_what_changed() {
        assert!(Removed::default().events().is_empty());
        let r = Removed {
            places: vec![RemovedPlace {
                agent_group: AgentGroup::Decision,
                place: AssignmentPlace::Primary,
                model_id: Uuid::new_v4(),
            }],
            deleted_groups: vec![AgentGroup::Decision],
            superseded_proposals: vec![],
        };
        let names: Vec<&str> = r.events().into_iter().map(|e| e.0).collect();
        assert_eq!(
            names,
            vec![
                ev::LLM_ASSIGNMENT_UPDATED,
                ev::AGENT_CONFIG_UPDATED,
                ev::LLM_SETTINGS_UPDATED
            ]
        );
        let only_proposal = Removed {
            superseded_proposals: vec![Uuid::new_v4()],
            ..Removed::default()
        };
        let names: Vec<&str> = only_proposal.events().into_iter().map(|e| e.0).collect();
        assert_eq!(names, vec![ev::LLM_ASSIGNMENT_UPDATED]);
    }

    #[test]
    fn only_hard_refusal_classes_give_a_reason() {
        use api_types::llm::LlmErrorClass as C;
        assert_eq!(
            reason_for_class(C::InsufficientCredit),
            Some(RemovalReason::InsufficientCredit)
        );
        assert_eq!(reason_for_class(C::Auth), Some(RemovalReason::Auth));
        assert_eq!(
            reason_for_class(C::ModelNotFound),
            Some(RemovalReason::ModelNotFound)
        );
        assert_eq!(reason_for_class(C::RateLimited), None);
    }
}
