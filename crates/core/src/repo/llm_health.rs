//! `llm_model_health` and `llm_connector_health` (`docs/design/stage2.md` § 34.3-§ 34.6, ADR
//! 0049 D26): every write of instance-wide health.
//!
//! Each transition is one transaction: ensure the row (`INSERT ... ON CONFLICT DO NOTHING`), lock
//! it (`SELECT ... FOR UPDATE`), compute the next row with the pure state machine
//! ([`crate::llm_health::apply_any`]), one `UPDATE`, and **only when the state changed** the audit
//! entry (`llm_model.out` / `.back`, `llm_connector.out` / `.back`) and the `llm_health.changed`
//! event. The row lock serialises writers from every worker, so each transition is seen, audited
//! and announced exactly once. Times are the database's `now()`.
//!
//! The trial claim is one conditional `UPDATE`; PostgreSQL re-checks its `WHERE` after taking the
//! row lock, so of any number of concurrent claimers exactly one gets the token. The lease is the
//! connector's request timeout plus [`crate::llm_health::TRIAL_LEASE_EXTRA_SECS`].
//!
//! The API only puts rows back ([`put_back`], `UPDATE` on the state columns); the worker writes
//! everything else.

use std::collections::HashMap;

use api_types::UserRef;
use api_types::audit::actions;
use api_types::llm::{
    ConnectorHealth, HealthBackVia, HealthCause, HealthState, LlmErrorClass, ModelHealth,
};
use api_types::ws::stage2_events as ev;
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::RequestContext;
use crate::audit::{self, Actor, AuditEvent};
use crate::error::AppResult;
use crate::llm_health::{self, HealthRow, Kind, Reason, Signal, Transition};
use crate::repo::scans::parse_db;

/// Longest stored provider message (the column allows 400 characters).
const MAX_MESSAGE: usize = 400;

#[derive(sqlx::FromRow)]
struct RowDb {
    id: Uuid,
    state: String,
    soft_failures: i16,
    out_count: i16,
    reason_class: Option<String>,
    reason_http_status: Option<i16>,
    reason_message: Option<String>,
    out_since: Option<OffsetDateTime>,
    out_until: Option<OffsetDateTime>,
    trial_token: Option<Uuid>,
    trial_lease_until: Option<OffsetDateTime>,
    back_via: Option<String>,
    back_at: Option<OffsetDateTime>,
    back_by: Option<Uuid>,
}

impl RowDb {
    fn into_row(self) -> AppResult<(Uuid, HealthRow)> {
        let reason = match self.reason_class {
            Some(c) => Some(Reason {
                class: parse_db(&c, LlmErrorClass::parse, "health reason class")?,
                http_status: self.reason_http_status,
                message: self.reason_message,
            }),
            None => None,
        };
        Ok((
            self.id,
            HealthRow {
                state: parse_db(&self.state, HealthState::parse, "health state")?,
                soft_failures: self.soft_failures,
                out_count: self.out_count,
                reason,
                out_since: self.out_since,
                out_until: self.out_until,
                trial_token: self.trial_token,
                trial_lease_until: self.trial_lease_until,
                back_via: self
                    .back_via
                    .as_deref()
                    .map(|v| parse_db(v, HealthBackVia::parse, "health back_via"))
                    .transpose()?,
                back_at: self.back_at,
                back_by: self.back_by,
            },
        ))
    }
}

/// Every model and connector row that is not `healthy` or has soft failures, with the database's
/// time of the read: what a worker's health view holds (§ 34.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub now: Option<OffsetDateTime>,
    pub models: HashMap<Uuid, HealthRow>,
    pub connectors: HashMap<Uuid, HealthRow>,
}

impl Snapshot {
    /// The model's own row (healthy when missing).
    pub fn model(&self, id: Uuid) -> HealthRow {
        self.models.get(&id).cloned().unwrap_or_default()
    }

    /// The connector's row (healthy when missing).
    pub fn connector(&self, id: Uuid) -> HealthRow {
        self.connectors.get(&id).cloned().unwrap_or_default()
    }

    /// Whether the model or its connector is `out_hard` (also while a trial of a hard out runs):
    /// what blocks a scan start (§ 34.8) and excludes a model from a proposal (§ 34.13).
    pub fn is_out_hard(&self, model: Uuid, connector: Uuid) -> bool {
        self.model(model).is_hard() || self.connector(connector).is_hard()
    }
}

/// Reads [`Snapshot`] (one statement per table).
pub async fn snapshot(pool: &PgPool) -> AppResult<Snapshot> {
    let now: OffsetDateTime = sqlx::query_scalar("SELECT now()").fetch_one(pool).await?;
    let mut out = Snapshot {
        now: Some(now),
        ..Snapshot::default()
    };
    let models: Vec<RowDb> = sqlx::query_as(
        "SELECT model_id AS id, state, soft_failures, out_count, reason_class, \
           reason_http_status, reason_message, out_since, out_until, trial_token, \
           trial_lease_until, back_via, back_at, back_by FROM llm_model_health \
         WHERE state <> 'healthy' OR soft_failures > 0",
    )
    .fetch_all(pool)
    .await?;
    for r in models {
        let (id, row) = r.into_row()?;
        out.models.insert(id, row);
    }
    let connectors: Vec<RowDb> = sqlx::query_as(
        "SELECT connector_id AS id, state, 0::smallint AS soft_failures, out_count, \
           reason_class, reason_http_status, reason_message, out_since, out_until, trial_token, \
           trial_lease_until, back_via, back_at, back_by FROM llm_connector_health \
         WHERE state <> 'healthy'",
    )
    .fetch_all(pool)
    .await?;
    for r in connectors {
        let (id, row) = r.into_row()?;
        out.connectors.insert(id, row);
    }
    Ok(out)
}

/// The rows of `ids` of one table (healthy rows included; a missing id has no entry).
pub async fn rows(pool: &PgPool, kind: Kind, ids: &[Uuid]) -> AppResult<HashMap<Uuid, HealthRow>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let sql = match kind {
        Kind::Model => {
            "SELECT model_id AS id, state, soft_failures, out_count, reason_class, \
               reason_http_status, reason_message, out_since, out_until, trial_token, \
               trial_lease_until, back_via, back_at, back_by FROM llm_model_health \
             WHERE model_id = ANY($1)"
        }
        Kind::Connector => {
            "SELECT connector_id AS id, state, 0::smallint AS soft_failures, out_count, \
               reason_class, reason_http_status, reason_message, out_since, out_until, \
               trial_token, trial_lease_until, back_via, back_at, back_by \
             FROM llm_connector_health WHERE connector_id = ANY($1)"
        }
    };
    let db: Vec<RowDb> = sqlx::query_as(sql).bind(ids).fetch_all(pool).await?;
    db.into_iter().map(RowDb::into_row).collect()
}

/// One row (healthy when missing).
pub async fn get(pool: &PgPool, kind: Kind, id: Uuid) -> AppResult<HealthRow> {
    Ok(rows(pool, kind, &[id])
        .await?
        .remove(&id)
        .unwrap_or_default())
}

/// What [`record`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub row: HealthRow,
    /// `None` when only the soft count changed.
    pub transition: Option<Transition>,
}

/// Applies one attempt's signal to a model's or connector's row (§ 34.4, § 34.5); `None` when
/// nothing changed. `trial` is the token this attempt claimed for the row (the trial's result,
/// [`finish_trial`] is the same call); `failure` is required for a counted failure.
///
/// An answer on a row without soft failures, a neutral signal without a trial, and any signal
/// that does not count for the table cost no write.
pub async fn record(
    pool: &PgPool,
    kind: Kind,
    id: Uuid,
    signal: Signal,
    failure: Option<&Reason>,
    trial: Option<Uuid>,
) -> AppResult<Option<Recorded>> {
    if trial.is_none() {
        let counts = matches!(
            (kind, signal),
            (Kind::Model, Signal::Soft | Signal::HardModel)
                | (Kind::Connector, Signal::HardConnector)
        );
        if kind == Kind::Model && signal == Signal::Answered {
            // `record_answer`: only a row with a count needs the reset; no lock, no row.
            let r = sqlx::query(
                "UPDATE llm_model_health SET soft_failures = 0 \
                 WHERE model_id = $1 AND state = 'healthy' AND soft_failures > 0",
            )
            .bind(id)
            .execute(pool)
            .await?;
            if r.rows_affected() == 0 {
                return Ok(None);
            }
            return Ok(Some(Recorded {
                row: HealthRow::default(),
                transition: None,
            }));
        }
        if !counts {
            return Ok(None);
        }
    }
    let mut tx = pool.begin().await?;
    // § 34.29.3: a signal that can take the row out for good removes models from the global
    // assignment in this transaction; the assignment lock comes before the health row lock (the
    // API takes it before it locks a connector or model row), so the two never wait on each
    // other in opposite order.
    let may_go_hard =
        trial.is_some() || matches!(signal, Signal::HardModel | Signal::HardConnector);
    if may_go_hard {
        crate::repo::llm_removals::lock_assignment(&mut tx).await?;
    }
    let ensure = match kind {
        Kind::Model => {
            "INSERT INTO llm_model_health (model_id) VALUES ($1) ON CONFLICT (model_id) DO NOTHING"
        }
        Kind::Connector => {
            "INSERT INTO llm_connector_health (connector_id) VALUES ($1) \
             ON CONFLICT (connector_id) DO NOTHING"
        }
    };
    if trial.is_none() {
        sqlx::query(ensure).bind(id).execute(&mut *tx).await?;
    }
    let Some((now, before)) = lock(&mut tx, kind, id).await? else {
        return Ok(None);
    };
    let failure = failure.map(clamp_reason);
    let Some((after, transition)) =
        llm_health::apply_any(kind, &before, signal, failure.as_ref(), trial, now)
    else {
        return Ok(None);
    };
    write(&mut tx, kind, id, &after).await?;
    if let Some(t) = transition {
        announce(&mut tx, kind, id, &after, t).await?;
    }
    if transition == Some(Transition::Out) && after.state == HealthState::OutHard {
        remove_for_hard_out(&mut tx, kind, id, &after).await?;
    }
    tx.commit().await?;
    if kind == Kind::Connector && transition == Some(Transition::Back) {
        // § 34.12: the connector's return resumes the evaluation queue of its models.
        if let Err(e) = crate::repo::llm_models::kick_evaluation_for_connector(pool, id).await {
            tracing::warn!(error = %e, connector_id = %id, "evaluation queue not resumed");
        }
    }
    Ok(Some(Recorded {
        row: after,
        transition,
    }))
}

/// § 34.29.4: a row that went into `out_hard` takes its models out of the global assignment
/// (a connector: all its models; a model: itself), actor system, in the transition's transaction.
/// Idempotent; the events go out with the commit.
async fn remove_for_hard_out(
    conn: &mut PgConnection,
    kind: Kind,
    id: Uuid,
    row: &HealthRow,
) -> AppResult<()> {
    use crate::repo::llm_removals;
    let Some(reason) = row
        .reason
        .as_ref()
        .and_then(|r| llm_removals::reason_for_class(r.class))
    else {
        return Ok(());
    };
    let (models, connector) = match kind {
        Kind::Connector => (llm_removals::models_of_connector(conn, id).await?, Some(id)),
        Kind::Model => (vec![id], connector_of(conn, kind, id).await?),
    };
    let removed = llm_removals::remove_models(
        conn,
        &RequestContext::default(),
        &models,
        reason,
        &Actor::system(),
        connector,
    )
    .await?;
    llm_removals::publish_events(conn, &removed).await
}

/// The result of a trial call (§ 34.5): [`record`] with the claimed token. Zero changes when the
/// lease expired and another call took over.
pub async fn finish_trial(
    pool: &PgPool,
    kind: Kind,
    id: Uuid,
    token: Uuid,
    signal: Signal,
    failure: Option<&Reason>,
) -> AppResult<Option<Recorded>> {
    record(pool, kind, id, signal, failure, Some(token)).await
}

/// Claims the trial call of an out row whose `out_until` passed (or whose trial lease expired);
/// `Some(token)` for exactly one of any number of concurrent claimers.
pub async fn claim_trial(pool: &PgPool, kind: Kind, id: Uuid) -> AppResult<Option<Uuid>> {
    let sql = match kind {
        Kind::Model => {
            "UPDATE llm_model_health SET state = 'trial', trial_token = gen_random_uuid(), \
               trial_lease_until = now() + make_interval(secs => (coalesce( \
                 (SELECT c.timeout_secs FROM llm_models m JOIN llm_connectors c \
                    ON c.id = m.connector_id WHERE m.id = $1), 600) + $2)::double precision) \
             WHERE model_id = $1 AND ((state IN ('out_soft', 'out_hard') AND out_until <= now()) \
                OR (state = 'trial' AND trial_lease_until < now())) \
             RETURNING trial_token"
        }
        Kind::Connector => {
            "UPDATE llm_connector_health SET state = 'trial', trial_token = gen_random_uuid(), \
               trial_lease_until = now() + make_interval(secs => (coalesce( \
                 (SELECT c.timeout_secs FROM llm_connectors c WHERE c.id = $1), 600) + $2) \
                 ::double precision) \
             WHERE connector_id = $1 AND ((state = 'out_hard' AND out_until <= now()) \
                OR (state = 'trial' AND trial_lease_until < now())) \
             RETURNING trial_token"
        }
    };
    let mut tx = pool.begin().await?;
    let token: Option<Uuid> = sqlx::query_scalar(sql)
        .bind(id)
        .bind(llm_health::TRIAL_LEASE_EXTRA_SECS as i32)
        .fetch_optional(&mut *tx)
        .await?;
    if token.is_some()
        && let Some(connector) = connector_of(&mut tx, kind, id).await?
    {
        publish(&mut tx, kind, id, connector).await;
    }
    tx.commit().await?;
    Ok(token)
}

/// Puts a row back into rotation by an administrator (§ 34.5): `healthy`, `back_via = admin`,
/// counters 0. `None` when the row is missing or already healthy (the API answers `conflict`).
/// The caller records the audit entry and the event in the same transaction. Putting back a
/// connector leaves its models' rows as they are (§ 34.6).
pub async fn put_back(
    conn: &mut PgConnection,
    kind: Kind,
    id: Uuid,
    by: Uuid,
) -> AppResult<Option<HealthRow>> {
    let Some((now, before)) = lock(conn, kind, id).await? else {
        return Ok(None);
    };
    if before.is_healthy() {
        return Ok(None);
    }
    let after = llm_health::back(HealthBackVia::Admin, Some(by), now);
    write(conn, kind, id, &after).await?;
    Ok(Some(after))
}

/// Locks the row of `id` and returns it with the transaction's `now()`; `None` when missing.
async fn lock(
    conn: &mut PgConnection,
    kind: Kind,
    id: Uuid,
) -> AppResult<Option<(OffsetDateTime, HealthRow)>> {
    let sql = match kind {
        Kind::Model => {
            "SELECT model_id AS id, state, soft_failures, out_count, reason_class, \
               reason_http_status, reason_message, out_since, out_until, trial_token, \
               trial_lease_until, back_via, back_at, back_by FROM llm_model_health \
             WHERE model_id = $1 FOR UPDATE"
        }
        Kind::Connector => {
            "SELECT connector_id AS id, state, 0::smallint AS soft_failures, out_count, \
               reason_class, reason_http_status, reason_message, out_since, out_until, \
               trial_token, trial_lease_until, back_via, back_at, back_by \
             FROM llm_connector_health WHERE connector_id = $1 FOR UPDATE"
        }
    };
    let Some(r) = sqlx::query_as::<_, RowDb>(sql)
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?
    else {
        return Ok(None);
    };
    let now: OffsetDateTime = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await?;
    Ok(Some((now, r.into_row()?.1)))
}

async fn write(conn: &mut PgConnection, kind: Kind, id: Uuid, r: &HealthRow) -> AppResult<()> {
    let reason = r.reason.as_ref();
    match kind {
        Kind::Model => {
            sqlx::query(
                "UPDATE llm_model_health SET state = $2, soft_failures = $3, out_count = $4, \
                   reason_class = $5, reason_http_status = $6, reason_message = $7, \
                   out_since = $8, out_until = $9, trial_token = $10, trial_lease_until = $11, \
                   back_via = $12, back_at = $13, back_by = $14 \
                 WHERE model_id = $1",
            )
            .bind(id)
            .bind(r.state.as_str())
            .bind(r.soft_failures)
            .bind(r.out_count)
            .bind(reason.map(|x| x.class.as_str()))
            .bind(reason.and_then(|x| x.http_status))
            .bind(reason.and_then(|x| x.message.as_deref()))
            .bind(r.out_since)
            .bind(r.out_until)
            .bind(r.trial_token)
            .bind(r.trial_lease_until)
            .bind(r.back_via.map(HealthBackVia::as_str))
            .bind(r.back_at)
            .bind(r.back_by)
            .execute(&mut *conn)
            .await?;
        }
        Kind::Connector => {
            sqlx::query(
                "UPDATE llm_connector_health SET state = $2, out_count = $3, \
                   reason_class = $4, reason_http_status = $5, reason_message = $6, \
                   out_since = $7, out_until = $8, trial_token = $9, trial_lease_until = $10, \
                   back_via = $11, back_at = $12, back_by = $13 \
                 WHERE connector_id = $1",
            )
            .bind(id)
            .bind(r.state.as_str())
            .bind(r.out_count)
            .bind(reason.map(|x| x.class.as_str()))
            .bind(reason.and_then(|x| x.http_status))
            .bind(reason.and_then(|x| x.message.as_deref()))
            .bind(r.out_since)
            .bind(r.out_until)
            .bind(r.trial_token)
            .bind(r.trial_lease_until)
            .bind(r.back_via.map(HealthBackVia::as_str))
            .bind(r.back_at)
            .bind(r.back_by)
            .execute(&mut *conn)
            .await?;
        }
    }
    Ok(())
}

/// A failure as the columns allow it: a status in 100..=599, a non-empty message of at most 400
/// characters (already sanitised by `llm::provider_error`).
fn clamp_reason(r: &Reason) -> Reason {
    Reason {
        class: r.class,
        http_status: r.http_status.filter(|s| (100..=599).contains(s)),
        message: r
            .message
            .as_deref()
            .map(|m| m.chars().take(MAX_MESSAGE).collect::<String>())
            .filter(|m| !m.is_empty()),
    }
}

/// The connector of a model row (or the connector row's own id).
async fn connector_of(conn: &mut PgConnection, kind: Kind, id: Uuid) -> AppResult<Option<Uuid>> {
    Ok(match kind {
        Kind::Connector => Some(id),
        Kind::Model => {
            sqlx::query_scalar("SELECT connector_id FROM llm_models WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *conn)
                .await?
        }
    })
}

async fn publish(conn: &mut PgConnection, kind: Kind, id: Uuid, connector: Uuid) {
    let data = match kind {
        Kind::Model => json!({"connector_id": connector, "model_id": id}),
        Kind::Connector => json!({"connector_id": connector}),
    };
    if let Err(e) = crate::events::publish(conn, ev::LLM_HEALTH_CHANGED, None, data).await {
        tracing::warn!(error = %e, "llm_health.changed not published");
    }
}

/// The audit entry (system: `llm_model.out` / `.back`, `llm_connector.out` / `.back`) and the
/// event of a transition. A released trial gets the event only. Summaries carry ids, the state,
/// the class, status, times and counts; never the provider's message.
async fn announce(
    conn: &mut PgConnection,
    kind: Kind,
    id: Uuid,
    row: &HealthRow,
    t: Transition,
) -> AppResult<()> {
    let connector = connector_of(conn, kind, id).await?;
    let (target, key) = match kind {
        Kind::Model => ("llm_model", "model_id"),
        Kind::Connector => ("llm_connector", "connector_id"),
    };
    let action = match (kind, t) {
        (Kind::Model, Transition::Out) => Some(actions::LLM_MODEL_OUT),
        (Kind::Model, Transition::Back) => Some(actions::LLM_MODEL_BACK),
        (Kind::Connector, Transition::Out) => Some(actions::LLM_CONNECTOR_OUT),
        (Kind::Connector, Transition::Back) => Some(actions::LLM_CONNECTOR_BACK),
        (_, Transition::Released) => None,
    };
    if let Some(action) = action {
        let summary = match t {
            Transition::Out => json!({
                (key): id,
                "state": row.state.as_str(),
                "class": row.reason.as_ref().map(|r| r.class.as_str()),
                "http_status": row.reason.as_ref().and_then(|r| r.http_status),
                "out_until": row.out_until.and_then(|u| u.format(&time::format_description::well_known::Rfc3339).ok()),
                "out_count": row.out_count,
            }),
            _ => json!({ (key): id, "via": "trial" }),
        };
        audit::record(
            &mut *conn,
            &RequestContext::default(),
            &AuditEvent::new(Actor::system(), action)
                .target(target, id)
                .summary(summary),
        )
        .await?;
    }
    if let Some(c) = connector {
        publish(conn, kind, id, c).await;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Wire views (admin only)

/// The wire view of a connector row (`None` = no row: healthy).
pub fn connector_health(
    row: Option<&HealthRow>,
    user: impl Fn(Uuid) -> Option<UserRef>,
) -> ConnectorHealth {
    let Some(r) = row else {
        return ConnectorHealth::healthy();
    };
    ConnectorHealth {
        state: r.state,
        out_count: r.out_count,
        reason_class: r.reason.as_ref().map(|x| x.class),
        reason_http_status: r.reason.as_ref().and_then(|x| x.http_status),
        reason_message: r.reason.as_ref().and_then(|x| x.message.clone()),
        out_since: r.out_since,
        out_until: r.out_until,
        back_via: r.back_via,
        back_at: r.back_at,
        back_by: r.back_by.and_then(&user),
    }
}

/// The effective health of a model (§ 34.3): the worse of its own row and its connector's row,
/// `cause = connector` when the connector decides it. `soft_failures` is always the model's own.
pub fn model_health(
    model: Option<&HealthRow>,
    connector: Option<&HealthRow>,
    user: impl Fn(Uuid) -> Option<UserRef>,
) -> ModelHealth {
    let m = model.cloned().unwrap_or_default();
    let c = connector.cloned().unwrap_or_default();
    let effective = llm_health::worse(m.state, c.state);
    let (cause, decides) = if effective == HealthState::Healthy {
        (None, &m)
    } else if c.state == effective && m.state != effective {
        (Some(HealthCause::Connector), &c)
    } else {
        (Some(HealthCause::Model), &m)
    };
    ModelHealth {
        state: effective,
        cause,
        soft_failures: m.soft_failures,
        out_count: decides.out_count,
        reason_class: decides.reason.as_ref().map(|x| x.class),
        reason_http_status: decides.reason.as_ref().and_then(|x| x.http_status),
        reason_message: decides.reason.as_ref().and_then(|x| x.message.clone()),
        out_since: decides.out_since,
        out_until: decides.out_until,
        back_via: decides.back_via,
        back_at: decides.back_at,
        back_by: decides.back_by.and_then(&user),
    }
}

/// Every `back_by` of `rows` (to resolve the admins' names).
pub fn back_by_ids<'a>(rows: impl IntoIterator<Item = &'a HealthRow>) -> Vec<Uuid> {
    let mut v: Vec<Uuid> = rows.into_iter().filter_map(|r| r.back_by).collect();
    v.sort();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(class: LlmErrorClass) -> HealthRow {
        HealthRow {
            state: if class.is_hard_refusal() {
                HealthState::OutHard
            } else {
                HealthState::OutSoft
            },
            out_count: 1,
            reason: Some(Reason {
                class,
                http_status: Some(402),
                message: Some("no credit".into()),
            }),
            out_since: Some(OffsetDateTime::UNIX_EPOCH),
            out_until: Some(OffsetDateTime::UNIX_EPOCH),
            ..HealthRow::default()
        }
    }

    #[test]
    fn the_effective_state_is_the_worse_with_its_cause() {
        let healthy = model_health(None, None, |_| None);
        assert_eq!(healthy, ModelHealth::healthy());
        let c = out(LlmErrorClass::InsufficientCredit);
        let m = model_health(None, Some(&c), |_| None);
        assert_eq!(m.state, HealthState::OutHard);
        assert_eq!(m.cause, Some(HealthCause::Connector));
        assert_eq!(m.reason_class, Some(LlmErrorClass::InsufficientCredit));
        let soft = out(LlmErrorClass::ServerError);
        let both = model_health(Some(&soft), Some(&c), |_| None);
        assert_eq!(both.cause, Some(HealthCause::Connector));
        let own = model_health(Some(&soft), None, |_| None);
        assert_eq!(
            (own.state, own.cause),
            (HealthState::OutSoft, Some(HealthCause::Model))
        );
        let ch = connector_health(Some(&c), |_| None);
        assert_eq!(ch.reason_message.as_deref(), Some("no credit"));
        assert_eq!(connector_health(None, |_| None), ConnectorHealth::healthy());
    }
}
