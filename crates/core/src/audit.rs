//! Append-only audit log.
//!
//! Write an entry in the **same transaction** as the change it describes, so the log can never
//! disagree with the data. Summaries hold before/after values of changed fields only, and never
//! secrets (tokens, passwords, TOTP seeds): record `"token_replaced": true` instead.

use api_types::audit::{
    ActorKind, AuditActor, AuditEntry, AuditListQuery, AuditListResponse, AuditOutcome,
};
use sqlx::{FromRow, PgExecutor, PgPool, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::RequestContext;
use crate::error::{AppError, AppResult};

/// Who performed an action.
#[derive(Debug, Clone)]
pub struct Actor {
    pub kind: ActorKind,
    pub user_id: Option<Uuid>,
    /// Username snapshot (or the attempted username for anonymous failures).
    pub label: Option<String>,
}

impl Actor {
    pub fn user(id: Uuid, username: impl Into<String>) -> Self {
        Self {
            kind: ActorKind::User,
            user_id: Some(id),
            label: Some(username.into()),
        }
    }
    pub fn anonymous(attempted_username: Option<String>) -> Self {
        Self {
            kind: ActorKind::Anonymous,
            user_id: None,
            label: attempted_username,
        }
    }
    pub fn system() -> Self {
        Self {
            kind: ActorKind::System,
            user_id: None,
            label: None,
        }
    }
    /// `scanctl` command. `operator` is the name given with `--operator` (the environment's
    /// `$USER` is not used: it is unset in the container and caller-controlled anyway).
    pub fn cli(operator: Option<&str>) -> Self {
        Self {
            kind: ActorKind::Cli,
            user_id: None,
            label: operator
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(128).collect()),
        }
    }
}

/// One audit entry to be written.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub actor: Actor,
    /// One of `api_types::audit::actions::*`.
    pub action: &'static str,
    pub target_type: Option<&'static str>,
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,
    /// `{"before": {...}, "after": {...}}` or other non-secret context.
    pub summary: serde_json::Value,
}

impl AuditEvent {
    pub fn new(actor: Actor, action: &'static str) -> Self {
        Self {
            actor,
            action,
            target_type: None,
            target_id: None,
            outcome: AuditOutcome::Success,
            summary: serde_json::Value::Object(Default::default()),
        }
    }

    pub fn target(mut self, target_type: &'static str, id: impl ToString) -> Self {
        self.target_type = Some(target_type);
        self.target_id = Some(id.to_string());
        self
    }

    pub fn outcome(mut self, outcome: AuditOutcome) -> Self {
        self.outcome = outcome;
        self
    }

    pub fn summary(mut self, summary: serde_json::Value) -> Self {
        self.summary = summary;
        self
    }
}

fn actor_kind_from_db(s: &str) -> AppResult<ActorKind> {
    match s {
        "user" => Ok(ActorKind::User),
        "system" => Ok(ActorKind::System),
        "cli" => Ok(ActorKind::Cli),
        "anonymous" => Ok(ActorKind::Anonymous),
        other => Err(AppError::Internal(format!(
            "unknown audit actor kind {other:?}"
        ))),
    }
}

fn outcome_from_db(s: &str) -> AppResult<AuditOutcome> {
    match s {
        "success" => Ok(AuditOutcome::Success),
        "failure" => Ok(AuditOutcome::Failure),
        "denied" => Ok(AuditOutcome::Denied),
        other => Err(AppError::Internal(format!(
            "unknown audit outcome {other:?}"
        ))),
    }
}

fn actor_kind_str(k: ActorKind) -> &'static str {
    match k {
        ActorKind::User => "user",
        ActorKind::System => "system",
        ActorKind::Cli => "cli",
        ActorKind::Anonymous => "anonymous",
    }
}

fn outcome_str(o: AuditOutcome) -> &'static str {
    match o {
        AuditOutcome::Success => "success",
        AuditOutcome::Failure => "failure",
        AuditOutcome::Denied => "denied",
    }
}

/// Inserts one entry and returns its id. Pass a transaction to keep it atomic with the change.
pub async fn record<'e, E: PgExecutor<'e>>(
    exec: E,
    ctx: &RequestContext,
    ev: &AuditEvent,
) -> AppResult<i64> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO audit_log
            (actor_kind, actor_user_id, actor_label, action, target_type, target_id,
             outcome, summary, ip, user_agent, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::inet, $10, $11)
         RETURNING id",
    )
    .bind(actor_kind_str(ev.actor.kind))
    .bind(ev.actor.user_id)
    .bind(ev.actor.label.as_deref())
    .bind(ev.action)
    .bind(ev.target_type)
    .bind(ev.target_id.as_deref())
    .bind(outcome_str(ev.outcome))
    .bind(&ev.summary)
    .bind(ctx.ip.map(|ip| ip.to_string()))
    .bind(ctx.user_agent.as_deref())
    .bind(ctx.request_id.as_deref())
    .fetch_one(exec)
    .await?;
    Ok(id)
}

/// Default and maximum page size of [`list`].
pub const DEFAULT_LIST_LIMIT: u32 = 50;
pub const MAX_LIST_LIMIT: u32 = 200;

#[derive(FromRow)]
struct AuditRow {
    id: i64,
    occurred_at: OffsetDateTime,
    actor_kind: String,
    actor_user_id: Option<Uuid>,
    actor_label: Option<String>,
    action: String,
    target_type: Option<String>,
    target_id: Option<String>,
    outcome: String,
    summary: serde_json::Value,
    ip: Option<String>,
    user_agent: Option<String>,
    request_id: Option<String>,
}

impl AuditRow {
    fn into_entry(self) -> AppResult<AuditEntry> {
        Ok(AuditEntry {
            id: self.id,
            occurred_at: self.occurred_at,
            actor: AuditActor {
                kind: actor_kind_from_db(&self.actor_kind)?,
                user_id: self.actor_user_id,
                label: self.actor_label,
            },
            action: self.action,
            target_type: self.target_type,
            target_id: self.target_id,
            outcome: outcome_from_db(&self.outcome)?,
            summary: self.summary,
            ip: self.ip,
            user_agent: self.user_agent,
            request_id: self.request_id,
        })
    }
}

/// Lists entries newest first (`id DESC`) with keyset pagination (`GET /api/v1/audit-log`).
///
/// Filters: `actor_id`, `action` (exact, or a prefix when it ends in `.`), `target_type`,
/// `target_id`, `from` (inclusive), `to` (inclusive), `before_id` (cursor: entries with a
/// smaller id). `limit` defaults to 50 and is clamped to 1..=200. `next_before_id` is the id of
/// the last returned entry when more entries match, else `None`.
pub async fn list(pool: &PgPool, query: &AuditListQuery) -> AppResult<AuditListResponse> {
    let limit = query
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let mut qb = QueryBuilder::new(
        "SELECT id, occurred_at, actor_kind, actor_user_id, actor_label, action, target_type,
                target_id, outcome, summary, host(ip) AS ip, user_agent, request_id
         FROM audit_log WHERE TRUE",
    );
    if let Some(actor) = query.actor_id {
        qb.push(" AND actor_user_id = ").push_bind(actor);
    }
    if let Some(action) = query.action.as_deref().filter(|a| !a.is_empty()) {
        if action.ends_with('.') {
            qb.push(" AND action LIKE ")
                .push_bind(format!("{}%", crate::repo::like_escape(action)))
                .push(" ESCAPE '\\'");
        } else {
            qb.push(" AND action = ").push_bind(action.to_owned());
        }
    }
    if let Some(t) = query.target_type.as_deref() {
        qb.push(" AND target_type = ").push_bind(t.to_owned());
    }
    if let Some(t) = query.target_id.as_deref() {
        qb.push(" AND target_id = ").push_bind(t.to_owned());
    }
    if let Some(from) = query.from {
        qb.push(" AND occurred_at >= ").push_bind(from);
    }
    if let Some(to) = query.to {
        qb.push(" AND occurred_at <= ").push_bind(to);
    }
    if let Some(before) = query.before_id {
        qb.push(" AND id < ").push_bind(before);
    }
    qb.push(" ORDER BY id DESC LIMIT ")
        .push_bind(i64::from(limit) + 1);
    let mut rows: Vec<AuditRow> = qb.build_query_as().fetch_all(pool).await?;
    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    let items = rows
        .into_iter()
        .map(AuditRow::into_entry)
        .collect::<AppResult<Vec<_>>>()?;
    let next_before_id = if has_more {
        items.last().map(|e| e.id)
    } else {
        None
    };
    Ok(AuditListResponse {
        items,
        next_before_id,
    })
}
