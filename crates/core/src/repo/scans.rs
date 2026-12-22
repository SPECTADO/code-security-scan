//! `scans`, `scan_phases`, `llm_calls`, `llm_call_payloads` and the budget statements (WP5;
//! `docs/design/stage2.md` § 3.4, § 4.7, § 6).

// Row tuples of `query_as` are spelled out where they are read.
#![allow(clippy::type_complexity)]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Connection, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{
    AgentGroup, CommandMode, CostSource, DecisionMode, LlmCallOutcome, LlmCallPurpose,
    LlmErrorClass, Micros, PartialReason, PhaseStatus, ScanErrorCode, ScanKind, ScanPhase,
    ScanStatus, ScanTrigger, SubmoduleMode, SubmoduleStatus,
};
use crate::error::{self, AppError};
use crate::repo::settings::EffectiveSettings;

/// Parses a stored enumeration value; an unknown value is an internal error.
pub(crate) fn parse_db<T>(value: &str, parse: fn(&str) -> Option<T>, what: &str) -> AppResult<T> {
    parse(value).ok_or_else(|| AppError::Internal(format!("unknown {what} {value:?} in database")))
}

/// The scan settings copied into `scans.config_snapshot.settings` when the scan is created
/// (§ 9.4: a later settings change does not affect a running scan). The worker reads only this
/// copy, never the live settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    pub wall_clock_limit_secs: i32,
    pub critic_reserve_pct: i16,
    pub isolated_tests: bool,
    pub decision_mode: DecisionMode,
    pub install_mode: CommandMode,
    pub install_command: Option<String>,
    pub build_mode: CommandMode,
    pub build_command: Option<String>,
    pub ignore_install_scripts: bool,
    /// Global `egress_hosts` plus the project's `extra_egress_hosts` (§ 7.5).
    pub egress_hosts: Vec<String>,
    pub deprioritised_paths: Vec<String>,
    pub carry_over_first: bool,
    pub llm_debug_log_days: i16,
    pub submodules: SubmoduleMode,
    /// The targeted-scan ceiling at creation (§ 36.9); 0 in snapshots made before it existed.
    pub targeted_cost_ceiling_micros: Micros,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            wall_clock_limit_secs: 21_600,
            critic_reserve_pct: 25,
            isolated_tests: false,
            decision_mode: DecisionMode::Off,
            install_mode: CommandMode::Auto,
            install_command: None,
            build_mode: CommandMode::Auto,
            build_command: None,
            ignore_install_scripts: false,
            egress_hosts: Vec::new(),
            deprioritised_paths: Vec::new(),
            carry_over_first: true,
            llm_debug_log_days: 0,
            submodules: SubmoduleMode::List,
            targeted_cost_ceiling_micros: 0,
        }
    }
}

impl ScanConfig {
    pub fn from_effective(s: &EffectiveSettings) -> Self {
        Self {
            wall_clock_limit_secs: s.wall_clock_limit_secs,
            critic_reserve_pct: s.critic_reserve_pct,
            isolated_tests: s.isolated_tests,
            decision_mode: s.decision_mode,
            install_mode: s.install_mode,
            install_command: s.install_command.clone(),
            build_mode: s.build_mode,
            build_command: s.build_command.clone(),
            ignore_install_scripts: s.ignore_install_scripts,
            egress_hosts: s.egress_hosts.clone(),
            deprioritised_paths: s.deprioritised_paths.clone(),
            carry_over_first: s.carry_over_first,
            llm_debug_log_days: s.llm_debug_log_days,
            submodules: s.submodules,
            targeted_cost_ceiling_micros: s.targeted_cost_ceiling_micros,
        }
    }

    /// The settings of a scan (`config_snapshot.settings`; defaults for anything missing).
    pub fn of(snapshot: &Value) -> Self {
        snapshot
            .get("settings")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub kind: ScanKind,
    pub target_finding_id: Option<Uuid>,
    pub trigger: ScanTrigger,
    pub requested_by: Option<Uuid>,
    pub schedule_id: Option<Uuid>,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub status: ScanStatus,
    pub phase: ScanPhase,
    pub partial_reasons: Vec<PartialReason>,
    pub error: Option<String>,
    /// Typed reason of a `failed` scan (ADR 0039).
    pub error_code: Option<ScanErrorCode>,
    pub cancel_requested_at: Option<OffsetDateTime>,
    pub cancel_requested_by: Option<Uuid>,
    pub cost_ceiling_micros: Micros,
    pub token_ceiling: Option<i64>,
    pub cost_spent_micros: Micros,
    pub cost_reserved_micros: Micros,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_incomplete: bool,
    pub threat_model_version_id: Option<Uuid>,
    pub threat_model_unapproved: bool,
    pub index_snapshot_id: Option<Uuid>,
    pub config_snapshot: Value,
    pub estimate: Option<Value>,
    pub summary: Option<Value>,
    /// The earlier scan this one continues (§ 32, ADR 0046); `None` for an ordinary scan.
    pub continues_scan_id: Option<Uuid>,
    /// The first scan of the chain; set together with `continues_scan_id`.
    pub chain_root_id: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub updated_at: OffsetDateTime,
}

impl ScanRow {
    /// The first scan of this scan's chain (itself for an ordinary scan or a chain's root).
    pub fn chain_root(&self) -> Uuid {
        self.chain_root_id.unwrap_or(self.id)
    }

    /// `completed`, `partial`, `failed` or `cancelled`.
    pub fn is_finished(&self) -> bool {
        !matches!(self.status, ScanStatus::Queued | ScanStatus::Running)
    }

    /// The settings copied at creation.
    pub fn config(&self) -> ScanConfig {
        ScanConfig::of(&self.config_snapshot)
    }
}

/// A submodule of the scanned commit (`scan_submodules`, ADR 0038 D12). Only the host of its
/// URL is kept: a URL in `.gitmodules` may carry credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmoduleRow {
    pub path: String,
    pub url_host: Option<String>,
    /// `owner/name` for github.com.
    pub repo: Option<String>,
    pub commit_sha: Option<String>,
    pub status: SubmoduleStatus,
}

/// A scan to create; the ceilings and `config_snapshot` are copied from the effective settings.
#[derive(Debug, Clone, PartialEq)]
pub struct NewScan {
    pub project_id: Uuid,
    pub kind: ScanKind,
    pub target_finding_id: Option<Uuid>,
    pub trigger: ScanTrigger,
    pub requested_by: Option<Uuid>,
    pub schedule_id: Option<Uuid>,
    pub branch: String,
    pub cost_ceiling_micros: Micros,
    pub token_ceiling: Option<i64>,
    pub config_snapshot: Value,
    /// A pinned commit (continuations only, § 32.6); `scan.source` sets it otherwise.
    pub commit_sha: Option<String>,
    /// The scan this one continues and the chain's first scan (§ 32.3); both or neither.
    pub continues_scan_id: Option<Uuid>,
    pub chain_root_id: Option<Uuid>,
}

impl NewScan {
    /// A full scan with the ceilings and settings of `s` (`branch` = the effective branch unless
    /// given). Shared by `scans.start` (API), the scheduler tick and `scanctl bench run`.
    pub fn full(
        project_id: Uuid,
        trigger: ScanTrigger,
        requested_by: Option<Uuid>,
        schedule_id: Option<Uuid>,
        branch: Option<String>,
        s: &EffectiveSettings,
    ) -> Self {
        Self {
            project_id,
            kind: ScanKind::Full,
            target_finding_id: None,
            trigger,
            requested_by,
            schedule_id,
            branch: branch.unwrap_or_else(|| s.branch.clone()),
            cost_ceiling_micros: s.cost_ceiling_micros,
            token_ceiling: s.token_ceiling,
            config_snapshot: serde_json::json!({ "settings": ScanConfig::from_effective(s) }),
            commit_sha: None,
            continues_scan_id: None,
            chain_root_id: None,
        }
    }

    /// A continuation of `earlier` (§ 32.4, ADR 0046 D19/D20): same project, kind, branch and
    /// commit; `trigger = manual` (it counts toward the daily cap of its kind); a fresh cost
    /// ceiling and the **current** settings of `s` (an admin's later tightening applies);
    /// `config_snapshot.continuation` records the link for the worker.
    pub fn continuation(
        earlier: &ScanRow,
        requested_by: Option<Uuid>,
        s: &EffectiveSettings,
    ) -> Self {
        let root = earlier.chain_root();
        let mut new = Self::full(
            earlier.project_id,
            ScanTrigger::Manual,
            requested_by,
            None,
            Some(earlier.branch.clone()),
            s,
        )
        .with_kind(earlier.kind);
        new.commit_sha = earlier.commit_sha.clone();
        new.continues_scan_id = Some(earlier.id);
        new.chain_root_id = Some(root);
        new.config_snapshot["continuation"] = serde_json::json!({
            "continues_scan_id": earlier.id,
            "chain_root_id": root,
        });
        new
    }

    /// The same scan as another kind: `ScanKind::Quick` for a quick scan (ADR 0040, § 6.8),
    /// which shares the full scan's ceilings, branch and settings. A tools-only scan (ADR 0042,
    /// § 6.9) calls no model, so its cost ceiling is 0 and it has no token ceiling: any
    /// reservation it attempted would be refused. A targeted scan (ADR 0048, § 36.9) has its own
    /// cost ceiling, `targeted_cost_ceiling_micros` of the settings snapshot (by default half of
    /// the full-scan ceiling).
    pub fn with_kind(mut self, kind: ScanKind) -> Self {
        self.kind = kind;
        if kind == ScanKind::ToolsOnly {
            self.cost_ceiling_micros = 0;
            self.token_ceiling = None;
        }
        if kind == ScanKind::Targeted {
            self.cost_ceiling_micros =
                ScanConfig::of(&self.config_snapshot).targeted_cost_ceiling_micros;
        }
        self
    }

    /// A re-verification of one finding (§ 11.5) with `reverify_ceiling_micros`.
    pub fn reverify(
        project_id: Uuid,
        finding_id: Uuid,
        requested_by: Option<Uuid>,
        note: Option<String>,
        s: &EffectiveSettings,
    ) -> Self {
        Self {
            project_id,
            kind: ScanKind::Reverify,
            target_finding_id: Some(finding_id),
            trigger: ScanTrigger::Reverify,
            requested_by,
            schedule_id: None,
            branch: s.branch.clone(),
            cost_ceiling_micros: s.reverify_ceiling_micros,
            token_ceiling: None,
            config_snapshot: serde_json::json!({
                "settings": ScanConfig::from_effective(s),
                "resolver_note": note,
            }),
            commit_sha: None,
            continues_scan_id: None,
            chain_root_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanPhaseRow {
    pub scan_id: Uuid,
    pub phase: ScanPhase,
    pub status: PhaseStatus,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub detail: Value,
}

/// Result of the exactly-once phase guard (§ 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseStart {
    /// The phase is now `running` (first run or a re-run after a crash).
    Started,
    /// The phase already ended (`done`/`failed`/`skipped`): the handler returns immediately.
    AlreadyFinished(PhaseStatus),
}

/// One LLM call to record (`llm_calls`, append-only).
#[derive(Debug, Clone, PartialEq)]
pub struct NewLlmCall {
    pub scan_id: Option<Uuid>,
    pub task_id: Option<Uuid>,
    /// `scan` for scan calls; otherwise `run_id` names the probe run, proposal or profile run
    /// and `scan_id` is `None` (§ 30.12, DB constraint `llm_calls_purpose_subject`).
    pub purpose: LlmCallPurpose,
    pub run_id: Option<Uuid>,
    /// Profile calls only (`llm_calls_profile_project`).
    pub project_id: Option<Uuid>,
    pub agent_group: AgentGroup,
    pub connector_id: Option<Uuid>,
    pub model_id: Option<Uuid>,
    pub model_name: String,
    pub prompt_id: String,
    pub prompt_version: String,
    pub prompt_hash: String,
    pub attempt: i16,
    pub outcome: LlmCallOutcome,
    /// Failed calls only (`error`, `retryable_error`, `context_overflow`; DB constraint
    /// `llm_calls_error_only_on_failure`, § 33.2): the typed class, the HTTP status when the
    /// provider answered, and the sanitised provider message (≤ 300 characters plus an
    /// ellipsis, key-like strings redacted, no control characters; `llm::provider_error`).
    pub error_class: Option<LlmErrorClass>,
    pub http_status: Option<i16>,
    pub error_message: Option<String>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cache_read_tokens: Option<i64>,
    pub cache_write_tokens: Option<i64>,
    pub cost_micros: Micros,
    pub cost_source: CostSource,
    pub temperature_applied: bool,
    pub seed_applied: bool,
    pub latency_ms: i32,
    /// Place in the group's chain (0 primary, 1, 2; § 34.7): scan and profile calls of the chain
    /// only (DB constraint `llm_calls_chain_position_purpose`); `None` for ensemble members,
    /// probe and referee calls.
    pub chain_position: Option<i16>,
    /// The attempt was the trial call of a model or connector out of rotation (§ 34.5).
    pub trial: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LlmCallRow {
    pub id: i64,
    pub call: NewLlmCall,
    pub has_payload: bool,
    pub created_at: OffsetDateTime,
}

/// Usage aggregated per agent group and model (`scans.usage`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageAggregate {
    pub agent_group: AgentGroup,
    pub model_id: Option<Uuid>,
    pub model_name: String,
    /// The lowest chain position the model's calls of this group were recorded with (§ 34.7);
    /// `None` for ensemble members and calls before § 34.
    pub chain_position: Option<i16>,
    /// Tasks whose call of this group the model answered (`outcome = ok`).
    pub tasks: i64,
    pub calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_micros: Micros,
    pub failed_calls: i64,
}

const SCAN_COLS: &str = "id, project_id, kind, target_finding_id, trigger, requested_by, schedule_id, \
     branch, commit_sha, status, phase, partial_reasons, error, error_code, cancel_requested_at, \
     cancel_requested_by, cost_ceiling_micros, token_ceiling, cost_spent_micros, \
     cost_reserved_micros, tokens_in, tokens_out, cost_incomplete, threat_model_version_id, \
     threat_model_unapproved, index_snapshot_id, config_snapshot, estimate, summary, \
     continues_scan_id, chain_root_id, created_at, started_at, finished_at, updated_at";

#[derive(FromRow)]
struct ScanDb {
    id: Uuid,
    project_id: Uuid,
    kind: String,
    target_finding_id: Option<Uuid>,
    trigger: String,
    requested_by: Option<Uuid>,
    schedule_id: Option<Uuid>,
    branch: String,
    commit_sha: Option<String>,
    status: String,
    phase: String,
    partial_reasons: Vec<String>,
    error: Option<String>,
    error_code: Option<String>,
    cancel_requested_at: Option<OffsetDateTime>,
    cancel_requested_by: Option<Uuid>,
    cost_ceiling_micros: i64,
    token_ceiling: Option<i64>,
    cost_spent_micros: i64,
    cost_reserved_micros: i64,
    tokens_in: i64,
    tokens_out: i64,
    cost_incomplete: bool,
    threat_model_version_id: Option<Uuid>,
    threat_model_unapproved: bool,
    index_snapshot_id: Option<Uuid>,
    config_snapshot: Value,
    estimate: Option<Value>,
    summary: Option<Value>,
    continues_scan_id: Option<Uuid>,
    chain_root_id: Option<Uuid>,
    created_at: OffsetDateTime,
    started_at: Option<OffsetDateTime>,
    finished_at: Option<OffsetDateTime>,
    updated_at: OffsetDateTime,
}

impl ScanDb {
    fn into_row(self) -> AppResult<ScanRow> {
        Ok(ScanRow {
            id: self.id,
            project_id: self.project_id,
            kind: parse_db(&self.kind, ScanKind::parse, "scan kind")?,
            target_finding_id: self.target_finding_id,
            trigger: parse_db(&self.trigger, ScanTrigger::parse, "scan trigger")?,
            requested_by: self.requested_by,
            schedule_id: self.schedule_id,
            branch: self.branch,
            commit_sha: self.commit_sha,
            status: parse_db(&self.status, ScanStatus::parse, "scan status")?,
            phase: parse_db(&self.phase, ScanPhase::parse, "scan phase")?,
            partial_reasons: self
                .partial_reasons
                .iter()
                .map(|r| parse_db(r, PartialReason::parse, "partial reason"))
                .collect::<AppResult<_>>()?,
            error: self.error,
            error_code: self
                .error_code
                .as_deref()
                .map(|c| parse_db(c, ScanErrorCode::parse, "scan error code"))
                .transpose()?,
            cancel_requested_at: self.cancel_requested_at,
            cancel_requested_by: self.cancel_requested_by,
            cost_ceiling_micros: self.cost_ceiling_micros,
            token_ceiling: self.token_ceiling,
            cost_spent_micros: self.cost_spent_micros,
            cost_reserved_micros: self.cost_reserved_micros,
            tokens_in: self.tokens_in,
            tokens_out: self.tokens_out,
            cost_incomplete: self.cost_incomplete,
            threat_model_version_id: self.threat_model_version_id,
            threat_model_unapproved: self.threat_model_unapproved,
            index_snapshot_id: self.index_snapshot_id,
            config_snapshot: self.config_snapshot,
            estimate: self.estimate,
            summary: self.summary,
            continues_scan_id: self.continues_scan_id,
            chain_root_id: self.chain_root_id,
            created_at: self.created_at,
            started_at: self.started_at,
            finished_at: self.finished_at,
            updated_at: self.updated_at,
        })
    }
}

fn sql(prefix: &str, suffix: &str) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(format!("{prefix} {SCAN_COLS} {suffix}"))
}

/// Creates the scan. `conflict` when a scan of the same kind is already active for the project
/// (`scans_one_active_uq`) or the finding (`scans_one_reverify_uq`); `validation_failed`
/// (`scan_id`, `already_continued`) when the scan a continuation continues was continued
/// meanwhile (`scans_continues_uq`, the race-safe last line of § 32.3). Runs as `scanner_app`
/// (`scans.start`, `findings.reverify`), which may not write `scan_phases` (§ 3.9): the worker
/// creates the phase rows with [`ensure_phases`] when the first phase job runs.
pub async fn insert(conn: &mut PgConnection, new: &NewScan) -> AppResult<ScanRow> {
    let mut tx = conn.begin().await?;
    let row = sqlx::query_as::<_, ScanDb>(sql(
        "INSERT INTO scans (project_id, kind, target_finding_id, trigger, requested_by, schedule_id, \
           branch, cost_ceiling_micros, token_ceiling, config_snapshot, commit_sha, \
           continues_scan_id, chain_root_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING",
        "",
    ))
    .bind(new.project_id)
    .bind(new.kind.as_str())
    .bind(new.target_finding_id)
    .bind(new.trigger.as_str())
    .bind(new.requested_by)
    .bind(new.schedule_id)
    .bind(&new.branch)
    .bind(new.cost_ceiling_micros)
    .bind(new.token_ceiling)
    .bind(&new.config_snapshot)
    .bind(&new.commit_sha)
    .bind(new.continues_scan_id)
    .bind(new.chain_root_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if error::is_unique_violation(&e, Some("scans_continues_uq")) {
            AppError::invalid_field("scan_id", "already_continued")
        } else if error::is_unique_violation(&e, Some("scans_one_active_uq"))
            || error::is_unique_violation(&e, Some("scans_one_reverify_uq"))
        {
            AppError::conflict("a scan is already active")
        } else {
            AppError::Database(e)
        }
    })?;
    tx.commit().await?;
    row.into_row()
}

/// Creates the scan's `scan_phases` rows (`pending`) if they do not exist yet (worker, every
/// phase job; idempotent).
pub async fn ensure_phases(conn: &mut PgConnection, scan_id: Uuid) -> AppResult<()> {
    let phases: Vec<&str> = ScanPhase::ALL
        .iter()
        .filter(|p| !matches!(p, ScanPhase::Queued | ScanPhase::Done))
        .map(|p| p.as_str())
        .collect();
    sqlx::query(
        "INSERT INTO scan_phases (scan_id, phase) SELECT $1, unnest($2::text[]) \
         ON CONFLICT (scan_id, phase) DO NOTHING",
    )
    .bind(scan_id)
    .bind(&phases)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Option<ScanRow>> {
    sqlx::query_as::<_, ScanDb>(sql("SELECT", "FROM scans WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .map(ScanDb::into_row)
        .transpose()
}

/// The scan locked `FOR UPDATE` in the caller's transaction (joins, finalise).
pub async fn lock(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<ScanRow>> {
    sqlx::query_as::<_, ScanDb>(sql("SELECT", "FROM scans WHERE id = $1 FOR UPDATE"))
        .bind(id)
        .fetch_optional(conn)
        .await?
        .map(ScanDb::into_row)
        .transpose()
}

/// The scan that continues `scan_id`, if any (at most one, `scans_continues_uq`).
pub async fn continued_by(pool: &PgPool, scan_id: Uuid) -> AppResult<Option<Uuid>> {
    Ok(
        sqlx::query_scalar("SELECT id FROM scans WHERE continues_scan_id = $1")
            .bind(scan_id)
            .fetch_optional(pool)
            .await?,
    )
}

/// `(continued scan, its continuation)` for the scans among `ids` that were continued.
pub async fn continued_by_many(pool: &PgPool, ids: &[Uuid]) -> AppResult<Vec<(Uuid, Uuid)>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(
        sqlx::query_as("SELECT continues_scan_id, id FROM scans WHERE continues_scan_id = ANY($1)")
            .bind(ids)
            .fetch_all(pool)
            .await?,
    )
}

/// Every link of the chain whose first scan is `root`, oldest first (§ 32.8).
pub async fn chain_links(pool: &PgPool, root: Uuid) -> AppResult<Vec<ScanRow>> {
    sqlx::query_as::<_, ScanDb>(sql(
        "SELECT",
        "FROM scans WHERE id = $1 OR chain_root_id = $1 ORDER BY created_at, id",
    ))
    .bind(root)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(ScanDb::into_row)
    .collect()
}

/// Keyset page by `created_at` (newest first).
pub async fn list(
    pool: &PgPool,
    project_id: Uuid,
    status: Option<ScanStatus>,
    before: Option<OffsetDateTime>,
    limit: i64,
) -> AppResult<Vec<ScanRow>> {
    sqlx::query_as::<_, ScanDb>(sql(
        "SELECT",
        "FROM scans WHERE project_id = $1 AND ($2::text IS NULL OR status = $2) \
         AND ($3::timestamptz IS NULL OR created_at < $3) \
         ORDER BY created_at DESC, id DESC LIMIT $4",
    ))
    .bind(project_id)
    .bind(status.map(|s| s.as_str()))
    .bind(before)
    .bind(limit.clamp(1, 200))
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(ScanDb::into_row)
    .collect()
}

/// Scans of `kind` started by users of the project since `since` (daily caps, § 21.1).
pub async fn count_user_started_since(
    conn: &mut PgConnection,
    project_id: Uuid,
    kind: ScanKind,
    since: OffsetDateTime,
) -> AppResult<i64> {
    // Quick, targeted and full scans share the manual-scan cap (ADR 0040, § 6.8; D25): all
    // count. Tools-only scans have their own cap (D10, ADR 0043): they cost no model money.
    let (trigger, kinds): (ScanTrigger, &[&str]) = match kind {
        ScanKind::Full | ScanKind::Quick | ScanKind::Targeted => {
            (ScanTrigger::Manual, &["full", "quick", "targeted"])
        }
        ScanKind::ToolsOnly => (ScanTrigger::Manual, &["tools_only"]),
        ScanKind::Reverify => (ScanTrigger::Reverify, &["reverify"]),
    };
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM scans WHERE project_id = $1 AND trigger = $2 AND kind = ANY($3) \
         AND created_at >= $4",
    )
    .bind(project_id)
    .bind(trigger.as_str())
    .bind(kinds)
    .bind(since)
    .fetch_one(conn)
    .await?)
}

/// Serialises user-started scan creation per project until the caller's transaction ends, so
/// the D10 daily caps (§ 21.1) are counted and the new scan inserted atomically: two
/// concurrent requests can never both pass a count of `limit - 1`.
pub async fn lock_scan_starts(conn: &mut PgConnection, project_id: Uuid) -> AppResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('scan_start:' || $1::text, 0))")
        .bind(project_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// API: sets `cancel_requested_at` / `_by` (the only columns `scanner_app` may update).
/// Returns `None` when the scan already ended. A second request keeps the first timestamp.
pub async fn request_cancel(
    conn: &mut PgConnection,
    id: Uuid,
    by: Uuid,
) -> AppResult<Option<ScanRow>> {
    sqlx::query_as::<_, ScanDb>(sql(
        "UPDATE scans SET cancel_requested_at = coalesce(cancel_requested_at, now()), \
           cancel_requested_by = coalesce(cancel_requested_by, $2) \
         WHERE id = $1 AND status IN ('queued', 'running') RETURNING",
        "",
    ))
    .bind(id)
    .bind(by)
    .fetch_optional(conn)
    .await?
    .map(ScanDb::into_row)
    .transpose()
}

#[derive(FromRow)]
struct PhaseDb {
    scan_id: Uuid,
    phase: String,
    status: String,
    started_at: Option<OffsetDateTime>,
    finished_at: Option<OffsetDateTime>,
    detail: Value,
}

impl PhaseDb {
    fn into_row(self) -> AppResult<ScanPhaseRow> {
        Ok(ScanPhaseRow {
            scan_id: self.scan_id,
            phase: parse_db(&self.phase, ScanPhase::parse, "scan phase")?,
            status: parse_db(&self.status, PhaseStatus::parse, "phase status")?,
            started_at: self.started_at,
            finished_at: self.finished_at,
            detail: self.detail,
        })
    }
}

/// The phases of a scan in pipeline order.
pub async fn phases(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<ScanPhaseRow>> {
    let mut list = sqlx::query_as::<_, PhaseDb>(
        "SELECT scan_id, phase, status, started_at, finished_at, detail FROM scan_phases \
         WHERE scan_id = $1",
    )
    .bind(scan_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(PhaseDb::into_row)
    .collect::<AppResult<Vec<_>>>()?;
    let order = |p: ScanPhase| ScanPhase::ALL.iter().position(|x| *x == p);
    list.sort_by_key(|r| order(r.phase));
    Ok(list)
}

/// The phases of a scan inside the caller's transaction (the join check, § 6.1).
pub async fn phases_in(conn: &mut PgConnection, scan_id: Uuid) -> AppResult<Vec<ScanPhaseRow>> {
    sqlx::query_as::<_, PhaseDb>(
        "SELECT scan_id, phase, status, started_at, finished_at, detail FROM scan_phases \
         WHERE scan_id = $1",
    )
    .bind(scan_id)
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(PhaseDb::into_row)
    .collect()
}

/// Marks every still `pending` phase `skipped` except `except` (scan failed, finalised or
/// cancelled); `reason` goes into the phase detail.
pub async fn skip_pending_phases(
    conn: &mut PgConnection,
    scan_id: Uuid,
    except: &[ScanPhase],
    reason: &str,
) -> AppResult<u64> {
    let except: Vec<&str> = except.iter().map(|p| p.as_str()).collect();
    let r = sqlx::query(
        "UPDATE scan_phases SET status = 'skipped', finished_at = now(), \
           detail = detail || jsonb_build_object('reason', $3::text) \
         WHERE scan_id = $1 AND status = 'pending' AND NOT (phase = ANY($2))",
    )
    .bind(scan_id)
    .bind(&except)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Creates a scan and enqueues its first phase (`scan.source`) in one transaction and publishes
/// `scan.created` (delivered on commit). Used by `scans.start`, `findings.reverify`, the
/// scheduler and `scanctl bench run`; `conflict` while another scan of the project is active.
pub async fn create(conn: &mut PgConnection, new: &NewScan) -> AppResult<ScanRow> {
    let mut tx = conn.begin().await?;
    let row = insert(&mut tx, new).await?;
    if let Some(job) = crate::domain::jobs::phase_job(row.id, ScanPhase::Source) {
        crate::jobs::enqueue(&mut *tx, &job).await?;
    }
    crate::events::publish(
        &mut tx,
        api_types::ws::stage2_events::SCAN_CREATED,
        Some(row.project_id),
        serde_json::json!({ "scan_id": row.id }),
    )
    .await?;
    tx.commit().await?;
    Ok(row)
}

/// One phase row (inside the caller's transaction).
pub async fn phase(
    conn: &mut PgConnection,
    scan_id: Uuid,
    phase: ScanPhase,
) -> AppResult<Option<ScanPhaseRow>> {
    sqlx::query_as::<_, PhaseDb>(
        "SELECT scan_id, phase, status, started_at, finished_at, detail FROM scan_phases \
         WHERE scan_id = $1 AND phase = $2",
    )
    .bind(scan_id)
    .bind(phase.as_str())
    .fetch_optional(conn)
    .await?
    .map(PhaseDb::into_row)
    .transpose()
}

/// The exactly-once guard at the start of every phase handler (§ 6.1).
pub async fn start_phase(
    conn: &mut PgConnection,
    scan_id: Uuid,
    phase: ScanPhase,
) -> AppResult<PhaseStart> {
    let started: Option<Uuid> = sqlx::query_scalar(
        "UPDATE scan_phases SET status = 'running', started_at = coalesce(started_at, now()) \
         WHERE scan_id = $1 AND phase = $2 AND status IN ('pending', 'running') RETURNING scan_id",
    )
    .bind(scan_id)
    .bind(phase.as_str())
    .fetch_optional(&mut *conn)
    .await?;
    if started.is_some() {
        return Ok(PhaseStart::Started);
    }
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM scan_phases WHERE scan_id = $1 AND phase = $2")
            .bind(scan_id)
            .bind(phase.as_str())
            .fetch_optional(conn)
            .await?;
    match status {
        Some(s) => Ok(PhaseStart::AlreadyFinished(parse_db(
            &s,
            PhaseStatus::parse,
            "phase status",
        )?)),
        None => Err(AppError::not_found()),
    }
}

/// Ends a phase (in the transaction that enqueues the next one). Returns `false` when the phase
/// had already ended (a duplicate run lost the race): the caller must then not enqueue anything.
pub async fn finish_phase(
    conn: &mut PgConnection,
    scan_id: Uuid,
    phase: ScanPhase,
    status: PhaseStatus,
    detail: &Value,
) -> AppResult<bool> {
    let r = sqlx::query(
        "UPDATE scan_phases SET status = $3, finished_at = now(), detail = detail || $4 \
         WHERE scan_id = $1 AND phase = $2 AND status IN ('pending', 'running')",
    )
    .bind(scan_id)
    .bind(phase.as_str())
    .bind(status.as_str())
    .bind(if detail.is_object() {
        detail.clone()
    } else {
        serde_json::json!({})
    })
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Merges `detail` into a phase's detail without ending it (progress, sandbox id).
pub async fn merge_phase_detail(
    conn: &mut PgConnection,
    scan_id: Uuid,
    phase: ScanPhase,
    detail: &Value,
) -> AppResult<()> {
    sqlx::query("UPDATE scan_phases SET detail = detail || $3 WHERE scan_id = $1 AND phase = $2")
        .bind(scan_id)
        .bind(phase.as_str())
        .bind(detail)
        .execute(conn)
        .await?;
    Ok(())
}

/// Worker: updates status, current phase, partial reasons, error and timestamps. `running`
/// sets `started_at` once; a finished status sets `finished_at`. The error is stored only for
/// `failed` (CHECK) and capped at 2000 characters.
pub async fn set_status(
    conn: &mut PgConnection,
    scan_id: Uuid,
    status: ScanStatus,
    phase: ScanPhase,
    partial_reasons: &[PartialReason],
    error: Option<(ScanErrorCode, &str)>,
) -> AppResult<()> {
    let (code, message) = match (status, error) {
        (ScanStatus::Failed, Some((c, m))) => (
            Some(c.as_str()),
            Some(m.chars().take(2000).collect::<String>()),
        ),
        _ => (None, None),
    };
    let finished = !matches!(status, ScanStatus::Queued | ScanStatus::Running);
    let reasons: Vec<&str> = partial_reasons.iter().map(|r| r.as_str()).collect();
    sqlx::query(
        "UPDATE scans SET status = $2, phase = $3, partial_reasons = $4, error = $5, error_code = $6, \
           started_at = CASE WHEN $2 = 'running' THEN coalesce(started_at, now()) ELSE started_at END, \
           finished_at = CASE WHEN $7 THEN coalesce(finished_at, now()) ELSE finished_at END \
         WHERE id = $1",
    )
    .bind(scan_id)
    .bind(status.as_str())
    .bind(phase.as_str())
    .bind(&reasons)
    .bind(message)
    .bind(code)
    .bind(finished)
    .execute(conn)
    .await?;
    Ok(())
}

/// Moves a running scan to `phase` (status unchanged).
pub async fn set_phase(conn: &mut PgConnection, scan_id: Uuid, phase: ScanPhase) -> AppResult<()> {
    sqlx::query("UPDATE scans SET phase = $2 WHERE id = $1")
        .bind(scan_id)
        .bind(phase.as_str())
        .execute(conn)
        .await?;
    Ok(())
}

/// `scan.source`: the commit that was checked out.
pub async fn set_commit(conn: &mut PgConnection, scan_id: Uuid, commit_sha: &str) -> AppResult<()> {
    sqlx::query("UPDATE scans SET commit_sha = $2 WHERE id = $1")
        .bind(scan_id)
        .bind(commit_sha)
        .execute(conn)
        .await?;
    Ok(())
}

/// `scan.index`: the snapshot the scan uses.
pub async fn set_index_snapshot(
    conn: &mut PgConnection,
    scan_id: Uuid,
    snapshot_id: Uuid,
) -> AppResult<()> {
    sqlx::query("UPDATE scans SET index_snapshot_id = $2 WHERE id = $1")
        .bind(scan_id)
        .bind(snapshot_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// `scan.mapping`: the threat model version the scan uses and whether it is an unapproved draft
/// (§ 16.2).
pub async fn set_threat_model(
    conn: &mut PgConnection,
    scan_id: Uuid,
    version_id: Option<Uuid>,
    unapproved: bool,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE scans SET threat_model_version_id = $2, threat_model_unapproved = $3 WHERE id = $1",
    )
    .bind(scan_id)
    .bind(version_id)
    .bind(unapproved)
    .execute(conn)
    .await?;
    Ok(())
}

/// Merges top-level keys into `config_snapshot` (resolved models, prompt versions, indexer
/// version, image digests; D6).
pub async fn merge_config_snapshot(
    conn: &mut PgConnection,
    scan_id: Uuid,
    patch: &Value,
) -> AppResult<()> {
    sqlx::query("UPDATE scans SET config_snapshot = config_snapshot || $2 WHERE id = $1")
        .bind(scan_id)
        .bind(patch)
        .execute(conn)
        .await?;
    Ok(())
}

/// One entry of `scans.config_snapshot.llm_refused` (§ 33.4, scans before § 34) or of the
/// refusals derived from a scan's `group_exhausted` model events (§ 34.8): a connector (or one
/// of its models) out of rotation for a hard refusal. The snapshot keys are no longer written
/// (§ 34.9); old scans keep reading them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LlmRefusedEntry {
    pub connector_id: Uuid,
    /// Set when only this model was closed (`model_not_found`).
    #[serde(default)]
    pub model_id: Option<Uuid>,
    pub error_class: LlmErrorClass,
}

/// The refusals recorded in a scan's `config_snapshot.llm_refused`, sorted; unreadable entries
/// are skipped.
pub fn llm_refused_of(config_snapshot: &Value) -> Vec<LlmRefusedEntry> {
    let mut v: Vec<LlmRefusedEntry> = config_snapshot
        .get("llm_refused")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| serde_json::from_value(e.clone()).ok())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v.dedup_by_key(|e| (e.connector_id, e.model_id));
    v
}

pub async fn set_estimate(
    conn: &mut PgConnection,
    scan_id: Uuid,
    estimate: &Value,
) -> AppResult<()> {
    sqlx::query("UPDATE scans SET estimate = $2 WHERE id = $1")
        .bind(scan_id)
        .bind(estimate)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn set_summary(conn: &mut PgConnection, scan_id: Uuid, summary: &Value) -> AppResult<()> {
    sqlx::query("UPDATE scans SET summary = $2 WHERE id = $1")
        .bind(scan_id)
        .bind(summary)
        .execute(conn)
        .await?;
    Ok(())
}

/// Ids of the scans that are `queued` or `running` among `ids` (per-replica copy sweep, § 6.3).
pub async fn active_among(pool: &PgPool, ids: &[Uuid]) -> AppResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM scans WHERE id = ANY($1) AND status IN ('queued', 'running')",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?)
}

/// Replaces the submodule list of a scan (`scan.source`, D12).
pub async fn record_submodules(
    conn: &mut PgConnection,
    scan_id: Uuid,
    submodules: &[SubmoduleRow],
) -> AppResult<()> {
    let mut tx = conn.begin().await?;
    sqlx::query("DELETE FROM scan_submodules WHERE scan_id = $1")
        .bind(scan_id)
        .execute(&mut *tx)
        .await?;
    for s in submodules {
        sqlx::query(
            "INSERT INTO scan_submodules (scan_id, path, url_host, repo, commit_sha, status) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(scan_id)
        .bind(&s.path)
        .bind(&s.url_host)
        .bind(&s.repo)
        .bind(&s.commit_sha)
        .bind(s.status.as_str())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The submodules of a scan, ordered by path (`scans.get`, the "Not scanned" tab).
pub async fn submodules(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<SubmoduleRow>> {
    let rows: Vec<(
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    )> = sqlx::query_as(
        "SELECT path, url_host, repo, commit_sha, status FROM scan_submodules \
             WHERE scan_id = $1 ORDER BY path",
    )
    .bind(scan_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(path, url_host, repo, commit_sha, status)| {
            Ok(SubmoduleRow {
                path,
                url_host,
                repo,
                commit_sha,
                status: parse_db(&status, SubmoduleStatus::parse, "submodule status")?,
            })
        })
        .collect()
}

/// The atomic reservation of § 4.7; `None` when denied (ceiling, token limit, cancelled, not
/// running). Also records the reservation on the task (`scan_tasks.reserved_micros`) in the
/// same transaction.
pub async fn reserve(
    conn: &mut PgConnection,
    scan_id: Uuid,
    task_id: Option<Uuid>,
    micros: Micros,
    tokens: i64,
) -> AppResult<Option<Micros>> {
    if micros < 0 || tokens < 0 {
        return Err(AppError::bad_request("negative reservation"));
    }
    let mut tx = conn.begin().await?;
    let spent: Option<i64> = sqlx::query_scalar(
        "UPDATE scans SET cost_reserved_micros = cost_reserved_micros + $1 \
         WHERE id = $2 AND status = 'running' AND cancel_requested_at IS NULL \
           AND cost_spent_micros + cost_reserved_micros + $1 <= cost_ceiling_micros \
           AND (token_ceiling IS NULL OR tokens_in + tokens_out + $3 <= token_ceiling) \
         RETURNING cost_spent_micros",
    )
    .bind(micros)
    .bind(scan_id)
    .bind(tokens)
    .fetch_optional(&mut *tx)
    .await?;
    if spent.is_some()
        && let Some(t) = task_id
    {
        sqlx::query(
            "UPDATE scan_tasks SET reserved_micros = reserved_micros + $2 \
             WHERE id = $1 AND scan_id = $3",
        )
        .bind(t)
        .bind(micros)
        .bind(scan_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(spent)
}

/// Moves `reserved` from reserved to `actual` spent and adds the tokens (§ 4.7). The task's
/// reservation shrinks by `reserved` and its cost grows by `actual`.
#[allow(clippy::too_many_arguments)]
pub async fn settle(
    conn: &mut PgConnection,
    scan_id: Uuid,
    task_id: Option<Uuid>,
    reserved: Micros,
    actual: Micros,
    tokens_in: i64,
    tokens_out: i64,
    cost_incomplete: bool,
) -> AppResult<()> {
    let mut tx = conn.begin().await?;
    sqlx::query(
        "UPDATE scans SET cost_reserved_micros = GREATEST(cost_reserved_micros - $2, 0), \
           cost_spent_micros = cost_spent_micros + $3, tokens_in = tokens_in + $4, \
           tokens_out = tokens_out + $5, cost_incomplete = cost_incomplete OR $6 \
         WHERE id = $1",
    )
    .bind(scan_id)
    .bind(reserved.max(0))
    .bind(actual.max(0))
    .bind(tokens_in.max(0))
    .bind(tokens_out.max(0))
    .bind(cost_incomplete)
    .execute(&mut *tx)
    .await?;
    if let Some(t) = task_id {
        sqlx::query(
            "UPDATE scan_tasks SET reserved_micros = GREATEST(reserved_micros - $2, 0), \
               cost_micros = cost_micros + $3 WHERE id = $1",
        )
        .bind(t)
        .bind(reserved.max(0))
        .bind(actual.max(0))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Releases what a task still holds as reservation (a crashed attempt or a failed job, § 4.7,
/// § 6.2): subtracted from the scan's reservation, the task's `reserved_micros` set to 0. The
/// call that held it may have reached the provider, so a non-zero release marks the scan
/// `cost_incomplete`. Returns the released amount. Runs in the caller's transaction.
pub async fn release_task_reservation(conn: &mut PgConnection, task_id: Uuid) -> AppResult<Micros> {
    let row: Option<(Uuid, i64)> = sqlx::query_as(
        "UPDATE scan_tasks t SET reserved_micros = 0 FROM \
           (SELECT id, reserved_micros AS old FROM scan_tasks WHERE id = $1 FOR UPDATE) o \
         WHERE t.id = o.id RETURNING t.scan_id, o.old",
    )
    .bind(task_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((scan_id, old)) = row else {
        return Ok(0);
    };
    if old > 0 {
        sqlx::query(
            "UPDATE scans SET cost_reserved_micros = GREATEST(cost_reserved_micros - $2, 0), \
               cost_incomplete = true WHERE id = $1",
        )
        .bind(scan_id)
        .bind(old)
        .execute(conn)
        .await?;
    }
    Ok(old)
}

/// Stale-reservation cleanup (§ 4.7): releases the reservations of the scan's tasks that are no
/// longer running, then, if no task is running at all, any reservation the scan still holds
/// that no task accounts for (a dropped call future). Returns the amount released.
pub async fn release_stale_reservations(
    conn: &mut PgConnection,
    scan_id: Uuid,
) -> AppResult<Micros> {
    let mut tx = conn.begin().await?;
    let stale: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM scan_tasks WHERE scan_id = $1 AND reserved_micros > 0 AND status <> 'running'",
    )
    .bind(scan_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut released = 0;
    for t in stale {
        released += release_task_reservation(&mut tx, t).await?;
    }
    let running: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND status = 'running'",
    )
    .bind(scan_id)
    .fetch_one(&mut *tx)
    .await?;
    if running == 0 {
        let orphan: Option<i64> = sqlx::query_scalar(
            "UPDATE scans s SET cost_reserved_micros = 0, \
               cost_incomplete = s.cost_incomplete OR o.old > 0 \
             FROM (SELECT id, cost_reserved_micros AS old FROM scans WHERE id = $1 FOR UPDATE) o \
             WHERE s.id = o.id RETURNING o.old",
        )
        .bind(scan_id)
        .fetch_optional(&mut *tx)
        .await?;
        released += orphan.unwrap_or(0);
    }
    tx.commit().await?;
    Ok(released)
}

pub async fn record_call(conn: &mut PgConnection, call: &NewLlmCall) -> AppResult<i64> {
    Ok(sqlx::query_scalar(
        "INSERT INTO llm_calls (scan_id, task_id, agent_group, connector_id, model_id, model_name, \
           prompt_id, prompt_version, prompt_hash, attempt, outcome, input_tokens, output_tokens, \
           cache_read_tokens, cache_write_tokens, cost_micros, cost_source, temperature_applied, \
           seed_applied, latency_ms, purpose, run_id, project_id, error_class, http_status, \
           error_message, chain_position, trial) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, \
           $19, $20, $21, $22, $23, $24, $25, $26, $27, $28) RETURNING id",
    )
    .bind(call.scan_id)
    .bind(call.task_id)
    .bind(call.agent_group.as_str())
    .bind(call.connector_id)
    .bind(call.model_id)
    .bind(&call.model_name)
    .bind(&call.prompt_id)
    .bind(&call.prompt_version)
    .bind(&call.prompt_hash)
    .bind(call.attempt)
    .bind(call.outcome.as_str())
    .bind(call.input_tokens)
    .bind(call.output_tokens)
    .bind(call.cache_read_tokens)
    .bind(call.cache_write_tokens)
    .bind(call.cost_micros.max(0))
    .bind(call.cost_source.as_str())
    .bind(call.temperature_applied)
    .bind(call.seed_applied)
    .bind(call.latency_ms.max(0))
    .bind(call.purpose.as_str())
    .bind(call.run_id)
    .bind(call.project_id)
    .bind(call.error_class.map(LlmErrorClass::as_str))
    .bind(call.http_status)
    .bind(call.error_message.as_deref())
    .bind(call.chain_position)
    .bind(call.trial)
    .fetch_one(conn)
    .await?)
}

/// Debug payload (only while `llm_debug_log_days > 0`).
pub async fn record_payload(
    conn: &mut PgConnection,
    call_id: i64,
    request: &Value,
    response: Option<&Value>,
    expires_at: OffsetDateTime,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO llm_call_payloads (call_id, request, response, expires_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (call_id) DO NOTHING",
    )
    .bind(call_id)
    .bind(request)
    .bind(response)
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Deletes expired payloads; returns the count.
pub async fn purge_payloads(conn: &mut PgConnection, now: OffsetDateTime) -> AppResult<u64> {
    let r = sqlx::query("DELETE FROM llm_call_payloads WHERE expires_at <= $1")
        .bind(now)
        .execute(conn)
        .await?;
    Ok(r.rows_affected())
}

pub async fn usage(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<UsageAggregate>> {
    let rows: Vec<(
        String,
        Option<Uuid>,
        String,
        Option<i16>,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
    )> = sqlx::query_as(
        "SELECT agent_group, model_id, model_name, min(chain_position), \
               count(DISTINCT task_id) FILTER (WHERE outcome = 'ok'), count(*), \
               coalesce(sum(input_tokens), 0)::bigint, coalesce(sum(output_tokens), 0)::bigint, \
               coalesce(sum(cost_micros), 0)::bigint, count(*) FILTER (WHERE outcome <> 'ok') \
             FROM llm_calls WHERE scan_id = $1 GROUP BY agent_group, model_id, model_name \
             ORDER BY agent_group, min(chain_position) NULLS LAST, model_name",
    )
    .bind(scan_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(g, model_id, model_name, pos, tasks, calls, i, o, c, f)| {
            Ok(UsageAggregate {
                agent_group: parse_db(&g, AgentGroup::parse, "agent group")?,
                model_id,
                model_name,
                chain_position: pos,
                tasks,
                calls,
                input_tokens: i,
                output_tokens: o,
                cost_micros: c,
                failed_calls: f,
            })
        })
        .collect()
}

/// Failed calls of a scan by agent group, model, class and HTTP status (§ 33.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallFailureAggregate {
    pub agent_group: AgentGroup,
    pub model_name: String,
    /// `None` for calls recorded before classes existed.
    pub error_class: Option<LlmErrorClass>,
    pub http_status: Option<i16>,
    pub calls: i64,
    pub last_at: OffsetDateTime,
    /// The newest sanitised provider message of the group (the caller decides who sees it).
    pub message: Option<String>,
}

/// Failed calls (`error`, `retryable_error`, `context_overflow`) of a scan grouped by agent
/// group, model, class and status, most calls first, at most 50 rows (§ 33.7).
pub async fn call_failures(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<CallFailureAggregate>> {
    let rows: Vec<(
        String,
        String,
        Option<String>,
        Option<i16>,
        i64,
        OffsetDateTime,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT agent_group, model_name, error_class, http_status, count(*), max(created_at), \
               (array_agg(error_message ORDER BY id DESC) \
                  FILTER (WHERE error_message IS NOT NULL))[1] \
             FROM llm_calls WHERE scan_id = $1 \
               AND outcome IN ('error', 'retryable_error', 'context_overflow') \
             GROUP BY agent_group, model_name, error_class, http_status \
             ORDER BY count(*) DESC, agent_group, model_name, error_class NULLS LAST, \
               http_status NULLS LAST \
             LIMIT 50",
    )
    .bind(scan_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(
            |(g, model_name, class, http_status, calls, last_at, message)| {
                Ok(CallFailureAggregate {
                    agent_group: parse_db(&g, AgentGroup::parse, "agent group")?,
                    model_name,
                    error_class: class
                        .as_deref()
                        .map(|c| parse_db(c, LlmErrorClass::parse, "call error class"))
                        .transpose()?,
                    http_status,
                    calls,
                    last_at,
                    message,
                })
            },
        )
        .collect()
}

#[derive(FromRow)]
struct CallDb {
    id: i64,
    scan_id: Option<Uuid>,
    task_id: Option<Uuid>,
    agent_group: String,
    connector_id: Option<Uuid>,
    model_id: Option<Uuid>,
    model_name: String,
    prompt_id: String,
    prompt_version: String,
    prompt_hash: String,
    attempt: i16,
    outcome: String,
    error_class: Option<String>,
    http_status: Option<i16>,
    error_message: Option<String>,
    input_tokens: Option<i64>,
    output_tokens: Option<i64>,
    cache_read_tokens: Option<i64>,
    cache_write_tokens: Option<i64>,
    cost_micros: i64,
    cost_source: String,
    temperature_applied: bool,
    seed_applied: bool,
    latency_ms: i32,
    chain_position: Option<i16>,
    trial: bool,
    has_payload: bool,
    created_at: OffsetDateTime,
}

/// Keyset page of a scan's calls by id (newest first).
pub async fn list_calls(
    pool: &PgPool,
    scan_id: Uuid,
    before_id: Option<i64>,
    limit: i64,
) -> AppResult<Vec<LlmCallRow>> {
    let rows = sqlx::query_as::<_, CallDb>(
        "SELECT c.id, c.scan_id, c.task_id, c.agent_group, c.connector_id, c.model_id, c.model_name, \
           c.prompt_id, c.prompt_version, c.prompt_hash, c.attempt, c.outcome, c.error_class, \
           c.http_status, c.error_message, c.input_tokens, c.output_tokens, c.cache_read_tokens, \
           c.cache_write_tokens, c.cost_micros, c.cost_source, \
           c.temperature_applied, c.seed_applied, c.latency_ms, c.chain_position, c.trial, \
           EXISTS (SELECT 1 FROM llm_call_payloads p WHERE p.call_id = c.id) AS has_payload, \
           c.created_at \
         FROM llm_calls c WHERE c.scan_id = $1 AND ($2::bigint IS NULL OR c.id < $2) \
         ORDER BY c.id DESC LIMIT $3",
    )
    .bind(scan_id)
    .bind(before_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(LlmCallRow {
                id: r.id,
                call: NewLlmCall {
                    scan_id: r.scan_id,
                    task_id: r.task_id,
                    purpose: LlmCallPurpose::Scan,
                    run_id: None,
                    project_id: None,
                    agent_group: parse_db(&r.agent_group, AgentGroup::parse, "agent group")?,
                    connector_id: r.connector_id,
                    model_id: r.model_id,
                    model_name: r.model_name,
                    prompt_id: r.prompt_id,
                    prompt_version: r.prompt_version,
                    prompt_hash: r.prompt_hash,
                    attempt: r.attempt,
                    outcome: parse_db(&r.outcome, LlmCallOutcome::parse, "call outcome")?,
                    error_class: r
                        .error_class
                        .as_deref()
                        .map(|c| parse_db(c, LlmErrorClass::parse, "call error class"))
                        .transpose()?,
                    http_status: r.http_status,
                    error_message: r.error_message,
                    input_tokens: r.input_tokens,
                    output_tokens: r.output_tokens,
                    cache_read_tokens: r.cache_read_tokens,
                    cache_write_tokens: r.cache_write_tokens,
                    cost_micros: r.cost_micros,
                    cost_source: parse_db(&r.cost_source, CostSource::parse, "cost source")?,
                    temperature_applied: r.temperature_applied,
                    seed_applied: r.seed_applied,
                    latency_ms: r.latency_ms,
                    chain_position: r.chain_position,
                    trial: r.trial,
                },
                has_payload: r.has_payload,
                created_at: r.created_at,
            })
        })
        .collect()
}

/// `(scan's project, request, response, expires_at)` of a payload.
pub async fn get_payload(
    pool: &PgPool,
    call_id: i64,
) -> AppResult<Option<(Option<Uuid>, Option<Value>, Option<Value>, OffsetDateTime)>> {
    Ok(sqlx::query_as(
        "SELECT s.project_id, p.request, p.response, p.expires_at FROM llm_call_payloads p \
         JOIN llm_calls c ON c.id = p.call_id LEFT JOIN scans s ON s.id = c.scan_id \
         WHERE p.call_id = $1",
    )
    .bind(call_id)
    .fetch_optional(pool)
    .await?)
}

// ---------------------------------------------------------------------------------------------
// Scan model events (§ 34.17)

/// Most model events stored per scan (§ 34.18).
pub const MAX_MODEL_EVENTS: i64 = 200;

/// One model event to record: a switch, a restore, an exhausted group or a decision taken by
/// the fixed rule. Names are snapshots; never provider text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewModelEvent {
    pub agent_group: AgentGroup,
    pub kind: api_types::scans::ModelSwitchKind,
    pub from_model_id: Option<Uuid>,
    pub from_model_name: Option<String>,
    pub from_role: Option<api_types::llm::ModelRole>,
    pub to_model_id: Option<Uuid>,
    pub to_model_name: Option<String>,
    pub to_role: Option<api_types::llm::ModelRole>,
    pub error_class: Option<LlmErrorClass>,
    pub http_status: Option<i16>,
    pub cause: Option<api_types::llm::HealthCause>,
    pub out_until: Option<OffsetDateTime>,
    /// `out_since` of the health row that caused the event (deduplication per out episode).
    pub episode: OffsetDateTime,
}

/// Records a model event once per scan, group, kind, models and episode, while the scan has
/// fewer than [`MAX_MODEL_EVENTS`] (serialised per scan by an advisory lock), and publishes
/// `scan.updated` in the same transaction. `true` when a row was inserted.
pub async fn insert_model_event(
    pool: &PgPool,
    scan_id: Uuid,
    e: &NewModelEvent,
) -> AppResult<bool> {
    let name = |n: &Option<String>| {
        n.as_deref()
            .map(|n| n.chars().take(200).collect::<String>())
            .filter(|n| !n.is_empty())
    };
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 34017))")
        .bind(scan_id)
        .execute(&mut *tx)
        .await?;
    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO scan_model_events (scan_id, agent_group, kind, from_model_id, \
           from_model_name, from_role, to_model_id, to_model_name, to_role, error_class, \
           http_status, cause, out_until, episode) \
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14 \
         WHERE (SELECT count(*) FROM scan_model_events WHERE scan_id = $1) < $15 \
           AND EXISTS (SELECT 1 FROM scans WHERE id = $1) \
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(scan_id)
    .bind(e.agent_group.as_str())
    .bind(e.kind.as_str())
    .bind(e.from_model_id)
    .bind(name(&e.from_model_name))
    .bind(e.from_role.map(|r| r.as_str()))
    .bind(e.to_model_id)
    .bind(name(&e.to_model_name))
    .bind(e.to_role.map(|r| r.as_str()))
    .bind(e.error_class.map(LlmErrorClass::as_str))
    .bind(e.http_status.filter(|s| (100..=599).contains(s)))
    .bind(e.cause.map(|c| c.as_str()))
    .bind(e.out_until)
    .bind(e.episode)
    .bind(MAX_MODEL_EVENTS)
    .fetch_optional(&mut *tx)
    .await?;
    if inserted.is_some() {
        let (project_id, status, phase): (Uuid, String, String) =
            sqlx::query_as("SELECT project_id, status, phase FROM scans WHERE id = $1")
                .bind(scan_id)
                .fetch_one(&mut *tx)
                .await?;
        if let Err(err) = crate::events::publish(
            &mut tx,
            api_types::ws::stage2_events::SCAN_UPDATED,
            Some(project_id),
            serde_json::json!({"scan_id": scan_id, "status": status, "phase": phase}),
        )
        .await
        {
            tracing::warn!(error = %err, "scan.updated not published");
        }
    }
    tx.commit().await?;
    Ok(inserted.is_some())
}

/// One stored model event with the connector of the model it left (for refusals and the
/// unreachable connectors, § 34.8; `None` when that model was deleted).
#[derive(Debug, Clone, PartialEq)]
pub struct ModelEventRow {
    pub id: i64,
    pub at: OffsetDateTime,
    pub event: NewModelEvent,
    pub from_connector_id: Option<Uuid>,
}

#[derive(FromRow)]
struct ModelEventDb {
    id: i64,
    at: OffsetDateTime,
    agent_group: String,
    kind: String,
    from_model_id: Option<Uuid>,
    from_model_name: Option<String>,
    from_role: Option<String>,
    to_model_id: Option<Uuid>,
    to_model_name: Option<String>,
    to_role: Option<String>,
    error_class: Option<String>,
    http_status: Option<i16>,
    cause: Option<String>,
    out_until: Option<OffsetDateTime>,
    episode: OffsetDateTime,
    from_connector_id: Option<Uuid>,
}

/// The scan's model events, oldest first, at most [`MAX_MODEL_EVENTS`].
pub async fn model_events(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<ModelEventRow>> {
    use api_types::llm::{HealthCause, ModelRole};
    use api_types::scans::ModelSwitchKind;
    let rows: Vec<ModelEventDb> = sqlx::query_as(
        "SELECT e.id, e.at, e.agent_group, e.kind, e.from_model_id, e.from_model_name, \
           e.from_role, e.to_model_id, e.to_model_name, e.to_role, e.error_class, e.http_status, \
           e.cause, e.out_until, e.episode, m.connector_id AS from_connector_id \
         FROM scan_model_events e LEFT JOIN llm_models m ON m.id = e.from_model_id \
         WHERE e.scan_id = $1 ORDER BY e.id LIMIT $2",
    )
    .bind(scan_id)
    .bind(MAX_MODEL_EVENTS)
    .fetch_all(pool)
    .await?;
    let role = |r: Option<String>| -> AppResult<Option<ModelRole>> {
        r.as_deref()
            .map(|r| parse_db(r, ModelRole::parse, "model role"))
            .transpose()
    };
    rows.into_iter()
        .map(|r| {
            Ok(ModelEventRow {
                id: r.id,
                at: r.at,
                from_connector_id: r.from_connector_id,
                event: NewModelEvent {
                    agent_group: parse_db(&r.agent_group, AgentGroup::parse, "agent group")?,
                    kind: parse_db(&r.kind, ModelSwitchKind::parse, "model event kind")?,
                    from_model_id: r.from_model_id,
                    from_model_name: r.from_model_name,
                    from_role: role(r.from_role)?,
                    to_model_id: r.to_model_id,
                    to_model_name: r.to_model_name,
                    to_role: role(r.to_role)?,
                    error_class: r
                        .error_class
                        .as_deref()
                        .map(|c| parse_db(c, LlmErrorClass::parse, "error class"))
                        .transpose()?,
                    http_status: r.http_status,
                    cause: r
                        .cause
                        .as_deref()
                        .map(|c| parse_db(c, HealthCause::parse, "health cause"))
                        .transpose()?,
                    out_until: r.out_until,
                    episode: r.episode,
                },
            })
        })
        .collect()
}

/// What a scan's `group_exhausted` events say for its end (§ 34.8): the refusals (a connector,
/// or one model for `model_not_found`, out for a hard class) and the connectors of models out
/// for soft classes only. Both sorted and without duplicates.
pub fn exhaustion_of(events: &[ModelEventRow]) -> (Vec<LlmRefusedEntry>, Vec<Uuid>) {
    use api_types::llm::HealthCause;
    use api_types::scans::ModelSwitchKind;
    let mut refused = Vec::new();
    let mut unreachable = Vec::new();
    for r in events {
        let e = &r.event;
        if e.kind != ModelSwitchKind::GroupExhausted {
            continue;
        }
        let (Some(class), Some(connector)) = (e.error_class, r.from_connector_id) else {
            continue;
        };
        if class.is_hard_refusal() {
            refused.push(LlmRefusedEntry {
                connector_id: connector,
                model_id: (e.cause != Some(HealthCause::Connector)
                    && class == LlmErrorClass::ModelNotFound)
                    .then_some(e.from_model_id)
                    .flatten(),
                error_class: class,
            });
        } else {
            unreachable.push(connector);
        }
    }
    refused.sort();
    refused.dedup_by_key(|e| (e.connector_id, e.model_id));
    unreachable.sort();
    unreachable.dedup();
    (refused, unreachable)
}
