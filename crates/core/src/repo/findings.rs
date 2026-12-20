//! `candidates`, `findings` and their attached tables (WP7; `docs/design/stage2.md` § 3.6,
//! § 11-15). Every state, outcome, level or severity change writes a `finding_events` row in the
//! same transaction (append-only). Functions that write more than one statement open a
//! transaction on the given connection (a savepoint when the caller already has one).
//!
//! The rules come from `crate::findings`; the repository applies them again where a wrong call
//! would store an illegal state (lifecycle transitions, effective severity, override expiry).

use api_types::findings::{FindingScope, FindingSort, SeverityCounts};
use serde_json::{Value, json};
use sqlx::{Connection, FromRow, PgConnection, PgPool, QueryBuilder};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use crate::domain::{
    AgentClass, CandidateStatus, ControlKind, ControlStatus, EventActorKind, EvidenceRole,
    FindingEventKind, FindingOutcome, FindingState, NeedsReviewReason, OverrideStatus, Severity,
    SeveritySource, TestFramework, TestRunPurpose, TestRunResult, VerificationLevel,
};
use crate::error::{self, AppError, AppResult};
use crate::findings::{FindingsError, lifecycle, overrides, severity, verdict};

#[derive(Debug, Clone, PartialEq)]
pub struct NewCandidate {
    pub scan_id: Uuid,
    pub task_id: Option<Uuid>,
    pub fingerprint: String,
    pub agent_class: AgentClass,
    pub cwe: String,
    pub cwe_class: String,
    pub title: String,
    pub file_path: String,
    pub symbol: Option<String>,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub path: Value,
    pub claim: String,
    pub hunter_confidence: Option<i16>,
    pub analyser_hit_ids: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CandidateRow {
    pub id: Uuid,
    pub candidate: NewCandidate,
    pub status: CandidateStatus,
    pub merged_into: Option<Uuid>,
    pub finding_id: Option<Uuid>,
    pub critic_task_id: Option<Uuid>,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FindingRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub number: i32,
    pub fingerprint: String,
    pub agent_class: AgentClass,
    pub cwe: String,
    pub cwe_class: String,
    pub file_path: String,
    /// The submodule `file_path` lies in (ADR 0038 D12).
    pub submodule_path: Option<String>,
    pub symbol: Option<String>,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub entry_points: Vec<String>,
    pub context_unit_refs: Vec<String>,
    pub state: FindingState,
    pub is_regression: bool,
    pub outcome: FindingOutcome,
    pub needs_review_reason: Option<NeedsReviewReason>,
    pub needs_review_note: Option<String>,
    pub level: VerificationLevel,
    pub severity: Severity,
    pub computed_severity: Severity,
    pub severity_rule_version: i16,
    pub active_override_id: Option<Uuid>,
    pub facts: Value,
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f64>,
    pub exploit_path: Option<Value>,
    pub code_context_fingerprint: String,
    pub title: String,
    pub description: Option<String>,
    pub impact: Option<String>,
    pub fix_proposal: Option<String>,
    pub report_language: Option<String>,
    pub accepted_risk_reason: Option<String>,
    pub review_date: Option<Date>,
    pub false_positive_reason: Option<String>,
    pub assignee_id: Option<Uuid>,
    pub first_seen_scan_id: Uuid,
    pub last_seen_scan_id: Uuid,
    pub last_verified_scan_id: Option<Uuid>,
    pub changed_since_decision: bool,
    pub state_changed_by: Option<Uuid>,
    pub state_changed_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    /// Analyser rules (`tool:rule_id`) whose hits of this finding's CWE class were verified into
    /// it. A quick scan re-examines only findings that name a rule of a tool that completed in
    /// that scan (ADR 0040, D6).
    pub analyser_rules: Vec<String>,
    /// `tool` while `severity` is an analyser's estimate (unverified findings, ADR 0043).
    pub severity_source: SeveritySource,
    /// Basis of the tool estimate (`api_types::findings::SeverityEstimate` as JSON).
    pub severity_estimate: Option<Value>,
    /// Counts among the regular findings (generated column, ADR 0043).
    pub counted: bool,
}

/// What the Critic's verdict sets on a new or re-examined finding (computed by
/// `crate::findings`, stored here).
#[derive(Debug, Clone, PartialEq)]
pub struct VerdictUpdate {
    pub outcome: FindingOutcome,
    pub needs_review_reason: Option<NeedsReviewReason>,
    pub needs_review_note: Option<String>,
    /// The verdict's level (`crate::findings::verdict::VerdictEffect::Set`); merged with the
    /// stored level on an existing finding.
    pub level: VerificationLevel,
    /// Effective severity *without* an override: `severity::effective(computed, outcome, None)`
    /// (checked); the repository puts a still valid override on top.
    pub severity: Severity,
    pub computed_severity: Severity,
    pub severity_rule_version: i16,
    pub facts: Value,
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f64>,
    pub exploit_path: Option<Value>,
    pub code_context_fingerprint: String,
    pub context_unit_refs: Vec<String>,
    pub scan_id: Uuid,
    /// `rule` for every Critic verdict; `tool` only for an unverified finding a tools-only scan
    /// creates (ADR 0043). [`apply_verdict`] always stores `rule`.
    pub severity_source: SeveritySource,
    /// The tool estimate's basis (unverified findings); `None` keeps a stored one.
    pub severity_estimate: Option<Value>,
}

/// A new finding (state `new`; `number` is assigned by [`insert`]).
#[derive(Debug, Clone, PartialEq)]
pub struct NewFinding {
    pub project_id: Uuid,
    pub fingerprint: String,
    pub agent_class: AgentClass,
    pub cwe: String,
    pub cwe_class: String,
    pub file_path: String,
    /// The fetched submodule (`scan_submodules.path`) that contains `file_path`, if any (D12).
    pub submodule_path: Option<String>,
    pub symbol: Option<String>,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub entry_points: Vec<String>,
    pub title: String,
    /// Set only for an unverified finding (the tool's rule text, masked and capped by the
    /// caller); the Reporter writes it otherwise.
    pub description: Option<String>,
    pub verdict: VerdictUpdate,
}

/// `findings.list` filters after validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingFilter {
    pub project_id: Uuid,
    pub states: Vec<FindingState>,
    pub outcomes: Vec<FindingOutcome>,
    pub severities: Vec<Severity>,
    pub levels: Vec<VerificationLevel>,
    pub classes: Vec<AgentClass>,
    pub regression: Option<bool>,
    pub assignee_id: Option<Uuid>,
    pub changed_since_decision: Option<bool>,
    pub review_due: Option<bool>,
    pub path_prefix: Option<String>,
    pub text: Option<String>,
    /// Default [`FindingScope::Counted`] (ADR 0043).
    pub scope: Option<FindingScope>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewFindingEvent {
    pub finding_id: Uuid,
    pub scan_id: Option<Uuid>,
    pub kind: FindingEventKind,
    pub actor_kind: EventActorKind,
    pub actor_user_id: Option<Uuid>,
    pub data: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FindingEventRow {
    pub id: i64,
    pub event: NewFindingEvent,
    pub occurred_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentRow {
    pub id: Uuid,
    pub finding_id: Uuid,
    pub author_id: Option<Uuid>,
    pub body: String,
    pub created_at: OffsetDateTime,
    pub edited_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRow {
    pub role: EvidenceRole,
    pub file_path: Option<String>,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub commit_sha: Option<String>,
    pub excerpt: String,
    pub note: Option<String>,
    pub position: i16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ControlRow {
    pub kind: ControlKind,
    pub file_path: Option<String>,
    pub symbol: Option<String>,
    pub description: String,
    pub applied_at: Value,
    pub control_fingerprint: String,
    pub status: ControlStatus,
    pub last_checked_scan_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideRow {
    pub id: Uuid,
    pub finding_id: Uuid,
    pub proposed_severity: Severity,
    pub reason: String,
    pub requested_by: Option<Uuid>,
    pub status: OverrideStatus,
    pub decided_by: Option<Uuid>,
    pub decided_at: Option<OffsetDateTime>,
    pub decision_note: Option<String>,
    pub basis_context_fingerprint: String,
    pub basis_facts_hash: String,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TestRow {
    pub id: Uuid,
    pub finding_id: Uuid,
    pub framework: TestFramework,
    pub file_path: String,
    pub code: String,
    pub target_package: Option<String>,
    pub created_scan_id: Uuid,
    pub review: Value,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRunRow {
    pub id: Uuid,
    pub test_id: Uuid,
    pub scan_id: Uuid,
    pub purpose: TestRunPurpose,
    pub result: TestRunResult,
    pub exit_code: Option<i32>,
    pub output_tail: Option<String>,
    pub duration_ms: Option<i32>,
    pub created_at: OffsetDateTime,
}

/// A finding as it looks to the override basis (§ 12.5), stored in the `override_approved` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ApprovalBasis {
    computed_severity: Severity,
    outcome: FindingOutcome,
}

// --- decoding ---

macro_rules! finding_cols {
    () => {
        "id, project_id, number, fingerprint, agent_class, cwe, cwe_class, file_path, \
         submodule_path, symbol, start_line, end_line, entry_points, context_unit_refs, state, \
         is_regression, outcome, needs_review_reason, needs_review_note, level, severity, \
         computed_severity, severity_rule_version, active_override_id, facts, cvss_vector, \
         cvss_score::float8 AS cvss_score, exploit_path, code_context_fingerprint, title, \
         description, impact, fix_proposal, report_language, accepted_risk_reason, review_date, \
         false_positive_reason, assignee_id, first_seen_scan_id, last_seen_scan_id, \
         last_verified_scan_id, changed_since_decision, state_changed_by, state_changed_at, \
         created_at, updated_at, analyser_rules, severity_source, severity_estimate, counted"
    };
}

macro_rules! candidate_cols {
    () => {
        "id, scan_id, task_id, fingerprint, agent_class, cwe, cwe_class, title, file_path, \
         symbol, start_line, end_line, path, claim, hunter_confidence, analyser_hit_ids, status, \
         merged_into, finding_id, critic_task_id, created_at"
    };
}

macro_rules! override_cols {
    () => {
        "id, finding_id, proposed_severity, reason, requested_by, status, decided_by, \
         decided_at, decision_note, basis_context_fingerprint, basis_facts_hash, created_at"
    };
}

fn parse<T>(value: &str, parse: fn(&str) -> Option<T>, what: &str) -> AppResult<T> {
    parse(value).ok_or_else(|| AppError::Internal(format!("unknown {what} {value:?} in database")))
}

fn parse_opt<T>(
    value: Option<String>,
    p: fn(&str) -> Option<T>,
    what: &str,
) -> AppResult<Option<T>> {
    value.as_deref().map(|v| parse(v, p, what)).transpose()
}

#[derive(FromRow)]
struct FindingDb {
    id: Uuid,
    project_id: Uuid,
    number: i32,
    fingerprint: String,
    agent_class: String,
    cwe: String,
    cwe_class: String,
    file_path: String,
    submodule_path: Option<String>,
    symbol: Option<String>,
    start_line: Option<i32>,
    end_line: Option<i32>,
    entry_points: Vec<String>,
    context_unit_refs: Vec<String>,
    state: String,
    is_regression: bool,
    outcome: String,
    needs_review_reason: Option<String>,
    needs_review_note: Option<String>,
    level: String,
    severity: String,
    computed_severity: String,
    severity_rule_version: i16,
    active_override_id: Option<Uuid>,
    facts: Value,
    cvss_vector: Option<String>,
    cvss_score: Option<f64>,
    exploit_path: Option<Value>,
    code_context_fingerprint: String,
    title: String,
    description: Option<String>,
    impact: Option<String>,
    fix_proposal: Option<String>,
    report_language: Option<String>,
    accepted_risk_reason: Option<String>,
    review_date: Option<Date>,
    false_positive_reason: Option<String>,
    assignee_id: Option<Uuid>,
    first_seen_scan_id: Uuid,
    last_seen_scan_id: Uuid,
    last_verified_scan_id: Option<Uuid>,
    changed_since_decision: bool,
    state_changed_by: Option<Uuid>,
    state_changed_at: OffsetDateTime,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    analyser_rules: Vec<String>,
    severity_source: String,
    severity_estimate: Option<Value>,
    counted: bool,
}

impl FindingDb {
    fn into_row(self) -> AppResult<FindingRow> {
        Ok(FindingRow {
            id: self.id,
            project_id: self.project_id,
            number: self.number,
            fingerprint: self.fingerprint,
            agent_class: parse(&self.agent_class, AgentClass::parse, "agent class")?,
            cwe: self.cwe,
            cwe_class: self.cwe_class,
            file_path: self.file_path,
            submodule_path: self.submodule_path,
            symbol: self.symbol,
            start_line: self.start_line,
            end_line: self.end_line,
            entry_points: self.entry_points,
            context_unit_refs: self.context_unit_refs,
            state: parse(&self.state, FindingState::parse, "finding state")?,
            is_regression: self.is_regression,
            outcome: parse(&self.outcome, FindingOutcome::parse, "outcome")?,
            needs_review_reason: parse_opt(
                self.needs_review_reason,
                NeedsReviewReason::parse,
                "needs-review reason",
            )?,
            needs_review_note: self.needs_review_note,
            level: parse(&self.level, VerificationLevel::parse, "level")?,
            severity: parse(&self.severity, Severity::parse, "severity")?,
            computed_severity: parse(&self.computed_severity, Severity::parse, "severity")?,
            severity_rule_version: self.severity_rule_version,
            active_override_id: self.active_override_id,
            facts: self.facts,
            cvss_vector: self.cvss_vector,
            cvss_score: self.cvss_score,
            exploit_path: self.exploit_path,
            code_context_fingerprint: self.code_context_fingerprint,
            title: self.title,
            description: self.description,
            impact: self.impact,
            fix_proposal: self.fix_proposal,
            report_language: self.report_language,
            accepted_risk_reason: self.accepted_risk_reason,
            review_date: self.review_date,
            false_positive_reason: self.false_positive_reason,
            assignee_id: self.assignee_id,
            first_seen_scan_id: self.first_seen_scan_id,
            last_seen_scan_id: self.last_seen_scan_id,
            last_verified_scan_id: self.last_verified_scan_id,
            changed_since_decision: self.changed_since_decision,
            state_changed_by: self.state_changed_by,
            state_changed_at: self.state_changed_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
            analyser_rules: self.analyser_rules,
            severity_source: parse(
                &self.severity_source,
                SeveritySource::parse,
                "severity source",
            )?,
            severity_estimate: self.severity_estimate,
            counted: self.counted,
        })
    }
}

#[derive(FromRow)]
struct CandidateDb {
    id: Uuid,
    scan_id: Uuid,
    task_id: Option<Uuid>,
    fingerprint: String,
    agent_class: String,
    cwe: String,
    cwe_class: String,
    title: String,
    file_path: String,
    symbol: Option<String>,
    start_line: Option<i32>,
    end_line: Option<i32>,
    path: Value,
    claim: String,
    hunter_confidence: Option<i16>,
    analyser_hit_ids: Vec<i64>,
    status: String,
    merged_into: Option<Uuid>,
    finding_id: Option<Uuid>,
    critic_task_id: Option<Uuid>,
    created_at: OffsetDateTime,
}

impl CandidateDb {
    fn into_row(self) -> AppResult<CandidateRow> {
        Ok(CandidateRow {
            id: self.id,
            candidate: NewCandidate {
                scan_id: self.scan_id,
                task_id: self.task_id,
                fingerprint: self.fingerprint,
                agent_class: parse(&self.agent_class, AgentClass::parse, "agent class")?,
                cwe: self.cwe,
                cwe_class: self.cwe_class,
                title: self.title,
                file_path: self.file_path,
                symbol: self.symbol,
                start_line: self.start_line,
                end_line: self.end_line,
                path: self.path,
                claim: self.claim,
                hunter_confidence: self.hunter_confidence,
                analyser_hit_ids: self.analyser_hit_ids,
            },
            status: parse(&self.status, CandidateStatus::parse, "candidate status")?,
            merged_into: self.merged_into,
            finding_id: self.finding_id,
            critic_task_id: self.critic_task_id,
            created_at: self.created_at,
        })
    }
}

#[derive(FromRow)]
struct OverrideDb {
    id: Uuid,
    finding_id: Uuid,
    proposed_severity: String,
    reason: String,
    requested_by: Option<Uuid>,
    status: String,
    decided_by: Option<Uuid>,
    decided_at: Option<OffsetDateTime>,
    decision_note: Option<String>,
    basis_context_fingerprint: String,
    basis_facts_hash: String,
    created_at: OffsetDateTime,
}

impl OverrideDb {
    fn into_row(self) -> AppResult<OverrideRow> {
        Ok(OverrideRow {
            id: self.id,
            finding_id: self.finding_id,
            proposed_severity: parse(&self.proposed_severity, Severity::parse, "severity")?,
            reason: self.reason,
            requested_by: self.requested_by,
            status: parse(&self.status, OverrideStatus::parse, "override status")?,
            decided_by: self.decided_by,
            decided_at: self.decided_at,
            decision_note: self.decision_note,
            basis_context_fingerprint: self.basis_context_fingerprint,
            basis_facts_hash: self.basis_facts_hash,
            created_at: self.created_at,
        })
    }
}

fn rows<D, R>(v: Vec<D>, f: fn(D) -> AppResult<R>) -> AppResult<Vec<R>> {
    v.into_iter().map(f).collect()
}

fn engine(e: FindingsError) -> AppError {
    match e {
        FindingsError::Invalid(m) => AppError::bad_request(m),
        other => other.into(),
    }
}

/// `severity` of a verdict must be the effective severity without an override; the repository
/// puts a still valid override on top. A mismatch is a caller bug.
fn check_severity(update: &VerdictUpdate) -> AppResult<()> {
    let want = severity::effective(update.computed_severity, update.outcome, None)?;
    if update.severity != want {
        return Err(AppError::Internal(format!(
            "verdict severity {} is not the effective severity {want} of computed {} and outcome {}",
            update.severity, update.computed_severity, update.outcome
        )));
    }
    Ok(())
}

/// Whether a verdict with `outcome` counts as a model's verification (`last_verified_scan_id`):
/// not for an undecided Critic and not for an analyser-only finding.
fn model_verified(outcome: FindingOutcome) -> bool {
    !matches!(
        outcome,
        FindingOutcome::NeedsReview | FindingOutcome::Unverified
    )
}

fn sorted_unique(v: &[String]) -> Vec<String> {
    let mut v = v.to_vec();
    v.sort();
    v.dedup();
    v
}

fn actor(by: Option<Uuid>) -> EventActorKind {
    if by.is_some() {
        EventActorKind::User
    } else {
        EventActorKind::System
    }
}

async fn event(
    conn: &mut PgConnection,
    finding_id: Uuid,
    scan_id: Option<Uuid>,
    kind: FindingEventKind,
    by: Option<Uuid>,
    data: Value,
) -> AppResult<i64> {
    add_event(
        conn,
        &NewFindingEvent {
            finding_id,
            scan_id,
            kind,
            actor_kind: actor(by),
            actor_user_id: by,
            data,
        },
    )
    .await
}

/// Runs `f` in a transaction on `conn` (a savepoint inside the caller's transaction) and rolls
/// back explicitly on error, so no lock outlives a failed call even when the caller keeps the
/// connection idle (sqlx otherwise defers the rollback of a dropped transaction to the next use
/// of the connection).
pub(crate) async fn in_tx<T>(
    conn: &mut PgConnection,
    f: impl AsyncFnOnce(&mut PgConnection) -> AppResult<T>,
) -> AppResult<T> {
    let mut tx = conn.begin().await?;
    match f(&mut tx).await {
        Ok(v) => {
            tx.commit().await?;
            Ok(v)
        }
        Err(e) => {
            if let Err(r) = tx.rollback().await {
                tracing::warn!(error = %r, "rollback after a failed findings write");
            }
            Err(e)
        }
    }
}

/// Serialises the numbering of a project's findings (and threat model versions) inside the
/// caller's transaction; needs no table privilege.
pub(crate) async fn advisory_lock(conn: &mut PgConnection, scope: &str, id: Uuid) -> AppResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("{scope}:{id}"))
        .execute(conn)
        .await?;
    Ok(())
}

async fn lock(conn: &mut PgConnection, id: Uuid) -> AppResult<FindingRow> {
    sqlx::query_as::<_, FindingDb>(concat!(
        "SELECT ",
        finding_cols!(),
        " FROM findings WHERE id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(AppError::not_found)?
    .into_row()
}

// --- candidates ---

pub async fn insert_candidate(conn: &mut PgConnection, c: &NewCandidate) -> AppResult<Uuid> {
    Ok(sqlx::query_scalar(
        "INSERT INTO candidates (scan_id, task_id, fingerprint, agent_class, cwe, cwe_class, title,
            file_path, symbol, start_line, end_line, path, claim, hunter_confidence, analyser_hit_ids)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id",
    )
    .bind(c.scan_id)
    .bind(c.task_id)
    .bind(&c.fingerprint)
    .bind(c.agent_class.as_str())
    .bind(&c.cwe)
    .bind(&c.cwe_class)
    .bind(&c.title)
    .bind(&c.file_path)
    .bind(&c.symbol)
    .bind(c.start_line)
    .bind(c.end_line)
    .bind(&c.path)
    .bind(&c.claim)
    .bind(c.hunter_confidence)
    .bind(&c.analyser_hit_ids)
    .fetch_one(conn)
    .await?)
}

pub async fn set_candidate_status(
    conn: &mut PgConnection,
    id: Uuid,
    status: CandidateStatus,
    finding_id: Option<Uuid>,
) -> AppResult<()> {
    let r = sqlx::query(
        "UPDATE candidates SET status = $2, finding_id = coalesce($3, finding_id) WHERE id = $1",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(finding_id)
    .execute(conn)
    .await?;
    if r.rows_affected() == 0 {
        return Err(AppError::not_found());
    }
    Ok(())
}

/// Rejected and unverified candidates of a scan (`scans.candidates`), with the total, oldest
/// first. `page` is 1-based.
pub async fn list_candidates(
    pool: &PgPool,
    scan_id: Uuid,
    statuses: &[CandidateStatus],
    page: u32,
    per_page: u32,
) -> AppResult<(Vec<CandidateRow>, i64)> {
    let (page, per_page) = super::clamp_page(Some(page), Some(per_page));
    // Only candidates that did not become findings are listed; `statuses` narrows that set.
    let shown = [
        CandidateStatus::Rejected,
        CandidateStatus::UnverifiedBudget,
        CandidateStatus::UnverifiedTime,
    ];
    let wanted: Vec<&str> = shown
        .iter()
        .filter(|s| statuses.is_empty() || statuses.contains(s))
        .map(|s| s.as_str())
        .collect();
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM candidates WHERE scan_id = $1 AND status = ANY($2)",
    )
    .bind(scan_id)
    .bind(&wanted)
    .fetch_one(pool)
    .await?;
    let list = sqlx::query_as::<_, CandidateDb>(concat!(
        "SELECT ",
        candidate_cols!(),
        " FROM candidates WHERE scan_id = $1 AND status = ANY($4) \
          ORDER BY created_at, id LIMIT $2 OFFSET $3"
    ))
    .bind(scan_id)
    .bind(i64::from(per_page))
    .bind(super::offset(page, per_page))
    .bind(&wanted)
    .fetch_all(pool)
    .await?;
    Ok((rows(list, CandidateDb::into_row)?, total))
}

// --- findings ---

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Option<FindingRow>> {
    sqlx::query_as::<_, FindingDb>(concat!(
        "SELECT ",
        finding_cols!(),
        " FROM findings WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .map(FindingDb::into_row)
    .transpose()
}

pub async fn get_by_number(
    pool: &PgPool,
    project_id: Uuid,
    number: i32,
) -> AppResult<Option<FindingRow>> {
    sqlx::query_as::<_, FindingDb>(concat!(
        "SELECT ",
        finding_cols!(),
        " FROM findings WHERE project_id = $1 AND number = $2"
    ))
    .bind(project_id)
    .bind(number)
    .fetch_optional(pool)
    .await?
    .map(FindingDb::into_row)
    .transpose()
}

/// Locks the finding with `fingerprint` (`FOR UPDATE`) for the rescan rules.
pub async fn lock_by_fingerprint(
    conn: &mut PgConnection,
    project_id: Uuid,
    fingerprint: &str,
) -> AppResult<Option<FindingRow>> {
    sqlx::query_as::<_, FindingDb>(concat!(
        "SELECT ",
        finding_cols!(),
        " FROM findings WHERE project_id = $1 AND fingerprint = $2 FOR UPDATE"
    ))
    .bind(project_id)
    .bind(fingerprint)
    .fetch_optional(conn)
    .await?
    .map(FindingDb::into_row)
    .transpose()
}

/// Open findings of the project (`new`, `confirmed`; re-examination input of a new scan), by
/// number.
pub async fn open_findings(pool: &PgPool, project_id: Uuid) -> AppResult<Vec<FindingRow>> {
    let list = sqlx::query_as::<_, FindingDb>(concat!(
        "SELECT ",
        finding_cols!(),
        " FROM findings WHERE project_id = $1 AND state IN ('new', 'confirmed') ORDER BY number"
    ))
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    rows(list, FindingDb::into_row)
}

/// Every finding of the project in a closed decision state (`false_positive`, `accepted_risk`)
/// or `fixed`, for the rescan rules of § 14.4, by number.
pub async fn closed_findings(pool: &PgPool, project_id: Uuid) -> AppResult<Vec<FindingRow>> {
    let list = sqlx::query_as::<_, FindingDb>(concat!(
        "SELECT ",
        finding_cols!(),
        " FROM findings WHERE project_id = $1 \
          AND state IN ('fixed', 'false_positive', 'accepted_risk') ORDER BY number"
    ))
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    rows(list, FindingDb::into_row)
}

fn push_filter(qb: &mut QueryBuilder<sqlx::Postgres>, f: &FindingFilter) {
    qb.push(" WHERE project_id = ").push_bind(f.project_id);
    // ADR 0043: the regular findings by default; unverified ones have their own scope.
    match f.scope.unwrap_or(FindingScope::Counted) {
        FindingScope::Counted => {
            qb.push(" AND counted");
        }
        FindingScope::Unverified => {
            qb.push(" AND outcome = 'unverified'");
        }
        FindingScope::All => {}
    }
    fn any(qb: &mut QueryBuilder<sqlx::Postgres>, col: &str, values: Vec<&'static str>) {
        if !values.is_empty() {
            qb.push(format_args!(" AND {col} = ANY("))
                .push_bind(values.into_iter().map(str::to_string).collect::<Vec<_>>())
                .push(")");
        }
    }
    any(qb, "state", f.states.iter().map(|s| s.as_str()).collect());
    any(
        qb,
        "outcome",
        f.outcomes.iter().map(|s| s.as_str()).collect(),
    );
    any(
        qb,
        "severity",
        f.severities.iter().map(|s| s.as_str()).collect(),
    );
    any(qb, "level", f.levels.iter().map(|s| s.as_str()).collect());
    any(
        qb,
        "agent_class",
        f.classes.iter().map(|s| s.as_str()).collect(),
    );
    if let Some(r) = f.regression {
        qb.push(" AND is_regression = ").push_bind(r);
    }
    if let Some(a) = f.assignee_id {
        qb.push(" AND assignee_id = ").push_bind(a);
    }
    if let Some(c) = f.changed_since_decision {
        qb.push(" AND changed_since_decision = ").push_bind(c);
    }
    if let Some(d) = f.review_due {
        qb.push(if d { " AND " } else { " AND NOT " }).push(
            "(state = 'accepted_risk' AND review_date IS NOT NULL AND review_date <= current_date)",
        );
    }
    if let Some(p) = f.path_prefix.as_deref().filter(|p| !p.is_empty()) {
        qb.push(" AND file_path LIKE ")
            .push_bind(format!("{}%", super::like_escape(p)))
            .push(" ESCAPE '\\'");
    }
    if let Some(t) = f.text.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        let pattern = super::contains_pattern(t);
        qb.push(" AND (title ILIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '\\' OR file_path ILIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '\\' OR symbol ILIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '\\'");
        if let Ok(n) = t.trim_start_matches('#').parse::<i32>() {
            qb.push(" OR number = ").push_bind(n);
        }
        qb.push(")");
    }
}

/// Offset page with the total, most severe first.
pub async fn list(
    pool: &PgPool,
    filter: &FindingFilter,
    page: u32,
    per_page: u32,
) -> AppResult<(Vec<FindingRow>, i64)> {
    list_sorted(pool, filter, FindingSort::Severity, page, per_page).await
}

/// [`list`] in the order of `findings.list`'s `sort` (ties broken by number). `page` is 1-based.
pub async fn list_sorted(
    pool: &PgPool,
    filter: &FindingFilter,
    sort: FindingSort,
    page: u32,
    per_page: u32,
) -> AppResult<(Vec<FindingRow>, i64)> {
    let (page, per_page) = super::clamp_page(Some(page), Some(per_page));
    let mut count = QueryBuilder::new("SELECT count(*) FROM findings");
    push_filter(&mut count, filter);
    let total: i64 = count.build_query_scalar().fetch_one(pool).await?;
    let mut qb = QueryBuilder::new(concat!("SELECT ", finding_cols!(), " FROM findings"));
    push_filter(&mut qb, filter);
    qb.push(match sort {
        FindingSort::Severity => {
            " ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 \
             WHEN 'low' THEN 2 ELSE 1 END DESC, number"
        }
        FindingSort::Newest => " ORDER BY created_at DESC, number DESC",
        FindingSort::Oldest => " ORDER BY created_at, number",
        FindingSort::Path => " ORDER BY file_path, start_line NULLS LAST, number",
        FindingSort::Number => " ORDER BY number",
    });
    qb.push(" LIMIT ")
        .push_bind(i64::from(per_page))
        .push(" OFFSET ")
        .push_bind(super::offset(page, per_page));
    let list: Vec<FindingDb> = qb.build_query_as().fetch_all(pool).await?;
    Ok((rows(list, FindingDb::into_row)?, total))
}

/// Inserts with the next per-project number and a `created` event (state `new`, by the scanner).
/// `verdict.severity` must equal `severity::effective(computed, outcome, None)`; the frozen refs
/// and entry points are stored sorted and without duplicates.
pub async fn insert(conn: &mut PgConnection, new: &NewFinding) -> AppResult<FindingRow> {
    let v = &new.verdict;
    check_severity(v)?;
    lifecycle::check(&lifecycle::Transition {
        from: None,
        to: FindingState::New,
        actor: lifecycle::Actor::Scanner,
        reason: None,
    })?;
    in_tx(conn, async |tx| {
        advisory_lock(tx, "findings", new.project_id).await?;
        let number: i32 = sqlx::query_scalar(
            "SELECT coalesce(max(number), 0) + 1 FROM findings WHERE project_id = $1",
        )
        .bind(new.project_id)
        .fetch_one(&mut *tx)
        .await?;
        let verified = model_verified(v.outcome).then_some(v.scan_id);
        let row = sqlx::query_as::<_, FindingDb>(concat!(
            "INSERT INTO findings (project_id, number, fingerprint, agent_class, cwe, cwe_class, \
           file_path, submodule_path, symbol, start_line, end_line, entry_points, \
           context_unit_refs, outcome, needs_review_reason, needs_review_note, level, severity, \
           computed_severity, severity_rule_version, facts, cvss_vector, cvss_score, \
           exploit_path, code_context_fingerprint, title, first_seen_scan_id, last_seen_scan_id, \
           last_verified_scan_id, severity_source, severity_estimate, description) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, \
           $19, $20, $21, $22, $23, $24, $25, $26, $27, $27, $28, $29, $30, $31) RETURNING ",
            finding_cols!()
        ))
        .bind(new.project_id)
        .bind(number)
        .bind(&new.fingerprint)
        .bind(new.agent_class.as_str())
        .bind(&new.cwe)
        .bind(&new.cwe_class)
        .bind(&new.file_path)
        .bind(&new.submodule_path)
        .bind(&new.symbol)
        .bind(new.start_line)
        .bind(new.end_line)
        .bind(sorted_unique(&new.entry_points))
        .bind(sorted_unique(&v.context_unit_refs))
        .bind(v.outcome.as_str())
        .bind(v.needs_review_reason.map(|r| r.as_str()))
        .bind(&v.needs_review_note)
        .bind(v.level.as_str())
        .bind(v.severity.as_str())
        .bind(v.computed_severity.as_str())
        .bind(v.severity_rule_version)
        .bind(&v.facts)
        .bind(&v.cvss_vector)
        .bind(v.cvss_score)
        .bind(&v.exploit_path)
        .bind(&v.code_context_fingerprint)
        .bind(&new.title)
        .bind(v.scan_id)
        .bind(verified)
        .bind(v.severity_source.as_str())
        .bind(&v.severity_estimate)
        .bind(&new.description)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if error::is_unique_violation(&e, Some("findings_project_id_fingerprint_key")) {
                AppError::conflict("a finding with this fingerprint already exists")
            } else {
                e.into()
            }
        })?
        .into_row()?;
        event(
            tx,
            row.id,
            Some(v.scan_id),
            FindingEventKind::Created,
            None,
            json!({
                "number": row.number,
                "outcome": row.outcome,
                "level": row.level,
                "severity": row.severity,
                "needs_review_reason": row.needs_review_reason,
                "severity_source": row.severity_source,
            }),
        )
        .await?;
        Ok(row)
    })
    .await
}

/// The basis an approved override was approved on (from its `override_approved` event).
async fn approval_basis(
    conn: &mut PgConnection,
    finding_id: Uuid,
    override_id: Uuid,
) -> AppResult<Option<ApprovalBasis>> {
    let v: Option<Value> = sqlx::query_scalar(
        "SELECT data->'basis' FROM finding_events
         WHERE finding_id = $1 AND kind = 'override_approved' AND data->>'override_id' = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(finding_id)
    .bind(override_id.to_string())
    .fetch_optional(conn)
    .await?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

async fn pending_override(
    conn: &mut PgConnection,
    finding_id: Uuid,
) -> AppResult<Option<OverrideRow>> {
    sqlx::query_as::<_, OverrideDb>(concat!(
        "SELECT ",
        override_cols!(),
        " FROM severity_override_requests WHERE finding_id = $1 AND status = 'pending' FOR UPDATE"
    ))
    .bind(finding_id)
    .fetch_optional(conn)
    .await?
    .map(OverrideDb::into_row)
    .transpose()
}

async fn lock_override(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<OverrideRow>> {
    sqlx::query_as::<_, OverrideDb>(concat!(
        "SELECT ",
        override_cols!(),
        " FROM severity_override_requests WHERE id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .map(OverrideDb::into_row)
    .transpose()
}

/// Only `status` changes, so the worker (column-level `UPDATE (status)`) can expire requests.
async fn expire_override(
    conn: &mut PgConnection,
    o: &OverrideRow,
    scan_id: Option<Uuid>,
    why: &str,
) -> AppResult<()> {
    sqlx::query("UPDATE severity_override_requests SET status = 'expired' WHERE id = $1")
        .bind(o.id)
        .execute(&mut *conn)
        .await?;
    event(
        conn,
        o.finding_id,
        scan_id,
        FindingEventKind::OverrideExpired,
        None,
        json!({"override_id": o.id, "was": o.status, "why": why}),
    )
    .await?;
    Ok(())
}

/// Stores a Critic verdict on an existing finding (re-examination, cached verdict, regression).
///
/// - `update.severity` must be the effective severity without an override; an approved override
///   that still holds (§ 12.5, [`overrides::expired`] against the basis it was approved on) stays
///   the effective severity, otherwise it expires (`override_expired`); a pending request expires
///   when the code context or fact values differ from its basis.
/// - The level is merged with [`verdict::merged_level`] (a verification once achieved is kept).
/// - `false_positive` / `accepted_risk` findings whose context fingerprint changed get
///   `changed_since_decision`.
/// - Events: `outcome_changed`, `level_changed`, `severity_changed`, and `control_gone` when a
///   protected finding becomes exploitable.
pub async fn apply_verdict(
    conn: &mut PgConnection,
    id: Uuid,
    update: &VerdictUpdate,
) -> AppResult<FindingRow> {
    check_severity(update)?;
    // A verdict never makes a finding unverified (ADR 0043): only a tools-only scan creates
    // unverified findings, and it never updates an existing one.
    if update.outcome == FindingOutcome::Unverified
        || update.severity_source != SeveritySource::Rule
    {
        return Err(AppError::Internal(
            "a verdict cannot set the outcome unverified or a tool estimate".into(),
        ));
    }
    in_tx(conn, async |tx| {
    let before = lock(tx, id).await?;
    let level = verdict::merged_level(before.level, update.level, update.outcome);
    let facts_now = overrides::facts_hash(&update.facts)?;
    let scan = Some(update.scan_id);

    if let Some(p) = pending_override(tx, id).await?
        && overrides::pending_stale(
            &p.basis_context_fingerprint,
            &p.basis_facts_hash,
            &update.code_context_fingerprint,
            &facts_now,
        )
    {
        expire_override(tx, &p, scan, "finding changed since the request").await?;
    }

    let mut active = before.active_override_id;
    let mut severity = update.severity;
    if let Some(oid) = before.active_override_id {
        let o = lock_override(tx, oid).await?.ok_or_else(|| {
            AppError::Internal(format!("active override {oid} of finding {id} is missing"))
        })?;
        let basis = approval_basis(tx, id, oid)
            .await?
            .unwrap_or(ApprovalBasis {
                computed_severity: before.computed_severity,
                outcome: before.outcome,
            });
        let then = overrides::OverrideBasis {
            context_fingerprint: &o.basis_context_fingerprint,
            facts_hash: &o.basis_facts_hash,
            computed_severity: basis.computed_severity,
            outcome: basis.outcome,
        };
        let now = overrides::OverrideBasis {
            context_fingerprint: &update.code_context_fingerprint,
            facts_hash: &facts_now,
            computed_severity: update.computed_severity,
            outcome: update.outcome,
        };
        if overrides::expired(&then, &now)? {
            expire_override(tx, &o, scan, "finding changed materially").await?;
            active = None;
        } else {
            severity = o.proposed_severity;
        }
    }
    let changed_since_decision = before.changed_since_decision
        || (matches!(
            before.state,
            FindingState::FalsePositive | FindingState::AcceptedRisk
        ) && before.code_context_fingerprint != update.code_context_fingerprint);
    let verified = model_verified(update.outcome);

    let after = sqlx::query_as::<_, FindingDb>(concat!(
        "UPDATE findings SET outcome = $2, needs_review_reason = $3, needs_review_note = $4, \
           level = $5, severity = $6, computed_severity = $7, severity_rule_version = $8, \
           facts = $9, cvss_vector = $10, cvss_score = $11, exploit_path = $12, \
           code_context_fingerprint = $13, context_unit_refs = $14, last_seen_scan_id = $15, \
           last_verified_scan_id = CASE WHEN $16 THEN $15 ELSE last_verified_scan_id END, \
           active_override_id = $17, changed_since_decision = $18, severity_source = 'rule', \
           severity_estimate = coalesce($19, severity_estimate) \
         WHERE id = $1 RETURNING ",
        finding_cols!()
    ))
    .bind(id)
    .bind(update.outcome.as_str())
    .bind(update.needs_review_reason.map(|r| r.as_str()))
    .bind(&update.needs_review_note)
    .bind(level.as_str())
    .bind(severity.as_str())
    .bind(update.computed_severity.as_str())
    .bind(update.severity_rule_version)
    .bind(&update.facts)
    .bind(&update.cvss_vector)
    .bind(update.cvss_score)
    .bind(&update.exploit_path)
    .bind(&update.code_context_fingerprint)
    .bind(sorted_unique(&update.context_unit_refs))
    .bind(update.scan_id)
    .bind(verified)
    .bind(active)
    .bind(changed_since_decision)
    .bind(&update.severity_estimate)
    .fetch_one(&mut *tx)
    .await?
    .into_row()?;

    if before.outcome != after.outcome || before.needs_review_reason != after.needs_review_reason {
        event(
            tx,
            id,
            scan,
            FindingEventKind::OutcomeChanged,
            None,
            json!({"from": before.outcome, "to": after.outcome,
                   "needs_review_reason": after.needs_review_reason}),
        )
        .await?;
    }
    if before.outcome == FindingOutcome::Protected && after.outcome == FindingOutcome::Exploitable {
        event(
            tx,
            id,
            scan,
            FindingEventKind::ControlGone,
            None,
            json!({"severity": after.severity, "computed_severity": after.computed_severity}),
        )
        .await?;
    }
    if before.level != after.level {
        event(
            tx,
            id,
            scan,
            FindingEventKind::LevelChanged,
            None,
            json!({"from": before.level, "to": after.level}),
        )
        .await?;
    }
    if before.severity != after.severity || before.computed_severity != after.computed_severity {
        event(
            tx,
            id,
            scan,
            FindingEventKind::SeverityChanged,
            None,
            json!({"from": before.severity, "to": after.severity,
                   "computed_from": before.computed_severity, "computed_to": after.computed_severity}),
        )
        .await?;
    }
        Ok(after)
    })
    .await
}

/// Lifecycle change, checked again here with [`lifecycle::check`]: `by = None` is the scanner,
/// `Some(user)` a resolver or admin (the caller checked the role). The reason lands in
/// `false_positive_reason` / `accepted_risk_reason` (cleared when the state is left);
/// `review_date` is only for `accepted_risk`. Writes one event: `regression` for
/// `fixed -> new`, `reopened` for a reopened decision, `state_changed` otherwise (data: from,
/// to, reason, review date).
#[allow(clippy::too_many_arguments)]
pub async fn set_state(
    conn: &mut PgConnection,
    id: Uuid,
    state: FindingState,
    reason: Option<&str>,
    review_date: Option<Date>,
    is_regression: Option<bool>,
    by: Option<Uuid>,
) -> AppResult<FindingRow> {
    in_tx(conn, async |tx| {
        let before = lock(tx, id).await?;
        let actor = if by.is_some() {
            lifecycle::Actor::User
        } else {
            lifecycle::Actor::Scanner
        };
        lifecycle::check(&lifecycle::Transition {
            from: Some(before.state),
            to: state,
            actor,
            reason,
        })
        .map_err(engine)?;
        if review_date.is_some() && state != FindingState::AcceptedRisk {
            return Err(AppError::invalid_field(
                "review_date",
                "only_for_accepted_risk",
            ));
        }
        let reason = reason.map(str::trim).filter(|r| !r.is_empty());
        let after = sqlx::query_as::<_, FindingDb>(concat!(
            "UPDATE findings SET state = $2, state_changed_by = $3, state_changed_at = now(), \
           false_positive_reason = CASE WHEN $2 = 'false_positive' THEN $4 END, \
           accepted_risk_reason = CASE WHEN $2 = 'accepted_risk' THEN $4 END, \
           review_date = CASE WHEN $2 = 'accepted_risk' THEN $5 END, \
           is_regression = coalesce($6, is_regression), changed_since_decision = false \
         WHERE id = $1 RETURNING ",
            finding_cols!()
        ))
        .bind(id)
        .bind(state.as_str())
        .bind(by)
        .bind(reason)
        .bind(review_date)
        .bind(is_regression)
        .fetch_one(&mut *tx)
        .await?
        .into_row()?;
        let kind = match (before.state, state) {
            (FindingState::Fixed, FindingState::New) => FindingEventKind::Regression,
            (FindingState::FalsePositive | FindingState::AcceptedRisk, FindingState::New) => {
                FindingEventKind::Reopened
            }
            _ => FindingEventKind::StateChanged,
        };
        event(
            tx,
            id,
            None,
            kind,
            by,
            json!({"from": before.state, "to": state, "reason": reason,
               "review_date": review_date.map(|d| d.to_string())}),
        )
        .await?;
        Ok(after)
    })
    .await
}

/// Resolver action **confirm** on a `needs_review` finding (§ 11.5): outcome `exploitable`,
/// state `confirmed` (from `new`; a `confirmed` finding stays), the level is kept; event
/// `outcome_changed` with `verified_by` and the note, plus `state_changed` when the state moved.
/// `conflict` when the finding is not open or does not need review.
pub async fn confirm_review(
    conn: &mut PgConnection,
    id: Uuid,
    by: Uuid,
    note: Option<&str>,
) -> AppResult<FindingRow> {
    in_tx(conn, async |tx| {
        let before = lock(tx, id).await?;
        if before.outcome != FindingOutcome::NeedsReview || !lifecycle::is_open(before.state) {
            return Err(AppError::conflict("the finding does not need review"));
        }
        if before.state == FindingState::New {
            lifecycle::check(&lifecycle::Transition {
                from: Some(FindingState::New),
                to: FindingState::Confirmed,
                actor: lifecycle::Actor::User,
                reason: None,
            })?;
        }
        let override_sev = match before.active_override_id {
            Some(oid) => lock_override(tx, oid).await?.map(|o| o.proposed_severity),
            None => None,
        };
        let severity = severity::effective(
            before.computed_severity,
            FindingOutcome::Exploitable,
            override_sev,
        )?;
        let after = sqlx::query_as::<_, FindingDb>(concat!(
            "UPDATE findings SET outcome = 'exploitable', needs_review_reason = NULL, \
           needs_review_note = NULL, severity = $2, state = 'confirmed', \
           state_changed_by = CASE WHEN state = 'confirmed' THEN state_changed_by ELSE $3 END, \
           state_changed_at = CASE WHEN state = 'confirmed' THEN state_changed_at ELSE now() END \
         WHERE id = $1 RETURNING ",
            finding_cols!()
        ))
        .bind(id)
        .bind(severity.as_str())
        .bind(by)
        .fetch_one(&mut *tx)
        .await?
        .into_row()?;
        if before.state != after.state {
            event(
                tx,
                id,
                None,
                FindingEventKind::StateChanged,
                Some(by),
                json!({"from": before.state, "to": after.state, "reason": null}),
            )
            .await?;
        }
        event(
            tx,
            id,
            None,
            FindingEventKind::OutcomeChanged,
            Some(by),
            json!({"from": before.outcome, "to": after.outcome, "verified_by": by, "note": note,
               "was_reason": before.needs_review_reason}),
        )
        .await?;
        Ok(after)
    })
    .await
}

/// The Reporter's text of a finding (§ 10.5), already masked by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportText {
    pub title: String,
    pub description: String,
    pub impact: String,
    pub fix_proposal: String,
    pub language: String,
}

/// Stores the Reporter's text of a finding of `project_id` (worker). Each field is cut to its
/// column cap (characters). Returns whether the finding was updated. No event: the report does
/// not change the finding's state or verdict.
pub async fn set_report(
    conn: &mut PgConnection,
    project_id: Uuid,
    finding_id: Uuid,
    r: &ReportText,
) -> AppResult<bool> {
    let cap = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    let done = sqlx::query(
        "UPDATE findings SET title = $3, description = $4, impact = $5, fix_proposal = $6, \
           report_language = $7, updated_at = now() \
         WHERE id = $1 AND project_id = $2",
    )
    .bind(finding_id)
    .bind(project_id)
    .bind(cap(&r.title, 300))
    .bind(cap(&r.description, 20_000))
    .bind(cap(&r.impact, 10_000))
    .bind(cap(&r.fix_proposal, 20_000))
    .bind(cap(&r.language, 16))
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// A finding seen again by a scan: `last_seen_scan_id`, entry point keys merged (§ 14.1), and
/// `last_verified_scan_id` when its verdict was reused from the cache. No event.
pub async fn mark_seen(
    conn: &mut PgConnection,
    id: Uuid,
    scan_id: Uuid,
    entry_points: &[String],
    verified: bool,
) -> AppResult<FindingRow> {
    sqlx::query_as::<_, FindingDb>(concat!(
        "UPDATE findings SET last_seen_scan_id = $2, \
           last_verified_scan_id = CASE WHEN $4 THEN $2 ELSE last_verified_scan_id END, \
           entry_points = ARRAY(SELECT DISTINCT e FROM unnest(entry_points || $3::text[]) AS e ORDER BY e) \
         WHERE id = $1 RETURNING ",
        finding_cols!()
    ))
    .bind(id)
    .bind(scan_id)
    .bind(entry_points)
    .bind(verified)
    .fetch_optional(conn)
    .await?
    .ok_or_else(AppError::not_found)?
    .into_row()
}

/// Most analyser rules kept per finding (the column CHECK).
pub const MAX_ANALYSER_RULES: usize = 50;

/// Adds analyser rules (`tool:rule_id`) to a finding: merged, sorted, deduplicated, capped at
/// [`MAX_ANALYSER_RULES`] (the first ones in sort order stay).
pub async fn add_analyser_rules(
    conn: &mut PgConnection,
    id: Uuid,
    rules: &[String],
) -> AppResult<()> {
    if rules.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE findings SET analyser_rules = ARRAY(SELECT DISTINCT r FROM \
           unnest(analyser_rules || $2::text[]) AS r ORDER BY r LIMIT $3) WHERE id = $1",
    )
    .bind(id)
    .bind(rules)
    .bind(MAX_ANALYSER_RULES as i64)
    .execute(conn)
    .await?;
    Ok(())
}

/// § 14.4: a `false_positive` / `accepted_risk` decision whose code context changed is listed
/// for resolvers; the state stays and nothing is re-verified.
pub async fn mark_changed_since_decision(
    conn: &mut PgConnection,
    id: Uuid,
    scan_id: Uuid,
) -> AppResult<FindingRow> {
    sqlx::query_as::<_, FindingDb>(concat!(
        "UPDATE findings SET changed_since_decision = true, last_seen_scan_id = $2 \
         WHERE id = $1 AND state IN ('false_positive', 'accepted_risk') RETURNING ",
        finding_cols!()
    ))
    .bind(id)
    .bind(scan_id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| {
        AppError::conflict("only a false-positive or accepted-risk decision can be stale")
    })?
    .into_row()
}

/// ADR 0043: the Critic refuted an **unverified** finding that no resolver decided on (state
/// `new`). The scanner closes it as `false_positive` with `reason` (the only scanner-made
/// `false_positive`, see `lifecycle::check_dismissal`); its outcome stays `unverified`, its
/// severity the tool estimate. A resolver can reopen it like any false positive. Event
/// `state_changed` (actor system, `dismissed_by: critic`). `conflict` when the finding is not an
/// unverified `new` finding any more.
pub async fn dismiss_unverified(
    conn: &mut PgConnection,
    id: Uuid,
    scan_id: Uuid,
    reason: &str,
) -> AppResult<FindingRow> {
    in_tx(conn, async |tx| {
        let before = lock(tx, id).await?;
        lifecycle::check_dismissal(before.state, before.outcome).map_err(|_| {
            AppError::conflict("the finding is not an undecided unverified finding")
        })?;
        let reason: String = reason
            .trim()
            .chars()
            .take(lifecycle::MAX_REASON_CHARS)
            .collect();
        let reason = if reason.is_empty() {
            "Refuted by the Critic.".to_owned()
        } else {
            reason
        };
        let after = sqlx::query_as::<_, FindingDb>(concat!(
            "UPDATE findings SET state = 'false_positive', state_changed_by = NULL, \
               state_changed_at = now(), false_positive_reason = $2, last_seen_scan_id = $3, \
               changed_since_decision = false \
             WHERE id = $1 RETURNING ",
            finding_cols!()
        ))
        .bind(id)
        .bind(&reason)
        .bind(scan_id)
        .fetch_one(&mut *tx)
        .await?
        .into_row()?;
        event(
            tx,
            id,
            Some(scan_id),
            FindingEventKind::StateChanged,
            None,
            json!({"from": before.state, "to": after.state, "reason": reason,
                   "dismissed_by": "critic"}),
        )
        .await?;
        Ok(after)
    })
    .await
}

/// `findings.counts` (ADR 0043), counted in SQL over the open findings (`new`, `confirmed`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Counts {
    /// Counted, not protected.
    pub open: SeverityCounts,
    pub protected: i64,
    pub needs_review: i64,
    /// Counted and unverified (leaked secrets, vulnerable dependencies).
    pub not_model_verified: i64,
    /// Every open unverified finding, by tool-estimated severity.
    pub unverified: SeverityCounts,
}

fn add_severity(c: &mut SeverityCounts, severity: &str, n: i64) {
    match severity {
        "critical" => c.critical += n,
        "high" => c.high += n,
        "medium" => c.medium += n,
        "low" => c.low += n,
        _ => c.info += n,
    }
    c.total += n;
}

pub async fn counts(pool: &PgPool, project_id: Uuid) -> AppResult<Counts> {
    let rows: Vec<(String, String, bool, i64)> = sqlx::query_as(
        "SELECT severity, outcome, counted, count(*) FROM findings \
         WHERE project_id = $1 AND state IN ('new', 'confirmed') \
         GROUP BY severity, outcome, counted",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    let mut c = Counts::default();
    for (severity, outcome, counted, n) in rows {
        let unverified = outcome == FindingOutcome::Unverified.as_str();
        if unverified {
            add_severity(&mut c.unverified, &severity, n);
        }
        if !counted {
            continue;
        }
        if outcome == FindingOutcome::Protected.as_str() {
            c.protected += n;
        } else {
            add_severity(&mut c.open, &severity, n);
        }
        if outcome == FindingOutcome::NeedsReview.as_str() {
            c.needs_review += n;
        }
        if unverified {
            c.not_model_verified += n;
        }
    }
    Ok(c)
}

/// Where a moved finding now lives (§ 14.1 secondary match).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedTo {
    pub fingerprint: String,
    pub file_path: String,
    pub symbol: Option<String>,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub submodule_path: Option<String>,
}

/// Applies a move match: new fingerprint and location, event `moved` with both.
pub async fn move_finding(
    conn: &mut PgConnection,
    id: Uuid,
    to: &MovedTo,
    scan_id: Uuid,
) -> AppResult<FindingRow> {
    in_tx(conn, async |tx| {
    let before = lock(tx, id).await?;
    let after = sqlx::query_as::<_, FindingDb>(concat!(
        "UPDATE findings SET fingerprint = $2, file_path = $3, symbol = $4, start_line = $5, \
           end_line = $6, submodule_path = $7, last_seen_scan_id = $8 WHERE id = $1 RETURNING ",
        finding_cols!()
    ))
    .bind(id)
    .bind(&to.fingerprint)
    .bind(&to.file_path)
    .bind(&to.symbol)
    .bind(to.start_line)
    .bind(to.end_line)
    .bind(&to.submodule_path)
    .bind(scan_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if error::is_unique_violation(&e, Some("findings_project_id_fingerprint_key")) {
            AppError::conflict("another finding already has this fingerprint")
        } else {
            e.into()
        }
    })?
    .into_row()?;
    event(
        tx,
        id,
        Some(scan_id),
        FindingEventKind::Moved,
        None,
        json!({
            "from": {"fingerprint": before.fingerprint, "file_path": before.file_path, "symbol": before.symbol},
            "to": {"fingerprint": after.fingerprint, "file_path": after.file_path, "symbol": after.symbol},
        }),
    )
    .await?;
        Ok(after)
    })
    .await
}

/// Assignment only (no event: the API writes `assigned` with the acting user through
/// [`add_event`], next to its audit entry).
pub async fn assign(
    conn: &mut PgConnection,
    id: Uuid,
    assignee_id: Option<Uuid>,
) -> AppResult<FindingRow> {
    sqlx::query_as::<_, FindingDb>(concat!(
        "UPDATE findings SET assignee_id = $2 WHERE id = $1 RETURNING ",
        finding_cols!()
    ))
    .bind(id)
    .bind(assignee_id)
    .fetch_optional(conn)
    .await
    .map_err(|e| {
        if error::is_foreign_key_violation(&e) {
            AppError::invalid_field("assignee_id", "not_found")
        } else {
            e.into()
        }
    })?
    .ok_or_else(AppError::not_found)?
    .into_row()
}

pub async fn add_event(conn: &mut PgConnection, event: &NewFindingEvent) -> AppResult<i64> {
    Ok(sqlx::query_scalar(
        "INSERT INTO finding_events (finding_id, scan_id, kind, actor_kind, actor_user_id, data)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(event.finding_id)
    .bind(event.scan_id)
    .bind(event.kind.as_str())
    .bind(event.actor_kind.as_str())
    .bind(event.actor_user_id)
    .bind(&event.data)
    .fetch_one(conn)
    .await?)
}

/// Newest first, keyset-paged by event id.
pub async fn history(
    pool: &PgPool,
    id: Uuid,
    before_id: Option<i64>,
    limit: i64,
) -> AppResult<Vec<FindingEventRow>> {
    #[derive(FromRow)]
    struct Db {
        id: i64,
        finding_id: Uuid,
        scan_id: Option<Uuid>,
        kind: String,
        actor_kind: String,
        actor_user_id: Option<Uuid>,
        data: Value,
        occurred_at: OffsetDateTime,
    }
    let list = sqlx::query_as::<_, Db>(
        "SELECT id, finding_id, scan_id, kind, actor_kind, actor_user_id, data, occurred_at
         FROM finding_events WHERE finding_id = $1 AND ($2::bigint IS NULL OR id < $2)
         ORDER BY id DESC LIMIT $3",
    )
    .bind(id)
    .bind(before_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;
    list.into_iter()
        .map(|d| {
            Ok(FindingEventRow {
                id: d.id,
                event: NewFindingEvent {
                    finding_id: d.finding_id,
                    scan_id: d.scan_id,
                    kind: parse(&d.kind, FindingEventKind::parse, "event kind")?,
                    actor_kind: parse(&d.actor_kind, EventActorKind::parse, "actor kind")?,
                    actor_user_id: d.actor_user_id,
                    data: d.data,
                },
                occurred_at: d.occurred_at,
            })
        })
        .collect()
}

#[derive(FromRow)]
struct CommentDb {
    id: Uuid,
    finding_id: Uuid,
    author_id: Option<Uuid>,
    body: String,
    created_at: OffsetDateTime,
    edited_at: Option<OffsetDateTime>,
}

impl From<CommentDb> for CommentRow {
    fn from(d: CommentDb) -> Self {
        Self {
            id: d.id,
            finding_id: d.finding_id,
            author_id: d.author_id,
            body: d.body,
            created_at: d.created_at,
            edited_at: d.edited_at,
        }
    }
}

/// Oldest first.
pub async fn comments(pool: &PgPool, id: Uuid) -> AppResult<Vec<CommentRow>> {
    let list = sqlx::query_as::<_, CommentDb>(
        "SELECT id, finding_id, author_id, body, created_at, edited_at FROM finding_comments
         WHERE finding_id = $1 ORDER BY created_at, id",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    Ok(list.into_iter().map(Into::into).collect())
}

/// Inserts the comment and its `comment` event (data: `comment_id`).
pub async fn add_comment(
    conn: &mut PgConnection,
    id: Uuid,
    author_id: Uuid,
    body: &str,
) -> AppResult<CommentRow> {
    let n = body.chars().count();
    if body.trim().is_empty() || n > 8000 {
        return Err(AppError::invalid_field("body", "length"));
    }
    in_tx(conn, async |tx| {
        let row: CommentRow = sqlx::query_as::<_, CommentDb>(
            "INSERT INTO finding_comments (finding_id, author_id, body) VALUES ($1, $2, $3)
         RETURNING id, finding_id, author_id, body, created_at, edited_at",
        )
        .bind(id)
        .bind(author_id)
        .bind(body)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if error::is_foreign_key_violation(&e) {
                AppError::not_found()
            } else {
                e.into()
            }
        })?
        .into();
        event(
            tx,
            id,
            None,
            FindingEventKind::Comment,
            Some(author_id),
            json!({"comment_id": row.id}),
        )
        .await?;
        Ok(row)
    })
    .await
}

/// By position.
pub async fn evidence(pool: &PgPool, id: Uuid) -> AppResult<Vec<EvidenceRow>> {
    #[derive(FromRow)]
    struct Db {
        role: String,
        file_path: Option<String>,
        start_line: Option<i32>,
        end_line: Option<i32>,
        commit_sha: Option<String>,
        excerpt: String,
        note: Option<String>,
        position: i16,
    }
    let list = sqlx::query_as::<_, Db>(
        "SELECT role, file_path, start_line, end_line, commit_sha, excerpt, note, position
         FROM finding_evidence WHERE finding_id = $1 ORDER BY position, id",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    list.into_iter()
        .map(|d| {
            Ok(EvidenceRow {
                role: parse(&d.role, EvidenceRole::parse, "evidence role")?,
                file_path: d.file_path,
                start_line: d.start_line,
                end_line: d.end_line,
                commit_sha: d.commit_sha,
                excerpt: d.excerpt,
                note: d.note,
                position: d.position,
            })
        })
        .collect()
}

/// Replaces the evidence of a finding with the excerpts of `scan_id`.
pub async fn replace_evidence(
    conn: &mut PgConnection,
    id: Uuid,
    scan_id: Uuid,
    rows: &[EvidenceRow],
) -> AppResult<()> {
    in_tx(conn, async |tx| {
        sqlx::query("DELETE FROM finding_evidence WHERE finding_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for r in rows {
            sqlx::query(
                "INSERT INTO finding_evidence (finding_id, scan_id, role, file_path, start_line,
               end_line, commit_sha, excerpt, note, position)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(id)
            .bind(scan_id)
            .bind(r.role.as_str())
            .bind(&r.file_path)
            .bind(r.start_line)
            .bind(r.end_line)
            .bind(&r.commit_sha)
            .bind(&r.excerpt)
            .bind(&r.note)
            .bind(r.position)
            .execute(&mut *tx)
            .await?;
        }
        Ok(())
    })
    .await
}

#[derive(FromRow)]
struct ControlDb {
    kind: String,
    file_path: Option<String>,
    symbol: Option<String>,
    description: String,
    applied_at: Value,
    control_fingerprint: String,
    status: String,
    last_checked_scan_id: Uuid,
}

pub async fn controls(pool: &PgPool, id: Uuid) -> AppResult<Vec<ControlRow>> {
    let list = sqlx::query_as::<_, ControlDb>(
        "SELECT kind, file_path, symbol, description, applied_at, control_fingerprint, status,
                last_checked_scan_id
         FROM protecting_controls WHERE finding_id = $1 ORDER BY control_fingerprint, id",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    list.into_iter()
        .map(|d| {
            Ok(ControlRow {
                kind: parse(&d.kind, ControlKind::parse, "control kind")?,
                file_path: d.file_path,
                symbol: d.symbol,
                description: d.description,
                applied_at: d.applied_at,
                control_fingerprint: d.control_fingerprint,
                status: parse(&d.status, ControlStatus::parse, "control status")?,
                last_checked_scan_id: d.last_checked_scan_id,
            })
        })
        .collect()
}

pub async fn replace_controls(
    conn: &mut PgConnection,
    id: Uuid,
    rows: &[ControlRow],
) -> AppResult<()> {
    in_tx(conn, async |tx| {
        sqlx::query("DELETE FROM protecting_controls WHERE finding_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for r in rows {
            sqlx::query(
                "INSERT INTO protecting_controls (finding_id, kind, file_path, symbol, description,
               applied_at, control_fingerprint, status, last_checked_scan_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(id)
            .bind(r.kind.as_str())
            .bind(&r.file_path)
            .bind(&r.symbol)
            .bind(&r.description)
            .bind(&r.applied_at)
            .bind(&r.control_fingerprint)
            .bind(r.status.as_str())
            .bind(r.last_checked_scan_id)
            .execute(&mut *tx)
            .await?;
        }
        Ok(())
    })
    .await
}

/// The per-scan `control_recheck` result (§ 11.4): controls whose fingerprint is in `gone` no
/// longer resolve, the others are present; every control is stamped with `scan_id`.
pub async fn record_control_check(
    conn: &mut PgConnection,
    id: Uuid,
    scan_id: Uuid,
    gone: &[String],
) -> AppResult<()> {
    sqlx::query(
        "UPDATE protecting_controls
         SET status = CASE WHEN control_fingerprint = ANY($3) THEN 'gone' ELSE 'present' END,
             last_checked_scan_id = $2
         WHERE finding_id = $1",
    )
    .bind(id)
    .bind(scan_id)
    .bind(gone)
    .execute(conn)
    .await?;
    Ok(())
}

// --- severity overrides ---

/// Newest first.
pub async fn overrides(pool: &PgPool, finding_id: Uuid) -> AppResult<Vec<OverrideRow>> {
    let list = sqlx::query_as::<_, OverrideDb>(concat!(
        "SELECT ",
        override_cols!(),
        " FROM severity_override_requests WHERE finding_id = $1 ORDER BY created_at DESC, id"
    ))
    .bind(finding_id)
    .fetch_all(pool)
    .await?;
    rows(list, OverrideDb::into_row)
}

pub async fn get_override(pool: &PgPool, id: Uuid) -> AppResult<Option<OverrideRow>> {
    sqlx::query_as::<_, OverrideDb>(concat!(
        "SELECT ",
        override_cols!(),
        " FROM severity_override_requests WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .map(OverrideDb::into_row)
    .transpose()
}

/// `conflict` when a request is already pending for the finding. The basis is the finding's
/// current `code_context_fingerprint` and [`overrides::facts_hash`] of its facts (the caller
/// passes them so the request records what the resolver saw). Event `override_proposed`.
#[allow(clippy::too_many_arguments)]
pub async fn propose_override(
    conn: &mut PgConnection,
    finding_id: Uuid,
    severity: Severity,
    reason: &str,
    by: Uuid,
    basis_context_fingerprint: &str,
    basis_facts_hash: &str,
) -> AppResult<OverrideRow> {
    let n = reason.trim().chars().count();
    if !(10..=4000).contains(&n) {
        return Err(AppError::invalid_field("reason", "length"));
    }
    in_tx(conn, async |tx| {
        let row = sqlx::query_as::<_, OverrideDb>(concat!(
            "INSERT INTO severity_override_requests (finding_id, proposed_severity, reason, \
           requested_by, basis_context_fingerprint, basis_facts_hash) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING ",
            override_cols!()
        ))
        .bind(finding_id)
        .bind(severity.as_str())
        .bind(reason.trim())
        .bind(by)
        .bind(basis_context_fingerprint)
        .bind(basis_facts_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if error::is_unique_violation(&e, Some("severity_override_one_pending_uq")) {
                AppError::conflict("a severity change is already pending for this finding")
            } else if error::is_foreign_key_violation(&e) {
                AppError::not_found()
            } else {
                e.into()
            }
        })?
        .into_row()?;
        event(
            tx,
            finding_id,
            None,
            FindingEventKind::OverrideProposed,
            Some(by),
            json!({"override_id": row.id, "severity": severity, "reason": row.reason}),
        )
        .await?;
        Ok(row)
    })
    .await
}

/// Moves a request out of `pending` (`approved`, `rejected`, `withdrawn`, `expired`) or an
/// approved one to `expired`, and keeps `findings.active_override_id` and the effective severity
/// in step.
///
/// - `approved` needs `by` and a finding that still matches the request's basis (else
///   `conflict`); a previously active override becomes `withdrawn` (data `replaced_by`); the
///   approval event stores the basis (computed severity, outcome) that [`apply_verdict`] later
///   compares with.
/// - `rejected` and `withdrawn` need `by`.
/// - `expired` changes only `status` (the worker's column grant) and restores the computed
///   effective severity when the override was active.
pub async fn close_override(
    conn: &mut PgConnection,
    id: Uuid,
    status: OverrideStatus,
    by: Option<Uuid>,
    note: Option<&str>,
) -> AppResult<OverrideRow> {
    in_tx(conn, async |tx| {
    let o = lock_override(tx, id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let finding = lock(tx, o.finding_id).await?;
    let is_active = finding.active_override_id == Some(o.id);
    let allowed = match (o.status, status) {
        (
            OverrideStatus::Pending,
            OverrideStatus::Approved | OverrideStatus::Rejected | OverrideStatus::Withdrawn,
        ) => by.is_some(),
        (OverrideStatus::Pending, OverrideStatus::Expired) => true,
        (OverrideStatus::Approved, OverrideStatus::Expired) => true,
        _ => false,
    };
    if !allowed {
        return Err(AppError::conflict(
            if by.is_none() && status != OverrideStatus::Expired {
                "a decision on a severity change needs the deciding user"
            } else {
                "the severity change request is not in a state that allows this"
            },
        ));
    }
    if status == OverrideStatus::Expired {
        expire_override(tx, &o, None, "expired").await?;
        if is_active {
            let sev = severity::effective(finding.computed_severity, finding.outcome, None)?;
            sqlx::query(
                "UPDATE findings SET active_override_id = NULL, severity = $2 WHERE id = $1",
            )
            .bind(finding.id)
            .bind(sev.as_str())
            .execute(&mut *tx)
            .await?;
            if sev != finding.severity {
                event(
                    tx,
                    finding.id,
                    None,
                    FindingEventKind::SeverityChanged,
                    None,
                    json!({"from": finding.severity, "to": sev, "override_id": o.id}),
                )
                .await?;
            }
        }
    } else {
        if status == OverrideStatus::Approved {
            let facts_now = overrides::facts_hash(&finding.facts)?;
            if overrides::pending_stale(
                &o.basis_context_fingerprint,
                &o.basis_facts_hash,
                &finding.code_context_fingerprint,
                &facts_now,
            ) {
                return Err(AppError::conflict(
                    "the finding changed since this severity change was requested",
                ));
            }
        }
        sqlx::query(
            "UPDATE severity_override_requests
             SET status = $2, decided_by = $3, decided_at = now(), decision_note = $4 WHERE id = $1",
        )
        .bind(o.id)
        .bind(status.as_str())
        .bind(by)
        .bind(note)
        .execute(&mut *tx)
        .await?;
        match status {
            OverrideStatus::Approved => {
                if let Some(prev) = finding.active_override_id {
                    sqlx::query(
                        "UPDATE severity_override_requests SET status = 'withdrawn' WHERE id = $1",
                    )
                    .bind(prev)
                    .execute(&mut *tx)
                    .await?;
                    event(
                        tx,
                        finding.id,
                        None,
                        FindingEventKind::OverrideWithdrawn,
                        by,
                        json!({"override_id": prev, "replaced_by": o.id}),
                    )
                    .await?;
                }
                sqlx::query(
                    "UPDATE findings SET active_override_id = $2, severity = $3 WHERE id = $1",
                )
                .bind(finding.id)
                .bind(o.id)
                .bind(o.proposed_severity.as_str())
                .execute(&mut *tx)
                .await?;
                let basis = ApprovalBasis {
                    computed_severity: finding.computed_severity,
                    outcome: finding.outcome,
                };
                event(tx, finding.id, None, FindingEventKind::OverrideApproved, by,
                      json!({"override_id": o.id, "severity": o.proposed_severity, "note": note, "basis": basis})).await?;
                if o.proposed_severity != finding.severity {
                    event(tx, finding.id, None, FindingEventKind::SeverityChanged, by,
                          json!({"from": finding.severity, "to": o.proposed_severity, "override_id": o.id})).await?;
                }
            }
            OverrideStatus::Rejected => {
                event(
                    tx,
                    finding.id,
                    None,
                    FindingEventKind::OverrideRejected,
                    by,
                    json!({"override_id": o.id, "note": note}),
                )
                .await?;
            }
            _ => {
                event(
                    tx,
                    finding.id,
                    None,
                    FindingEventKind::OverrideWithdrawn,
                    by,
                    json!({"override_id": o.id}),
                )
                .await?;
            }
        }
    }
    let row = lock_override(tx, id)
        .await?
        .ok_or_else(AppError::not_found)?;
        Ok(row)
    })
    .await
}

// --- isolated tests ---

/// The finding's test with its runs, newest run first.
pub async fn test_of(
    pool: &PgPool,
    finding_id: Uuid,
) -> AppResult<Option<(TestRow, Vec<TestRunRow>)>> {
    #[derive(FromRow)]
    struct TestDb {
        id: Uuid,
        finding_id: Uuid,
        framework: String,
        file_path: String,
        code: String,
        target_package: Option<String>,
        created_scan_id: Uuid,
        review: Value,
        created_at: OffsetDateTime,
    }
    #[derive(FromRow)]
    struct RunDb {
        id: Uuid,
        test_id: Uuid,
        scan_id: Uuid,
        purpose: String,
        result: String,
        exit_code: Option<i32>,
        output_tail: Option<String>,
        duration_ms: Option<i32>,
        created_at: OffsetDateTime,
    }
    let Some(t) = sqlx::query_as::<_, TestDb>(
        "SELECT id, finding_id, framework, file_path, code, target_package, created_scan_id, review,
                created_at
         FROM finding_tests WHERE finding_id = $1",
    )
    .bind(finding_id)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    let runs = sqlx::query_as::<_, RunDb>(
        "SELECT id, test_id, scan_id, purpose, result, exit_code, output_tail, duration_ms, created_at
         FROM finding_test_runs WHERE test_id = $1 ORDER BY created_at DESC, id",
    )
    .bind(t.id)
    .fetch_all(pool)
    .await?;
    let test = TestRow {
        id: t.id,
        finding_id: t.finding_id,
        framework: parse(&t.framework, TestFramework::parse, "test framework")?,
        file_path: t.file_path,
        code: t.code,
        target_package: t.target_package,
        created_scan_id: t.created_scan_id,
        review: t.review,
        created_at: t.created_at,
    };
    let runs = runs
        .into_iter()
        .map(|r| {
            Ok(TestRunRow {
                id: r.id,
                test_id: r.test_id,
                scan_id: r.scan_id,
                purpose: parse(&r.purpose, TestRunPurpose::parse, "test purpose")?,
                result: parse(&r.result, TestRunResult::parse, "test result")?,
                exit_code: r.exit_code,
                output_tail: r.output_tail,
                duration_ms: r.duration_ms,
                created_at: r.created_at,
            })
        })
        .collect::<AppResult<Vec<_>>>()?;
    Ok(Some((test, runs)))
}

/// Stores the finding's test (`test.id` is kept; an older test of the finding and its runs are
/// replaced) and writes `test_attached`. `created_at` is set by the database.
pub async fn save_test(conn: &mut PgConnection, test: &TestRow) -> AppResult<()> {
    in_tx(conn, async |tx| {
        sqlx::query("DELETE FROM finding_tests WHERE finding_id = $1")
            .bind(test.finding_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO finding_tests (id, finding_id, framework, file_path, code, target_package,
           created_scan_id, review) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(test.id)
        .bind(test.finding_id)
        .bind(test.framework.as_str())
        .bind(&test.file_path)
        .bind(&test.code)
        .bind(&test.target_package)
        .bind(test.created_scan_id)
        .bind(&test.review)
        .execute(&mut *tx)
        .await?;
        event(
            tx,
            test.finding_id,
            Some(test.created_scan_id),
            FindingEventKind::TestAttached,
            None,
            json!({"test_id": test.id, "framework": test.framework, "file_path": test.file_path}),
        )
        .await?;
        Ok(())
    })
    .await
}

/// Records a run (`run.id` kept, `created_at` set by the database) and applies its effect (§ 13):
/// a `confirm` run raises the level with [`verdict::level_after_test`] (event `level_changed`,
/// never a severity change); a `fix_check` run that still demonstrates the flaw writes
/// `fix_contradicted` (the caller then does not apply `fixed`, [`verdict::fix_check`]).
pub async fn add_test_run(conn: &mut PgConnection, run: &TestRunRow) -> AppResult<()> {
    in_tx(conn, async |tx| {
        let finding_id: Uuid =
            sqlx::query_scalar("SELECT finding_id FROM finding_tests WHERE id = $1")
                .bind(run.test_id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(AppError::not_found)?;
        sqlx::query(
            "INSERT INTO finding_test_runs (id, test_id, scan_id, purpose, result, exit_code,
           output_tail, duration_ms) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(run.id)
        .bind(run.test_id)
        .bind(run.scan_id)
        .bind(run.purpose.as_str())
        .bind(run.result.as_str())
        .bind(run.exit_code)
        .bind(&run.output_tail)
        .bind(run.duration_ms)
        .execute(&mut *tx)
        .await?;
        let finding = lock(tx, finding_id).await?;
        match run.purpose {
            TestRunPurpose::Confirm => {
                let level = verdict::level_after_test(finding.level, run.result).map_err(engine)?;
                if level != finding.level {
                    sqlx::query("UPDATE findings SET level = $2 WHERE id = $1")
                        .bind(finding_id)
                        .bind(level.as_str())
                        .execute(&mut *tx)
                        .await?;
                    event(
                        tx,
                        finding_id,
                        Some(run.scan_id),
                        FindingEventKind::LevelChanged,
                        None,
                        json!({"from": finding.level, "to": level, "test_run_id": run.id}),
                    )
                    .await?;
                }
            }
            TestRunPurpose::FixCheck => {
                if verdict::fix_check(Some(run.result)) == verdict::FixCheck::Contradicted {
                    event(
                        tx,
                        finding_id,
                        Some(run.scan_id),
                        FindingEventKind::FixContradicted,
                        None,
                        json!({"test_run_id": run.id}),
                    )
                    .await?;
                }
            }
        }
        Ok(())
    })
    .await
}
