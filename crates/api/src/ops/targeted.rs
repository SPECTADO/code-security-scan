//! Targeted scan methods (`docs/design/stage2.md` § 36.4, § 36.9; ADR 0048): the start dialog's
//! preview and the check states of a scan.
//!
//! Both only read. The preview decides which packs apply from the model-free profile layer of the
//! project's newest profile version and the embedded pack set ([`app_core::packs`]); the check
//! states are what the worker stored in `scan_checks` (the API never reads the live pack files,
//! so an old scan stays readable after a pack changes). Guards: session -> project access
//! (`not_found` for non-members) -> role (`scans.targeted_preview`: resolver; `scans.checks`:
//! member).

use std::collections::BTreeMap;

use api_types::ProjectAccess;
use api_types::findings::{FindingOutcome, Severity};
use api_types::profile::{ProfileStats, Technology};
use api_types::scans::{
    CheckFindingRef, CheckKind, CheckReason, CheckState, CheckTotals, CostRange, LocalText,
    PackPreview, PackSignalMatch, PreviewProfile, PreviewProfileState, ScanCheck, ScanChecks,
    ScanChecksQuery, ScanKind, ScanPack, ScanUnavailableReason, TargetedPreview,
    TargetedPreviewQuery, TargetedThreatModel, UncoveredTech,
};
use app_core::availability::{self, ModelBlock};
use app_core::domain::AgentGroup;
use app_core::packs::{self, PackPlan, PackSet, ProfileSignals, UNITS_PER_TASK};
use app_core::repo::agent_configs;
use app_core::repo::scans as scan_repo;
use app_core::repo::{self, ProjectOf, profiles};
use app_core::{AppError, AppResult, RequestContext};
use serde::de::DeserializeOwned;
use sqlx::PgPool;
use uuid::Uuid;

use super::scans::{daily_cap, effective};
use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::AppState;

/// Methods of this module that still answer `not_implemented` (see `ws::methods::is_pending`).
/// None: both methods are built.
pub const PENDING: &[&str] = &[];

/// Tokens one Hunter task of a full batch is expected to send and receive: the fixed frame and
/// question (about 1,500) and eight units of code. A planning figure for the preview only; the
/// scan itself is bounded by its ceiling, not by this number.
const TASK_TOKENS_IN: i64 = 9_000;
const TASK_TOKENS_OUT: i64 = 1_000;
/// The range around the planned cost, in percent: selections are often smaller than the cap
/// (low) and the Critic's work on what the questions find is added (high).
const ESTIMATE_LOW_PCT: i64 = 40;
const ESTIMATE_HIGH_PCT: i64 = 125;

fn from_json<T: DeserializeOwned>(v: serde_json::Value, what: &str) -> AppResult<T> {
    serde_json::from_value(v).map_err(|e| AppError::Internal(format!("stored {what}: {e}")))
}

/// The model-free profile layer of the project's newest version and the packs that apply to it.
/// `None` when the project has no profile yet (the packs are chosen when the scan starts).
pub(crate) struct PackContext {
    pub profile_id: Uuid,
    pub computed_at: time::OffsetDateTime,
    pub stats: ProfileStats,
    pub plan: PackPlan,
}

/// Loads [`PackContext`] for `project_id`.
pub(crate) async fn pack_context(
    pool: &PgPool,
    project_id: Uuid,
) -> AppResult<Option<PackContext>> {
    let Some(row) = profiles::latest_of(pool, project_id).await? else {
        return Ok(None);
    };
    let technologies: Vec<Technology> = from_json(row.technologies, "technologies")?;
    let stats: ProfileStats = from_json(row.stats, "profile stats")?;
    let signals = ProfileSignals::from_profile(&technologies, &stats);
    Ok(Some(PackContext {
        profile_id: row.id,
        computed_at: row.created_at,
        plan: packs::plan(PackSet::embedded(), &signals),
        stats,
    }))
}

/// `scans.start` for a targeted scan (§ 36.9.6): refused with `validation_failed`, field `kind`,
/// reason `no_pack_applies` when the project's profile exists and no pack fits it. A project
/// without a profile is not refused: the worker computes the model-free layer when the scan
/// starts.
pub(crate) async fn require_pack_applies(pool: &PgPool, project_id: Uuid) -> AppResult<()> {
    match pack_context(pool, project_id).await? {
        Some(c) if c.plan.is_empty() => Err(AppError::invalid_field(
            "kind",
            ScanUnavailableReason::NoPackApplies.as_str(),
        )),
        _ => Ok(()),
    }
}

/// The most units a question check may look at, never more than the profile can hold: the units
/// that are entry points of the kinds it selects, else all units. The exact selection needs the
/// code index and runs when the scan plans.
fn unit_bound(q: &packs::Question, stats: &ProfileStats) -> i64 {
    let cap = i64::from(q.select.max_units);
    let held: i64 = if q.select.entry_kinds.is_empty() {
        i64::from(stats.units)
    } else {
        stats
            .entry_points_by_kind
            .iter()
            .filter(|k| q.select.entry_kinds.contains(&k.kind))
            .map(|k| i64::from(k.count))
            .sum()
    };
    cap.min(held.max(0))
}

/// Which threat model would order the questions (§ 36.5): the same lookup the worker's plan uses
/// (`repo::threat_models::ordering_threats`), so the preview and the scan cannot disagree.
async fn threat_model_of(pool: &PgPool, project_id: Uuid) -> AppResult<TargetedThreatModel> {
    Ok(repo::threat_models::ordering_threats(pool, project_id)
        .await?
        .map_or(TargetedThreatModel::None, |o| o.source))
}

/// Input and output price (micro-USD per million tokens) of the first usable, priced model of
/// the project's `hunters` chain; `None` when there is none.
async fn hunter_prices(pool: &PgPool, project_id: Uuid) -> AppResult<Option<(i64, i64)>> {
    let rows = agent_configs::resolve(pool, project_id).await?;
    let Some(row) = rows.iter().find(|r| r.agent_group == AgentGroup::Hunters) else {
        return Ok(None);
    };
    for id in row.chain() {
        let prices: Option<(i64, i64)> = sqlx::query_as(
            "SELECT m.price_input, m.price_output FROM llm_models m \
               JOIN llm_connectors c ON c.id = m.connector_id \
             WHERE m.id = $1 AND m.enabled AND c.enabled \
               AND m.price_input IS NOT NULL AND m.price_output IS NOT NULL",
        )
        .bind(id)
        .fetch_optional(pool)
        .await?;
        if prices.is_some() {
            return Ok(prices);
        }
    }
    Ok(None)
}

/// The cost range of the question tasks: one full batch per task at the first priced hunters
/// model, between [`ESTIMATE_LOW_PCT`] and [`ESTIMATE_HIGH_PCT`] of it.
fn estimate(tasks: i64, (price_in, price_out): (i64, i64)) -> CostRange {
    let per_task = TASK_TOKENS_IN.saturating_mul(price_in) / 1_000_000
        + TASK_TOKENS_OUT.saturating_mul(price_out) / 1_000_000;
    let planned = tasks.saturating_mul(per_task);
    CostRange {
        low_micros: planned.saturating_mul(ESTIMATE_LOW_PCT) / 100,
        high_micros: planned.saturating_mul(ESTIMATE_HIGH_PCT) / 100,
    }
}

/// The first reason the targeted kind cannot be started now, in the order `scans.start` refuses
/// (and `scans.availability` reports) for the other kinds: repository, project, daily cap,
/// models, active scan; `no_pack_applies` last (§ 36.9.6). Readers never get here
/// (`Need::Resolve` refuses them first).
struct Blocked {
    reason: Option<ScanUnavailableReason>,
    group: Option<AgentGroup>,
    retry_after_seconds: Option<u64>,
}

async fn blocked(
    state: &AppState,
    who: &Authenticated,
    project_id: Uuid,
    no_pack: bool,
) -> AppResult<Blocked> {
    let project = repo::projects::find_active(&state.pool, project_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let s = effective(state, project_id).await?;
    let kind = ScanKind::Targeted;
    let (used, retry) = {
        let mut conn = state.pool.acquire().await?;
        availability::cap_usage(&mut conn, project_id, kind).await?
    };
    let cap_reached = !who.is_admin() && used >= i64::from(daily_cap(kind, &s));
    let block = availability::model_block(&state.pool, project_id, kind, s.isolated_tests).await?;
    let active = availability::scan_active(&state.pool, project_id, &s.branch).await?;
    let reason = if project.access_blocks() {
        Some(ScanUnavailableReason::RepositoryNotAccessible)
    } else if !project.scan_ready() {
        Some(ScanUnavailableReason::ProjectNotReady)
    } else if cap_reached {
        Some(ScanUnavailableReason::CapReached)
    } else if let Some(b) = block {
        Some(match b {
            ModelBlock::NoConnector => ScanUnavailableReason::NoConnector,
            ModelBlock::NoUsableModels(_) => ScanUnavailableReason::NoUsableModels,
            ModelBlock::ModelsOutOfRotation(_) => ScanUnavailableReason::ModelsOutOfRotation,
        })
    } else if active {
        Some(ScanUnavailableReason::ScanActive)
    } else if no_pack {
        Some(ScanUnavailableReason::NoPackApplies)
    } else {
        None
    };
    Ok(Blocked {
        group: match reason {
            Some(
                ScanUnavailableReason::NoUsableModels | ScanUnavailableReason::ModelsOutOfRotation,
            ) => block.and_then(|b| b.group()),
            _ => None,
        },
        retry_after_seconds: (reason == Some(ScanUnavailableReason::CapReached)).then_some(retry),
        reason,
    })
}

/// `scans.targeted_preview` — resolver (admins and resolver members; readers `forbidden`,
/// non-members `not_found`). What a targeted scan of the project would run now and whether the
/// caller can start it (§ 36.4); nothing is queued or changed. A project without a profile has
/// no packs listed and no estimate: they are chosen when the scan starts.
pub async fn targeted_preview(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: TargetedPreviewQuery,
) -> AppResult<TargetedPreview> {
    who.require_full()?;
    let project_id = p.project_id;
    let access = rbac::require_project(state, who, project_id, Need::Resolve).await?;
    debug_assert_ne!(access, ProjectAccess::Reader);
    let s = effective(state, project_id).await?;
    let ctx = pack_context(&state.pool, project_id).await?;
    let set = PackSet::embedded();

    let mut out_packs = Vec::new();
    let (mut checks_total, mut rule_checks, mut question_checks, mut question_tasks) =
        (0_i32, 0_i32, 0_i32, 0_i64);
    if let Some(c) = &ctx {
        for planned in &c.plan.packs {
            let Some(pack) = set.pack(&planned.pack_id) else {
                continue;
            };
            let (mut q_checks, mut n_a, mut units) = (0_i32, 0_i32, 0_i64);
            for cp in &planned.checks {
                checks_total += 1;
                if cp.not_applicable.is_some() {
                    n_a += 1;
                }
                if cp.run_rules {
                    rule_checks += 1;
                }
                if !cp.run_question {
                    continue;
                }
                q_checks += 1;
                question_checks += 1;
                if let Some(q) = set
                    .check(&cp.check_id)
                    .and_then(|(_, ch)| ch.question.as_ref())
                {
                    let bound = unit_bound(q, &c.stats);
                    units += bound;
                    question_tasks += (bound + UNITS_PER_TASK as i64 - 1) / UNITS_PER_TASK as i64;
                }
            }
            out_packs.push(PackPreview {
                id: pack.id.clone(),
                version: i32::try_from(pack.version).unwrap_or(i32::MAX),
                title: pack.title.clone(),
                summary: pack.summary.clone(),
                because: planned.because.clone(),
                checks: i32::try_from(planned.checks.len()).unwrap_or(i32::MAX),
                question_checks: q_checks,
                not_applicable: n_a,
                units_selected: i32::try_from(units).unwrap_or(i32::MAX),
            });
        }
    }
    let no_pack = ctx.as_ref().is_some_and(|c| c.plan.is_empty());
    let b = blocked(state, who, project_id, no_pack).await?;
    let est = match &ctx {
        Some(_) => hunter_prices(&state.pool, project_id)
            .await?
            .map(|pr| estimate(question_tasks, pr)),
        None => None,
    };
    Ok(TargetedPreview {
        project_id,
        available: b.reason.is_none(),
        reason: b.reason,
        group: b.group,
        retry_after_seconds: b.retry_after_seconds,
        profile: match &ctx {
            Some(c) => PreviewProfile {
                state: PreviewProfileState::Ready,
                version_id: Some(c.profile_id),
                computed_at: Some(c.computed_at),
            },
            None => PreviewProfile {
                state: PreviewProfileState::Missing,
                version_id: None,
                computed_at: None,
            },
        },
        packs: out_packs,
        not_covered: ctx.map(|c| c.plan.not_covered).unwrap_or_default(),
        checks_total,
        rule_checks,
        question_checks,
        question_tasks: i32::try_from(question_tasks).unwrap_or(i32::MAX),
        estimate: est,
        ceiling_micros: s.targeted_cost_ceiling_micros,
        threat_model: threat_model_of(&state.pool, project_id).await?,
    })
}

#[derive(sqlx::FromRow)]
struct PackDb {
    pack_id: String,
    pack_version: i32,
    title: serde_json::Value,
    because: serde_json::Value,
}

#[derive(sqlx::FromRow)]
struct CheckDb {
    pack_id: String,
    check_id: String,
    kind: String,
    title: serde_json::Value,
    cwe: Vec<String>,
    severity_hint: String,
    state: String,
    reason: Option<String>,
    superseded_by: Option<String>,
    incomplete: bool,
    units_selected: Option<i32>,
    units_checked: Option<i32>,
    units_over_cap: i32,
    rule_hits: Option<i32>,
    refuted: i32,
    threat_ids: Vec<String>,
    cost_micros: i64,
}

#[derive(sqlx::FromRow)]
struct LinkDb {
    check_id: String,
    finding_id: Uuid,
    number: i32,
    title: String,
    severity: String,
    outcome: String,
    file_path: String,
    start_line: Option<i32>,
}

fn parsed<T>(s: &str, f: fn(&str) -> Option<T>, what: &str) -> AppResult<T> {
    f(s).ok_or_else(|| AppError::Internal(format!("stored {what} `{s}`")))
}

fn add(t: &mut CheckTotals, state: CheckState) {
    match state {
        CheckState::Passed => t.passed += 1,
        CheckState::Finding => t.finding += 1,
        CheckState::NotApplicable => t.not_applicable += 1,
        CheckState::NotRun => t.not_run += 1,
        CheckState::Pending | CheckState::Running => t.pending += 1,
    }
}

fn sum(a: &CheckTotals, b: &CheckTotals) -> CheckTotals {
    CheckTotals {
        passed: a.passed + b.passed,
        finding: a.finding + b.finding,
        not_applicable: a.not_applicable + b.not_applicable,
        not_run: a.not_run + b.not_run,
        pending: a.pending + b.pending,
    }
}

/// The English sentence the UI may show as is (like `summary.quick.statement`). It says what
/// ran and never calls a passed check proof of safety (§ 36.9.3).
fn statement(kind: ScanKind, planned: bool, t: &CheckTotals) -> String {
    if kind != ScanKind::Targeted {
        return "This scan has no check packs.".to_owned();
    }
    if !planned {
        return "The check packs are chosen when the scan plans its work.".to_owned();
    }
    let total = t.passed + t.finding + t.not_applicable + t.not_run + t.pending;
    let mut s = format!(
        "{total} checks in the packs that fit this project: {} passed, {} found something, {} do \
         not apply, {} did not run",
        t.passed, t.finding, t.not_applicable, t.not_run
    );
    if t.pending > 0 {
        s.push_str(&format!(", {} are waiting or running", t.pending));
    }
    s.push_str(
        ". A passed check means nothing was found by that check; it does not prove the code is \
         safe.",
    );
    s
}

/// `scans.checks` — member (non-members `not_found`). The packs and check states of a scan;
/// empty packs for other kinds and for a targeted scan that has not planned yet (§ 36.4).
pub async fn checks(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ScanChecksQuery,
) -> AppResult<ScanChecks> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Scan, p.scan_id).await?;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let scan = scan_repo::get(&state.pool, p.scan_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let empty = |planned: bool| ScanChecks {
        scan_id: p.scan_id,
        packs: Vec::new(),
        not_covered: Vec::new(),
        totals: CheckTotals::default(),
        threat_model: TargetedThreatModel::None,
        statement: statement(scan.kind, planned, &CheckTotals::default()),
    };
    if scan.kind != ScanKind::Targeted {
        return Ok(empty(false));
    }
    let plan: Option<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT threat_model, not_covered FROM scan_target_plans WHERE scan_id = $1",
    )
    .bind(p.scan_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((threat_model, not_covered)) = plan else {
        return Ok(empty(false));
    };
    let pack_rows: Vec<PackDb> = sqlx::query_as(
        "SELECT pack_id, pack_version, title, because FROM scan_packs \
         WHERE scan_id = $1 ORDER BY position",
    )
    .bind(p.scan_id)
    .fetch_all(&state.pool)
    .await?;
    let check_rows: Vec<CheckDb> = sqlx::query_as(
        "SELECT pack_id, check_id, kind, title, cwe, severity_hint, state, reason, \
                superseded_by, incomplete, units_selected, units_checked, units_over_cap, \
                rule_hits, refuted, threat_ids, cost_micros \
           FROM scan_checks WHERE scan_id = $1 ORDER BY pack_id, position",
    )
    .bind(p.scan_id)
    .fetch_all(&state.pool)
    .await?;
    let link_rows: Vec<LinkDb> = sqlx::query_as(
        "SELECT l.check_id, f.id AS finding_id, f.number, f.title, f.severity, f.outcome, \
                f.file_path, f.start_line \
           FROM scan_check_findings l JOIN findings f ON f.id = l.finding_id \
          WHERE l.scan_id = $1 AND f.project_id = $2 ORDER BY f.number",
    )
    .bind(p.scan_id)
    .bind(project_id)
    .fetch_all(&state.pool)
    .await?;

    let mut links: BTreeMap<String, Vec<CheckFindingRef>> = BTreeMap::new();
    for l in link_rows {
        links.entry(l.check_id).or_default().push(CheckFindingRef {
            finding_id: l.finding_id,
            number: l.number,
            title: l.title,
            severity: parsed(&l.severity, Severity::parse, "finding severity")?,
            outcome: parsed(&l.outcome, FindingOutcome::parse, "finding outcome")?,
            file: l.file_path,
            line: l.start_line,
        });
    }
    let mut by_pack: BTreeMap<String, Vec<ScanCheck>> = BTreeMap::new();
    for c in check_rows {
        let findings = links.remove(&c.check_id).unwrap_or_default();
        by_pack.entry(c.pack_id).or_default().push(ScanCheck {
            kind: parsed(&c.kind, CheckKind::parse, "check kind")?,
            title: from_json(c.title, "check title")?,
            severity_hint: parsed(&c.severity_hint, Severity::parse, "severity hint")?,
            state: parsed(&c.state, CheckState::parse, "check state")?,
            reason: c
                .reason
                .as_deref()
                .map(|r| parsed(r, CheckReason::parse, "check reason"))
                .transpose()?,
            id: c.check_id,
            cwe: c.cwe,
            superseded_by: c.superseded_by,
            incomplete: c.incomplete,
            units_selected: c.units_selected,
            units_checked: c.units_checked,
            units_over_cap: c.units_over_cap,
            rule_hits: c.rule_hits,
            refuted: c.refuted,
            findings,
            threat_ids: c.threat_ids,
            cost_micros: c.cost_micros,
        });
    }
    let mut totals = CheckTotals::default();
    let mut packs = Vec::with_capacity(pack_rows.len());
    for r in pack_rows {
        let checks = by_pack.remove(&r.pack_id).unwrap_or_default();
        let mut t = CheckTotals::default();
        for c in &checks {
            add(&mut t, c.state);
        }
        totals = sum(&totals, &t);
        packs.push(ScanPack {
            id: r.pack_id,
            version: r.pack_version,
            title: from_json::<LocalText>(r.title, "pack title")?,
            because: from_json::<Vec<PackSignalMatch>>(r.because, "pack signals")?,
            totals: t,
            checks,
        });
    }
    Ok(ScanChecks {
        scan_id: p.scan_id,
        statement: statement(scan.kind, true, &totals),
        packs,
        not_covered: from_json::<Vec<UncoveredTech>>(not_covered, "not covered")?,
        totals,
        threat_model: parsed(&threat_model, TargetedThreatModel::parse, "threat model")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_scales_with_tasks_and_prices() {
        // USD 1 in and USD 2 out per million tokens: 9,000 in + 1,000 out = 0.011 USD a task.
        let e = estimate(10, (1_000_000, 2_000_000));
        assert_eq!((e.low_micros, e.high_micros), (44_000, 137_500));
        let none = estimate(0, (1_000_000, 2_000_000));
        assert_eq!((none.low_micros, none.high_micros), (0, 0));
    }

    #[test]
    fn statement_never_claims_safety() {
        let t = CheckTotals {
            passed: 3,
            finding: 1,
            not_applicable: 2,
            not_run: 1,
            pending: 0,
        };
        let s = statement(ScanKind::Targeted, true, &t);
        assert!(s.starts_with("7 checks"), "{s}");
        assert!(s.contains("does not prove the code is safe"), "{s}");
        assert_eq!(
            statement(ScanKind::Quick, false, &t),
            "This scan has no check packs."
        );
    }
}
