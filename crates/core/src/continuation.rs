//! Continuing an unfinished scan (`docs/design/stage2.md` § 32, ADR 0046 D19-D21): the one
//! server-side answer to "can this scan be continued by this caller now, and if not, why"
//! ([`eligibility`]), the project's newest continuable scan ([`continuable_candidate`]) and the
//! chain totals of a scan ([`chain`]).
//!
//! `scans.get`, `scans.list`, `scans.availability` and the refusals of `scans.continue` all ask
//! [`eligibility`], so the UI, the refusal and the race re-check inside the creating transaction
//! always agree. The reasons are checked in the order of [`ScanContinueReason`]: the caller's
//! role first, then the reasons that depend only on the scan and its chain (they do not clear by
//! waiting, [`static_reason`]), then the momentary start reasons shared with `scans.start`.

use api_types::scans::{
    ScanChain, ScanChainLink, ScanChainTotals, ScanContinuation, ScanContinueReason,
};
use sqlx::{PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::AppResult;
use crate::availability::{self, ModelBlock};
use crate::domain::{PhaseStatus, ScanKind, ScanPhase, ScanStatus};
use crate::repo::scans::{self, ScanRow};
use crate::repo::{projects, settings};

/// How long after it ended a scan can be continued (ADR 0046 D21).
pub const CONTINUE_WINDOW: Duration = Duration::days(14);

/// What the eligibility needs to know about the caller (from the project role of the request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    /// A global administrator: not limited by the daily caps (their scans still count).
    pub admin: bool,
    /// May start scans of the project (`Need::Resolve`): a resolver member or an admin.
    pub may_resolve: bool,
}

/// Whether `kind` can ever be continued (full, quick and targeted, D21 and D25).
pub fn kind_continuable(kind: ScanKind) -> bool {
    matches!(kind, ScanKind::Full | ScanKind::Quick | ScanKind::Targeted)
}

/// The end of the 14-day window of a finished scan.
pub fn continuable_until(scan: &ScanRow) -> Option<OffsetDateTime> {
    scan.finished_at.map(|f| f + CONTINUE_WINDOW)
}

/// The first of reasons 2-8 of § 32.4 that applies to `scan` (they depend only on the scan and
/// its chain, never on the caller or the moment), evaluated at `now`. `None` when the scan is a
/// continuable last link of its chain.
pub async fn static_reason(
    conn: &mut PgConnection,
    scan: &ScanRow,
    now: OffsetDateTime,
) -> AppResult<Option<ScanContinueReason>> {
    if !kind_continuable(scan.kind) {
        return Ok(Some(ScanContinueReason::KindNotContinuable));
    }
    if !matches!(scan.status, ScanStatus::Partial | ScanStatus::Failed) {
        return Ok(Some(ScanContinueReason::NotUnfinished));
    }
    let plan_done = scans::phase(&mut *conn, scan.id, ScanPhase::Plan)
        .await?
        .is_some_and(|p| p.status == PhaseStatus::Done);
    if scan.status == ScanStatus::Failed && !plan_done {
        return Ok(Some(ScanContinueReason::NoUsableWork));
    }
    let continued: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM scans WHERE continues_scan_id = $1)")
            .bind(scan.id)
            .fetch_one(&mut *conn)
            .await?;
    if continued {
        return Ok(Some(ScanContinueReason::AlreadyContinued));
    }
    // A later scan of the project and branch outside this chain that ended with results: the
    // older commit must not act on findings it changed (§ 32.4 reason 6, § 32.7). "Later" is
    // measured from the chain's first scan: every link scans that scan's commit, so a scan
    // created between two links (a re-verification does not block the branch) counts too.
    let superseded: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scans WHERE project_id = $1 AND branch = $2 \
           AND created_at > (SELECT r.created_at FROM scans r WHERE r.id = $3) \
           AND status IN ('completed', 'partial') \
           AND id <> $3 AND chain_root_id IS DISTINCT FROM $3)",
    )
    .bind(scan.project_id)
    .bind(&scan.branch)
    .bind(scan.chain_root())
    .fetch_one(&mut *conn)
    .await?;
    if superseded {
        return Ok(Some(ScanContinueReason::Superseded));
    }
    if continuable_until(scan).is_none_or(|until| now > until) {
        return Ok(Some(ScanContinueReason::TooOld));
    }
    if plan_done {
        // Retention removed what a continuation takes over (§ 32.12); nothing prunes these
        // tables today, so this guards future retention only.
        let kept: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scan_unit_coverage WHERE scan_id = $1) \
                 OR EXISTS (SELECT 1 FROM scan_tasks WHERE scan_id = $1) \
                 OR EXISTS (SELECT 1 FROM candidates WHERE scan_id = $1)",
        )
        .bind(scan.id)
        .fetch_one(&mut *conn)
        .await?;
        if !kept {
            return Ok(Some(ScanContinueReason::DataPruned));
        }
    }
    Ok(None)
}

/// The caller's full answer for `scan` (§ 32.4): the first reason of all 13 that applies, with
/// the cap usage of the scan's kind, `group` for `no_usable_models`, `retry_after_seconds` for
/// `cap_reached` and the end of the 14-day window. `None` for scan kinds that are never
/// continued (`reverify`, `tools_only`): the wire carries `null` for them.
pub async fn eligibility(
    pool: &PgPool,
    caller: Caller,
    scan: &ScanRow,
) -> AppResult<Option<ScanContinuation>> {
    if !kind_continuable(scan.kind) {
        return Ok(None);
    }
    let mut ctx = Context::load(pool, caller, scan.project_id).await?;
    ctx.answer(pool, scan).await
}

/// The momentary facts of one project the answers share (settings, readiness, cap usage, model
/// blocks, active scans per branch), loaded once for a whole `scans.list` page.
pub struct Context {
    caller: Caller,
    /// `None` once the project was archived.
    ready: Option<bool>,
    /// The project is not ready because its access check fails (ADR 0052, § 35.1).
    access_blocked: bool,
    /// Full and quick scans share one cap and one count (ADR 0040).
    cap: i16,
    used: i64,
    retry: u64,
    isolated_tests: bool,
    blocks: Vec<(ScanKind, Option<ModelBlock>)>,
    active: Vec<(String, bool)>,
}

impl Context {
    pub async fn load(pool: &PgPool, caller: Caller, project_id: Uuid) -> AppResult<Self> {
        let mut conn = pool.acquire().await?;
        let (used, retry) = availability::cap_usage(&mut conn, project_id, ScanKind::Full).await?;
        let mut ctx = Self {
            caller,
            ready: None,
            access_blocked: false,
            cap: 0,
            used,
            retry,
            isolated_tests: false,
            blocks: Vec::new(),
            active: Vec::new(),
        };
        if let Some(p) = projects::find_active(pool, project_id).await? {
            let s = settings::effective(&mut conn, project_id).await?;
            ctx.ready = Some(p.scan_ready());
            ctx.access_blocked = p.access_blocks();
            ctx.cap = availability::daily_cap(ScanKind::Full, &s);
            ctx.isolated_tests = s.isolated_tests;
        }
        Ok(ctx)
    }

    async fn block(&mut self, pool: &PgPool, scan: &ScanRow) -> AppResult<Option<ModelBlock>> {
        if let Some((_, b)) = self.blocks.iter().find(|(k, _)| *k == scan.kind) {
            return Ok(*b);
        }
        let b = availability::model_block(pool, scan.project_id, scan.kind, self.isolated_tests)
            .await?;
        self.blocks.push((scan.kind, b));
        Ok(b)
    }

    async fn active(&mut self, pool: &PgPool, scan: &ScanRow) -> AppResult<bool> {
        if let Some((_, a)) = self.active.iter().find(|(b, _)| *b == scan.branch) {
            return Ok(*a);
        }
        let a = availability::scan_active(pool, scan.project_id, &scan.branch).await?;
        self.active.push((scan.branch.clone(), a));
        Ok(a)
    }

    /// The answer for one scan of this context's project (`None` for kinds never continued).
    pub async fn answer(
        &mut self,
        pool: &PgPool,
        scan: &ScanRow,
    ) -> AppResult<Option<ScanContinuation>> {
        if !kind_continuable(scan.kind) {
            return Ok(None);
        }
        let mut answer = ScanContinuation {
            scan_id: scan.id,
            kind: scan.kind,
            available: false,
            reason: None,
            group: None,
            retry_after_seconds: None,
            used_today: self.used,
            daily_cap: (!self.caller.admin && self.ready.is_some()).then_some(self.cap),
            continuable_until: continuable_until(scan),
        };
        let mut conn = pool.acquire().await?;
        let reason = if !self.caller.may_resolve {
            Some(ScanContinueReason::NotAllowed)
        } else if let Some(r) = static_reason(&mut conn, scan, OffsetDateTime::now_utc()).await? {
            Some(r)
        } else if self.ready != Some(true) && self.access_blocked {
            Some(ScanContinueReason::RepositoryNotAccessible)
        } else if self.ready != Some(true) {
            Some(ScanContinueReason::ProjectNotReady)
        } else if !self.caller.admin && self.used >= i64::from(self.cap) {
            answer.retry_after_seconds = Some(self.retry);
            Some(ScanContinueReason::CapReached)
        } else if let Some(b) = self.block(pool, scan).await? {
            Some(match b {
                ModelBlock::NoConnector => ScanContinueReason::NoConnector,
                ModelBlock::NoUsableModels(g) => {
                    answer.group = Some(g);
                    ScanContinueReason::NoUsableModels
                }
                // § 34.8: every model of a needed group is out for a hard refusal.
                ModelBlock::ModelsOutOfRotation(g) => {
                    answer.group = Some(g);
                    ScanContinueReason::ModelsOutOfRotation
                }
            })
        } else if self.active(pool, scan).await? {
            Some(ScanContinueReason::ScanActive)
        } else {
            None
        };
        answer.available = reason.is_none();
        answer.reason = reason;
        Ok(Some(answer))
    }
}

/// The project's newest scan for which reasons 2-8 do not apply (`scans.availability`
/// `continuable`, § 32.4), or `None`. Only finished full and quick scans of the last 14 days
/// that were not continued can qualify, so the scan is short.
pub async fn continuable_candidate(pool: &PgPool, project_id: Uuid) -> AppResult<Option<ScanRow>> {
    let now = OffsetDateTime::now_utc();
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT s.id FROM scans s WHERE s.project_id = $1 AND s.kind IN ('full', 'quick') \
           AND s.status IN ('partial', 'failed') AND s.finished_at >= $2 \
           AND NOT EXISTS (SELECT 1 FROM scans c WHERE c.continues_scan_id = s.id) \
         ORDER BY s.created_at DESC, s.id DESC LIMIT 20",
    )
    .bind(project_id)
    .bind(now - CONTINUE_WINDOW)
    .fetch_all(pool)
    .await?;
    let mut conn = pool.acquire().await?;
    for id in ids {
        let Some(scan) = scans::get(pool, id).await? else {
            continue;
        };
        if static_reason(&mut conn, &scan, now).await?.is_none() {
            return Ok(Some(scan));
        }
    }
    Ok(None)
}

/// The chain of `scan` with its totals (§ 32.8); `None` for a scan that neither continues nor
/// was continued. Findings are project-level identities: `findings_new` counts each counted
/// finding once, by the link that first saw it.
pub async fn chain(pool: &PgPool, scan: &ScanRow) -> AppResult<Option<ScanChain>> {
    let root = scan.chain_root();
    let links = scans::chain_links(pool, root).await?;
    if links.len() < 2 {
        return Ok(None);
    }
    let ids: Vec<Uuid> = links.iter().map(|l| l.id).collect();
    let (llm_calls, findings_new): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM llm_calls WHERE scan_id = ANY($1)), \
                (SELECT count(*) FROM findings WHERE first_seen_scan_id = ANY($1) AND counted)",
    )
    .bind(&ids)
    .fetch_one(pool)
    .await?;
    let now = OffsetDateTime::now_utc();
    let mut totals = ScanChainTotals {
        cost_spent_micros: 0,
        cost_incomplete: false,
        tokens_in: 0,
        tokens_out: 0,
        llm_calls,
        duration_seconds: 0,
        findings_new,
    };
    for l in &links {
        totals.cost_spent_micros += l.cost_spent_micros;
        totals.cost_incomplete |= l.cost_incomplete;
        totals.tokens_in += l.tokens_in;
        totals.tokens_out += l.tokens_out;
        if let Some(start) = l.started_at {
            let end = l.finished_at.unwrap_or(now);
            totals.duration_seconds += (end - start).whole_seconds().max(0);
        }
    }
    Ok(Some(ScanChain {
        root_scan_id: root,
        links: links
            .into_iter()
            .map(|l| ScanChainLink {
                id: l.id,
                status: l.status,
                partial_reasons: l.partial_reasons,
                created_at: l.created_at,
                finished_at: l.finished_at,
            })
            .collect(),
        totals,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_full_and_quick_scans_are_continuable() {
        assert!(kind_continuable(ScanKind::Full));
        assert!(kind_continuable(ScanKind::Quick));
        assert!(!kind_continuable(ScanKind::ToolsOnly));
        assert!(!kind_continuable(ScanKind::Reverify));
    }
}
