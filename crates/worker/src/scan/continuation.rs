//! The worker half of continuing an unfinished scan (`docs/design/stage2.md` § 32.5, ADR 0046
//! D19-D21): a continuation runs on the earlier link's commit (pinned in [`super::source`]),
//! prepares the sandbox and the index again (no model cost), and takes over the finished work of
//! the **link before** only. Every link copies what it took over, so the last link holds the
//! chain's state.
//!
//! - Full: Mapping is skipped (the approved threat model now, else the earlier link's; its app
//!   map is copied); with the same index snapshot the plan is taken over without any Planner or
//!   first-pass call ([`plan_full`]); with a changed snapshot the ordinary plan is built and the
//!   done coverage carried over ([`adjust_fresh_plan`]). Candidates waiting for the Critic are
//!   registered again from their stored claim ([`carry_candidates`]).
//! - Quick: the analysers run again; identities the chain already judged do not count toward
//!   the candidate cap ([`judged_in_chain`]); verdicts are reused only through the verdict cache.
//! - Re-found items are matched by stable identities: units by `unit_ref`, analyser hits by
//!   `(tool, hit_fingerprint)`, candidates and findings by the finding fingerprint, tasks by
//!   `task_key`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::Context as _;
use app_core::domain::{AgentClass, TaskKind, TaskStatus, class_bit};
use app_core::repo::analysers as hits_repo;
use app_core::repo::coverage::{self, CoverageRow};
use app_core::repo::scans::{self, ScanRow};
use app_core::repo::tasks::{self, NewTask};
use app_core::repo::threat_models;
use serde_json::{Value, json};
use uuid::Uuid;

use super::ScanEnv;
use super::state::Outcome;
use super::task::{CriticTaskInput, HuntTaskInput, Origin, Registered};

/// The scan a continuation continues (`None` for an ordinary scan).
pub async fn earlier(env: &ScanEnv, scan: &ScanRow) -> anyhow::Result<Option<ScanRow>> {
    match scan.continues_scan_id {
        Some(id) => Ok(Some(
            scans::get(&env.pool, id)
                .await?
                .context("the scan being continued disappeared")?,
        )),
        None => Ok(None),
    }
}

/// The ids of every link of `scan`'s chain up to `scan` (just `[scan.id]` for an ordinary scan).
pub async fn chain_ids(env: &ScanEnv, scan: &ScanRow) -> anyhow::Result<Vec<Uuid>> {
    if scan.chain_root_id.is_none() {
        return Ok(vec![scan.id]);
    }
    Ok(sqlx::query_scalar(
        "SELECT id FROM scans WHERE (id = $1 OR chain_root_id = $1) AND created_at <= $2 \
         ORDER BY created_at",
    )
    .bind(scan.chain_root())
    .bind(scan.created_at)
    .fetch_all(&env.pool)
    .await?)
}

/// `scan.mapping` of a full continuation: no Mapping call and no new proposal (§ 32.5). The
/// threat model is the project's approved version now, else the earlier link's (with its
/// unapproved marker); the earlier app map and profile are copied.
pub async fn mapping(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let earlier = earlier(env, scan).await?.context("not a continuation")?;
    let approved = threat_models::approved(&env.pool, scan.project_id).await?;
    let (version, unapproved, source) = match &approved {
        Some(v) => (Some(v.id), false, "approved"),
        None if earlier.threat_model_version_id.is_some() => (
            earlier.threat_model_version_id,
            earlier.threat_model_unapproved,
            "earlier",
        ),
        None => (None, false, "none"),
    };
    let app_map = super::mapping::app_map(env, earlier.id).await?;
    let mut conn = env.pool.acquire().await?;
    scans::set_threat_model(&mut conn, scan.id, version, unapproved).await?;
    if let Some(profile) = earlier.config_snapshot.get("profile_id") {
        scans::merge_config_snapshot(&mut conn, scan.id, &json!({ "profile_id": profile })).await?;
    }
    Ok(Outcome::Skipped(json!({
        "reason": "continuation",
        "continues_scan_id": earlier.id,
        "threat_model": source,
        "app_map": app_map,
    })))
}

/// Analyser hit ids of the earlier link mapped to this scan's hits by `(tool, hit_fingerprint)`
/// (the analysers ran again on the same commit, so the ids changed).
pub struct HitRemap {
    map: HashMap<i64, i64>,
    pub remapped: usize,
    pub dropped: usize,
}

impl HitRemap {
    pub async fn load(env: &ScanEnv, earlier: Uuid, scan: Uuid) -> anyhow::Result<Self> {
        let now: HashMap<(String, String), i64> = hits_repo::all_hits(&env.pool, scan)
            .await?
            .into_iter()
            .map(|h| {
                (
                    (h.hit.tool.as_str().to_owned(), h.hit.hit_fingerprint),
                    h.id,
                )
            })
            .rev()
            .collect();
        let map = hits_repo::all_hits(&env.pool, earlier)
            .await?
            .into_iter()
            .filter_map(|h| {
                now.get(&(h.hit.tool.as_str().to_owned(), h.hit.hit_fingerprint))
                    .map(|id| (h.id, *id))
            })
            .collect();
        Ok(Self {
            map,
            remapped: 0,
            dropped: 0,
        })
    }

    /// The ids of this scan for `ids` of the earlier link; an id without a match is dropped.
    pub fn apply(&mut self, ids: &[i64]) -> Vec<i64> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            match self.map.get(id) {
                Some(n) => {
                    self.remapped += 1;
                    out.push(*n);
                }
                None => self.dropped += 1,
            }
        }
        out
    }
}

/// Every candidate of the earlier link still waiting for the Critic (`pending`,
/// `unverified_budget`, `unverified_time`) registered again in `scan` from its stored masked
/// claim, at its earlier priority (§ 32.5.1 step 3): it becomes a candidate of this scan with
/// its own Critic task, or merges into a finding that exists meanwhile. Verified, rejected and
/// merged candidates are not carried (their findings exist; a rejection is in the verdict
/// cache). Returns the number carried.
pub async fn carry_candidates(
    env: &ScanEnv,
    scan: &ScanRow,
    earlier: &ScanRow,
    remap: &mut HitRemap,
) -> anyhow::Result<usize> {
    let rows: Vec<(Value, Value, i32, i16)> = sqlx::query_as(
        "SELECT c.path, t.input, t.priority, t.tier FROM candidates c \
         JOIN scan_tasks t ON t.scan_id = c.scan_id AND t.task_key = 'critic:' || c.fingerprint \
         WHERE c.scan_id = $1 AND c.status IN ('pending', 'unverified_budget', 'unverified_time') \
         ORDER BY t.priority DESC, c.fingerprint",
    )
    .bind(earlier.id)
    .fetch_all(&env.pool)
    .await?;
    let mut carried = 0usize;
    for (path, input, priority, tier) in rows {
        let Ok(mut input) = serde_json::from_value::<CriticTaskInput>(input) else {
            continue;
        };
        input.claim.analyser_hit_ids = remap.apply(&input.claim.analyser_hit_ids);
        let origin = Origin {
            task_id: None,
            critic_priority: priority,
            tier,
        };
        match super::task::register_candidate(
            env,
            scan,
            &origin,
            input.class,
            &input.claim,
            path,
            &input.entry_points,
            input.dependency.as_deref(),
        )
        .await?
        {
            Registered::Critic(_) | Registered::Merged(_) => carried += 1,
            Registered::Skipped => {}
        }
    }
    Ok(carried)
}

/// `scan.plan` of a full continuation whose index snapshot is the earlier link's (§ 32.5.1): the
/// plan is taken over, not re-made, so no model money is spent before hunting. `None` when the
/// snapshot changed (indexer upgrade): the ordinary planner then runs and
/// [`adjust_fresh_plan`] carries the done coverage over.
pub async fn plan_full(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Option<Outcome>> {
    let earlier = earlier(env, scan).await?.context("not a continuation")?;
    let snapshot = scan.index_snapshot_id.context("no snapshot")?;
    if earlier.index_snapshot_id != Some(snapshot) {
        return Ok(None);
    }
    let mut remap = HitRemap::load(env, earlier.id, scan.id).await?;
    // 1. Coverage: cumulative, reasons cleared (this link decides its own gaps).
    let mut cov = coverage::rows(&env.pool, earlier.id).await?;
    for r in &mut cov {
        r.reason = None;
    }
    // 2. Hunt tasks that did not complete, queued again with the same key and input.
    let earlier_tasks = tasks::list(&env.pool, earlier.id).await?;
    let hunts: Vec<&tasks::TaskRow> = earlier_tasks
        .iter()
        .filter(|t| t.kind == TaskKind::Hunt)
        .collect();
    let done_before = hunts
        .iter()
        .filter(|t| t.status == TaskStatus::Done)
        .count();
    let mut new_tasks = Vec::new();
    for t in hunts.iter().filter(|t| t.status != TaskStatus::Done) {
        let mut input: HuntTaskInput =
            serde_json::from_value(t.input.clone()).context("invalid hunt task input")?;
        input.hunt.analyser_hit_ids = remap.apply(&input.hunt.analyser_hit_ids);
        new_tasks.push(NewTask {
            kind: TaskKind::Hunt,
            task_key: t.task_key.clone(),
            agent_class: t.agent_class,
            priority: t.priority,
            tier: t.tier,
            input: serde_json::to_value(&input)?,
        });
    }
    let hunt_tasks_copied = new_tasks.len();
    // 4. Existing findings exactly as in an ordinary full scan (verdict cache only).
    let rescans = super::plan::rescan_existing(env, scan, snapshot, None).await?;
    new_tasks.extend(rescans.tasks);
    {
        let mut conn = env.pool.acquire().await?;
        let mut tx = sqlx::Connection::begin(&mut *conn).await?;
        coverage::insert_plan(&mut tx, scan.id, &cov).await?;
        tasks::insert_many(&mut tx, scan.id, &new_tasks).await?;
        tx.commit().await?;
    }
    // 3. Candidates waiting for the Critic (after the copy, so a re-run of the phase keeps
    // them: `critic:<fingerprint>` keys and the one-candidate-per-fingerprint rule).
    let carried = carry_candidates(env, scan, &earlier, &mut remap).await?;
    // 6. The estimate over what remains.
    let units_open = cov
        .iter()
        .filter(|r| r.classes_done != r.classes_planned)
        .count();
    let units_complete = cov.len() - units_open;
    let remaining = remaining_tasks(env, scan.id).await?;
    let estimate = super::plan::estimate(env, scan, &remaining, Some(units_open)).await?;
    {
        let mut conn = env.pool.acquire().await?;
        scans::set_estimate(&mut conn, scan.id, &estimate).await?;
    }
    let library_mode = plan_detail(env, earlier.id)
        .await?
        .get("library_mode")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(Some(Outcome::done(json!({
        "continuation": {
            "continues_scan_id": earlier.id,
            "chain_root_id": scan.chain_root(),
            "snapshot_reused": true,
            "units": cov.len(),
            "units_complete": units_complete,
            "hunt_tasks_copied": hunt_tasks_copied,
            "hunt_tasks_done_before": done_before,
            "candidates_carried": carried,
            "hit_ids_remapped": remap.remapped,
            "hit_ids_dropped": remap.dropped,
        },
        "units": cov.len(),
        "tasks": new_tasks.len() + carried,
        "reused_verdicts": rescans.reused,
        "changed_since_decision": rescans.marked,
        "library_mode": library_mode,
    }))))
}

/// The done coverage of the earlier link carried into a freshly built plan (the snapshot
/// changed, § 32.5.1): every `(unit_ref, class)` bit done before is done in the new rows, and a
/// hunt task is dropped when the earlier link completed its key or every primary target is done
/// for its class. Returns the plan detail part `continuation` (without the carried candidates,
/// which the caller adds after the insert).
pub async fn adjust_fresh_plan(
    env: &ScanEnv,
    scan: &ScanRow,
    cov: &mut [CoverageRow],
    new_tasks: &mut Vec<NewTask>,
) -> anyhow::Result<Value> {
    let earlier = earlier(env, scan).await?.context("not a continuation")?;
    let done_before: HashMap<String, i16> = coverage::rows(&env.pool, earlier.id)
        .await?
        .into_iter()
        .map(|r| (r.unit_ref, r.classes_done))
        .collect();
    for r in cov.iter_mut() {
        if let Some(d) = done_before.get(&r.unit_ref) {
            r.classes_done |= d & r.classes_planned;
        }
    }
    let done_now: HashMap<&str, i16> = cov
        .iter()
        .map(|r| (r.unit_ref.as_str(), r.classes_done))
        .collect();
    let done_keys: HashSet<String> = tasks::list(&env.pool, earlier.id)
        .await?
        .into_iter()
        .filter(|t| t.kind == TaskKind::Hunt && t.status == TaskStatus::Done)
        .map(|t| t.task_key)
        .collect();
    let before = new_tasks.len();
    new_tasks.retain(|t| {
        if t.kind != TaskKind::Hunt {
            return true;
        }
        if done_keys.contains(&t.task_key) {
            return false;
        }
        let (Some(class), Ok(input)) = (
            t.agent_class,
            serde_json::from_value::<HuntTaskInput>(t.input.clone()),
        ) else {
            return true;
        };
        !all_done(&input.hunt.target_units, class, &done_now)
    });
    let units_complete = cov
        .iter()
        .filter(|r| r.classes_done == r.classes_planned)
        .count();
    Ok(json!({
        "continues_scan_id": earlier.id,
        "chain_root_id": scan.chain_root(),
        "snapshot_reused": false,
        "units": cov.len(),
        "units_complete": units_complete,
        "hunt_tasks_dropped": before - new_tasks.len(),
        "hunt_tasks_copied": 0,
    }))
}

/// Whether every one of `targets` (at least one) is done for `class`.
fn all_done(targets: &[String], class: AgentClass, done: &HashMap<&str, i16>) -> bool {
    !targets.is_empty()
        && targets.iter().all(|u| {
            done.get(u.as_str())
                .is_some_and(|d| d & class_bit(class) != 0)
        })
}

/// The tasks of a scan as estimate input (queued or not yet started work).
async fn remaining_tasks(env: &ScanEnv, scan_id: Uuid) -> anyhow::Result<Vec<NewTask>> {
    Ok(tasks::list(&env.pool, scan_id)
        .await?
        .into_iter()
        .filter(|t| t.status == TaskStatus::Queued)
        .map(|t| NewTask {
            kind: t.kind,
            task_key: t.task_key,
            agent_class: t.agent_class,
            priority: t.priority,
            tier: t.tier,
            input: Value::Null,
        })
        .collect())
}

async fn plan_detail(env: &ScanEnv, scan_id: Uuid) -> anyhow::Result<Value> {
    let mut conn = env.pool.acquire().await?;
    Ok(
        scans::phase(&mut conn, scan_id, app_core::domain::ScanPhase::Plan)
            .await?
            .map(|p| p.detail)
            .unwrap_or(Value::Null),
    )
}

/// Finding fingerprints the link before has judged (a candidate `verified`, `rejected` or
/// `merged`): a quick continuation registers them again without counting them toward the cap
/// of 500 candidates (§ 32.5.2). The links are cumulative, so the link before is enough.
pub async fn judged_in_chain(env: &ScanEnv, scan: &ScanRow) -> anyhow::Result<HashSet<String>> {
    let Some(earlier) = scan.continues_scan_id else {
        return Ok(HashSet::new());
    };
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT fingerprint FROM candidates WHERE scan_id = $1 \
           AND status IN ('verified', 'rejected', 'merged')",
    )
    .bind(earlier)
    .fetch_all(&env.pool)
    .await?
    .into_iter()
    .collect())
}

/// `summary.continuation` of a continuation (§ 32.9), from its plan detail; `None` for an
/// ordinary scan.
pub async fn summary(env: &ScanEnv, scan: &ScanRow) -> anyhow::Result<Option<Value>> {
    let Some(earlier) = scan.continues_scan_id else {
        return Ok(None);
    };
    let plan = plan_detail(env, scan.id).await?;
    let c = plan.get("continuation").cloned().unwrap_or(Value::Null);
    let n = |k: &str| c.get(k).and_then(Value::as_u64).unwrap_or(0);
    // A targeted continuation's quick part works as a quick continuation (§ 36.9).
    Ok(Some(
        if matches!(
            scan.kind,
            app_core::domain::ScanKind::Quick | app_core::domain::ScanKind::Targeted
        ) {
            json!({
                "continues_scan_id": earlier,
                "chain_root_id": scan.chain_root(),
                "identities_judged_before": n("identities_judged_before"),
                "identities_new": n("identities_new"),
            })
        } else {
            json!({
                "continues_scan_id": earlier,
                "chain_root_id": scan.chain_root(),
                "units_taken_over_complete": n("units_complete"),
                "hunt_tasks_copied": n("hunt_tasks_copied"),
                "candidates_carried": n("candidates_carried"),
                "snapshot_reused": c.get("snapshot_reused").and_then(Value::as_bool).unwrap_or(false),
            })
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_task_is_done_only_when_every_target_is_done_for_its_class() {
        let done: HashMap<&str, i16> = [
            ("a#x", class_bit(AgentClass::Injection)),
            ("b#y", class_bit(AgentClass::Authz)),
        ]
        .into();
        assert!(all_done(&["a#x".into()], AgentClass::Injection, &done));
        assert!(!all_done(
            &["a#x".into(), "b#y".into()],
            AgentClass::Injection,
            &done
        ));
        assert!(!all_done(&["c#z".into()], AgentClass::Injection, &done));
        assert!(!all_done(&[], AgentClass::Injection, &done));
    }
}
