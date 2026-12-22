//! The targeted scan (`docs/design/stage2.md` § 36.9; ADR 0048, ADR 0050): a quick scan plus the
//! checks of the packs that apply (`app_core::packs`).
//!
//! `scan.plan` of a targeted scan ([`plan`]):
//!
//! 1. **Profile.** The model-free layer of the scanned commit is computed from the scan's own
//!    index snapshot (detection, map, statistics; no model, no clone). The stored profile version
//!    of the same commit and detector is recorded when it exists; otherwise
//!    `profile_computed = true` and the version is stored by the `profile.build` job that
//!    finalise enqueues (as after every quick scan). A failure here gives an empty signal set:
//!    no pack applies and the scan is a plain quick scan, never a failed one.
//! 2. **Packs and selection.** `packs::plan` decides the packs and the checks that are not
//!    applicable; `select_units` picks the units of each question check (`nothing_selected`).
//! 3. **Order.** `order_question_checks` with the threats of the approved threat model, else of
//!    the newest preliminary draft (§ 36.5). That model only orders; it never reaches a prompt
//!    and never marks the scan.
//! 4. **Pack rule hits.** The broker runs every pack rule with the base rules (they ship under
//!    `/etc/css/semgrep-rules/packs/`); hits of `css.pack.*` rules outside
//!    `PackPlan::active_rules` are deleted before the quick plan reads the hits. Non-targeted
//!    scans never store pack hits ([`super::analysers`]).
//! 5. **Rows.** `scan_target_plans`, `scan_packs`, `scan_checks` (snapshots of the pack text).
//! 6. **Quick part.** [`super::quick::plan`] unchanged (D23, D25): hits to candidates, the
//!    Critic, the coverage rule. Candidates built from hits of a check's rules get its
//!    `check_id`.
//! 7. **Question tasks.** One `hunt` task per question check and batch of
//!    [`packs::UNITS_PER_TASK`] units, `task_key = "pack:<check_id>:<batch>"`, the check's class,
//!    the question in [`agents::PackCheckQuestion`]. The dispatcher runs Critic work first, then
//!    hunt tasks by priority (the order of step 3); when one does not fit the budget, every
//!    queued hunt is skipped (`not_run`, `budget`).
//!
//! A continuation (ADR 0046) takes over the question batches the chain completed (task keys, kept
//! in the plan detail as `targeted.carried`), the candidates of those batches still waiting for
//! the Critic, and the earlier link's check findings; the quick part works as in a quick
//! continuation.
//!
//! `scan.finalise` computes every check's final state ([`finalise_checks`], § 36.9.3) and the
//! summary part `targeted`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use agents::{HuntInput, PackCheckQuestion};
use anyhow::Context as _;
use api_types::profile::ArchitectureMap;
use api_types::threat_models::TmThreat;
use app_core::domain::{
    CheckKind, CheckReason, CheckState, ScanPhase, TargetedThreatModel, TaskKind, TaskStatus,
};
use app_core::findings::fingerprint::unit_ref;
use app_core::packs::{self, PackPlan, PackSet, ProfileSignals, SelectionIndex, ThreatRef};
use app_core::repo::index::{self as repo_index, SnapshotGraph};
use app_core::repo::scans::{self, ScanRow};
use app_core::repo::tasks::{self, NewTask, TaskRow};
use serde_json::{Value, json};
use uuid::Uuid;

use super::ScanEnv;
use super::state::Outcome;
use super::task::{CriticTaskInput, HuntTaskInput, Origin};

/// Rule ids of pack rules (`packs/<id>/rules/*.yaml`).
pub const PACK_RULE_PREFIX: &str = "css.pack.";
/// Task keys of question tasks: `pack:<check_id>:<batch>`.
pub const TASK_PREFIX: &str = "pack:";
/// Tier of question tasks (estimate grouping only; the dispatcher orders by priority).
const PACK_TASK_TIER: i16 = 3;

/// `pack:<check_id>:<batch>`.
pub fn task_key(check_id: &str, batch: usize) -> String {
    format!("{TASK_PREFIX}{check_id}:{batch}")
}

/// The check id and batch of a question task key.
pub fn parse_task_key(key: &str) -> Option<(&str, usize)> {
    let rest = key.strip_prefix(TASK_PREFIX)?;
    let (check, batch) = rest.rsplit_once(':')?;
    packs::is_check_id(check)
        .then_some(())
        .and(batch.parse().ok().map(|b| (check, b)))
}

/// Dispatch priority of a question task (higher runs first): the check's place in the order of
/// § 36.9.4, then the batch.
fn task_priority(check_priority: i32, batch: usize) -> i32 {
    let b = i32::try_from(batch.min(999)).unwrap_or(999);
    (1_000_000 - check_priority.saturating_mul(1_000) - b).max(0)
}

/// Whether a stored analyser hit belongs to a pack rule.
pub fn is_pack_rule(rule_id: &str) -> bool {
    rule_id.starts_with(PACK_RULE_PREFIX)
}

// --- step 1: the model-free layer ---------------------------------------------------------------

struct Layer {
    signals: ProfileSignals,
    file_tech: BTreeMap<i64, BTreeSet<String>>,
    map: Option<ArchitectureMap>,
    profile_version_id: Option<Uuid>,
    profile_computed: bool,
}

/// The model-free layer of the scan's snapshot (§ 36.9.2 step 1). Never fails: an error gives
/// an empty signal set (logged).
async fn model_free_layer(
    env: &ScanEnv,
    scan: &ScanRow,
    snapshot: Uuid,
    graph: &SnapshotGraph,
) -> Layer {
    let stored: Option<Uuid> = match &scan.commit_sha {
        Some(sha) => sqlx::query_scalar(
            "SELECT id FROM project_profiles WHERE project_id = $1 AND commit_sha = $2 \
               AND detector_version = $3 ORDER BY version_no DESC LIMIT 1",
        )
        .bind(scan.project_id)
        .bind(sha)
        .bind(app_core::profile::DETECTOR_VERSION)
        .fetch_optional(&env.pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(scan_id = %scan.id, error = %e, "profile lookup failed");
            None
        }),
        None => None,
    };
    let facts: Option<app_core::profile::manifest::ManifestFacts> =
        match repo_index::manifests(&env.pool, snapshot).await {
            Ok(v) => v.and_then(|v| serde_json::from_value(v).ok()),
            Err(e) => {
                tracing::warn!(scan_id = %scan.id, error = %e, "manifest facts not read");
                None
            }
        };
    let g = graph.clone();
    let computed = tokio::task::spawn_blocking(move || {
        let rules = crate::profile::rules();
        let det = app_core::profile::detect::detect(rules, &g, facts.as_ref());
        let map = app_core::profile::map::build_map(rules, &g, &det);
        let stats = app_core::profile::stats::stats(&g, facts.is_none());
        (det, map, stats)
    })
    .await;
    match computed {
        Ok((det, map, stats)) => Layer {
            signals: ProfileSignals::from_profile(&det.technologies, &stats),
            file_tech: det.file_tech,
            map: Some(map),
            profile_version_id: stored,
            profile_computed: stored.is_none(),
        },
        Err(e) => {
            tracing::warn!(scan_id = %scan.id, error = %e, "profile layer failed; no pack applies");
            Layer {
                signals: ProfileSignals::default(),
                file_tech: BTreeMap::new(),
                map: None,
                profile_version_id: stored,
                profile_computed: false,
            }
        }
    }
}

// --- step 3: the ordering threat model ----------------------------------------------------------

/// The threats that order the questions (§ 36.5), from the one lookup the API preview uses too
/// (`repo::threat_models::ordering_threats`): the approved version's threat list when it has
/// one, else the newest preliminary list. Only the ids, CWE lists and ranks are read; the text
/// never leaves this function.
async fn ordering_threats(
    env: &ScanEnv,
    project_id: Uuid,
) -> anyhow::Result<(TargetedThreatModel, Option<Uuid>, Vec<ThreatRef>)> {
    let found = app_core::repo::threat_models::ordering_threats(&env.pool, project_id)
        .await
        .map_err(|e| anyhow::anyhow!("ordering threats: {e}"))?;
    let Some(o) = found else {
        return Ok((TargetedThreatModel::None, None, Vec::new()));
    };
    let list: Vec<TmThreat> = o.threats.into_iter().take(200).collect();
    Ok((
        o.source,
        Some(o.version_id),
        app_core::threat_prelim::threat_refs(&list),
    ))
}

// --- continuation memo --------------------------------------------------------------------------

/// What a link took over from the chain (`targeted.carried` of its plan detail).
#[derive(Debug, Default, Clone)]
struct Carried {
    /// Question task keys completed in the chain, with their unit counts.
    keys: BTreeMap<String, u64>,
    /// Candidates of carried batches the Critic refuted, per check.
    refuted: BTreeMap<String, u64>,
}

impl Carried {
    fn of(detail: &Value) -> Self {
        let c = &detail["targeted"]["carried"];
        let map = |v: &Value| -> BTreeMap<String, u64> {
            v.as_object()
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, n)| n.as_u64().map(|n| (k.clone(), n)))
                        .collect()
                })
                .unwrap_or_default()
        };
        Self {
            keys: map(&c["keys"]),
            refuted: map(&c["refuted"]),
        }
    }

    fn to_json(&self) -> Value {
        json!({"keys": self.keys, "refuted": self.refuted})
    }
}

async fn plan_detail(env: &ScanEnv, scan_id: Uuid) -> anyhow::Result<Value> {
    let mut conn = env.pool.acquire().await?;
    Ok(scans::phase(&mut conn, scan_id, ScanPhase::Plan)
        .await?
        .map(|p| p.detail)
        .unwrap_or(Value::Null))
}

/// The question batches the chain completed up to `earlier` (its own done tasks plus what it
/// took over) and the refuted candidates of those batches.
async fn carried_from(env: &ScanEnv, earlier: &ScanRow) -> anyhow::Result<Carried> {
    let mut c = Carried::of(&plan_detail(env, earlier.id).await?);
    for t in tasks::list(&env.pool, earlier.id).await? {
        if t.kind != TaskKind::Hunt || t.status != TaskStatus::Done {
            continue;
        }
        if parse_task_key(&t.task_key).is_none() {
            continue;
        }
        let units = serde_json::from_value::<HuntTaskInput>(t.input.clone())
            .map(|i| i.hunt.target_units.len() as u64)
            .unwrap_or(0);
        c.keys.insert(t.task_key.clone(), units);
    }
    let refuted: Vec<(String, i64)> = sqlx::query_as(
        "SELECT c.check_id, count(*) FROM candidates c JOIN scan_tasks t ON t.id = c.task_id \
         WHERE c.scan_id = $1 AND c.check_id IS NOT NULL AND c.status = 'rejected' \
           AND t.status = 'done' AND t.task_key LIKE 'pack:%' GROUP BY c.check_id",
    )
    .bind(earlier.id)
    .fetch_all(&env.pool)
    .await?;
    for (check, n) in refuted {
        *c.refuted.entry(check).or_default() += u64::try_from(n).unwrap_or(0);
    }
    Ok(c)
}

/// Candidates of the earlier link's completed question batches still waiting for the Critic,
/// registered again in `scan` with their check id (§ 32.5.1 step 3 for pack questions).
async fn carry_pack_candidates(
    env: &ScanEnv,
    scan: &ScanRow,
    earlier: &ScanRow,
) -> anyhow::Result<usize> {
    let rows: Vec<(Value, Value, i32, i16, String)> = sqlx::query_as(
        "SELECT c.path, t.input, t.priority, t.tier, c.check_id FROM candidates c \
         JOIN scan_tasks t ON t.scan_id = c.scan_id AND t.task_key = 'critic:' || c.fingerprint \
         JOIN scan_tasks h ON h.id = c.task_id \
         WHERE c.scan_id = $1 AND c.check_id IS NOT NULL \
           AND c.status IN ('pending', 'unverified_budget', 'unverified_time') \
           AND h.status = 'done' AND h.task_key LIKE 'pack:%' \
         ORDER BY t.priority DESC, c.fingerprint",
    )
    .bind(earlier.id)
    .fetch_all(&env.pool)
    .await?;
    let mut carried = 0;
    for (path, input, priority, tier, check) in rows {
        let Ok(input) = serde_json::from_value::<CriticTaskInput>(input) else {
            continue;
        };
        let origin = Origin {
            task_id: None,
            critic_priority: priority,
            tier,
        };
        let r = super::task::register_candidate(
            env,
            scan,
            &origin,
            input.class,
            &input.claim,
            path,
            &input.entry_points,
            input.dependency.as_deref(),
        )
        .await?;
        if let Some(cid) = registered_id(r) {
            tag_candidate(env, cid, &check).await?;
            carried += 1;
        }
    }
    Ok(carried)
}

fn registered_id(r: super::task::Registered) -> Option<Uuid> {
    match r {
        super::task::Registered::Critic(id) | super::task::Registered::Merged(id) => Some(id),
        super::task::Registered::Skipped => None,
    }
}

/// Sets the check a candidate answers (`candidates.check_id`).
pub async fn tag_candidate(
    env: &ScanEnv,
    candidate_id: Uuid,
    check_id: &str,
) -> anyhow::Result<()> {
    sqlx::query("UPDATE candidates SET check_id = $2 WHERE id = $1 AND check_id IS NULL")
        .bind(candidate_id)
        .bind(check_id)
        .execute(&env.pool)
        .await?;
    Ok(())
}

// --- live states --------------------------------------------------------------------------------

/// A question batch starts: its check goes from `pending` to `running` (§ 36.9.3).
pub async fn batch_started(env: &ScanEnv, scan_id: Uuid, check_id: &str) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE scan_checks SET state = 'running' WHERE scan_id = $1 AND check_id = $2 \
           AND state = 'pending'",
    )
    .bind(scan_id)
    .bind(check_id)
    .execute(&env.pool)
    .await?;
    Ok(())
}

/// A question batch finished: the live unit count grows (finalise writes the exact value).
pub async fn batch_done(
    env: &ScanEnv,
    scan_id: Uuid,
    check_id: &str,
    units: usize,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE scan_checks SET units_checked = LEAST(units_selected, coalesce(units_checked, 0) + $3) \
         WHERE scan_id = $1 AND check_id = $2 AND units_selected IS NOT NULL",
    )
    .bind(scan_id)
    .bind(check_id)
    .bind(i32::try_from(units).unwrap_or(i32::MAX))
    .execute(&env.pool)
    .await?;
    Ok(())
}

// --- the plan phase -----------------------------------------------------------------------------

/// Selects the units of every question check that runs (only the ids in `only` when given); a
/// check that selects nothing stops asking and, with no rule part, is `nothing_selected`.
fn select_questions(
    set: &PackSet,
    ix: &SelectionIndex<'_>,
    pack_plan: &mut PackPlan,
    selections: &mut BTreeMap<String, packs::UnitSelection>,
    only: Option<&BTreeSet<String>>,
) {
    for p in &mut pack_plan.packs {
        for c in &mut p.checks {
            if !c.run_question || only.is_some_and(|o| !o.contains(&c.check_id)) {
                continue;
            }
            let Some(q) = set
                .check(&c.check_id)
                .and_then(|(_, k)| k.question.as_ref())
            else {
                continue;
            };
            let sel = packs::select_units(&q.select, ix);
            if sel.is_empty() {
                c.run_question = false;
                if !c.run_rules {
                    c.not_applicable = Some(CheckReason::NothingSelected);
                }
            }
            selections.insert(c.check_id.clone(), sel);
        }
    }
}

/// The plan phase of a targeted scan (module docs, § 36.9.2).
pub async fn plan(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let snapshot = scan.index_snapshot_id.context("no snapshot")?;
    let set = PackSet::embedded();
    let graph = repo_index::graph(&env.pool, snapshot).await?;
    let layer = model_free_layer(env, scan, snapshot, &graph).await;
    let mut pack_plan = packs::plan(set, &layer.signals);

    // Selection (§ 36.9.2 step 2).
    let ix = SelectionIndex::new(&graph, &layer.file_tech, layer.map.as_ref());
    let mut selections: BTreeMap<String, packs::UnitSelection> = BTreeMap::new();
    select_questions(set, &ix, &mut pack_plan, &mut selections, None);
    // A check replaced by one that selected nothing runs after all (§ 36.3).
    let restored = pack_plan.restore_superseded(set, &layer.signals);
    if !restored.is_empty() {
        let only: BTreeSet<String> = restored.into_iter().collect();
        select_questions(set, &ix, &mut pack_plan, &mut selections, Some(&only));
    }

    // Order (step 3).
    let (tm_kind, tm_id, threats) = ordering_threats(env, scan.project_id).await?;
    let order = packs::order_question_checks(set, &pack_plan, &threats);

    // Pack rule hits (step 4).
    let active = pack_plan.active_rules(set);
    let dropped = drop_inactive_pack_hits(env, scan.id, &active).await?;
    let semgrep_done = semgrep_done(env, scan.id).await?;

    // Continuation memo.
    let earlier = super::continuation::earlier(env, scan).await?;
    let carried = match &earlier {
        Some(e) => carried_from(env, e).await?,
        None => Carried::default(),
    };

    // Rows (step 5).
    write_plan(
        env,
        scan,
        set,
        &pack_plan,
        &PlanRows {
            selections: &selections,
            order: &order,
            tm_kind,
            tm_id,
            profile_version_id: layer.profile_version_id,
            profile_computed: layer.profile_computed,
            semgrep_done,
            carried: &carried,
        },
        earlier.as_ref(),
    )
    .await?;

    // Quick part (step 6).
    let quick = super::quick::plan(env, scan).await?;
    let Outcome::Done(mut detail) = quick else {
        return Ok(quick);
    };
    let tagged = tag_rule_candidates(env, scan.id, set, &pack_plan).await?;

    // Question tasks (step 7).
    let refs: HashMap<i64, String> = {
        let files: HashMap<i64, &str> = graph
            .files
            .iter()
            .map(|f| (f.id, f.path.as_str()))
            .collect();
        graph
            .units
            .iter()
            .map(|u| {
                let p = files.get(&u.file_id).copied().unwrap_or("");
                (u.id, unit_ref(p, &u.qualified_name))
            })
            .collect()
    };
    let entry_units: BTreeSet<i64> = graph.entry_points.iter().map(|e| e.unit_id).collect();
    let mut new_tasks = Vec::new();
    let mut carried_batches = 0usize;
    for o in &order {
        let Some((_, check)) = set.check(&o.check_id) else {
            continue;
        };
        let (Some(q), Some(sel)) = (check.question.as_ref(), selections.get(&o.check_id)) else {
            continue;
        };
        for (b, batch) in sel.batches().enumerate() {
            let key = task_key(&o.check_id, b);
            if carried.keys.contains_key(&key) {
                carried_batches += 1;
                continue;
            }
            let target_units: Vec<String> =
                batch.iter().filter_map(|u| refs.get(u).cloned()).collect();
            let entry_points: Vec<String> = batch
                .iter()
                .filter(|u| entry_units.contains(u))
                .filter_map(|u| refs.get(u).cloned())
                .collect();
            let input = HuntTaskInput {
                hunt: HuntInput {
                    class: check.class,
                    entry_point: None,
                    flow: None,
                    target_units,
                    context_units: Vec::new(),
                    analyser_hit_ids: Vec::new(),
                    profile_hints: None,
                    pack_check: Some(PackCheckQuestion {
                        check_id: check.id.clone(),
                        title: check.title.en.clone(),
                        cwe: check.cwe.clone(),
                        question: q.text.clone(),
                        finding: q.evidence.finding.clone(),
                        not_finding: q.evidence.not_finding.clone(),
                    }),
                },
                entry_points,
            };
            new_tasks.push(NewTask {
                kind: TaskKind::Hunt,
                task_key: key,
                agent_class: Some(check.class),
                priority: task_priority(o.priority, b),
                tier: PACK_TASK_TIER,
                input: serde_json::to_value(&input)?,
            });
        }
    }
    {
        let mut conn = env.pool.acquire().await?;
        tasks::insert_many(&mut conn, scan.id, &new_tasks).await?;
    }
    let carried_candidates = match &earlier {
        Some(e) => carry_pack_candidates(env, scan, e).await?,
        None => 0,
    };

    // The estimate over every planned task (the quick plan wrote one without the questions).
    let planned: Vec<NewTask> = tasks::list(&env.pool, scan.id)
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
        .collect();
    let mut estimate = super::plan::estimate(env, scan, &planned, None).await?;
    estimate["candidates"] = detail["critic_tasks"].clone();
    estimate["question_tasks"] = json!(new_tasks.len());
    {
        let mut conn = env.pool.acquire().await?;
        scans::set_estimate(&mut conn, scan.id, &estimate).await?;
    }

    let rule_parts: Vec<&str> = pack_plan
        .packs
        .iter()
        .flat_map(|p| p.checks.iter())
        .filter(|c| c.run_rules)
        .map(|c| c.check_id.as_str())
        .collect();
    let checks: usize = pack_plan.packs.iter().map(|p| p.checks.len()).sum();
    detail["targeted"] = json!({
        "packs": pack_plan.packs.iter().map(|p| p.pack_id.as_str()).collect::<Vec<_>>(),
        "checks": checks,
        "question_checks": order.len(),
        "question_tasks": new_tasks.len(),
        "rule_parts": rule_parts,
        "pack_hits_dropped": dropped,
        "rule_candidates_tagged": tagged,
        "profile_version_id": layer.profile_version_id,
        "profile_computed": layer.profile_computed,
        "threat_model": tm_kind.as_str(),
        "not_covered": pack_plan.not_covered.len(),
        "carried": carried.to_json(),
    });
    if let Some(c) = detail.get_mut("continuation") {
        c["question_batches_done_before"] = json!(carried_batches);
        c["pack_candidates_carried"] = json!(carried_candidates);
    }
    Ok(Outcome::done(detail))
}

/// Deletes the pack rule hits whose check does not run in this scan (§ 36.9.2 step 4).
async fn drop_inactive_pack_hits(
    env: &ScanEnv,
    scan_id: Uuid,
    active: &BTreeSet<String>,
) -> anyhow::Result<u64> {
    let active: Vec<&str> = active.iter().map(String::as_str).collect();
    Ok(sqlx::query(
        "DELETE FROM analyser_hits WHERE scan_id = $1 AND starts_with(rule_id, 'css.pack.') \
           AND NOT (rule_id = ANY($2))",
    )
    .bind(scan_id)
    .bind(&active)
    .execute(&env.pool)
    .await?
    .rows_affected())
}

async fn semgrep_done(env: &ScanEnv, scan_id: Uuid) -> anyhow::Result<bool> {
    Ok(super::quick::done_tools(env, scan_id)
        .await?
        .contains(app_core::domain::AnalyserTool::Semgrep.as_str()))
}

struct PlanRows<'a> {
    selections: &'a BTreeMap<String, packs::UnitSelection>,
    order: &'a [packs::CheckOrder],
    tm_kind: TargetedThreatModel,
    tm_id: Option<Uuid>,
    profile_version_id: Option<Uuid>,
    profile_computed: bool,
    semgrep_done: bool,
    carried: &'a Carried,
}

fn clamp_i32(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// Writes `scan_target_plans`, `scan_packs` and `scan_checks` in one transaction (a re-run of
/// the phase replaces them; no task has run yet). A continuation copies the earlier link's
/// check findings.
async fn write_plan(
    env: &ScanEnv,
    scan: &ScanRow,
    set: &PackSet,
    plan: &PackPlan,
    r: &PlanRows<'_>,
    earlier: Option<&ScanRow>,
) -> anyhow::Result<()> {
    let hit_counts: HashMap<String, i64> = sqlx::query_as::<_, (String, i64)>(
        "SELECT rule_id, count(*) FROM analyser_hits WHERE scan_id = $1 AND tool = 'semgrep' \
         GROUP BY rule_id",
    )
    .bind(scan.id)
    .fetch_all(&env.pool)
    .await?
    .into_iter()
    .collect();
    let orders: HashMap<&str, &packs::CheckOrder> =
        r.order.iter().map(|o| (o.check_id.as_str(), o)).collect();
    let mut conn = env.pool.acquire().await?;
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    sqlx::query("DELETE FROM scan_target_plans WHERE scan_id = $1")
        .bind(scan.id)
        .execute(&mut *tx)
        .await?;
    let tm_id = if r.tm_kind == TargetedThreatModel::None {
        None
    } else {
        r.tm_id
    };
    sqlx::query(
        "INSERT INTO scan_target_plans (scan_id, profile_version_id, profile_computed, \
           threat_model, threat_model_version_id, packs_digest, not_covered) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(scan.id)
    .bind(r.profile_version_id)
    .bind(r.profile_computed)
    .bind(r.tm_kind.as_str())
    .bind(tm_id)
    .bind(&plan.packs_digest)
    .bind(serde_json::to_value(
        plan.not_covered.iter().take(200).collect::<Vec<_>>(),
    )?)
    .execute(&mut *tx)
    .await?;
    for p in &plan.packs {
        let Some(pack) = set.pack(&p.pack_id) else {
            continue;
        };
        sqlx::query(
            "INSERT INTO scan_packs (scan_id, pack_id, pack_version, position, title, because) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(scan.id)
        .bind(&p.pack_id)
        .bind(i32::try_from(p.version).unwrap_or(i32::MAX))
        .bind(i16::try_from(p.position).unwrap_or(i16::MAX))
        .bind(serde_json::to_value(&pack.title)?)
        .bind(serde_json::to_value(
            p.because.iter().take(20).collect::<Vec<_>>(),
        )?)
        .execute(&mut *tx)
        .await?;
        for c in &p.checks {
            let Some((_, check)) = set.check(&c.check_id) else {
                continue;
            };
            let has_q = check.kind != CheckKind::Rule;
            let has_r = check.kind != CheckKind::Question;
            let sel = r.selections.get(&c.check_id);
            let (units_selected, units_checked, over_cap) = if has_q {
                match sel {
                    Some(s) => {
                        let done_before: u64 = r
                            .carried
                            .keys
                            .iter()
                            .filter(|(k, _)| {
                                parse_task_key(k).is_some_and(|(id, _)| id == c.check_id)
                            })
                            .map(|(_, n)| *n)
                            .sum();
                        let n = s.units.len();
                        (
                            Some(clamp_i32(n)),
                            Some(clamp_i32((done_before as usize).min(n))),
                            i32::try_from(s.over_cap).unwrap_or(i32::MAX),
                        )
                    }
                    None => (None, None, 0),
                }
            } else {
                (None, None, 0)
            };
            let rule_hits: Option<i32> = (has_r && c.run_rules && r.semgrep_done).then(|| {
                let n: i64 = check
                    .rules
                    .iter()
                    .map(|id| hit_counts.get(id).copied().unwrap_or(0))
                    .sum();
                i32::try_from(n).unwrap_or(i32::MAX)
            });
            let (state, reason) = match c.not_applicable {
                Some(reason) => (CheckState::NotApplicable, Some(reason)),
                // The semgrep part already ran: the check waits for the Critic.
                None if c.run_rules && r.semgrep_done => (CheckState::Running, None),
                None => (CheckState::Pending, None),
            };
            let o = orders.get(c.check_id.as_str());
            sqlx::query(
                "INSERT INTO scan_checks (scan_id, pack_id, check_id, position, kind, title, cwe, \
                   agent_class, severity_hint, rule_ids, state, reason, superseded_by, \
                   units_selected, units_checked, units_over_cap, rule_hits, refuted, \
                   threat_ids, priority) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
                   $17, $18, $19, $20)",
            )
            .bind(scan.id)
            .bind(&p.pack_id)
            .bind(&c.check_id)
            .bind(i16::try_from(c.position).unwrap_or(i16::MAX))
            .bind(check.kind.as_str())
            .bind(serde_json::to_value(&check.title)?)
            .bind(&check.cwe)
            .bind(check.class.as_str())
            .bind(check.severity_hint.as_str())
            .bind(if has_r {
                check.rules.clone()
            } else {
                Vec::new()
            })
            .bind(state.as_str())
            .bind(reason.map(|x| x.as_str()))
            .bind(c.superseded_by.as_deref())
            .bind(units_selected)
            .bind(units_checked)
            .bind(over_cap)
            .bind(rule_hits)
            .bind(
                i32::try_from(r.carried.refuted.get(&c.check_id).copied().unwrap_or(0))
                    .unwrap_or(i32::MAX),
            )
            .bind(
                o.map(|o| o.threat_ids.iter().take(50).cloned().collect::<Vec<_>>())
                    .unwrap_or_default(),
            )
            .bind(o.map_or(0, |o| o.priority))
            .execute(&mut *tx)
            .await?;
        }
    }
    // A continuation takes over the check findings of the link before (the links are
    // cumulative); rows of checks that no longer apply are left out.
    if let Some(e) = earlier {
        sqlx::query(
            "INSERT INTO scan_check_findings (scan_id, check_id, finding_id) \
             SELECT $1, f.check_id, f.finding_id FROM scan_check_findings f \
             JOIN scan_checks c ON c.scan_id = $1 AND c.check_id = f.check_id \
             WHERE f.scan_id = $2 AND c.state <> 'not_applicable' ON CONFLICT DO NOTHING",
        )
        .bind(scan.id)
        .bind(e.id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Candidates built from hits of a check's rules get its id (first check in pack and manifest
/// order wins). Returns how many were tagged.
async fn tag_rule_candidates(
    env: &ScanEnv,
    scan_id: Uuid,
    set: &PackSet,
    plan: &PackPlan,
) -> anyhow::Result<u64> {
    let mut n = 0;
    for p in &plan.packs {
        for c in p.checks.iter().filter(|c| c.run_rules) {
            let Some((_, check)) = set.check(&c.check_id) else {
                continue;
            };
            n += sqlx::query(
                "UPDATE candidates c SET check_id = $2 WHERE c.scan_id = $1 AND c.check_id IS NULL \
                   AND EXISTS (SELECT 1 FROM analyser_hits h WHERE h.scan_id = $1 \
                     AND h.id = ANY(c.analyser_hit_ids) AND h.tool = 'semgrep' \
                     AND h.rule_id = ANY($3))",
            )
            .bind(scan_id)
            .bind(&c.check_id)
            .bind(&check.rules)
            .execute(&env.pool)
            .await?
            .rows_affected();
        }
    }
    Ok(n)
}

// --- finalise -----------------------------------------------------------------------------------

/// `scan_checks` columns finalise reads: id, kind, state, units selected, rule ids, rule hits.
type CheckDbRow = (
    String,
    String,
    String,
    Option<i32>,
    Vec<String>,
    Option<i32>,
);

/// One stored check as finalise reads it.
#[derive(Debug, Clone)]
struct CheckRow {
    check_id: String,
    kind: CheckKind,
    state: CheckState,
    units_selected: Option<i32>,
    rule_ids: Vec<String>,
    rule_hits: Option<i32>,
}

/// Inputs of one check's final state (pure, unit-tested).
#[derive(Debug, Clone, Default)]
pub struct CheckEvidence {
    /// The rule part was planned to run (`run_rules`).
    pub rules_planned: bool,
    /// Semgrep completed in this scan.
    pub semgrep_done: bool,
    /// Statuses (and error notes) of the check's question batches in this link, batch order.
    pub batches: Vec<(TaskStatus, Option<String>)>,
    /// Batches completed earlier in the chain.
    pub carried_batches: usize,
    /// Linked findings that are not refuted (this link and taken over).
    pub findings: usize,
    /// Candidates of the check the Critic has not judged, with their Critic task's status.
    pub critic_open: Vec<Option<TaskStatus>>,
    /// The check's rules hit, but no candidate carries those hits, so the Critic never judged
    /// them (the quick scan's candidate limit).
    pub unverified_hits: bool,
    pub cancelled: bool,
}

/// The final `(state, reason, incomplete)` of a check that was applicable (§ 36.9.3).
pub fn final_state(e: &CheckEvidence) -> (CheckState, Option<CheckReason>, bool) {
    let rule_failed = e.rules_planned && !e.semgrep_done;
    let batch_cause = e
        .batches
        .iter()
        .find(|(s, _)| *s != TaskStatus::Done)
        .map(|(s, note)| task_cause(*s, note.as_deref(), e.cancelled));
    let critic_cause = e
        .critic_open
        .first()
        .map(|s| critic_cause(*s, e.cancelled))
        .or(e.unverified_hits.then_some(CheckReason::Budget));
    let cause = if rule_failed {
        Some(CheckReason::AnalyserFailed)
    } else {
        batch_cause.or(critic_cause)
    };
    match (e.findings > 0, cause) {
        (true, c) => (CheckState::Finding, None, c.is_some()),
        (false, None) => (CheckState::Passed, None, false),
        (false, Some(c)) => (CheckState::NotRun, Some(c), false),
    }
}

fn task_cause(s: TaskStatus, note: Option<&str>, cancelled: bool) -> CheckReason {
    match s {
        TaskStatus::SkippedBudget => CheckReason::Budget,
        TaskStatus::SkippedTime => CheckReason::Time,
        TaskStatus::Cancelled => CheckReason::Cancelled,
        TaskStatus::Failed
            if matches!(
                note,
                Some(super::task::LLM_UNREACHABLE_NOTE | super::task::LLM_REFUSED_NOTE)
            ) =>
        {
            CheckReason::ModelsOutOfRotation
        }
        TaskStatus::Failed => CheckReason::TaskFailed,
        _ if cancelled => CheckReason::Cancelled,
        _ => CheckReason::TaskFailed,
    }
}

fn critic_cause(s: Option<TaskStatus>, cancelled: bool) -> CheckReason {
    match s {
        Some(TaskStatus::SkippedTime) => CheckReason::Time,
        Some(TaskStatus::Cancelled) => CheckReason::Cancelled,
        Some(TaskStatus::Failed) => CheckReason::TaskFailed,
        _ if cancelled => CheckReason::Cancelled,
        _ => CheckReason::Budget,
    }
}

/// Computes and stores every check's final state, links the findings, and returns the summary
/// part `targeted` (`Value::Null` when the plan never wrote one, e.g. a scan cancelled before
/// its plan phase).
pub async fn finalise_checks(
    env: &ScanEnv,
    scan: &ScanRow,
    all_tasks: &[TaskRow],
) -> anyhow::Result<Value> {
    let planned: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM scan_target_plans WHERE scan_id = $1)")
            .bind(scan.id)
            .fetch_one(&env.pool)
            .await?;
    if !planned {
        return Ok(Value::Null);
    }
    let cancelled = scan.cancel_requested_at.is_some();
    let detail = plan_detail(env, scan.id).await?;
    let carried = Carried::of(&detail);
    let rule_parts: BTreeSet<String> = detail["targeted"]["rule_parts"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let semgrep_done = semgrep_done(env, scan.id).await?;
    let rows: Vec<CheckDbRow> = sqlx::query_as(
        "SELECT check_id, kind, state, units_selected, rule_ids, rule_hits FROM scan_checks \
             WHERE scan_id = $1 ORDER BY pack_id, position",
    )
    .bind(scan.id)
    .fetch_all(&env.pool)
    .await?;
    let rows: Vec<CheckRow> = rows
        .into_iter()
        .filter_map(
            |(check_id, kind, state, units_selected, rule_ids, rule_hits)| {
                Some(CheckRow {
                    check_id,
                    kind: CheckKind::parse(&kind)?,
                    state: CheckState::parse(&state)?,
                    units_selected,
                    rule_ids,
                    rule_hits,
                })
            },
        )
        .collect();

    // Question batches of this link, by check, in batch order.
    let mut batches: HashMap<&str, Vec<(usize, &TaskRow)>> = HashMap::new();
    for t in all_tasks.iter().filter(|t| t.kind == TaskKind::Hunt) {
        if let Some((check, b)) = parse_task_key(&t.task_key) {
            batches.entry(check).or_default().push((b, t));
        }
    }
    for v in batches.values_mut() {
        v.sort_by_key(|(b, _)| *b);
    }
    let by_key: HashMap<&str, &TaskRow> =
        all_tasks.iter().map(|t| (t.task_key.as_str(), t)).collect();

    let mut totals: BTreeMap<&'static str, i64> = [
        ("passed", 0),
        ("finding", 0),
        ("not_applicable", 0),
        ("not_run", 0),
        ("pending", 0),
    ]
    .into_iter()
    .collect();
    let mut conn = env.pool.acquire().await?;
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    for row in &rows {
        if row.state == CheckState::NotApplicable {
            *totals.entry("not_applicable").or_default() += 1;
            continue;
        }
        // The check's candidates: those tagged with it, and those built from a hit of one of
        // its rules (a hit group carries one check id, and a base rule may belong to checks of
        // two packs, so the tag alone would let the other check pass). A candidate merged into
        // another candidate of this scan (same fingerprint: the same flaw at the same place)
        // has no verdict or finding of its own and takes those of the one it was merged into.
        let mine: Vec<(String, Option<Uuid>, String)> = sqlx::query_as(
            "SELECT coalesce(d.status, c.status), coalesce(c.finding_id, d.finding_id), \
                    c.fingerprint \
             FROM candidates c \
             LEFT JOIN LATERAL (SELECT o.status, o.finding_id FROM candidates o \
                                 WHERE o.scan_id = c.scan_id AND o.fingerprint = c.fingerprint \
                                   AND o.status <> 'merged' \
                                 ORDER BY o.created_at, o.id LIMIT 1) d \
               ON c.status = 'merged' AND c.finding_id IS NULL \
             WHERE c.scan_id = $1 AND (c.check_id = $2 OR (cardinality($3::text[]) > 0 \
               AND EXISTS (SELECT 1 FROM analyser_hits h WHERE h.scan_id = $1 \
                 AND h.id = ANY(c.analyser_hit_ids) AND h.tool = 'semgrep' \
                 AND h.rule_id = ANY($3::text[]))))",
        )
        .bind(scan.id)
        .bind(&row.check_id)
        .bind(&row.rule_ids)
        .fetch_all(&mut *tx)
        .await?;
        // Hits of the check's rules that no candidate carries (over the quick scan's candidate
        // limit, or a place that could not be resolved) were never verified.
        let unverified_hits = row.rule_hits.unwrap_or(0) > 0 && mine.is_empty();
        let mut new_findings: BTreeSet<Uuid> = BTreeSet::new();
        let mut refuted_now = 0i32;
        let mut critic_open = Vec::new();
        let mut cost: i64 = 0;
        for (status, finding, fp) in &mine {
            match status.as_str() {
                "verified" | "merged" => {
                    if let Some(f) = finding {
                        new_findings.insert(*f);
                    }
                }
                "rejected" => refuted_now += 1,
                _ => critic_open.push(
                    by_key
                        .get(format!("critic:{fp}").as_str())
                        .map(|t| t.status),
                ),
            }
            if let Some(t) = by_key.get(format!("critic:{fp}").as_str()) {
                cost = cost.saturating_add(t.cost_micros);
            }
        }
        for f in &new_findings {
            sqlx::query(
                "INSERT INTO scan_check_findings (scan_id, check_id, finding_id) \
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            )
            .bind(scan.id)
            .bind(&row.check_id)
            .bind(f)
            .execute(&mut *tx)
            .await?;
        }
        // Linked findings that are not refuted: neither closed as fixed nor decided false
        // positive (a refuted candidate is never linked).
        let findings: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM scan_check_findings l JOIN findings f ON f.id = l.finding_id \
             WHERE l.scan_id = $1 AND l.check_id = $2 \
               AND f.state NOT IN ('fixed', 'false_positive')",
        )
        .bind(scan.id)
        .bind(&row.check_id)
        .fetch_one(&mut *tx)
        .await?;
        let own_batches = batches.get(row.check_id.as_str());
        let carried_units: u64 = carried
            .keys
            .iter()
            .filter(|(k, _)| parse_task_key(k).is_some_and(|(id, _)| id == row.check_id))
            .map(|(_, n)| *n)
            .sum();
        let carried_batches = carried
            .keys
            .keys()
            .filter(|k| parse_task_key(k).is_some_and(|(id, _)| id == row.check_id))
            .count();
        let mut units_done = carried_units;
        let mut ev_batches = Vec::new();
        for (_, t) in own_batches.into_iter().flatten() {
            cost = cost.saturating_add(t.cost_micros);
            let status =
                if cancelled && matches!(t.status, TaskStatus::Queued | TaskStatus::Running) {
                    TaskStatus::Cancelled
                } else {
                    t.status
                };
            if status == TaskStatus::Done {
                units_done += serde_json::from_value::<HuntTaskInput>(t.input.clone())
                    .map(|i| i.hunt.target_units.len() as u64)
                    .unwrap_or(0);
            }
            ev_batches.push((status, t.error.clone()));
        }
        let ev = CheckEvidence {
            rules_planned: rule_parts.contains(&row.check_id),
            semgrep_done,
            batches: ev_batches,
            carried_batches,
            findings: usize::try_from(findings).unwrap_or(0),
            critic_open,
            unverified_hits,
            cancelled,
        };
        let (state, reason, incomplete) = final_state(&ev);
        *totals.entry(totals_key(state)).or_default() += 1;
        let units_checked = match (row.kind, row.units_selected) {
            (CheckKind::Rule, _) | (_, None) => None,
            (_, Some(sel)) => Some(i32::try_from(units_done).unwrap_or(i32::MAX).min(sel)),
        };
        sqlx::query(
            "UPDATE scan_checks SET state = $3, reason = $4, incomplete = $5, units_checked = $6, \
               refuted = refuted + $7, cost_micros = $8 WHERE scan_id = $1 AND check_id = $2",
        )
        .bind(scan.id)
        .bind(&row.check_id)
        .bind(state.as_str())
        .bind(reason.map(|r| r.as_str()))
        .bind(incomplete)
        .bind(units_checked)
        .bind(refuted_now)
        .bind(cost.max(0))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    let packs: Vec<String> = detail["targeted"]["packs"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let not_covered: i64 = sqlx::query_scalar(
        "SELECT jsonb_array_length(not_covered)::bigint FROM scan_target_plans WHERE scan_id = $1",
    )
    .bind(scan.id)
    .fetch_one(&env.pool)
    .await?;
    let statement = statement(rows.len(), packs.len(), &totals);
    Ok(json!({
        "packs": packs,
        "checks": rows.len(),
        "totals": totals,
        "not_covered": not_covered,
        "threat_model": detail["targeted"]["threat_model"].clone(),
        "statement": statement,
    }))
}

/// The totals key of a state (`CheckTotals`).
fn totals_key(s: CheckState) -> &'static str {
    match s {
        CheckState::Passed => "passed",
        CheckState::Finding => "finding",
        CheckState::NotApplicable => "not_applicable",
        CheckState::NotRun => "not_run",
        CheckState::Pending | CheckState::Running => "pending",
    }
}

/// The English sentence of the summary (the UI may show it as is, like `quick.statement`).
pub fn statement(checks: usize, packs: usize, totals: &BTreeMap<&'static str, i64>) -> String {
    let n = |k: &str| totals.get(k).copied().unwrap_or(0);
    if packs == 0 {
        return "Targeted scan: no check pack fits this project, so only the quick scan ran."
            .to_owned();
    }
    let mut s = format!(
        "Targeted scan: the quick scan plus {checks} check(s) from {packs} pack(s). Passed: {}, \
         with findings: {}, not applicable: {}, not run: {}.",
        n("passed"),
        n("finding"),
        n("not_applicable"),
        n("not_run"),
    );
    s.push_str(
        " A passed check means only that nothing was found; it does not prove the code is safe.",
    );
    if n("not_run") > 0 {
        s.push_str(" Checks that did not run can be finished by continuing the scan.");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_keys_round_trip() {
        let k = task_key("express.send-file-path", 3);
        assert_eq!(k, "pack:express.send-file-path:3");
        assert_eq!(parse_task_key(&k), Some(("express.send-file-path", 3)));
        assert_eq!(parse_task_key("hunt:injection:x"), None);
        assert_eq!(parse_task_key("pack:bad id:1"), None);
        assert_eq!(parse_task_key("pack:express.x:y"), None);
    }

    #[test]
    fn earlier_checks_and_batches_run_first() {
        assert!(task_priority(0, 0) > task_priority(0, 1));
        assert!(task_priority(0, 999) > task_priority(1, 0));
        assert!(task_priority(5_000, 0) >= 0);
    }

    fn ev() -> CheckEvidence {
        CheckEvidence {
            semgrep_done: true,
            ..CheckEvidence::default()
        }
    }

    #[test]
    fn states_follow_what_ran() {
        // Everything ran, nothing found: passed.
        let mut e = ev();
        e.rules_planned = true;
        e.batches = vec![(TaskStatus::Done, None), (TaskStatus::Done, None)];
        assert_eq!(final_state(&e), (CheckState::Passed, None, false));
        // A finding with a batch skipped for budget: finding, incomplete.
        e.findings = 1;
        e.batches[1] = (TaskStatus::SkippedBudget, None);
        assert_eq!(final_state(&e), (CheckState::Finding, None, true));
        // No finding and a skipped batch: not run with the first cause.
        e.findings = 0;
        e.batches = vec![
            (TaskStatus::Done, None),
            (TaskStatus::SkippedTime, None),
            (TaskStatus::SkippedBudget, None),
        ];
        assert_eq!(
            final_state(&e),
            (CheckState::NotRun, Some(CheckReason::Time), false)
        );
        // Models out of rotation.
        e.batches = vec![(
            TaskStatus::Failed,
            Some(super::super::task::LLM_UNREACHABLE_NOTE.into()),
        )];
        assert_eq!(final_state(&e).1, Some(CheckReason::ModelsOutOfRotation));
        e.batches = vec![(TaskStatus::Failed, Some("tool error".into()))];
        assert_eq!(final_state(&e).1, Some(CheckReason::TaskFailed));
        // Semgrep failed: the rule part did not run.
        let mut r = CheckEvidence {
            rules_planned: true,
            ..CheckEvidence::default()
        };
        assert_eq!(
            final_state(&r),
            (CheckState::NotRun, Some(CheckReason::AnalyserFailed), false)
        );
        r.findings = 2;
        assert_eq!(final_state(&r), (CheckState::Finding, None, true));
        // A candidate the Critic never judged keeps the check from passing.
        let mut c = ev();
        c.critic_open = vec![Some(TaskStatus::SkippedBudget)];
        assert_eq!(
            final_state(&c),
            (CheckState::NotRun, Some(CheckReason::Budget), false)
        );
        // Cancelled while queued.
        let mut q = ev();
        q.cancelled = true;
        q.batches = vec![(TaskStatus::Cancelled, None)];
        assert_eq!(final_state(&q).1, Some(CheckReason::Cancelled));
        // Rule hits no candidate carries were never judged: not run, never passed.
        let mut u = ev();
        u.rules_planned = true;
        u.unverified_hits = true;
        assert_eq!(
            final_state(&u),
            (CheckState::NotRun, Some(CheckReason::Budget), false)
        );
        // Batches done in an earlier link count as done.
        let mut k = ev();
        k.carried_batches = 2;
        assert_eq!(final_state(&k), (CheckState::Passed, None, false));
    }

    #[test]
    fn the_statement_says_what_a_pass_means() {
        let totals: BTreeMap<&'static str, i64> = [
            ("passed", 3),
            ("finding", 1),
            ("not_applicable", 2),
            ("not_run", 1),
        ]
        .into();
        let s = statement(7, 1, &totals);
        assert!(s.contains("7 check(s) from 1 pack(s)"), "{s}");
        assert!(s.contains("does not prove"), "{s}");
        assert!(s.contains("continuing"), "{s}");
        assert!(statement(0, 0, &BTreeMap::new()).contains("no check pack fits"));
    }
}
