//! `scan.plan` (§ 9): tiers and scores per unit, the Planner's business-logic flows, the first
//! pass (§ 10.2), clusters and tasks, coverage rows, the estimate, and the rescan rules of § 14.4
//! for existing findings (tier 0).
//!
//! Everything is deterministic except the two tolerant LLM steps (Planner, first pass): when
//! they fail, nothing is dropped, the plan is only ordered less well. Every unit of the snapshot
//! is a primary target of at least one task ("nothing permanently excluded", § 6.6).
//!
//! A full continuation (§ 32.5.1) takes the earlier link's plan over
//! ([`super::continuation::plan_full`]); only when the index snapshot changed is the ordinary
//! plan built here, with the earlier link's done coverage carried over.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use agents::{BusinessFlow, FirstPassInput, HuntInput, PlannerInput};
use app_core::domain::{
    AgentClass, AnalyserTool, EdgeKind, FileTier, FindingOutcome, FindingState, MarkerKind,
    TaskKind, class_bit,
};
use app_core::findings::fingerprint::unit_ref;
use app_core::findings::verdict::{self, RescanAction};
use app_core::repo::analysers as hits_repo;
use app_core::repo::coverage::{self, CoverageRow};
use app_core::repo::findings as frepo;
use app_core::repo::index as repo_index;
use app_core::repo::scans::{self, ScanRow};
use app_core::repo::tasks::{self, NewTask};
use app_core::repo::verdict_cache::{self, VerdictKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::ScanEnv;
use super::state::Outcome;
use super::task::{FindingTaskInput, HuntTaskInput};

/// Most primary targets of one cluster task.
const CLUSTER_MAX: usize = 25;
/// Units per first-pass call, and the most calls.
const FIRST_PASS_BATCH: usize = 40;
const FIRST_PASS_MAX_CALLS: usize = 5;
/// Classes hunted per code cluster (dependencies, configuration and business logic have their
/// own task shapes, § 9.3).
const CLUSTER_CLASSES: [AgentClass; 3] = [
    AgentClass::Injection,
    AgentClass::Authz,
    AgentClass::SecretsCrypto,
];

fn short_hash(s: &str) -> String {
    hex::encode(&Sha256::digest(s.as_bytes())[..8])
}

/// Priority value of a task in tier `tier` with `score` (higher runs first).
pub fn priority(tier: i16, score: i32) -> i32 {
    (6 - i32::from(tier.clamp(0, 6))) * 1_000_000 + score.clamp(0, 999_999)
}

/// Whether `path` matches an admin-deprioritised pattern (`dir/` prefix or `*` glob).
pub fn deprioritised(path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| glob_match(p.trim(), path))
}

fn glob_match(pattern: &str, path: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if !pattern.contains('*') {
        let p = pattern.trim_end_matches('/');
        return path == p || path.starts_with(&format!("{p}/"));
    }
    // Simple `*` (any run of characters) matcher.
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = path;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            let Some(r) = rest.strip_prefix(part) else {
                return false;
            };
            rest = r;
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

/// Per-unit planning facts.
#[derive(Debug, Clone, Default)]
struct UnitPlan {
    tier: i16,
    score: i32,
    relevant: BTreeSet<AgentClass>,
}

/// A cluster: key, primary targets, context units, entry point.
type Cluster = (String, Vec<i64>, Vec<i64>, Option<String>);

/// A planned hunt task before insertion.
struct Planned {
    class: AgentClass,
    key: String,
    tier: i16,
    score: i32,
    input: HuntTaskInput,
}

/// The profile version a full scan recorded (`config_snapshot.profile_id`, § 31.9).
fn profile_id_of(scan: &ScanRow) -> Option<uuid::Uuid> {
    scan.config_snapshot
        .get("profile_id")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<uuid::Uuid>().ok())
}

/// What the hunt hints are chosen from (§ 33.11): the technologies, map node ids and focus
/// areas of one profile version.
struct HintSource {
    profile_id: uuid::Uuid,
    technologies: Vec<api_types::profile::Technology>,
    areas: Vec<api_types::profile::FocusArea>,
    node_ids: BTreeSet<String>,
}

impl HintSource {
    /// `None` when the version is gone (pruned, § 33.9) or holds nothing usable.
    async fn load(env: &Arc<ScanEnv>, profile_id: uuid::Uuid) -> anyhow::Result<Option<Self>> {
        use api_types::profile::{ArchitectureMap, ProfileModelLayer};
        let Some(p) = app_core::repo::profiles::by_id(&env.pool, profile_id).await? else {
            return Ok(None);
        };
        let technologies = serde_json::from_value(p.technologies).unwrap_or_default();
        let map: Option<ArchitectureMap> = serde_json::from_value(p.architecture_map).ok();
        let layer: Option<ProfileModelLayer> =
            p.model_layer.and_then(|l| serde_json::from_value(l).ok());
        Ok(Some(Self {
            profile_id,
            technologies,
            areas: layer.map(|l| l.focus_areas).unwrap_or_default(),
            node_ids: map
                .map(|m| m.nodes.into_iter().map(|n| n.id).collect())
                .unwrap_or_default(),
        }))
    }
}

pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    match scan.kind {
        app_core::domain::ScanKind::Quick => return super::quick::plan(env, scan).await,
        app_core::domain::ScanKind::ToolsOnly => return super::tools_only::plan(env, scan).await,
        app_core::domain::ScanKind::Targeted => return super::targeted::plan(env, scan).await,
        _ => {}
    }
    if scan.continues_scan_id.is_some()
        && let Some(done) = super::continuation::plan_full(env, scan).await?
    {
        return Ok(done);
    }
    let cfg = scan.config();
    let snapshot = scan
        .index_snapshot_id
        .ok_or_else(|| anyhow::anyhow!("no snapshot"))?;
    let g = repo_index::graph(&env.pool, snapshot).await?;
    let files: HashMap<i64, &repo_index::CodeFileRow> = g.files.iter().map(|f| (f.id, f)).collect();
    let refs: HashMap<i64, String> = g
        .units
        .iter()
        .map(|u| {
            let p = files.get(&u.file_id).map(|f| f.path.as_str()).unwrap_or("");
            (u.id, unit_ref(p, &u.qualified_name))
        })
        .collect();
    let hits = hits_repo::all_hits(&env.pool, scan.id).await?;
    let carry: HashSet<String> = if cfg.carry_over_first {
        coverage::previous_gaps(&env.pool, scan.project_id)
            .await?
            .into_iter()
            .collect()
    } else {
        HashSet::new()
    };

    // --- facts per unit ---
    let mut sink_units: HashSet<i64> = HashSet::new();
    let mut crypto_units: HashSet<i64> = HashSet::new();
    for s in &g.sinks {
        sink_units.insert(s.unit_id);
        if s.sink_kind.contains("crypto") {
            crypto_units.insert(s.unit_id);
        }
    }
    let injection: HashSet<i64> = g
        .markers
        .iter()
        .filter(|m| m.kind == MarkerKind::Injection)
        .filter_map(|m| m.unit_id)
        .collect();
    // Hits per unit: by file and line range.
    let mut units_by_file: HashMap<i64, Vec<&repo_index::CodeUnitRow>> = HashMap::new();
    for u in &g.units {
        units_by_file.entry(u.file_id).or_default().push(u);
    }
    let path_to_file: HashMap<&str, i64> =
        g.files.iter().map(|f| (f.path.as_str(), f.id)).collect();
    let mut hit_tools: HashMap<i64, BTreeSet<AnalyserTool>> = HashMap::new();
    let mut hit_ids: HashMap<i64, Vec<i64>> = HashMap::new();
    for h in &hits {
        let Some(fid) = path_to_file.get(h.hit.file_path.as_str()) else {
            continue;
        };
        let line = h.hit.start_line.unwrap_or(1);
        let unit = units_by_file.get(fid).and_then(|us| {
            us.iter()
                .filter(|u| {
                    u.start_line.unwrap_or(1) <= line && u.end_line.unwrap_or(i32::MAX) >= line
                })
                .min_by_key(|u| u.end_line.unwrap_or(i32::MAX) - u.start_line.unwrap_or(1))
        });
        if let Some(u) = unit {
            hit_tools.entry(u.id).or_default().insert(h.hit.tool);
            hit_ids.entry(u.id).or_default().push(h.id);
        }
    }
    let mut entry_units: BTreeSet<i64> = g.entry_points.iter().map(|e| e.unit_id).collect();
    let library_mode = entry_units.is_empty();
    if library_mode {
        // § 8.2: a full-tier project without entry points treats every exported unit as one.
        for u in &g.units {
            if u.exported
                && files
                    .get(&u.file_id)
                    .is_some_and(|f| f.tier == FileTier::Full)
            {
                entry_units.insert(u.id);
            }
        }
    }
    let mut plan: BTreeMap<i64, UnitPlan> = BTreeMap::new();
    for u in &g.units {
        let f = files.get(&u.file_id);
        let flags = f.map(|f| f.flags.clone()).unwrap_or_default();
        let path = f.map(|f| f.path.as_str()).unwrap_or("");
        let r = &refs[&u.id];
        let reachable = entry_units.contains(&u.id) || u.entry_distance.is_some();
        let has_hit = hit_tools.contains_key(&u.id);
        let has_sink = sink_units.contains(&u.id);
        let inj = injection.contains(&u.id);
        let carried = carry.contains(r);
        let low = flags
            .iter()
            .any(|x| matches!(x.as_str(), "test" | "vendored" | "generated"))
            || deprioritised(path, &cfg.deprioritised_paths);
        let tier = if low {
            5
        } else if (reachable && (has_hit || has_sink || inj)) || carried {
            1
        } else if reachable || flags.iter().any(|x| x == "config") {
            2
        } else if has_hit || has_sink {
            3
        } else {
            4
        };
        let mut score = 0;
        if has_hit {
            score += 40;
            if hit_tools[&u.id].len() >= 2 {
                score += 20;
            }
        }
        if has_sink {
            score += 30;
        }
        if carried {
            score += 20;
        }
        if inj {
            score += 10;
        }
        if let Some(d) = u.entry_distance {
            score += 10 * (3 - d.min(3));
        }
        plan.insert(
            u.id,
            UnitPlan {
                tier,
                score,
                relevant: BTreeSet::new(),
            },
        );
    }

    // --- Planner (tolerant) ---
    let flows: Vec<BusinessFlow> = planner(env, scan, &g, &refs).await?;

    // --- first pass (tolerant) ---
    let mut ranked: Vec<(i64, &UnitPlan)> = plan.iter().map(|(k, v)| (*k, v)).collect();
    ranked.sort_by(|a, b| {
        (a.1.tier, -a.1.score, &refs[&a.0]).cmp(&(b.1.tier, -b.1.score, &refs[&b.0]))
    });
    let fp_units: Vec<String> = ranked
        .iter()
        .filter(|(_, p)| p.tier <= 2)
        .take(FIRST_PASS_BATCH * FIRST_PASS_MAX_CALLS)
        .map(|(id, _)| refs[id].clone())
        .collect();
    let relevance = first_pass(env, scan, &fp_units).await?;
    let by_ref: HashMap<&str, i64> = refs.iter().map(|(k, v)| (v.as_str(), *k)).collect();
    for (r, classes) in &relevance {
        if let Some(id) = by_ref.get(r.as_str())
            && let Some(p) = plan.get_mut(id)
        {
            if !classes.is_empty() {
                p.score += 25;
            }
            p.relevant.extend(classes.iter().copied());
        }
    }

    // --- clusters ---
    let mut adj: HashMap<i64, Vec<i64>> = HashMap::new();
    for e in &g.edges {
        if matches!(
            e.kind,
            EdgeKind::Call | EdgeKind::Dispatch | EdgeKind::NameOnly
        ) {
            adj.entry(e.caller_id).or_default().push(e.callee_id);
        }
    }
    for v in adj.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    let ep_of: HashMap<i64, String> = entry_units
        .iter()
        .map(|id| (*id, refs[id].clone()))
        .collect();
    let mut assigned: HashSet<i64> = HashSet::new();
    let mut clusters: Vec<Cluster> = Vec::new();
    for ep in &entry_units {
        let mut seen: BTreeSet<i64> = BTreeSet::new();
        let mut q = VecDeque::from([(*ep, 0u8)]);
        let mut ctx = Vec::new();
        while let Some((u, d)) = q.pop_front() {
            if !seen.insert(u) {
                continue;
            }
            if d < 2 {
                for n in adj.get(&u).into_iter().flatten() {
                    q.push_back((*n, d + 1));
                }
            }
        }
        let mut targets: Vec<i64> = Vec::new();
        for u in seen {
            if assigned.insert(u) {
                targets.push(u);
            } else {
                ctx.push(u);
            }
        }
        if targets.is_empty() {
            continue;
        }
        for (i, chunk) in targets.chunks(CLUSTER_MAX).enumerate() {
            clusters.push((
                format!("ep:{}:{i}", short_hash(&refs[ep])),
                chunk.to_vec(),
                ctx.iter().copied().take(CLUSTER_MAX).collect(),
                ep_of.get(ep).cloned(),
            ));
        }
    }
    // Everything else by file (unreachable code, text units).
    let mut rest: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    for u in &g.units {
        if !assigned.contains(&u.id) {
            rest.entry(u.file_id).or_default().push(u.id);
        }
    }
    for (fid, units) in rest {
        let path = files.get(&fid).map(|f| f.path.as_str()).unwrap_or("");
        for (i, chunk) in units.chunks(CLUSTER_MAX).enumerate() {
            clusters.push((
                format!("file:{}:{i}", short_hash(path)),
                chunk.to_vec(),
                Vec::new(),
                None,
            ));
        }
    }

    // --- profile focus areas (§ 31.9): one tier up for their classes, never down ---
    let focus = match profile_id_of(scan) {
        Some(id) => crate::profile::FocusIndex::load(&env.pool, id)
            .await
            .unwrap_or_default(),
        None => crate::profile::FocusIndex::default(),
    };
    // § 33.11: the hints of the same profile version, stored in each hunt's task input.
    let hint_source = match profile_id_of(scan) {
        Some(id) => HintSource::load(env, id).await.unwrap_or(None),
        None => None,
    };
    let needs_dirs = !focus.is_empty() || hint_source.as_ref().is_some_and(|h| !h.areas.is_empty());
    let unit_dir: HashMap<i64, String> = if !needs_dirs {
        HashMap::new()
    } else {
        g.units
            .iter()
            .filter_map(|u| {
                let f = files.get(&u.file_id)?;
                app_core::profile::map::module_of(f.tier, &f.flags, &f.path).map(|d| (u.id, d))
            })
            .collect()
    };

    // --- tasks ---
    let mut planned: Vec<Planned> = Vec::new();
    for (key, targets, ctx, ep) in &clusters {
        let tier = targets.iter().map(|u| plan[u].tier).min().unwrap_or(4);
        let score = targets.iter().map(|u| plan[u].score).max().unwrap_or(0);
        let relevant: BTreeSet<AgentClass> = targets
            .iter()
            .flat_map(|u| plan[u].relevant.iter().copied())
            .collect();
        let has_crypto = targets.iter().any(|u| crypto_units.contains(u));
        let hit_list: Vec<i64> = targets
            .iter()
            .flat_map(|u| hit_ids.get(u).cloned().unwrap_or_default())
            .take(50)
            .collect();
        for class in CLUSTER_CLASSES {
            let is_relevant = if relevance.is_empty() {
                // Without a first pass: injection and authz everywhere, secrets/crypto where a
                // crypto sink is (nothing dropped, only reordered).
                class != AgentClass::SecretsCrypto || has_crypto
            } else {
                relevant.contains(&class)
            };
            let mut t = if is_relevant { tier } else { 5 };
            if t > 1
                && targets
                    .iter()
                    .any(|u| unit_dir.get(u).is_some_and(|d| focus.raises(class, d)))
            {
                t -= 1;
            }
            planned.push(Planned {
                class,
                key: format!("hunt:{}:{key}", class.as_str()),
                tier: t,
                score,
                input: HuntTaskInput {
                    hunt: HuntInput {
                        class,
                        entry_point: ep.clone(),
                        flow: None,
                        target_units: targets.iter().map(|u| refs[u].clone()).collect(),
                        context_units: ctx.iter().map(|u| refs[u].clone()).collect(),
                        analyser_hit_ids: hit_list.clone(),
                        profile_hints: None,
                        pack_check: None,
                    },
                    entry_points: ep.iter().cloned().collect(),
                },
            });
        }
    }
    // Dependencies: one task per vulnerable package (trivy and osv-scanner hits together).
    let mut packages: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    for h in hits.iter().filter(|h| {
        h.hit.tool == AnalyserTool::OsvScanner
            || (h.hit.tool == AnalyserTool::Trivy && h.hit.package.is_some())
    }) {
        let p = h
            .hit
            .package
            .clone()
            .unwrap_or_else(|| h.hit.rule_id.clone());
        packages.entry(p).or_default().push(h.id);
    }
    for (p, ids) in packages {
        planned.push(Planned {
            class: AgentClass::Dependencies,
            key: format!("hunt:dependencies:{}", short_hash(&p)),
            tier: 1,
            score: 40,
            input: HuntTaskInput {
                hunt: HuntInput {
                    class: AgentClass::Dependencies,
                    entry_point: None,
                    flow: None,
                    target_units: Vec::new(),
                    context_units: Vec::new(),
                    analyser_hit_ids: ids.into_iter().take(50).collect(),
                    profile_hints: None,
                    pack_check: None,
                },
                entry_points: Vec::new(),
            },
        });
    }
    // Configuration: one task per config file group.
    let mut groups: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for f in g
        .files
        .iter()
        .filter(|f| f.flags.iter().any(|x| x == "config"))
    {
        let name = f.path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
        let group = if name.starts_with("dockerfile") {
            "docker"
        } else if name.contains("compose") || f.path.contains("k8s") || f.path.contains("kube") {
            "orchestration"
        } else if f.path.starts_with(".github/") || f.path.contains("ci") {
            "ci"
        } else {
            "framework"
        };
        for u in units_by_file.get(&f.id).into_iter().flatten() {
            groups.entry(group).or_default().push(refs[&u.id].clone());
        }
    }
    for (grp, units) in groups {
        for (i, chunk) in units.chunks(CLUSTER_MAX).enumerate() {
            planned.push(Planned {
                class: AgentClass::Configuration,
                key: format!("hunt:configuration:{grp}:{i}"),
                tier: 2,
                score: 10,
                input: HuntTaskInput {
                    hunt: HuntInput {
                        class: AgentClass::Configuration,
                        entry_point: None,
                        flow: None,
                        target_units: chunk.to_vec(),
                        context_units: Vec::new(),
                        analyser_hit_ids: Vec::new(),
                        profile_hints: None,
                        pack_check: None,
                    },
                    entry_points: Vec::new(),
                },
            });
        }
    }
    // Secrets: one task per file with gitleaks hits.
    let mut secret_files: BTreeMap<&str, Vec<i64>> = BTreeMap::new();
    for h in hits.iter().filter(|h| h.hit.tool == AnalyserTool::Gitleaks) {
        secret_files
            .entry(h.hit.file_path.as_str())
            .or_default()
            .push(h.id);
    }
    for (path, ids) in secret_files {
        let targets: Vec<String> = path_to_file
            .get(path)
            .and_then(|fid| units_by_file.get(fid))
            .into_iter()
            .flatten()
            .map(|u| refs[&u.id].clone())
            .take(CLUSTER_MAX)
            .collect();
        planned.push(Planned {
            class: AgentClass::SecretsCrypto,
            key: format!("hunt:secrets:{}", short_hash(path)),
            tier: 1,
            score: 40,
            input: HuntTaskInput {
                hunt: HuntInput {
                    class: AgentClass::SecretsCrypto,
                    entry_point: None,
                    flow: None,
                    target_units: targets,
                    context_units: Vec::new(),
                    analyser_hit_ids: ids.into_iter().take(50).collect(),
                    profile_hints: None,
                    pack_check: None,
                },
                entry_points: Vec::new(),
            },
        });
    }
    // Business logic: one task per Planner flow.
    for f in &flows {
        let targets: Vec<String> = f
            .unit_refs
            .iter()
            .filter(|r| by_ref.contains_key(r.as_str()))
            .take(CLUSTER_MAX)
            .cloned()
            .collect();
        if targets.is_empty() {
            continue;
        }
        planned.push(Planned {
            class: AgentClass::BusinessLogic,
            key: format!("hunt:business_logic:{}", short_hash(&f.name)),
            tier: 1,
            score: 30,
            input: HuntTaskInput {
                hunt: HuntInput {
                    class: AgentClass::BusinessLogic,
                    entry_point: None,
                    flow: Some(f.clone()),
                    target_units: targets,
                    context_units: Vec::new(),
                    analyser_hit_ids: Vec::new(),
                    profile_hints: None,
                    pack_check: None,
                },
                entry_points: Vec::new(),
            },
        });
    }

    // --- profile hints (§ 33.11): chosen once here, so retries and replicas see the same ---
    if let Some(src) = &hint_source {
        let ids: BTreeSet<&str> = src.node_ids.iter().map(String::as_str).collect();
        let node_of: HashMap<i64, String> = unit_dir
            .iter()
            .filter_map(|(u, d)| Some((*u, app_core::profile::map::node_for_dir(&ids, d)?)))
            .collect();
        for p in planned.iter_mut() {
            let target_nodes: BTreeSet<String> = p
                .input
                .hunt
                .target_units
                .iter()
                .filter_map(|r| by_ref.get(r.as_str()))
                .filter_map(|u| node_of.get(u).cloned())
                .collect();
            p.input.hunt.profile_hints = agents::hints::select(
                src.profile_id,
                p.class,
                &src.technologies,
                &src.areas,
                &target_nodes,
            );
        }
    }

    // --- coverage ---
    let mut planned_bits: HashMap<&str, i16> = HashMap::new();
    for p in &planned {
        for r in &p.input.hunt.target_units {
            *planned_bits.entry(r.as_str()).or_default() |= class_bit(p.class);
        }
    }
    let mut cov: Vec<CoverageRow> = g
        .units
        .iter()
        .map(|u| {
            let r = &refs[&u.id];
            let p = &plan[&u.id];
            CoverageRow {
                unit_ref: r.clone(),
                file_path: files
                    .get(&u.file_id)
                    .map(|f| f.path.clone())
                    .unwrap_or_default(),
                tier: p.tier,
                priority: priority(p.tier, p.score),
                classes_planned: planned_bits.get(r.as_str()).copied().unwrap_or(0),
                classes_done: 0,
                reason: None,
            }
        })
        .collect();

    // --- existing findings (tier 0, § 14.4) ---
    let rescans = rescan_existing(env, scan, snapshot, None).await?;

    let mut new_tasks: Vec<NewTask> = planned
        .iter()
        .map(|p| {
            Ok(NewTask {
                kind: TaskKind::Hunt,
                task_key: p.key.clone(),
                agent_class: Some(p.class),
                priority: priority(p.tier, p.score),
                tier: p.tier,
                input: serde_json::to_value(&p.input)?,
            })
        })
        .chain(rescans.tasks.into_iter().map(Ok))
        .collect::<anyhow::Result<_>>()?;
    // A continuation whose snapshot changed (§ 32.5.1): what the earlier link did stays done.
    let mut continuation = if scan.continues_scan_id.is_some() {
        Some(super::continuation::adjust_fresh_plan(env, scan, &mut cov, &mut new_tasks).await?)
    } else {
        None
    };
    let units_open = cov
        .iter()
        .filter(|r| r.classes_done != r.classes_planned)
        .count();
    let estimate = estimate(env, scan, &new_tasks, Some(units_open)).await?;
    let mut conn = env.pool.acquire().await?;
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    coverage::insert_plan(&mut tx, scan.id, &cov).await?;
    tasks::insert_many(&mut tx, scan.id, &new_tasks).await?;
    scans::set_estimate(&mut tx, scan.id, &estimate).await?;
    tx.commit().await?;
    drop(conn);
    if let (Some(c), Some(earlier)) = (
        continuation.as_mut(),
        super::continuation::earlier(env, scan).await?,
    ) {
        let mut remap = super::continuation::HitRemap::load(env, earlier.id, scan.id).await?;
        c["candidates_carried"] =
            json!(super::continuation::carry_candidates(env, scan, &earlier, &mut remap).await?);
        c["hit_ids_remapped"] = json!(remap.remapped);
        c["hit_ids_dropped"] = json!(remap.dropped);
    }
    let mut detail = json!({
        "units": g.units.len(),
        "tasks": new_tasks.len(),
        "flows": flows.len(),
        "first_pass_units": relevance.len(),
        "library_mode": library_mode,
        "reused_verdicts": rescans.reused,
        "changed_since_decision": rescans.marked,
    });
    if let Some(c) = continuation {
        detail["continuation"] = c;
    }
    Ok(Outcome::done(detail))
}

async fn planner(
    env: &Arc<ScanEnv>,
    scan: &ScanRow,
    g: &repo_index::SnapshotGraph,
    refs: &HashMap<i64, String>,
) -> anyhow::Result<Vec<BusinessFlow>> {
    let task =
        match super::task::start_inline(env, scan.id, TaskKind::Planner, "planner", json!({}))
            .await?
        {
            Ok(t) => t,
            Err(done) => {
                return Ok(done
                    .result
                    .and_then(|r| serde_json::from_value(r["flows"].clone()).ok())
                    .unwrap_or_default());
            }
        };
    let eps: Vec<Value> = g
        .entry_points
        .iter()
        .take(500)
        .map(|e| {
            json!({
                "unit_ref": refs.get(&e.unit_id),
                "kind": e.kind.as_str(),
                "method": e.http_method,
                "route": e.route,
            })
        })
        .collect();
    let input = PlannerInput {
        app_map: super::mapping::app_map(env, scan.id).await?,
        units_summary: json!({"entry_points": eps, "units": g.units.len()}),
    };
    let call = super::task::agent_call(env, scan, task.id).await?;
    match call.agents.planner(&call.cx, &call.llm, input).await {
        Ok(out) => {
            let flows: Vec<BusinessFlow> = out.flows.into_iter().take(30).collect();
            super::task::finish_inline(env, task.id, Ok(json!({"flows": flows}))).await?;
            Ok(flows)
        }
        Err(e) => {
            super::task::finish_inline(env, task.id, Err(&e)).await?;
            Ok(Vec::new())
        }
    }
}

/// First-pass relevance per unit ref (empty when the step failed or did not run).
async fn first_pass(
    env: &Arc<ScanEnv>,
    scan: &ScanRow,
    units: &[String],
) -> anyhow::Result<BTreeMap<String, Vec<AgentClass>>> {
    let mut out = BTreeMap::new();
    for (i, chunk) in units.chunks(FIRST_PASS_BATCH).enumerate() {
        let key = format!("first_pass:{i}");
        let task = match super::task::start_inline(
            env,
            scan.id,
            TaskKind::FirstPass,
            &key,
            json!({"units": chunk}),
        )
        .await?
        {
            Ok(t) => t,
            Err(done) => {
                if let Some(r) = done.result.and_then(|r| {
                    serde_json::from_value::<BTreeMap<String, Vec<AgentClass>>>(
                        r["relevance"].clone(),
                    )
                    .ok()
                }) {
                    out.extend(r);
                }
                continue;
            }
        };
        let call = super::task::agent_call(env, scan, task.id).await?;
        match call
            .agents
            .first_pass(
                &call.cx,
                &call.llm,
                FirstPassInput {
                    unit_refs: chunk.to_vec(),
                },
            )
            .await
        {
            Ok(r) => {
                let rel: BTreeMap<String, Vec<AgentClass>> = r
                    .units
                    .into_iter()
                    .filter(|u| chunk.contains(&u.unit_ref))
                    .map(|u| (u.unit_ref, u.relevant_classes))
                    .collect();
                // Decision-layer answers are recorded only (§ 18 `shadow`); they never change
                // the order here (§ 29.1 item 26).
                let mut result = json!({"relevance": rel});
                if let Some(d) = r.decision {
                    result["decision"] = d;
                }
                super::task::finish_inline(env, task.id, Ok(result)).await?;
                out.extend(rel);
            }
            Err(e) => {
                super::task::finish_inline(env, task.id, Err(&e)).await?;
                break;
            }
        }
    }
    Ok(out)
}

pub(super) struct Rescans {
    pub tasks: Vec<NewTask>,
    pub reused: usize,
    pub marked: usize,
}

/// The rescan rules of § 14.4 for the project's existing findings. With `covered_by` (a quick
/// scan: the tools that completed), only findings those tools cover are considered (D6, ADR
/// 0040); every other finding is not touched at all, not even marked seen.
pub(super) async fn rescan_existing(
    env: &ScanEnv,
    scan: &ScanRow,
    snapshot: uuid::Uuid,
    covered_by: Option<&BTreeSet<String>>,
) -> anyhow::Result<Rescans> {
    let mut out = Rescans {
        tasks: Vec::new(),
        reused: 0,
        marked: 0,
    };
    let tm_hash = super::verdicts::threat_model_hash(env, scan).await?;
    let major = super::verdicts::critic_prompt_major();
    let mut findings = frepo::open_findings(&env.pool, scan.project_id).await?;
    findings.extend(
        frepo::closed_findings(&env.pool, scan.project_id)
            .await?
            .into_iter()
            .filter(|f| {
                matches!(
                    f.state,
                    FindingState::FalsePositive | FindingState::AcceptedRisk
                )
            }),
    );
    if let Some(done) = covered_by {
        findings.retain(|f| super::quick::covered_by(&f.analyser_rules, done));
    }
    for f in findings {
        let now = super::verdicts::recomputed_context(&env.pool, snapshot, &f).await?;
        let changed = now
            .as_deref()
            .is_some_and(|n| n != f.code_context_fingerprint);
        let cache_hit = verdict_cache::get(
            &env.pool,
            &VerdictKey {
                project_id: scan.project_id,
                finding_fingerprint: f.fingerprint.clone(),
                code_context_fingerprint: f.code_context_fingerprint.clone(),
                threat_model_hash: tm_hash.clone(),
                critic_prompt_major: major,
            },
        )
        .await?
        .is_some();
        // ADR 0043: an open unverified finding has no verdict of its own; it is always
        // re-examined (the task applies a cached verdict for its identity without a model
        // call), never "reused" into a verified one.
        let open_unverified = f.outcome == FindingOutcome::Unverified
            && matches!(f.state, FindingState::New | FindingState::Confirmed);
        let cache_hit = cache_hit && !open_unverified;
        match verdict::rescan(f.state, false, changed, cache_hit) {
            RescanAction::ReuseVerdict => {
                let mut conn = env.pool.acquire().await?;
                frepo::mark_seen(&mut conn, f.id, scan.id, &f.entry_points, true).await?;
                out.reused += 1;
            }
            RescanAction::Reexamine => {
                let kind = if f.outcome == FindingOutcome::Protected {
                    TaskKind::ControlRecheck
                } else {
                    TaskKind::Reexamine
                };
                out.tasks.push(NewTask {
                    kind,
                    task_key: format!("{}:{}", kind.as_str(), f.id),
                    agent_class: Some(f.agent_class),
                    priority: priority(0, 0),
                    tier: 0,
                    input: serde_json::to_value(FindingTaskInput { finding_id: f.id })?,
                });
            }
            RescanAction::MarkChangedSinceDecision => {
                let mut conn = env.pool.acquire().await?;
                frepo::mark_changed_since_decision(&mut conn, f.id, scan.id).await?;
                out.marked += 1;
            }
            RescanAction::Keep | RescanAction::VerifyAsCandidate => {}
        }
    }
    Ok(out)
}

/// `scans.estimate` (§ 9.5): tasks per tier and class, estimated cost per tier from running
/// means (this project's earlier scans) or defaults, and the tiers expected to fit the ceiling.
pub(super) async fn estimate(
    env: &ScanEnv,
    scan: &ScanRow,
    new_tasks: &[NewTask],
    // Units the plan covers; `None` when the scan plans no units (quick scan): written as null.
    units: Option<usize>,
) -> anyhow::Result<Value> {
    let ceiling = scan.cost_ceiling_micros.max(1);
    let mean: Option<i64> = sqlx::query_scalar(
        "SELECT avg(t.cost_micros)::bigint FROM scan_tasks t JOIN scans s ON s.id = t.scan_id \
         WHERE s.project_id = $1 AND t.kind = 'hunt' AND t.status = 'done' AND s.id <> $2",
    )
    .bind(scan.project_id)
    .bind(scan.id)
    .fetch_one(&env.pool)
    .await?;
    let per_task = mean.filter(|m| *m > 0).unwrap_or(ceiling / 500);
    let mut by_tier: BTreeMap<i16, (u64, BTreeMap<String, u64>)> = BTreeMap::new();
    for t in new_tasks {
        let e = by_tier.entry(t.tier).or_default();
        e.0 += 1;
        let c = t
            .agent_class
            .map(|c| c.as_str().to_owned())
            .unwrap_or_else(|| t.kind.as_str().to_owned());
        *e.1.entry(c).or_default() += 1;
    }
    let mut cumulative = 0i64;
    let mut fit = Vec::new();
    let tiers: Vec<Value> = by_tier
        .iter()
        .map(|(tier, (n, classes))| {
            let cost = per_task.saturating_mul(i64::try_from(*n).unwrap_or(i64::MAX));
            cumulative = cumulative.saturating_add(cost);
            if cumulative <= ceiling {
                fit.push(*tier);
            }
            json!({"tier": tier, "tasks": n, "classes": classes, "estimated_micros": cost})
        })
        .collect();
    Ok(json!({
        // The keys the web reads (§ 29.1 WP10 record).
        "cost_micros": cumulative,
        "units": units,
        "tasks": new_tasks.len(),
        "tiers_fit": fit,
        "tiers": tiers,
        "per_task_micros": per_task,
        "tiers_expected_to_fit": fit,
        "ceiling_micros": ceiling,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_and_priorities() {
        assert!(deprioritised("vendor/x.go", &["vendor/".into()]));
        assert!(deprioritised("a/b/c.min.js", &["*.min.js".into()]));
        assert!(deprioritised("docs/x/y.md", &["docs/*".into()]));
        assert!(!deprioritised("src/vendor.ts", &["vendor/".into()]));
        assert!(priority(0, 0) > priority(1, 999_999));
        assert!(priority(1, 10) > priority(1, 5));
    }
}
