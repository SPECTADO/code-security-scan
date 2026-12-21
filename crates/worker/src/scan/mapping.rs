//! `scan.mapping` (§ 6.1, § 16.2): the deterministic digest, the Mapping agent (app map, threat
//! model draft, promoted entry points), the threat model proposal and the threat model the scan
//! uses. A Mapping failure never fails the scan: it continues with the deterministic entry
//! points, an empty app map and the approved threat model (or none, marked unapproved).
//! A continuation (§ 32.5) skips Mapping: [`super::continuation::mapping`].

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use agents::{AgentError, MappingInput};
use api_types::audit::actions;
use api_types::threat_models::ThreatModelContent;
use api_types::ws::stage2_events as ev;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::domain::{MarkerKind, ScanPhase, TaskKind};
use app_core::findings::fingerprint::unit_ref;
use app_core::repo::index as repo_index;
use app_core::repo::scans::{self, ScanRow};
use app_core::repo::threat_models;
use serde_json::{Value, json};

use super::ScanEnv;
use super::state::Outcome;

/// Cap of the digest sent to Mapping (characters of JSON); above it, entry points are summarised
/// per top-level module (§ 6.1 "Large repositories").
const DIGEST_CAP: usize = 200_000;
/// Cap of a stored threat model draft (bytes of JSON).
const MAX_DRAFT: usize = 256 * 1024;

fn top(path: &str) -> String {
    match path.split_once('/') {
        Some((d, _)) => d.to_owned(),
        None => ".".to_owned(),
    }
}

/// The deterministic digest of the index (manifests, directories, entry points with their
/// control markers, sink counts, README / SECURITY excerpts). Texts from the repository are
/// data: the agents fence them.
pub async fn digest(env: &ScanEnv, scan: &ScanRow) -> anyhow::Result<Value> {
    let snapshot = scan
        .index_snapshot_id
        .ok_or_else(|| anyhow::anyhow!("no snapshot"))?;
    let g = repo_index::graph(&env.pool, snapshot).await?;
    let files: BTreeMap<i64, &repo_index::CodeFileRow> =
        g.files.iter().map(|f| (f.id, f)).collect();
    let units: BTreeMap<i64, &repo_index::CodeUnitRow> =
        g.units.iter().map(|u| (u.id, u)).collect();
    const MANIFESTS: &[&str] = &[
        "package.json",
        "go.mod",
        "Cargo.toml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "Package.swift",
        "Dockerfile",
        "docker-compose.yml",
        "compose.yaml",
    ];
    let manifests: Vec<&str> = g
        .files
        .iter()
        .filter(|f| {
            MANIFESTS
                .iter()
                .any(|m| f.path == *m || f.path.ends_with(&format!("/{m}")))
        })
        .map(|f| f.path.as_str())
        .take(200)
        .collect();
    let mut dirs: BTreeMap<String, (u64, u64, BTreeMap<String, u64>)> = BTreeMap::new();
    for f in &g.files {
        let e = dirs.entry(top(&f.path)).or_default();
        e.0 += 1;
        *e.2.entry(f.language.clone()).or_default() += 1;
    }
    for u in &g.units {
        if let Some(f) = files.get(&u.file_id) {
            dirs.entry(top(&f.path)).or_default().1 += 1;
        }
    }
    let controls: Vec<&repo_index::CodeMarkerRow> = g
        .markers
        .iter()
        .filter(|m| m.kind == MarkerKind::Control)
        .collect();
    let mut eps = Vec::new();
    for e in &g.entry_points {
        let Some(u) = units.get(&e.unit_id) else {
            continue;
        };
        let Some(f) = files.get(&u.file_id) else {
            continue;
        };
        let markers: Vec<&str> = controls
            .iter()
            .filter(|m| m.file_id == f.id)
            .map(|m| m.rule_id.as_str())
            .take(10)
            .collect();
        eps.push(json!({
            "unit_ref": unit_ref(&f.path, &u.qualified_name),
            "kind": e.kind.as_str(),
            "framework": e.framework,
            "method": e.http_method,
            "route": e.route,
            "module": top(&f.path),
            "controls": markers,
        }));
    }
    let mut sinks: BTreeMap<&str, u64> = BTreeMap::new();
    for s in &g.sinks {
        *sinks.entry(s.sink_kind.as_str()).or_default() += 1;
    }
    let root = super::source::root(env, scan).await?;
    let masker = env.runtime.get_plain(scan.id).masker(env, scan).await?;
    let excerpt = |name: &str| {
        super::source::read_text(&root, name)
            .map(|t| masker.mask(&t.chars().take(4000).collect::<String>()))
    };
    let mut d = json!({
        "manifests": manifests,
        "directories": dirs.iter().map(|(k, (f, u, l))| json!({"path": k, "files": f, "units": u, "languages": l})).collect::<Vec<_>>(),
        "entry_points": eps,
        "sink_counts": sinks,
        "readme": excerpt("README.md"),
        "security_md": excerpt("SECURITY.md"),
        "library_mode": g.entry_points.is_empty(),
    });
    if d.to_string().len() > DIGEST_CAP {
        // Summarise entry points per module; the agent drills down with its tools.
        let mut per: BTreeMap<String, u64> = BTreeMap::new();
        for e in d["entry_points"].as_array().into_iter().flatten() {
            *per.entry(e["module"].as_str().unwrap_or(".").to_owned())
                .or_default() += 1;
        }
        d["entry_points"] = json!(per);
        d["entry_points_summarised"] = json!(true);
    }
    Ok(d)
}

/// A draft is stored only when it passes the full `threat_model.v1` validation of § 16.1
/// (the same check as the API's edits and approvals) and stays within [`MAX_DRAFT`].
fn draft_ok(content: &Value) -> bool {
    if content.to_string().len() > MAX_DRAFT {
        return false;
    }
    serde_json::from_value::<ThreatModelContent>(content.clone())
        .ok()
        .is_some_and(|c| threat_models::validate_content(&c).is_ok())
}

pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    if scan.continues_scan_id.is_some() {
        return super::continuation::mapping(env, scan).await;
    }
    let approved = threat_models::approved(&env.pool, scan.project_id).await?;
    let approved_content: Option<ThreatModelContent> = approved
        .as_ref()
        .and_then(|v| serde_json::from_value(v.content.clone()).ok());
    // The approved model applies while Mapping runs (its tools may read it).
    {
        let mut conn = env.pool.acquire().await?;
        scans::set_threat_model(
            &mut conn,
            scan.id,
            approved.as_ref().map(|v| v.id),
            approved.is_none(),
        )
        .await?;
    }
    let mut digest = digest(env, scan).await?;
    // § 31.9: a full scan reads the latest profile as hints and records the version used.
    if scan.kind == app_core::domain::ScanKind::Full
        && let Some((profile_id, hints)) =
            crate::profile::scan_hints(&env.pool, scan.project_id).await?
    {
        digest[agents::mapping::PROFILE_HINTS_KEY] = hints;
        let mut conn = env.pool.acquire().await?;
        scans::merge_config_snapshot(&mut conn, scan.id, &json!({ "profile_id": profile_id }))
            .await?;
    }
    let task =
        match super::task::start_inline(env, scan.id, TaskKind::Mapping, "mapping", json!({}))
            .await?
        {
            Ok(t) => t,
            Err(done) => {
                return Ok(Outcome::done(json!({"reused_task": done.id})));
            }
        };
    let scan = scans::get(&env.pool, scan.id)
        .await?
        .unwrap_or_else(|| scan.clone());
    let call = super::task::agent_call(env, &scan, task.id).await?;
    let res = call
        .agents
        .mapping(
            &call.cx,
            &call.llm,
            MappingInput {
                digest,
                approved: approved_content.clone(),
            },
        )
        .await;
    let out = match res {
        Ok(o) => o,
        Err(e) => {
            super::task::finish_inline(env, task.id, Err(&e)).await?;
            if matches!(e, AgentError::Cancelled) {
                anyhow::bail!("cancelled");
            }
            return Ok(Outcome::PhaseFailed(json!({
                "error": super::task::short_agent_error(&e),
                "threat_model": if approved.is_some() { "approved" } else { "none" },
            })));
        }
    };
    let rt = env.runtime.get(env, scan.id);
    let m = rt.masker(env, &scan).await?;
    let snapshot = scan
        .index_snapshot_id
        .ok_or_else(|| anyhow::anyhow!("no snapshot"))?;

    // Promoted entry points (never removes any).
    let mut promoted = 0u64;
    if !out.promoted_entry_points.is_empty() {
        let g = repo_index::graph(&env.pool, snapshot).await?;
        let paths: BTreeMap<i64, &str> = g.files.iter().map(|f| (f.id, f.path.as_str())).collect();
        let wanted: HashSet<&str> = out
            .promoted_entry_points
            .iter()
            .map(String::as_str)
            .collect();
        let ids: Vec<i64> = g
            .units
            .iter()
            .filter(|u| {
                paths
                    .get(&u.file_id)
                    .is_some_and(|p| wanted.contains(unit_ref(p, &u.qualified_name).as_str()))
            })
            .map(|u| u.id)
            .take(500)
            .collect();
        let mut conn = env.pool.acquire().await?;
        promoted = repo_index::promote_entry_points(&mut conn, snapshot, &ids).await?;
    }

    // Threat model (§ 16.2): a proposal only when the draft differs from the approved model.
    let draft = m.mask_json(&serde_json::to_value(&out.draft)?);
    let changes = match &approved_content {
        Some(a) => agents::mapping::diff(a, &out.draft),
        None => Vec::new(),
    };
    let mut proposal = None;
    if draft_ok(&draft) && (approved.is_none() || !changes.is_empty()) {
        let hash = threat_models::content_hash(&draft);
        let diff = approved
            .as_ref()
            .map(|_| m.mask_json(&json!({ "changes": changes })));
        let mut conn = env.pool.acquire().await?;
        let mut tx = sqlx::Connection::begin(&mut *conn).await?;
        let row = threat_models::insert_proposal(
            &mut tx,
            scan.project_id,
            &draft,
            &hash,
            approved.as_ref().map(|v| v.id),
            diff.as_ref(),
            scan.id,
        )
        .await?;
        audit::record(
            &mut *tx,
            &RequestContext::default(),
            &AuditEvent::new(Actor::system(), actions::THREAT_MODEL_PROPOSE)
                .target("threat_model_version", row.id)
                .summary(json!({"project_id": scan.project_id, "scan_id": scan.id, "version_no": row.version_no})),
        )
        .await?;
        super::state::publish(
            &mut tx,
            ev::THREAT_MODEL_PROPOSED,
            scan.project_id,
            json!({"version_id": row.id}),
        )
        .await;
        if approved.is_none() {
            // No approved model: the scan uses the draft, marked unapproved (D2).
            scans::set_threat_model(&mut tx, scan.id, Some(row.id), true).await?;
        }
        tx.commit().await?;
        proposal = Some(row.id);
    }
    let app_map = m.mask_json(&out.app_map);
    let app_map = if app_map.to_string().len() > 200_000 {
        json!({"truncated": true})
    } else {
        app_map
    };
    {
        let mut conn = env.pool.acquire().await?;
        scans::merge_phase_detail(
            &mut conn,
            scan.id,
            ScanPhase::Mapping,
            &json!({"app_map": app_map}),
        )
        .await?;
    }
    super::task::finish_inline(
        env,
        task.id,
        Ok(json!({"promoted": promoted, "proposal": proposal, "changes": changes.len()})),
    )
    .await?;
    Ok(Outcome::done(json!({
        "promoted_entry_points": promoted,
        "threat_model_proposal": proposal,
        "threat_model": if approved.is_some() { "approved" } else if proposal.is_some() { "draft" } else { "none" },
    })))
}

/// The app map Mapping produced for the scan (empty when it failed).
pub async fn app_map(env: &ScanEnv, scan_id: uuid::Uuid) -> anyhow::Result<Value> {
    let mut conn = env.pool.acquire().await?;
    Ok(scans::phase(&mut conn, scan_id, ScanPhase::Mapping)
        .await?
        .and_then(|p| p.detail.get("app_map").cloned())
        .unwrap_or_else(|| json!({})))
}
