//! `scanctl bench run` (`docs/design/stage2.md` § 20.3, § 20.4): one full (or, with
//! `--kind quick`, quick: § 6.8; `--kind tools_only`: § 6.9) scan per suite app through the
//! normal pipeline, then
//! `<out>/<run>/raw.json` in the [`RawRun`] shape.
//!
//! - Projects: one `bench_local` project per app (`bench_app` = app id), reused across runs.
//!   New ones get a neutral name and slug (`bench-<random>`) and a placeholder repository URL
//!   that the worker never reads (it reads `BENCH_APPS_DIR/<app>`, § 20.3); nothing visible to a
//!   prompt carries the app id.
//! - Scans: `repo::scans::create` (trigger `bench`, the admin's effective settings and agent
//!   groups), one app at a time (a project has at most one active scan), audited as `bench.run`
//!   with actor `cli`.
//! - Stale mounts: after the scan the tree hash the worker recorded for its source
//!   (`scan_phases.detail.tree_hash` of `source`) must equal [`app_core::tree::hash`] of the
//!   suite's app directory, else the run fails: a different tree cannot be scored.
//! - Findings: those the scan saw (`last_seen_scan_id`) with outcome `exploitable`,
//!   `needs_review`, `protected` or `unverified` (tools-only, ADR 0043); keys are never read
//!   here (only `bench score` reads them).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use api_types::audit::actions;
use api_types::scans::{ScanKind, ScanPhase, ScanStatus as WireStatus, ScanTrigger};
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::repo::scans::{self, NewScan};
use app_core::repo::settings;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::score::{Outcome, RawApp, RawFinding, RawRun, ScanStatus, Unit};
use super::suite::{self, Suite};

/// Limits the worker applies to a scan's tree (`SCAN_MAX_FILES`, `SCAN_MAX_REPO_BYTES` defaults);
/// bench apps are far below them.
const MAX_FILES: u64 = 200_000;
const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Most unscanned units listed per app in `raw.json`.
const MAX_UNSCANNED: i64 = 5_000;

/// Options of one run.
pub struct RunOptions {
    pub suite: PathBuf,
    pub profile: String,
    pub out: Option<PathBuf>,
    /// Longest wait for one scan.
    pub timeout: Duration,
    /// `Full`, `Quick` or `ToolsOnly`.
    pub kind: ScanKind,
    pub operator: auth::service::bootstrap::CliOperator,
}

pub async fn run(opts: RunOptions) -> anyhow::Result<PathBuf> {
    let suite = Suite::load(&opts.suite)?;
    if !suite.profiles.is_empty() && !suite.profiles.iter().any(|p| p.name == opts.profile) {
        bail!("profile {:?} is not a profile of the suite", opts.profile);
    }
    let suite_path = tokio::fs::canonicalize(&opts.suite).await?;
    let base = suite_path
        .parent()
        .context("suite file has no directory")?
        .to_path_buf();
    let out = opts.out.clone().unwrap_or_else(|| base.join("results"));
    // Every app tree is hashed before anything starts: a broken suite fails fast.
    let mut hashes = BTreeMap::new();
    for app in &suite.apps {
        let dir = suite.app_dir(&app.id);
        hashes.insert(
            app.id.clone(),
            (
                suite::tree_hash(&dir)?,
                app_core::tree::hash(&dir, MAX_FILES, MAX_BYTES)
                    .with_context(|| format!("hashing app {}", app.id))?
                    .hash,
            ),
        );
    }

    let cfg = app_core::config::DatabaseConfig::from_env()?;
    let pool = app_core::db::connect(&cfg)
        .await
        .context("connecting to PostgreSQL")?;
    let actor = Actor::cli(opts.operator.name.as_deref());
    let ctx = opts.operator.context();

    let mut apps = Vec::new();
    let mut models = Value::Null;
    let mut prompts = Value::Null;
    for app in &suite.apps {
        let (score_hash, tree_hash) = &hashes[&app.id];
        let project = bench_project(&pool, &app.id).await?;
        let scan_id = start(
            &pool,
            project,
            &actor,
            &ctx,
            (&suite.name, &opts.profile),
            opts.kind,
        )
        .await?;
        eprintln!("bench run: {} scan {scan_id} started", app.id);
        let scan = wait(&pool, scan_id, opts.timeout).await?;
        let recorded = source_tree_hash(&pool, scan_id).await?;
        if let Some(h) = &recorded
            && h != tree_hash
        {
            bail!(
                "the worker scanned a different tree for app {} (BENCH_APPS_DIR does not hold \
                 the suite's apps, or they changed): {h} != {tree_hash}",
                app.id
            );
        }
        if models.is_null() {
            models = scan
                .config_snapshot
                .get("models")
                .cloned()
                .unwrap_or(Value::Null);
            prompts = scan
                .config_snapshot
                .get("prompts")
                .cloned()
                .unwrap_or(Value::Null);
        }
        let status = match scan.status {
            WireStatus::Completed => ScanStatus::Completed,
            WireStatus::Partial => ScanStatus::Partial,
            _ => ScanStatus::Failed,
        };
        eprintln!(
            "bench run: {} scan {scan_id} {}{}",
            app.id,
            scan.status.as_str(),
            scan.error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        );
        apps.push(RawApp {
            app: app.id.clone(),
            tree_hash: score_hash.clone(),
            scan_status: status,
            cost_usd: Some(scan.cost_spent_micros as f64 / 1_000_000.0),
            tokens: tokens(&pool, scan_id).await?,
            reachable_units: None,
            unscanned: unscanned(&pool, scan_id).await?,
            entry_points_detected: None,
            edges: None,
            demoted: None,
            findings: findings(&pool, project, scan_id).await?,
        });
    }

    let raw = RawRun {
        suite_path: suite_path.to_string_lossy().into_owned(),
        profile: opts.profile.clone(),
        git_commit: std::env::var("CSS_GIT_COMMIT").ok(),
        models: model_names(&models),
        prompt_versions: prompts,
        scan_kind: opts.kind.as_str().to_owned(),
        apps,
    };
    let stamp = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)?
        .replace(':', "-");
    let dir = out.join(format!("{stamp}-{}", sanitise(&opts.profile)));
    tokio::fs::create_dir_all(&dir)
        .await
        .with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join("raw.json");
    tokio::fs::write(&path, serde_json::to_vec_pretty(&raw)?)
        .await
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(dir)
}

fn sanitise(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect()
}

/// The `bench_local` project of `app`, created on first use.
async fn bench_project(pool: &PgPool, app: &str) -> anyhow::Result<Uuid> {
    if let Some(id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM projects WHERE source_kind = 'bench_local' AND bench_app = $1 \
         AND archived_at IS NULL ORDER BY created_at LIMIT 1",
    )
    .bind(app)
    .fetch_optional(pool)
    .await?
    {
        return Ok(id);
    }
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("random: {e}"))?;
    let name = format!("bench-{}", hex::encode(b));
    let id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO projects (slug, name, repo_url, source_kind, bench_app) \
         VALUES ($1, $1, $2, 'bench_local', $3) RETURNING id",
    )
    .bind(&name)
    .bind(format!("https://github.com/bench/{name}"))
    .bind(app)
    .fetch_one(pool)
    .await?;
    Ok(id)
}

async fn start(
    pool: &PgPool,
    project: Uuid,
    actor: &Actor,
    ctx: &RequestContext,
    (suite, profile): (&str, &str),
    kind: ScanKind,
) -> anyhow::Result<Uuid> {
    let mut tx = pool.begin().await?;
    let s = settings::effective(&mut tx, project).await?;
    let new = NewScan::full(project, ScanTrigger::Bench, None, None, None, &s).with_kind(kind);
    let row = scans::create(&mut tx, &new).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(actor.clone(), actions::BENCH_RUN)
            .target("scan", row.id)
            .summary(json!({
                "project_id": project,
                "suite": suite,
                "profile": profile,
                "kind": kind.as_str(),
                "cost_ceiling_micros": row.cost_ceiling_micros,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(row.id)
}

async fn wait(pool: &PgPool, scan_id: Uuid, timeout: Duration) -> anyhow::Result<scans::ScanRow> {
    let started = Instant::now();
    loop {
        let scan = scans::get(pool, scan_id)
            .await?
            .context("the scan disappeared")?;
        if !matches!(scan.status, WireStatus::Queued | WireStatus::Running) {
            return Ok(scan);
        }
        if started.elapsed() > timeout {
            bail!(
                "scan {scan_id} still {} after {} s",
                scan.status.as_str(),
                timeout.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn source_tree_hash(pool: &PgPool, scan_id: Uuid) -> anyhow::Result<Option<String>> {
    let mut conn = pool.acquire().await?;
    Ok(scans::phase(&mut conn, scan_id, ScanPhase::Source)
        .await?
        .and_then(|p| {
            p.detail
                .get("tree_hash")
                .and_then(Value::as_str)
                .map(str::to_owned)
        }))
}

async fn tokens(pool: &PgPool, scan_id: Uuid) -> anyhow::Result<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    for u in scans::usage(pool, scan_id).await? {
        *out.entry(u.agent_group.as_str().to_owned()).or_insert(0) +=
            (u.input_tokens + u.output_tokens).max(0) as u64;
    }
    Ok(out)
}

async fn unscanned(pool: &PgPool, scan_id: Uuid) -> anyhow::Result<Vec<Unit>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT file_path, unit_ref FROM scan_unit_coverage \
         WHERE scan_id = $1 AND classes_done <> classes_planned ORDER BY file_path, unit_ref \
         LIMIT $2",
    )
    .bind(scan_id)
    .bind(MAX_UNSCANNED)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(file, unit)| Unit {
            symbol: unit
                .split_once('#')
                .map(|(_, s)| s.to_owned())
                .filter(|s| !s.is_empty() && s != "*"),
            file,
        })
        .collect())
}

async fn findings(pool: &PgPool, project: Uuid, scan_id: Uuid) -> anyhow::Result<Vec<RawFinding>> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        Option<String>,
        Option<i32>,
        Option<i32>,
        String,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT cwe, cwe_class, file_path, symbol, start_line, end_line, outcome, severity, \
           computed_severity FROM findings \
         WHERE project_id = $1 AND last_seen_scan_id = $2 \
           AND outcome IN ('exploitable', 'needs_review', 'protected', 'unverified') \
         ORDER BY number",
    )
    .bind(project)
    .bind(scan_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(cwe, class, file, symbol, start, end, outcome, sev, computed)| RawFinding {
                cwe: Some(cwe),
                cwe_class: Some(class),
                file_path: file,
                symbol,
                start_line: start.and_then(|l| u32::try_from(l).ok()),
                end_line: end.and_then(|l| u32::try_from(l).ok()),
                outcome: match outcome.as_str() {
                    "exploitable" => Outcome::Exploitable,
                    "needs_review" => Outcome::NeedsReview,
                    "unverified" => Outcome::Unverified,
                    _ => Outcome::Protected,
                },
                severity: Some(sev),
                computed_severity: Some(computed),
            },
        )
        .collect())
}

/// `config_snapshot.models` reduced to the model names per group (no ids), as `bench_runs`
/// records them for the decision-layer gate (`models.<group>.model`).
fn model_names(models: &Value) -> Value {
    let mut out = serde_json::Map::new();
    for g in models
        .get("groups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(group) = g.get("group").and_then(Value::as_str) else {
            continue;
        };
        let names = |k: &str| -> Vec<Value> {
            g.get(k)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|m| m.get("model_name").cloned())
                .collect()
        };
        let fallback = names("fallback");
        out.insert(
            group.to_owned(),
            json!({
                "model": fallback.first().cloned().unwrap_or(Value::Null),
                "fallback": fallback,
                "ensemble": names("ensemble"),
            }),
        );
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_names_keep_names_only() {
        let snap = json!({"groups": [{"group": "critic", "fallback": [
            {"id": "00000000-0000-0000-0000-000000000001", "connector_id": "00000000-0000-0000-0000-000000000002", "model_name": "m-1"}
        ], "ensemble": [], "max_iterations": 20}]});
        let v = model_names(&snap);
        assert_eq!(v["critic"]["model"], "m-1");
        assert!(!v.to_string().contains("00000000"));
    }

    #[test]
    fn run_directory_names_are_safe() {
        assert_eq!(sanitise("a/b c"), "a_b_c");
    }
}
