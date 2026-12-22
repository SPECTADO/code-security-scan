//! `scanctl bench run|score|lint` (`docs/design/stage2.md` § 20; work package WP12).
//!
//! `lint` and `score` work from any directory. `run` starts scans through the normal pipeline
//! (WP5) and needs the database and a worker with `BENCH_APPS_DIR`. Submodules: `suite` (suite
//! file, answer keys, tree hash), `lint` (giveaway words, key structure), `classes` (CWE
//! equivalence classes), `score` (matching, metrics, report), `run` (the runner).
//!
//! ADR 0038 D13: a benchmark is a directory, not part of this repository. Every path a suite
//! names (`apps_dir`, `keys_dir`, the lint list) is resolved relative to the directory of its
//! `suite.toml`, never to the current directory or the repository, so the private holdout set
//! (kept in a separate private repository) runs with `--suite /path/to/private/suite.toml` and
//! needs no code of its own.

mod classes;
mod lint;
mod run;
mod score;
mod suite;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use clap::Subcommand;

use score::{RawRun, RunScore};
use suite::Suite;

#[derive(Subcommand)]
pub enum BenchCommand {
    /// Create or reuse the bench projects of a suite, start full (or quick, or tools-only) scans (trigger
    /// `bench`), wait,
    /// and write `<out>/<run>/raw.json` (with the suite path and a content hash of every app).
    /// Needs `DATABASE_URL` and a worker whose `BENCH_APPS_DIR` holds the suite's apps.
    Run {
        /// Any `suite.toml`; its directory is the base of every path it names.
        #[arg(long, default_value = "bench/suite.toml")]
        suite: PathBuf,
        /// Model profile name from the suite.
        #[arg(long)]
        profile: String,
        /// Where run directories go; default `results/` next to the suite file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Longest wait for one app's scan, in minutes.
        #[arg(long, default_value_t = 240)]
        timeout_minutes: u64,
        /// Scan type: `full`, `quick` (§ 6.8) or `tools_only` (§ 6.9). Quick and tools-only
        /// runs are scored and stored separately per type and never count for the
        /// decision-layer gate.
        #[arg(long, default_value = "full", value_parser = ["full", "quick", "tools_only"])]
        kind: String,
    },
    /// Match the findings of a run against the answer keys of its suite (recorded in
    /// `raw.json`), print the report, write `score.json` into the run directory and the summary
    /// to `bench_runs`.
    Score {
        /// Path of the run directory written by `bench run`.
        #[arg(long)]
        run: PathBuf,
        /// Do not write to the database (report and `score.json` only).
        #[arg(long)]
        no_db: bool,
    },
    /// Check the bench apps for giveaway words and the answer keys for structure.
    Lint {
        #[arg(long, default_value = "bench/suite.toml")]
        suite: PathBuf,
    },
}

pub async fn run(
    cmd: BenchCommand,
    operator: auth::service::bootstrap::CliOperator,
) -> anyhow::Result<()> {
    match cmd {
        BenchCommand::Run {
            suite,
            profile,
            out,
            timeout_minutes,
            kind,
        } => {
            let dir = run::run(run::RunOptions {
                suite,
                profile,
                out,
                timeout: std::time::Duration::from_secs(timeout_minutes.saturating_mul(60)),
                kind: match kind.as_str() {
                    "quick" => api_types::scans::ScanKind::Quick,
                    "tools_only" => api_types::scans::ScanKind::ToolsOnly,
                    _ => api_types::scans::ScanKind::Full,
                },
                operator,
            })
            .await?;
            println!("wrote {}", dir.join("raw.json").display());
            println!("score it with: scanctl bench score --run {}", dir.display());
            Ok(())
        }
        BenchCommand::Score { run, no_db } => score_command(&run, no_db).await,
        BenchCommand::Lint { suite } => lint_command(&suite),
    }
}

fn lint_command(path: &Path) -> anyhow::Result<()> {
    let suite = Suite::load(path)?;
    let report = lint::lint(&suite)?;
    if report.problems.is_empty() {
        println!(
            "bench lint: ok ({} apps, {} files, {} key entries)",
            report.apps, report.files, report.entries
        );
        return Ok(());
    }
    for p in &report.problems {
        eprintln!("{p}");
    }
    bail!("bench lint: {} problem(s)", report.problems.len())
}

/// Score a run directory without touching the database.
pub fn score_run(run_dir: &Path) -> anyhow::Result<(RawRun, Suite, RunScore)> {
    let raw_path = run_dir.join("raw.json");
    let raw: RawRun = serde_json::from_str(
        &fs::read_to_string(&raw_path)
            .with_context(|| format!("reading {}", raw_path.display()))?,
    )
    .with_context(|| format!("parsing {}", raw_path.display()))?;
    let suite = Suite::load(Path::new(&raw.suite_path))?;

    for a in &raw.apps {
        if !suite.apps.iter().any(|s| s.id == a.app) {
            bail!(
                "raw.json has a result for {:?}, which is not an app of the suite",
                a.app
            );
        }
    }
    if !suite.profiles.is_empty() && !suite.profiles.iter().any(|p| p.name == raw.profile) {
        bail!("profile {:?} is not a profile of the suite", raw.profile);
    }

    let mut scores = Vec::new();
    for app in &suite.apps {
        let key = suite.load_key(&app.id)?;
        let dir = suite.app_dir(&app.id);
        let texts = lint::read_app_texts(&dir)?;
        let problems = lint::validate_key(&key, &app.id, app.tier.as_str(), &texts);
        if !problems.is_empty() {
            bail!("answer key {} is invalid: {}", app.id, problems.join("; "));
        }
        let result = raw.apps.iter().find(|a| a.app == app.id);
        if let Some(r) = result {
            let now = suite::tree_hash(&dir)?;
            if now != r.tree_hash {
                bail!(
                    "the files of app {} changed since the run (hash {} != {}); \
                     the line ranges of its key no longer apply",
                    app.id,
                    now,
                    r.tree_hash
                );
            }
        }
        scores.push(score::score_app(&key, app.tier, result));
    }
    let run_score = score::summarise(&suite.name, &raw.profile, scores);
    Ok((raw, suite, run_score))
}

async fn score_command(run_dir: &Path, no_db: bool) -> anyhow::Result<()> {
    let (raw, suite, scored) = score_run(run_dir)?;
    println!("scan type: {}", raw.scan_kind);
    print!("{}", score::report(&scored.summary));
    let out = run_dir.join("score.json");
    tokio::fs::write(&out, serde_json::to_vec_pretty(&scored.summary)?)
        .await
        .with_context(|| format!("writing {}", out.display()))?;
    println!("\nwrote {}", out.display());
    if no_db {
        return Ok(());
    }
    let commit = raw.git_commit.clone().filter(|c| {
        (7..=40).contains(&c.len())
            && c.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    let new = app_core::repo::bench::NewBenchRun {
        suite: suite.name.clone(),
        profile: raw.profile.clone(),
        git_commit: commit,
        models: if raw.models.is_null() {
            serde_json::json!({})
        } else {
            raw.models.clone()
        },
        prompt_versions: if raw.prompt_versions.is_null() {
            serde_json::json!({})
        } else {
            raw.prompt_versions.clone()
        },
        summary: scored.summary.clone(),
        complete: scored.complete,
        scan_kind: raw.scan_kind.clone(),
    };
    let cfg = app_core::config::DatabaseConfig::from_env()?;
    let pool = app_core::db::connect(&cfg)
        .await
        .context("connecting to PostgreSQL")?;
    let mut conn = pool.acquire().await?;
    let row = app_core::repo::bench::insert(&mut conn, &new).await?;
    println!("bench_runs row {} (complete: {})", row.id, row.complete);
    Ok(())
}

#[cfg(test)]
mod tests;
