//! `scan.analysers` (§ 19): semgrep, gitleaks, trivy, gosec and osv-scanner in parallel, parsed
//! by `crates/analysers` (paths relative to `/work/src`), stored as `analyser_runs` /
//! `analyser_hits`. gosec runs only when the source has a root `go.mod` (otherwise its run is
//! `skipped`, ADR 0040).
//!
//! Gitleaks: hits are stored redacted; only the secret spans (file and line/column numbers) go
//! into the run's stats, from which every replica rebuilds the masking set (§ 5.4 item 12). All
//! hit text is masked with that set before it is stored. One tool failing is recorded and the scan
//! continues; the phase fails only when every tool failed. Hits of pack rules (`css.pack.*`,
//! shipped with the base semgrep rules) are stored only for a targeted scan (§ 36.9).

use std::sync::Arc;

use analysers::{AnalyserHit, ParseOptions, RunStats, Tool};
use app_core::domain::{AnalyserRunStatus, AnalyserTool};
use app_core::repo::analysers::{self as repo, AnalyserRunRow, NewAnalyserHit};
use app_core::repo::scans::ScanRow;
use broker::client::Step;
use serde_json::{Value, json};

use super::ScanEnv;
use super::mask::{Masker, StoredSpan};
use super::sandbox::StepResult;
use super::state::Outcome;

/// Where the analysers see the source inside the sandbox.
pub const SANDBOX_SRC: &str = "/work/src";

fn tool_of(t: Tool) -> AnalyserTool {
    match t {
        Tool::Semgrep => AnalyserTool::Semgrep,
        Tool::Gitleaks => AnalyserTool::Gitleaks,
        Tool::Trivy => AnalyserTool::Trivy,
        Tool::Gosec => AnalyserTool::Gosec,
        Tool::OsvScanner => AnalyserTool::OsvScanner,
    }
}

/// Every tool of the phase, in the order they are stored.
pub const TOOLS: [Tool; 5] = [
    Tool::Semgrep,
    Tool::Gitleaks,
    Tool::Trivy,
    Tool::Gosec,
    Tool::OsvScanner,
];

fn step_of(t: Tool) -> Step {
    match t {
        Tool::Semgrep => Step::Semgrep,
        Tool::Gitleaks => Step::Gitleaks,
        Tool::Trivy => Step::Trivy,
        Tool::Gosec => Step::Gosec,
        Tool::OsvScanner => Step::OsvScanner,
    }
}

fn to_i32(v: Option<u32>) -> Option<i32> {
    v.and_then(|x| i32::try_from(x).ok())
}

/// A parsed hit as stored, every text masked.
fn to_row(h: &AnalyserHit, m: &Masker) -> NewAnalyserHit {
    NewAnalyserHit {
        tool: tool_of(h.tool),
        rule_id: m.mask(&h.rule_id),
        file_path: h.file_path.clone(),
        start_line: to_i32(h.start_line),
        end_line: to_i32(h.end_line),
        tool_severity: m.mask_opt(h.tool_severity.as_deref()),
        // A validated number (`analysers::common::cvss_text`): nothing to mask.
        cvss_score: h.cvss_score.clone(),
        message: m.mask(&h.message),
        cwe: h.cwe.clone(),
        package: m.mask_opt(h.package.as_deref()),
        package_version: m.mask_opt(h.package_version.as_deref()),
        advisory_id: m.mask_opt(h.advisory_id.as_deref()),
        secret_redacted: h.secret_redacted,
        hit_fingerprint: h.hit_fingerprint.clone(),
    }
}

type Parsed = Result<(Vec<AnalyserHit>, RunStats), String>;

fn parse(tool: Tool, r: &StepResult) -> Parsed {
    let opts = ParseOptions {
        path_prefix: Some(SANDBOX_SRC.into()),
        max_hits: None,
    };
    let res = match tool {
        Tool::Semgrep => analysers::parse_semgrep_with(&r.stdout, &opts),
        Tool::Gitleaks => analysers::parse_gitleaks_with(&r.stdout, &opts),
        Tool::Trivy => analysers::parse_trivy_with(&r.stdout, &opts),
        Tool::Gosec => analysers::parse_gosec_with(&r.stdout, &opts),
        Tool::OsvScanner => analysers::parse_osv_scanner_with(&r.stdout, &opts),
    };
    res.map_err(|e| e.to_string())
}

/// Exit codes that still carry a valid report (semgrep 1 = findings; gitleaks 1 = leaks;
/// osv-scanner 1 = vulnerabilities, 128 = no package sources; gosec runs with `-no-fail`).
fn report_exit(tool: Tool, code: Option<i64>) -> bool {
    match tool {
        Tool::Semgrep | Tool::Gitleaks => matches!(code, Some(0 | 1)),
        Tool::OsvScanner => matches!(code, Some(0 | 1 | 128)),
        Tool::Trivy | Tool::Gosec => code == Some(0),
    }
}

/// Why a tool gave no report: its exit code and the end of what it wrote to stderr (the caller masks
/// it).
fn failure(s: &broker::client::StepStatus) -> String {
    const MAX: usize = 500;
    let code = s
        .exit_code
        .map_or_else(|| "no exit code".to_owned(), |c| format!("exit code {c}"));
    let said = s
        .stderr_tail
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if said.is_empty() {
        return code;
    }
    let skip = said.chars().count().saturating_sub(MAX);
    format!("{code}: {}", said.chars().skip(skip).collect::<String>())
}

/// One tool's step result; `None` when the tool did not apply to this source.
type Ran = Option<anyhow::Result<StepResult>>;

async fn run_tool(
    env: &Arc<ScanEnv>,
    sandbox: &str,
    tool: Tool,
    applies: bool,
    cancel: &tokio_util::sync::CancellationToken,
) -> Ran {
    if !applies {
        return None;
    }
    Some(super::sandbox::run_step(env, sandbox, &step_of(tool), cancel).await)
}

pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let sandbox = super::sandbox::sandbox_id(env, scan.id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no sandbox"))?;
    let rt = env.runtime.get(env, scan.id);
    let root = super::source::root(env, scan).await?;
    // gosec analyses the root Go module only (the project's main module).
    let go_module = super::source::read_text(&root, "go.mod").is_some();
    let c = &rt.cancel;
    let (a, b, t, g, o) = tokio::join!(
        run_tool(env, &sandbox, Tool::Semgrep, true, c),
        run_tool(env, &sandbox, Tool::Gitleaks, true, c),
        run_tool(env, &sandbox, Tool::Trivy, true, c),
        run_tool(env, &sandbox, Tool::Gosec, go_module, c),
        run_tool(env, &sandbox, Tool::OsvScanner, true, c),
    );
    if rt.cancel.is_cancelled() {
        anyhow::bail!("cancelled");
    }
    let results: [Ran; 5] = [a, b, t, g, o];

    // Gitleaks first: its spans define the masking set for everything else.
    let mut masker = (*rt.masker(env, scan).await?).clone();
    let mut parsed: Vec<(Tool, Result<&StepResult, String>, Option<Parsed>)> = Vec::new();
    let mut skipped: Vec<Tool> = Vec::new();
    for (t, r) in TOOLS.iter().zip(results.iter()) {
        let Some(r) = r else {
            skipped.push(*t);
            continue;
        };
        match r {
            Ok(r) if report_exit(*t, r.status.exit_code) && !r.status.timed_out => {
                parsed.push((*t, Ok(r), Some(parse(*t, r))));
            }
            Ok(r) => parsed.push((
                *t,
                Err(if r.status.timed_out {
                    "timeout".into()
                } else {
                    failure(&r.status)
                }),
                None,
            )),
            Err(e) => parsed.push((*t, Err(super::short_error(e)), None)),
        }
    }
    let mut spans: Vec<StoredSpan> = Vec::new();
    for (t, _, p) in &parsed {
        if *t != Tool::Gitleaks {
            continue;
        }
        if let Some(Ok((hits, _))) = p {
            for h in hits {
                if let Some(span) = &h.secret_span {
                    spans.push(StoredSpan {
                        file: h.file_path.clone(),
                        span: *span,
                    });
                    if let Some(content) = super::source::read_text(&root, &h.file_path)
                        && let Some(secret) = analysers::extract_secret(&content, span)
                    {
                        masker.add(&secret);
                    }
                }
            }
        }
    }

    let mut summary = serde_json::Map::new();
    let mut any_ok = false;
    let mut conn = env.pool.acquire().await?;
    for t in skipped {
        let tool = tool_of(t);
        repo::upsert_run(
            &mut conn,
            &AnalyserRunRow {
                scan_id: scan.id,
                tool,
                tool_version: None,
                image_digest: None,
                rules_source: None,
                status: AnalyserRunStatus::Skipped,
                exit_code: None,
                stats: json!({"reason": "not_applicable"}),
            },
        )
        .await?;
        repo::replace_hits(&mut conn, scan.id, tool, &[]).await?;
        summary.insert(
            tool.as_str().into(),
            json!({"status": AnalyserRunStatus::Skipped.as_str(), "hits": 0}),
        );
    }
    for (t, r, p) in parsed {
        let tool = tool_of(t);
        let (status, exit_code, stats, hits): (_, _, Value, Vec<NewAnalyserHit>) = match (&r, p) {
            (Ok(sr), Some(Ok((hits, stats)))) => {
                let mut st = json!({
                    "hits": stats.hits,
                    "skipped_files": stats.skipped_files,
                    "errors": stats.errors.iter().map(|e| masker.mask(e)).collect::<Vec<_>>(),
                    "duration_ms": sr.status.duration_ms,
                });
                if t == Tool::Gitleaks {
                    st["secret_spans"] = serde_json::to_value(&spans)?;
                }
                // Pack rules (§ 36.9) run with the base rules; only a targeted scan keeps their
                // hits (its plan then drops those of packs that do not apply).
                let keep_pack = scan.kind == app_core::domain::ScanKind::Targeted;
                let rows = hits
                    .iter()
                    .filter(|h| keep_pack || !super::targeted::is_pack_rule(&h.rule_id))
                    .map(|h| to_row(h, &masker))
                    .collect();
                (
                    AnalyserRunStatus::Done,
                    sr.status.exit_code.and_then(|c| i32::try_from(c).ok()),
                    st,
                    rows,
                )
            }
            (Ok(sr), Some(Err(e))) => (
                AnalyserRunStatus::Failed,
                sr.status.exit_code.and_then(|c| i32::try_from(c).ok()),
                json!({"error": masker.mask(&e)}),
                Vec::new(),
            ),
            (Err(e), _) => (
                if e == "timeout" {
                    AnalyserRunStatus::Timeout
                } else {
                    AnalyserRunStatus::Failed
                },
                None,
                json!({"error": masker.mask(e)}),
                Vec::new(),
            ),
            (Ok(_), None) => (AnalyserRunStatus::Failed, None, json!({}), Vec::new()),
        };
        any_ok |= status == AnalyserRunStatus::Done;
        repo::upsert_run(
            &mut conn,
            &AnalyserRunRow {
                scan_id: scan.id,
                tool,
                tool_version: None,
                image_digest: None,
                rules_source: None,
                status,
                exit_code,
                stats,
            },
        )
        .await?;
        repo::replace_hits(&mut conn, scan.id, tool, &hits).await?;
        summary.insert(
            tool.as_str().into(),
            json!({"status": status.as_str(), "hits": hits.len()}),
        );
    }
    let detail = Value::Object(summary);
    Ok(if any_ok {
        Outcome::Done(detail)
    } else {
        Outcome::PhaseFailed(detail)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_tool_says_why() {
        let mut s = broker::client::StepStatus {
            state: "exited".into(),
            exit_code: Some(1),
            oom_killed: false,
            timed_out: false,
            stdout_truncated: false,
            stderr_tail: "FATAL\tdatabase error:\n --skip-db-update cannot be specified\n".into(),
            duration_ms: 1,
        };
        assert_eq!(
            failure(&s),
            "exit code 1: FATAL database error: --skip-db-update cannot be specified"
        );
        s.stderr_tail = format!("{}END", "é".repeat(2000));
        assert!(failure(&s).ends_with("END") && failure(&s).chars().count() < 600);
        s.stderr_tail.clear();
        assert_eq!(failure(&s), "exit code 1");
    }
}
