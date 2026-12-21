//! `scan.isotest` (§ 13, D5): when isolated tests are enabled and `prepare` succeeded, the test
//! writer drafts a test for each exploitable finding verified in this scan, the broker runs it
//! with a fresh proof nonce, and a demonstration (exit 0 and `CSS-PROOF:<nonce>` in the output)
//! raises the level to `isolated_test` (applied by `repo::findings::add_test_run`). Level only, never severity. The nonce is never stored or
//! put into a prompt; test code is masked before it is stored or uploaded. A continuation (§ 32.5)
//! tests the findings verified by any link of its chain that no earlier link tested.

use std::sync::Arc;

use agents::{AgentError, TestWriteInput};
use api_types::findings::{TestFramework, TestRunPurpose, TestRunResult};
use app_core::domain::{ScanPhase, TaskKind};
use app_core::repo::findings::{self as frepo, TestRow, TestRunRow};
use app_core::repo::scans::{self, ScanRow};
use broker::client::Step;
use llm::LlmError;
use serde_json::json;
use uuid::Uuid;

use super::ScanEnv;
use super::state::Outcome;

/// Most findings tested per scan.
const MAX_TESTS: i64 = 10;

/// The result of a test run from the broker's status and output.
pub fn result_of(
    ok_exit: bool,
    timed_out: bool,
    stdout: &[u8],
    nonce: Option<&str>,
) -> TestRunResult {
    if timed_out {
        return TestRunResult::Timeout;
    }
    let proof = nonce.is_some_and(|n| {
        let needle = format!("CSS-PROOF:{n}");
        String::from_utf8_lossy(stdout).contains(&needle)
    });
    if ok_exit && proof {
        TestRunResult::Demonstrated
    } else {
        TestRunResult::NotDemonstrated
    }
}

fn valid_test_path(dir: &str, file: &str) -> bool {
    (dir.is_empty() || dir == "." || super::source::safe_relative(dir).is_some())
        && file.starts_with("css_proof_")
        && !file.contains('/')
        && file.len() <= 100
}

pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let cfg = scan.config();
    if !cfg.isolated_tests {
        return Ok(Outcome::Skipped(json!({"reason": "isolated_tests_off"})));
    }
    let prepared = {
        let mut conn = env.pool.acquire().await?;
        scans::phase(&mut conn, scan.id, ScanPhase::Prepare)
            .await?
            .is_some_and(|p| super::prepare::prepared(&p.detail))
    };
    if !prepared {
        return Ok(Outcome::Skipped(json!({"reason": "prepare_not_ready"})));
    }
    let Some(sandbox) = super::sandbox::sandbox_id(env, scan.id).await? else {
        return Ok(Outcome::Skipped(json!({"reason": "no_sandbox"})));
    };
    let chain = super::continuation::chain_ids(env, scan).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT f.id FROM findings f WHERE f.project_id = $1 AND f.last_verified_scan_id = ANY($2) \
           AND f.outcome = 'exploitable' AND f.level = 'critic' AND f.state IN ('new', 'confirmed') \
           AND NOT EXISTS (SELECT 1 FROM finding_test_runs r JOIN finding_tests ft \
             ON ft.id = r.test_id WHERE ft.finding_id = f.id \
             AND r.scan_id = ANY($2) AND r.scan_id <> $4) \
         ORDER BY f.number LIMIT $3",
    )
    .bind(scan.project_id)
    .bind(&chain)
    .bind(MAX_TESTS)
    .bind(scan.id)
    .fetch_all(&env.pool)
    .await?;
    let rt = env.runtime.get(env, scan.id);
    let mut demonstrated = 0;
    let mut runs = 0;
    for id in ids {
        let key = format!("test_write:{id}");
        let task = match super::task::start_inline(
            env,
            scan.id,
            TaskKind::TestWrite,
            &key,
            json!({"finding_id": id}),
        )
        .await?
        {
            Ok(t) => t,
            Err(_) => continue,
        };
        let call = super::task::agent_call(env, scan, task.id).await?;
        let out = match call
            .agents
            .test_write(
                &call.cx,
                &call.llm,
                TestWriteInput {
                    finding_id: id,
                    framework_hint: None,
                    previous_failure: None,
                },
            )
            .await
        {
            Ok(o) => o,
            Err(e) => {
                super::task::finish_inline(env, task.id, Err(&e)).await?;
                match e {
                    AgentError::Llm(LlmError::Budget(_)) => break,
                    AgentError::Cancelled | AgentError::Llm(LlmError::Cancelled) => {
                        anyhow::bail!("cancelled")
                    }
                    _ => continue,
                }
            }
        };
        let m = rt.masker(env, scan).await?;
        let code = m.mask(&out.code);
        if !valid_test_path(&out.relative_dir, &out.file_name) || code.len() > 64 * 1024 {
            super::task::finish_inline(env, task.id, Ok(json!({"refused": "invalid test file"})))
                .await?;
            continue;
        }
        let dir = if out.relative_dir.is_empty() {
            ".".to_owned()
        } else {
            out.relative_dir.clone()
        };
        env.sandbox
            .put_test_file(&sandbox, &dir, &out.file_name, code.clone().into_bytes())
            .await?;
        let step = match out.framework {
            TestFramework::GoTest => Step::TestRunGo {
                package_dir: dir.clone(),
            },
            f => Step::TestRunNode {
                relative_dir: dir.clone(),
                file_name: out.file_name.clone(),
                framework: f,
            },
        };
        let r = super::sandbox::run_step(env, &sandbox, &step, &rt.cancel).await?;
        let result = result_of(
            r.ok(),
            r.status.timed_out,
            &r.stdout,
            r.proof_nonce.as_deref(),
        );
        runs += 1;
        let mut tail = String::from_utf8_lossy(&r.stdout).into_owned();
        if let Some(n) = &r.proof_nonce {
            tail = tail.replace(n.as_str(), "[nonce]");
        }
        let n = tail.chars().count();
        let tail: String = m.mask(
            &tail
                .chars()
                .skip(n.saturating_sub(4000))
                .collect::<String>(),
        );
        let test_id = Uuid::new_v4();
        let mut conn = env.pool.acquire().await?;
        let mut tx = sqlx::Connection::begin(&mut *conn).await?;
        frepo::save_test(
            &mut tx,
            &TestRow {
                id: test_id,
                finding_id: id,
                framework: out.framework,
                file_path: format!("{dir}/{}", out.file_name),
                code,
                target_package: None,
                created_scan_id: scan.id,
                review: m.mask_json(&out.review),
                created_at: time::OffsetDateTime::now_utc(),
            },
        )
        .await?;
        frepo::add_test_run(
            &mut tx,
            &TestRunRow {
                id: Uuid::new_v4(),
                test_id,
                scan_id: scan.id,
                purpose: TestRunPurpose::Confirm,
                result,
                exit_code: r.status.exit_code.and_then(|c| i32::try_from(c).ok()),
                output_tail: Some(tail),
                duration_ms: i32::try_from(r.status.duration_ms).ok(),
                created_at: time::OffsetDateTime::now_utc(),
            },
        )
        .await?;
        // `add_test_run` raises the level of a demonstrated `confirm` run (§ 13).
        if result == TestRunResult::Demonstrated {
            demonstrated += 1;
        }
        tx.commit().await?;
        super::task::finish_inline(env, task.id, Ok(json!({"result": result.as_str()}))).await?;
    }
    Ok(Outcome::done(
        json!({"runs": runs, "demonstrated": demonstrated}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demonstration_needs_exit_zero_and_the_nonce() {
        let out = b"ok\nCSS-PROOF:abc123\n";
        assert_eq!(
            result_of(true, false, out, Some("abc123")),
            TestRunResult::Demonstrated
        );
        assert_eq!(
            result_of(true, false, out, Some("zzz")),
            TestRunResult::NotDemonstrated
        );
        assert_eq!(
            result_of(false, false, out, Some("abc123")),
            TestRunResult::NotDemonstrated
        );
        assert_eq!(
            result_of(true, true, out, Some("abc123")),
            TestRunResult::Timeout
        );
        assert!(valid_test_path("test", "css_proof_x.test.ts"));
        assert!(!valid_test_path("../x", "css_proof_x.test.ts"));
        assert!(!valid_test_path("test", "evil.ts"));
    }
}
