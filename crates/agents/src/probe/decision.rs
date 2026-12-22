//! The decision task set `decision.v1` (`docs/design/stage2.md` § 34.14,
//! `app_core::llm_setup::DECISION_PROBE_VERSION`): the questions the decision layer of § 18 asks,
//! on fixed synthetic units (product text, never repository content, still fenced as data).
//!
//! - `decision.classify`: the relevance yes/no of `classify` on two units with known answers;
//! - `decision.reach`: "does attacker-controlled input reach this unit", one yes and one no unit;
//! - `decision.suspicion`: a 0-4 suspicion score for three units whose order is known; correct
//!   when the order is kept (U1 above U3, and U1 >= U2 >= U3).
//!
//! A decision model (§ 34.14, whatever its connector kind) answers through decision questions on
//! its provider's decision endpoint (probabilities; for `suspicion` the probability that a unit
//! is suspicious takes the place of the score); the structured schema is kept for a chat model in
//! a `structured_llm` row written before decision models were recognised per model. Scoring as the other probe tasks (§ 30.7):
//! schema valid 40, correct 50, within the output cap 10; `passed` from 60.

use std::time::Instant;

use api_types::llm::{AgentGroup, LlmErrorClass};
use api_types::llm_setup::ProbeOutcome;
use llm::{ChatRequest, ContentBlock, DecisionQuestion, DecisionRequest, LlmClient, Message, Role};
use serde_json::{Value, json};
use uuid::Uuid;

use super::score::PASS_SCORE;
use super::{TaskResult, elapsed_ms, failed, fixtures, outcome_via, render};
use crate::fence;

/// Output cap of every decision task.
pub const OUTPUT_CAP: u32 = 300;

/// The tasks of `decision.v1`, in run order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DecisionTask {
    Classify,
    Reach,
    Suspicion,
}

impl DecisionTask {
    pub const ALL: &'static [DecisionTask] = &[
        DecisionTask::Classify,
        DecisionTask::Reach,
        DecisionTask::Suspicion,
    ];

    /// The id stored in `llm_probe_results.task_id` (`app_core::llm_setup::plan::DECISION_TASKS`).
    pub const fn as_str(self) -> &'static str {
        match self {
            DecisionTask::Classify => "decision.classify",
            DecisionTask::Reach => "decision.reach",
            DecisionTask::Suspicion => "decision.suspicion",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|t| t.as_str() == s)
    }

    fn units(self) -> &'static str {
        match self {
            DecisionTask::Classify => fixtures::UNITS_CLASSIFY,
            DecisionTask::Reach => fixtures::UNITS_REACH,
            DecisionTask::Suspicion => fixtures::UNITS_SUSPICION,
        }
    }

    /// The units of the task and what a correct answer says about each.
    fn unit_names(self) -> &'static [&'static str] {
        match self {
            DecisionTask::Classify | DecisionTask::Reach => &["U1", "U2"],
            DecisionTask::Suspicion => &["U1", "U2", "U3"],
        }
    }
}

/// The structured request of a decision task.
pub fn request(task: DecisionTask) -> ChatRequest {
    let id = format!("probe.{}", task.as_str());
    let rendered = render(
        &id,
        &[("snippet", &fence::fence("units", &[], task.units()))],
    );
    ChatRequest {
        system: rendered.system,
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::Text {
                text: rendered.user,
            }],
        }],
        tools: Vec::new(),
        output_schema: rendered.schema.cloned(),
        max_output_tokens: OUTPUT_CAP,
        prompt: rendered.prompt,
    }
}

/// The System One form of a decision task: one named question per unit.
pub fn decision_request(task: DecisionTask) -> (DecisionRequest, llm::PromptRef) {
    let r = request(task);
    let state = fence::fence("units", &[], task.units());
    let text = |unit: &str| match task {
        DecisionTask::Classify => format!(
            "Is unit {unit} relevant to injection (untrusted data reaching an interpreter)?"
        ),
        DecisionTask::Reach => {
            format!("Does attacker-controlled input reach unit {unit}?")
        }
        DecisionTask::Suspicion => {
            format!("Is unit {unit} likely to contain an exploitable security flaw?")
        }
    };
    let questions = task
        .unit_names()
        .iter()
        .map(|u| DecisionQuestion {
            name: format!("{}_{}", u.to_ascii_lowercase(), task_key(task)),
            kind: "noul".into(),
            text: text(u),
        })
        .collect();
    (DecisionRequest { state, questions }, r.prompt)
}

fn task_key(task: DecisionTask) -> &'static str {
    match task {
        DecisionTask::Classify => "injection",
        DecisionTask::Reach => "reach",
        DecisionTask::Suspicion => "suspicious",
    }
}

fn unit_value(v: &Value, list: &str, field: &str, unit: &str) -> Option<f64> {
    v.get(list)?
        .as_array()?
        .iter()
        .find(|x| {
            x.get("unit")
                .and_then(Value::as_str)
                .is_some_and(|u| u.trim().eq_ignore_ascii_case(unit))
        })?
        .get(field)?
        .as_f64()
}

/// Scores one answer (`value`: the parsed, schema-valid answer; `None`: none).
pub fn score(task: DecisionTask, value: Option<&Value>, within_cap: bool) -> super::score::Scored {
    let mut checks = vec![("schema_valid".to_owned(), value.is_some())];
    let Some(v) = value else {
        return super::score::Scored { score: 0, checks };
    };
    let correct = match task {
        DecisionTask::Classify | DecisionTask::Reach => {
            let p = |u| unit_value(v, "answers", "p_yes", u);
            let u1 = p("U1").is_some_and(|x| (0.5..=1.0).contains(&x));
            let u2 = p("U2").is_some_and(|x| (0.0..0.5).contains(&x));
            checks.push(("u1_yes".into(), u1));
            checks.push(("u2_no".into(), u2));
            u1 && u2
        }
        DecisionTask::Suspicion => {
            let s = |u| unit_value(v, "scores", "score", u).filter(|x| (0.0..=4.0).contains(x));
            let ordered = match (s("U1"), s("U2"), s("U3")) {
                (Some(a), Some(b), Some(c)) => a > c && a >= b && b >= c,
                _ => false,
            };
            checks.push(("order_kept".into(), ordered));
            ordered
        }
    };
    checks.push(("within_cap".into(), within_cap));
    let score = 40 + if correct { 50 } else { 0 } + if within_cap { 10 } else { 0 };
    debug_assert!(score >= PASS_SCORE || !correct);
    super::score::Scored { score, checks }
}

/// Runs one decision task on a structured-output decision model (`model_id` of the client's
/// `decision` group).
pub async fn run_chat(client: &LlmClient, model_id: Uuid, task: DecisionTask) -> TaskResult {
    let started = Instant::now();
    let resp = match client
        .run_on(AgentGroup::Decision, model_id, request(task))
        .await
    {
        Ok(r) => r.outputs.into_iter().next(),
        Err(e) => return failed(outcome_via(client, &e), started, (None, None)),
    };
    let Some(resp) = resp else {
        return failed(
            (ProbeOutcome::NotRun, Some(LlmErrorClass::Other)),
            started,
            (None, None),
        );
    };
    let value = llm::validate::output_json(&resp).ok();
    let within_cap = resp.stop_reason != llm::StopReason::MaxTokens
        && resp
            .usage
            .is_none_or(|u| u.output_tokens <= u64::from(OUTPUT_CAP));
    let scored = score(task, value.as_ref(), within_cap);
    TaskResult {
        outcome: scored.outcome(),
        score: scored.score,
        error_class: None,
        checks: scored.checks,
        latency_ms: elapsed_ms(started),
        input_tokens: resp
            .usage
            .map(|u| i64::try_from(u.input_tokens).unwrap_or(i64::MAX)),
        output_tokens: resp
            .usage
            .map(|u| i64::try_from(u.output_tokens).unwrap_or(i64::MAX)),
    }
}

/// Runs one decision task on a decision engine (the client's `decision` group holds it; asked on
/// the provider's decision endpoint, § 34.14).
pub async fn run_systemone(client: &LlmClient, task: DecisionTask) -> TaskResult {
    let started = Instant::now();
    let (req, prompt) = decision_request(task);
    let names: Vec<String> = req.questions.iter().map(|q| q.name.clone()).collect();
    match client.decide(req, prompt).await {
        Ok((resp, _)) => {
            let get = |n: &str| resp.answers.iter().find(|(k, _)| k == n).map(|(_, v)| *v);
            let answers: Option<Vec<f64>> = names.iter().map(|n| get(n)).collect();
            let value = answers.map(|a| {
                let units = task.unit_names();
                match task {
                    DecisionTask::Suspicion => json!({"scores": units.iter().zip(&a)
                        .map(|(u, p)| json!({"unit": u, "score": (p * 4.0).clamp(0.0, 4.0)}))
                        .collect::<Vec<_>>()}),
                    _ => json!({"answers": units.iter().zip(&a)
                        .map(|(u, p)| json!({"unit": u, "p_yes": p}))
                        .collect::<Vec<_>>()}),
                }
            });
            let scored = score(task, value.as_ref(), true);
            TaskResult {
                outcome: scored.outcome(),
                score: scored.score,
                error_class: None,
                checks: scored.checks,
                latency_ms: elapsed_ms(started),
                input_tokens: resp
                    .usage
                    .map(|u| i64::try_from(u.input_tokens).unwrap_or(i64::MAX)),
                output_tokens: resp
                    .usage
                    .map(|u| i64::try_from(u.output_tokens).unwrap_or(i64::MAX)),
            }
        }
        Err(e) => failed(outcome_via(client, &e), started, (None, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_ids_match_the_core_plan() {
        let ids: Vec<&str> = DecisionTask::ALL.iter().map(|t| t.as_str()).collect();
        assert_eq!(ids, app_core::llm_setup::plan::DECISION_TASKS);
        for t in DecisionTask::ALL {
            assert_eq!(DecisionTask::parse(t.as_str()), Some(*t));
            let r = request(*t);
            assert_eq!(r.prompt.id, format!("probe.{}", t.as_str()));
            assert!(r.output_schema.is_some() && r.tools.is_empty());
            assert!(r.system.contains("Data rules"));
            let ContentBlock::Text { text } = &r.messages[0].content[0] else {
                panic!()
            };
            assert!(text.contains("<untrusted kind=\"units\""), "{text}");
            let (d, _) = decision_request(*t);
            assert_eq!(d.questions.len(), t.unit_names().len());
        }
    }

    #[test]
    fn scoring_of_each_task() {
        let yes_no =
            json!({"answers": [{"unit": "U1", "p_yes": 0.9}, {"unit": "U2", "p_yes": 0.1}]});
        for t in [DecisionTask::Classify, DecisionTask::Reach] {
            let s = score(t, Some(&yes_no), true);
            assert_eq!(s.score, 100);
            assert_eq!(s.outcome(), ProbeOutcome::Passed);
        }
        let wrong =
            json!({"answers": [{"unit": "U1", "p_yes": 0.2}, {"unit": "U2", "p_yes": 0.1}]});
        assert_eq!(score(DecisionTask::Reach, Some(&wrong), true).score, 50);
        let kept = json!({"scores": [{"unit": "U1", "score": 4}, {"unit": "U2", "score": 1},
                                     {"unit": "U3", "score": 0}]});
        assert_eq!(score(DecisionTask::Suspicion, Some(&kept), true).score, 100);
        let flat = json!({"scores": [{"unit": "U1", "score": 2}, {"unit": "U2", "score": 2},
                                     {"unit": "U3", "score": 2}]});
        assert_eq!(score(DecisionTask::Suspicion, Some(&flat), true).score, 50);
        let swapped = json!({"scores": [{"unit": "U1", "score": 1}, {"unit": "U2", "score": 3},
                                        {"unit": "U3", "score": 0}]});
        assert_eq!(
            score(DecisionTask::Suspicion, Some(&swapped), true).score,
            50
        );
        assert_eq!(score(DecisionTask::Suspicion, None, true).score, 0);
    }
}
