//! First pass (§ 10.2) and the optional decision layer (§ 18).
//!
//! - Units are sent in batches of [`BATCH`], each unit's code cut to [`UNIT_MAX_BYTES`]
//!   (~1,500 tokens at the layer's 3-bytes-per-token estimate) and fenced; the model refers to
//!   units by batch-local ids (`U1`, `U2`, ...), never by path.
//! - Deterministic handling: a unit the model did not answer, a unit reference unknown to the
//!   index, and every unit when no `first_pass` model is configured get the fail-safe answer
//!   (every class relevant, attacker input reaches, suspicion [`FAILSAFE_SUSPICION`]);
//!   suspicion is clamped to 0-4; output order is the input order. The answers are the model's
//!   opinion only: the planner adds the deterministic signals (sinks, hits, markers) itself.
//! - Decision layer: when the scan has a `decision` group, every unit is also asked one `noul`
//!   per class, `noul` "attacker input reaches", `score` suspicion. Answers are recorded in
//!   `decision` (with `0.35 <= P` counting as relevant, § 18); a unit whose answers fail is
//!   listed under `failed` and keeps its deterministic priority (fail closed).

use api_types::llm::AgentGroup;
use api_types::scans::AgentClass;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::common::masker;
use crate::fence::{fence, fence_cut};
use crate::mask::Masker;
use crate::runner::{LoopSpec, run};
use crate::snapshot;
use crate::store::{UnitAt, View};
use crate::{
    AgentContext, AgentError, FirstPassInput, FirstPassOutput, LlmAgents, UnitRelevance, prompts,
};

/// Units per first-pass call (§ 10.2).
pub const BATCH: usize = 12;
/// Code bytes per unit (§ 10.2: ~1,500 tokens).
pub const UNIT_MAX_BYTES: usize = 4_500;
/// Suspicion of a unit without a model answer.
pub const FAILSAFE_SUSPICION: u8 = 2;
/// State bytes of one decision request.
pub const DECISION_STATE_BYTES: usize = 12 * 1024;
/// `noul` answers at or above this count as relevant (§ 18: unknown band is relevant).
pub const RELEVANT_FROM: f64 = 0.35;

fn failsafe(unit_ref: String) -> UnitRelevance {
    UnitRelevance {
        unit_ref,
        relevant_classes: AgentClass::ALL.to_vec(),
        attacker_input_reaches: true,
        suspicion: FAILSAFE_SUSPICION,
    }
}

#[derive(Debug, Deserialize)]
struct Classes {
    injection: bool,
    authz: bool,
    secrets_crypto: bool,
    dependencies: bool,
    configuration: bool,
    business_logic: bool,
}

#[derive(Debug, Deserialize)]
struct UnitIn {
    id: String,
    classes: Classes,
    attacker_input_reaches: bool,
    suspicion: i64,
}

#[derive(Debug, Deserialize)]
struct BatchIn {
    units: Vec<UnitIn>,
}

/// The names a model may give a unit of a batch besides its number.
struct UnitNames {
    /// The random id of its fence.
    block: String,
    unit_ref: String,
}

/// The id at the end of a fenced block ([`fence`]).
fn block_id(fenced: &str) -> String {
    fenced
        .rsplit_once("id=\"")
        .and_then(|(_, t)| t.strip_suffix("\">"))
        .unwrap_or_default()
        .to_owned()
}

/// Which unit of the batch (from 0) an answer is about. Asked for `U1`, some models answer with
/// the id of the block or the unit's name. Both name one unit just as clearly, so the answer counts.
fn unit_index(id: &str, names: &[UnitNames]) -> Option<usize> {
    let id = id.trim();
    names
        .iter()
        .position(|n| !n.block.is_empty() && n.block == id || n.unit_ref == id)
        .or_else(|| {
            let digits = id.strip_prefix("Unit ").unwrap_or(id);
            let digits = digits.strip_prefix(['U', 'u']).unwrap_or(digits);
            let n: usize = digits.parse().ok()?;
            (1..=names.len()).contains(&n).then(|| n - 1)
        })
}

fn classes_of(c: &Classes) -> Vec<AgentClass> {
    let mut v = Vec::new();
    for (on, k) in [
        (c.injection, AgentClass::Injection),
        (c.authz, AgentClass::Authz),
        (c.secrets_crypto, AgentClass::SecretsCrypto),
        (c.dependencies, AgentClass::Dependencies),
        (c.configuration, AgentClass::Configuration),
        (c.business_logic, AgentClass::BusinessLogic),
    ] {
        if on {
            v.push(k);
        }
    }
    v
}

fn unit_text(root: &std::path::Path, u: &UnitAt, masker: &Masker, max: usize) -> String {
    let s = u.unit.start_line.and_then(|v| usize::try_from(v).ok());
    let e = u.unit.end_line.and_then(|v| usize::try_from(v).ok());
    let body = match snapshot::read_lines(root, &u.file.path, s, e) {
        Ok((lines, _)) => masker.apply(&snapshot::numbered(&lines)),
        Err(e) => format!("[css: the code cannot be read: {e}]"),
    };
    let (cut, _) = crate::fence::cut(&body, max);
    cut
}

pub async fn first_pass(
    agents: &LlmAgents,
    cx: &AgentContext,
    client: &llm::LlmClient,
    input: FirstPassInput,
) -> Result<FirstPassOutput, AgentError> {
    let store = agents.store.as_ref();
    let masker = masker(cx, store).await?;
    let group = AgentGroup::FirstPass;
    let mut view = View::new(store, cx.index_snapshot_id);
    let mut resolved: Vec<(String, Option<UnitAt>)> = Vec::new();
    for r in &input.unit_refs {
        let u = view.unit_by_ref(r.trim()).await?;
        resolved.push((r.clone(), u));
    }
    let mut answers: Vec<UnitRelevance> = resolved
        .iter()
        .map(|(r, u)| {
            failsafe(
                u.as_ref()
                    .map(UnitAt::unit_ref)
                    .unwrap_or_else(|| r.clone()),
            )
        })
        .collect();
    if client.has_group(group) {
        let known: Vec<usize> = resolved
            .iter()
            .enumerate()
            .filter(|(_, (_, u))| u.is_some())
            .map(|(i, _)| i)
            .collect();
        for batch in known.chunks(BATCH) {
            let mut body = String::new();
            let mut names = Vec::with_capacity(batch.len());
            for (n, i) in batch.iter().enumerate() {
                let Some(u) = &resolved[*i].1 else { continue };
                let block = fence(
                    "source",
                    &[("unit", u.unit_ref())],
                    &unit_text(&cx.source_root, u, &masker, UNIT_MAX_BYTES),
                );
                names.push(UnitNames {
                    block: block_id(&block),
                    unit_ref: u.unit_ref(),
                });
                body.push_str(&format!("Unit U{}:\n{block}\n\n", n + 1));
            }
            let rendered = prompts::render(
                prompts::get("first_pass/relevance"),
                &[("units", body.trim_end())],
                &[],
            )
            .map_err(|e| AgentError::Tool(e.to_string()))?;
            let out = run(
                cx,
                client,
                LoopSpec {
                    group,
                    rendered,
                    tools: None,
                    limits: agents.settings.limits(group),
                    input_budget: agents.settings.input_bytes(group, 100),
                },
            )
            .await?;
            let Some((_, v)) = out.answers.into_iter().next() else {
                continue;
            };
            let parsed: BatchIn = serde_json::from_value(v).map_err(|_| {
                AgentError::Llm(llm::LlmError::SchemaInvalid(
                    "the answer does not match first_pass_relevance.v1".into(),
                ))
            })?;
            let mut done = vec![false; batch.len()];
            for a in parsed.units {
                let Some(n) = unit_index(&a.id, &names) else {
                    continue;
                };
                if done[n] {
                    continue; // first answer for a unit wins
                }
                done[n] = true;
                let i = batch[n];
                answers[i] = UnitRelevance {
                    unit_ref: answers[i].unit_ref.clone(),
                    relevant_classes: classes_of(&a.classes),
                    attacker_input_reaches: a.attacker_input_reaches,
                    suspicion: a.suspicion.clamp(0, 4) as u8,
                };
            }
            let missing = done.iter().filter(|d| !**d).count();
            if missing > 0 {
                tracing::warn!(
                    missing,
                    units = done.len(),
                    "the first pass left units without an answer; they count as relevant"
                );
            }
        }
    }
    let decision = if client.has_group(AgentGroup::Decision) {
        Some(decide(cx, client, &resolved, &masker).await?)
    } else {
        None
    };
    Ok(FirstPassOutput {
        units: answers,
        decision,
    })
}

fn class_question(c: AgentClass) -> &'static str {
    match c {
        AgentClass::Injection => {
            "Is this unit relevant to injection (untrusted data reaching SQL, shell, eval, templates, HTML, file paths, outgoing requests, parsers, redirects, headers or logs)?"
        }
        AgentClass::Authz => {
            "Is this unit relevant to authentication or access control (ownership checks, roles, sessions, tokens, CSRF, mass assignment)?"
        }
        AgentClass::SecretsCrypto => {
            "Is this unit relevant to secrets or cryptography (hard-coded secrets, weak algorithms, randomness, TLS verification, password storage)?"
        }
        AgentClass::Dependencies => {
            "Does this unit use third-party packages in a way that could expose a known vulnerability?"
        }
        AgentClass::Configuration => {
            "Is this unit security-relevant configuration (CORS, headers, cookies, debug modes, permissive defaults)?"
        }
        AgentClass::BusinessLogic => {
            "Is this unit relevant to business logic flaws (prices, balances, quotas, multi-step state, races)?"
        }
    }
}

async fn decide(
    cx: &AgentContext,
    client: &llm::LlmClient,
    units: &[(String, Option<UnitAt>)],
    masker: &Masker,
) -> Result<Value, AgentError> {
    let mut questions: Vec<llm::DecisionQuestion> = AgentClass::ALL
        .iter()
        .map(|c| llm::DecisionQuestion {
            name: c.as_str().to_owned(),
            kind: "noul".into(),
            text: class_question(*c).into(),
        })
        .collect();
    questions.push(llm::DecisionQuestion {
        name: "attacker_input".into(),
        kind: "noul".into(),
        text: "Can attacker-controlled input reach this unit?".into(),
    });
    questions.push(llm::DecisionQuestion {
        name: "suspicion".into(),
        kind: "score".into(),
        text: "How likely is this unit to contain a security vulnerability?".into(),
    });
    let mut done = Vec::new();
    let mut failed = Vec::new();
    for (r, u) in units {
        if cx.cancel.is_cancelled() {
            return Err(AgentError::Cancelled);
        }
        let Some(u) = u else {
            failed.push(json!({"unit_ref": r, "error": "unknown unit"}));
            continue;
        };
        let state = fence_cut(
            "source",
            &[("unit", u.unit_ref())],
            &unit_text(&cx.source_root, u, masker, DECISION_STATE_BYTES),
            DECISION_STATE_BYTES + 512,
        );
        let rendered = prompts::render(
            prompts::get("first_pass/decision"),
            &[("unit", &state)],
            &[],
        )
        .map_err(|e| AgentError::Tool(e.to_string()))?;
        let req = llm::DecisionRequest {
            state: rendered.system,
            questions: questions.clone(),
        };
        match client.decide(req, rendered.prompt).await {
            Ok((resp, model_id)) => {
                let get = |n: &str| {
                    resp.answers
                        .iter()
                        .find(|(k, _)| k == n)
                        .map(|(_, v)| *v)
                        .unwrap_or(f64::NAN)
                };
                let relevant: Vec<&str> = AgentClass::ALL
                    .iter()
                    .filter(|c| get(c.as_str()) >= RELEVANT_FROM)
                    .map(|c| c.as_str())
                    .collect();
                let answers: serde_json::Map<String, Value> = resp
                    .answers
                    .iter()
                    .map(|(k, v)| (k.clone(), json!(v)))
                    .collect();
                done.push(json!({
                    "unit_ref": u.unit_ref(),
                    "model_id": model_id,
                    "answers": answers,
                    "relevant_classes": relevant,
                    "attacker_input_reaches": get("attacker_input") >= RELEVANT_FROM,
                    "suspicion": get("suspicion"),
                }));
            }
            Err(llm::LlmError::Cancelled) => return Err(AgentError::Cancelled),
            Err(e @ llm::LlmError::Budget(_)) => return Err(AgentError::Llm(e)),
            Err(e) => failed.push(json!({"unit_ref": u.unit_ref(), "error": e.to_string()})),
        }
    }
    Ok(json!({"units": done, "failed": failed, "relevant_from": RELEVANT_FROM}))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Found with gemma4 (2026-12-24): it answered with the random ids of the blocks, every answer
    /// was dropped, and all units kept the same failsafe.
    #[test]
    fn an_answer_may_name_the_unit_by_number_block_or_name() {
        let blocks: Vec<String> = (0..3)
            .map(|i| fence("source", &[("unit", format!("a.ts#f{i}"))], "x id=\"no\">"))
            .collect();
        let names: Vec<UnitNames> = blocks
            .iter()
            .enumerate()
            .map(|(i, b)| UnitNames {
                block: block_id(b),
                unit_ref: format!("a.ts#f{i}"),
            })
            .collect();
        for (i, b) in blocks.iter().enumerate() {
            assert!(b.contains(&format!(" id=\"{}\">\n", names[i].block)), "{b}");
            assert_eq!(unit_index(&names[i].block, &names), Some(i));
            assert_eq!(unit_index(&format!("a.ts#f{i}"), &names), Some(i));
            for id in ["U", "u", "", "Unit U"] {
                assert_eq!(unit_index(&format!(" {id}{} ", i + 1), &names), Some(i));
            }
        }
        for id in ["", "U0", "U4", "no", "a.ts#f9", "x1"] {
            assert_eq!(unit_index(id, &names), None, "{id}");
        }
    }
}
