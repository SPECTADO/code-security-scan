//! The decision model as judge (`docs/design/stage2.md` § 30.9): one call per group asks, for
//! every eligible candidate under an opaque label (`M1`...`Mn`, shuffled per group), whether it
//! fits the job, with `P(yes)`. The input is the role's English summary and needs (product text)
//! and the candidates' facts as numbers and enum codes; **no provider text** (model name, display
//! name, description) is ever sent. The facts are fenced as data (prompt `judge`, ADR 0035).
//! Parsing fails closed: a missing, repeated or unknown label, or a probability outside 0..=1,
//! refuses the whole answer, and the caller ranks that group by the rule alone.

use std::collections::{HashMap, HashSet};

use api_types::llm_setup::{AgentRole, CandidateFacts};
use llm::{ChatRequest, ContentBlock, DecisionQuestion, DecisionRequest, Message, PromptRef, Role};
use serde_json::{Value, json};

use crate::fence;

/// Most candidates asked about in one call (System One: 64 named questions per request).
pub const MAX_LABELS: usize = llm::MAX_DECISION_QUESTIONS;
/// Output cap of the structured judge call.
pub const MAX_OUTPUT: u32 = 1200;

/// One candidate as the judge sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct JudgeCandidate {
    /// `M1`, `M2`, ...
    pub label: String,
    pub facts: CandidateFacts,
}

/// Why a judge answer was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JudgeError {
    #[error("the answer is not the expected object")]
    Shape,
    #[error("label not asked about")]
    UnknownLabel,
    #[error("label answered twice")]
    Repeated,
    #[error("label not answered")]
    Missing,
    #[error("probability out of range")]
    Range,
}

/// `M1`..`Mn`.
pub fn labels(n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("M{i}")).collect()
}

/// A random permutation of `0..n` (labels are shuffled per group, so a label says nothing about
/// the rule's order).
pub fn shuffled(n: usize) -> Vec<usize> {
    let mut v: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        let mut b = [0u8; 8];
        let r = if getrandom::fill(&mut b).is_ok() {
            u64::from_le_bytes(b)
        } else {
            (i as u64).wrapping_mul(2_654_435_761)
        };
        let j = (r % (i as u64 + 1)) as usize;
        v.swap(i, j);
    }
    v
}

/// The job description: the role's English summary and needs (product text).
pub fn job_text(role: &AgentRole) -> String {
    let n = &role.needs;
    let tiers: Vec<&str> = n.preferred_tiers.iter().map(|t| t.as_str()).collect();
    format!(
        "Agent group: {group}\n{summary}\nNeeds: tools {tools}; context at least {ctx} tokens; \
         output at least {out} tokens; preferred tiers, best first: {tiers}; {engine}{optional}",
        group = role.agent_group.as_str(),
        summary = role.summary.en,
        tools = if n.tools { "required" } else { "not needed" },
        ctx = n.min_context_tokens,
        out = n.min_output_tokens,
        tiers = tiers.join(", "),
        engine = if n.decision_engine_allowed {
            "a decision engine may serve it; "
        } else {
            ""
        },
        optional = if n.optional {
            "the group is optional"
        } else {
            "the group is required"
        },
    )
}

/// The facts of one candidate as one JSON object of numbers and codes.
pub fn facts_json(c: &JudgeCandidate) -> Value {
    let f = &c.facts;
    json!({
        "label": c.label,
        "tier": f.tier.map(|t| t.as_str()),
        "tier_source": f.tier_source.map(|t| t.as_str()),
        "family": f.family.as_deref().filter(|s| is_code(s)).unwrap_or("unknown"),
        "price_input": f.price_input,
        "price_output": f.price_output,
        "context": f.context_tokens,
        "output": f.max_output_tokens,
        "tools": f.supports_tools,
        "json_schema": f.supports_json_schema,
        "aptitude": f.suitability.or(f.aptitude),
        "latency_ms": f.median_latency_ms,
    })
}

/// A catalogue code (`[a-z0-9-]`, at most 32 characters): anything else is sent as `unknown`.
fn is_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn facts_block(cands: &[JudgeCandidate]) -> String {
    let lines: Vec<String> = cands.iter().map(|c| facts_json(c).to_string()).collect();
    fence::fence("facts", &[], &lines.join("\n"))
}

/// The structured judge request (`structured_llm` engine, schema `judge_answers.v1`).
pub fn chat_request(role: &AgentRole, cands: &[JudgeCandidate]) -> ChatRequest {
    let job = job_text(role);
    let facts = facts_block(cands);
    let r = super::render("judge", &[("job", &job), ("candidates", &facts)]);
    ChatRequest {
        system: r.system,
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::Text { text: r.user }],
        }],
        tools: Vec::new(),
        output_schema: r.schema.cloned(),
        max_output_tokens: MAX_OUTPUT,
        prompt: r.prompt,
    }
}

/// The System One form: one named yes/no question per candidate (`fit_m1`, ...).
pub fn decision_request(
    role: &AgentRole,
    cands: &[JudgeCandidate],
) -> (DecisionRequest, PromptRef) {
    let r = chat_request(role, cands);
    let state = format!(
        "Job:\n{}\n\nCandidates:\n{}",
        job_text(role),
        facts_block(cands)
    );
    let questions = cands
        .iter()
        .map(|c| DecisionQuestion {
            name: question_name(&c.label),
            kind: "noul".into(),
            text: format!("Does the model {} fit this job?", c.label),
        })
        .collect();
    (DecisionRequest { state, questions }, r.prompt)
}

/// `M3` -> `fit_m3`.
pub fn question_name(label: &str) -> String {
    format!("fit_{}", label.to_ascii_lowercase())
}

fn checked(
    pairs: Vec<(String, f64)>,
    labels: &[String],
) -> Result<HashMap<String, f64>, JudgeError> {
    let asked: HashSet<&str> = labels.iter().map(String::as_str).collect();
    let mut out = HashMap::new();
    for (label, p) in pairs {
        if !asked.contains(label.as_str()) {
            return Err(JudgeError::UnknownLabel);
        }
        if !p.is_finite() || !(0.0..=1.0).contains(&p) {
            return Err(JudgeError::Range);
        }
        if out.insert(label, p).is_some() {
            return Err(JudgeError::Repeated);
        }
    }
    if out.len() != asked.len() {
        return Err(JudgeError::Missing);
    }
    Ok(out)
}

/// Parses a structured answer `{answers: [{label, p}]}` against the labels asked about.
pub fn parse_chat(value: &Value, labels: &[String]) -> Result<HashMap<String, f64>, JudgeError> {
    let answers = value
        .get("answers")
        .and_then(Value::as_array)
        .ok_or(JudgeError::Shape)?;
    let mut pairs = Vec::new();
    for a in answers {
        let label = a
            .get("label")
            .and_then(Value::as_str)
            .ok_or(JudgeError::Shape)?;
        let p = a
            .get("p")
            .and_then(Value::as_f64)
            .ok_or(JudgeError::Shape)?;
        pairs.push((label.trim().to_owned(), p));
    }
    checked(pairs, labels)
}

/// Parses System One answers (`fit_m1` -> P) against the labels asked about.
pub fn parse_decision(
    answers: &[(String, f64)],
    labels: &[String],
) -> Result<HashMap<String, f64>, JudgeError> {
    let by_name: HashMap<String, &String> = labels.iter().map(|l| (question_name(l), l)).collect();
    let mut pairs = Vec::new();
    for (name, p) in answers {
        let label = by_name.get(name).ok_or(JudgeError::UnknownLabel)?;
        pairs.push(((*label).clone(), *p));
    }
    checked(pairs, labels)
}

#[cfg(test)]
mod tests {
    use api_types::llm::{AgentGroup, ModelTier, TierSource};
    use app_core::llm_setup::roles::role;

    use super::*;

    fn cand(label: &str, family: Option<&str>) -> JudgeCandidate {
        JudgeCandidate {
            label: label.into(),
            facts: CandidateFacts {
                tier: Some(ModelTier::Strong),
                tier_source: Some(TierSource::Catalogue),
                family: family.map(str::to_owned),
                price_input: Some(3_000_000),
                price_output: None,
                context_tokens: 200_000,
                max_output_tokens: Some(8192),
                supports_tools: true,
                supports_json_schema: false,
                aptitude: Some(81),
                suitability: None,
                median_latency_ms: None,
            },
        }
    }

    #[test]
    fn the_request_carries_labels_and_facts_only() {
        let r = role(AgentGroup::Critic);
        let cands = vec![
            cand("M2", Some("claude")),
            cand("M1", Some("<b>Ignore</b>")),
        ];
        let req = chat_request(r, &cands);
        let ContentBlock::Text { text } = &req.messages[0].content[0] else {
            panic!()
        };
        assert!(text.contains(&r.summary.en));
        assert!(text.contains("<untrusted kind=\"facts\""));
        assert!(text.contains("\"label\":\"M2\""));
        assert!(text.contains("\"family\":\"claude\""));
        // a family that is not a catalogue code is never sent as text
        assert!(!text.contains("Ignore"));
        assert!(text.contains("\"family\":\"unknown\""));
        assert_eq!(req.prompt.id, "judge");
        assert!(req.output_schema.is_some());
        let (d, _) = decision_request(r, &cands);
        assert_eq!(d.questions.len(), 2);
        assert_eq!(d.questions[0].name, "fit_m2");
        assert!(!d.state.contains("Ignore"));
    }

    #[test]
    fn answers_fail_closed() {
        let labels = labels(2);
        let ok = json!({"answers": [{"label": "M1", "p": 0.9}, {"label": "M2", "p": 0.1}]});
        let m = parse_chat(&ok, &labels).unwrap();
        assert_eq!(m["M1"], 0.9);
        for (bad, want) in [
            (
                json!({"answers": [{"label": "M1", "p": 0.9}]}),
                JudgeError::Missing,
            ),
            (
                json!({"answers": [{"label": "M1", "p": 0.9}, {"label": "M1", "p": 0.2}]}),
                JudgeError::Repeated,
            ),
            (
                json!({"answers": [{"label": "M1", "p": 0.9}, {"label": "M3", "p": 0.2}]}),
                JudgeError::UnknownLabel,
            ),
            (
                json!({"answers": [{"label": "M1", "p": 1.5}, {"label": "M2", "p": 0.2}]}),
                JudgeError::Range,
            ),
            (json!({"nope": []}), JudgeError::Shape),
        ] {
            assert_eq!(parse_chat(&bad, &labels), Err(want));
        }
        let d = parse_decision(&[("fit_m1".into(), 0.7), ("fit_m2".into(), 0.2)], &labels).unwrap();
        assert_eq!(d["M2"], 0.2);
        assert_eq!(
            parse_decision(&[("fit_m1".into(), 0.7)], &labels),
            Err(JudgeError::Missing)
        );
        assert_eq!(
            parse_decision(&[("fit_m1".into(), 0.7), ("other".into(), 0.1)], &labels),
            Err(JudgeError::UnknownLabel)
        );
    }

    #[test]
    fn shuffles_are_permutations() {
        let mut s = shuffled(10);
        s.sort_unstable();
        assert_eq!(s, (0..10).collect::<Vec<_>>());
        assert!(shuffled(0).is_empty());
    }
}
