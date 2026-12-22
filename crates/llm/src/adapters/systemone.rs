//! The decision engine of § 18 (`systemone` adapter): `POST` to the connector's decision
//! endpoint ([`crate::connector::decision_endpoint`]). A decision model is a property of the
//! model (§ 34.14): it may live on a `systemone`, `openai_compat` or `ollama` connector. Request
//! and answer shapes checked on 2026-12-21 against the providers' documentation:
//!
//! - **OpenRouter Decisions API** (what we call for an OpenRouter connector):
//!   `POST https://openrouter.ai/api/v1/decisions` (`{base}/decisions` for a base ending in
//!   `/api/v1`), model ids such as `typesafe/jev-1.16`. OpenRouter also keeps the older
//!   TypeSafe-SDK-compatible `POST /api/v1/systemone` (bare ids such as `jev-1.13`); we call it
//!   only for a `systemone` connector whose `systemone_path` names it, as the docs recommend the
//!   Decisions API for direct use.
//! - **Ollama** (>= 0.35): `POST http://host:11434/v1/systemone`, the same body; usage without
//!   cost.
//!
//! ```json
//! {"model": "..", "state": "..",
//!  "questions": {"<name>": {"type": "noul", "instructions": "..", "criteria": {"true": "..", "false": ".."}},
//!                "<name>": {"type": "score", "instructions": "..", "criteria": ["..", ".."]}}}
//! ```
//!
//! Answers are keyed by question name: `{"type": "noul", "noul": P(true)}`,
//! `{"type": "score", "score": <0..n-1>, ...}`, or `{"type": "refusal"}` (per question; it does
//! not fail the request). The parser is tolerant of shape variations (an answer list instead of a
//! map, a probability map instead of the `noul` number) and **fails closed**: a refusal, a
//! missing answer, an unexpected type, an out-of-range value, or `"truncated": true` (the
//! provider read only a prefix of the state, like an input too large for the model's context)
//! is an error, and the caller keeps the deterministic priority.

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::{
    cancellable, error_message, mentions_context_overflow, status_error, transport_error, u64_at,
};
use crate::connector::Connector;
use crate::cost::parse_decimal_scaled;
use crate::{CallContext, DecisionModel, DecisionRequest, DecisionResponse, LlmError, Usage};

/// Most questions one request carries (our own bound: OpenRouter's Decisions API states no
/// maximum; Ollama's limit).
pub const MAX_QUESTIONS: usize = 64;

/// The ordered levels of a `score` question (0-4 suspicion, § 18).
pub const SCORE_LEVELS: [&str; 5] = [
    "0: none",
    "1: low",
    "2: moderate",
    "3: high",
    "4: very high",
];

pub(crate) struct SystemOneModel {
    connector: Arc<Connector>,
    model: String,
}

impl SystemOneModel {
    pub(crate) fn new(connector: Arc<Connector>, model: String) -> Self {
        Self { connector, model }
    }
}

pub(crate) fn build_request(model: &str, req: &DecisionRequest) -> Result<Value, LlmError> {
    if req.questions.is_empty() || req.questions.len() > MAX_QUESTIONS {
        return Err(LlmError::Rejected {
            status: 0,
            message: format!("a decision request needs 1 to {MAX_QUESTIONS} questions"),
        });
    }
    let mut questions = Map::new();
    for q in &req.questions {
        let spec = match q.kind.as_str() {
            "noul" => json!({"type": "noul", "instructions": q.text,
                             "criteria": {"true": "yes", "false": "no"}}),
            "score" => json!({"type": "score", "instructions": q.text, "criteria": SCORE_LEVELS}),
            other => {
                return Err(LlmError::Rejected {
                    status: 0,
                    message: format!("unsupported decision question kind {other:?}"),
                });
            }
        };
        questions.insert(q.name.clone(), spec);
    }
    Ok(json!({"model": model, "state": req.state, "questions": questions}))
}

fn number(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::as_f64).filter(|f| f.is_finite())
}

/// One answer's value, or why it fails closed.
fn answer_value(kind: &str, a: &Value) -> Result<f64, String> {
    let ty = a.get("type").and_then(Value::as_str).unwrap_or(kind);
    if ty == "refusal" || a.get("refusal").is_some_and(|r| !r.is_null()) {
        return Err("refused".into());
    }
    if ty != kind {
        return Err(format!("unexpected answer type {ty:?}"));
    }
    match kind {
        "noul" => {
            let p = number(a.get("noul"))
                .or_else(|| number(a.pointer("/noul/probability")))
                .or_else(|| number(a.pointer("/probabilities/true")))
                .or_else(|| number(a.get("probability")))
                .ok_or("no probability")?;
            if (0.0..=1.0).contains(&p) {
                Ok(p)
            } else {
                Err("probability out of range".into())
            }
        }
        "score" => {
            let s = number(a.get("score")).ok_or("no score")?;
            let max = (SCORE_LEVELS.len() - 1) as f64;
            if (0.0..=max).contains(&s) {
                Ok(s)
            } else {
                Err("score out of range".into())
            }
        }
        _ => Err("unsupported kind".into()),
    }
}

pub(crate) fn parse_response(
    req: &DecisionRequest,
    v: &Value,
) -> Result<DecisionResponse, LlmError> {
    // The provider read only a prefix of the state: the answers may miss the unit's relevant
    // part, so this fails closed like an input too large for the model (§ 18).
    if v.get("truncated").and_then(Value::as_bool) == Some(true) {
        return Err(LlmError::ContextOverflow);
    }
    let answers = v
        .get("answers")
        .ok_or_else(|| LlmError::Transient("malformed response: no answers".into()))?;
    let mut out = Vec::with_capacity(req.questions.len());
    for q in &req.questions {
        let a = match answers {
            Value::Object(map) => map.get(&q.name),
            Value::Array(list) => list.iter().find(|a| {
                a.get("name")
                    .or_else(|| a.get("question"))
                    .and_then(Value::as_str)
                    == Some(q.name.as_str())
            }),
            _ => None,
        };
        let a = a.ok_or_else(|| LlmError::SchemaInvalid(format!("no answer for {}", q.name)))?;
        match answer_value(&q.kind, a) {
            Ok(x) => out.push((q.name.clone(), x)),
            Err(why) if why == "refused" => return Err(LlmError::Refused),
            Err(why) => return Err(LlmError::SchemaInvalid(format!("{}: {why}", q.name))),
        }
    }
    let usage = v.get("usage").filter(|u| u.is_object()).map(|u| Usage {
        input_tokens: u64_at(u, "/input_tokens").unwrap_or(0),
        output_tokens: u64_at(u, "/output_tokens").unwrap_or(0),
        cache_read_tokens: u64_at(u, "/input_tokens_details/cached_tokens").unwrap_or(0),
        cache_write_tokens: 0,
        provider_cost_micros: u
            .get("cost")
            .filter(|c| c.is_number())
            .and_then(|c| parse_decimal_scaled(&c.to_string(), 6)),
    });
    Ok(DecisionResponse {
        answers: out,
        usage,
    })
}

#[async_trait::async_trait]
impl DecisionModel for SystemOneModel {
    async fn decide(
        &self,
        req: &DecisionRequest,
        cx: &CallContext,
    ) -> Result<DecisionResponse, LlmError> {
        let c = &self.connector;
        cancellable(cx, async {
            let _permit = c.permits.acquire().await.map_err(|_| LlmError::Cancelled)?;
            let body = build_request(&self.model, req)?;
            let url = crate::connector::decision_endpoint(&c.config)?;
            let reply = c
                .http
                .post_json(&url, c.bearer(), &body)
                .await
                .map_err(transport_error)?;
            let json = reply.json();
            if reply.is_success() {
                let v =
                    json.ok_or_else(|| LlmError::Transient("malformed response body".into()))?;
                return parse_response(req, &v);
            }
            let message = c.clean(&error_message(json.as_ref()));
            // Ollama answers 400 when the state exceeds the model's context (no truncation).
            let overflow = mentions_context_overflow(&message)
                || message.to_ascii_lowercase().contains("exceeds");
            Err(status_error(&reply, message, overflow))
        })
        .await
    }
}
