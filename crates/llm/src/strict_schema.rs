//! Fallback when a provider refuses a large strict schema (`docs/design/stage2.md` § 35.5,
//! ADR 0053).
//!
//! Providers that enforce structured output compile the JSON Schema of a strict request
//! (`response_format: json_schema` with `strict: true`, Anthropic's `output_config.format` and
//! `strict: true` tools) into a grammar with a size limit. A large schema (the Critic's
//! `critic_verdict.v1`, about 13 KB) is then refused with a 400 on **every** call, for example
//! Anthropic's "The compiled grammar is too large, which would cause performance issues.
//! Simplify your tool schemas ...", also when it arrives through an OpenAI-compatible gateway.
//!
//! The layer validates every answer against the schema locally anyway (§ 4.3), so provider-side
//! strictness is an optimisation, not a safety property:
//!
//! - [`mentions_schema_too_large`] recognises the refusal (conservative phrase list);
//!   the adapters turn it into [`crate::LlmError::StrictSchemaRefused`] (class `bad_request`, no
//!   new wire class).
//! - The client then resends the same request once on the same model in **plain mode**
//!   ([`crate::ChatModel::complete_plain`]: no provider-side schema enforcement, non-strict
//!   tools, the schema stated in the system prompt by [`plain_request`]) and validates locally
//!   as always.
//! - A model without the `json_schema` flag has no enforcement to lose, so its calls with an
//!   output schema use plain mode from the start (ADR 0058): otherwise nothing would tell it the
//!   shape of the answer.
//! - [`remember`] keeps, per process, which `(connector, model, schema identity)` refused strict
//!   mode, so later calls go to plain mode at once. The memory is bounded
//!   ([`MAX_ENTRIES`]; when full it starts over) and shared by every task of the worker; a
//!   restart forgets it, and the first call after costs one refused request again.

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Mutex, OnceLock};

use uuid::Uuid;

use crate::ChatRequest;

/// Most remembered `(connector, model, schema)` refusals; when full the memory starts over.
pub const MAX_ENTRIES: usize = 512;

/// Phrases of a provider 400 that says the schema (or the tools' schemas) is too large or too
/// complex to enforce, lower case. Kept short and specific on purpose: a broader match (for
/// example OpenAI's "Invalid schema for response_format") would hide real schema defects.
///
/// - "compiled grammar is too large": Anthropic, seen through an OpenAI-compatible gateway in
///   the owner's stack (2026-12-22) and in public reports.
/// - "schema is too complex", "too complex for compilation": Anthropic's structured-output
///   troubleshooting page ("Schema is too complex for compilation", checked 2026-12-22).
/// - "grammar is too large", "grammar too large": the same refusal in other wordings of
///   grammar-based servers.
const PHRASES: &[&str] = &[
    "compiled grammar is too large",
    "grammar is too large",
    "grammar too large",
    "schema is too complex",
    "too complex for compilation",
];

/// Whether provider text (an error message or a whole error body, also with escaped quotes as
/// a gateway wraps it) says the strict schema is too large or complex.
pub fn mentions_schema_too_large(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    PHRASES.iter().any(|p| t.contains(p))
}

/// What a refusal is remembered by: the connector, the model as sent and the schema identity
/// (output schema and tool schemas).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub connector_id: Uuid,
    pub model_name: String,
    pub schema: u64,
}

impl Key {
    /// The key of `req` on a model; `None` when the request has neither an output schema nor
    /// tools (nothing strict is sent).
    pub fn of(connector_id: Uuid, model_name: &str, req: &ChatRequest) -> Option<Self> {
        if req.output_schema.is_none() && req.tools.is_empty() {
            return None;
        }
        Some(Self {
            connector_id,
            model_name: model_name.to_owned(),
            schema: schema_identity(req),
        })
    }
}

/// A stable (per process) hash of the request's output schema and tool definitions.
pub fn schema_identity(req: &ChatRequest) -> u64 {
    let mut h = DefaultHasher::new();
    if let Some(s) = &req.output_schema {
        s.to_string().hash(&mut h);
    }
    for t in &req.tools {
        t.name.hash(&mut h);
        t.input_schema.to_string().hash(&mut h);
    }
    h.finish()
}

fn memory() -> &'static Mutex<HashSet<Key>> {
    static MEMORY: OnceLock<Mutex<HashSet<Key>>> = OnceLock::new();
    MEMORY.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Whether `key` refused strict mode before (in this process).
pub fn is_refused(key: &Key) -> bool {
    memory()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(key)
}

/// Remembers that `key` refused strict mode; true when it was not known yet (the caller logs
/// one warning line then).
pub fn remember(key: Key) -> bool {
    let mut m = memory().lock().unwrap_or_else(|e| e.into_inner());
    if m.contains(&key) {
        return false;
    }
    if m.len() >= MAX_ENTRIES {
        m.clear();
    }
    m.insert(key)
}

/// The output schema stated as an instruction, for a request whose schema no provider enforces.
pub fn schema_note(schema: &serde_json::Value) -> String {
    format!(
        "Output format: reply with only one JSON value and no other text. It must match \
         this JSON Schema exactly (every listed property present, null where allowed):\n{schema}"
    )
}

/// `system` with [`schema_note`] at the end.
pub fn with_schema_note(system: &str, schema: &serde_json::Value) -> String {
    let note = schema_note(schema);
    if system.is_empty() {
        note
    } else {
        format!("{system}\n\n{note}")
    }
}

/// The request of plain mode: the output schema (if any) stated at the end of the system
/// prompt, so a model without provider-side enforcement knows the shape. Messages, tools and
/// the schema used for local validation stay as they are.
pub fn plain_request(req: &ChatRequest) -> ChatRequest {
    let mut r = req.clone();
    if let Some(schema) = &req.output_schema {
        r.system = with_schema_note(&r.system, schema);
    }
    r
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{PromptRef, ToolDefinition};

    fn req(schema: Option<serde_json::Value>) -> ChatRequest {
        ChatRequest {
            system: "sys".into(),
            messages: vec![],
            tools: vec![],
            output_schema: schema,
            max_output_tokens: 10,
            prompt: PromptRef {
                id: "p".into(),
                version: "1.0".into(),
                hash: "a".repeat(64),
            },
        }
    }

    #[test]
    fn recognises_known_wordings_only() {
        // The gateway's wrapped text as the owner's stack showed it (escaped quotes).
        let wrapped = r#"litellm.BadRequestError: OpenrouterException - {"error":{"message":"Provider returned error","code":400,"metadata":{"raw":"{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"The compiled grammar is too large, which would cause performance issues. Simplify your tool schemas"#;
        assert!(mentions_schema_too_large(wrapped));
        assert!(mentions_schema_too_large(
            "Schema is too complex for compilation"
        ));
        for other in [
            "Invalid schema for response_format 'output': 'x' is not valid",
            "prompt is too long",
            "invalid tools",
            "Provider returned error",
        ] {
            assert!(!mentions_schema_too_large(other), "{other}");
        }
    }

    #[test]
    fn keys_follow_schema_and_tools() {
        let c = Uuid::new_v4();
        assert!(Key::of(c, "m", &req(None)).is_none());
        let a = Key::of(c, "m", &req(Some(json!({"type": "object"})))).unwrap();
        let b = Key::of(c, "m", &req(Some(json!({"type": "array"})))).unwrap();
        assert_ne!(a, b);
        let mut t = req(None);
        t.tools.push(ToolDefinition {
            name: "read_file".into(),
            description: "d".into(),
            input_schema: json!({"type": "object"}),
        });
        assert!(Key::of(c, "m", &t).is_some());
        assert!(!is_refused(&a));
        assert!(remember(a.clone()));
        assert!(!remember(a.clone()), "a second refusal is not new");
        assert!(is_refused(&a));
        assert!(!is_refused(&b));
    }

    #[test]
    fn plain_request_states_the_schema() {
        let r = plain_request(&req(Some(json!({"type": "object"}))));
        assert!(r.system.starts_with("sys\n\nOutput format"));
        assert!(r.system.contains(r#"{"type":"object"}"#));
        assert_eq!(r.output_schema, Some(json!({"type": "object"})));
        let none = plain_request(&req(None));
        assert_eq!(none.system, "sys");
    }
}
