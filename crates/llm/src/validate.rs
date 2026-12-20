//! Local JSON Schema validation of agent output (§ 4.3). `jsonschema` is built without default
//! features, so a schema can trigger neither HTTP nor file retrieval; a remote `$ref` fails to
//! compile.

use serde_json::Value;

use crate::{ChatResponse, ContentBlock, LlmError, StopReason};

/// Most validation errors reported back in a repair turn.
const MAX_ERRORS: usize = 20;

/// Why an output is invalid, as text that is safe to send back to the model: instance paths
/// and schema rules only, never the offending values (§ 4.3: "never the raw content").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid(pub Vec<String>);

impl Invalid {
    pub fn summary(&self) -> String {
        self.0.join("; ")
    }
}

/// Validates `output` against `schema`.
pub fn check(schema: &Value, output: &Value) -> Result<(), Invalid> {
    let validator = jsonschema::validator_for(schema).map_err(|e| {
        Invalid(vec![format!(
            "the output schema does not compile: {}",
            e.masked()
        )])
    })?;
    let errors: Vec<String> = validator
        .iter_errors(output)
        .take(MAX_ERRORS)
        .map(|e| {
            let path = e.instance_path().to_string();
            let path = if path.is_empty() {
                "/".to_owned()
            } else {
                path
            };
            format!("at {path}: {}", e.masked())
        })
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(Invalid(errors))
    }
}

/// The final JSON answer of a response: its text blocks joined, a Markdown code fence removed.
pub fn output_json(resp: &ChatResponse) -> Result<Value, Invalid> {
    let text: String = resp
        .content
        .iter()
        .filter_map(|b| match b {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    let mut t = text.trim();
    if let Some(rest) = t.strip_prefix("```") {
        let rest = rest.strip_prefix("json").unwrap_or(rest);
        t = rest.strip_suffix("```").unwrap_or(rest).trim();
    }
    serde_json::from_str(t)
        .map_err(|_| Invalid(vec!["the answer is not a single valid JSON value".into()]))
}

/// Validates a final response against the request's schema. A tool-use turn is not a final
/// answer and is not validated; a truncated answer is invalid.
pub fn check_response(schema: &Value, resp: &ChatResponse) -> Result<(), Invalid> {
    match resp.stop_reason {
        StopReason::ToolUse => Ok(()),
        StopReason::MaxTokens => Err(Invalid(vec![
            "the answer was cut off at the output token limit; answer more concisely".into(),
        ])),
        _ => check(schema, &output_json(resp)?),
    }
}

/// Validates `output` against `schema` with the local validator (no remote `$ref`s).
pub fn validate_output(schema: &Value, output: &Value) -> Result<(), LlmError> {
    check(schema, output).map_err(|e| LlmError::SchemaInvalid(e.summary()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn schema() -> Value {
        json!({"type": "object", "required": ["verdict"], "additionalProperties": false,
               "properties": {"verdict": {"enum": ["exploitable", "refuted"]}}})
    }

    #[test]
    fn errors_name_paths_and_rules_but_not_values() {
        assert!(check(&schema(), &json!({"verdict": "refuted"})).is_ok());
        let e = check(&schema(), &json!({"verdict": "SECRET-VALUE-123"})).unwrap_err();
        assert!(e.summary().contains("/verdict"), "{e:?}");
        assert!(!e.summary().contains("SECRET-VALUE-123"), "{e:?}");
        assert!(check(&schema(), &json!({})).is_err());
    }

    #[test]
    fn remote_refs_are_never_fetched() {
        let s = json!({"$ref": "https://example.invalid/schema.json"});
        assert!(check(&s, &json!(1)).is_err());
        let s = json!({"$ref": "file:///etc/passwd"});
        assert!(check(&s, &json!(1)).is_err());
    }

    #[test]
    fn fenced_answers_are_accepted() {
        let r = ChatResponse {
            content: vec![ContentBlock::Text {
                text: "```json\n{\"verdict\": \"refuted\"}\n```".into(),
            }],
            stop_reason: StopReason::End,
            usage: None,
            temperature_applied: false,
            seed_applied: false,
        };
        assert!(check_response(&schema(), &r).is_ok());
    }
}
