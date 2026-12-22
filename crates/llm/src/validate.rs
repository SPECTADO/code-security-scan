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

/// Most `{` / `[` positions [`extract_json`] tries as the start of an embedded value.
const MAX_SPAN_STARTS: usize = 64;

/// The final JSON answer of a response: its text blocks joined, then [`extract_json`].
pub fn output_json(resp: &ChatResponse) -> Result<Value, Invalid> {
    let text: String = resp
        .content
        .iter()
        .filter_map(|b| match b {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    extract_json(&text)
        .ok_or_else(|| Invalid(vec!["the answer is not a single valid JSON value".into()]))
}

/// The JSON value of an answer, tolerant of the wrapping models add when no provider enforces
/// the schema (plain mode, § 35.5, ADR 0053), in this order, the first that parses wins:
///
/// 1. the whole text;
/// 2. the first Markdown code fence (```` ```json ````, ```` ```JSON ````, or no language) that
///    holds one JSON value, wherever it stands (text before or after it is ignored);
/// 3. the first balanced `{...}` in the text (strings and escapes respected), then the first
///    balanced `[...]`: an object or array with a sentence before or after it.
///
/// The value found is validated against the schema as always; a wrong pick fails validation
/// and gets the repair turn, so extraction never makes an invalid answer pass.
pub fn extract_json(text: &str) -> Option<Value> {
    let t = text.trim();
    if let Ok(v) = serde_json::from_str(t) {
        return Some(v);
    }
    let mut rest = t;
    while let Some(open) = rest.find("```") {
        let after = &rest[open + 3..];
        // The language tag runs to the end of the line.
        let body_start = after.find('\n').map_or(after.len(), |i| i + 1);
        let tag = after[..body_start].trim();
        let body = &after[body_start..];
        let Some(close) = body.find("```") else {
            break;
        };
        if (tag.is_empty() || tag.eq_ignore_ascii_case("json"))
            && let Ok(v) = serde_json::from_str(body[..close].trim())
        {
            return Some(v);
        }
        rest = &body[close + 3..];
    }
    for (open, close) in [('{', '}'), ('[', ']')] {
        for (start, _) in t.match_indices(open).take(MAX_SPAN_STARTS) {
            if let Some(end) = balanced_end(&t[start..], open, close)
                && let Ok(v) = serde_json::from_str::<Value>(&t[start..start + end])
            {
                return Some(v);
            }
        }
    }
    None
}

/// Byte length of the balanced value that `s` starts with (`s` begins with `open`), counting
/// only brackets outside JSON strings.
fn balanced_end(s: &str, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            c if c == open => depth += 1,
            c if c == close => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i + c.len_utf8());
                }
            }
            _ => {}
        }
    }
    None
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
    fn wrapped_answers_are_extracted() {
        let v = json!({"verdict": "refuted"});
        for text in [
            "{\"verdict\": \"refuted\"}",
            "```json\n{\"verdict\": \"refuted\"}\n```",
            "```JSON\n{\"verdict\": \"refuted\"}\n```",
            "```\n{\"verdict\": \"refuted\"}\n```",
            // Plain-mode shapes: a sentence before the fence, a note after it.
            "Here is my verdict:\n\n```json\n{\"verdict\": \"refuted\"}\n```\nThe sink is unreachable.",
            "```json\n{\"verdict\": \"refuted\"}\n```\n\nNote: checked the caller too.",
            // No fence: text around a bare object; braces inside strings do not end it.
            "Verdict follows. {\"verdict\": \"refuted\"} Done.",
            "I checked it.\n{\"verdict\": \"refuted\"}",
        ] {
            assert_eq!(extract_json(text), Some(v.clone()), "{text}");
        }
        let tricky =
            "Answer: {\"note\": \"a } and a { in text \\\" quoted\", \"n\": [1, {\"x\": 2}]} end";
        assert_eq!(
            extract_json(tricky),
            Some(json!({"note": "a } and a { in text \" quoted", "n": [1, {"x": 2}]}))
        );
        // A non-JSON fence is skipped for a later JSON one.
        assert_eq!(
            extract_json("```python\nx = {1: 2}\n```\n```json\n{\"verdict\": \"refuted\"}\n```"),
            Some(v.clone())
        );
        for text in ["no json here", "{\"verdict\": ", "```json\n{oops}\n```", ""] {
            assert_eq!(extract_json(text), None, "{text}");
        }
        // Text blocks are joined before extraction (a model may split prose and JSON).
        let r = ChatResponse {
            content: vec![
                ContentBlock::Text {
                    text: "Here is the verdict.".into(),
                },
                ContentBlock::Text {
                    text: "{\"verdict\": \"refuted\"}".into(),
                },
            ],
            stop_reason: StopReason::End,
            usage: None,
            temperature_applied: false,
            seed_applied: false,
        };
        assert!(check_response(&schema(), &r).is_ok());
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
