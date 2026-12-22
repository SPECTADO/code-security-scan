//! Provider adapters (§ 4.2). Each turns a provider-neutral [`crate::ChatRequest`] into one HTTP
//! request and the answer back into a [`crate::ChatResponse`]; the retry, fallback, budget and
//! validation rules live in [`crate::LlmClient`], not here.

pub(crate) mod anthropic;
pub(crate) mod ollama;
pub(crate) mod openai;
pub(crate) mod systemone;

use serde_json::Value;
use std::future::Future;

use crate::http::{Reply, TransportError};
use crate::secret::ApiKey;
use crate::{CallContext, LlmError};

/// Makes a provider-supplied message safe to keep (§ 33.2): the key scrubbed, key-like strings
/// redacted, URLs cut to scheme and host, control characters removed, length bounded
/// ([`crate::provider_error::sanitize`]).
pub(crate) fn clean_message(raw: &str, key: Option<&ApiKey>) -> String {
    crate::provider_error::sanitize(raw, key)
}

pub(crate) fn transport_error(e: TransportError) -> LlmError {
    match e {
        TransportError::Blocked(m) => LlmError::Blocked(m),
        TransportError::Timeout => LlmError::Transient("timeout".into()),
        TransportError::Connect(m) => LlmError::Transient(m),
        TransportError::TooLarge => LlmError::Rejected {
            status: 0,
            message: "response body too large".into(),
        },
        TransportError::Other(m) => LlmError::Transient(m),
    }
}

/// The provider's error message from a JSON error body (`{"error": {"message": ..}}`,
/// `{"error": ".."}`, `{"message": ..}`), or a generic one.
pub(crate) fn error_message(body: Option<&Value>) -> String {
    let Some(v) = body else {
        return "no error details".into();
    };
    if let Some(m) = v.pointer("/error/message").and_then(Value::as_str) {
        return m.to_owned();
    }
    if let Some(m) = v.get("error").and_then(Value::as_str) {
        return m.to_owned();
    }
    if let Some(m) = v.get("message").and_then(Value::as_str) {
        return m.to_owned();
    }
    "no error details".into()
}

/// Classifies a non-success status (§ 4.4, § 33.2): a provider body that names missing credit,
/// moderation or an unknown model gives [`LlmError::Provider`] with that class (not retried);
/// otherwise 429 rate limited (with `Retry-After`), 408 and 5xx transient, 413 and recognised
/// context overflows `ContextOverflow`, everything else rejected (not retried on the same model).
pub(crate) fn status_error(reply: &Reply, message: String, context_overflow: bool) -> LlmError {
    // § 35.5: a refused strict schema, matched on the whole raw body (a gateway wraps the
    // provider's text, and the sanitised message is cut to 300 characters).
    if matches!(reply.status, 400 | 422)
        && crate::strict_schema::mentions_schema_too_large(&String::from_utf8_lossy(&reply.body))
    {
        return strict_refused(reply.status, &message);
    }
    // A decision model asked on the chat endpoint (§ 34.14): its own harmless error, so the
    // evaluation can say "mark it as a decision model" instead of a generic bad request.
    if reply.status == 400 && crate::provider_error::mentions_decision_model(&message) {
        return LlmError::DecisionModel { status: 400 };
    }
    if (400..=499).contains(&reply.status)
        && let Some(class) =
            crate::provider_error::provider_signal(reply.status, reply.json().as_ref(), &message)
    {
        return LlmError::Provider {
            status: reply.status,
            class,
            message,
        };
    }
    match reply.status {
        429 => LlmError::RateLimited {
            retry_after_ms: reply.retry_after.map(|d| d.as_millis() as u64),
            message,
        },
        408 | 500..=599 => LlmError::Transient(format!("HTTP {}: {message}", reply.status)),
        413 => LlmError::ContextOverflow,
        400 if context_overflow => LlmError::ContextOverflow,
        300..=399 => LlmError::Rejected {
            status: reply.status,
            message: "redirect not followed".into(),
        },
        s => LlmError::Rejected { status: s, message },
    }
}

/// [`LlmError::StrictSchemaRefused`] with the sanitised provider message behind a fixed prefix.
pub(crate) fn strict_refused(status: u16, message: &str) -> LlmError {
    LlmError::StrictSchemaRefused {
        status,
        message: crate::provider_error::sanitize(
            &format!("strict schema refused: {message}"),
            None,
        ),
    }
}

/// Whether a provider message says the input was too long for the model.
pub(crate) fn mentions_context_overflow(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    [
        "context length",
        "context_length",
        "context window",
        "maximum context",
        "prompt is too long",
        "too many tokens",
        "input is too long",
        "exceeds the context",
        "context limit",
    ]
    .iter()
    .any(|p| m.contains(p))
}

/// Runs `fut` unless the call is cancelled first.
pub(crate) async fn cancellable<T>(
    cx: &CallContext,
    fut: impl Future<Output = Result<T, LlmError>>,
) -> Result<T, LlmError> {
    if cx.cancel.is_cancelled() {
        return Err(LlmError::Cancelled);
    }
    tokio::select! {
        biased;
        () = cx.cancel.cancelled() => Err(LlmError::Cancelled),
        r = fut => r,
    }
}

/// Non-negative integer field.
pub(crate) fn u64_at(v: &Value, pointer: &str) -> Option<u64> {
    v.pointer(pointer).and_then(Value::as_u64)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn messages_are_scrubbed_and_bounded() {
        let k = ApiKey::new("sk-abcdef123456");
        let m = clean_message("Incorrect API key provided: sk-abcdef123456\n", Some(&k));
        assert!(!m.contains("sk-abcdef123456"));
        assert!(!m.contains('\n'));
        let long = "x".repeat(1000);
        assert!(
            clean_message(&long, None).chars().count()
                <= crate::provider_error::MAX_MESSAGE_CHARS + 1
        );
    }

    #[test]
    fn statuses_are_classified() {
        let r = |status, retry| Reply {
            status,
            retry_after: retry,
            body: vec![],
        };
        assert!(matches!(
            status_error(&r(429, Some(Duration::from_secs(7))), "x".into(), false),
            LlmError::RateLimited {
                retry_after_ms: Some(7000),
                ..
            }
        ));
        assert!(matches!(
            status_error(&r(529, None), "x".into(), false),
            LlmError::Transient(_)
        ));
        assert!(matches!(
            status_error(&r(413, None), "x".into(), false),
            LlmError::ContextOverflow
        ));
        assert!(matches!(
            status_error(&r(400, None), "x".into(), true),
            LlmError::ContextOverflow
        ));
        assert!(matches!(
            status_error(&r(401, None), "x".into(), false),
            LlmError::Rejected { status: 401, .. }
        ));
        assert!(matches!(
            status_error(&r(302, None), "x".into(), false),
            LlmError::Rejected { status: 302, .. }
        ));
        // OpenRouter's answer for a decision model on chat/completions (2026-12-21).
        let msg = "typesafe/jev-1.16 is a decisions model and cannot be used with the \
                   chat/completions endpoint. Use the /api/v1/decisions endpoint instead.";
        let e = status_error(&r(400, None), msg.into(), false);
        assert_eq!(e, LlmError::DecisionModel { status: 400 });
        let f = crate::provider_error::classify(&e).unwrap();
        assert_eq!(f.class, api_types::llm::LlmErrorClass::BadRequest);
        assert_eq!(f.http_status, Some(400));
        assert!(f.message.is_none(), "no provider text is kept for it");
    }
}
