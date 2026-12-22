//! Error classes of failed provider calls and the sanitiser of provider text
//! (`docs/design/stage2.md` § 33.2, ADR 0047).
//!
//! - [`classify`] turns an [`LlmError`] into a [`CallFailure`]: the typed class stored in
//!   `llm_calls.error_class` (and `llm_probe_results.error_class`), the HTTP status when the
//!   provider answered and the sanitised provider message. Errors that are not provider failures
//!   (cancellation, budget, schema, a model's refusal, no model in rotation) give `None`.
//! - [`sanitize`] makes provider text safe to store and log: the connector's key scrubbed,
//!   key-like strings redacted, URLs cut to scheme and host, control characters removed, at most
//!   [`MAX_MESSAGE_CHARS`] characters plus an ellipsis.
//!
//! The adapters keep the provider-specific signals (error `code`/`type` fields, a few fixed
//! phrases) when they build the error ([`provider_signal`]), so this module never re-reads a
//! body. The connector test (`jobs`) and the model listing (`listing`) derive their coarser
//! wire classes from [`classify`].

use api_types::llm::LlmErrorClass;
use serde_json::Value;

use crate::LlmError;
use crate::secret::ApiKey;

/// Longest sanitised message kept (characters, before the ellipsis); the column allows 400.
pub const MAX_MESSAGE_CHARS: usize = 300;

/// What replaces a key-like string.
pub const REDACTED: &str = "[redacted]";

/// One failed provider call, as recorded (§ 33.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallFailure {
    pub class: LlmErrorClass,
    /// The provider's HTTP status (100..=599); `None` when no HTTP answer arrived or the status
    /// is not known (a local refusal, a connection failure, a recognised context overflow).
    pub http_status: Option<u16>,
    /// Sanitised provider (or transport) message; `None` when empty.
    pub message: Option<String>,
}

impl CallFailure {
    fn new(class: LlmErrorClass, status: Option<u16>, message: Option<&str>) -> Self {
        Self {
            class,
            http_status: status.filter(|s| (100..=599).contains(s)),
            message: message.map(|m| sanitize(m, None)).filter(|m| !m.is_empty()),
        }
    }
}

/// The class, status and sanitised message of a failed call; `None` for errors that are not
/// provider failures (`Cancelled`, `Budget`, `SchemaInvalid`, `Refused`, `OutOfRotation`,
/// `Exhausted`, `NoModel`, `NotImplemented`).
pub fn classify(e: &LlmError) -> Option<CallFailure> {
    use LlmErrorClass as C;
    let f = CallFailure::new;
    Some(match e {
        LlmError::Blocked(m) => f(C::BlockedByNetworkPolicy, None, Some(m)),
        LlmError::Provider {
            status,
            class,
            message,
        } => f(*class, Some(*status), Some(message)),
        LlmError::ContextOverflow => f(C::ContextOverflow, None, None),
        LlmError::RateLimited { message, .. } => f(C::RateLimited, Some(429), Some(message)),
        LlmError::Rejected { status, message } => {
            let class = match *status {
                402 => C::InsufficientCredit,
                401 => C::Auth,
                403 if mentions_content_policy(message) => C::ContentPolicy,
                403 => C::Auth,
                404 => C::ModelNotFound,
                400 if mentions_insufficient_credit(message) => C::InsufficientCredit,
                400 if mentions_model_not_found(message) => C::ModelNotFound,
                400 if mentions_content_policy(message) => C::ContentPolicy,
                400 | 413 | 422 => C::BadRequest,
                // A local refusal (status 0), a redirect not followed, any other status.
                _ => C::Other,
            };
            f(class, Some(*status), Some(message))
        }
        LlmError::Transient(m) => transient(m),
        // The provider's answer is `bad_request` (it answered: never counts against health); a
        // local refusal before any call is ours (`other`, neutral), like `Rejected` status 0.
        LlmError::DecisionModel { status: 0 } => f(C::Other, None, None),
        LlmError::DecisionModel { status } => f(C::BadRequest, Some(*status), None),
        // § 35.5: the provider answered (never counts against health); the specific reason is
        // the message's "strict schema refused" prefix, not a new class.
        LlmError::StrictSchemaRefused { status, message } => {
            f(C::BadRequest, Some(*status), Some(message))
        }
        LlmError::NotImplemented(_)
        | LlmError::Budget(_)
        | LlmError::Cancelled
        | LlmError::SchemaInvalid(_)
        | LlmError::Refused
        | LlmError::Exhausted(_)
        | LlmError::NoModel(_)
        | LlmError::OutOfRotation { .. } => return None,
    })
}

/// The coarser class of the connector test (§ 21.1 `last_test_details.error_class`) and the
/// model listing (§ 30.3 `ModelListError`), derived from [`classify`] so the two cannot drift:
/// `blocked_by_network_policy`, `timeout`, `unavailable`, `rate_limited`, `unauthorised`,
/// `not_found`, `rejected` or `error`.
pub fn coarse_class(e: &LlmError) -> &'static str {
    use LlmErrorClass as C;
    let Some(f) = classify(e) else {
        return "error";
    };
    match f.class {
        C::BlockedByNetworkPolicy => "blocked_by_network_policy",
        C::Timeout => "timeout",
        C::Connection | C::ServerError | C::MalformedResponse => "unavailable",
        C::Other if matches!(e, LlmError::Transient(_)) => "unavailable",
        C::RateLimited => "rate_limited",
        C::Auth => "unauthorised",
        C::ModelNotFound => "not_found",
        C::InsufficientCredit
        | C::ContentPolicy
        | C::BadRequest
        | C::ContextOverflow
        | C::Other => "rejected",
    }
}

/// The class of a retryable failure, from the texts the transport and the adapters produce.
fn transient(m: &str) -> CallFailure {
    use LlmErrorClass as C;
    let f = CallFailure::new;
    match m {
        "timeout" => f(C::Timeout, None, None),
        "connection failed" | "request failed" | "response body interrupted" => {
            f(C::Connection, None, Some(m))
        }
        _ => {
            // `adapters::status_error`: "HTTP <status>: <message>" for 408 and 5xx.
            if let Some(rest) = m.strip_prefix("HTTP ")
                && let Some((code, msg)) = rest.split_once(": ")
                && let Ok(status) = code.parse::<u16>()
            {
                return f(C::ServerError, Some(status), Some(msg));
            }
            if m.starts_with("malformed response") {
                return f(C::MalformedResponse, None, Some(m));
            }
            // An error embedded in a success answer with no client-error code.
            if let Some(msg) = m.strip_prefix("provider error: ") {
                return f(C::ServerError, None, Some(msg));
            }
            f(C::Other, None, Some(m))
        }
    }
}

/// `code` / `type` values (lower case) that say the key's credit, quota or spending budget is
/// used up, whatever the status (§ 33.2): OpenAI `insufficient_quota` (sent as 429), Anthropic
/// `billing_error`, OpenRouter `insufficient_credits`, and the LiteLLM proxy's budget errors
/// (`budget_exceeded`, and its exception names `ExceededBudget` / `BudgetExceededError`, which a
/// LiteLLM gateway sends as 400, 401 or 429).
const CREDIT_CODES: &[&str] = &[
    "insufficient_quota",
    "billing_error",
    "insufficient_credits",
    "budget_exceeded",
    "exceeded_budget",
    "exceededbudget",
    "budgetexceedederror",
    "exceededtokenbudget",
];

/// The class a provider's error body names beyond what its status says (§ 33.2): missing credit
/// or a used-up spending budget sent as 429, 401 or 400, moderation, an unknown model sent as 400. `code` and `type` fields first
/// (OpenAI `insufficient_quota`, Anthropic `billing_error`, OpenRouter/OpenAI moderation
/// codes, `model_not_found`), then a fixed phrase list. `None` when the status alone decides.
pub(crate) fn provider_signal(
    status: u16,
    body: Option<&Value>,
    message: &str,
) -> Option<LlmErrorClass> {
    use LlmErrorClass as C;
    let field = |p: &str| {
        body.and_then(|b| b.pointer(p))
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
    };
    let codes: Vec<String> = ["/error/code", "/error/type", "/code", "/type"]
        .iter()
        .filter_map(|p| field(p))
        .collect();
    let has = |names: &[&str]| codes.iter().any(|c| names.contains(&c.as_str()));
    if has(CREDIT_CODES)
        || (matches!(status, 400 | 401 | 403 | 429) && mentions_insufficient_credit(message))
    {
        return Some(C::InsufficientCredit);
    }
    if matches!(status, 400 | 403)
        && (has(&[
            "moderation",
            "content_policy_violation",
            "content_filter",
            "content_policy",
        ]) || mentions_content_policy(message))
    {
        return Some(C::ContentPolicy);
    }
    if status == 400 && (has(&["model_not_found"]) || mentions_model_not_found(message)) {
        return Some(C::ModelNotFound);
    }
    None
}

fn contains_any(message: &str, phrases: &[&str]) -> bool {
    let m = message.to_ascii_lowercase();
    phrases.iter().any(|p| m.contains(p))
}

/// Missing credit, quota or spending budget (OpenAI "You exceeded your current quota",
/// Anthropic "Your credit balance is too low", OpenRouter "Insufficient credits", the LiteLLM
/// proxy's "Budget has been exceeded! ... Max budget: ..." and "ExceededBudget: ... over
/// budget"). A plain rate limit ("Rate limit reached", "too many requests") matches none.
pub(crate) fn mentions_insufficient_credit(message: &str) -> bool {
    contains_any(
        message,
        &[
            "credit balance is too low",
            "insufficient credit",
            "insufficient_quota",
            "exceeded your current quota",
            "insufficient balance",
            "insufficient funds",
            "requires more credits",
            "out of credits",
            "budget has been exceeded",
            "budget exceeded",
            "budget_exceeded",
            "exceededbudget",
            "exceeded budget",
            "exceeded the budget",
            "over budget",
            "max budget",
        ],
    )
}

/// The provider's moderation refused the input.
pub(crate) fn mentions_content_policy(message: &str) -> bool {
    contains_any(
        message,
        &[
            "content policy",
            "content_policy",
            "moderation",
            "flagged",
            "safety system",
        ],
    )
}

/// The model does not exist or is not available to the key.
/// The provider says the model is a decision model its chat endpoint does not serve (OpenRouter,
/// 2026-12-21: "typesafe/jev-1.16 is a decisions model and cannot be used with the
/// chat/completions endpoint. Use the /api/v1/decisions endpoint instead.").
pub(crate) fn mentions_decision_model(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("is a decisions model")
        || m.contains("is a decision model")
        || (m.contains("/decisions") && m.contains("chat/completions"))
}

pub(crate) fn mentions_model_not_found(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("model_not_found")
        || (m.contains("model")
            && (m.contains("does not exist")
                || m.contains("not found")
                || m.contains("not a valid model")))
}

/// Characters a key-like run is made of.
fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Prefixes that mark a token as a credential whatever its length.
const KEY_PREFIXES: [&str; 7] = ["sk-", "sk_", "pk-", "AIza", "ghp_", "gho_", "xox"];

/// Makes provider text safe to store and log (§ 33.2): `key` scrubbed, URLs cut to scheme and
/// host, `Bearer` tokens and key-like runs redacted, control characters replaced by spaces,
/// surrounding whitespace trimmed, at most [`MAX_MESSAGE_CHARS`] characters plus `…`.
pub fn sanitize(raw: &str, key: Option<&ApiKey>) -> String {
    let scrubbed = match key {
        Some(k) => k.scrub(raw),
        None => raw.to_owned(),
    };
    let no_control: String = scrubbed
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let urls = cut_urls(&no_control);
    let bearer = redact_bearer(&urls);
    let labelled = redact_labelled(&bearer);
    let masked = redact_masked_keys(&labelled);
    let redacted = redact_key_like(&masked);
    let trimmed = redacted.trim();
    let mut out: String = trimmed.chars().take(MAX_MESSAGE_CHARS).collect();
    if trimmed.chars().count() > MAX_MESSAGE_CHARS {
        out.push('…');
    }
    out
}

/// `http(s)://user@host:port/path?q` -> `http(s)://host:port`.
fn cut_urls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    loop {
        let lower = rest.to_ascii_lowercase();
        let at = match (lower.find("https://"), lower.find("http://")) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => {
                out.push_str(rest);
                return out;
            }
        };
        out.push_str(&rest[..at]);
        let scheme_len = if lower[at..].starts_with("https://") {
            8
        } else {
            7
        };
        let after = &rest[at + scheme_len..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
            .unwrap_or(after.len());
        let url = &after[..end];
        let authority = url.split(['/', '?', '#']).next().unwrap_or("");
        let host = authority.rsplit('@').next().unwrap_or("");
        out.push_str(&rest[at..at + scheme_len]);
        out.push_str(host);
        rest = &after[end..];
    }
}

/// `Bearer <token>` -> `Bearer [redacted]` (case-insensitive).
fn redact_bearer(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    loop {
        let Some(at) = rest.to_ascii_lowercase().find("bearer ") else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..at + 7]);
        let after = &rest[at + 7..];
        let end = after.find(char::is_whitespace).unwrap_or(after.len());
        if end > 0 {
            out.push_str(REDACTED);
        }
        rest = &after[end..];
    }
}

/// Labels whose value names a key, a key's owner or a team (lower case): a gateway such as the
/// LiteLLM proxy quotes them in its messages ("Budget has been exceeded! Key=<key alias>
/// (sk-...abcd)", "ExceededBudget: User=<user id> over budget"). `=` follows any of them; `:`
/// only the key labels, so "Max budget: 100.0" or "Error: ..." stay readable.
const VALUE_LABELS: &[(&str, bool)] = &[
    ("key", true),
    ("api_key", true),
    ("api-key", true),
    ("apikey", true),
    ("key_alias", true),
    ("key_name", true),
    ("token", true),
    ("user_api_key_alias", true),
    ("user", false),
    ("user_id", false),
    ("end_user", false),
    ("team", false),
    ("team_id", false),
    ("team_alias", false),
    ("org", false),
    ("organization", false),
];

/// `Key=<value>`, `api_key: <value>`, `"key_alias": "<value>"`, `User=<value>` and the other
/// [`VALUE_LABELS`] -> the label kept, the value [`REDACTED`] (case-insensitive; the label must
/// start a word). The value ends at whitespace, a quote or `,;()[]{}<>` after its first character
/// (a value written in angle brackets or quotes is redacted whole).
fn redact_labelled(s: &str) -> String {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let starts_word = i == 0 || !word(chars[i - 1]);
        let mut matched = None;
        if starts_word && word(chars[i]) {
            let mut j = i;
            while j < chars.len() && word(chars[j]) {
                j += 1;
            }
            let label: String = chars[i..j].iter().collect::<String>().to_ascii_lowercase();
            if let Some((_, colon_too)) = VALUE_LABELS.iter().find(|(l, _)| *l == label) {
                // Optional closing quote of a JSON key, spaces, the separator, spaces.
                let mut k = j;
                if k < chars.len() && chars[k] == '"' {
                    k += 1;
                }
                while k < chars.len() && chars[k] == ' ' {
                    k += 1;
                }
                let sep_ok =
                    k < chars.len() && (chars[k] == '=' || (*colon_too && chars[k] == ':'));
                if sep_ok {
                    k += 1;
                    while k < chars.len() && chars[k] == ' ' {
                        k += 1;
                    }
                    let open = chars.get(k).copied();
                    let close = match open {
                        Some('"') => Some('"'),
                        Some('\'') => Some('\''),
                        Some('<') => Some('>'),
                        _ => None,
                    };
                    let value_start = if close.is_some() { k + 1 } else { k };
                    let mut e = value_start;
                    match close {
                        Some(c) => {
                            while e < chars.len() && chars[e] != c {
                                e += 1;
                            }
                        }
                        None => {
                            while e < chars.len()
                                && !chars[e].is_whitespace()
                                && !matches!(
                                    chars[e],
                                    '"' | '\''
                                        | ','
                                        | ';'
                                        | '('
                                        | ')'
                                        | '['
                                        | ']'
                                        | '{'
                                        | '}'
                                        | '<'
                                        | '>'
                                )
                            {
                                e += 1;
                            }
                        }
                    }
                    if e > value_start {
                        matched = Some((value_start, e));
                    }
                }
            }
        }
        match matched {
            Some((value_start, value_end)) => {
                out.extend(&chars[i..value_start]);
                out.push_str(REDACTED);
                i = value_end;
            }
            None => {
                out.push(chars[i]);
                i += 1;
            }
        }
    }
    out
}

/// A masked key a provider prints back (`sk-...abcd`, `sk-proj-****abcd`, `sk-…abcd`): a token
/// that starts a word with a [`KEY_PREFIXES`] prefix, followed by key characters and the mask
/// characters `.`, `*` and `…`, becomes [`REDACTED`] whole, so not even the last characters of
/// a key are kept.
fn redact_masked_keys(s: &str) -> String {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let part = |c: char| word(c) || matches!(c, '.' | '*' | '…');
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let starts_word = i == 0 || !word(chars[i - 1]);
        let rest: String = chars[i..chars.len().min(i + 8)].iter().collect();
        if starts_word && let Some(p) = KEY_PREFIXES.iter().find(|p| rest.starts_with(**p)) {
            let mut e = i + p.chars().count();
            while e < chars.len() && part(chars[e]) {
                e += 1;
            }
            // Only a token with a mask in it is handled here; the rest is redact_key_like's.
            let token: String = chars[i..e].iter().collect();
            let token = token.trim_end_matches('.');
            if token.contains(['*', '…']) || token.contains("..") {
                out.push_str(REDACTED);
                i += token.chars().count();
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Runs of 20 or more `[A-Za-z0-9_-]` with a letter and a digit, and runs starting with a known
/// credential prefix, become [`REDACTED`].
fn redact_key_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if !run.is_empty() {
            let long = run.chars().count() >= 20
                && run.chars().any(|c| c.is_ascii_alphabetic())
                && run.chars().any(|c| c.is_ascii_digit());
            let prefixed = KEY_PREFIXES
                .iter()
                .any(|p| run.starts_with(p) && run.len() > p.len());
            if long || prefixed {
                out.push_str(REDACTED);
            } else {
                out.push_str(run);
            }
            run.clear();
        }
    };
    for c in s.chars() {
        if is_key_char(c) {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use LlmErrorClass as C;

    fn rejected(status: u16, message: &str) -> LlmError {
        LlmError::Rejected {
            status,
            message: message.into(),
        }
    }

    fn class(e: &LlmError) -> Option<LlmErrorClass> {
        classify(e).map(|f| f.class)
    }

    #[test]
    fn classes_by_status_and_text() {
        assert_eq!(
            classify(&rejected(402, "Insufficient credits")),
            Some(CallFailure {
                class: C::InsufficientCredit,
                http_status: Some(402),
                message: Some("Insufficient credits".into()),
            })
        );
        assert_eq!(class(&rejected(401, "bad key")), Some(C::Auth));
        assert_eq!(class(&rejected(403, "forbidden")), Some(C::Auth));
        assert_eq!(
            class(&rejected(403, "Your input was flagged by moderation")),
            Some(C::ContentPolicy)
        );
        assert_eq!(
            class(&rejected(404, "no such model")),
            Some(C::ModelNotFound)
        );
        assert_eq!(
            class(&rejected(
                400,
                "Your credit balance is too low to access the Anthropic API."
            )),
            Some(C::InsufficientCredit)
        );
        assert_eq!(
            class(&rejected(400, "The model `gpt-9` does not exist")),
            Some(C::ModelNotFound)
        );
        assert_eq!(class(&rejected(400, "invalid tools")), Some(C::BadRequest));
        assert_eq!(class(&rejected(422, "x")), Some(C::BadRequest));
        assert_eq!(class(&rejected(409, "x")), Some(C::Other));
        let local = classify(&rejected(0, "response body too large")).unwrap();
        assert_eq!((local.class, local.http_status), (C::Other, None));
        assert_eq!(
            classify(&LlmError::RateLimited {
                retry_after_ms: None,
                message: "slow down".into()
            })
            .map(|f| (f.class, f.http_status)),
            Some((C::RateLimited, Some(429)))
        );
        assert_eq!(
            classify(&LlmError::Transient("HTTP 503: overloaded".into())),
            Some(CallFailure {
                class: C::ServerError,
                http_status: Some(503),
                message: Some("overloaded".into()),
            })
        );
        assert_eq!(
            class(&LlmError::Transient("timeout".into())),
            Some(C::Timeout)
        );
        assert_eq!(
            class(&LlmError::Transient("connection failed".into())),
            Some(C::Connection)
        );
        assert_eq!(
            class(&LlmError::Transient(
                "malformed response: no choices".into()
            )),
            Some(C::MalformedResponse)
        );
        assert_eq!(
            class(&LlmError::Blocked("private address".into())),
            Some(C::BlockedByNetworkPolicy)
        );
        assert_eq!(class(&LlmError::ContextOverflow), Some(C::ContextOverflow));
        assert_eq!(
            class(&LlmError::Provider {
                status: 429,
                class: C::InsufficientCredit,
                message: "quota".into()
            }),
            Some(C::InsufficientCredit)
        );
        for e in [
            LlmError::Cancelled,
            LlmError::Refused,
            LlmError::OutOfRotation { class: C::Auth },
            LlmError::SchemaInvalid("x".into()),
            LlmError::Exhausted(vec![]),
        ] {
            assert_eq!(classify(&e), None, "{e:?}");
        }
    }

    #[test]
    fn provider_signals_from_recorded_bodies() {
        // OpenAI: quota exhausted is sent as 429.
        let openai_quota = json!({"error": {"message": "You exceeded your current quota, please \
            check your plan and billing details.", "type": "insufficient_quota", "param": null,
            "code": "insufficient_quota"}});
        assert_eq!(
            provider_signal(429, Some(&openai_quota), "You exceeded your current quota"),
            Some(C::InsufficientCredit)
        );
        // A plain 429 stays a rate limit.
        let openai_rate = json!({"error": {"message": "Rate limit reached for requests",
            "type": "requests", "code": "rate_limit_exceeded"}});
        assert_eq!(
            provider_signal(429, Some(&openai_rate), "Rate limit reached"),
            None
        );
        // Anthropic: credit balance as a 400 invalid_request_error.
        let anthropic = json!({"type": "error", "error": {"type": "invalid_request_error",
            "message": "Your credit balance is too low to access the Anthropic API. Please go to \
            Plans & Billing to upgrade or purchase credits."}});
        assert_eq!(
            provider_signal(400, Some(&anthropic), "Your credit balance is too low"),
            Some(C::InsufficientCredit)
        );
        // OpenAI moderation and model codes.
        let moderation =
            json!({"error": {"message": "blocked", "code": "content_policy_violation"}});
        assert_eq!(
            provider_signal(400, Some(&moderation), "blocked"),
            Some(C::ContentPolicy)
        );
        let missing = json!({"error": {"message": "The model `x` does not exist",
            "code": "model_not_found"}});
        assert_eq!(
            provider_signal(400, Some(&missing), "x"),
            Some(C::ModelNotFound)
        );
        // OpenRouter moderation is a 403 with a numeric code and a "flagged" message.
        let or_mod = json!({"error": {"code": 403, "message": "Your chosen model requires \
            moderation and your input was flagged"}});
        assert_eq!(
            provider_signal(403, Some(&or_mod), "your input was flagged"),
            Some(C::ContentPolicy)
        );
        assert_eq!(provider_signal(400, None, "invalid tools"), None);
    }

    #[test]
    fn sanitiser_scrubs_keys_urls_control_characters_and_length() {
        let key = ApiKey::new("sk-or-v1-secretvalue");
        let s = sanitize("bad key sk-or-v1-secretvalue given", Some(&key));
        assert!(!s.contains("secretvalue"), "{s}");
        // Key-like runs and prefixed tokens.
        let s = sanitize(
            "token abcdefghij0123456789XYZ and sk-short and AIzaSyA1 and ghp_x and Bearer \
             eyJhbGciOi.payload.sig ok",
            None,
        );
        assert_eq!(
            s,
            "token [redacted] and [redacted] and [redacted] and [redacted] and Bearer \
             [redacted] ok"
        );
        // Ordinary words, a short id and a long word without digits stay.
        let s = sanitize(
            "Insufficient credits for model gpt-4o (task-123) abcdefghijklmnopqrstuvwxyz",
            None,
        );
        assert_eq!(
            s,
            "Insufficient credits for model gpt-4o (task-123) abcdefghijklmnopqrstuvwxyz"
        );
        // URLs keep scheme and host only.
        let s = sanitize(
            "Add credits at https://openrouter.ai/settings/credits?key=abc&acct=42 or \
             http://user:pw@example.com:8080/x.",
            None,
        );
        assert_eq!(
            s,
            "Add credits at https://openrouter.ai or http://example.com:8080"
        );
        // Control characters and length.
        let s = sanitize("line1\nline2\u{7}\tend", None);
        assert_eq!(s, "line1 line2  end");
        let long = "word ".repeat(200);
        let s = sanitize(&long, None);
        assert_eq!(s.chars().count(), MAX_MESSAGE_CHARS + 1);
        assert!(s.ends_with('…'));
        assert_eq!(sanitize("  \n ", None), "");
        // Idempotent on its own output.
        let once = sanitize(&format!("{} sk-abc", "y".repeat(400)), None);
        assert_eq!(sanitize(&once, None).chars().count(), once.chars().count());
    }

    /// The answers of a used-up spending budget or quota, by shape: each is a hard connector
    /// refusal (`insufficient_credit`) whatever the status, a plain rate limit is not (ADR 0055).
    #[test]
    fn budget_and_quota_answers_are_insufficient_credit_whatever_the_status() {
        // A LiteLLM gateway (connector kind openai_compat), as seen on a real instance: 429 with
        // the budget message (invented key alias and fragment).
        let litellm_429 = json!({"error": {"message": "Budget has been exceeded! Key=example-team-key \
            (sk-...ab12) Current cost: 100.13, Max budget: 100.0", "type": "budget_exceeded",
            "param": null, "code": "429"}});
        let message = "Budget has been exceeded! Key=example-team-key (sk-...ab12) Current cost: \
                       100.13, Max budget: 100.0";
        assert_eq!(
            provider_signal(429, Some(&litellm_429), message),
            Some(C::InsufficientCredit)
        );
        // The same message without a `type` field (older proxy versions), and as a 400.
        let untyped = json!({"error": {"message": message, "code": 429}});
        assert_eq!(
            provider_signal(429, Some(&untyped), message),
            Some(C::InsufficientCredit)
        );
        assert_eq!(
            provider_signal(400, None, message),
            Some(C::InsufficientCredit)
        );
        // LiteLLM exception names in `type` and message ("ExceededBudget: User=... over budget"),
        // also when the proxy sends them as 401.
        let exceeded = json!({"error": {"message": "Authentication Error - ExceededBudget: \
            User=example-user over budget. Spend=12.5, Budget=10.0", "type": "auth_error"}});
        assert_eq!(
            provider_signal(
                401,
                Some(&exceeded),
                "ExceededBudget: User=example-user over budget"
            ),
            Some(C::InsufficientCredit)
        );
        let by_type = json!({"error": {"message": "x", "type": "BudgetExceededError"}});
        assert_eq!(
            provider_signal(429, Some(&by_type), "x"),
            Some(C::InsufficientCredit)
        );
        // OpenAI `insufficient_quota` as `code` only and as `type` only, sent as 429.
        for body in [
            json!({"error": {"message": "q", "code": "insufficient_quota"}}),
            json!({"error": {"message": "q", "type": "insufficient_quota"}}),
        ] {
            assert_eq!(
                provider_signal(429, Some(&body), "q"),
                Some(C::InsufficientCredit)
            );
        }
        // Real rate limits stay rate limits.
        for (body, m) in [
            (
                json!({"error": {"message": "Rate limit reached for requests", "type": "requests",
                    "code": "rate_limit_exceeded"}}),
                "Rate limit reached for requests",
            ),
            (
                json!({"error": {"message": "litellm.RateLimitError: Too many requests, \
                    tpm limit exceeded", "type": "throttling_error", "code": "429"}}),
                "litellm.RateLimitError: Too many requests, tpm limit exceeded",
            ),
        ] {
            assert_eq!(provider_signal(429, Some(&body), m), None, "{m}");
        }
        // Through the classifier: the provider's own error carries the class.
        assert_eq!(
            class(&LlmError::Provider {
                status: 429,
                class: C::InsufficientCredit,
                message: message.into()
            }),
            Some(C::InsufficientCredit)
        );
        assert_eq!(class(&rejected(400, message)), Some(C::InsufficientCredit));
    }

    /// Key names, owners and masked key fragments a gateway quotes are masked before storage.
    #[test]
    fn key_names_and_masked_key_fragments_are_masked() {
        let s = sanitize(
            "Budget has been exceeded! Key=example-team-key (sk-...ab12) Current cost: 100.13, \
             Max budget: 100.0",
            None,
        );
        assert_eq!(
            s,
            "Budget has been exceeded! Key=[redacted] ([redacted]) Current cost: 100.13, Max \
             budget: 100.0"
        );
        assert!(
            !s.contains("example-team-key") && !s.contains("ab12"),
            "{s}"
        );
        // Other mask characters, other prefixes, and the owner and team labels.
        for (raw, want) in [
            ("key sk-proj-****wxyz given", "key [redacted] given"),
            ("key sk-…wxyz given", "key [redacted] given"),
            (
                "ExceededBudget: User=example-user over budget",
                "ExceededBudget: User=[redacted] over budget",
            ),
            (
                "team_id=t-42, user_id=u-7.",
                "team_id=[redacted], user_id=[redacted]",
            ),
            (
                r#"{"key_alias": "example-team-key", "spend": 3}"#,
                r#"{"key_alias": "[redacted]", "spend": 3}"#,
            ),
            (
                "Invalid API key: example-key-name.",
                "Invalid API key: [redacted]",
            ),
            (
                "api_key=<example-name> rejected",
                "api_key=<[redacted]> rejected",
            ),
        ] {
            assert_eq!(sanitize(raw, None), want, "{raw}");
        }
        // Ordinary text with the same words stays readable.
        for raw in [
            "Max budget: 100.0",
            "Incorrect API key provided.",
            "task-123 ran for the user and the team",
            "max_tokens: 4096",
            "Error: model overloaded...",
        ] {
            assert_eq!(sanitize(raw, None), raw, "{raw}");
        }
        // Idempotent.
        let once = sanitize("Key=example-team-key (sk-...ab12)", None);
        assert_eq!(sanitize(&once, None), once);
        // The stored message of a classified failure is masked too.
        let f = classify(&LlmError::Provider {
            status: 429,
            class: C::InsufficientCredit,
            message: "Budget has been exceeded! Key=example-team-key (sk-...ab12)".into(),
        })
        .unwrap();
        assert_eq!(
            f.message.as_deref(),
            Some("Budget has been exceeded! Key=[redacted] ([redacted])")
        );
    }

    #[test]
    fn an_empty_message_is_stored_as_none() {
        let f = classify(&rejected(402, " \n")).unwrap();
        assert_eq!(f.message, None);
    }
}
