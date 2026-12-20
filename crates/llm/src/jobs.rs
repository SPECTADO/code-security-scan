//! Bodies of the worker jobs `llm.connector_test` and `llm.import_prices` (§ 4.6, § 21.1).
//! Both run under the connector's SSRF policy; neither stores or returns a key or a response
//! body.

use std::net::IpAddr;
use std::time::Instant;

use api_types::llm::{ConnectorTestStatus, LlmConnectorKind};
use app_core::repo::llm_connectors::LlmConnectorRow;
use app_core::repo::llm_models::Prices;
use serde_json::{Value, json};
use url::Url;

use crate::adapters::{error_message, status_error, transport_error};
use crate::connector::{ConnectorConfig, ConnectorHandle, DEFAULT_ANTHROPIC_VERSION};
use crate::cost::json_decimal_scaled;
use crate::http::{StackAddresses, secret_header};
use crate::secret::ApiKey;
use crate::{ConnectorTestOutcome, LlmError};

/// Most model names kept in a test result.
const MAX_LISTED_MODELS: usize = 50;
/// Most pages of the OpenRouter model list followed.
const MAX_PRICE_PAGES: usize = 20;
/// USD per token -> micro-USD per million tokens.
const PER_TOKEN_TO_MICROS_PER_MILLION: u32 = 12;

fn error_class(e: &LlmError) -> &'static str {
    match e {
        LlmError::Blocked(_) => "blocked_by_network_policy",
        LlmError::Transient(m) if m == "timeout" => "timeout",
        LlmError::Transient(_) => "unavailable",
        LlmError::RateLimited { .. } => "rate_limited",
        LlmError::Rejected {
            status: 401 | 403, ..
        } => "unauthorised",
        LlmError::Rejected { status: 404, .. } => "not_found",
        LlmError::Rejected { .. } => "rejected",
        LlmError::ContextOverflow => "rejected",
        _ => "error",
    }
}

/// The listing request a connector test sends: cheap, no tokens spent.
fn test_request(handle: &ConnectorHandle) -> Result<(Url, reqwest::header::HeaderMap), LlmError> {
    let c = &handle.0;
    let path = match c.config.kind {
        LlmConnectorKind::OpenaiCompat => "/models",
        LlmConnectorKind::Anthropic => "/v1/models",
        LlmConnectorKind::Ollama => "/api/tags",
        LlmConnectorKind::Systemone => match c.config.systemone_path.as_deref() {
            Some("/v1/systemone") | None => "/api/tags",
            Some(_) => "/api/v1/models",
        },
    };
    let mut headers = c.bearer();
    if c.config.kind == LlmConnectorKind::Anthropic {
        headers.clear();
        if let Some(k) = &c.key
            && let Some((n, v)) = secret_header("x-api-key", k.expose())
        {
            headers.insert(n, v);
        }
        let version = c
            .config
            .anthropic_version
            .as_deref()
            .unwrap_or(DEFAULT_ANTHROPIC_VERSION);
        if let Ok(v) = reqwest::header::HeaderValue::from_str(version) {
            headers.insert("anthropic-version", v);
        }
    }
    Ok((c.url(path)?, headers))
}

/// Model names from a listing (`data[].id`, `models[].name|model`).
fn listed_models(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(items) = v.get("data").and_then(Value::as_array) {
        out.extend(
            items
                .iter()
                .filter_map(|m| m.get("id").and_then(Value::as_str))
                .map(str::to_owned),
        );
    }
    if let Some(items) = v.get("models").and_then(Value::as_array) {
        out.extend(
            items
                .iter()
                .filter_map(|m| {
                    m.get("name")
                        .or_else(|| m.get("model"))
                        .and_then(Value::as_str)
                })
                .map(str::to_owned),
        );
    }
    out.retain(|n| n.len() <= 200 && !n.chars().any(char::is_control));
    out.truncate(MAX_LISTED_MODELS);
    out
}

/// Runs a connector test through an existing handle (the job body builds the handle).
pub async fn test_with(handle: &ConnectorHandle) -> ConnectorTestOutcome {
    let started = Instant::now();
    let failed = |class: &str, status: Option<u16>| ConnectorTestOutcome {
        status: ConnectorTestStatus::Failed,
        details: json!({
            "latency_ms": started.elapsed().as_millis() as u64,
            "http_status": status,
            "error_class": class,
            "models": [],
        }),
    };
    let (url, headers) = match test_request(handle) {
        Ok(x) => x,
        Err(e) => return failed(error_class(&e), None),
    };
    let reply = match handle.0.http.get(&url, headers).await {
        Ok(r) => r,
        Err(e) => return failed(error_class(&transport_error(e)), None),
    };
    let json = reply.json();
    if !reply.is_success() {
        let msg = handle.0.clean(&error_message(json.as_ref()));
        let e = status_error(&reply, msg, false);
        return failed(error_class(&e), Some(reply.status));
    }
    let Some(v) = json else {
        return failed("malformed_response", Some(reply.status));
    };
    ConnectorTestOutcome {
        status: ConnectorTestStatus::Ok,
        details: json!({
            "latency_ms": started.elapsed().as_millis() as u64,
            "http_status": reply.status,
            "error_class": null,
            "models": listed_models(&v),
        }),
    }
}

/// The `llm.connector_test` job body (worker, WP2): one listing request through the
/// connector's base URL under the SSRF policy of § 4.8 (models listing: no tokens are spent).
/// `key` is the decrypted API key, if any; it is sent only to the connector's own host.
/// `stack_addresses` are the deployment's own service addresses, always refused (§ 4.8).
/// A failed test is an `Ok` outcome with status `failed`; `Err` only when the connector cannot
/// even be built (a base URL the policy refuses).
pub async fn test_connector(
    connector: &LlmConnectorRow,
    key: Option<&str>,
    stack_addresses: &[IpAddr],
) -> Result<ConnectorTestOutcome, LlmError> {
    let handle = ConnectorHandle::new(
        ConnectorConfig::from_row(connector),
        key.map(ApiKey::new),
        StackAddresses::new(stack_addresses.to_vec()),
    );
    match handle {
        Ok(h) => Ok(test_with(&h).await),
        Err(e @ LlmError::Blocked(_)) => Ok(ConnectorTestOutcome {
            status: ConnectorTestStatus::Failed,
            details: json!({"latency_ms": 0, "http_status": null, "error_class": error_class(&e), "models": []}),
        }),
        Err(e) => Err(e),
    }
}

/// Prices of one OpenRouter model entry: `pricing.prompt|completion|input_cache_read|
/// input_cache_write` are USD per token as strings; `"-1"` (no fixed price) or a missing value
/// is unknown (`None`).
fn entry_prices(pricing: &Value) -> Prices {
    let p = |k: &str| {
        pricing
            .get(k)
            .and_then(|v| json_decimal_scaled(v, PER_TOKEN_TO_MICROS_PER_MILLION))
    };
    Prices {
        input: p("prompt"),
        output: p("completion"),
        cache_read: p("input_cache_read"),
        cache_write: p("input_cache_write"),
    }
}

/// The models listing URL of an OpenRouter connector: `{base}/models` when the base already
/// ends in `/api/v1` (the base an `openai_compat` connector to OpenRouter uses), else
/// `{base}/api/v1/models`.
fn models_url(handle: &ConnectorHandle) -> Result<Url, LlmError> {
    let base = handle.0.base.as_str().trim_end_matches('/');
    if base.ends_with("/api/v1") {
        handle.0.url("/models")
    } else {
        handle.0.url("/api/v1/models")
    }
}

/// Price import through an existing handle.
pub async fn import_prices_with(
    handle: &ConnectorHandle,
) -> Result<Vec<(String, Prices)>, LlmError> {
    let c = &handle.0;
    let mut url = models_url(handle)?;
    let origin = url.origin();
    let mut out = Vec::new();
    for _ in 0..MAX_PRICE_PAGES {
        let reply = c
            .http
            .get(&url, c.bearer())
            .await
            .map_err(transport_error)?;
        let json = reply.json();
        if !reply.is_success() {
            let msg = c.clean(&error_message(json.as_ref()));
            return Err(status_error(&reply, msg, false));
        }
        let v = json.ok_or_else(|| LlmError::Transient("malformed response body".into()))?;
        let data = v
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| LlmError::Transient("malformed response: no data".into()))?;
        for m in data {
            if let (Some(id), Some(pricing)) =
                (m.get("id").and_then(Value::as_str), m.get("pricing"))
                && id.len() <= 200
            {
                out.push((id.to_owned(), entry_prices(pricing)));
            }
        }
        // Follow `links.next` only within the same origin (no redirect-like hop elsewhere).
        let next = v.pointer("/links/next").and_then(Value::as_str);
        match next.and_then(|n| url.join(n).ok()) {
            Some(n) if n.origin() == origin && n != url => url = n,
            _ => break,
        }
    }
    Ok(out)
}

/// The `llm.import_prices` job body (worker, WP2): reads the OpenRouter model list and returns
/// prices by model name (micro-USD per million tokens), which the job stores with
/// `repo::llm_models::set_prices(.., PriceSource::Openrouter)`.
pub async fn import_openrouter_prices(
    connector: &LlmConnectorRow,
    key: Option<&str>,
    stack_addresses: &[IpAddr],
) -> Result<Vec<(String, Prices)>, LlmError> {
    let handle = ConnectorHandle::new(
        ConnectorConfig::from_row(connector),
        key.map(ApiKey::new),
        StackAddresses::new(stack_addresses.to_vec()),
    )?;
    import_prices_with(&handle).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openrouter_prices_convert_exactly() {
        let p = entry_prices(&json!({"prompt": "0.000003", "completion": "0.000015",
                                     "input_cache_read": "0.0000003", "request": "0"}));
        assert_eq!(p.input, Some(3_000_000));
        assert_eq!(p.output, Some(15_000_000));
        assert_eq!(p.cache_read, Some(300_000));
        assert_eq!(p.cache_write, None);
        let router = entry_prices(&json!({"prompt": "-1", "completion": "-1"}));
        assert_eq!(router, Prices::default());
    }
}
