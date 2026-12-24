//! One configured connector: its transport (SSRF policy, timeout, body cap), key and
//! concurrency limit, shared by every model behind it (§ 4.2, § 4.8).

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use api_types::llm::LlmConnectorKind;
use app_core::net_policy;
use app_core::repo::llm_connectors::LlmConnectorRow;
use app_core::repo::llm_models::LlmModelRow;
use reqwest::header::HeaderMap;
use tokio::sync::Semaphore;
use url::Url;
use uuid::Uuid;

use crate::adapters::{anthropic, ollama, openai, systemone};
use crate::http::{self, HttpSettings, HttpTransport, Lookup, StackAddresses, SystemLookup};
use crate::secret::ApiKey;
use crate::{Capabilities, ChatModel, DecisionModel, LlmError, ModelHandle, ResolvedModel};

/// The `anthropic-version` sent when a connector has none stored (the CHECK requires one for
/// `anthropic` connectors, so this is only a defensive default).
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";

/// Connector settings the layer needs (from `llm_connectors`).
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectorConfig {
    pub id: Uuid,
    pub kind: LlmConnectorKind,
    /// Canonical base URL without a trailing slash.
    pub base_url: String,
    pub allow_private_network: bool,
    /// The instance setting `LLM_LOCALHOST_IS_DOCKER_HOST` (ADR 0056): a loopback host of
    /// `base_url` is dialled at the machine that runs Docker. Not stored per connector.
    pub localhost_is_docker_host: bool,
    pub systemone_path: Option<String>,
    pub anthropic_version: Option<String>,
    pub timeout: Duration,
    pub max_concurrency: usize,
    pub max_body_bytes: usize,
}

impl ConnectorConfig {
    pub fn from_row(row: &LlmConnectorRow) -> Self {
        Self {
            id: row.id,
            kind: row.kind,
            base_url: row.base_url.clone(),
            allow_private_network: row.allow_private_network,
            localhost_is_docker_host: http::localhost_is_docker_host(),
            systemone_path: row.systemone_path.clone(),
            anthropic_version: row.anthropic_version.clone(),
            timeout: Duration::from_secs(u64::try_from(row.timeout_secs.max(1)).unwrap_or(600)),
            max_concurrency: usize::try_from(row.max_concurrency.max(1)).unwrap_or(1),
            max_body_bytes: http::MAX_BODY_BYTES,
        }
    }
}

/// What every adapter of one connector shares.
pub(crate) struct Connector {
    pub(crate) config: ConnectorConfig,
    pub(crate) key: Option<ApiKey>,
    pub(crate) http: HttpTransport,
    pub(crate) base: Url,
    pub(crate) permits: Semaphore,
    /// `openai_compat`: the endpoint refused `max_completion_tokens`; send `max_tokens`.
    pub(crate) legacy_max_tokens: AtomicBool,
}

impl Connector {
    /// `base` + `path` (`path` starts with `/`).
    pub(crate) fn url(&self, path: &str) -> Result<Url, LlmError> {
        let joined = format!("{}{}", self.base.as_str().trim_end_matches('/'), path);
        Url::parse(&joined).map_err(|_| LlmError::Rejected {
            status: 0,
            message: "invalid endpoint URL".into(),
        })
    }

    /// `Authorization: Bearer <key>` when a key is configured.
    pub(crate) fn bearer(&self) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(k) = &self.key
            && let Some((name, value)) =
                http::secret_header("authorization", &format!("Bearer {}", k.expose()))
        {
            h.insert(name, value);
        }
        h
    }

    pub(crate) fn clean(&self, raw: &str) -> String {
        crate::adapters::clean_message(raw, self.key.as_ref())
    }
}

/// A connector ready to serve models. Cheap to clone; models built from one handle share its
/// HTTP client and its `max_concurrency` limit.
#[derive(Clone)]
pub struct ConnectorHandle(pub(crate) Arc<Connector>);

impl std::fmt::Debug for ConnectorHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectorHandle")
            .field("id", &self.0.config.id)
            .field("kind", &self.0.config.kind)
            .field("base_url", &self.0.config.base_url)
            .field("key", &self.0.key)
            .finish()
    }
}

impl ConnectorHandle {
    /// Builds the connector with the system resolver. The base URL is validated again with the
    /// input rules of § 4.8 (defence in depth: the row could predate a rule change).
    pub fn new(
        config: ConnectorConfig,
        key: Option<ApiKey>,
        stack: StackAddresses,
    ) -> Result<Self, LlmError> {
        Self::with_lookup(config, key, stack, Arc::new(SystemLookup))
    }

    /// As [`ConnectorHandle::new`] with a chosen name resolution (tests).
    pub fn with_lookup(
        config: ConnectorConfig,
        key: Option<ApiKey>,
        stack: StackAddresses,
        lookup: Arc<dyn Lookup>,
    ) -> Result<Self, LlmError> {
        let canonical =
            net_policy::validate_base_url(&config.base_url, config.allow_private_network)
                .map_err(|e| LlmError::Blocked(format!("base URL refused: {e}")))?;
        let base =
            Url::parse(&canonical).map_err(|_| LlmError::Blocked("base URL refused".into()))?;
        let http = HttpTransport::new(
            &HttpSettings {
                allow_private_network: config.allow_private_network,
                localhost_is_docker_host: config.localhost_is_docker_host,
                timeout: config.timeout,
                max_body_bytes: config.max_body_bytes,
            },
            stack,
            lookup,
        )
        .map_err(crate::adapters::transport_error)?;
        let permits = Semaphore::new(config.max_concurrency.max(1));
        Ok(Self(Arc::new(Connector {
            config,
            key,
            http,
            base,
            permits,
            legacy_max_tokens: AtomicBool::new(false),
        })))
    }

    pub fn config(&self) -> &ConnectorConfig {
        &self.0.config
    }

    /// A chat model of this connector. `Rejected` for a `systemone` connector (decision only).
    pub fn chat_model(
        &self,
        model_name: &str,
        capabilities: Capabilities,
    ) -> Result<Arc<dyn ChatModel>, LlmError> {
        let spec = ModelSpec {
            name: model_name.to_owned(),
            capabilities,
        };
        Ok(match self.0.config.kind {
            LlmConnectorKind::OpenaiCompat => {
                Arc::new(openai::OpenAiModel::new(self.0.clone(), spec))
            }
            LlmConnectorKind::Anthropic => {
                Arc::new(anthropic::AnthropicModel::new(self.0.clone(), spec))
            }
            LlmConnectorKind::Ollama => Arc::new(ollama::OllamaModel::new(self.0.clone(), spec)),
            LlmConnectorKind::Systemone => {
                return Err(LlmError::Rejected {
                    status: 0,
                    message: "a systemone connector serves decision models only".into(),
                });
            }
        })
    }

    /// A decision engine of this connector (§ 18, § 34.14), called on the connector's decision
    /// endpoint ([`decision_endpoint`]): a `systemone` connector, or a decision model of an
    /// `openai_compat` (OpenRouter `/decisions`) or `ollama` (`/v1/systemone`) connector.
    /// `Rejected` for `anthropic`, which has no decision endpoint.
    pub fn decision_model(&self, model_name: &str) -> Result<Arc<dyn DecisionModel>, LlmError> {
        decision_endpoint(&self.0.config)?;
        Ok(Arc::new(systemone::SystemOneModel::new(
            self.0.clone(),
            model_name.to_owned(),
        )))
    }

    /// The [`ResolvedModel`] of `row` (a model of this connector) for a scan's group list. The
    /// engine follows the **model** (§ 34.14, `plan::decision_source`): a decision model gets its
    /// provider's decision endpoint, never the chat endpoint; any other model is a chat model.
    pub fn resolve(&self, row: &LlmModelRow) -> Result<ResolvedModel, LlmError> {
        if row.connector_id != self.0.config.id {
            return Err(LlmError::Rejected {
                status: 0,
                message: "the model belongs to another connector".into(),
            });
        }
        let capabilities = capabilities_of(row);
        let decision = app_core::llm_setup::plan::is_decision_model(self.0.config.kind, row);
        let handle = if decision {
            ModelHandle::Decision(self.decision_model(&row.model_name)?)
        } else {
            ModelHandle::Chat(self.chat_model(&row.model_name, capabilities.clone())?)
        };
        Ok(ResolvedModel {
            id: row.id,
            connector_id: row.connector_id,
            model_name: row.model_name.clone(),
            prices: row.prices,
            capabilities,
            handle,
        })
    }
}

/// The decision endpoint of a connector (§ 18, § 34.14; providers' documentation read on
/// 2026-12-21), first match:
///
/// - the connector's `systemone_path`, appended to the base URL;
/// - `systemone`: `{base}/v1/systemone` (Ollama >= 0.35);
/// - `openai_compat` talking to OpenRouter: the Decisions API, `{base}/decisions` for a base that
///   ends in `/api/v1` (else `{base}/api/v1/decisions`), as the model listing builds `/models`;
/// - other `openai_compat`: `{base}/systemone` (an OpenAI-compatible server exposing System One
///   next to its `/chat/completions`, e.g. Ollama's `/v1`);
/// - `ollama`: `{host}/v1/systemone`, with a trailing `/v1` of the base dropped first.
///
/// `Rejected` for `anthropic` (no decision endpoint).
pub fn decision_endpoint(config: &ConnectorConfig) -> Result<Url, LlmError> {
    let base = config.base_url.trim_end_matches('/');
    let url = match (&config.systemone_path, config.kind) {
        (Some(p), _) if p.starts_with('/') => format!("{base}{p}"),
        (Some(p), _) => format!("{base}/{p}"),
        (None, LlmConnectorKind::Systemone) => format!("{base}/v1/systemone"),
        (None, LlmConnectorKind::OpenaiCompat) => {
            if crate::listing::flavour_of(config) == Some(crate::listing::Flavour::OpenRouter) {
                if base.ends_with("/api/v1") {
                    format!("{base}/decisions")
                } else {
                    format!("{base}/api/v1/decisions")
                }
            } else {
                format!("{base}/systemone")
            }
        }
        (None, LlmConnectorKind::Ollama) => {
            format!("{}/v1/systemone", base.strip_suffix("/v1").unwrap_or(base))
        }
        (None, LlmConnectorKind::Anthropic) => {
            return Err(LlmError::Rejected {
                status: 0,
                message: "an anthropic connector has no decision endpoint".into(),
            });
        }
    };
    Url::parse(&url).map_err(|_| LlmError::Rejected {
        status: 0,
        message: "invalid endpoint URL".into(),
    })
}

/// Capability flags of a stored model.
pub fn capabilities_of(row: &LlmModelRow) -> Capabilities {
    Capabilities {
        tools: row.supports_tools,
        json_schema: row.supports_json_schema,
        sampling: row.supports_sampling_params,
        seed: row.supports_seed,
        context_tokens: u32::try_from(row.context_tokens.max(1)).unwrap_or(1),
        max_output_tokens: row
            .max_output_tokens
            .and_then(|t| u32::try_from(t).ok())
            .filter(|t| *t > 0),
    }
}

/// A model as an adapter sees it.
#[derive(Debug, Clone)]
pub(crate) struct ModelSpec {
    pub(crate) name: String,
    pub(crate) capabilities: Capabilities,
}

impl ModelSpec {
    /// The output cap actually sent: the request's, bounded by the model's.
    pub(crate) fn max_output(&self, requested: u32) -> u32 {
        self.capabilities.output_cap(requested)
    }
}

/// The fixed seed sent where the model supports one (D6).
pub(crate) const SEED: u64 = 1_729;

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(kind: LlmConnectorKind, base: &str, path: Option<&str>) -> ConnectorConfig {
        ConnectorConfig {
            id: Uuid::nil(),
            kind,
            base_url: base.into(),
            allow_private_network: true,
            localhost_is_docker_host: false,
            systemone_path: path.map(str::to_owned),
            anthropic_version: None,
            timeout: Duration::from_secs(1),
            max_concurrency: 1,
            max_body_bytes: http::MAX_BODY_BYTES,
        }
    }

    fn url(kind: LlmConnectorKind, base: &str, path: Option<&str>) -> String {
        decision_endpoint(&cfg(kind, base, path))
            .unwrap()
            .to_string()
    }

    /// § 34.14: a decision model is called on its provider's decision endpoint, joined right for
    /// bases with and without a trailing `/v1` (or `/api/v1`) and a trailing slash.
    #[test]
    fn decision_endpoints_join_the_base_url() {
        use LlmConnectorKind::*;
        assert_eq!(
            url(OpenaiCompat, "https://openrouter.ai/api/v1", None),
            "https://openrouter.ai/api/v1/decisions"
        );
        assert_eq!(
            url(OpenaiCompat, "https://openrouter.ai/api/v1/", None),
            "https://openrouter.ai/api/v1/decisions"
        );
        assert_eq!(
            url(OpenaiCompat, "https://openrouter.ai", None),
            "https://openrouter.ai/api/v1/decisions"
        );
        assert_eq!(
            url(OpenaiCompat, "http://ollama:11434/v1", None),
            "http://ollama:11434/v1/systemone"
        );
        assert_eq!(
            url(Ollama, "http://ollama:11434", None),
            "http://ollama:11434/v1/systemone"
        );
        assert_eq!(
            url(Ollama, "http://ollama:11434/v1", None),
            "http://ollama:11434/v1/systemone"
        );
        assert_eq!(
            url(Systemone, "http://ollama:11434", None),
            "http://ollama:11434/v1/systemone"
        );
        assert_eq!(
            url(
                Systemone,
                "https://openrouter.ai",
                Some("/api/v1/systemone")
            ),
            "https://openrouter.ai/api/v1/systemone"
        );
        assert_eq!(
            url(
                OpenaiCompat,
                "https://openrouter.ai/api/v1",
                Some("/systemone")
            ),
            "https://openrouter.ai/api/v1/systemone",
            "a stored path wins"
        );
        assert!(decision_endpoint(&cfg(Anthropic, "https://api.anthropic.com", None)).is_err());
    }
}
