//! The agent loop: one rendered prompt, the read-only tools, the LLM client (§ 4, § 5.4).
//!
//! - The first turn runs on the group with [`llm::LlmClient::run`] (failover, ensemble); every
//!   later turn of a member's tool loop stays on the model that answered its first turn
//!   ([`llm::LlmClient::run_on`], WP2 usage note).
//! - If a later turn of a chain model fails in a way that moves to the next model (§ 33.3, e.g.
//!   the provider refused for credit), the whole loop restarts from the first turn on the next
//!   available chain model ([`llm::LlmClient::run_excluding`], § 34.7), at most once per
//!   remaining chain model; a half conversation never moves to another model. The tools are
//!   stateless reads, so the restart reuses the task's tool box (its call counter keeps counting
//!   every call of the task).
//! - A turn with tool calls is answered with fenced, masked tool results; at most
//!   [`crate::tools::MAX_CALLS_PER_TURN`] calls run per turn. A turn without tool calls is the
//!   final answer: its JSON text, already validated against the output schema by the LLM layer
//!   (one repair turn there; a second failure is `LlmError::SchemaInvalid`).
//! - `max_iterations` bounds the model turns of a member ([`AgentError::IterationLimit`]);
//!   cancellation is checked before every turn and every tool call.
//! - When the conversation grows above the group's input budget, the oldest tool results are
//!   replaced by a short notice (oldest first) until it fits.
//!
//! Model limits come from [`AgentSettings`], built by the worker from the scan's resolved
//! groups (the client does not expose them).

use std::collections::BTreeMap;

use api_types::llm::AgentGroup;
use llm::{ChatRequest, ContentBlock, LlmClient, LlmError, Message, ResolvedGroup, Role};
use serde_json::Value;
use uuid::Uuid;

use crate::prompts::Rendered;
use crate::tools::{MAX_CALLS_PER_TURN, ToolBox, definitions};
use crate::{AgentContext, AgentError};

/// Limits of one group as configured for the scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupLimits {
    /// Smallest context window among the group's models (fallback and ensemble).
    pub context_tokens: u32,
    pub max_iterations: u32,
    /// Output cap per call ([`output_tokens`], within a third of the context and what the models can
    /// write).
    pub max_output_tokens: u32,
}

impl Default for GroupLimits {
    fn default() -> Self {
        Self {
            context_tokens: 32_000,
            max_iterations: 12,
            max_output_tokens: 8_192,
        }
    }
}

/// Per-scan settings of the agents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentSettings {
    pub groups: BTreeMap<AgentGroup, GroupLimits>,
}

/// The most one answer of an agent may have, thinking included (ADR 0061). It stops a model that
/// does not end and bounds the cost reserved before a call; nobody sets it. Agents with long
/// answers, or with much to think about, get more.
pub const fn output_tokens(group: AgentGroup) -> u32 {
    match group {
        AgentGroup::Mapping | AgentGroup::Hunters | AgentGroup::Critic | AgentGroup::TestWriter => {
            16_384
        }
        AgentGroup::Planner | AgentGroup::FirstPass | AgentGroup::Reporter => 8_192,
        AgentGroup::Decision => 1_024,
    }
}

impl AgentSettings {
    /// The limits of every group of the scan's resolved configuration.
    pub fn from_groups(groups: &[ResolvedGroup]) -> Self {
        let mut out = BTreeMap::new();
        for g in groups {
            let models = g.models.iter().chain(g.ensemble.iter());
            let context = models
                .clone()
                .map(|m| m.capabilities.context_tokens)
                .filter(|c| *c > 0)
                .min();
            let model_out = models
                .filter_map(|m| m.capabilities.max_output_tokens)
                .filter(|c| *c > 0)
                .min();
            let Some(context_tokens) = context else {
                continue;
            };
            // The window holds the material and the answer: two thirds stay for the material.
            let max_output_tokens = output_tokens(g.group)
                .min(context_tokens / 3)
                .min(model_out.unwrap_or(u32::MAX))
                .max(256);
            out.insert(
                g.group,
                GroupLimits {
                    context_tokens,
                    max_iterations: g.max_iterations.max(1),
                    max_output_tokens,
                },
            );
        }
        Self { groups: out }
    }

    pub fn limits(&self, group: AgentGroup) -> GroupLimits {
        self.groups.get(&group).copied().unwrap_or_default()
    }

    /// Bytes of prompt input for `share_percent` of the group's context. The LLM layer
    /// estimates one token per 3 bytes (an over-estimate, § 4.7); the same factor is used here,
    /// after reserving the output cap.
    pub fn input_bytes(&self, group: AgentGroup, share_percent: u32) -> usize {
        let l = self.limits(group);
        let input_tokens = l
            .context_tokens
            .saturating_sub(l.max_output_tokens)
            .max(1024);
        (input_tokens as usize * 3 * share_percent.min(100) as usize) / 100
    }
}

fn llm_err(e: LlmError) -> AgentError {
    match e {
        LlmError::Cancelled => AgentError::Cancelled,
        e => AgentError::Llm(e),
    }
}

fn text_bytes(m: &Message) -> usize {
    m.content
        .iter()
        .map(|b| match b {
            ContentBlock::Text { text } => text.len(),
            ContentBlock::ToolCall { input, name, .. } => name.len() + input.to_string().len(),
            ContentBlock::ToolResult { content, .. } => content.len(),
        })
        .sum()
}

/// Notice replacing a tool result dropped to fit the context.
pub const DROPPED_RESULT: &str = "[css: earlier tool result removed to stay within the context limit; call the tool again if needed]";

/// Replaces every remaining tool result, the newest included (last resort of [`fit_request`]).
fn fit(req: &mut ChatRequest) {
    for m in req.messages.iter_mut() {
        for b in m.content.iter_mut() {
            if let ContentBlock::ToolResult { content, .. } = b {
                *content = DROPPED_RESULT.to_owned();
            }
        }
    }
}

/// What one agent run produced: one validated JSON answer per successful member.
#[derive(Debug, Clone, PartialEq)]
pub struct LoopOutput {
    pub answers: Vec<(Uuid, Value)>,
    /// Errors of members that failed (ensembles), in member order.
    pub failed: Vec<AgentError>,
}

/// Inputs of [`run`].
pub struct LoopSpec<'t, 'a> {
    pub group: AgentGroup,
    pub rendered: Rendered,
    pub tools: Option<&'t mut ToolBox<'a>>,
    pub limits: GroupLimits,
    /// Input budget in bytes (system + conversation).
    pub input_budget: usize,
}

/// The final JSON of a response without tool calls.
fn final_json(resp: &llm::ChatResponse) -> Result<Value, AgentError> {
    llm::validate::output_json(resp)
        .map_err(|e| AgentError::Llm(LlmError::SchemaInvalid(e.summary())))
}

fn tool_calls(resp: &llm::ChatResponse) -> Vec<(String, String, Value)> {
    resp.content
        .iter()
        .filter_map(|b| match b {
            ContentBlock::ToolCall { id, name, input } => {
                Some((id.clone(), name.clone(), input.clone()))
            }
            _ => None,
        })
        .collect()
}

/// Runs the loop (module docs). Every member of an ensemble continues its own tool loop; the
/// result keeps the members that produced an answer. With no successful member the first
/// member's error is returned.
pub async fn run(
    cx: &AgentContext,
    client: &LlmClient,
    spec: LoopSpec<'_, '_>,
) -> Result<LoopOutput, AgentError> {
    let LoopSpec {
        group,
        rendered,
        mut tools,
        limits,
        input_budget,
    } = spec;
    if cx.cancel.is_cancelled() {
        return Err(AgentError::Cancelled);
    }
    let base = ChatRequest {
        system: rendered.system.clone(),
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::Text {
                text: rendered.user.clone(),
            }],
        }],
        tools: if tools.is_some() {
            definitions()
        } else {
            Vec::new()
        },
        output_schema: rendered.schema.cloned(),
        max_output_tokens: limits.max_output_tokens,
        prompt: rendered.prompt.clone(),
    };
    let first = client.run(group, base.clone()).await.map_err(llm_err)?;
    let mut answers = Vec::new();
    let mut failed = Vec::new();
    // A single answer from the chain may restart on the next chain model; ensemble members
    // never do (their own failure only drops that member).
    let restartable = first.outputs.len() == 1
        && first
            .model_ids
            .first()
            .is_some_and(|id| client.is_chain_model(group, *id));
    let mut tried: Vec<Uuid> = Vec::new();
    let mut pending: Vec<(llm::ChatResponse, Uuid)> =
        first.outputs.into_iter().zip(first.model_ids).collect();
    while let Some((resp, model_id)) = (!pending.is_empty()).then(|| pending.remove(0)) {
        match member(
            cx,
            client,
            group,
            &base,
            resp,
            model_id,
            &mut tools,
            limits,
            input_budget,
        )
        .await
        {
            Ok(v) => answers.push((model_id, v)),
            Err(AgentError::Cancelled) => return Err(AgentError::Cancelled),
            Err(AgentError::Llm(e)) if restartable && llm::client::moves_to_next_model(&e) => {
                // § 34.7: restart the loop on the next available chain model.
                tried.push(model_id);
                if cx.cancel.is_cancelled() {
                    return Err(AgentError::Cancelled);
                }
                let next = client
                    .run_excluding(group, base.clone(), &tried)
                    .await
                    .map_err(llm_err)?;
                pending.extend(next.outputs.into_iter().zip(next.model_ids));
            }
            Err(e) => failed.push(e),
        }
    }
    if answers.is_empty() {
        return Err(failed
            .into_iter()
            .next()
            .unwrap_or(AgentError::Llm(LlmError::Exhausted(Vec::new()))));
    }
    Ok(LoopOutput { answers, failed })
}

#[allow(clippy::too_many_arguments)]
async fn member(
    cx: &AgentContext,
    client: &LlmClient,
    group: AgentGroup,
    base: &ChatRequest,
    first: llm::ChatResponse,
    model_id: Uuid,
    tools: &mut Option<&mut ToolBox<'_>>,
    limits: GroupLimits,
    input_budget: usize,
) -> Result<Value, AgentError> {
    let mut req = base.clone();
    let mut resp = first;
    let mut turns = 1u32;
    loop {
        let calls = tool_calls(&resp);
        if calls.is_empty() {
            return final_json(&resp);
        }
        if turns >= limits.max_iterations {
            return Err(AgentError::IterationLimit);
        }
        req.messages.push(Message {
            role: Role::Assistant,
            content: resp.content.clone(),
        });
        let mut results = Vec::with_capacity(calls.len());
        for (i, (id, name, input)) in calls.into_iter().enumerate() {
            if cx.cancel.is_cancelled() {
                return Err(AgentError::Cancelled);
            }
            let (content, is_error) = if i >= MAX_CALLS_PER_TURN {
                (
                    "too many tool calls in one turn; call fewer".to_owned(),
                    true,
                )
            } else {
                match tools.as_deref_mut() {
                    Some(tb) => match tb.call(&name, &input).await {
                        Ok(c) => (c, false),
                        Err(e) => (e, true),
                    },
                    None => (
                        "no tools are available in this task; answer with the JSON now".to_owned(),
                        true,
                    ),
                }
            };
            results.push(ContentBlock::ToolResult {
                call_id: id,
                content,
                is_error,
            });
        }
        req.messages.push(Message {
            role: Role::User,
            content: results,
        });
        fit_request(&mut req, input_budget);
        if cx.cancel.is_cancelled() {
            return Err(AgentError::Cancelled);
        }
        let next = client
            .run_on(group, model_id, req.clone())
            .await
            .map_err(llm_err)?;
        resp = next
            .outputs
            .into_iter()
            .next()
            .ok_or(AgentError::Llm(LlmError::Exhausted(Vec::new())))?;
        turns += 1;
    }
}

/// Replaces the oldest tool results until the request fits `budget` bytes.
fn fit_request(req: &mut ChatRequest, budget: usize) {
    let size = |r: &ChatRequest| r.system.len() + r.messages.iter().map(text_bytes).sum::<usize>();
    if size(req) <= budget {
        return;
    }
    // indices of tool results, oldest first; never the newest message's results
    let last = req.messages.len().saturating_sub(1);
    let mut positions = Vec::new();
    for (mi, m) in req.messages.iter().enumerate().take(last) {
        for (bi, b) in m.content.iter().enumerate() {
            if matches!(b, ContentBlock::ToolResult { content, .. } if content != DROPPED_RESULT) {
                positions.push((mi, bi));
            }
        }
    }
    for (mi, bi) in positions {
        if size(req) <= budget {
            return;
        }
        if let ContentBlock::ToolResult { content, .. } = &mut req.messages[mi].content[bi] {
            *content = DROPPED_RESULT.to_owned();
        }
    }
    if size(req) > budget {
        // still too large: the newest results go too (the model is told to read less)
        fit(req);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::prompts::Rendered;
    use llm::{
        CallContext, Capabilities, ChatModel, ChatResponse, ModelHandle, ResolvedModel, StopReason,
    };

    /// A model answering from a script (the last entry repeats).
    struct Scripted {
        caps: Capabilities,
        script: Mutex<VecDeque<Result<ChatResponse, LlmError>>>,
        calls: AtomicU32,
    }

    #[async_trait::async_trait]
    impl ChatModel for Scripted {
        fn capabilities(&self) -> &Capabilities {
            &self.caps
        }
        async fn complete(
            &self,
            _: &ChatRequest,
            _: &CallContext,
        ) -> Result<ChatResponse, LlmError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut s = self.script.lock().unwrap();
            if s.len() > 1 {
                s.pop_front().unwrap()
            } else {
                s.front().cloned().unwrap()
            }
        }
    }

    fn caps() -> Capabilities {
        Capabilities {
            tools: true,
            json_schema: true,
            sampling: false,
            seed: false,
            context_tokens: 32_000,
            max_output_tokens: Some(1_000),
        }
    }

    fn answer(content: ContentBlock, stop: StopReason) -> Result<ChatResponse, LlmError> {
        Ok(ChatResponse {
            content: vec![content],
            stop_reason: stop,
            usage: Some(llm::Usage {
                input_tokens: 10,
                output_tokens: 10,
                ..Default::default()
            }),
            temperature_applied: false,
            seed_applied: false,
        })
    }

    fn tool_call() -> Result<ChatResponse, LlmError> {
        answer(
            ContentBlock::ToolCall {
                id: "c1".into(),
                name: "read_file".into(),
                input: serde_json::json!({"path": "a.ts"}),
            },
            StopReason::ToolUse,
        )
    }

    fn model(
        name: &str,
        script: Vec<Result<ChatResponse, LlmError>>,
    ) -> (ResolvedModel, Arc<Scripted>) {
        let m = Arc::new(Scripted {
            caps: caps(),
            script: Mutex::new(script.into()),
            calls: AtomicU32::new(0),
        });
        (
            ResolvedModel {
                id: Uuid::new_v4(),
                connector_id: Uuid::new_v4(),
                model_name: name.into(),
                prices: app_core::repo::llm_models::Prices {
                    input: Some(1),
                    output: Some(1),
                    cache_read: Some(0),
                    cache_write: Some(0),
                },
                capabilities: caps(),
                handle: ModelHandle::Chat(m.clone()),
            },
            m,
        )
    }

    struct NoRecorder;

    #[async_trait::async_trait]
    impl llm::CallRecorder for NoRecorder {
        async fn record(
            &self,
            _: app_core::repo::scans::NewLlmCall,
            _: Option<(Value, Option<Value>)>,
        ) -> Result<i64, LlmError> {
            Ok(1)
        }
    }

    /// § 34.7: a tool loop whose third turn is refused for credit restarts from its first turn
    /// on backup 1; the half conversation is not continued there.
    #[tokio::test]
    async fn a_loop_refused_mid_way_restarts_on_the_next_chain_model() {
        let refused = Err(LlmError::Rejected {
            status: 402,
            message: "Insufficient credits".into(),
        });
        let (p, p_model) = model("primary", vec![tool_call(), tool_call(), refused]);
        let (b, b_model) = model(
            "backup",
            vec![answer(
                ContentBlock::Text {
                    text: r#"{"ok": true}"#.into(),
                },
                StopReason::End,
            )],
        );
        let (b_id, p_connector) = (b.id, p.connector_id);
        let gate = Arc::new(llm::MemoryGate::new());
        let client = LlmClient::new(
            vec![ResolvedGroup {
                group: AgentGroup::Hunters,
                models: vec![p, b],
                ensemble: vec![],
                max_iterations: 10,
            }],
            Arc::new(llm::budget::InMemoryBudget::new(i64::MAX, None)),
            Arc::new(NoRecorder),
            tokio_util::sync::CancellationToken::new(),
        )
        .with_health(gate.clone());
        let cx = AgentContext {
            scan_id: Uuid::new_v4(),
            task_id: None,
            source_root: std::env::temp_dir(),
            index_snapshot_id: Uuid::new_v4(),
            threat_model: None,
            threat_model_unapproved: false,
            output_language: "en".into(),
            resolver_context: vec![],
            cancel: tokio_util::sync::CancellationToken::new(),
        };
        let spec = LoopSpec {
            group: AgentGroup::Hunters,
            rendered: Rendered {
                system: "s".into(),
                user: "u".into(),
                prompt: llm::PromptRef {
                    id: "hunt".into(),
                    version: "1.0".into(),
                    hash: "0".repeat(64),
                },
                schema: None,
            },
            tools: None,
            limits: GroupLimits {
                context_tokens: 32_000,
                max_iterations: 10,
                max_output_tokens: 1_000,
            },
            input_budget: 100_000,
        };
        let out = run(&cx, &client, spec).await.unwrap();
        assert_eq!(out.answers, vec![(b_id, serde_json::json!({"ok": true}))]);
        assert!(out.failed.is_empty());
        assert_eq!(p_model.calls.load(Ordering::SeqCst), 3);
        // The backup started from the first turn: one call answered the whole task.
        assert_eq!(b_model.calls.load(Ordering::SeqCst), 1);
        assert!(!gate.connector(p_connector).is_healthy());
        assert!(client.answered_by_backup());
    }

    fn tr(c: &str) -> ContentBlock {
        ContentBlock::ToolResult {
            call_id: "1".into(),
            content: c.into(),
            is_error: false,
        }
    }

    #[test]
    fn oldest_tool_results_go_first() {
        let mut req = ChatRequest {
            system: "s".into(),
            messages: vec![
                Message {
                    role: Role::User,
                    content: vec![ContentBlock::Text {
                        text: "task".into(),
                    }],
                },
                Message {
                    role: Role::User,
                    content: vec![tr(&"a".repeat(1000))],
                },
                Message {
                    role: Role::User,
                    content: vec![tr(&"b".repeat(1000))],
                },
                Message {
                    role: Role::User,
                    content: vec![tr(&"c".repeat(1000))],
                },
            ],
            tools: vec![],
            output_schema: None,
            max_output_tokens: 10,
            prompt: llm::PromptRef {
                id: "x".into(),
                version: "1.0".into(),
                hash: "0".repeat(64),
            },
        };
        fit_request(&mut req, 2_300);
        let contents: Vec<String> = req
            .messages
            .iter()
            .flat_map(|m| m.content.iter())
            .filter_map(|b| match b {
                ContentBlock::ToolResult { content, .. } => Some(content.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(contents[0], DROPPED_RESULT);
        assert!(contents[1].starts_with('b'));
        assert!(contents[2].starts_with('c'));
    }

    #[test]
    fn input_budget_uses_the_smallest_context() {
        let mut s = AgentSettings::default();
        s.groups.insert(
            AgentGroup::Hunters,
            GroupLimits {
                context_tokens: 100_000,
                max_iterations: 5,
                max_output_tokens: 10_000,
            },
        );
        assert_eq!(
            s.input_bytes(AgentGroup::Hunters, 40),
            90_000 * 3 * 40 / 100
        );
        assert_eq!(s.limits(AgentGroup::Critic), GroupLimits::default());
    }

    #[test]
    fn the_output_limit_follows_the_agent_the_context_and_the_model() {
        for g in AgentGroup::ALL {
            let needs = app_core::llm_setup::roles::role(*g).needs.min_output_tokens;
            assert!(output_tokens(*g) as i32 >= needs, "{g:?}");
        }
        let limit = |group, context_tokens, can_write| {
            let (mut m, _) = model("m", vec![]);
            m.capabilities.context_tokens = context_tokens;
            m.capabilities.max_output_tokens = can_write;
            let g = ResolvedGroup {
                group,
                models: vec![m],
                ensemble: vec![],
                max_iterations: 5,
            };
            AgentSettings::from_groups(&[g])
                .limits(group)
                .max_output_tokens
        };
        // A local model whose provider names no limit (it was cut to 4,096 before).
        assert_eq!(limit(AgentGroup::Mapping, 131_072, None), 16_384);
        assert_eq!(limit(AgentGroup::Reporter, 131_072, None), 8_192);
        // Never above what the model can write.
        assert_eq!(limit(AgentGroup::Mapping, 131_072, Some(8_000)), 8_000);
        // A small window keeps two thirds for the material.
        assert_eq!(limit(AgentGroup::Mapping, 15_000, None), 5_000);
    }
}
