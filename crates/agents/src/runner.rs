//! The agent loop: one rendered prompt, the read-only tools, the LLM client (§ 4, § 5.4).
//!
//! - The first turn runs on the group with [`llm::LlmClient::run`] (fallback, ensemble); every
//!   later turn of a member's tool loop stays on the model that answered its first turn
//!   ([`llm::LlmClient::run_on`], WP2 usage note).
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
    /// Output cap per call (the group's cap, else the smallest model cap, at most 16k).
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

/// Default output cap of a call (§ 4.2: "bounded `max_output_tokens` (default 16k)").
pub const DEFAULT_MAX_OUTPUT_TOKENS: u32 = 16_384;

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
                .map(|m| m.capabilities.max_output_tokens)
                .filter(|c| *c > 0)
                .min();
            let Some(context_tokens) = context else {
                continue;
            };
            let max_output_tokens = g
                .max_output_tokens
                .or(model_out)
                .unwrap_or(DEFAULT_MAX_OUTPUT_TOKENS)
                .clamp(256, DEFAULT_MAX_OUTPUT_TOKENS);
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
    for (resp, model_id) in first.outputs.into_iter().zip(first.model_ids) {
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
}
