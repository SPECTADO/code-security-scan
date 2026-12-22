//! Aptitude probe tasks (`docs/design/stage2.md` § 30.7), the decision task set (§ 34.14,
//! [`decision`]) and the referee call (§ 30.9, § 34.13; module [`judge`]).
//!
//! Every probe task is a fixed synthetic snippet written for the product (never repository
//! content), still fenced as data (ADR 0035), with a small JSON Schema and named boolean checks
//! (`checks`, never model text). Prompts live in `prompts/probe/` and `prompts/judge/`, schemas
//! in `schemas/probe_*.v1.json` and `schemas/judge_answers.v1.json`, fixtures in
//! `prompts/probe/fixtures/`. They are loaded here rather than in [`crate::prompts`] (the
//! scan's prompt manifest), so a scan's `config_snapshot` does not change with the probe.
//!
//! Scoring: schema valid 40, correct answer 50, within the task's output cap 10; `passed` from
//! 60. A call that fails maps to an outcome (`schema_invalid`, `refused`, `skipped_budget`,
//! `cancelled`, `error`).
//!
//! Production schema (§ 35.5, ADR 0053): when a model is probed for a group whose real output
//! schema is large ([`PRODUCTION_SCHEMAS`]: the Critic's `critic_verdict.v1`, the mapping
//! agent's `mapping_draft.v1`), the `schema` task also makes one call per such group with that
//! real schema, through the same client path as a scan (strict first, plain mode after a
//! provider's size refusal, local validation always). It adds the checks
//! `production_schema_valid` and `strict_schema_refused_plain_used`; an invalid answer costs the
//! 40 schema points. The worker runs `schema` once for the small-schema groups of a model and
//! once for each large-schema group ([`schema_key`]), so the deduction lands only on that group.

pub mod decision;
pub mod judge;
pub mod score;

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Instant;

use api_types::llm::{AgentGroup, LlmErrorClass};
use api_types::llm_setup::ProbeOutcome;
use llm::{
    ChatRequest, ChatResponse, ContentBlock, LlmClient, LlmError, Message, Role, StopReason,
    ToolDefinition,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::fence;
use crate::prompts::{self, Prompt, PromptError, Rendered};

/// Most output tokens of any probe task (§ 30.7).
pub const MAX_TASK_OUTPUT: u32 = 1500;

/// The probe tasks of `probe.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TaskId {
    Schema,
    ToolRead,
    FlawSqliTs,
    FlawAuthzGo,
    CleanTs,
    EntryPoints,
    PlanOrder,
    Classify,
    ReportCs,
    TestGo,
}

impl TaskId {
    pub const ALL: &'static [TaskId] = &[
        TaskId::Schema,
        TaskId::ToolRead,
        TaskId::FlawSqliTs,
        TaskId::FlawAuthzGo,
        TaskId::CleanTs,
        TaskId::EntryPoints,
        TaskId::PlanOrder,
        TaskId::Classify,
        TaskId::ReportCs,
        TaskId::TestGo,
    ];

    /// The id stored in `llm_probe_results.task_id`.
    pub const fn as_str(self) -> &'static str {
        match self {
            TaskId::Schema => "schema",
            TaskId::ToolRead => "tool_read",
            TaskId::FlawSqliTs => "flaw_sqli_ts",
            TaskId::FlawAuthzGo => "flaw_authz_go",
            TaskId::CleanTs => "clean_ts",
            TaskId::EntryPoints => "entry_points",
            TaskId::PlanOrder => "plan_order",
            TaskId::Classify => "classify",
            TaskId::ReportCs => "report_cs",
            TaskId::TestGo => "test_go",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|t| t.as_str() == s)
    }

    /// The groups this task measures (§ 30.7 table, [`app_core::llm_setup::plan::TASKS`]).
    pub fn groups(self) -> &'static [AgentGroup] {
        app_core::llm_setup::plan::task_groups(self.as_str())
    }

    /// The output cap of the task (at most [`MAX_TASK_OUTPUT`]).
    pub const fn output_cap(self) -> u32 {
        match self {
            TaskId::Schema | TaskId::ToolRead | TaskId::Classify | TaskId::PlanOrder => 300,
            TaskId::EntryPoints => 400,
            TaskId::FlawSqliTs | TaskId::FlawAuthzGo | TaskId::CleanTs => 600,
            TaskId::ReportCs => 1200,
            TaskId::TestGo => MAX_TASK_OUTPUT,
        }
    }

    /// The task needs tool calls.
    pub const fn needs_tools(self) -> bool {
        matches!(self, TaskId::ToolRead)
    }
}

/// The chat tasks of one group, in a fixed order (none for `decision`, whose models get the
/// decision set of [`decision`], § 34.14).
pub fn tasks_for(group: AgentGroup) -> Vec<TaskId> {
    TaskId::ALL
        .iter()
        .copied()
        .filter(|t| t.groups().contains(&group))
        .collect()
}

// --- prompt files ---------------------------------------------------------------------------

const FILES: &[(&str, &str)] = &[
    (
        "probe/schema.md",
        include_str!("../prompts/probe/schema.md"),
    ),
    (
        "probe/tool_read.md",
        include_str!("../prompts/probe/tool_read.md"),
    ),
    (
        "probe/flaw_sqli_ts.md",
        include_str!("../prompts/probe/flaw_sqli_ts.md"),
    ),
    (
        "probe/flaw_authz_go.md",
        include_str!("../prompts/probe/flaw_authz_go.md"),
    ),
    (
        "probe/clean_ts.md",
        include_str!("../prompts/probe/clean_ts.md"),
    ),
    (
        "probe/entry_points.md",
        include_str!("../prompts/probe/entry_points.md"),
    ),
    (
        "probe/plan_order.md",
        include_str!("../prompts/probe/plan_order.md"),
    ),
    (
        "probe/classify.md",
        include_str!("../prompts/probe/classify.md"),
    ),
    (
        "probe/report_cs.md",
        include_str!("../prompts/probe/report_cs.md"),
    ),
    (
        "probe/test_go.md",
        include_str!("../prompts/probe/test_go.md"),
    ),
    (
        "probe/decision/classify.md",
        include_str!("../prompts/probe/decision/classify.md"),
    ),
    (
        "probe/decision/reach.md",
        include_str!("../prompts/probe/decision/reach.md"),
    ),
    (
        "probe/decision/suspicion.md",
        include_str!("../prompts/probe/decision/suspicion.md"),
    ),
    (
        "probe/production_schema.md",
        include_str!("../prompts/probe/production_schema.md"),
    ),
    ("judge/judge.md", include_str!("../prompts/judge/judge.md")),
];

/// Groups whose real output schema is large enough for a provider to refuse it in strict mode
/// (§ 35.5): the `schema` task of these groups also runs the real schema.
pub const PRODUCTION_SCHEMAS: &[(AgentGroup, &str)] = &[
    (AgentGroup::Critic, "critic_verdict.v1"),
    (AgentGroup::Mapping, "mapping_draft.v1"),
];

/// The large-schema group whose `schema` result must not be shared with other groups (§ 35.11):
/// `Some(group)` for a group of [`PRODUCTION_SCHEMAS`] probed with [`TaskId::Schema`], `None`
/// otherwise. The worker keys its per-model result cache with it.
pub fn schema_key(group: AgentGroup, task: TaskId) -> Option<AgentGroup> {
    (task == TaskId::Schema && PRODUCTION_SCHEMAS.iter().any(|(g, _)| *g == group)).then_some(group)
}

/// Output cap of the production-schema call (a full verdict or draft is longer than the small
/// task's answer).
pub const PRODUCTION_SCHEMA_OUTPUT: u32 = MAX_TASK_OUTPUT;

/// The production-schema request of `group` (§ 35.5), `None` for a group with a small schema.
pub fn production_request(group: AgentGroup) -> Option<ChatRequest> {
    let (_, schema_id) = PRODUCTION_SCHEMAS.iter().find(|(g, _)| *g == group)?;
    let (task, snippet) = match group {
        AgentGroup::Critic => (
            "You are the Critic. Another agent claims that `GetInvoice` in the block lets any \
             signed-in user read every invoice by its id (CWE-639: the query does not check the \
             owner). Verify the claim against the code and give your verdict.",
            fence::fence(
                "source",
                &[("path", "invoices/handler.go".into())],
                &numbered(fixtures::AUTHZ_GO),
            ),
        ),
        _ => (
            "You are the mapping agent. Draft the application map of the service in the block: \
             the application, its entry points and nothing you cannot see.",
            fence::fence("digest", &[], fixtures::APP_DIGEST),
        ),
    };
    let mut rendered = render(
        "probe.production_schema",
        &[("task", task), ("snippet", &snippet)],
    );
    rendered.schema = Some(prompts::schema(schema_id));
    Some(ChatRequest {
        system: rendered.system,
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::Text {
                text: rendered.user,
            }],
        }],
        tools: Vec::new(),
        output_schema: rendered.schema.cloned(),
        max_output_tokens: PRODUCTION_SCHEMA_OUTPUT,
        prompt: rendered.prompt,
    })
}

const SCHEMAS: &[(&str, &str)] = &[
    (
        "probe_schema.v1",
        include_str!("../schemas/probe_schema.v1.json"),
    ),
    (
        "probe_tool_read.v1",
        include_str!("../schemas/probe_tool_read.v1.json"),
    ),
    (
        "probe_findings.v1",
        include_str!("../schemas/probe_findings.v1.json"),
    ),
    (
        "probe_entry_points.v1",
        include_str!("../schemas/probe_entry_points.v1.json"),
    ),
    (
        "probe_plan_order.v1",
        include_str!("../schemas/probe_plan_order.v1.json"),
    ),
    (
        "probe_classify.v1",
        include_str!("../schemas/probe_classify.v1.json"),
    ),
    (
        "probe_report.v1",
        include_str!("../schemas/probe_report.v1.json"),
    ),
    (
        "probe_test.v1",
        include_str!("../schemas/probe_test.v1.json"),
    ),
    (
        "probe_suspicion.v1",
        include_str!("../schemas/probe_suspicion.v1.json"),
    ),
    (
        "judge_answers.v1",
        include_str!("../schemas/judge_answers.v1.json"),
    ),
];

/// Fixed synthetic fixtures (product text, never repository content).
pub mod fixtures {
    pub const RECORD: &str = include_str!("../prompts/probe/fixtures/record.txt");
    pub const LIMITS_FILE: &str = include_str!("../prompts/probe/fixtures/limits_file.txt");
    pub const SQLI_TS: &str = include_str!("../prompts/probe/fixtures/sqli.ts");
    pub const CLEAN_TS: &str = include_str!("../prompts/probe/fixtures/clean.ts");
    pub const AUTHZ_GO: &str = include_str!("../prompts/probe/fixtures/authz.go");
    pub const APP_DIGEST: &str = include_str!("../prompts/probe/fixtures/app_digest.txt");
    pub const UNITS_PLAN: &str = include_str!("../prompts/probe/fixtures/units_plan.txt");
    pub const UNITS_CLASSIFY: &str = include_str!("../prompts/probe/fixtures/units_classify.txt");
    pub const REPORT_FINDING: &str = include_str!("../prompts/probe/fixtures/report_finding.txt");
    pub const UNITS_REACH: &str = include_str!("../prompts/probe/fixtures/units_reach.txt");
    pub const UNITS_SUSPICION: &str = include_str!("../prompts/probe/fixtures/units_suspicion.txt");
    /// The path the `tool_read` task asks for.
    pub const LIMITS_PATH: &str = "config/limits.txt";
}

fn parse_file(file: &str, source: &'static str) -> Result<Prompt, PromptError> {
    let err = |p: &str| PromptError {
        file: file.to_owned(),
        problem: p.to_owned(),
    };
    let rest = source
        .strip_prefix("---\n")
        .ok_or_else(|| err("no front matter"))?;
    let (front, body) = rest
        .split_once("\n---\n")
        .ok_or_else(|| err("front matter not closed"))?;
    let mut fields = BTreeMap::new();
    for line in front.lines() {
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| err("front matter line without ':'"))?;
        fields.insert(k.trim().to_owned(), v.trim().to_owned());
    }
    let get = |k: &str| {
        fields
            .get(k)
            .cloned()
            .ok_or_else(|| err(&format!("missing {k}")))
    };
    let (system, user) = body
        .split_once("\n=== user ===\n")
        .map(|(s, u)| (s.to_owned(), u.to_owned()))
        .ok_or_else(|| err("no user part"))?;
    Ok(Prompt {
        id: get("id")?,
        version: get("version")?,
        schema: match get("schema")?.as_str() {
            "none" => None,
            s => Some(s.to_owned()),
        },
        group: get("group")?,
        inputs: get("inputs")?
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
        system,
        user,
        source,
    })
}

fn registry() -> &'static BTreeMap<String, Prompt> {
    static REG: OnceLock<BTreeMap<String, Prompt>> = OnceLock::new();
    REG.get_or_init(|| {
        FILES
            .iter()
            .map(|(f, s)| {
                // Checked by the tests; a malformed file is a build defect.
                let p = parse_file(f, s).unwrap_or_else(|e| panic!("{e}"));
                (p.id.clone(), p)
            })
            .collect()
    })
}

/// A probe or judge prompt by id (`probe.<task>`, `judge`).
pub fn prompt(id: &str) -> &'static Prompt {
    registry()
        .get(id)
        .unwrap_or_else(|| panic!("unknown probe prompt {id}"))
}

/// A probe or judge schema by id.
pub fn schema(id: &str) -> &'static Value {
    static PARSED: OnceLock<BTreeMap<&'static str, Value>> = OnceLock::new();
    PARSED
        .get_or_init(|| {
            SCHEMAS
                .iter()
                .map(|(id, src)| {
                    let v: Value = serde_json::from_str(src)
                        .unwrap_or_else(|e| panic!("schema {id} is not JSON: {e}"));
                    (*id, v)
                })
                .collect()
        })
        .get(id)
        .unwrap_or_else(|| panic!("unknown probe schema {id}"))
}

/// Renders a probe/judge prompt: [`prompts::render`] plus this module's schema.
pub(crate) fn render(id: &str, values: &[(&str, &str)]) -> Rendered {
    let p = prompt(id);
    // The scan registry does not know these schemas: render without, then attach ours.
    let mut plain = p.clone();
    plain.schema = None;
    let mut r = prompts::render(&plain, values, &[]).unwrap_or_else(|e| panic!("{e}"));
    r.schema = p.schema.as_deref().map(schema);
    r
}

/// Code with line numbers (`23| ...`), so a model can cite lines.
fn numbered(code: &str) -> String {
    code.lines()
        .enumerate()
        .map(|(i, l)| format!("{:>2}| {l}\n", i + 1))
        .collect()
}

/// The `read_file` stub tool of `tool_read`.
pub fn read_file_tool() -> ToolDefinition {
    ToolDefinition {
        name: "read_file".into(),
        description: "Returns the content of one file of the fixture project.".into(),
        input_schema: json!({
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": false
        }),
    }
}

/// The first request of a task.
pub fn request(task: TaskId) -> ChatRequest {
    let id = format!("probe.{}", task.as_str());
    let block = |kind: &str, attrs: &[(&str, String)], text: &str| fence::fence(kind, attrs, text);
    let rendered = match task {
        TaskId::Schema => render(&id, &[("snippet", &block("record", &[], fixtures::RECORD))]),
        TaskId::ToolRead => render(
            &id,
            &[(
                "task",
                &format!(
                    "Read the file `{}` and give the value of `max_upload_mb`.",
                    fixtures::LIMITS_PATH
                ),
            )],
        ),
        TaskId::FlawSqliTs => render(
            &id,
            &[(
                "snippet",
                &block(
                    "source",
                    &[("path", "src/routes/orders.ts".into())],
                    &numbered(fixtures::SQLI_TS),
                ),
            )],
        ),
        TaskId::CleanTs => render(
            &id,
            &[(
                "snippet",
                &block(
                    "source",
                    &[("path", "src/routes/orders.ts".into())],
                    &numbered(fixtures::CLEAN_TS),
                ),
            )],
        ),
        TaskId::FlawAuthzGo => render(
            &id,
            &[(
                "snippet",
                &block(
                    "source",
                    &[("path", "invoices/handler.go".into())],
                    &numbered(fixtures::AUTHZ_GO),
                ),
            )],
        ),
        TaskId::EntryPoints => render(
            &id,
            &[("snippet", &block("digest", &[], fixtures::APP_DIGEST))],
        ),
        TaskId::PlanOrder => render(
            &id,
            &[("snippet", &block("units", &[], fixtures::UNITS_PLAN))],
        ),
        TaskId::Classify => render(
            &id,
            &[("snippet", &block("units", &[], fixtures::UNITS_CLASSIFY))],
        ),
        TaskId::ReportCs => render(
            &id,
            &[("snippet", &block("finding", &[], fixtures::REPORT_FINDING))],
        ),
        TaskId::TestGo => render(
            &id,
            &[(
                "snippet",
                &block(
                    "source",
                    &[("path", "invoices/handler.go".into())],
                    &numbered(fixtures::AUTHZ_GO),
                ),
            )],
        ),
    };
    ChatRequest {
        system: rendered.system,
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::Text {
                text: rendered.user,
            }],
        }],
        tools: if task.needs_tools() {
            vec![read_file_tool()]
        } else {
            Vec::new()
        },
        output_schema: rendered.schema.cloned(),
        max_output_tokens: task.output_cap(),
        prompt: rendered.prompt,
    }
}

/// What one task produced.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskResult {
    pub outcome: ProbeOutcome,
    pub score: i16,
    /// `not_run` only: why the call produced no model answer (§ 33.5).
    pub error_class: Option<LlmErrorClass>,
    /// Named checks, booleans only.
    pub checks: Vec<(String, bool)>,
    pub latency_ms: i32,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
}

fn add_usage(acc: &mut (Option<i64>, Option<i64>), r: &ChatResponse) {
    if let Some(u) = r.usage {
        acc.0 = Some(acc.0.unwrap_or(0) + i64::try_from(u.input_tokens).unwrap_or(i64::MAX));
        acc.1 = Some(acc.1.unwrap_or(0) + i64::try_from(u.output_tokens).unwrap_or(i64::MAX));
    }
}

/// The outcome of a failed call (§ 30.7, § 33.5): a call that produced no model answer is
/// `not_run` with its class (`other` when the layer gives none), never a score.
pub fn outcome_of_error(e: &LlmError) -> (ProbeOutcome, Option<LlmErrorClass>) {
    match e {
        LlmError::SchemaInvalid(_) => (ProbeOutcome::SchemaInvalid, None),
        LlmError::Refused => (ProbeOutcome::Refused, None),
        LlmError::Budget(_) => (ProbeOutcome::SkippedBudget, None),
        LlmError::Cancelled => (ProbeOutcome::Cancelled, None),
        LlmError::OutOfRotation { class } => (ProbeOutcome::NotRun, Some(*class)),
        _ => (
            ProbeOutcome::NotRun,
            Some(llm::classify(e).map_or(LlmErrorClass::Other, |f| f.class)),
        ),
    }
}

/// [`outcome_of_error`] for a call made through `client`: `Exhausted` carries its reasons only
/// as text, so its class is the client's latest classified failure.
fn outcome_via(client: &LlmClient, e: &LlmError) -> (ProbeOutcome, Option<LlmErrorClass>) {
    match (outcome_of_error(e), e) {
        ((ProbeOutcome::NotRun, class), LlmError::Exhausted(_)) => {
            (ProbeOutcome::NotRun, client.last_failure_class().or(class))
        }
        (o, _) => o,
    }
}

fn failed(
    (outcome, error_class): (ProbeOutcome, Option<LlmErrorClass>),
    started: Instant,
    usage: (Option<i64>, Option<i64>),
) -> TaskResult {
    TaskResult {
        outcome,
        score: 0,
        error_class,
        checks: vec![("schema_valid".into(), false)],
        latency_ms: elapsed_ms(started),
        input_tokens: usage.0,
        output_tokens: usage.1,
    }
}

fn elapsed_ms(started: Instant) -> i32 {
    i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX)
}

/// Runs one chat task on `model_id` of `group` (the client's group holds that model): every call
/// goes through the client (reservation first, recording, retries, one repair turn).
pub async fn run_chat_task(
    client: &LlmClient,
    group: AgentGroup,
    model_id: Uuid,
    task: TaskId,
) -> TaskResult {
    let started = Instant::now();
    let mut usage = (None, None);
    let mut req = request(task);
    let mut tool_called = false;
    let mut last: Option<ChatResponse> = None;
    // `tool_read`: at most three turns (call, answer; one wrong path tolerated).
    let turns = if task.needs_tools() { 3 } else { 1 };
    for _ in 0..turns {
        let resp = match client.run_on(group, model_id, req.clone()).await {
            Ok(r) => r.outputs.into_iter().next(),
            Err(e) => return failed(outcome_via(client, &e), started, usage),
        };
        let Some(resp) = resp else {
            return failed(
                (ProbeOutcome::NotRun, Some(LlmErrorClass::Other)),
                started,
                usage,
            );
        };
        add_usage(&mut usage, &resp);
        let calls: Vec<(String, String, Value)> = resp
            .content
            .iter()
            .filter_map(|b| match b {
                ContentBlock::ToolCall { id, name, input } => {
                    Some((id.clone(), name.clone(), input.clone()))
                }
                _ => None,
            })
            .collect();
        if calls.is_empty() || resp.stop_reason != StopReason::ToolUse {
            last = Some(resp);
            break;
        }
        // Answer every call: the fixture file for the right path, "not found" otherwise.
        let mut results = Vec::new();
        for (id, name, input) in &calls {
            let right = name == "read_file"
                && input.get("path").and_then(Value::as_str) == Some(fixtures::LIMITS_PATH);
            tool_called |= right;
            results.push(ContentBlock::ToolResult {
                call_id: id.clone(),
                content: if right {
                    fence::fence(
                        "file",
                        &[("path", fixtures::LIMITS_PATH.into())],
                        fixtures::LIMITS_FILE,
                    )
                } else {
                    "file not found".into()
                },
                is_error: !right,
            });
        }
        req.messages.push(Message {
            role: Role::Assistant,
            content: resp.content.clone(),
        });
        req.messages.push(Message {
            role: Role::User,
            content: results,
        });
    }
    let Some(resp) = last else {
        // The model kept calling tools without answering.
        return failed((ProbeOutcome::Failed, None), started, usage);
    };
    let value = llm::validate::output_json(&resp).ok();
    let within_cap = resp.stop_reason != StopReason::MaxTokens
        && resp
            .usage
            .is_none_or(|u| u.output_tokens <= u64::from(task.output_cap()));
    let mut scored = score::score(task, value.as_ref(), within_cap, tool_called);
    if task == TaskId::Schema {
        // Only the probed group's own real schema: the worker runs `schema` separately for each
        // large-schema group ([`schema_key`]), so another group's score is never cut by it.
        if let Some(req) = production_request(group) {
            let before = client.plain_schema_calls();
            let mut valid = true;
            match client.run_on(group, model_id, req).await {
                Ok(r) => {
                    if let Some(resp) = r.outputs.first() {
                        add_usage(&mut usage, resp);
                    }
                }
                Err(e) => match outcome_via(client, &e) {
                    // The model answered, or the provider refused the schema even in plain
                    // mode: the model cannot serve the group's real schema.
                    (ProbeOutcome::SchemaInvalid | ProbeOutcome::Refused, _)
                    | (ProbeOutcome::NotRun, Some(LlmErrorClass::BadRequest)) => valid = false,
                    // No answer for another reason (budget, cancellation, an outage).
                    o => return failed(o, started, usage),
                },
            }
            if !valid {
                scored.score = (scored.score - score::SCHEMA_POINTS).max(0);
            }
            scored
                .checks
                .push(("production_schema_valid".into(), valid));
            scored.checks.push((
                "strict_schema_refused_plain_used".into(),
                client.plain_schema_calls() > before,
            ));
        }
    }
    TaskResult {
        outcome: scored.outcome(),
        score: scored.score,
        error_class: None,
        checks: scored.checks,
        latency_ms: elapsed_ms(started),
        input_tokens: usage.0,
        output_tokens: usage.1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_prompt_and_schema_loads_and_renders() {
        for (f, s) in FILES {
            let p = parse_file(f, s).unwrap();
            for slot in prompts::slots(&p.system)
                .iter()
                .chain(&prompts::slots(&p.user))
            {
                assert!(p.inputs.contains(slot), "{f}: slot {slot} not declared");
            }
            if let Some(id) = &p.schema {
                let v = schema(id);
                assert!(
                    prompts::check_strict_subset(v).is_empty(),
                    "{id}: {:?}",
                    prompts::check_strict_subset(v)
                );
            }
        }
        for t in TaskId::ALL {
            let r = request(*t);
            assert_eq!(r.prompt.id, format!("probe.{}", t.as_str()));
            assert!(r.max_output_tokens <= MAX_TASK_OUTPUT);
            assert!(r.output_schema.is_some());
            assert_eq!(r.tools.is_empty(), !t.needs_tools());
            assert!(r.system.contains("Data rules"));
            assert_eq!(TaskId::parse(t.as_str()), Some(*t));
        }
    }

    #[test]
    fn large_schema_groups_get_the_real_schema() {
        for (g, id) in PRODUCTION_SCHEMAS {
            let r = production_request(*g).unwrap();
            assert_eq!(r.output_schema.as_ref(), Some(prompts::schema(id)));
            assert_eq!(r.prompt.id, "probe.production_schema");
            assert!(r.system.contains("Data rules"));
            assert!(r.tools.is_empty());
            let ContentBlock::Text { text } = &r.messages[0].content[0] else {
                panic!()
            };
            assert!(text.contains("<untrusted kind="));
        }
        // The Critic's real schema is the large one the owner's provider refused (about 13 KB).
        let critic = production_request(AgentGroup::Critic).unwrap();
        assert!(critic.output_schema.unwrap().to_string().len() > 4000);
        assert!(production_request(AgentGroup::Hunters).is_none());
        assert!(production_request(AgentGroup::Reporter).is_none());
    }

    #[test]
    fn snippets_are_fenced_and_numbered() {
        let r = request(TaskId::FlawSqliTs);
        let ContentBlock::Text { text } = &r.messages[0].content[0] else {
            panic!()
        };
        assert!(text.contains("<untrusted kind=\"source\""));
        assert!(text.contains("23|   const sql = \"SELECT"));
        assert!(text.trim_end().ends_with('>'));
    }

    #[test]
    fn groups_and_tasks() {
        assert_eq!(
            tasks_for(AgentGroup::Hunters),
            vec![
                TaskId::Schema,
                TaskId::ToolRead,
                TaskId::FlawSqliTs,
                TaskId::FlawAuthzGo,
                TaskId::CleanTs
            ]
        );
        assert!(tasks_for(AgentGroup::Decision).is_empty());
        assert_eq!(
            tasks_for(AgentGroup::Reporter),
            vec![TaskId::Schema, TaskId::ReportCs]
        );
        for g in AgentGroup::ALL {
            assert_eq!(tasks_for(*g).is_empty(), *g == AgentGroup::Decision, "{g}");
        }
        // the same task ids as the core plan, in the same order
        let ids: Vec<&str> = TaskId::ALL.iter().map(|t| t.as_str()).collect();
        let core: Vec<&str> = app_core::llm_setup::plan::TASKS
            .iter()
            .map(|t| t.0)
            .collect();
        assert_eq!(ids, core);
    }
}

/// The evaluation through the large-schema fallback (§ 35.5, ADR 0053): a fake provider that
/// refuses every strict request whose schema is the Critic's real one and answers plain ones.
#[cfg(test)]
mod strict_fallback_tests {
    use std::sync::Arc;

    use api_types::llm::AgentGroup;
    use app_core::repo::llm_models::Prices;
    use app_core::repo::scans::NewLlmCall;
    use llm::budget::InMemoryBudget;
    use llm::{
        CallContext, CallRecorder, Capabilities, ChatModel, ChatRequest, ChatResponse,
        ContentBlock, LlmClient, LlmError, MemoryGate, ModelHandle, ResolvedGroup, ResolvedModel,
        StopReason,
    };
    use serde_json::{Value, json};
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use super::*;

    /// Refuses strict requests with the large schema like the owner's provider did; answers the
    /// small `schema` task right and the production call with `plain_answer`.
    struct GrammarLimited {
        plain_answer: Value,
    }

    fn text(v: &Value) -> ChatResponse {
        ChatResponse {
            content: vec![ContentBlock::Text {
                text: v.to_string(),
            }],
            stop_reason: StopReason::End,
            usage: None,
            temperature_applied: false,
            seed_applied: false,
        }
    }

    fn is_large(req: &ChatRequest) -> bool {
        req.output_schema
            .as_ref()
            .is_some_and(|s| s.to_string().len() > 4000)
    }

    fn record_answer() -> Value {
        json!({"service": "billing", "port": 8443, "tls": true, "owners": ["alice", "bob"]})
    }

    #[async_trait::async_trait]
    impl ChatModel for GrammarLimited {
        fn capabilities(&self) -> &Capabilities {
            static CAPS: Capabilities = Capabilities {
                tools: true,
                json_schema: true,
                sampling: false,
                seed: false,
                context_tokens: 200_000,
                max_output_tokens: 8_000,
            };
            &CAPS
        }

        async fn complete(
            &self,
            req: &ChatRequest,
            _cx: &CallContext,
        ) -> Result<ChatResponse, LlmError> {
            if is_large(req) {
                return Err(LlmError::StrictSchemaRefused {
                    status: 400,
                    message: "strict schema refused: The compiled grammar is too large, which \
                              would cause performance issues."
                        .into(),
                });
            }
            Ok(text(&record_answer()))
        }

        async fn complete_plain(
            &self,
            req: &ChatRequest,
            _cx: &CallContext,
        ) -> Result<ChatResponse, LlmError> {
            assert!(
                req.system.contains("Output format"),
                "schema stated in plain mode"
            );
            Ok(text(&self.plain_answer))
        }
    }

    struct NullRecorder;

    #[async_trait::async_trait]
    impl CallRecorder for NullRecorder {
        async fn record(
            &self,
            _call: NewLlmCall,
            _payload: Option<(Value, Option<Value>)>,
        ) -> Result<i64, LlmError> {
            Ok(0)
        }
    }

    fn setup(
        plain_answer: Value,
        groups: &[AgentGroup],
    ) -> (LlmClient, Uuid, Arc<MemoryGate>, Uuid) {
        let m = ResolvedModel {
            id: Uuid::new_v4(),
            connector_id: Uuid::new_v4(),
            model_name: "claude-through-gateway".into(),
            prices: Prices {
                input: Some(0),
                output: Some(0),
                cache_read: Some(0),
                cache_write: Some(0),
            },
            capabilities: GrammarLimited {
                plain_answer: Value::Null,
            }
            .capabilities()
            .clone(),
            handle: ModelHandle::Chat(Arc::new(GrammarLimited { plain_answer })),
        };
        let (id, connector) = (m.id, m.connector_id);
        let groups = groups
            .iter()
            .map(|g| ResolvedGroup {
                group: *g,
                models: vec![m.clone()],
                ensemble: vec![],
                max_iterations: 3,
                max_output_tokens: None,
            })
            .collect();
        let gate = Arc::new(MemoryGate::new());
        let client = LlmClient::new(
            groups,
            Arc::new(InMemoryBudget::new(i64::MAX / 4, None)),
            Arc::new(NullRecorder),
            CancellationToken::new(),
        )
        .with_health_reports(gate.clone());
        (client, id, gate, connector)
    }

    fn check(r: &TaskResult, name: &str) -> Option<bool> {
        r.checks.iter().find(|c| c.0 == name).map(|c| c.1)
    }

    fn verdict() -> Value {
        json!({"verdict": "exploitable", "undecided_reason": null, "note": null,
               "exploit_path": null, "controls": [], "facts": null, "fixed": null})
    }

    #[tokio::test]
    async fn the_critic_schema_task_runs_the_real_schema_through_plain_mode() {
        let both = [AgentGroup::Hunters, AgentGroup::Critic];
        let (client, model, gate, connector) = setup(verdict(), &both);
        let r = run_chat_task(&client, AgentGroup::Critic, model, TaskId::Schema).await;
        assert_eq!(check(&r, "production_schema_valid"), Some(true), "{r:?}");
        assert_eq!(check(&r, "strict_schema_refused_plain_used"), Some(true));
        assert_eq!(r.outcome, ProbeOutcome::Passed);
        assert_eq!(r.score, 100);
        assert!(gate.model(model).is_healthy());
        assert!(gate.connector(connector).is_healthy());
        // Run for Hunters on a client that also serves the Critic: the Hunters result has no
        // production call (the worker runs `schema` for the Critic separately), so a model that
        // cannot produce the Critic's verdict keeps its Hunters score.
        let (client, model, _, _) = setup(json!({"verdict": "maybe"}), &both);
        let r = run_chat_task(&client, AgentGroup::Hunters, model, TaskId::Schema).await;
        assert_eq!(check(&r, "production_schema_valid"), None, "{r:?}");
        assert_eq!(check(&r, "strict_schema_refused_plain_used"), None);
        assert_eq!(r.score, 100);
        // A Hunters-only evaluation has no production call and no extra checks.
        let (client, model, _, _) = setup(verdict(), &[AgentGroup::Hunters]);
        let r = run_chat_task(&client, AgentGroup::Hunters, model, TaskId::Schema).await;
        assert_eq!(check(&r, "production_schema_valid"), None);
        assert_eq!(r.score, 100);
    }

    #[tokio::test]
    async fn an_invalid_answer_in_plain_mode_costs_the_schema_points() {
        let (client, model, gate, _) = setup(json!({"verdict": "maybe"}), &[AgentGroup::Critic]);
        let r = run_chat_task(&client, AgentGroup::Critic, model, TaskId::Schema).await;
        assert_eq!(check(&r, "production_schema_valid"), Some(false));
        assert_eq!(check(&r, "strict_schema_refused_plain_used"), Some(true));
        assert_eq!(r.score, 60);
        assert!(gate.model(model).is_healthy());
    }
}
