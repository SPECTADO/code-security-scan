//! Reporter (§ 5.2): the user-facing texts of one finding in the project's output language.
//! One tool-less call over the stored finding (facts, exploit path, worker-cut evidence,
//! controls). Deterministic handling: text is masked and cut (title 200 characters, other
//! fields [`TEXT_CHARS`]); an empty title or description is a schema failure (the worker keeps
//! the English fields of the finding).

use api_types::llm::AgentGroup;
use serde::Deserialize;
use serde_json::json;

use crate::common::masker;
use crate::fence::{fence_cut, field};
use crate::runner::{LoopSpec, run};
use crate::{AgentContext, AgentError, LlmAgents, ReportInput, ReportOutput, prompts};

/// Longest description, impact or fix proposal (characters).
pub const TEXT_CHARS: usize = 20_000;

#[derive(Debug, Deserialize)]
struct ReportIn {
    title: String,
    description: String,
    impact: String,
    fix_proposal: String,
}

/// A language code as named in the prompt (`cs` -> `Czech (cs)`); unknown codes are passed
/// as given, reduced to a short single-line value.
pub fn language_name(code: &str) -> String {
    let c = field(code, 20);
    let name = match c.to_ascii_lowercase().as_str() {
        "en" => "English",
        "cs" => "Czech",
        "sk" => "Slovak",
        "de" => "German",
        "pl" => "Polish",
        "fr" => "French",
        "es" => "Spanish",
        _ => return c,
    };
    format!("{name} ({c})")
}

/// Cuts a multi-line text to `max` characters (line breaks kept).
fn cut_chars(s: &str, max: usize) -> String {
    let t = s.trim();
    if t.chars().count() <= max {
        return t.to_owned();
    }
    let mut out: String = t.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub async fn report(
    agents: &LlmAgents,
    cx: &AgentContext,
    client: &llm::LlmClient,
    input: ReportInput,
) -> Result<ReportOutput, AgentError> {
    let store = agents.store.as_ref();
    let masker = masker(cx, store).await?;
    let group = AgentGroup::Reporter;
    let budget = agents.settings.input_bytes(group, 100);
    let f = store
        .finding(input.finding_id)
        .await?
        .ok_or_else(|| AgentError::Tool("the finding does not exist".into()))?;
    let v = json!({
        "class": f.agent_class, "cwe": f.cwe, "title": f.title, "file": f.file_path,
        "symbol": f.symbol, "lines": [f.start_line, f.end_line], "entry_points": f.entry_points,
        "outcome": f.outcome, "severity": f.severity, "facts": f.facts,
        "exploit_path": f.exploit_path,
        "protecting_controls": f.controls.iter().map(|c| json!({
            "kind": c.kind, "file": c.file_path, "symbol": c.symbol, "description": c.description,
        })).collect::<Vec<_>>(),
    });
    let mut task = format!(
        "Verified finding (stored data):\n{}\n\n",
        fence_cut(
            "finding",
            &[],
            &masker.apply(&serde_json::to_string_pretty(&v).unwrap_or_default()),
            budget / 4,
        )
    );
    let mut left = budget / 2;
    for e in &f.evidence {
        let attrs = [
            ("role", e.role.as_str().to_owned()),
            ("path", e.file_path.clone().unwrap_or_default()),
            (
                "lines",
                format!("{}-{}", e.start_line.unwrap_or(0), e.end_line.unwrap_or(0)),
            ),
        ];
        let block = fence_cut(
            "evidence",
            &attrs,
            &masker.apply(&e.excerpt),
            left.max(1_024),
        );
        if block.len() > left {
            break;
        }
        left -= block.len();
        task.push_str(&block);
        task.push_str("\n\n");
    }
    task.push_str("Write the report fields.");
    let language = language_name(&cx.output_language);
    let rendered = prompts::render(
        prompts::get("reporter/report"),
        &[("language", &language), ("task", &task)],
        &[],
    )
    .map_err(|e| AgentError::Tool(e.to_string()))?;
    let out = run(
        cx,
        client,
        LoopSpec {
            group,
            rendered,
            tools: None,
            limits: agents.settings.limits(group),
            input_budget: budget,
        },
    )
    .await?;
    let (_, answer) = out
        .answers
        .into_iter()
        .next()
        .ok_or(AgentError::IterationLimit)?;
    let r: ReportIn = serde_json::from_value(answer).map_err(|_| {
        AgentError::Llm(llm::LlmError::SchemaInvalid(
            "the answer does not match report.v1".into(),
        ))
    })?;
    let title = masker.apply(&field(&r.title, 200));
    let description = masker.apply(&cut_chars(&r.description, TEXT_CHARS));
    if title.is_empty() || description.is_empty() {
        return Err(AgentError::Llm(llm::LlmError::SchemaInvalid(
            "the report has an empty title or description".into(),
        )));
    }
    Ok(ReportOutput {
        title,
        description,
        impact: masker.apply(&cut_chars(&r.impact, TEXT_CHARS)),
        fix_proposal: masker.apply(&cut_chars(&r.fix_proposal, TEXT_CHARS)),
        language: field(&cx.output_language, 20),
    })
}
