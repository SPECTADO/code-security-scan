//! The Planner's LLM task (§ 9.1): business-logic flows from the app map and the unit summary.
//! One tool-less call. Deterministic rules: at most [`MAX_FLOWS`] flows; unit references that do
//! not exist in the index are dropped, and a flow left without units is dropped; names and
//! rationales are cut to one line; flows keep the model's order, duplicates (same unit set) are
//! merged into the first.

use std::collections::BTreeSet;

use api_types::llm::AgentGroup;
use serde::Deserialize;

use crate::common::{json_text, masker};
use crate::fence::{fence_cut, field};
use crate::runner::{LoopSpec, run};
use crate::store::View;
use crate::{
    AgentContext, AgentError, BusinessFlow, LlmAgents, PlannerInput, PlannerOutput, prompts,
};

/// Most flows a Planner may propose.
pub const MAX_FLOWS: usize = 20;
/// Most units per flow.
pub const MAX_FLOW_UNITS: usize = 30;

#[derive(Debug, Deserialize)]
struct FlowIn {
    name: String,
    unit_refs: Vec<String>,
    rationale: String,
}

#[derive(Debug, Deserialize)]
struct FlowsIn {
    flows: Vec<FlowIn>,
}

pub async fn planner(
    agents: &LlmAgents,
    cx: &AgentContext,
    client: &llm::LlmClient,
    input: PlannerInput,
) -> Result<PlannerOutput, AgentError> {
    let store = agents.store.as_ref();
    let masker = masker(cx, store).await?;
    let group = AgentGroup::Planner;
    let budget = agents.settings.input_bytes(group, 100);
    let app_map = fence_cut(
        "app_map",
        &[],
        &masker.apply(&json_text(&input.app_map)),
        budget * 2 / 5,
    );
    let units = fence_cut(
        "units_summary",
        &[],
        &masker.apply(&json_text(&input.units_summary)),
        budget * 2 / 5,
    );
    let rendered = prompts::render(
        prompts::get("planner/flows"),
        &[("app_map", &app_map), ("units_summary", &units)],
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
    let answer: FlowsIn = serde_json::from_value(answer).map_err(|_| {
        AgentError::Llm(llm::LlmError::SchemaInvalid(
            "the answer does not match planner_flows.v1".into(),
        ))
    })?;
    let mut view = View::new(store, cx.index_snapshot_id);
    let mut flows: Vec<BusinessFlow> = Vec::new();
    let mut seen: Vec<BTreeSet<String>> = Vec::new();
    for f in answer.flows {
        if flows.len() >= MAX_FLOWS {
            break;
        }
        let mut refs = Vec::new();
        for r in f.unit_refs.iter().take(MAX_FLOW_UNITS * 2) {
            if let Some(u) = view.unit_by_ref(r.trim()).await?
                && !refs.contains(&u.unit_ref())
            {
                refs.push(u.unit_ref());
            }
            if refs.len() >= MAX_FLOW_UNITS {
                break;
            }
        }
        if refs.is_empty() {
            continue;
        }
        let set: BTreeSet<String> = refs.iter().cloned().collect();
        if seen.contains(&set) {
            continue;
        }
        seen.push(set);
        flows.push(BusinessFlow {
            name: masker.apply(&field(&f.name, 200)),
            unit_refs: refs,
            rationale: masker.apply(&field(&f.rationale, 2_000)),
        });
    }
    Ok(PlannerOutput { flows })
}
