//! Which probe tasks and groups apply to which models (`docs/design/stage2.md` § 30.7, § 34.14),
//! the decision-model rule (§ 34.14) and the rule's view of an imported model (§ 30.8, § 34.13).
//! Shared by the API (counts, decision source) and the worker (what to run); `agents::probe`
//! holds the prompts and scoring of the same task ids.

use api_types::llm::{DecisionSource, LlmConnectorKind, LlmErrorClass, ModelTier};
use api_types::llm_setup::{
    CandidateFacts, ProbeModelState, ProbeModelSummary, ProbeOutcome, ProbeRunStatus,
};

use super::rank::{self, Candidate};
use super::roles;
use crate::domain::{AgentGroup, PriceSource};
use crate::repo::llm_models::LlmModelRow;
use crate::repo::llm_setup::ProbeResultRow;

/// The tasks of `probe.v1` and the chat groups each measures (§ 30.7 table), in run order. The
/// chat task set no longer plans the `decision` group (§ 34.14): see [`DECISION_TASKS`].
pub const TASKS: &[(&str, &[AgentGroup])] = {
    use AgentGroup::*;
    &[
        (
            "schema",
            &[
                Mapping, Planner, FirstPass, Hunters, Critic, Reporter, TestWriter,
            ],
        ),
        ("tool_read", &[Mapping, Hunters, Critic, TestWriter]),
        ("flaw_sqli_ts", &[Hunters, Critic]),
        ("flaw_authz_go", &[Hunters, Critic]),
        ("clean_ts", &[Hunters, Critic]),
        ("entry_points", &[Mapping]),
        ("plan_order", &[Planner]),
        ("classify", &[FirstPass]),
        ("report_cs", &[Reporter]),
        ("test_go", &[TestWriter]),
    ]
};

/// The decision task set `decision.v1` (§ 34.14, [`super::DECISION_PROBE_VERSION`]): the questions
/// the decision layer of § 18 asks, on fixed synthetic units. Only the `decision` group.
pub const DECISION_TASKS: &[&str] = &["decision.classify", "decision.reach", "decision.suspicion"];

/// The groups a task measures (empty for an unknown id).
pub fn task_groups(task_id: &str) -> &'static [AgentGroup] {
    if DECISION_TASKS.contains(&task_id) {
        return &[AgentGroup::Decision];
    }
    TASKS
        .iter()
        .find(|t| t.0 == task_id)
        .map(|t| t.1)
        .unwrap_or(&[])
}

/// The task ids of one group, in run order.
pub fn tasks_for(group: AgentGroup) -> Vec<&'static str> {
    if group == AgentGroup::Decision {
        return DECISION_TASKS.to_vec();
    }
    TASKS
        .iter()
        .filter(|t| t.1.contains(&group))
        .map(|t| t.0)
        .collect()
}

/// Why a model counts as a decision model (§ 34.14, D29, corrected 2026-12-21), first match. A
/// decision model is a property of the **model**, not of its connector: the same provider serves
/// chat models on its chat endpoint and decision models on its decision endpoint.
///
/// - `connector`: its connector is a System One engine;
/// - `catalogue`: its stored catalogue tier is `decision`, or the compiled-in catalogue matches
///   its name to a `decision` entry now (read at call time, so a catalogue update is seen without
///   a new import);
/// - `provider`: the connector's provider listing flags it ([`LlmModelRow::provider_decision`]);
/// - `manual`: the admin marked it.
///
/// `None`: it is a chat model.
pub fn decision_source(kind: LlmConnectorKind, m: &LlmModelRow) -> Option<DecisionSource> {
    if kind == LlmConnectorKind::Systemone {
        Some(DecisionSource::Connector)
    } else if m.tier.is_some_and(|t| t.0 == ModelTier::Decision)
        || catalogue_decision(&m.model_name)
    {
        Some(DecisionSource::Catalogue)
    } else if m.provider_decision {
        Some(DecisionSource::Provider)
    } else if m.marked_decision {
        Some(DecisionSource::Manual)
    } else {
        None
    }
}

/// Whether the model is a decision model by [`decision_source`].
pub fn is_decision_model(kind: LlmConnectorKind, m: &LlmModelRow) -> bool {
    decision_source(kind, m).is_some()
}

/// Whether the compiled-in catalogue matches `model_name` to a `decision` entry.
pub fn catalogue_decision(model_name: &str) -> bool {
    super::catalogue::catalogue()
        .match_model(model_name)
        .is_some_and(|e| e.tier == ModelTier::Decision)
}

/// The rule's view of an imported model (no aptitude, no probe exclusion, healthy: the caller
/// sets `out_hard` / `out_soft` from the health tables).
pub fn candidate(m: &LlmModelRow, kind: LlmConnectorKind, connector_enabled: bool) -> Candidate {
    Candidate {
        model_id: m.id,
        connector_id: m.connector_id,
        systemone: kind == LlmConnectorKind::Systemone,
        decision_model: decision_source(kind, m).is_some(),
        model_enabled: m.enabled,
        connector_enabled,
        priced: m.prices.input.is_some() && m.prices.output.is_some(),
        self_hosted: m.price_source == PriceSource::SelfHosted,
        out_hard: false,
        out_soft: false,
        probe_schema_failed: false,
        probe_not_run: false,
        facts: CandidateFacts {
            tier: m.tier.map(|t| t.0),
            tier_source: m.tier.map(|t| t.1),
            family: m.family.clone(),
            price_input: m.prices.input,
            price_output: m.prices.output,
            context_tokens: m.context_tokens,
            max_output_tokens: m.max_output_tokens,
            supports_tools: m.supports_tools,
            supports_json_schema: m.supports_json_schema,
            aptitude: None,
            suitability: None,
            median_latency_ms: None,
        },
    }
}

/// The groups a candidate meets the hard requirements of, among `groups` (empty = all).
pub fn servable_groups(c: &Candidate, groups: &[AgentGroup]) -> Vec<AgentGroup> {
    let wanted: &[AgentGroup] = if groups.is_empty() {
        AgentGroup::ALL
    } else {
        groups
    };
    AgentGroup::ALL
        .iter()
        .copied()
        .filter(|g| wanted.contains(g))
        .filter(|g| rank::exclusion(roles::role(*g), c).is_none())
        .collect()
}

/// `(model, group)` pairs of a run and its task count.
///
/// A task shared by several groups runs once per model and its result is recorded for each of
/// them, so the count is of distinct tasks per model: at most `TASKS.len()` each.
pub fn pairs(cands: &[Candidate], groups: &[AgentGroup]) -> (Vec<(uuid::Uuid, AgentGroup)>, usize) {
    let mut out = Vec::new();
    let mut tasks = 0;
    for c in cands {
        let served = servable_groups(c, groups);
        tasks += TASKS
            .iter()
            .filter(|t| t.1.iter().any(|g| served.contains(g)))
            .count();
        if served.contains(&AgentGroup::Decision) {
            tasks += DECISION_TASKS.len();
        }
        for g in served {
            out.push((c.model_id, g));
        }
    }
    (out, tasks)
}

/// Result rows a run plans for one model (§ 33.5): one per servable group and task (a task
/// shared by several groups counts once per group, as its rows do).
pub fn planned_rows(c: &Candidate, groups: &[AgentGroup]) -> i32 {
    servable_groups(c, groups)
        .iter()
        .map(|g| tasks_for(*g).len() as i32)
        .sum()
}

/// One model's progress and outcome in a probe run (§ 33.5), from its planned row count and its
/// result rows; the error fields come from the class of the first hard refusal among the rows,
/// else the latest `not_run` row (the caller replaces them with the call's when one is
/// recorded). Only `measured` gives an aptitude: a model whose every task was skipped for budget
/// or never answered is never shown as done.
pub fn model_summary(
    model_id: uuid::Uuid,
    planned: i32,
    rows: &[&ProbeResultRow],
    run_status: ProbeRunStatus,
) -> ProbeModelSummary {
    let count =
        |f: &dyn Fn(ProbeOutcome) -> bool| rows.iter().filter(|r| f(r.outcome)).count() as i32;
    let ran = count(&|o| {
        matches!(
            o,
            ProbeOutcome::Passed
                | ProbeOutcome::Failed
                | ProbeOutcome::SchemaInvalid
                | ProbeOutcome::Refused
        )
    });
    let not_run = count(&|o| matches!(o, ProbeOutcome::NotRun | ProbeOutcome::Error));
    let skipped = count(&|o| {
        matches!(
            o,
            ProbeOutcome::SkippedBudget | ProbeOutcome::SkippedCapability | ProbeOutcome::Cancelled
        )
    });
    let budget = count(&|o| o == ProbeOutcome::SkippedBudget);
    let cancelled = count(&|o| o == ProbeOutcome::Cancelled);
    let classes: Vec<LlmErrorClass> = rows.iter().filter_map(|r| r.error_class).collect();
    let hard = classes.iter().copied().find(|c| c.is_hard_refusal());
    let active = matches!(run_status, ProbeRunStatus::Queued | ProbeRunStatus::Running);
    let state = if rows.is_empty() {
        match run_status {
            ProbeRunStatus::Queued | ProbeRunStatus::Running => ProbeModelState::Waiting,
            ProbeRunStatus::Cancelled => ProbeModelState::Cancelled,
            _ => ProbeModelState::NotRun,
        }
    } else if active && (rows.len() as i32) < planned {
        ProbeModelState::InProgress
    } else if ran > 0 {
        ProbeModelState::Measured
    } else if hard.is_some() {
        ProbeModelState::Refused
    } else if not_run > 0 {
        ProbeModelState::NotRun
    } else if budget > 0 {
        ProbeModelState::SkippedBudget
    } else if cancelled > 0 {
        ProbeModelState::Cancelled
    } else {
        ProbeModelState::NotRun
    };
    ProbeModelSummary {
        model_id,
        state,
        planned_tasks: planned,
        ran_tasks: ran,
        not_run_tasks: not_run,
        skipped_tasks: skipped,
        error_class: hard.or_else(|| classes.last().copied()),
        http_status: None,
        error_message: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ollama_decision_models_are_in_the_catalogue() {
        for n in ["laya", "laya:latest", "tev1:0.8b", "nimble"] {
            assert!(catalogue_decision(n), "{n}");
        }
        assert!(!catalogue_decision("qwen3:8b"));
    }

    #[test]
    fn every_group_has_tasks_and_task_ids_are_unique() {
        for g in AgentGroup::ALL {
            assert!(!tasks_for(*g).is_empty(), "{g}");
        }
        let mut ids: Vec<&str> = TASKS
            .iter()
            .map(|t| t.0)
            .chain(DECISION_TASKS.iter().copied())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), TASKS.len() + DECISION_TASKS.len());
        // § 34.14: decision models get the decision set only; the chat set plans no decision.
        assert_eq!(tasks_for(AgentGroup::Decision), DECISION_TASKS);
        assert!(TASKS.iter().all(|t| !t.1.contains(&AgentGroup::Decision)));
        assert_eq!(task_groups("decision.reach"), &[AgentGroup::Decision]);
        assert_eq!(task_groups("nope"), &[] as &[AgentGroup]);
    }

    /// The bug this guards: a task shared by several groups was counted once per group, so
    /// thirteen capable models already passed the cap of the documented twenty.
    #[test]
    fn a_shared_task_counts_once_per_model() {
        let c = Candidate {
            model_id: uuid::Uuid::new_v4(),
            connector_id: uuid::Uuid::new_v4(),
            systemone: false,
            decision_model: false,
            model_enabled: true,
            connector_enabled: true,
            priced: true,
            self_hosted: false,
            out_hard: false,
            out_soft: false,
            probe_schema_failed: false,
            probe_not_run: false,
            facts: CandidateFacts {
                tier: None,
                tier_source: None,
                family: None,
                price_input: Some(0),
                price_output: Some(0),
                context_tokens: 1_000_000,
                max_output_tokens: Some(128_000),
                supports_tools: true,
                supports_json_schema: true,
                aptitude: None,
                suitability: None,
                median_latency_ms: None,
            },
        };
        let served = servable_groups(&c, &[]);
        let per_group: usize = served.iter().map(|g| tasks_for(*g).len()).sum();
        let distinct = TASKS
            .iter()
            .filter(|t| t.1.iter().any(|g| served.contains(g)))
            .count();
        assert!(served.contains(&AgentGroup::Hunters) && served.contains(&AgentGroup::Critic));
        assert!(per_group > distinct, "these groups share tasks");
        let cands = vec![c; crate::llm_setup::PROBE_MAX_MODELS];
        let (pairs, tasks) = pairs(&cands, &[]);
        assert_eq!(pairs.len(), cands.len() * served.len());
        assert_eq!(tasks, cands.len() * distinct);
        assert!(tasks <= crate::llm_setup::PROBE_MAX_TASKS);
        assert_eq!(planned_rows(&cands[0], &[]) as usize, per_group);
    }

    fn row(outcome: ProbeOutcome, class: Option<LlmErrorClass>) -> ProbeResultRow {
        ProbeResultRow {
            run_id: uuid::Uuid::nil(),
            model_id: uuid::Uuid::nil(),
            agent_group: AgentGroup::Hunters,
            task_id: "schema".into(),
            outcome,
            score: 0,
            error_class: class,
            latency_ms: None,
            input_tokens: None,
            output_tokens: None,
            cost_micros: 0,
            checks: vec![],
            created_at: time::OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn model_states() {
        use ProbeModelState as S;
        let id = uuid::Uuid::nil();
        let state = |rows: &[ProbeResultRow], planned, status| {
            model_summary(id, planned, &rows.iter().collect::<Vec<_>>(), status).state
        };
        let credit = Some(LlmErrorClass::InsufficientCredit);
        assert_eq!(state(&[], 3, ProbeRunStatus::Running), S::Waiting);
        assert_eq!(
            state(
                &[row(ProbeOutcome::Passed, None)],
                3,
                ProbeRunStatus::Running
            ),
            S::InProgress
        );
        let refused = [
            row(ProbeOutcome::NotRun, credit),
            row(ProbeOutcome::NotRun, credit),
        ];
        assert_eq!(state(&refused, 2, ProbeRunStatus::Partial), S::Refused);
        let s = model_summary(
            id,
            2,
            &refused.iter().collect::<Vec<_>>(),
            ProbeRunStatus::Partial,
        );
        assert_eq!((s.ran_tasks, s.not_run_tasks), (0, 2));
        assert_eq!(s.error_class, credit);
        assert_eq!(
            state(
                &[row(ProbeOutcome::NotRun, Some(LlmErrorClass::Timeout))],
                1,
                ProbeRunStatus::Partial
            ),
            S::NotRun
        );
        // The bug this guards: every task skipped for budget was shown as done.
        assert_eq!(
            state(
                &[
                    row(ProbeOutcome::SkippedBudget, None),
                    row(ProbeOutcome::SkippedBudget, None)
                ],
                2,
                ProbeRunStatus::Partial
            ),
            S::SkippedBudget
        );
        assert_eq!(
            state(
                &[
                    row(ProbeOutcome::Passed, None),
                    row(ProbeOutcome::NotRun, credit)
                ],
                2,
                ProbeRunStatus::Partial
            ),
            S::Measured
        );
        assert_eq!(
            state(
                &[row(ProbeOutcome::Cancelled, None)],
                2,
                ProbeRunStatus::Cancelled
            ),
            S::Cancelled
        );
        // Rows written before `not_run` existed.
        assert_eq!(
            state(
                &[row(ProbeOutcome::Error, None)],
                1,
                ProbeRunStatus::Partial
            ),
            S::NotRun
        );
    }
}
