//! Evaluation states of a model (`docs/design/stage2.md` § 34.12, ADR 0049 D27): the wire view of
//! the stored columns (with `outdated` computed on read) and the mapping of a finished evaluation
//! run to `evaluated` / `not_evaluated`. Pure functions.

use std::collections::HashMap;

use api_types::llm::{GroupEvaluation, ModelEvaluation};

use super::{DECISION_PROBE_VERSION, PROBE_VERSION};
use crate::domain::{AgentGroup, EvaluationReason, EvaluationStatus, LlmErrorClass, ProbeOutcome};
use crate::repo::llm_models::EvaluationRow;
use crate::repo::llm_setup::ProbeResultRow;

/// Whether an `evaluated` model is outdated (§ 34.12): its chat task-set version is older than
/// `probe_version`, or, for a decision model, its decision task-set version is missing or older
/// than `decision_version`. The current versions are parameters so the rule can be tested with a
/// bumped version.
pub fn is_outdated(
    e: &EvaluationRow,
    decision_model: bool,
    probe_version: i16,
    decision_version: i16,
) -> bool {
    e.status == EvaluationStatus::Evaluated
        && (e.version.is_some_and(|v| v < probe_version)
            || (decision_model && e.decision_version.is_none_or(|v| v < decision_version)))
}

/// Rounded mean of the groups' aptitudes; `None` without a measured group (never 0, § 34.12).
pub fn score(groups: &[GroupEvaluation]) -> Option<i16> {
    if groups.is_empty() {
        return None;
    }
    let sum: i64 = groups.iter().map(|g| i64::from(g.aptitude)).sum();
    Some(((sum as f64 / groups.len() as f64).round() as i64).clamp(0, 100) as i16)
}

/// The wire view of a model's evaluation. `groups` are the model's measured aptitudes (latest run
/// per group); they and the score are shown only for a model with an earlier `evaluated` run that
/// is not `not_evaluated` now (a provider refusal never shows a score, not even an old one).
/// `connector_out_hard`: the model's connector is out of rotation for a hard refusal, so a queued
/// model waits for it.
pub fn view(
    e: &EvaluationRow,
    groups: Vec<GroupEvaluation>,
    decision_model: bool,
    connector_out_hard: bool,
) -> ModelEvaluation {
    let status = if is_outdated(e, decision_model, PROBE_VERSION, DECISION_PROBE_VERSION) {
        EvaluationStatus::Outdated
    } else {
        e.status
    };
    let groups = if e.evaluated_at.is_some() && e.status != EvaluationStatus::NotEvaluated {
        groups
    } else {
        Vec::new()
    };
    ModelEvaluation {
        status,
        reason: e.reason,
        error_class: e.error_class,
        waiting_for_provider: e.status == EvaluationStatus::Queued && connector_out_hard,
        waiting_for_scan: None,
        score: score(&groups),
        groups,
        suitability: None,
        depth: matches!(
            e.status,
            EvaluationStatus::Queued | EvaluationStatus::Running
        )
        .then_some(e.depth),
        run_id: e.run_id,
        version: e.version,
        decision_version: e.decision_version,
        evaluated_at: e.evaluated_at,
        requested_at: matches!(
            e.status,
            EvaluationStatus::Queued | EvaluationStatus::Running
        )
        .then_some(e.requested_at)
        .flatten(),
        ceiling_micros: e.ceiling_micros,
    }
}

/// How a finished evaluation run ended for its model (§ 34.12 step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    /// At least one group has an aptitude; which task sets were measured.
    Evaluated { chat: bool, decision: bool },
    NotEvaluated {
        reason: EvaluationReason,
        class: Option<LlmErrorClass>,
    },
}

fn answered(o: ProbeOutcome) -> bool {
    matches!(
        o,
        ProbeOutcome::Passed
            | ProbeOutcome::Failed
            | ProbeOutcome::SchemaInvalid
            | ProbeOutcome::Refused
    )
}

/// The check a `not_run` probe row carries when the provider answered that the model is a
/// decision model its chat endpoint does not serve (OpenRouter's HTTP 400 "... is a decisions
/// model and cannot be used with the chat/completions endpoint"). Booleans only, never provider
/// text (§ 30.7).
pub const DECISION_MODEL_CHECK: &str = "provider_says_decision_model";

/// Maps the result rows of one model's evaluation run: any group with a task that ran ->
/// `evaluated`; otherwise the first hard refusal -> `provider_refused` with its class; a cancel ->
/// `cancelled`; only `not_run` of other classes -> `provider_failed` with the most frequent class
/// (ties: the first seen), except that a provider answer "this is a decision model"
/// ([`DECISION_MODEL_CHECK`]) gives `decision_model` without a class; every task skipped for the
/// ceiling (the first reservation was denied) -> `budget_exhausted`; nothing recorded ->
/// `internal_error`.
pub fn run_outcome(rows: &[&ProbeResultRow], cancelled: bool) -> RunOutcome {
    let measured = |decision: bool| {
        rows.iter()
            .any(|r| answered(r.outcome) && (r.agent_group == AgentGroup::Decision) == decision)
    };
    let (chat, decision) = (measured(false), measured(true));
    if chat || decision {
        return RunOutcome::Evaluated { chat, decision };
    }
    let not_evaluated = |reason, class| RunOutcome::NotEvaluated { reason, class };
    let classes: Vec<LlmErrorClass> = rows
        .iter()
        .filter(|r| matches!(r.outcome, ProbeOutcome::NotRun | ProbeOutcome::Error))
        .filter_map(|r| r.error_class)
        .collect();
    if let Some(hard) = classes.iter().copied().find(|c| c.is_hard_refusal()) {
        return not_evaluated(EvaluationReason::ProviderRefused, Some(hard));
    }
    if cancelled || rows.iter().any(|r| r.outcome == ProbeOutcome::Cancelled) {
        return not_evaluated(EvaluationReason::Cancelled, None);
    }
    if rows.iter().any(|r| {
        r.checks
            .iter()
            .any(|(n, v)| n == DECISION_MODEL_CHECK && *v)
    }) {
        return not_evaluated(EvaluationReason::DecisionModel, None);
    }
    if !classes.is_empty() {
        let mut counts: HashMap<LlmErrorClass, usize> = HashMap::new();
        for c in &classes {
            *counts.entry(*c).or_default() += 1;
        }
        let most = counts.values().copied().max().unwrap_or(0);
        let class = classes.iter().copied().find(|c| counts[c] == most);
        return not_evaluated(EvaluationReason::ProviderFailed, class);
    }
    if rows
        .iter()
        .any(|r| r.outcome == ProbeOutcome::SkippedBudget)
    {
        return not_evaluated(EvaluationReason::BudgetExhausted, None);
    }
    if rows
        .iter()
        .any(|r| r.outcome == ProbeOutcome::SkippedCapability)
    {
        return not_evaluated(EvaluationReason::NoApplicableGroup, None);
    }
    not_evaluated(EvaluationReason::InternalError, None)
}

/// Whether a model's last evaluation was planned under the other decision status than it has now
/// (§ 34.14, correction of 2026-12-21), so its evaluation is reset and queued again: the model
/// became a decision model (catalogue or listing update, the admin's mark) after it was run
/// through the chat task set, or the other way round. `run_groups`: the groups of the run the
/// evaluation ended with (`None` when there was no run or it is gone). A decision model's run
/// plans the `decision` group only; any other plan was made for a chat model (or, before the
/// correction, for a marked chat model that also got the chat tasks).
///
/// Only settled evaluations (`evaluated`, `not_evaluated`) are reconsidered; a queued model is
/// planned when it is picked, a running one is left alone. A model refused with
/// `no_applicable_group` (no run) or `decision_model` is reconsidered when it is a decision model
/// now: it has the `decision` group to be evaluated for.
pub fn planned_under_other_rule(
    e: &EvaluationRow,
    run_groups: Option<&[AgentGroup]>,
    decision_now: bool,
) -> bool {
    match e.status {
        EvaluationStatus::Evaluated | EvaluationStatus::NotEvaluated => {}
        _ => return false,
    }
    if let Some(groups) = run_groups.filter(|g| !g.is_empty()) {
        let planned_decision = groups.iter().all(|g| *g == AgentGroup::Decision);
        return planned_decision != decision_now;
    }
    decision_now
        && e.status == EvaluationStatus::NotEvaluated
        && matches!(
            e.reason,
            Some(EvaluationReason::NoApplicableGroup | EvaluationReason::DecisionModel)
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(
        group: AgentGroup,
        outcome: ProbeOutcome,
        class: Option<LlmErrorClass>,
    ) -> ProbeResultRow {
        ProbeResultRow {
            run_id: uuid::Uuid::nil(),
            model_id: uuid::Uuid::nil(),
            agent_group: group,
            task_id: "schema".into(),
            outcome,
            score: if outcome == ProbeOutcome::Passed {
                90
            } else {
                0
            },
            error_class: class,
            latency_ms: None,
            input_tokens: None,
            output_tokens: None,
            cost_micros: 0,
            checks: vec![],
            created_at: time::OffsetDateTime::UNIX_EPOCH,
        }
    }

    fn outcome(rows: &[ProbeResultRow], cancelled: bool) -> RunOutcome {
        run_outcome(&rows.iter().collect::<Vec<_>>(), cancelled)
    }

    #[test]
    fn a_run_maps_to_evaluated_or_not_evaluated_with_a_reason() {
        use AgentGroup::{Decision, Hunters};
        use EvaluationReason as R;
        use LlmErrorClass as C;
        use ProbeOutcome as O;
        let ne = |reason, class| RunOutcome::NotEvaluated { reason, class };
        assert_eq!(
            outcome(&[row(Hunters, O::Failed, None)], false),
            RunOutcome::Evaluated {
                chat: true,
                decision: false
            },
            "a failed answer is a measurement"
        );
        assert_eq!(
            outcome(
                &[
                    row(Decision, O::Passed, None),
                    row(Hunters, O::NotRun, Some(C::Timeout))
                ],
                true
            ),
            RunOutcome::Evaluated {
                chat: false,
                decision: true
            },
            "a cancel after a measured group keeps the measurement"
        );
        // § 34.12: a provider refusal is "not evaluated" with its class, never a score of zero.
        assert_eq!(
            outcome(
                &[
                    row(Hunters, O::NotRun, Some(C::Timeout)),
                    row(Hunters, O::NotRun, Some(C::InsufficientCredit)),
                ],
                false
            ),
            ne(R::ProviderRefused, Some(C::InsufficientCredit))
        );
        assert_eq!(
            outcome(
                &[
                    row(Hunters, O::NotRun, Some(C::Timeout)),
                    row(Hunters, O::NotRun, Some(C::ServerError)),
                    row(Hunters, O::NotRun, Some(C::ServerError)),
                ],
                false
            ),
            ne(R::ProviderFailed, Some(C::ServerError))
        );
        assert_eq!(
            outcome(&[row(Hunters, O::SkippedBudget, None)], false),
            ne(R::BudgetExhausted, None)
        );
        assert_eq!(
            outcome(&[row(Hunters, O::Cancelled, None)], false),
            ne(R::Cancelled, None)
        );
        assert_eq!(outcome(&[], true), ne(R::Cancelled, None));
        assert_eq!(outcome(&[], false), ne(R::InternalError, None));
        // The provider said "this is a decision model": its own reason, no class, so the page can
        // ask the admin to mark it.
        let mut said = row(Hunters, O::NotRun, Some(C::BadRequest));
        said.checks = vec![(DECISION_MODEL_CHECK.into(), true)];
        assert_eq!(
            outcome(&[said, row(Hunters, O::NotRun, Some(C::BadRequest))], false),
            ne(R::DecisionModel, None)
        );
    }

    /// § 34.14 (correction of 2026-12-21): a model evaluated under the other decision status is
    /// evaluated again; the upgrade case is the owner's `typesafe/jev-1.16`, run through the chat
    /// task set and refused with `bad_request`.
    #[test]
    fn an_evaluation_planned_under_the_other_rule_is_redone() {
        use AgentGroup::{Critic, Decision, Hunters};
        let mut ne = EvaluationRow {
            status: EvaluationStatus::NotEvaluated,
            reason: Some(EvaluationReason::ProviderFailed),
            error_class: Some(LlmErrorClass::BadRequest),
            ..EvaluationRow::default()
        };
        let chat_plan: &[AgentGroup] = &[Hunters, Critic];
        let decision_plan: &[AgentGroup] = &[Decision];
        let old_marked_plan: &[AgentGroup] = &[Hunters, Decision];
        assert!(planned_under_other_rule(&ne, Some(chat_plan), true));
        assert!(!planned_under_other_rule(&ne, Some(chat_plan), false));
        assert!(!planned_under_other_rule(&ne, Some(decision_plan), true));
        assert!(planned_under_other_rule(&ne, Some(decision_plan), false));
        assert!(planned_under_other_rule(&ne, Some(old_marked_plan), true));
        let ev = evaluated(Some(1), None);
        assert!(planned_under_other_rule(&ev, Some(chat_plan), true));
        // No run: only a refusal that a decision group now answers.
        assert!(!planned_under_other_rule(&ne, None, true));
        ne.reason = Some(EvaluationReason::NoApplicableGroup);
        ne.error_class = None;
        assert!(planned_under_other_rule(&ne, None, true));
        assert!(!planned_under_other_rule(&ne, None, false));
        // Queued and running models are left alone.
        for status in [EvaluationStatus::Queued, EvaluationStatus::Running] {
            let q = EvaluationRow {
                status,
                ..EvaluationRow::default()
            };
            assert!(!planned_under_other_rule(&q, Some(chat_plan), true));
        }
    }

    fn evaluated(version: Option<i16>, decision_version: Option<i16>) -> EvaluationRow {
        EvaluationRow {
            status: EvaluationStatus::Evaluated,
            version,
            decision_version,
            evaluated_at: Some(time::OffsetDateTime::UNIX_EPOCH),
            ..EvaluationRow::default()
        }
    }

    /// § 34.21: bumping the task-set version marks earlier evaluations outdated.
    #[test]
    fn a_newer_task_set_makes_an_evaluation_outdated() {
        let e = evaluated(Some(1), None);
        assert!(!is_outdated(&e, false, 1, 1));
        assert!(is_outdated(&e, false, 2, 1), "probe version bumped");
        assert!(
            is_outdated(&e, true, 1, 1),
            "a decision model without the decision set is outdated"
        );
        let d = evaluated(None, Some(1));
        assert!(
            !is_outdated(&d, true, 2, 1),
            "a decision-only run ignores the chat version"
        );
        assert!(is_outdated(&d, true, 1, 2), "decision version bumped");
        let mut q = e.clone();
        q.status = EvaluationStatus::Queued;
        assert!(
            !is_outdated(&q, false, 2, 1),
            "only evaluated models are outdated"
        );
    }

    #[test]
    fn the_score_is_the_rounded_mean_and_never_zero_without_a_measurement() {
        let g = |a| GroupEvaluation {
            agent_group: AgentGroup::Hunters,
            aptitude: a,
            median_latency_ms: None,
        };
        assert_eq!(score(&[]), None);
        assert_eq!(score(&[g(80), g(65)]), Some(73));
        let mut ne = evaluated(Some(1), None);
        ne.status = EvaluationStatus::NotEvaluated;
        ne.reason = Some(EvaluationReason::ProviderRefused);
        let v = view(&ne, vec![g(80)], false, false);
        assert_eq!((v.score, v.groups.len()), (None, 0));
        let mut q = evaluated(Some(1), None);
        q.status = EvaluationStatus::Queued;
        let v = view(&q, vec![g(80)], false, true);
        assert!(v.waiting_for_provider);
        assert_eq!(
            v.score,
            Some(80),
            "a queued re-evaluation keeps showing the last score"
        );
    }
}
