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
        score: score(&groups),
        groups,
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

/// Maps the result rows of one model's evaluation run: any group with a task that ran ->
/// `evaluated`; otherwise the first hard refusal -> `provider_refused` with its class; a cancel ->
/// `cancelled`; only `not_run` of other classes -> `provider_failed` with the most frequent class
/// (ties: the first seen); every task skipped for the ceiling (the first reservation was denied)
/// -> `budget_exhausted`; nothing recorded -> `internal_error`.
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
