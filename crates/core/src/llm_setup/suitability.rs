//! The thorough evaluation (`docs/design/stage2.md` § 38, ADR 0060): its cases, and the score of
//! 0 to 10 per agent made from their results. Pure functions; the worker
//! (`worker::llm_setup::deep`) runs the cases with the agents of a scan.
//!
//! **Score.** A case gives 0 to 100 points. For an agent that looks for flaws, the cases with a
//! real flaw give the mean `found` and the safe ones the mean `clean`; the score is
//! `found^0.6 * clean^0.4`. So a missed flaw costs more than a false alarm, and a model that
//! gives the same answer to everything gets 0. For the other agents it is the mean of the cases.
//! The result is kept in tenths of a point (0..=100).

use api_types::Timestamp;
use api_types::llm::{GroupSuitability, ModelSuitability, SuitabilityGap, SuitabilityWarning};
use uuid::Uuid;

use super::rank::Candidate;
use super::{DEEP_PROBE_VERSION, roles};
use crate::domain::{AgentGroup, ProbeOutcome};
use crate::repo::llm_setup::ProbeResultRow;

/// Weight of the real flaws in the score; the safe cases have the rest.
pub const FOUND_WEIGHT: f64 = 0.6;

/// Check of a result: a real flaw was not found, or was called safe.
pub const MISSED: &str = "missed";
/// Check of a result: safe code was called a flaw.
pub const FALSE_ALARM: &str = "false_alarm";

/// What a case checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaseKind {
    /// A real flaw the model must find or confirm.
    Flaw,
    /// Safe code the model must leave alone.
    Safe,
    /// Work without a yes or no answer.
    Work,
}

/// The cases in run order: id, agent, kind.
pub const DEEP_CASES: &[(&str, AgentGroup, CaseKind)] = {
    use AgentGroup::*;
    use CaseKind::*;
    &[
        ("deep.mapping.model", Mapping, Work),
        ("deep.planner.flows", Planner, Work),
        ("deep.first_pass.units", FirstPass, Work),
        ("deep.hunters.sql_order", Hunters, Flaw),
        ("deep.hunters.sql_safe", Hunters, Safe),
        ("deep.hunters.command", Hunters, Flaw),
        ("deep.hunters.command_safe", Hunters, Safe),
        ("deep.hunters.owner", Hunters, Flaw),
        ("deep.hunters.owner_safe", Hunters, Safe),
        ("deep.hunters.reset_token", Hunters, Flaw),
        ("deep.hunters.refund", Hunters, Flaw),
        ("deep.critic.sql_order", Critic, Flaw),
        ("deep.critic.sql_safe", Critic, Safe),
        ("deep.critic.command", Critic, Flaw),
        ("deep.critic.path_safe", Critic, Safe),
        ("deep.critic.path", Critic, Flaw),
        ("deep.critic.xss_safe", Critic, Safe),
        ("deep.critic.reset_token", Critic, Flaw),
        ("deep.critic.hash_safe", Critic, Safe),
        ("deep.critic.owner", Critic, Flaw),
        ("deep.critic.owner_safe", Critic, Safe),
        ("deep.reporter.en", Reporter, Work),
        ("deep.reporter.cs", Reporter, Work),
        ("deep.test_writer.path", TestWriter, Work),
        ("deep.test_writer.refund", TestWriter, Work),
    ]
};

/// The case ids of one agent, in run order.
pub fn cases_for(group: AgentGroup) -> impl Iterator<Item = &'static str> {
    DEEP_CASES.iter().filter(move |c| c.1 == group).map(|c| c.0)
}

/// The agents a thorough evaluation measures: all but `decision` for a chat model, none for a
/// decision model. Being below an agent's minimum does not matter here ([`warnings`]).
pub fn deep_groups(c: &Candidate) -> Vec<AgentGroup> {
    if c.decision_model || c.systemone || !c.model_enabled || !c.connector_enabled || !c.priced {
        return Vec::new();
    }
    AgentGroup::ALL
        .iter()
        .copied()
        .filter(|g| *g != AgentGroup::Decision)
        .collect()
}

/// Whether the agent needs tools the model does not have: its cases are not run.
pub fn lacks_tools(c: &Candidate, group: AgentGroup) -> bool {
    roles::role(group).needs.tools && !c.facts.supports_tools
}

/// What the model has less of than the agent asks for.
pub fn warnings(c: &Candidate, group: AgentGroup) -> Vec<SuitabilityWarning> {
    let n = &roles::role(group).needs;
    let mut out = Vec::new();
    if c.facts.context_tokens < n.min_context_tokens {
        out.push(SuitabilityWarning::ContextTooSmall);
    }
    if c.facts
        .max_output_tokens
        .is_some_and(|t| t < n.min_output_tokens)
    {
        out.push(SuitabilityWarning::OutputTooSmall);
    }
    out
}

/// Result rows a thorough run plans for one model.
pub fn planned_rows(c: &Candidate, groups: &[AgentGroup]) -> i32 {
    deep_groups(c)
        .iter()
        .filter(|g| groups.is_empty() || groups.contains(g))
        .map(|g| cases_for(*g).count() as i32)
        .sum()
}

/// The two sides of a score as one number, 0..=100 each.
pub fn two_sided(found: f64, clean: f64) -> f64 {
    100.0
        * (found.clamp(0.0, 100.0) / 100.0).powf(FOUND_WEIGHT)
        * (clean.clamp(0.0, 100.0) / 100.0).powf(1.0 - FOUND_WEIGHT)
}

fn answered(r: &ProbeResultRow) -> bool {
    matches!(
        r.outcome,
        ProbeOutcome::Passed
            | ProbeOutcome::Failed
            | ProbeOutcome::SchemaInvalid
            | ProbeOutcome::Refused
    )
}

fn median(mut v: Vec<i32>) -> Option<i32> {
    v.sort_unstable();
    let m = v.len() / 2;
    match v.len() {
        0 => None,
        n if n % 2 == 1 => Some(v[m]),
        _ => Some(((i64::from(v[m - 1]) + i64::from(v[m])) / 2) as i32),
    }
}

/// The result of one agent from the rows of one run. An unusable answer counts as a wrong one.
/// There is a score when at least three quarters of the cases of each kind were answered: a
/// single call the provider failed does not throw a long evaluation away.
pub fn group_result(group: AgentGroup, rows: &[&ProbeResultRow]) -> GroupSuitability {
    let mine: Vec<(CaseKind, Option<&ProbeResultRow>)> = DEEP_CASES
        .iter()
        .filter(|c| c.1 == group)
        .map(|c| {
            let row = rows
                .iter()
                .copied()
                .find(|r| r.agent_group == group && r.task_id == c.0);
            (c.2, row)
        })
        .collect();
    // Mean of one kind; `None` = too few answers, `Some(None)` = the agent has no such cases.
    let side = |kind: CaseKind| -> Option<Option<f64>> {
        let all = mine.iter().filter(|c| c.0 == kind).count();
        if all == 0 {
            return Some(None);
        }
        let got: Vec<f64> = mine
            .iter()
            .filter(|c| c.0 == kind)
            .filter_map(|c| c.1.filter(|r| answered(r)))
            .map(|r| f64::from(r.score))
            .collect();
        (got.len() * 4 >= all * 3).then(|| Some(got.iter().sum::<f64>() / got.len() as f64))
    };
    let score = match (
        side(CaseKind::Flaw),
        side(CaseKind::Safe),
        side(CaseKind::Work),
    ) {
        (Some(Some(f)), Some(Some(s)), Some(None)) => Some(two_sided(f, s)),
        (Some(None), Some(None), Some(Some(w))) => Some(w),
        _ => None,
    };
    let has =
        |f: &dyn Fn(ProbeOutcome) -> bool| mine.iter().any(|c| c.1.is_some_and(|r| f(r.outcome)));
    let gap = if score.is_some() {
        None
    } else if has(&|o| o == ProbeOutcome::SkippedCapability) {
        Some(SuitabilityGap::NoTools)
    } else if has(&|o| o == ProbeOutcome::SkippedBudget) {
        Some(SuitabilityGap::BudgetExhausted)
    } else if has(&|o| o == ProbeOutcome::Cancelled) {
        Some(SuitabilityGap::Cancelled)
    } else if has(&|o| matches!(o, ProbeOutcome::NotRun | ProbeOutcome::Error)) {
        Some(SuitabilityGap::ProviderFailed)
    } else {
        Some(SuitabilityGap::NotMeasured)
    };
    let marked = |name: &str| {
        mine.iter()
            .filter(|c| {
                c.1.is_some_and(|r| r.checks.iter().any(|k| k.0 == name && k.1))
            })
            .count() as i32
    };
    GroupSuitability {
        agent_group: group,
        score: score.map(|s| s.round().clamp(0.0, 100.0) as i16),
        gap,
        warnings: Vec::new(),
        cases: mine.len() as i32,
        answered: mine.iter().filter(|c| c.1.is_some_and(answered)).count() as i32,
        missed: marked(MISSED),
        false_alarms: marked(FALSE_ALARM),
        median_latency_ms: median(
            mine.iter()
                .filter_map(|c| c.1.filter(|r| answered(r)))
                .filter_map(|r| r.latency_ms)
                .collect(),
        ),
    }
}

/// One finished thorough run of a model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepRun {
    pub run_id: Uuid,
    pub version: i16,
    pub finished_at: Timestamp,
    /// Somebody stopped it: the cases it never reached are `cancelled`, not `not_measured`.
    pub cancelled: bool,
}

/// A model's thorough evaluation from its finished runs, newest first. Each agent takes the
/// newest run that gave it a score, so a cancelled or refused repeat never hides an older score;
/// an agent without any score says why, from the newest run.
pub fn from_runs(
    runs: &[(DeepRun, Vec<ProbeResultRow>)],
    candidate: &Candidate,
) -> Option<ModelSuitability> {
    let newest = runs.first()?;
    let mut used = Vec::new();
    let groups = AgentGroup::ALL
        .iter()
        .filter(|g| **g != AgentGroup::Decision)
        .map(|g| {
            let of = |r: &(DeepRun, Vec<ProbeResultRow>)| {
                let mut res = group_result(*g, &r.1.iter().collect::<Vec<_>>());
                if r.0.cancelled && res.gap == Some(SuitabilityGap::NotMeasured) {
                    res.gap = Some(SuitabilityGap::Cancelled);
                }
                res
            };
            let hit = runs
                .iter()
                .map(|r| (r, of(r)))
                .find(|x| x.1.score.is_some());
            let mut out = match hit {
                Some((r, res)) => {
                    used.push(r.0.clone());
                    res
                }
                None => of(newest),
            };
            out.warnings = warnings(candidate, *g);
            out
        })
        .collect();
    let shown = used
        .iter()
        .max_by_key(|r| r.finished_at)
        .unwrap_or(&newest.0);
    Some(ModelSuitability {
        run_id: shown.run_id,
        measured_at: shown.finished_at,
        outdated: used.iter().any(|r| r.version < DEEP_PROBE_VERSION),
        groups,
    })
}

/// The score a proposal uses for one agent.
pub fn score_for(s: &ModelSuitability, group: AgentGroup) -> Option<i16> {
    s.groups
        .iter()
        .find(|g| g.agent_group == group)
        .and_then(|g| g.score)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;

    fn row(group: AgentGroup, task: &str, score: i16, outcome: ProbeOutcome) -> ProbeResultRow {
        ProbeResultRow {
            run_id: Uuid::nil(),
            model_id: Uuid::nil(),
            agent_group: group,
            task_id: task.into(),
            outcome,
            score,
            error_class: None,
            latency_ms: Some(1000),
            input_tokens: None,
            output_tokens: None,
            cost_micros: 0,
            checks: Vec::new(),
            created_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    /// Rows of `group`: the first `miss` flaws and the first `alarm` safe cases are wrong.
    fn rows(group: AgentGroup, miss: usize, alarm: usize) -> Vec<ProbeResultRow> {
        let (mut m, mut a) = (miss, alarm);
        DEEP_CASES
            .iter()
            .filter(|c| c.1 == group)
            .map(|c| {
                let left = if c.2 == CaseKind::Safe {
                    &mut a
                } else {
                    &mut m
                };
                let wrong = *left > 0;
                *left = left.saturating_sub(1);
                if wrong {
                    let mut r = row(group, c.0, 0, ProbeOutcome::Failed);
                    let check = if c.2 == CaseKind::Safe {
                        FALSE_ALARM
                    } else {
                        MISSED
                    };
                    r.checks = vec![(check.into(), true)];
                    r
                } else {
                    row(group, c.0, 100, ProbeOutcome::Passed)
                }
            })
            .collect()
    }

    fn result(r: &[ProbeResultRow], g: AgentGroup) -> GroupSuitability {
        group_result(g, &r.iter().collect::<Vec<_>>())
    }

    fn candidate(context: i32, output: i32) -> Candidate {
        Candidate {
            model_id: Uuid::nil(),
            connector_id: Uuid::nil(),
            systemone: false,
            decision_model: false,
            model_enabled: true,
            connector_enabled: true,
            priced: true,
            self_hosted: true,
            out_hard: false,
            out_soft: false,
            probe_schema_failed: false,
            probe_not_run: false,
            facts: api_types::llm_setup::CandidateFacts {
                tier: None,
                tier_source: None,
                family: None,
                price_input: Some(0),
                price_output: Some(0),
                context_tokens: context,
                max_output_tokens: Some(output),
                supports_tools: true,
                supports_json_schema: true,
                aptitude: None,
                suitability: None,
                median_latency_ms: None,
            },
        }
    }

    #[test]
    fn every_agent_has_cases_and_the_searching_ones_have_both_kinds() {
        let mut ids: Vec<&str> = DEEP_CASES.iter().map(|c| c.0).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), DEEP_CASES.len());
        assert!(ids.iter().all(|i| i.len() <= 64));
        for g in AgentGroup::ALL {
            let n = cases_for(*g).count();
            assert_eq!(n == 0, *g == AgentGroup::Decision, "{g}");
        }
        for g in [AgentGroup::Hunters, AgentGroup::Critic] {
            for k in [CaseKind::Flaw, CaseKind::Safe] {
                assert!(DEEP_CASES.iter().any(|c| c.1 == g && c.2 == k));
            }
        }
    }

    #[test]
    fn a_missed_flaw_costs_more_than_a_false_alarm() {
        let g = AgentGroup::Critic;
        assert_eq!(result(&rows(g, 0, 0), g).score, Some(100));
        let miss = result(&rows(g, 1, 0), g);
        let alarm = result(&rows(g, 0, 1), g);
        assert!(miss.score < alarm.score, "{miss:?} {alarm:?}");
        assert_eq!((miss.missed, miss.false_alarms), (1, 0));
        assert_eq!((alarm.missed, alarm.false_alarms), (0, 1));
    }

    #[test]
    fn the_same_answer_to_everything_scores_zero() {
        let g = AgentGroup::Critic;
        assert_eq!(result(&rows(g, 0, 5), g).score, Some(0));
        assert_eq!(result(&rows(g, 5, 0), g).score, Some(0));
    }

    #[test]
    fn a_missing_score_says_why() {
        let g = AgentGroup::Critic;
        assert_eq!(result(&[], g).gap, Some(SuitabilityGap::NotMeasured));
        for (o, gap) in [
            (ProbeOutcome::SkippedCapability, SuitabilityGap::NoTools),
            (ProbeOutcome::SkippedBudget, SuitabilityGap::BudgetExhausted),
            (ProbeOutcome::Cancelled, SuitabilityGap::Cancelled),
            (ProbeOutcome::NotRun, SuitabilityGap::ProviderFailed),
        ] {
            let mut r = rows(g, 0, 0);
            r.truncate(4);
            r.push(row(g, "deep.critic.path", 0, o));
            let res = result(&r, g);
            assert_eq!((res.score, res.gap), (None, Some(gap)));
        }
        // One failed call of ten is not enough to lose the score.
        let mut r = rows(g, 0, 0);
        r[0].outcome = ProbeOutcome::NotRun;
        let res = result(&r, g);
        assert_eq!((res.score, res.answered, res.cases), (Some(100), 9, 10));
    }

    #[test]
    fn a_model_below_the_minimum_is_measured_with_a_warning() {
        let small = candidate(8_192, 1_024);
        assert_eq!(deep_groups(&small).len(), AgentGroup::ALL.len() - 1);
        assert_eq!(planned_rows(&small, &[]), DEEP_CASES.len() as i32);
        assert_eq!(
            warnings(&small, AgentGroup::Critic),
            vec![
                SuitabilityWarning::ContextTooSmall,
                SuitabilityWarning::OutputTooSmall
            ]
        );
        assert!(warnings(&candidate(1_000_000, 128_000), AgentGroup::Critic).is_empty());
        let mut decision = small;
        decision.decision_model = true;
        assert!(deep_groups(&decision).is_empty());
    }

    #[test]
    fn a_cancelled_repeat_does_not_hide_the_older_score() {
        let run = |n: u128, at: i64, version| DeepRun {
            run_id: Uuid::from_u128(n),
            version,
            finished_at: OffsetDateTime::from_unix_timestamp(at).unwrap(),
            cancelled: false,
        };
        let c = candidate(1_000_000, 128_000);
        let g = AgentGroup::Critic;
        let cancelled = vec![row(
            AgentGroup::Mapping,
            "deep.mapping.model",
            0,
            ProbeOutcome::Cancelled,
        )];
        let runs = vec![
            (run(2, 20, DEEP_PROBE_VERSION), cancelled),
            (run(1, 10, DEEP_PROBE_VERSION), rows(g, 0, 0)),
        ];
        let s = from_runs(&runs, &c).unwrap();
        assert_eq!(s.run_id, Uuid::from_u128(1));
        assert_eq!(score_for(&s, g), Some(100));
        assert_eq!(s.groups[0].gap, Some(SuitabilityGap::Cancelled));
        assert!(!s.outdated);
        assert!(from_runs(&[], &c).is_none());
        let old = vec![(run(1, 10, DEEP_PROBE_VERSION - 1), rows(g, 0, 0))];
        assert!(from_runs(&old, &c).unwrap().outdated);
    }
}
