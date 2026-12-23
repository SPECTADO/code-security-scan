//! Mapping Critic verdicts to outcomes and lifecycle effects (§ 11.3, § 14.4), protected-control
//! rechecks (§ 11.4) and isolated test results to levels (§ 13).
//!
//! Fail-safe (OpenAnt idea): no technical failure ever yields [`VerdictEffect::Reject`] or
//! [`VerdictEffect::Fixed`]; "fixed" needs the Critic's `fixed = true` **and** a change of the
//! code context fingerprint over the frozen unit set.

use super::lifecycle::is_open;
use super::{FindingsError, FindingsResult};
use crate::domain::{
    FindingOutcome, FindingState, NeedsReviewReason, TestRunResult, VerificationLevel,
};

/// The Critic's verdict (`critic_verdict.v1`), or a task failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CriticResult {
    Exploitable,
    Refuted {
        fixed: Option<bool>,
    },
    Protected,
    Undecided,
    /// All models failed or schema invalid twice.
    Failed,
    /// Iteration cap reached.
    IterationLimit,
}

/// The existing finding a re-examination is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Existing {
    pub state: FindingState,
    pub outcome: FindingOutcome,
    /// The code context fingerprint over the frozen unit set differs (or a unit is gone).
    pub code_changed: bool,
}

/// What to do with the candidate or finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictEffect {
    /// Not a finding (candidate `rejected`); for a `fixed` finding: it stays fixed.
    Reject,
    /// Create or update with this outcome, reason and level. For an existing finding the stored
    /// level is merged with [`merged_level`].
    Set {
        outcome: FindingOutcome,
        needs_review_reason: Option<NeedsReviewReason>,
        level: VerificationLevel,
    },
    /// Close as `fixed` (Critic evidence attached), subject to the isolated test fix check
    /// ([`fix_check`]).
    Fixed,
    /// ADR 0058: the verification of an open finding failed technically, so there is no new
    /// verdict: outcome, level, facts and severity stay as they are.
    Keep,
    /// ADR 0043: the Critic refuted an **unverified** `new` finding (reported by an analyser
    /// only): the scanner closes it as `false_positive` (`lifecycle::check_dismissal`).
    Dismiss,
}

fn needs_review(reason: NeedsReviewReason) -> VerdictEffect {
    VerdictEffect::Set {
        outcome: FindingOutcome::NeedsReview,
        needs_review_reason: Some(reason),
        level: VerificationLevel::CodeOnly,
    }
}

fn verified(outcome: FindingOutcome) -> VerdictEffect {
    VerdictEffect::Set {
        outcome,
        needs_review_reason: None,
        level: VerificationLevel::Critic,
    }
}

/// The table of § 11.3 (`existing = None` for a new candidate).
///
/// - A technical failure on an open finding keeps the earlier verdict (ADR 0058), except
///   `protected`: that is the one outcome that reads as safe, so it goes to `needs_review`.
/// - An existing `fixed` finding found again is judged like a new candidate: `Set` means it is
///   reopened as a regression (`lifecycle`: `fixed -> new` by the scanner), `Reject` leaves it
///   closed.
/// - `false_positive` / `accepted_risk` findings are never re-examined (§ 14.4: only
///   `changed_since_decision` is set): `Invalid`.
pub fn effect(result: CriticResult, existing: Option<Existing>) -> FindingsResult<VerdictEffect> {
    let reexamined = match existing {
        None => None,
        Some(e) if e.state == FindingState::Fixed => None,
        Some(e) if is_open(e.state) => Some(e),
        Some(e) => {
            return Err(FindingsError::Invalid(format!(
                "a {} finding is not re-examined",
                e.state
            )));
        }
    };
    Ok(match result {
        CriticResult::Failed | CriticResult::IterationLimit
            if reexamined.is_some_and(|e| e.outcome != FindingOutcome::Protected) =>
        {
            VerdictEffect::Keep
        }
        CriticResult::Exploitable => verified(FindingOutcome::Exploitable),
        CriticResult::Protected => verified(FindingOutcome::Protected),
        CriticResult::Undecided => needs_review(NeedsReviewReason::CriticUndecided),
        CriticResult::Failed => needs_review(NeedsReviewReason::VerificationFailed),
        CriticResult::IterationLimit => needs_review(NeedsReviewReason::IterationLimit),
        CriticResult::Refuted { fixed } => match reexamined {
            None => VerdictEffect::Reject,
            // ADR 0043: an analyser-only finding nobody decided on was never verified, so a
            // refutation rejects it (closed as a false positive by the scanner), unless the code
            // changed and the Critic says it was fixed.
            Some(e) if e.outcome == FindingOutcome::Unverified && e.state == FindingState::New => {
                if fixed == Some(true) && e.code_changed {
                    VerdictEffect::Fixed
                } else {
                    VerdictEffect::Dismiss
                }
            }
            // Fixed only with a code change; a refutation of a previously verified finding is not
            // trusted on its own, and "fixed" without a code change is a changed opinion.
            Some(e) if fixed == Some(true) && e.code_changed => VerdictEffect::Fixed,
            Some(_) => needs_review(NeedsReviewReason::CriticUndecided),
        },
    })
}

/// The level stored after a re-examination: a verification once achieved is not lost by a later
/// undecided or repeated verdict (`max(stored, verdict)`), except that a `protected` outcome
/// takes the verdict's level, because an earlier demonstration no longer holds once a control
/// blocks the path.
pub fn merged_level(
    stored: VerificationLevel,
    verdict: VerificationLevel,
    outcome: FindingOutcome,
) -> VerificationLevel {
    if outcome == FindingOutcome::Protected {
        verdict
    } else {
        stored.max(verdict)
    }
}

/// Level after an isolated test run (level only, never severity, § 13): `demonstrated` raises it
/// to `isolated_test` (a `live` level stays); anything else leaves it unchanged, a weak test
/// proves nothing. Tests run only for verified findings, so `code_only` is `Invalid`.
pub fn level_after_test(
    current: VerificationLevel,
    result: TestRunResult,
) -> FindingsResult<VerificationLevel> {
    if current == VerificationLevel::CodeOnly {
        return Err(FindingsError::Invalid(
            "isolated tests run only for findings the Critic verified".into(),
        ));
    }
    Ok(match result {
        TestRunResult::Demonstrated => current.max(VerificationLevel::IsolatedTest),
        TestRunResult::NotDemonstrated
        | TestRunResult::Error
        | TestRunResult::Timeout
        | TestRunResult::BuildFailed => current,
    })
}

/// Outcome of the fix confirmation of § 13 when the Critic said `fixed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixCheck {
    /// Close as fixed.
    Close,
    /// The stored test still demonstrates the flaw: stays open, event `fix_contradicted`.
    Contradicted,
}

/// `run` is the `fix_check` run of the stored test (`None` when the finding has no test).
/// Evidence beats opinion: only a demonstration keeps it open; a test that cannot run (build
/// failure, error, timeout) leaves the Critic's decision in force.
pub fn fix_check(run: Option<TestRunResult>) -> FixCheck {
    match run {
        Some(TestRunResult::Demonstrated) => FixCheck::Contradicted,
        _ => FixCheck::Close,
    }
}

/// Result of the per-scan `control_recheck` of a protected finding (§ 11.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlRecheck {
    /// Every control fingerprint and the code context are unchanged: no LLM call.
    Unchanged,
    /// The Critic re-examines; `control_gone` when a control no longer resolves at all.
    Reexamine { control_gone: bool },
}

/// `controls`: per stored control, `(stored fingerprint, fingerprint recomputed in the current
/// snapshot or None when the control or one of its application sites no longer resolves)`.
pub fn control_recheck(context_changed: bool, controls: &[(&str, Option<&str>)]) -> ControlRecheck {
    let gone = controls.iter().any(|(_, now)| now.is_none());
    let changed = controls
        .iter()
        .any(|(stored, now)| now.is_some_and(|n| n != *stored));
    if context_changed || gone || changed {
        ControlRecheck::Reexamine { control_gone: gone }
    } else {
        ControlRecheck::Unchanged
    }
}

/// What a full scan does with an existing finding (§ 14.4), before any Critic call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RescanAction {
    /// Reuse the cached verdict; update `last_seen` / `last_verified`.
    ReuseVerdict,
    /// Critic re-examination (tier 0); apply [`effect`] to its result.
    Reexamine,
    /// Nothing to run (closed by a decision with unchanged code, or fixed and not found again).
    Keep,
    /// `false_positive` / `accepted_risk` whose code changed: `changed_since_decision = true`,
    /// not re-verified automatically.
    MarkChangedSinceDecision,
    /// A `fixed` finding found again: verify like a new candidate; a passing verdict reopens it
    /// as a regression.
    VerifyAsCandidate,
}

/// `found_again`: a Hunter candidate of this scan has the finding's fingerprint (or a move
/// match). `code_changed`: the recomputed context fingerprint over the frozen set differs.
/// `cache_hit`: the verdict cache has the key of § 14.3. An open finding is never closed by
/// absence: not found and unchanged means its cached verdict is reused (or, on a miss after a
/// threat model or prompt change, re-examined).
pub fn rescan(
    state: FindingState,
    found_again: bool,
    code_changed: bool,
    cache_hit: bool,
) -> RescanAction {
    match state {
        FindingState::New | FindingState::Confirmed => {
            if cache_hit && !code_changed {
                RescanAction::ReuseVerdict
            } else {
                RescanAction::Reexamine
            }
        }
        FindingState::FalsePositive | FindingState::AcceptedRisk => {
            if code_changed {
                RescanAction::MarkChangedSinceDecision
            } else {
                RescanAction::Keep
            }
        }
        FindingState::Fixed => {
            if found_again {
                RescanAction::VerifyAsCandidate
            } else {
                RescanAction::Keep
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_results() -> Vec<CriticResult> {
        let mut v = vec![
            CriticResult::Exploitable,
            CriticResult::Protected,
            CriticResult::Undecided,
            CriticResult::Failed,
            CriticResult::IterationLimit,
        ];
        for fixed in [None, Some(false), Some(true)] {
            v.push(CriticResult::Refuted { fixed });
        }
        v
    }

    fn existing(state: FindingState, outcome: FindingOutcome, code_changed: bool) -> Existing {
        Existing {
            state,
            outcome,
            code_changed,
        }
    }

    #[test]
    fn new_candidates() {
        use VerificationLevel::*;
        assert_eq!(
            effect(CriticResult::Exploitable, None).unwrap(),
            verified(FindingOutcome::Exploitable)
        );
        assert_eq!(
            effect(CriticResult::Protected, None).unwrap(),
            VerdictEffect::Set {
                outcome: FindingOutcome::Protected,
                needs_review_reason: None,
                level: Critic
            }
        );
        for fixed in [None, Some(false), Some(true)] {
            assert_eq!(
                effect(CriticResult::Refuted { fixed }, None).unwrap(),
                VerdictEffect::Reject
            );
        }
        assert_eq!(
            effect(CriticResult::Undecided, None).unwrap(),
            needs_review(NeedsReviewReason::CriticUndecided)
        );
        assert_eq!(
            effect(CriticResult::Failed, None).unwrap(),
            needs_review(NeedsReviewReason::VerificationFailed)
        );
        assert_eq!(
            effect(CriticResult::IterationLimit, None).unwrap(),
            needs_review(NeedsReviewReason::IterationLimit)
        );
    }

    /// Property over every verdict x open state x outcome x code change.
    #[test]
    fn reexamination_table_and_fail_safe() {
        for r in all_results() {
            for state in [FindingState::New, FindingState::Confirmed] {
                for &outcome in FindingOutcome::ALL {
                    for code_changed in [false, true] {
                        let e = effect(r, Some(existing(state, outcome, code_changed))).unwrap();
                        // An open finding is never rejected by a re-examination.
                        assert_ne!(e, VerdictEffect::Reject, "{r:?}");
                        // Only an undecided unverified finding is dismissed (ADR 0043).
                        assert_eq!(
                            e == VerdictEffect::Dismiss,
                            outcome == FindingOutcome::Unverified
                                && state == FindingState::New
                                && matches!(r, CriticResult::Refuted { fixed }
                                    if fixed != Some(true) || !code_changed),
                            "{r:?} {state} {outcome} {code_changed}"
                        );
                        // Fixed only for refuted + fixed=true + code change.
                        assert_eq!(
                            e == VerdictEffect::Fixed,
                            r == CriticResult::Refuted { fixed: Some(true) } && code_changed,
                            "{r:?} {code_changed}"
                        );
                        // Technical failures are never safe: the verdict stays, and `protected`
                        // is not trusted any more (ADR 0058).
                        let failed =
                            matches!(r, CriticResult::Failed | CriticResult::IterationLimit);
                        assert_eq!(
                            e == VerdictEffect::Keep,
                            failed && outcome != FindingOutcome::Protected,
                            "{r:?} {outcome}"
                        );
                        if r == CriticResult::Undecided
                            || (failed && outcome == FindingOutcome::Protected)
                        {
                            assert!(matches!(
                                e,
                                VerdictEffect::Set {
                                    outcome: FindingOutcome::NeedsReview,
                                    ..
                                }
                            ));
                        }
                        // The schema invariants: needs_review <=> reason; code_only only for
                        // needs_review.
                        if let VerdictEffect::Set {
                            outcome,
                            needs_review_reason,
                            level,
                        } = e
                        {
                            assert_eq!(
                                outcome == FindingOutcome::NeedsReview,
                                needs_review_reason.is_some()
                            );
                            assert!(
                                outcome == FindingOutcome::NeedsReview
                                    || level != VerificationLevel::CodeOnly
                            );
                        }
                    }
                }
            }
        }
    }

    /// ADR 0043: a refuted unverified finding nobody decided on is dismissed (never fixed
    /// without a code change); a failed verification leaves it unverified (ADR 0058); every other
    /// verdict makes it a regular finding, never `unverified` again; a confirmed one is treated like any verified finding.
    #[test]
    fn unverified_findings_are_verified_or_dismissed() {
        for r in all_results() {
            for code_changed in [false, true] {
                let new = existing(FindingState::New, FindingOutcome::Unverified, code_changed);
                let e = effect(r, Some(new)).unwrap();
                match r {
                    CriticResult::Refuted { fixed } => {
                        if fixed == Some(true) && code_changed {
                            assert_eq!(e, VerdictEffect::Fixed);
                        } else {
                            assert_eq!(e, VerdictEffect::Dismiss, "{r:?} {code_changed}");
                        }
                    }
                    CriticResult::Failed | CriticResult::IterationLimit => {
                        assert_eq!(e, VerdictEffect::Keep);
                    }
                    _ => assert!(matches!(e, VerdictEffect::Set { outcome, .. }
                        if outcome != FindingOutcome::Unverified)),
                }
                let confirmed = existing(
                    FindingState::Confirmed,
                    FindingOutcome::Unverified,
                    code_changed,
                );
                let e = effect(r, Some(confirmed)).unwrap();
                assert_ne!(e, VerdictEffect::Dismiss);
                if matches!(r, CriticResult::Refuted { fixed } if fixed != Some(true) || !code_changed)
                {
                    assert_eq!(e, needs_review(NeedsReviewReason::CriticUndecided));
                }
            }
        }
    }

    #[test]
    fn fixed_is_refused_when_code_is_unchanged() {
        let e = effect(
            CriticResult::Refuted { fixed: Some(true) },
            Some(existing(
                FindingState::Confirmed,
                FindingOutcome::Exploitable,
                false,
            )),
        )
        .unwrap();
        assert_eq!(e, needs_review(NeedsReviewReason::CriticUndecided));
        let e = effect(
            CriticResult::Refuted { fixed: Some(true) },
            Some(existing(
                FindingState::New,
                FindingOutcome::Exploitable,
                true,
            )),
        )
        .unwrap();
        assert_eq!(e, VerdictEffect::Fixed);
    }

    #[test]
    fn closed_findings() {
        // A fixed finding found again: judged like a candidate (regression when it passes).
        let fixed = Some(existing(
            FindingState::Fixed,
            FindingOutcome::Exploitable,
            true,
        ));
        assert_eq!(
            effect(CriticResult::Exploitable, fixed).unwrap(),
            verified(FindingOutcome::Exploitable)
        );
        assert_eq!(
            effect(CriticResult::Refuted { fixed: Some(true) }, fixed).unwrap(),
            VerdictEffect::Reject
        );
        for state in [FindingState::FalsePositive, FindingState::AcceptedRisk] {
            assert!(
                effect(
                    CriticResult::Exploitable,
                    Some(existing(state, FindingOutcome::Exploitable, true))
                )
                .is_err()
            );
        }
    }

    #[test]
    fn levels() {
        use VerificationLevel::*;
        assert_eq!(
            merged_level(IsolatedTest, CodeOnly, FindingOutcome::NeedsReview),
            IsolatedTest
        );
        assert_eq!(
            merged_level(IsolatedTest, Critic, FindingOutcome::Exploitable),
            IsolatedTest
        );
        assert_eq!(
            merged_level(CodeOnly, Critic, FindingOutcome::Exploitable),
            Critic
        );
        assert_eq!(
            merged_level(IsolatedTest, Critic, FindingOutcome::Protected),
            Critic
        );
        for &l in VerificationLevel::ALL {
            for &r in TestRunResult::ALL {
                let got = level_after_test(l, r);
                if l == CodeOnly {
                    assert!(got.is_err());
                    continue;
                }
                let got = got.unwrap();
                // Never lowers; only a demonstration raises, and only up to isolated_test.
                assert!(got >= l);
                assert_eq!(
                    got != l,
                    r == TestRunResult::Demonstrated && l < IsolatedTest
                );
            }
        }
        assert_eq!(
            level_after_test(Live, TestRunResult::Demonstrated).unwrap(),
            Live
        );
    }

    #[test]
    fn fix_confirmation() {
        assert_eq!(
            fix_check(Some(TestRunResult::Demonstrated)),
            FixCheck::Contradicted
        );
        for r in [
            TestRunResult::NotDemonstrated,
            TestRunResult::BuildFailed,
            TestRunResult::Error,
            TestRunResult::Timeout,
        ] {
            assert_eq!(fix_check(Some(r)), FixCheck::Close);
        }
        assert_eq!(fix_check(None), FixCheck::Close);
    }

    #[test]
    fn protected_control_recheck() {
        assert_eq!(
            control_recheck(false, &[("a", Some("a")), ("b", Some("b"))]),
            ControlRecheck::Unchanged
        );
        assert_eq!(control_recheck(false, &[]), ControlRecheck::Unchanged);
        // requireAdmin removed from the route registration: its fingerprint (which covers the
        // application site) changed although the control's own body did not -> re-examine.
        assert_eq!(
            control_recheck(false, &[("a", Some("a2"))]),
            ControlRecheck::Reexamine {
                control_gone: false
            }
        );
        assert_eq!(
            control_recheck(false, &[("a", None)]),
            ControlRecheck::Reexamine { control_gone: true }
        );
        assert_eq!(
            control_recheck(true, &[("a", Some("a"))]),
            ControlRecheck::Reexamine {
                control_gone: false
            }
        );
        // Then the Critic says exploitable: the protected finding re-opens as exploitable.
        let e = effect(
            CriticResult::Exploitable,
            Some(existing(FindingState::New, FindingOutcome::Protected, true)),
        )
        .unwrap();
        assert_eq!(e, verified(FindingOutcome::Exploitable));
    }

    #[test]
    fn rescan_rules() {
        use FindingState::*;
        use RescanAction::*;
        for found in [false, true] {
            for s in [New, Confirmed] {
                assert_eq!(rescan(s, found, false, true), ReuseVerdict);
                assert_eq!(rescan(s, found, true, false), Reexamine);
                assert_eq!(rescan(s, found, false, false), Reexamine);
                // Never Keep: an open finding is not closed (nor skipped) by absence.
                assert_ne!(rescan(s, found, true, true), Keep);
            }
            for s in [FalsePositive, AcceptedRisk] {
                assert_eq!(rescan(s, found, false, false), Keep);
                assert_eq!(rescan(s, found, true, false), MarkChangedSinceDecision);
            }
        }
        assert_eq!(rescan(Fixed, true, false, false), VerifyAsCandidate);
        assert_eq!(rescan(Fixed, false, true, false), Keep);
    }
}
