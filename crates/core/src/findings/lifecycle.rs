//! Lifecycle transitions (§ 15). The repository (`repo::findings::set_state`) checks every
//! transition again, so a caller that forgets to ask cannot write an illegal state.

use super::{FindingsError, FindingsResult};
use crate::domain::{FindingOutcome, FindingState};

/// Longest reason the database accepts (`false_positive_reason`, `accepted_risk_reason`).
pub const MAX_REASON_CHARS: usize = 4000;

/// Who asks for a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// The pipeline (Critic verdicts, rescan rules).
    Scanner,
    /// A resolver or an admin (the API checks the role; § 15 gives both the same transitions).
    User,
}

/// A requested transition with what the table requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition<'a> {
    /// `None` for a new finding.
    pub from: Option<FindingState>,
    pub to: FindingState,
    pub actor: Actor,
    pub reason: Option<&'a str>,
}

/// `new` and `confirmed` are open: re-examined by scans, closable only by the Critic.
pub fn is_open(state: FindingState) -> bool {
    matches!(state, FindingState::New | FindingState::Confirmed)
}

/// What a permitted transition requires besides the actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Needs {
    Nothing,
    Reason,
}

/// The table of § 15: `(from, to) -> (actor, needs)`.
fn rule(from: Option<FindingState>, to: FindingState) -> Option<(Actor, Needs)> {
    use FindingState::*;
    Some(match (from, to) {
        (None, New) => (Actor::Scanner, Needs::Nothing),
        (Some(New), Confirmed) => (Actor::User, Needs::Nothing),
        (Some(New | Confirmed), FalsePositive) => (Actor::User, Needs::Reason),
        (Some(New | Confirmed), AcceptedRisk) => (Actor::User, Needs::Reason),
        (Some(New | Confirmed), Fixed) => (Actor::Scanner, Needs::Nothing),
        (Some(FalsePositive | AcceptedRisk), New) => (Actor::User, Needs::Reason),
        (Some(Fixed), New) => (Actor::Scanner, Needs::Nothing),
        _ => return None,
    })
}

/// `Ok` when the transition is in the table of § 15 (with its conditions), `Refused` otherwise
/// (for example a user setting `fixed`); `Invalid` for a reason longer than the column allows.
pub fn check(t: &Transition<'_>) -> FindingsResult<()> {
    let Some((actor, needs)) = rule(t.from, t.to) else {
        return Err(FindingsError::Refused("this state change is not allowed"));
    };
    if actor != t.actor {
        return Err(FindingsError::Refused(match (t.to, t.actor) {
            (FindingState::Fixed, Actor::User) => {
                "only the Critic closes a finding as fixed; request a re-verification instead"
            }
            (_, Actor::User) => "only the scanner makes this state change",
            (_, Actor::Scanner) => "only a resolver or an admin makes this state change",
        }));
    }
    if let Some(r) = t.reason
        && r.chars().count() > MAX_REASON_CHARS
    {
        return Err(FindingsError::Invalid(format!(
            "reason longer than {MAX_REASON_CHARS} characters"
        )));
    }
    if needs == Needs::Reason && t.reason.is_none_or(|r| r.trim().is_empty()) {
        return Err(FindingsError::Refused(
            "a reason is required for this state change",
        ));
    }
    Ok(())
}

/// The one scanner-made `false_positive` (ADR 0043, extends the table of § 15): the Critic
/// refuted an **unverified** finding (reported by an analyser only) that is still `new`. A
/// `confirmed` unverified finding carries a resolver's decision and is not dismissed (a
/// refutation then makes it `needs_review`, as for any verified finding); every other
/// combination is `Refused`.
pub fn check_dismissal(from: FindingState, outcome: FindingOutcome) -> FindingsResult<()> {
    if from == FindingState::New && outcome == FindingOutcome::Unverified {
        Ok(())
    } else {
        Err(FindingsError::Refused(
            "only an undecided unverified finding is dismissed by the scanner",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use FindingState::*;

    #[test]
    fn only_new_unverified_findings_are_dismissed_by_the_scanner() {
        for &state in FindingState::ALL {
            for &outcome in FindingOutcome::ALL {
                let ok = state == New && outcome == FindingOutcome::Unverified;
                assert_eq!(
                    check_dismissal(state, outcome).is_ok(),
                    ok,
                    "{state} {outcome}"
                );
            }
        }
    }

    const ACTORS: [Actor; 2] = [Actor::Scanner, Actor::User];

    /// The complete expected table: every allowed `(from, to, actor, reason required)`.
    const ALLOWED: &[(Option<FindingState>, FindingState, Actor, bool)] = &[
        (None, New, Actor::Scanner, false),
        (Some(New), Confirmed, Actor::User, false),
        (Some(New), FalsePositive, Actor::User, true),
        (Some(Confirmed), FalsePositive, Actor::User, true),
        (Some(New), AcceptedRisk, Actor::User, true),
        (Some(Confirmed), AcceptedRisk, Actor::User, true),
        (Some(New), Fixed, Actor::Scanner, false),
        (Some(Confirmed), Fixed, Actor::Scanner, false),
        (Some(FalsePositive), New, Actor::User, true),
        (Some(AcceptedRisk), New, Actor::User, true),
        (Some(Fixed), New, Actor::Scanner, false),
    ];

    /// Property over the whole space: from (incl. none) x to x actor x reason.
    #[test]
    fn transition_table_is_exactly_section_15() {
        let froms: Vec<Option<FindingState>> = std::iter::once(None)
            .chain(FindingState::ALL.iter().copied().map(Some))
            .collect();
        let mut allowed_seen = 0;
        for &from in &froms {
            for &to in FindingState::ALL {
                for actor in ACTORS {
                    for reason in [None, Some(""), Some("   "), Some("internal tool only")] {
                        let got = check(&Transition {
                            from,
                            to,
                            actor,
                            reason,
                        });
                        let expected = ALLOWED
                            .iter()
                            .find(|(f, t, a, _)| *f == from && *t == to && *a == actor);
                        match expected {
                            None => assert!(
                                matches!(got, Err(FindingsError::Refused(_))),
                                "{from:?} -> {to:?} by {actor:?} must be refused"
                            ),
                            Some((_, _, _, needs_reason)) => {
                                let has = reason.is_some_and(|r| !r.trim().is_empty());
                                assert_eq!(
                                    got.is_ok(),
                                    !needs_reason || has,
                                    "{from:?} -> {to:?} by {actor:?} with {reason:?}"
                                );
                                if got.is_ok() && reason == Some("internal tool only") {
                                    allowed_seen += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(allowed_seen, ALLOWED.len());
    }

    #[test]
    fn users_cannot_close_and_nothing_stays_in_place() {
        for from in [New, Confirmed] {
            let e = check(&Transition {
                from: Some(from),
                to: Fixed,
                actor: Actor::User,
                reason: Some("done"),
            })
            .unwrap_err();
            assert!(matches!(e, FindingsError::Refused(m) if m.contains("re-verification")));
        }
        for &s in FindingState::ALL {
            for actor in ACTORS {
                assert!(
                    check(&Transition {
                        from: Some(s),
                        to: s,
                        actor,
                        reason: Some("x")
                    })
                    .is_err()
                );
            }
        }
        // Fixed is left only by the scanner (regression), never by a user.
        assert!(
            check(&Transition {
                from: Some(Fixed),
                to: New,
                actor: Actor::User,
                reason: Some("x")
            })
            .is_err()
        );
        let long = "x".repeat(MAX_REASON_CHARS + 1);
        assert!(matches!(
            check(&Transition {
                from: Some(New),
                to: FalsePositive,
                actor: Actor::User,
                reason: Some(&long)
            }),
            Err(FindingsError::Invalid(_))
        ));
        assert!(is_open(New) && is_open(Confirmed) && !is_open(Fixed) && !is_open(FalsePositive));
    }
}
