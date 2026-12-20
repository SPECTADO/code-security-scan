//! Severity rule v1 (§ 12.2) and effective severity (§ 12.3). The rule is code, not a prompt:
//! the Critic only supplies facts, each with a reason.

use api_types::findings::FindingFacts;

use super::FindingsResult;
use crate::domain::{
    AttackComplexity, AttackRequirements, FindingOutcome, ImpactLevel,
    PROTECTED_SEVERITY_DROP_LEVELS, PrivilegesRequired, Reachability, SensitiveData, Severity,
    UserInteraction, lower_severity,
};

/// Bumped whenever the rule changes; stored severities are then recomputed from stored facts.
pub const SEVERITY_RULE_VERSION: i16 = 1;

/// The fact values without the Critic's reasons: the input of the rule and of the CVSS vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FactValues {
    pub reachability: Reachability,
    pub attack_complexity: AttackComplexity,
    pub attack_requirements: AttackRequirements,
    pub privileges_required: PrivilegesRequired,
    pub user_interaction: UserInteraction,
    pub confidentiality: ImpactLevel,
    pub integrity: ImpactLevel,
    pub availability: ImpactLevel,
    pub subsequent_confidentiality: ImpactLevel,
    pub subsequent_integrity: ImpactLevel,
    pub subsequent_availability: ImpactLevel,
    pub sensitive_data: SensitiveData,
}

impl FactValues {
    pub fn of(f: &FindingFacts) -> Self {
        Self {
            reachability: f.reachability.value,
            attack_complexity: f.attack_complexity.value,
            attack_requirements: f.attack_requirements.value,
            privileges_required: f.privileges_required.value,
            user_interaction: f.user_interaction.value,
            confidentiality: f.confidentiality.value,
            integrity: f.integrity.value,
            availability: f.availability.value,
            subsequent_confidentiality: f.subsequent_confidentiality.value,
            subsequent_integrity: f.subsequent_integrity.value,
            subsequent_availability: f.subsequent_availability.value,
            sensitive_data: f.sensitive_data.value,
        }
    }
}

fn lvl(i: ImpactLevel) -> i32 {
    match i {
        ImpactLevel::None => 0,
        ImpactLevel::Low => 1,
        ImpactLevel::High => 2,
    }
}

fn index_of(s: Severity) -> i32 {
    Severity::ALL.iter().position(|x| *x == s).expect("in ALL") as i32
}

/// Rule v1 over plain values (§ 12.2), verbatim.
pub fn rule(f: &FactValues) -> Severity {
    let impact = [
        f.confidentiality,
        f.integrity,
        f.availability,
        f.subsequent_confidentiality,
        f.subsequent_integrity,
        f.subsequent_availability,
    ]
    .into_iter()
    .map(lvl)
    .max()
    .unwrap_or(0);
    if impact == 0 {
        return Severity::Info;
    }
    let base = if impact == 1 {
        Severity::Medium
    } else {
        Severity::High
    };
    let mut adj = 0;
    if f.reachability == Reachability::Network
        && f.privileges_required == PrivilegesRequired::None
        && f.user_interaction == UserInteraction::None
        && f.attack_complexity == AttackComplexity::Low
        && f.attack_requirements == AttackRequirements::None
    {
        adj += 1;
    }
    if f.sensitive_data == SensitiveData::HighlySensitive && lvl(f.confidentiality) == 2 {
        adj += 1;
    }
    if f.privileges_required == PrivilegesRequired::Privileged {
        adj -= 1;
    }
    if matches!(f.reachability, Reachability::Local | Reachability::Physical) {
        adj -= 1;
    }
    if f.user_interaction == UserInteraction::Active {
        adj -= 1;
    }
    if f.attack_complexity == AttackComplexity::High
        || f.attack_requirements == AttackRequirements::Present
    {
        adj -= 1;
    }
    let i = (index_of(base) + adj).clamp(index_of(Severity::Low), index_of(Severity::Critical));
    Severity::ALL[i as usize]
}

/// `computed_severity` = rule(facts).
pub fn compute(facts: &FindingFacts) -> FindingsResult<Severity> {
    Ok(rule(&FactValues::of(facts)))
}

/// Effective severity: the approved override if any, else `computed` lowered by
/// [`crate::domain::PROTECTED_SEVERITY_DROP_LEVELS`] for `protected` (never below `low`, ADR 0038
/// D11), else `computed`.
pub fn effective(
    computed: Severity,
    outcome: FindingOutcome,
    approved_override: Option<Severity>,
) -> FindingsResult<Severity> {
    if let Some(s) = approved_override {
        return Ok(s);
    }
    Ok(match outcome {
        FindingOutcome::Protected => lower_severity(computed, PROTECTED_SEVERITY_DROP_LEVELS),
        // An unverified finding's "computed" severity is the tool estimate (ADR 0043).
        FindingOutcome::Exploitable | FindingOutcome::NeedsReview | FindingOutcome::Unverified => {
            computed
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Every combination of fact values (314,928).
    pub(crate) fn all_facts() -> impl Iterator<Item = FactValues> {
        let impacts = ImpactLevel::ALL;
        Reachability::ALL.iter().flat_map(move |&reachability| {
            AttackComplexity::ALL
                .iter()
                .flat_map(move |&attack_complexity| {
                    AttackRequirements::ALL
                        .iter()
                        .flat_map(move |&attack_requirements| {
                            PrivilegesRequired::ALL
                                .iter()
                                .flat_map(move |&privileges_required| {
                                    UserInteraction::ALL
                                        .iter()
                                        .flat_map(move |&user_interaction| {
                                            SensitiveData::ALL.iter().flat_map(
                                                move |&sensitive_data| {
                                                    (0..impacts.len().pow(6)).map(move |n| {
                                                        let pick = |k: u32| {
                                                            impacts[(n / 3usize.pow(k)) % 3]
                                                        };
                                                        FactValues {
                                                            reachability,
                                                            attack_complexity,
                                                            attack_requirements,
                                                            privileges_required,
                                                            user_interaction,
                                                            confidentiality: pick(0),
                                                            integrity: pick(1),
                                                            availability: pick(2),
                                                            subsequent_confidentiality: pick(3),
                                                            subsequent_integrity: pick(4),
                                                            subsequent_availability: pick(5),
                                                            sensitive_data,
                                                        }
                                                    })
                                                },
                                            )
                                        })
                                })
                        })
                })
        })
    }

    fn next<T: Copy + PartialEq + 'static>(all: &'static [T], v: T) -> Option<T> {
        let i = all.iter().position(|x| *x == v)?;
        all.get(i + 1).copied()
    }

    /// Each one-step move of one fact towards "harder to exploit".
    fn harder(f: &FactValues) -> Vec<FactValues> {
        let mut out = Vec::new();
        if let Some(v) = next(Reachability::ALL, f.reachability) {
            out.push(FactValues {
                reachability: v,
                ..*f
            });
        }
        if let Some(v) = next(AttackComplexity::ALL, f.attack_complexity) {
            out.push(FactValues {
                attack_complexity: v,
                ..*f
            });
        }
        if let Some(v) = next(AttackRequirements::ALL, f.attack_requirements) {
            out.push(FactValues {
                attack_requirements: v,
                ..*f
            });
        }
        if let Some(v) = next(PrivilegesRequired::ALL, f.privileges_required) {
            out.push(FactValues {
                privileges_required: v,
                ..*f
            });
        }
        if let Some(v) = next(UserInteraction::ALL, f.user_interaction) {
            out.push(FactValues {
                user_interaction: v,
                ..*f
            });
        }
        out
    }

    /// Each one-step move of one impact or the data sensitivity upwards.
    fn more_impact(f: &FactValues) -> Vec<FactValues> {
        let mut out = Vec::new();
        let up = |v| next(ImpactLevel::ALL, v);
        if let Some(v) = up(f.confidentiality) {
            out.push(FactValues {
                confidentiality: v,
                ..*f
            });
        }
        if let Some(v) = up(f.integrity) {
            out.push(FactValues { integrity: v, ..*f });
        }
        if let Some(v) = up(f.availability) {
            out.push(FactValues {
                availability: v,
                ..*f
            });
        }
        if let Some(v) = up(f.subsequent_confidentiality) {
            out.push(FactValues {
                subsequent_confidentiality: v,
                ..*f
            });
        }
        if let Some(v) = up(f.subsequent_integrity) {
            out.push(FactValues {
                subsequent_integrity: v,
                ..*f
            });
        }
        if let Some(v) = up(f.subsequent_availability) {
            out.push(FactValues {
                subsequent_availability: v,
                ..*f
            });
        }
        if let Some(v) = next(SensitiveData::ALL, f.sensitive_data) {
            out.push(FactValues {
                sensitive_data: v,
                ..*f
            });
        }
        out
    }

    fn impact(f: &FactValues) -> i32 {
        [
            f.confidentiality,
            f.integrity,
            f.availability,
            f.subsequent_confidentiality,
            f.subsequent_integrity,
            f.subsequent_availability,
        ]
        .into_iter()
        .map(lvl)
        .max()
        .unwrap()
    }

    fn easy(f: &FactValues) -> bool {
        f.reachability == Reachability::Network
            && f.privileges_required == PrivilegesRequired::None
            && f.user_interaction == UserInteraction::None
            && f.attack_complexity == AttackComplexity::Low
            && f.attack_requirements == AttackRequirements::None
    }

    #[test]
    fn exhaustive_properties_of_rule_v1() {
        let mut n = 0usize;
        let mut seen = std::collections::BTreeSet::new();
        for f in all_facts() {
            n += 1;
            let s = rule(&f);
            seen.insert(s);
            // Zero impact is info, and only zero impact is.
            assert_eq!(s == Severity::Info, impact(&f) == 0, "{f:?}");
            // critical needs high impact plus an easy unauthenticated network attack or highly
            // sensitive data exposure.
            if s == Severity::Critical {
                assert_eq!(impact(&f), 2, "{f:?}");
                assert!(
                    easy(&f)
                        || (f.sensitive_data == SensitiveData::HighlySensitive
                            && f.confidentiality == ImpactLevel::High),
                    "{f:?}"
                );
            }
            // Harder to exploit never raises severity.
            for h in harder(&f) {
                assert!(rule(&h) <= s, "{f:?} -> {h:?}");
            }
            // More impact or more sensitive data never lowers it.
            for m in more_impact(&f) {
                assert!(rule(&m) >= s, "{f:?} -> {m:?}");
            }
        }
        assert_eq!(n, 4 * 2 * 2 * 3 * 3 * 3 * 729);
        assert_eq!(seen.len(), 5, "every severity is reachable");
    }

    fn base() -> FactValues {
        FactValues {
            reachability: Reachability::Network,
            attack_complexity: AttackComplexity::Low,
            attack_requirements: AttackRequirements::None,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::None,
            confidentiality: ImpactLevel::High,
            integrity: ImpactLevel::High,
            availability: ImpactLevel::None,
            subsequent_confidentiality: ImpactLevel::None,
            subsequent_integrity: ImpactLevel::None,
            subsequent_availability: ImpactLevel::None,
            sensitive_data: SensitiveData::None,
        }
    }

    #[test]
    fn worked_examples() {
        // Unauthenticated SQL injection reading and writing the database.
        assert_eq!(rule(&base()), Severity::Critical);
        // The same behind an admin login: high impact, no easy bonus, -1 for privileges.
        let admin = FactValues {
            privileges_required: PrivilegesRequired::Privileged,
            ..base()
        };
        assert_eq!(rule(&admin), Severity::Medium);
        // Any user account, but highly sensitive data exposed: high + 1 = critical.
        let user = FactValues {
            privileges_required: PrivilegesRequired::User,
            sensitive_data: SensitiveData::HighlySensitive,
            ..base()
        };
        assert_eq!(rule(&user), Severity::Critical);
        // Low impact, local, with an active victim: clamped at low.
        let local = FactValues {
            reachability: Reachability::Local,
            user_interaction: UserInteraction::Active,
            confidentiality: ImpactLevel::Low,
            integrity: ImpactLevel::None,
            ..base()
        };
        assert_eq!(rule(&local), Severity::Low);
        let none = FactValues {
            confidentiality: ImpactLevel::None,
            integrity: ImpactLevel::None,
            ..base()
        };
        assert_eq!(rule(&none), Severity::Info);
    }

    #[test]
    fn effective_severity() {
        use FindingOutcome::*;
        for &s in Severity::ALL {
            assert_eq!(effective(s, Exploitable, None).unwrap(), s);
            assert_eq!(effective(s, NeedsReview, None).unwrap(), s);
            for &o in Severity::ALL {
                assert_eq!(effective(s, Protected, Some(o)).unwrap(), o);
            }
            let p = effective(s, Protected, None).unwrap();
            // Two levels down, never below low, info stays info (ADR 0038 D11).
            if s == Severity::Info {
                assert_eq!(p, Severity::Info);
            } else {
                assert!(p >= Severity::Low && p <= s);
                assert_eq!(index_of(p), (index_of(s) - 2).max(1));
            }
        }
        assert_eq!(
            effective(Severity::Critical, Protected, None).unwrap(),
            Severity::Medium
        );
        assert_eq!(
            effective(Severity::High, Protected, None).unwrap(),
            Severity::Low
        );
    }
}
