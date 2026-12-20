//! CVSS 4.0 supplement (§ 12.4): base vector from the facts, score with the `cvss` crate
//! (3.0.0, Apache-2.0/MIT). Threat, environmental and supplemental metrics are left undefined.
//! The score is checked in the tests against the examples published by FIRST
//! (<https://www.first.org/cvss/v4.0/examples>).

use std::str::FromStr;

use api_types::findings::FindingFacts;

use super::severity::FactValues;
use super::{FindingsError, FindingsResult};
use crate::domain::{
    AttackComplexity, AttackRequirements, ImpactLevel, PrivilegesRequired, Reachability,
    UserInteraction,
};

/// The eleven mandatory base metrics, in specification order.
const BASE_METRICS: [&str; 11] = [
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
];

fn impact(i: ImpactLevel) -> &'static str {
    match i {
        ImpactLevel::None => "N",
        ImpactLevel::Low => "L",
        ImpactLevel::High => "H",
    }
}

/// The base vector of plain fact values.
pub fn vector_of(f: &FactValues) -> String {
    let av = match f.reachability {
        Reachability::Network => "N",
        Reachability::Adjacent => "A",
        Reachability::Local => "L",
        Reachability::Physical => "P",
    };
    let ac = match f.attack_complexity {
        AttackComplexity::Low => "L",
        AttackComplexity::High => "H",
    };
    let at = match f.attack_requirements {
        AttackRequirements::None => "N",
        AttackRequirements::Present => "P",
    };
    let pr = match f.privileges_required {
        PrivilegesRequired::None => "N",
        PrivilegesRequired::User => "L",
        PrivilegesRequired::Privileged => "H",
    };
    let ui = match f.user_interaction {
        UserInteraction::None => "N",
        UserInteraction::Passive => "P",
        UserInteraction::Active => "A",
    };
    format!(
        "CVSS:4.0/AV:{av}/AC:{ac}/AT:{at}/PR:{pr}/UI:{ui}/VC:{}/VI:{}/VA:{}/SC:{}/SI:{}/SA:{}",
        impact(f.confidentiality),
        impact(f.integrity),
        impact(f.availability),
        impact(f.subsequent_confidentiality),
        impact(f.subsequent_integrity),
        impact(f.subsequent_availability),
    )
}

/// `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N` (threat and environmental
/// metrics not defined).
pub fn vector(facts: &FindingFacts) -> FindingsResult<String> {
    Ok(vector_of(&FactValues::of(facts)))
}

/// Score (0.0-10.0, one decimal) of a CVSS 4.0 vector: the base score (CVSS-B) for the base-only
/// vectors [`vector`] writes. Every base metric must be present.
pub fn score(vector: &str) -> FindingsResult<f64> {
    let rest = vector
        .strip_prefix("CVSS:4.0/")
        .ok_or_else(|| FindingsError::Invalid("not a CVSS 4.0 vector".into()))?;
    let keys: Vec<&str> = rest
        .split('/')
        .map(|m| m.split_once(':').map_or(m, |(k, _)| k))
        .collect();
    if let Some(missing) = BASE_METRICS.iter().find(|k| !keys.contains(k)) {
        return Err(FindingsError::Invalid(format!(
            "CVSS vector lacks the base metric {missing}"
        )));
    }
    let parsed = cvss::v4::Vector::from_str(vector)
        .map_err(|e| FindingsError::Invalid(format!("malformed CVSS vector: {e}")))?;
    let value = parsed.score().value();
    if !(0.0..=10.0).contains(&value) {
        return Err(FindingsError::Invalid(format!(
            "CVSS score {value} out of range"
        )));
    }
    Ok((value * 10.0).round() / 10.0)
}

/// Vector and score of the facts, as stored on a finding.
pub fn of_facts(facts: &FindingFacts) -> FindingsResult<(String, f64)> {
    let v = vector(facts)?;
    let s = score(&v)?;
    Ok((v, s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::severity::tests::all_facts;

    /// Base-only examples from FIRST's CVSS v4.0 examples document
    /// (<https://www.first.org/cvss/v4.0/examples>, retrieved 2026-12-20), vector and CVSS-B score
    /// as published. Left out: `AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`, listed with
    /// 8.2 under log4shell "Variation 1" while the same page labels the same 8.2 for regreSSHion as
    /// Base+Threat (`E:P`); its base score is 9.2 (the crate, which passes Red Hat's suite of all
    /// 104,976 base vectors), and 9.2 with `E:P` gives 8.2.
    const FIRST_EXAMPLES: &[(&str, f64)] = &[
        (
            "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            7.3,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            7.7,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N",
            8.3,
        ),
        (
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
            4.6,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
            5.1,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
            6.9,
        ),
        (
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N",
            5.9,
        ),
        (
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
            9.4,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:H/SI:H/SA:H",
            9.3,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:L",
            9.3,
        ),
        (
            "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:H/SI:N/SA:H",
            6.4,
        ),
        (
            "CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            7.0,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            7.1,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L",
            8.7,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
            5.1,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
            5.1,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:H/VI:H/VA:H/SC:L/SI:L/SA:N",
            8.5,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
            5.1,
        ),
        // Bounds of the scale, and the score of the regreSSHion/log4shell base vector.
        (
            "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P",
            8.2,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
            10.0,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
            0.0,
        ),
    ];

    #[test]
    fn scores_match_first_examples() {
        for (v, expected) in FIRST_EXAMPLES {
            let s = score(v).unwrap();
            assert!((s - expected).abs() < 1e-9, "{v}: {s} != {expected}");
        }
    }

    #[test]
    fn every_fact_combination_yields_a_valid_vector_and_score() {
        let mut vectors = std::collections::HashSet::new();
        for f in all_facts() {
            let v = vector_of(&f);
            let s = score(&v).unwrap();
            assert!((0.0..=10.0).contains(&s));
            // Zero impact everywhere scores 0.0; any impact scores above it.
            let any = [
                f.confidentiality,
                f.integrity,
                f.availability,
                f.subsequent_confidentiality,
                f.subsequent_integrity,
                f.subsequent_availability,
            ]
            .iter()
            .any(|i| *i != ImpactLevel::None);
            assert_eq!(s > 0.0, any, "{v}");
            vectors.insert(v);
        }
        // sensitive_data is not a CVSS metric: 3 values collapse into one vector.
        assert_eq!(vectors.len(), 314_928 / 3);
    }

    #[test]
    fn the_design_example_vector() {
        let f = FactValues {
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
            sensitive_data: crate::domain::SensitiveData::None,
        };
        assert_eq!(
            vector_of(&f),
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
        );
    }

    #[test]
    fn malformed_vectors_are_refused() {
        for v in [
            "",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N",
            "CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        ] {
            assert!(matches!(score(v), Err(FindingsError::Invalid(_))), "{v}");
        }
    }
}
