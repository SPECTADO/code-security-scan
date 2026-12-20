//! CWE equivalence classes (§ 14.1): CWE-89 and CWE-564 do not split one finding. A class groups
//! weaknesses that models use interchangeably for the same flaw at the same sink; the sink kind
//! and callee in the fingerprint keep genuinely different flaws apart.

use super::{FindingsError, FindingsResult};

/// `(class, member CWE ids)`. A CWE id appears in at most one class (tested).
pub const CLASSES: &[(&str, &[u32])] = &[
    ("sql_injection", &[89, 564, 943]),
    ("command_injection", &[77, 78, 88]),
    ("code_injection", &[94, 95, 96, 1336]),
    ("ldap_injection", &[90]),
    ("xpath_injection", &[643, 652]),
    ("header_injection", &[93, 113]),
    ("log_injection", &[117]),
    ("xss", &[79, 80, 83, 87]),
    ("path_traversal", &[22, 23, 35, 36, 73]),
    ("ssrf", &[918]),
    ("xxe", &[611, 776]),
    ("deserialization", &[502]),
    ("open_redirect", &[601]),
    ("prototype_pollution", &[1321]),
    ("mass_assignment", &[915]),
    ("unrestricted_upload", &[434]),
    ("access_control", &[284, 285, 425, 566, 639, 862, 863]),
    ("authentication", &[287, 288, 290, 306, 307, 1390]),
    ("session_management", &[384, 613]),
    ("csrf", &[352]),
    ("hardcoded_secret", &[259, 321, 798]),
    ("weak_crypto", &[326, 327, 328, 759, 760, 916]),
    ("insecure_randomness", &[330, 338]),
    ("cleartext_transmission", &[311, 312, 319]),
    ("tls_validation", &[295, 297]),
    ("information_exposure", &[200, 209, 359, 532]),
    ("vulnerable_dependency", &[937, 1104, 1395]),
    ("resource_exhaustion", &[400, 770, 1333]),
    ("race_condition", &[362, 367]),
    ("business_logic", &[840, 841]),
];

/// The numeric id of `CWE-<n>` (the form the database CHECK accepts: `^CWE-[0-9]{1,5}$`).
pub fn number(cwe: &str) -> FindingsResult<u32> {
    let digits = cwe
        .strip_prefix("CWE-")
        .filter(|d| !d.is_empty() && d.len() <= 5 && d.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| FindingsError::Invalid(format!("malformed CWE id {cwe:?}")))?;
    digits
        .parse()
        .map_err(|_| FindingsError::Invalid(format!("malformed CWE id {cwe:?}")))
}

/// `CWE-<n>` without leading zeros (`CWE-089` -> `CWE-89`).
pub fn normalise(cwe: &str) -> FindingsResult<String> {
    Ok(format!("CWE-{}", number(cwe)?))
}

/// The class of `cwe` (`CWE-89` -> `sql_injection`); `Invalid` for a malformed id. Unknown but
/// well-formed ids map to a class of their own (`cwe_<n>`).
pub fn class_of(cwe: &str) -> FindingsResult<String> {
    let n = number(cwe)?;
    Ok(CLASSES
        .iter()
        .find(|(_, members)| members.contains(&n))
        .map_or_else(|| format!("cwe_{n}"), |(class, _)| (*class).to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalent_cwes_share_a_class() {
        assert_eq!(class_of("CWE-89").unwrap(), "sql_injection");
        assert_eq!(class_of("CWE-564").unwrap(), "sql_injection");
        assert_eq!(class_of("CWE-089").unwrap(), "sql_injection");
        assert_eq!(class_of("CWE-78").unwrap(), class_of("CWE-77").unwrap());
        assert_ne!(class_of("CWE-79").unwrap(), class_of("CWE-89").unwrap());
        assert_eq!(class_of("CWE-12345").unwrap(), "cwe_12345");
        assert_eq!(class_of("CWE-0").unwrap(), "cwe_0");
        assert_eq!(normalise("CWE-0079").unwrap(), "CWE-79");
    }

    #[test]
    fn malformed_ids_are_refused() {
        for bad in [
            "",
            "89",
            "cwe-89",
            "CWE-",
            "CWE-123456",
            "CWE-8a",
            " CWE-89",
            "CWE--1",
        ] {
            assert!(
                matches!(class_of(bad), Err(FindingsError::Invalid(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn classes_are_disjoint_and_fit_the_column() {
        let mut seen = std::collections::BTreeMap::new();
        for (class, members) in CLASSES {
            assert!(
                class.len() <= 64
                    && class
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{class}"
            );
            assert!(!class.starts_with("cwe_"), "{class}");
            for m in *members {
                assert!(seen.insert(*m, *class).is_none(), "CWE-{m} in two classes");
            }
        }
    }
}
