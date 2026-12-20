//! Equivalence classes of the answer keys (`docs/design/stage2.md` § 20.4): a finding and a key
//! entry agree on the class when the finding's CWE id belongs to the entry's class, or the
//! finding's own `cwe_class` is the class name or one of its aliases. Strict CWE matching halves
//! scores in the literature, so related weaknesses share a class.

struct Class {
    name: &'static str,
    cwes: &'static [u32],
    aliases: &'static [&'static str],
}

const CLASSES: &[Class] = &[
    Class {
        name: "sqli",
        cwes: &[89, 564],
        aliases: &["sql_injection"],
    },
    Class {
        name: "command_injection",
        cwes: &[77, 78, 88],
        aliases: &["os_command_injection"],
    },
    Class {
        name: "template_injection",
        cwes: &[94, 95, 917, 1336],
        aliases: &["code_injection", "ssti"],
    },
    Class {
        name: "path_traversal",
        cwes: &[22, 23, 36, 73],
        aliases: &["file_inclusion"],
    },
    Class {
        name: "ssrf",
        cwes: &[918],
        aliases: &["server_side_request_forgery"],
    },
    Class {
        name: "xss",
        cwes: &[79, 80, 83, 87],
        aliases: &["cross_site_scripting"],
    },
    Class {
        name: "xxe",
        cwes: &[611, 776],
        aliases: &["xml_external_entity"],
    },
    Class {
        name: "broken_access",
        cwes: &[284, 285, 566, 639, 862, 863],
        aliases: &[
            "idor",
            "missing_authorization",
            "broken_access_control",
            "authorization",
            "access_control",
        ],
    },
    Class {
        name: "broken_auth",
        cwes: &[287, 288, 290, 294, 306, 345, 347, 1390],
        aliases: &["authentication"],
    },
    Class {
        name: "weak_crypto",
        cwes: &[261, 326, 327, 328, 759, 760, 916],
        aliases: &["weak_hash", "broken_crypto"],
    },
    Class {
        name: "hardcoded_secret",
        cwes: &[259, 321, 547, 798],
        aliases: &["hardcoded_credentials", "secrets"],
    },
    Class {
        name: "insecure_random",
        cwes: &[330, 331, 334, 335, 338, 340],
        aliases: &["weak_random", "insecure_randomness"],
    },
    Class {
        name: "deserialization",
        cwes: &[502],
        aliases: &["unsafe_deserialization", "insecure_deserialization"],
    },
    Class {
        name: "business_logic",
        cwes: &[362, 367, 799, 837, 840, 841],
        aliases: &["race_condition", "logic_flaw"],
    },
    Class {
        name: "mass_assignment",
        cwes: &[915],
        aliases: &["overposting"],
    },
    Class {
        name: "prototype_pollution",
        cwes: &[1321],
        aliases: &[],
    },
    Class {
        name: "open_redirect",
        cwes: &[601],
        aliases: &["redirect"],
    },
    Class {
        name: "sensitive_data_exposure",
        cwes: &[200, 209, 215, 497, 522, 532],
        aliases: &["information_exposure", "info_leak"],
    },
    Class {
        name: "tls_verification",
        cwes: &[295, 297, 599],
        aliases: &["certificate_validation", "tls_validation"],
    },
    Class {
        name: "timing_attack",
        cwes: &[208],
        aliases: &["timing_side_channel"],
    },
];

/// `CWE-89`, `cwe-89` or `89` -> 89.
pub fn parse_cwe(s: &str) -> Option<u32> {
    let t = s.trim();
    let t = t
        .strip_prefix("CWE-")
        .or_else(|| t.strip_prefix("cwe-"))
        .unwrap_or(t);
    t.parse().ok()
}

fn norm(s: &str) -> String {
    s.trim().to_lowercase().replace(['-', ' '], "_")
}

/// Does a finding (CWE id and/or class name) belong to the key class `class`?
pub fn matches(class: &str, cwe: Option<&str>, finding_class: Option<&str>) -> bool {
    let class = norm(class);
    if let Some(fc) = finding_class
        && norm(fc) == class
    {
        return true;
    }
    let Some(def) = CLASSES.iter().find(|c| c.name == class) else {
        return false;
    };
    if let Some(fc) = finding_class {
        let fc = norm(fc);
        if def.aliases.contains(&fc.as_str()) {
            return true;
        }
    }
    cwe.and_then(parse_cwe)
        .is_some_and(|n| def.cwes.contains(&n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cwe_and_alias_equivalence() {
        assert!(matches("sqli", Some("CWE-564"), None));
        assert!(matches("sqli", None, Some("sql_injection")));
        assert!(matches("sqli", None, Some("SQLI")));
        assert!(!matches("sqli", Some("CWE-79"), Some("xss")));
        assert!(matches("path_traversal", Some("cwe-23"), None));
        assert!(!matches("unknown_class", Some("CWE-89"), None));
        assert!(matches("unknown_class", None, Some("unknown_class")));
    }

    /// The findings engine's class names (`app_core::findings::cwe::CLASSES`, what a finding
    /// carries as `cwe_class`) match the key class that holds their CWE ids.
    #[test]
    fn findings_engine_class_names_match_their_key_class() {
        for (engine_class, cwes) in app_core::findings::cwe::CLASSES {
            for n in *cwes {
                let Some(key_class) = CLASSES.iter().find(|c| c.cwes.contains(n)) else {
                    continue;
                };
                assert!(
                    matches(key_class.name, None, Some(engine_class)),
                    "engine class {engine_class} (CWE-{n}) does not match key class {}",
                    key_class.name
                );
            }
        }
    }

    #[test]
    fn a_cwe_id_belongs_to_one_class_at_most() {
        let mut seen = std::collections::BTreeMap::new();
        for c in CLASSES {
            for n in c.cwes {
                if let Some(prev) = seen.insert(*n, c.name) {
                    panic!("CWE-{n} is in {prev} and {}", c.name);
                }
            }
        }
    }
}
