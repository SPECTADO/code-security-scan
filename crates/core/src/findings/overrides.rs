//! Severity override expiry (§ 12.5). An approved override is the effective severity until the
//! finding changes materially; a re-run that reproduces the same facts on the same code keeps it.

use serde_json::Value;

use super::FindingsResult;
use super::canonical::json_hash;
use crate::domain::{FindingOutcome, Severity};

/// What an approved override was based on, and what the finding looks like now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideBasis<'a> {
    pub context_fingerprint: &'a str,
    pub facts_hash: &'a str,
    pub computed_severity: Severity,
    pub outcome: FindingOutcome,
}

/// `true` when the finding changed materially since the override was approved: code context
/// (over the frozen unit set), a facts change that changes the computed severity, or an outcome
/// change between `exploitable` and `protected`. A move to or from `needs_review` alone is not a
/// change of basis (the Critic gave no new answer); the comparison is always against the basis
/// at approval, so `exploitable -> needs_review -> protected` still expires.
pub fn expired(approved_on: &OverrideBasis<'_>, now: &OverrideBasis<'_>) -> FindingsResult<bool> {
    use FindingOutcome::*;
    let outcome_flip = matches!(
        (approved_on.outcome, now.outcome),
        (Exploitable, Protected) | (Protected, Exploitable)
    );
    Ok(approved_on.context_fingerprint != now.context_fingerprint
        || approved_on.computed_severity != now.computed_severity
        || outcome_flip)
}

/// A pending request is decided against the finding as it was when proposed: it expires when the
/// code context or the fact values changed since.
pub fn pending_stale(
    basis_context_fingerprint: &str,
    basis_facts_hash: &str,
    now_context_fingerprint: &str,
    now_facts_hash: &str,
) -> bool {
    basis_context_fingerprint != now_context_fingerprint || basis_facts_hash != now_facts_hash
}

/// Hash of the facts JSON an override is based on (canonical serialisation, 64 hex). Only the
/// fact *values* count: the Critic's free-text `reason` of each top-level fact is dropped, so a
/// re-run that words its reasons differently reproduces the same hash.
pub fn facts_hash(facts: &Value) -> FindingsResult<String> {
    let mut v = facts.clone();
    if let Value::Object(map) = &mut v {
        for fact in map.values_mut() {
            if let Value::Object(f) = fact {
                f.remove("reason");
            }
        }
    }
    Ok(json_hash(&v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn basis(ctx: &str, sev: Severity, outcome: FindingOutcome) -> OverrideBasis<'_> {
        OverrideBasis {
            context_fingerprint: ctx,
            facts_hash: "f",
            computed_severity: sev,
            outcome,
        }
    }

    #[test]
    fn expiry_rules() {
        use FindingOutcome::*;
        let at = basis("c1", Severity::High, Exploitable);
        // Same facts on the same code: kept, whatever the facts hash says.
        let mut same = basis("c1", Severity::High, Exploitable);
        same.facts_hash = "other wording";
        assert!(!expired(&at, &same).unwrap());
        // Code context changed.
        assert!(expired(&at, &basis("c2", Severity::High, Exploitable)).unwrap());
        // Facts changed so that the computed severity changed.
        assert!(expired(&at, &basis("c1", Severity::Medium, Exploitable)).unwrap());
        // Outcome flips between exploitable and protected, in both directions.
        assert!(expired(&at, &basis("c1", Severity::High, Protected)).unwrap());
        assert!(expired(&basis("c1", Severity::High, Protected), &at).unwrap());
        // needs_review alone does not end it.
        assert!(!expired(&at, &basis("c1", Severity::High, NeedsReview)).unwrap());
    }

    /// Property: expired iff one of the three material changes happened.
    #[test]
    fn expiry_is_exactly_the_three_material_changes() {
        for ctx in ["a", "b"] {
            for &sev in Severity::ALL {
                for &o1 in FindingOutcome::ALL {
                    for &o2 in FindingOutcome::ALL {
                        let at = basis("a", Severity::Medium, o1);
                        let now = basis(ctx, sev, o2);
                        let flip = (o1 == FindingOutcome::Exploitable
                            && o2 == FindingOutcome::Protected)
                            || (o1 == FindingOutcome::Protected
                                && o2 == FindingOutcome::Exploitable);
                        let want = ctx != "a" || sev != Severity::Medium || flip;
                        assert_eq!(expired(&at, &now).unwrap(), want, "{ctx} {sev} {o1} {o2}");
                    }
                }
            }
        }
    }

    #[test]
    fn facts_hash_ignores_reasons_and_key_order() {
        let a = json!({"reachability": {"value": "network", "reason": "public route"},
                       "sensitive_data": {"value": "sensitive", "reason": "PII", "asset_id": "users"}});
        let b = json!({"sensitive_data": {"asset_id": "users", "value": "sensitive", "reason": "personal data"},
                       "reachability": {"reason": "anyone can call it", "value": "network"}});
        assert_eq!(facts_hash(&a).unwrap(), facts_hash(&b).unwrap());
        assert_eq!(facts_hash(&a).unwrap().len(), 64);
        let c = json!({"reachability": {"value": "local", "reason": "public route"},
                       "sensitive_data": {"value": "sensitive", "reason": "PII", "asset_id": "users"}});
        assert_ne!(facts_hash(&a).unwrap(), facts_hash(&c).unwrap());
        assert!(pending_stale("c", "f1", "c", "f2"));
        assert!(pending_stale("c", "f", "d", "f"));
        assert!(!pending_stale("c", "f", "c", "f"));
    }
}
