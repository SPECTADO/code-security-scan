//! Order of the question checks when the budget is short (`docs/design/stage2.md` § 36.3).
//!
//! Rule checks cost nothing extra (one semgrep run) and are not ordered. Question tasks run
//! after the Critic's quick-scan candidates, ordered by: a match with a threat of the threat
//! model (lower rank first; a check matches a threat that shares one of its CWE ids), then
//! `severity_hint` (most severe first), then pack order and manifest order.

use super::{PackPlan, PackSet};

/// A threat of the ordering threat model (§ 36.5): the approved version's or the newest
/// preliminary draft's `threats`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatRef {
    pub id: String,
    pub cwe: Vec<String>,
    /// 1 = most likely.
    pub rank: i32,
}

/// The place of one question check in the run order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOrder {
    pub check_id: String,
    /// 0 runs first (`scan_checks.priority`).
    pub priority: i32,
    /// Threats that share a CWE with the check, best rank first (`ScanCheck.threat_ids`).
    pub threat_ids: Vec<String>,
}

/// The run order of every check of `plan` whose question part runs.
pub fn order_question_checks(
    set: &PackSet,
    plan: &PackPlan,
    threats: &[ThreatRef],
) -> Vec<CheckOrder> {
    let mut rows = Vec::new();
    for p in &plan.packs {
        for c in p.checks.iter().filter(|c| c.run_question) {
            let Some((_, check)) = set.check(&c.check_id) else {
                continue;
            };
            let mut matched: Vec<&ThreatRef> = threats
                .iter()
                .filter(|t| t.cwe.iter().any(|w| check.cwe.contains(w)))
                .collect();
            matched.sort_by(|a, b| a.rank.cmp(&b.rank).then(a.id.cmp(&b.id)));
            let best = matched.first().map_or(i32::MAX, |t| t.rank);
            // Severity: higher first, so sort by the negated index of Severity::ALL.
            let sev = crate::domain::Severity::ALL
                .iter()
                .position(|s| *s == check.severity_hint)
                .unwrap_or(0);
            rows.push((
                (best, std::cmp::Reverse(sev), p.position, c.position),
                CheckOrder {
                    check_id: c.check_id.clone(),
                    priority: 0,
                    threat_ids: matched.iter().map(|t| t.id.clone()).collect(),
                },
            ));
        }
    }
    rows.sort_by_key(|r| r.0);
    rows.into_iter()
        .enumerate()
        .map(|(i, (_, mut o))| {
            o.priority = i32::try_from(i).unwrap_or(i32::MAX);
            o
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::TechCategory;
    use crate::packs::plan::tests::{stats, tech};
    use crate::packs::tests::demo_set;
    use crate::packs::{ProfileSignals, plan};

    #[test]
    fn threats_then_severity_then_manifest_order() {
        let set = demo_set();
        let sig = ProfileSignals::from_profile(
            &[tech("express", "Express", TechCategory::WebFramework)],
            &stats(&["javascript"], &[("http_route", 1)]),
        );
        let plan = plan(&set, &sig);
        // Without threats: demo.path (high) before demo.headers (low).
        let o = order_question_checks(&set, &plan, &[]);
        let ids: Vec<&str> = o.iter().map(|c| c.check_id.as_str()).collect();
        assert_eq!(ids, vec!["demo.path", "demo.headers"]);
        assert_eq!(o[0].priority, 0);
        // A ranked threat on CWE-693 moves demo.headers up.
        let t = [
            ThreatRef {
                id: "t-headers".into(),
                cwe: vec!["CWE-693".into()],
                rank: 2,
            },
            ThreatRef {
                id: "t-other".into(),
                cwe: vec!["CWE-79".into()],
                rank: 1,
            },
        ];
        let o = order_question_checks(&set, &plan, &t);
        assert_eq!(o[0].check_id, "demo.headers");
        assert_eq!(o[0].threat_ids, vec!["t-headers".to_string()]);
        assert!(o[1].threat_ids.is_empty());
    }
}
