//! The stored form of a proposal (`llm_setup_proposals.content`, `llm_setup_proposal.v2`,
//! `docs/design/stage2.md` § 34.13): ids, codes and numbers only. The API turns each model id
//! into a `ModelRef` when the proposal is read, so no provider text is ever stored here.
//!
//! Content of the retired wizard (`llm_setup_proposal.v1`, § 30.10) is not read any more: the
//! migration marked every ready one `superseded` and readers return it without content
//! (`AssignmentProposal.legacy`, § 34.15).

use api_types::llm_setup::CandidateFacts;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::rank::{GroupRanking, Seat};
use crate::domain::{
    AgentGroup, ExclusionReason, ModelRole, ProposalReason, ProposalWarning, SeatReason,
};

/// Schema id of the stored content.
pub const CONTENT_SCHEMA: &str = "llm_setup_proposal.v2";
/// Schema id of the retired wizard's content (read as `legacy`).
pub const LEGACY_SCHEMA: &str = "llm_setup_proposal.v1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredCandidate {
    pub model_id: Uuid,
    pub connector_id: Uuid,
    pub rank: Option<i32>,
    pub rule_score: i16,
    pub referee_permille: Option<i16>,
    pub excluded: Option<ExclusionReason>,
    pub reasons: Vec<ProposalReason>,
    pub facts: CandidateFacts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredSeat {
    pub role: ModelRole,
    pub model_id: Uuid,
    pub headline: SeatReason,
}

impl From<&Seat> for StoredSeat {
    fn from(s: &Seat) -> Self {
        Self {
            role: s.role,
            model_id: s.model_id,
            headline: s.headline,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredGroup {
    pub agent_group: AgentGroup,
    /// Primary, backup 1, backup 2 (0..=3, in that order).
    pub seats: Vec<StoredSeat>,
    pub candidates: Vec<StoredCandidate>,
    pub warnings: Vec<ProposalWarning>,
    /// The group differs from the global assignment by a clear gain (§ 34.13).
    #[serde(default)]
    pub better: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredProposal {
    pub schema: String,
    pub groups: Vec<StoredGroup>,
}

impl StoredGroup {
    pub fn from_ranking(r: &GroupRanking) -> Self {
        Self {
            agent_group: r.group,
            seats: r.seats.iter().map(StoredSeat::from).collect(),
            candidates: r
                .candidates
                .iter()
                .map(|c| StoredCandidate {
                    model_id: c.model_id,
                    connector_id: c.connector_id,
                    rank: c.rank,
                    rule_score: c.rule_score,
                    referee_permille: c.referee_permille,
                    excluded: c.excluded,
                    reasons: c.reasons.clone(),
                    facts: c.facts.clone(),
                })
                .collect(),
            warnings: r.warnings.clone(),
            better: false,
        }
    }

    /// The chosen models: primary first.
    pub fn chosen(&self) -> Vec<Uuid> {
        self.seats.iter().map(|s| s.model_id).collect()
    }

    pub fn candidate(&self, id: Uuid) -> Option<&StoredCandidate> {
        self.candidates.iter().find(|c| c.model_id == id)
    }
}

impl StoredProposal {
    pub fn new(groups: Vec<StoredGroup>) -> Self {
        Self {
            schema: CONTENT_SCHEMA.into(),
            groups,
        }
    }

    /// Parses stored content; `None` for anything else (the retired v1 or a foreign shape).
    pub fn parse(v: &serde_json::Value) -> Option<Self> {
        serde_json::from_value::<Self>(v.clone())
            .ok()
            .filter(|p| p.schema == CONTENT_SCHEMA)
    }

    /// Whether stored content is the retired wizard's (`llm_setup_proposal.v1`).
    pub fn is_legacy(v: &serde_json::Value) -> bool {
        v.get("schema").and_then(serde_json::Value::as_str) == Some(LEGACY_SCHEMA)
    }

    /// Every model id the proposal mentions.
    pub fn model_ids(&self) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = self
            .groups
            .iter()
            .flat_map(|g| {
                g.candidates
                    .iter()
                    .map(|c| c.model_id)
                    .chain(g.seats.iter().map(|s| s.model_id))
            })
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// The groups flagged `better`.
    pub fn better_groups(&self) -> Vec<AgentGroup> {
        self.groups
            .iter()
            .filter(|g| g.better)
            .map(|g| g.agent_group)
            .collect()
    }
}

/// The global assignment of one group as the "better" rule needs it (§ 34.13).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CurrentChain {
    pub primary: Option<Uuid>,
    pub backups: Vec<Uuid>,
}

/// Whether an automatic proposal's group is a clear gain over the global assignment (§ 34.13):
/// it differs, and (a) the proposed primary scores at least
/// [`super::BETTER_PRIMARY_MARGIN`] above the current primary (a current primary not among the
/// eligible candidates counts as no score), or (b) it fills an empty place (no current primary,
/// or fewer current backups than proposed), or (c) a current model is unusable (`unusable`:
/// `out_hard`, disabled, unpriced or gone).
pub fn is_better(g: &StoredGroup, current: &CurrentChain, unusable: impl Fn(Uuid) -> bool) -> bool {
    let proposed = g.chosen();
    let Some(&new_primary) = proposed.first() else {
        return false;
    };
    let mut now: Vec<Uuid> = current.primary.into_iter().collect();
    now.extend(&current.backups);
    if proposed == now {
        return false;
    }
    let score = |id: Uuid| {
        g.candidate(id)
            .filter(|c| c.excluded.is_none())
            .map(|c| c.rule_score)
    };
    let a = match current.primary {
        Some(p) => match (score(new_primary), score(p)) {
            (Some(new), Some(old)) => new >= old.saturating_add(super::BETTER_PRIMARY_MARGIN),
            (Some(_), None) => true,
            _ => false,
        },
        None => false,
    };
    let b = current.primary.is_none() || current.backups.len() < proposed.len().saturating_sub(1);
    let c = now.iter().any(|id| unusable(*id));
    a || b || c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(scores: &[(u128, i16)], seats: &[u128]) -> StoredGroup {
        let id = |n: u128| Uuid::from_u128(n);
        StoredGroup {
            agent_group: AgentGroup::Hunters,
            seats: seats
                .iter()
                .enumerate()
                .map(|(i, n)| StoredSeat {
                    role: ModelRole::at(i).unwrap(),
                    model_id: id(*n),
                    headline: SeatReason::BestScore,
                })
                .collect(),
            candidates: scores
                .iter()
                .map(|(n, s)| StoredCandidate {
                    model_id: id(*n),
                    connector_id: Uuid::nil(),
                    rank: Some(1),
                    rule_score: *s,
                    referee_permille: None,
                    excluded: None,
                    reasons: Vec::new(),
                    facts: CandidateFacts {
                        tier: None,
                        tier_source: None,
                        family: None,
                        price_input: Some(1),
                        price_output: Some(1),
                        context_tokens: 100_000,
                        max_output_tokens: Some(8_000),
                        supports_tools: true,
                        supports_json_schema: true,
                        aptitude: None,
                        suitability: None,
                        median_latency_ms: None,
                    },
                })
                .collect(),
            warnings: Vec::new(),
            better: false,
        }
    }

    /// § 34.21: the automatic proposal flags a group only under (a), (b) or (c).
    #[test]
    fn better_only_under_the_three_rules() {
        let id = Uuid::from_u128;
        let fine = |_| false;
        let cur = |p: u128, b: &[u128]| CurrentChain {
            primary: Some(id(p)),
            backups: b.iter().map(|n| id(*n)).collect(),
        };
        // Same chain: never better.
        let g = group(&[(1, 80), (2, 70), (3, 60)], &[1, 2, 3]);
        assert!(!is_better(&g, &cur(1, &[2, 3]), fine));
        // (a) primary 5 points better: yes; 4 points: no.
        let g5 = group(&[(1, 80), (2, 75), (3, 60)], &[1, 2, 3]);
        assert!(is_better(&g5, &cur(2, &[1, 3]), fine));
        let g4 = group(&[(1, 79), (2, 75), (3, 60)], &[1, 2, 3]);
        assert!(!is_better(&g4, &cur(2, &[1, 3]), fine));
        // (b) fills an empty backup place, or an empty group.
        assert!(is_better(&g4, &cur(1, &[2]), fine));
        assert!(is_better(&g4, &CurrentChain::default(), fine));
        // Only the backups' order differs: no.
        assert!(!is_better(&g4, &cur(1, &[3, 2]), fine));
        // (c) a current model is unusable.
        assert!(is_better(&g4, &cur(1, &[3, 2]), |m| m == id(3)));
        // Nothing proposed: never better.
        assert!(!is_better(&group(&[], &[]), &cur(1, &[]), |_| true));
    }

    #[test]
    fn v1_content_is_legacy_and_not_parsed() {
        let v1 = serde_json::json!({
            "schema": "llm_setup_proposal.v1",
            "groups": [{"agent_group": "critic", "fallback_models": [], "candidates": [],
                        "warnings": []}]
        });
        assert!(StoredProposal::is_legacy(&v1));
        assert_eq!(StoredProposal::parse(&v1), None);
        let v2 = serde_json::to_value(StoredProposal::new(vec![])).unwrap();
        assert!(!StoredProposal::is_legacy(&v2));
        assert_eq!(
            StoredProposal::parse(&v2),
            Some(StoredProposal::new(vec![]))
        );
    }
}
