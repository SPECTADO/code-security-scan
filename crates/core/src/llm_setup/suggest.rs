//! Import suggestions (`docs/design/stage2.md` § 30.3): computed when a stored provider list is
//! read, never stored. A listed model is suggested for every group whose hard requirements its
//! known data meets and whose preferred tiers contain its catalogue tier; at most three models
//! per group (best rule score with aptitude unknown); every model with catalogue tier `decision`
//! is suggested for `decision` (and only those: real decision models only, § 34.14).

use std::collections::BTreeMap;

use api_types::llm::LlmConnectorKind;
use api_types::llm_setup::CandidateFacts;
use uuid::Uuid;

use super::catalogue::Catalogue;
use super::import::{ImportInput, resolve};
use super::rank::{Candidate, exclusion, rank_group};
use super::roles::roles;
use crate::domain::{AgentGroup, ModelTier, PriceSource, TierSource};
use crate::repo::llm_setup::ProviderModel;

/// Most suggestions per group.
pub const MAX_PER_GROUP: usize = 3;

/// Groups each model of `models` is suggested for (same order as `models`).
pub fn suggest(
    kind: LlmConnectorKind,
    models: &[ProviderModel],
    cat: &Catalogue,
) -> Vec<Vec<AgentGroup>> {
    let mut out = vec![Vec::new(); models.len()];
    // Only models with a catalogue tier take part; ids are positions.
    let candidates: Vec<(usize, Candidate, Option<ModelTier>)> = models
        .iter()
        .enumerate()
        .filter_map(|(i, p)| {
            let r = resolve(
                ImportInput {
                    connector_id: Uuid::nil(),
                    kind,
                    provider: p,
                    enabled: true,
                    self_hosted_zero_price: false,
                },
                cat,
            );
            let tier = r.facts.tier.filter(|t| t.1 == TierSource::Catalogue)?.0;
            let m = r.model;
            Some((
                i,
                Candidate {
                    model_id: Uuid::from_u128(i as u128),
                    connector_id: Uuid::nil(),
                    systemone: kind == LlmConnectorKind::Systemone,
                    decision_model: kind == LlmConnectorKind::Systemone
                        || tier == ModelTier::Decision
                        || crate::repo::llm_setup::provider_decision(&p.extra),
                    model_enabled: true,
                    connector_enabled: true,
                    // An unknown price is not held against a suggestion: the admin can enter
                    // it after the import (§ 30.14).
                    priced: true,
                    self_hosted: r.facts.price_source == PriceSource::SelfHosted,
                    out_hard: false,
                    out_soft: false,
                    probe_schema_failed: false,
                    probe_not_run: false,
                    facts: CandidateFacts {
                        tier: Some(tier),
                        tier_source: Some(TierSource::Catalogue),
                        family: r.facts.family,
                        price_input: m.prices.input,
                        price_output: m.prices.output,
                        context_tokens: m.context_tokens,
                        max_output_tokens: m.max_output_tokens,
                        supports_tools: m.supports_tools,
                        supports_json_schema: m.supports_json_schema,
                        aptitude: None,
                        suitability: None,
                        median_latency_ms: None,
                    },
                },
                Some(tier),
            ))
        })
        .collect();
    let mut per_group: BTreeMap<usize, Vec<AgentGroup>> = BTreeMap::new();
    for role in roles() {
        if role.agent_group == AgentGroup::Decision {
            for (i, _, tier) in &candidates {
                if *tier == Some(ModelTier::Decision) {
                    per_group.entry(*i).or_default().push(role.agent_group);
                }
            }
            continue;
        }
        let fitting: Vec<Candidate> = candidates
            .iter()
            .filter(|(_, c, tier)| {
                tier.is_some_and(|t| role.needs.preferred_tiers.contains(&t))
                    && exclusion(role, c).is_none()
            })
            .map(|(_, c, _)| c.clone())
            .collect();
        let ranked = rank_group(role, &fitting, None, None);
        let picked: Vec<usize> = ranked
            .eligible()
            .take(MAX_PER_GROUP)
            .map(|c| c.model_id.as_u128() as usize)
            .collect();
        for i in picked {
            per_group.entry(i).or_default().push(role.agent_group);
        }
    }
    for (i, groups) in per_group {
        out[i] = groups;
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::llm_setup::catalogue::catalogue;

    fn pm(name: &str) -> ProviderModel {
        ProviderModel {
            model_name: name.into(),
            extra: json!({}),
            ..Default::default()
        }
    }

    #[test]
    fn suggestions_follow_tiers_and_requirements() {
        let models = vec![
            pm("claude-opus-4-5"),
            pm("claude-haiku-4-5"),
            pm("totally-unknown-model"),
            pm("gemma3:4b"),
        ];
        let s = suggest(LlmConnectorKind::Anthropic, &models, catalogue());
        assert!(s[0].contains(&AgentGroup::Hunters), "{s:?}");
        assert!(s[0].contains(&AgentGroup::Critic));
        assert!(!s[0].contains(&AgentGroup::FirstPass));
        assert!(s[1].contains(&AgentGroup::FirstPass), "{s:?}");
        assert!(s[2].is_empty(), "unknown models are never suggested");
        // gemma3:4b is small but has no known tools or context: first pass needs 32k context
        assert!(!s[3].contains(&AgentGroup::Hunters));
    }

    #[test]
    fn at_most_three_per_group() {
        let models: Vec<ProviderModel> =
            (0..6).map(|i| pm(&format!("claude-opus-4-{i}"))).collect();
        let s = suggest(LlmConnectorKind::Anthropic, &models, catalogue());
        let hunters = s
            .iter()
            .filter(|g| g.contains(&AgentGroup::Hunters))
            .count();
        assert_eq!(hunters, MAX_PER_GROUP);
    }
}
