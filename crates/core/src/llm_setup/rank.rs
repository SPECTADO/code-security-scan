//! Ranking rule `rank.v2` (`docs/design/stage2.md` § 34.13, keeping the score of § 30.8) and its
//! combination with the referee's answers (§ 30.9). Pure, deterministic functions over facts only
//! (enum codes and numbers, never provider text).
//!
//! `rank.v2` changes three things against `rank.v1`: the hard requirements gain
//! `out_of_rotation` (a model or connector `out_hard`, § 34.3) while a model `out_soft` stays
//! eligible with the reason `out_soft_now`; the choice is a primary and up to two backups, each
//! backup preferring another provider (connector) than the primary's within
//! [`OTHER_PROVIDER_MARGIN`] points ([`choose`]); and the `decision` group is not ranked (the
//! decision model has its own section, § 34.14).
//!
//! `rank.v3` (§ 38, ADR 0060) changes the measured part of the score: the thorough evaluation's
//! score of the agent when the model has one, else the quick score, of which only [`QUICK_SHARE`]
//! counts when another candidate has a thorough one.

use std::cmp::Ordering;
use std::collections::HashMap;

use api_types::llm_setup::{AgentRole, CandidateFacts};
use uuid::Uuid;

use crate::domain::{
    AgentGroup, ExclusionReason, ModelRole, ModelTier, ProbeOutcome, ProposalReason,
    ProposalWarning, SeatReason, TierSource,
};
use crate::repo::llm_setup::ProbeResultRow;

/// Most backups per group (§ 34.10).
pub const MAX_BACKUPS: usize = 2;
/// A backup on another provider than the primary's is preferred when its score is at most this
/// many points below the best remaining candidate (§ 34.13; `rank.v1` used 10).
pub const OTHER_PROVIDER_MARGIN: f64 = 20.0;
/// Share of a quick score that counts when another candidate has a thorough one (§ 38).
pub const QUICK_SHARE: f64 = 0.6;
/// Weight of the referee's probability in the combined score (§ 30.9).
pub const REFEREE_WEIGHT: f64 = 0.6;

/// One model as the rule sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub model_id: Uuid,
    pub connector_id: Uuid,
    /// The connector is a System One decision engine (§ 18).
    pub systemone: bool,
    /// The model is a decision model by the rule of § 34.14 (connector, catalogue, provider
    /// listing or mark): it serves the `decision` group only.
    pub decision_model: bool,
    pub model_enabled: bool,
    pub connector_enabled: bool,
    /// Input and output prices known (0 counts as priced).
    pub priced: bool,
    /// Prices are the admin-confirmed zero of a self-hosted connector.
    pub self_hosted: bool,
    /// The model or its connector is `out_hard` (§ 34.3): excluded (`out_of_rotation`).
    pub out_hard: bool,
    /// The model is `out_soft` (§ 34.3): eligible, with the reason `out_soft_now`.
    pub out_soft: bool,
    /// The latest probe of this pair ended `schema_invalid` on the `schema` task.
    pub probe_schema_failed: bool,
    /// The latest probe of this pair ran no task: every row `not_run` (or the older `error`),
    /// § 33.5. Ranked as not probed with the reason `probe_not_run`.
    pub probe_not_run: bool,
    pub facts: CandidateFacts,
}

/// One ranked candidate.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedCandidate {
    pub model_id: Uuid,
    pub connector_id: Uuid,
    /// 1 = best; `None` for an excluded model.
    pub rank: Option<i32>,
    /// Rule score 0..=100.
    pub rule_score: i16,
    /// The referee's P(yes) in per mille.
    pub referee_permille: Option<i16>,
    pub excluded: Option<ExclusionReason>,
    pub reasons: Vec<ProposalReason>,
    pub facts: CandidateFacts,
}

/// One chosen place of a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seat {
    pub role: ModelRole,
    pub model_id: Uuid,
    pub headline: SeatReason,
}

/// The ranking of one group.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupRanking {
    pub group: AgentGroup,
    /// Primary, backup 1, backup 2 (0..=3 places, in that order).
    pub seats: Vec<Seat>,
    /// Eligible candidates by rank, then excluded ones by model id.
    pub candidates: Vec<RankedCandidate>,
    pub warnings: Vec<ProposalWarning>,
}

impl GroupRanking {
    /// Eligible candidates in rank order.
    pub fn eligible(&self) -> impl Iterator<Item = &RankedCandidate> {
        self.candidates.iter().filter(|c| c.excluded.is_none())
    }

    /// The chosen models: primary first.
    pub fn chosen(&self) -> Vec<Uuid> {
        self.seats.iter().map(|s| s.model_id).collect()
    }

    pub fn candidate(&self, id: Uuid) -> Option<&RankedCandidate> {
        self.candidates.iter().find(|c| c.model_id == id)
    }
}

/// The capability order of the chat tiers (lower = more capable); `decision` has none.
fn capability(t: ModelTier) -> Option<u8> {
    match t {
        ModelTier::Frontier => Some(0),
        ModelTier::Strong => Some(1),
        ModelTier::Efficient => Some(2),
        ModelTier::Small => Some(3),
        ModelTier::Decision => None,
    }
}

/// Hard requirements (§ 30.8, `rank.v2` § 34.13); the first one broken.
///
/// For the `decision` group (not ranked by `rank.v2`, but used to plan its evaluation) only a
/// decision model qualifies, and a decision model (by any source of § 34.14, the admin's mark
/// included) serves no other group (`decision_engine_only`): it is called on the provider's
/// decision endpoint only (corrected 2026-12-21).
pub fn exclusion(role: &AgentRole, c: &Candidate) -> Option<ExclusionReason> {
    let f = &c.facts;
    let n = &role.needs;
    if !c.model_enabled {
        return Some(ExclusionReason::Disabled);
    }
    if !c.connector_enabled {
        return Some(ExclusionReason::ConnectorDisabled);
    }
    if !c.priced {
        return Some(ExclusionReason::Unpriced);
    }
    let engine = c.systemone || c.decision_model || f.tier == Some(ModelTier::Decision);
    if role.agent_group == AgentGroup::Decision {
        if !c.decision_model {
            return Some(ExclusionReason::DecisionEngineOnly);
        }
    } else if engine {
        return Some(ExclusionReason::DecisionEngineOnly);
    }
    if c.out_hard {
        return Some(ExclusionReason::OutOfRotation);
    }
    if n.tools && !f.supports_tools {
        return Some(ExclusionReason::NoTools);
    }
    // A decision engine reports no meaningful context window or output limit; its questions
    // are short.
    if !engine {
        if f.context_tokens < n.min_context_tokens {
            return Some(ExclusionReason::ContextTooSmall);
        }
        if f.max_output_tokens.is_some_and(|t| t < n.min_output_tokens) {
            return Some(ExclusionReason::OutputTooSmall);
        }
    }
    if c.probe_schema_failed {
        return Some(ExclusionReason::ProbeSchemaFailed);
    }
    None
}

/// Tier fit T (§ 30.8) with its reasons.
fn tier_fit(role: &AgentRole, f: &CandidateFacts, reasons: &mut Vec<ProposalReason>) -> f64 {
    let pref = &role.needs.preferred_tiers;
    let Some(tier) = f.tier else {
        return 0.4;
    };
    let base = if pref.first() == Some(&tier) {
        reasons.push(ProposalReason::TierFits);
        1.0
    } else if pref.get(1) == Some(&tier) {
        reasons.push(ProposalReason::TierFits);
        0.7
    } else {
        let caps: Vec<u8> = pref.iter().filter_map(|t| capability(*t)).collect();
        match (capability(tier), caps.iter().min(), caps.iter().max()) {
            (Some(c), Some(best), _) if c < *best => {
                reasons.push(ProposalReason::TierAboveNeed);
                0.5
            }
            _ => {
                reasons.push(ProposalReason::TierBelowNeed);
                0.2
            }
        }
    };
    if f.tier_source == Some(TierSource::Estimate) {
        reasons.push(ProposalReason::TierEstimated);
        base * 0.9
    } else {
        base
    }
}

/// Typical price per Mtok: 0.75 input + 0.25 output.
pub fn typical_price(f: &CandidateFacts) -> f64 {
    0.75 * f.price_input.unwrap_or(0) as f64 + 0.25 * f.price_output.unwrap_or(0) as f64
}

/// 1 for the lowest value down to 0 for the highest, equal values share the better rank.
fn rank_scores(values: &[(Uuid, f64)]) -> HashMap<Uuid, f64> {
    let mut sorted: Vec<f64> = values.iter().map(|v| v.1).collect();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let n = sorted.len();
    values
        .iter()
        .map(|(id, v)| {
            let idx = sorted.iter().position(|x| x == v).unwrap_or(0);
            let s = if n <= 1 {
                1.0
            } else {
                1.0 - idx as f64 / (n - 1) as f64
            };
            (*id, s)
        })
        .collect()
}

/// One eligible candidate in rank order, as [`choose`] sees it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ordered {
    pub model_id: Uuid,
    pub connector_id: Uuid,
    /// The ranking score (the rule score, or the combination with the referee's answer).
    pub score: f64,
}

/// The choice of `rank.v2` (§ 34.13) over eligible candidates sorted best first: the primary is
/// the first; for backup 1, then backup 2, among the candidates not yet chosen, the first whose
/// connector differs from the primary's is chosen when its score is at least the best remaining
/// score minus [`OTHER_PROVIDER_MARGIN`] (headline `other_provider` when it is not the best
/// remaining one), otherwise the best remaining one (`next_best`).
pub fn choose(sorted: &[Ordered]) -> Vec<Seat> {
    let Some(primary) = sorted.first() else {
        return Vec::new();
    };
    let mut seats = vec![Seat {
        role: ModelRole::Primary,
        model_id: primary.model_id,
        headline: SeatReason::BestScore,
    }];
    for role in [ModelRole::Backup1, ModelRole::Backup2] {
        let rest: Vec<&Ordered> = sorted
            .iter()
            .filter(|o| seats.iter().all(|s| s.model_id != o.model_id))
            .collect();
        let Some(best) = rest.first() else {
            break;
        };
        let alt = rest
            .iter()
            .find(|o| o.connector_id != primary.connector_id)
            .filter(|o| o.score >= best.score - OTHER_PROVIDER_MARGIN);
        let (pick, headline) = match alt {
            Some(a) if a.model_id != best.model_id => (*a, SeatReason::OtherProvider),
            Some(a) => (*a, SeatReason::NextBest),
            None => (*best, SeatReason::NextBest),
        };
        seats.push(Seat {
            role,
            model_id: pick.model_id,
            headline,
        });
    }
    seats
}

/// Ranks one group (§ 30.8 score, § 34.13 choice). `hunters_family` is the family of the
/// proposed hunters' primary (critic bonus, § 30.8); `referee` the referee's P(yes) per eligible
/// model (§ 30.9): when given it must answer every eligible candidate it was asked about, the
/// caller checks that. The `decision` group is not ranked: it gets no seats.
pub fn rank_group(
    role: &AgentRole,
    candidates: &[Candidate],
    hunters_family: Option<&str>,
    referee: Option<&HashMap<Uuid, f64>>,
) -> GroupRanking {
    let group = role.agent_group;
    let mut excluded = Vec::new();
    let mut eligible: Vec<&Candidate> = Vec::new();
    for c in candidates {
        match exclusion(role, c) {
            Some(e) => excluded.push((c, e)),
            None => eligible.push(c),
        }
    }
    let costs: Vec<(Uuid, f64)> = eligible
        .iter()
        .filter(|c| !c.self_hosted)
        .map(|c| (c.model_id, typical_price(&c.facts)))
        .collect();
    let cost_rank = rank_scores(&costs);
    let latencies: Vec<(Uuid, f64)> = eligible
        .iter()
        .filter_map(|c| {
            c.facts
                .median_latency_ms
                .map(|l| (c.model_id, f64::from(l)))
        })
        .collect();
    let latency_rank = rank_scores(&latencies);
    let any_thorough = eligible.iter().any(|c| c.facts.suitability.is_some());

    struct Scored<'a> {
        c: &'a Candidate,
        rule: f64,
        order: f64,
        reasons: Vec<ProposalReason>,
        referee_permille: Option<i16>,
    }
    let mut scored: Vec<Scored<'_>> = eligible
        .iter()
        .map(|c| {
            let f = &c.facts;
            let mut reasons = Vec::new();
            // `rank.v3` (§ 38): the thorough score when there is one. The quick score is high for
            // almost every model, so next to a thorough one it counts only in part.
            let measured = match (f.suitability, f.aptitude) {
                (Some(s), _) => {
                    reasons.push(ProposalReason::ThoroughScore);
                    Some(f64::from(s))
                }
                (None, Some(a)) if any_thorough => {
                    reasons.push(ProposalReason::QuickScoreOnly);
                    Some(f64::from(a) * QUICK_SHARE)
                }
                (None, a) => a.map(f64::from),
            };
            let a = match measured {
                None => {
                    reasons.push(if c.probe_not_run {
                        ProposalReason::ProbeNotRun
                    } else {
                        ProposalReason::NotProbed
                    });
                    0.5
                }
                Some(s) => {
                    let a = s.clamp(0.0, 100.0) / 100.0;
                    if a >= 0.8 {
                        reasons.push(ProposalReason::ProbeScoreHigh);
                    } else if a < 0.5 {
                        reasons.push(ProposalReason::ProbeScoreLow);
                    }
                    a
                }
            };
            let t = tier_fit(role, f, &mut reasons);
            let cost = if c.self_hosted {
                reasons.push(ProposalReason::Cheap);
                1.0
            } else {
                let v = cost_rank.get(&c.model_id).copied().unwrap_or(1.0);
                if costs.len() >= 2 {
                    if v >= 0.75 {
                        reasons.push(ProposalReason::Cheap);
                    } else if v <= 0.25 {
                        reasons.push(ProposalReason::Expensive);
                    }
                }
                v
            };
            let need = f64::from(role.needs.min_context_tokens.max(1));
            let x = (f64::from(f.context_tokens) / (4.0 * need)).min(1.0);
            if x >= 1.0 {
                reasons.push(ProposalReason::LargeContext);
            }
            let l = match latency_rank.get(&c.model_id) {
                None => 0.5,
                Some(v) => {
                    if latencies.len() >= 2 {
                        if *v >= 0.75 {
                            reasons.push(ProposalReason::Fast);
                        } else if *v <= 0.25 {
                            reasons.push(ProposalReason::Slow);
                        }
                    }
                    *v
                }
            };
            if c.out_soft {
                reasons.push(ProposalReason::OutSoftNow);
            }
            let mut rule = 100.0 * (0.45 * a + 0.25 * t + 0.15 * cost + 0.10 * x + 0.05 * l);
            if group == AgentGroup::Critic
                && let (Some(h), Some(fam)) = (hunters_family, f.family.as_deref())
                && h != fam
            {
                rule += 5.0;
                reasons.push(ProposalReason::DifferentFamilyFromHunters);
            }
            let rule = rule.clamp(0.0, 100.0);
            let (order, referee_permille) = match referee {
                Some(answers) => match answers.get(&c.model_id) {
                    Some(p) => {
                        let p = p.clamp(0.0, 1.0);
                        if p >= 0.65 {
                            reasons.push(ProposalReason::RefereeFit);
                        } else if p <= 0.35 {
                            reasons.push(ProposalReason::RefereeNoFit);
                        }
                        (
                            100.0 * (REFEREE_WEIGHT * p + (1.0 - REFEREE_WEIGHT) * rule / 100.0),
                            Some((p * 1000.0).round() as i16),
                        )
                    }
                    None => {
                        reasons.push(ProposalReason::RefereeUnanswered);
                        (rule, None)
                    }
                },
                None => (rule, None),
            };
            Scored {
                c,
                rule,
                order,
                reasons,
                referee_permille,
            }
        })
        .collect();
    // Best first; ties: lower typical price, then model id.
    scored.sort_by(|a, b| {
        b.order
            .partial_cmp(&a.order)
            .unwrap_or(Ordering::Equal)
            .then_with(|| {
                typical_price(&a.c.facts)
                    .partial_cmp(&typical_price(&b.c.facts))
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| a.c.model_id.cmp(&b.c.model_id))
    });

    let seats = if group == AgentGroup::Decision {
        Vec::new()
    } else {
        let ordered: Vec<Ordered> = scored
            .iter()
            .map(|s| Ordered {
                model_id: s.c.model_id,
                connector_id: s.c.connector_id,
                score: s.order,
            })
            .collect();
        choose(&ordered)
    };
    for seat in &seats {
        if seat.headline == SeatReason::OtherProvider
            && let Some(s) = scored.iter_mut().find(|s| s.c.model_id == seat.model_id)
        {
            s.reasons.push(ProposalReason::OtherProviderBackup);
        }
    }

    let mut warnings = Vec::new();
    match (group, scored.len()) {
        (AgentGroup::Decision, _) => {}
        (_, 0) => warnings.push(ProposalWarning::NoCandidate),
        (_, 1) => warnings.push(ProposalWarning::NoBackup),
        (_, 2) => warnings.push(ProposalWarning::OneBackup),
        _ => {}
    }
    let connector_of = |id: Uuid| {
        scored
            .iter()
            .find(|s| s.c.model_id == id)
            .map(|s| s.c.connector_id)
    };
    if seats.len() >= 2
        && seats
            .iter()
            .all(|s| connector_of(s.model_id) == connector_of(seats[0].model_id))
    {
        warnings.push(ProposalWarning::BackupsSameProvider);
    }
    if group == AgentGroup::Critic
        && let (Some(h), Some(first)) = (hunters_family, seats.first())
        && scored
            .iter()
            .find(|s| s.c.model_id == first.model_id)
            .and_then(|s| s.c.facts.family.as_deref())
            == Some(h)
    {
        warnings.push(ProposalWarning::SameFamilyAsHunters);
    }
    if excluded
        .iter()
        .any(|(_, e)| *e == ExclusionReason::Unpriced)
    {
        warnings.push(ProposalWarning::UnpricedIgnored);
    }
    if !scored.is_empty()
        && scored
            .iter()
            .all(|s| s.c.facts.aptitude.is_none() && s.c.facts.suitability.is_none())
    {
        warnings.push(ProposalWarning::NothingProbed);
    }
    if group == AgentGroup::Decision {
        warnings.clear();
    }

    let mut out: Vec<RankedCandidate> = scored
        .into_iter()
        .enumerate()
        .map(|(i, s)| RankedCandidate {
            model_id: s.c.model_id,
            connector_id: s.c.connector_id,
            rank: Some(i as i32 + 1),
            rule_score: s.rule.round() as i16,
            referee_permille: s.referee_permille,
            excluded: None,
            reasons: s.reasons,
            facts: s.c.facts.clone(),
        })
        .collect();
    excluded.sort_by_key(|(c, _)| c.model_id);
    out.extend(excluded.into_iter().map(|(c, e)| RankedCandidate {
        model_id: c.model_id,
        connector_id: c.connector_id,
        rank: None,
        rule_score: 0,
        referee_permille: None,
        excluded: Some(e),
        reasons: Vec::new(),
        facts: c.facts.clone(),
    }));
    GroupRanking {
        group,
        seats,
        candidates: out,
        warnings,
    }
}

/// Aptitude of one model for one group (§ 30.7, § 33.5): the weighted mean of its task scores
/// (`schema` weight 1, others 2) over the tasks that ran (calls that never produced a model
/// answer, `not_run` and the older `error`, budget skips and cancellations do not count), with
/// the median latency. `None` when no task ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aptitude {
    pub score: i16,
    pub tasks: i32,
    pub passed: i32,
    pub median_latency_ms: Option<i32>,
    pub cost_micros: i64,
}

pub fn aptitude(results: &[&ProbeResultRow]) -> Option<Aptitude> {
    let ran: Vec<&&ProbeResultRow> = results
        .iter()
        .filter(|r| {
            !matches!(
                r.outcome,
                ProbeOutcome::NotRun
                    | ProbeOutcome::Error
                    | ProbeOutcome::SkippedBudget
                    | ProbeOutcome::Cancelled
            )
        })
        .collect();
    if ran.is_empty() {
        return None;
    }
    let (mut sum, mut weights) = (0i64, 0i64);
    for r in &ran {
        let w = if r.task_id == "schema" { 1 } else { 2 };
        sum += i64::from(r.score.clamp(0, 100)) * w;
        weights += w;
    }
    let mut lat: Vec<i32> = ran.iter().filter_map(|r| r.latency_ms).collect();
    lat.sort_unstable();
    let median = (!lat.is_empty()).then(|| {
        let m = lat.len() / 2;
        if lat.len() % 2 == 1 {
            lat[m]
        } else {
            ((i64::from(lat[m - 1]) + i64::from(lat[m])) / 2) as i32
        }
    });
    Some(Aptitude {
        score: ((sum as f64 / weights as f64).round() as i64).clamp(0, 100) as i16,
        tasks: ran.len() as i32,
        passed: ran
            .iter()
            .filter(|r| r.outcome == ProbeOutcome::Passed)
            .count() as i32,
        median_latency_ms: median,
        cost_micros: results.iter().map(|r| r.cost_micros).sum(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm_setup::roles::role;

    fn facts(tier: ModelTier, price: (i64, i64), ctx: i32, out: i32) -> CandidateFacts {
        CandidateFacts {
            tier: Some(tier),
            tier_source: Some(TierSource::Catalogue),
            family: Some("qwen".into()),
            price_input: Some(price.0),
            price_output: Some(price.1),
            context_tokens: ctx,
            max_output_tokens: Some(out),
            supports_tools: true,
            supports_json_schema: true,
            aptitude: None,
            suitability: None,
            median_latency_ms: None,
        }
    }

    fn cand(n: u128, connector: u128, f: CandidateFacts) -> Candidate {
        Candidate {
            model_id: Uuid::from_u128(n),
            connector_id: Uuid::from_u128(1000 + connector),
            systemone: false,
            decision_model: false,
            model_enabled: true,
            connector_enabled: true,
            priced: true,
            self_hosted: false,
            out_hard: false,
            out_soft: false,
            probe_schema_failed: false,
            probe_not_run: false,
            facts: f,
        }
    }

    #[test]
    fn hard_requirements_exclude_with_a_reason() {
        let r = role(AgentGroup::Hunters);
        let ok = facts(ModelTier::Frontier, (3, 15), 200_000, 32_000);
        type Breaks = Box<dyn Fn(&mut Candidate)>;
        let cases: Vec<(Breaks, ExclusionReason)> = vec![
            (
                Box::new(|c| c.model_enabled = false),
                ExclusionReason::Disabled,
            ),
            (
                Box::new(|c| c.connector_enabled = false),
                ExclusionReason::ConnectorDisabled,
            ),
            (Box::new(|c| c.priced = false), ExclusionReason::Unpriced),
            (
                Box::new(|c| c.facts.supports_tools = false),
                ExclusionReason::NoTools,
            ),
            (
                Box::new(|c| c.facts.context_tokens = 64_000),
                ExclusionReason::ContextTooSmall,
            ),
            (
                Box::new(|c| c.facts.max_output_tokens = Some(4096)),
                ExclusionReason::OutputTooSmall,
            ),
            (
                Box::new(|c| c.systemone = true),
                ExclusionReason::DecisionEngineOnly,
            ),
            (
                Box::new(|c| c.facts.tier = Some(ModelTier::Decision)),
                ExclusionReason::DecisionEngineOnly,
            ),
            (
                Box::new(|c| c.out_hard = true),
                ExclusionReason::OutOfRotation,
            ),
            (
                Box::new(|c| c.probe_schema_failed = true),
                ExclusionReason::ProbeSchemaFailed,
            ),
        ];
        for (change, want) in cases {
            let mut c = cand(1, 1, ok.clone());
            change(&mut c);
            assert_eq!(exclusion(r, &c), Some(want));
        }
        assert_eq!(exclusion(r, &cand(1, 1, ok.clone())), None);
        // § 34.13: a model out for soft failures stays eligible (it comes back by itself).
        let mut soft = cand(1, 1, ok.clone());
        soft.out_soft = true;
        assert_eq!(exclusion(r, &soft), None);
        // A decision model of any source (the admin's mark included) serves no chat group: it is
        // called on the decision endpoint only (§ 34.14, corrected 2026-12-21).
        let mut marked = cand(1, 1, ok);
        marked.decision_model = true;
        assert_eq!(
            exclusion(r, &marked),
            Some(ExclusionReason::DecisionEngineOnly)
        );
    }

    /// D29: the `decision` group takes real decision models only; the `rank.v1` allowance "any
    /// small or efficient model with JSON schema" is gone.
    #[test]
    fn only_decision_models_serve_the_decision_group() {
        let d = role(AgentGroup::Decision);
        let mut small = cand(2, 1, facts(ModelTier::Small, (3, 15), 200_000, 8192));
        assert_eq!(
            exclusion(d, &small),
            Some(ExclusionReason::DecisionEngineOnly)
        );
        small.decision_model = true;
        assert_eq!(exclusion(d, &small), None);
        // A decision model on an ordinary connector (OpenRouter's `typesafe/jev-1.16`) reports no
        // useful context: the limits do not apply to it either.
        let mut jev = cand(4, 3, facts(ModelTier::Decision, (0, 0), 1, 1));
        jev.decision_model = true;
        assert_eq!(exclusion(d, &jev), None);
        let mut engine = cand(3, 2, facts(ModelTier::Decision, (0, 0), 0, 0));
        engine.systemone = true;
        engine.decision_model = true;
        assert_eq!(
            exclusion(d, &engine),
            None,
            "no context limits for System One"
        );
        engine.out_hard = true;
        assert_eq!(exclusion(d, &engine), Some(ExclusionReason::OutOfRotation));
        // And the decision group is never ranked into places.
        let g = rank_group(d, &[small], None, None);
        assert!(g.seats.is_empty() && g.warnings.is_empty(), "{g:?}");
    }

    fn o(n: u128, connector: u128, score: f64) -> Ordered {
        Ordered {
            model_id: Uuid::from_u128(n),
            connector_id: Uuid::from_u128(1000 + connector),
            score,
        }
    }

    fn picks(seats: &[Seat]) -> Vec<(u128, SeatReason)> {
        seats
            .iter()
            .map(|s| (s.model_id.as_u128(), s.headline))
            .collect()
    }

    /// § 34.13: another provider within 20 points of the best remaining candidate wins the backup
    /// place: at 19 and 20 points it does, at 21 it does not.
    #[test]
    fn the_other_provider_rule_with_its_margin() {
        for (gap, other_wins) in [(19.0, true), (20.0, true), (21.0, false)] {
            let sorted = [o(1, 1, 90.0), o(2, 1, 80.0), o(3, 2, 80.0 - gap)];
            let seats = choose(&sorted);
            let want = if other_wins {
                vec![
                    (1, SeatReason::BestScore),
                    (3, SeatReason::OtherProvider),
                    (2, SeatReason::NextBest),
                ]
            } else {
                vec![
                    (1, SeatReason::BestScore),
                    (2, SeatReason::NextBest),
                    (3, SeatReason::NextBest),
                ]
            };
            assert_eq!(picks(&seats), want, "gap {gap}");
            assert_eq!(
                seats.iter().map(|s| s.role).collect::<Vec<_>>(),
                ModelRole::ALL.to_vec()
            );
        }
        // When the best remaining model is already on another provider it is simply the next
        // best.
        let seats = choose(&[o(1, 1, 90.0), o(2, 2, 85.0), o(3, 1, 84.0)]);
        assert_eq!(
            picks(&seats),
            vec![
                (1, SeatReason::BestScore),
                (2, SeatReason::NextBest),
                (3, SeatReason::NextBest)
            ]
        );
        // Without the rule the other provider would have been last: the rule is what moves it.
        let seats = choose(&[o(1, 1, 90.0), o(2, 1, 89.0), o(3, 1, 88.0), o(4, 2, 70.0)]);
        assert_eq!(seats[1].model_id.as_u128(), 4);
        assert_eq!(seats[2].model_id.as_u128(), 2);
    }

    /// § 38: a thorough score beats a higher quick one, and says so.
    #[test]
    fn a_thorough_score_outweighs_a_quick_one() {
        let r = role(AgentGroup::Critic);
        let f = facts(ModelTier::Strong, (1, 1), 200_000, 32_000);
        let with = |n: u128, quick: Option<i16>, thorough: Option<i16>| {
            let mut c = cand(n, n, f.clone());
            c.facts.aptitude = quick;
            c.facts.suitability = thorough;
            c
        };
        let find = |g: &GroupRanking, n: u128| {
            g.candidates
                .iter()
                .find(|c| c.model_id == Uuid::from_u128(n))
                .unwrap()
                .clone()
        };
        let both = rank_group(
            r,
            &[with(1, Some(100), None), with(2, Some(70), Some(75))],
            None,
            None,
        );
        assert_eq!(both.seats[0].model_id, Uuid::from_u128(2));
        assert!(
            find(&both, 1)
                .reasons
                .contains(&ProposalReason::QuickScoreOnly)
        );
        assert!(
            find(&both, 2)
                .reasons
                .contains(&ProposalReason::ThoroughScore)
        );
        assert!(!both.warnings.contains(&ProposalWarning::NothingProbed));
        // A bad thorough score loses to a good quick one.
        let bad = rank_group(
            r,
            &[with(1, Some(100), None), with(2, Some(100), Some(20))],
            None,
            None,
        );
        assert_eq!(bad.seats[0].model_id, Uuid::from_u128(1));
        // Without any thorough score the quick ones count in full, as before.
        let quick = rank_group(
            r,
            &[with(1, Some(100), None), with(2, Some(70), None)],
            None,
            None,
        );
        assert_eq!(quick.seats[0].model_id, Uuid::from_u128(1));
        assert!(
            !find(&quick, 1)
                .reasons
                .contains(&ProposalReason::QuickScoreOnly)
        );
    }

    #[test]
    fn fewer_candidates_give_fewer_places_with_a_warning() {
        let r = role(AgentGroup::Reporter);
        let f = facts(ModelTier::Efficient, (1, 1), 64_000, 8192);
        let a = cand(1, 1, f.clone());
        let b = cand(2, 2, f.clone());
        let c = cand(3, 3, f);
        let one = rank_group(r, std::slice::from_ref(&a), None, None);
        assert_eq!(one.seats.len(), 1);
        assert!(one.warnings.contains(&ProposalWarning::NoBackup));
        let two = rank_group(r, &[a.clone(), b.clone()], None, None);
        assert_eq!(two.seats.len(), 2);
        assert_eq!(two.seats[1].role, ModelRole::Backup1);
        assert!(two.warnings.contains(&ProposalWarning::OneBackup));
        assert!(!two.warnings.contains(&ProposalWarning::BackupsSameProvider));
        let three = rank_group(r, &[a.clone(), b, c], None, None);
        assert_eq!(three.seats.len(), 3);
        assert!(
            !three
                .warnings
                .iter()
                .any(|w| matches!(w, ProposalWarning::NoBackup | ProposalWarning::OneBackup))
        );
        let none = rank_group(r, &[], None, None);
        assert!(none.seats.is_empty());
        assert_eq!(none.warnings, vec![ProposalWarning::NoCandidate]);
        // Every chosen model on the primary's connector.
        let mut a2 = a.clone();
        a2.model_id = Uuid::from_u128(9);
        let same = rank_group(r, &[a, a2], None, None);
        assert!(
            same.warnings
                .contains(&ProposalWarning::BackupsSameProvider)
        );
    }

    #[test]
    fn out_hard_is_excluded_and_out_soft_is_eligible_with_a_reason() {
        let r = role(AgentGroup::Reporter);
        let f = facts(ModelTier::Efficient, (1, 1), 64_000, 8192);
        let mut hard = cand(1, 1, f.clone());
        hard.out_hard = true;
        let mut soft = cand(2, 2, f.clone());
        soft.out_soft = true;
        let g = rank_group(r, &[hard.clone(), soft.clone()], None, None);
        assert_eq!(g.chosen(), vec![soft.model_id]);
        assert_eq!(
            g.candidate(hard.model_id).unwrap().excluded,
            Some(ExclusionReason::OutOfRotation)
        );
        assert!(
            g.candidate(soft.model_id)
                .unwrap()
                .reasons
                .contains(&ProposalReason::OutSoftNow)
        );
    }

    #[test]
    fn score_table() {
        // planner: needs 64k, prefers strong then efficient
        let r = role(AgentGroup::Planner);
        let mut a = cand(
            1,
            1,
            facts(ModelTier::Strong, (1_000_000, 4_000_000), 256_000, 16_000),
        );
        a.facts.aptitude = Some(90);
        a.facts.median_latency_ms = Some(900);
        let mut b = cand(
            2,
            2,
            facts(ModelTier::Efficient, (200_000, 800_000), 128_000, 16_000),
        );
        b.facts.aptitude = Some(40);
        b.facts.median_latency_ms = Some(300);
        let g = rank_group(r, &[a.clone(), b.clone()], None, None);
        // a: A .9, T 1, C 0 (dearer), X 1, L 0 -> 100*(.405+.25+0+.1+0) = 75.5 -> 76
        // b: A .4, T .7, C 1, X .5, L 1 -> 100*(.18+.175+.15+.05+.05) = 60.5 -> 61
        let ca = &g.candidates[0];
        assert_eq!(ca.model_id, a.model_id);
        assert_eq!(ca.rule_score, 76);
        assert_eq!(ca.rank, Some(1));
        assert!(ca.reasons.contains(&ProposalReason::ProbeScoreHigh));
        assert!(ca.reasons.contains(&ProposalReason::Expensive));
        assert!(ca.reasons.contains(&ProposalReason::LargeContext));
        assert!(ca.reasons.contains(&ProposalReason::Slow));
        let cb = &g.candidates[1];
        assert_eq!(cb.rule_score, 61);
        assert!(cb.reasons.contains(&ProposalReason::ProbeScoreLow));
        assert!(cb.reasons.contains(&ProposalReason::Cheap));
        assert!(cb.reasons.contains(&ProposalReason::Fast));
        assert_eq!(g.chosen(), vec![a.model_id, b.model_id]);
        assert_eq!(g.warnings, vec![ProposalWarning::OneBackup]);

        // estimated tier counts 90 %, unknown tier 0.4
        let mut e = cand(3, 1, facts(ModelTier::Strong, (1, 1), 64_000, 8192));
        e.facts.tier_source = Some(TierSource::Estimate);
        let mut u = cand(4, 1, facts(ModelTier::Strong, (1, 1), 64_000, 8192));
        u.facts.tier = None;
        let g = rank_group(r, &[e.clone(), u.clone()], None, None);
        // e: A .5, T .9, C 1 (tie), X .25, L .5 -> 22.5+22.5+15+2.5+2.5 = 65
        // u: A .5, T .4, C 1, X .25, L .5 -> 22.5+10+15+2.5+2.5 = 52.5 -> 53
        assert_eq!(g.candidates[0].rule_score, 65);
        assert!(
            g.candidates[0]
                .reasons
                .contains(&ProposalReason::TierEstimated)
        );
        assert_eq!(g.candidates[1].rule_score, 53);
        assert!(g.warnings.contains(&ProposalWarning::NothingProbed));
        assert!(g.warnings.contains(&ProposalWarning::BackupsSameProvider));
    }

    #[test]
    fn tiers_above_and_below_need() {
        let r = role(AgentGroup::FirstPass); // efficient, small
        let mut reasons = Vec::new();
        let f = facts(ModelTier::Frontier, (1, 1), 1, 1);
        assert_eq!(tier_fit(r, &f, &mut reasons), 0.5);
        assert_eq!(reasons, vec![ProposalReason::TierAboveNeed]);
        let r = role(AgentGroup::Hunters); // frontier, strong
        let mut reasons = Vec::new();
        let f = facts(ModelTier::Small, (1, 1), 1, 1);
        assert_eq!(tier_fit(r, &f, &mut reasons), 0.2);
        assert_eq!(reasons, vec![ProposalReason::TierBelowNeed]);
    }

    #[test]
    fn critic_prefers_another_family_and_backup_another_provider() {
        let r = role(AgentGroup::Critic);
        let base = facts(ModelTier::Frontier, (3, 15), 200_000, 32_000);
        let same = cand(1, 1, base.clone());
        let mut other = cand(2, 1, base.clone());
        other.facts.family = Some("claude".into());
        let mut third = cand(3, 2, base.clone());
        third.facts.family = Some("qwen".into());
        let g = rank_group(
            r,
            &[same.clone(), other.clone(), third.clone()],
            Some("qwen"),
            None,
        );
        assert_eq!(g.chosen()[0], other.model_id);
        assert!(
            g.candidates[0]
                .reasons
                .contains(&ProposalReason::DifferentFamilyFromHunters)
        );
        // The best remaining model is 1 (connector 1, same as the primary); model 3 on
        // connector 2 is within 20 points, so it becomes backup 1 with its own headline.
        assert_eq!(g.seats[1].model_id, third.model_id);
        assert_eq!(g.seats[1].headline, SeatReason::OtherProvider);
        assert!(
            g.candidate(third.model_id)
                .unwrap()
                .reasons
                .contains(&ProposalReason::OtherProviderBackup)
        );
        assert_eq!(g.seats[2].model_id, same.model_id);
        assert!(!g.warnings.contains(&ProposalWarning::SameFamilyAsHunters));

        let g = rank_group(r, std::slice::from_ref(&same), Some("qwen"), None);
        assert!(g.warnings.contains(&ProposalWarning::SameFamilyAsHunters));
        assert!(g.warnings.contains(&ProposalWarning::NoBackup));
    }

    #[test]
    fn exclusions_listed_after_eligible_and_warnings() {
        let r = role(AgentGroup::Reporter);
        let mut unpriced = cand(9, 1, facts(ModelTier::Efficient, (0, 0), 64_000, 8192));
        unpriced.priced = false;
        let g = rank_group(r, &[unpriced.clone()], None, None);
        assert!(g.seats.is_empty());
        assert_eq!(g.candidates[0].excluded, Some(ExclusionReason::Unpriced));
        assert_eq!(g.candidates[0].rank, None);
        assert!(g.warnings.contains(&ProposalWarning::NoCandidate));
        assert!(g.warnings.contains(&ProposalWarning::UnpricedIgnored));
    }

    #[test]
    fn referee_reorders_but_never_overrides_exclusions() {
        let r = role(AgentGroup::Reporter);
        let a = cand(1, 1, facts(ModelTier::Efficient, (1, 1), 64_000, 8192));
        let b = cand(2, 1, facts(ModelTier::Small, (1, 1), 64_000, 8192));
        let mut x = cand(3, 1, facts(ModelTier::Efficient, (1, 1), 64_000, 8192));
        x.model_enabled = false;
        let rule = rank_group(r, &[a.clone(), b.clone(), x.clone()], None, None);
        assert_eq!(rule.chosen()[0], a.model_id);
        let answers: HashMap<Uuid, f64> =
            [(a.model_id, 0.1), (b.model_id, 0.95), (x.model_id, 1.0)].into();
        let j = rank_group(r, &[a.clone(), b.clone(), x.clone()], None, Some(&answers));
        assert_eq!(j.chosen(), vec![b.model_id, a.model_id]);
        assert_eq!(j.candidates[0].referee_permille, Some(950));
        assert!(
            j.candidates[0]
                .reasons
                .contains(&ProposalReason::RefereeFit)
        );
        assert!(
            j.candidates[1]
                .reasons
                .contains(&ProposalReason::RefereeNoFit)
        );
        let ex = j.candidate(x.model_id).unwrap();
        assert_eq!(ex.excluded, Some(ExclusionReason::Disabled));
        assert_eq!(ex.referee_permille, None);
        // deterministic: the same input gives the same output
        assert_eq!(
            j,
            rank_group(r, &[a.clone(), b.clone(), x.clone()], None, Some(&answers))
        );
    }

    fn res(task: &str, outcome: ProbeOutcome, score: i16, lat: Option<i32>) -> ProbeResultRow {
        ProbeResultRow {
            run_id: Uuid::nil(),
            model_id: Uuid::nil(),
            agent_group: AgentGroup::Hunters,
            task_id: task.into(),
            outcome,
            score,
            error_class: (outcome == ProbeOutcome::NotRun)
                .then_some(api_types::llm::LlmErrorClass::InsufficientCredit),
            latency_ms: lat,
            input_tokens: None,
            output_tokens: None,
            cost_micros: 5,
            checks: vec![],
            created_at: time::OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn aptitude_is_the_weighted_mean_of_tasks_that_ran() {
        let rows = [
            res("schema", ProbeOutcome::Passed, 100, Some(100)),
            res("flaw_sqli_ts", ProbeOutcome::Failed, 40, Some(300)),
            res("clean_ts", ProbeOutcome::Passed, 70, Some(200)),
            res("tool_read", ProbeOutcome::SkippedBudget, 0, None),
        ];
        let refs: Vec<&ProbeResultRow> = rows.iter().collect();
        let a = aptitude(&refs).unwrap();
        // (100*1 + 40*2 + 70*2) / 5 = 64
        assert_eq!(a.score, 64);
        assert_eq!((a.tasks, a.passed), (3, 2));
        assert_eq!(a.median_latency_ms, Some(200));
        assert_eq!(a.cost_micros, 20);
        let skipped = [res("schema", ProbeOutcome::Cancelled, 0, None)];
        assert_eq!(aptitude(&skipped.iter().collect::<Vec<_>>()), None);
    }

    /// § 33.5, the owner's all-zero probe: a call that never answered is not a score.
    #[test]
    fn calls_that_never_answered_are_not_a_score() {
        let refused = [
            res("schema", ProbeOutcome::NotRun, 0, Some(90)),
            res("tool_read", ProbeOutcome::NotRun, 0, None),
            // Rows written before `not_run` existed read the same way.
            res("flaw_sqli_ts", ProbeOutcome::Error, 0, Some(100)),
        ];
        assert_eq!(aptitude(&refused.iter().collect::<Vec<_>>()), None);
        let mixed = [
            res("schema", ProbeOutcome::Passed, 100, Some(100)),
            res("tool_read", ProbeOutcome::NotRun, 0, None),
        ];
        let a = aptitude(&mixed.iter().collect::<Vec<_>>()).unwrap();
        assert_eq!((a.score, a.tasks), (100, 1));
    }

    #[test]
    fn a_probe_that_ran_nothing_ranks_as_not_probed_with_its_own_reason() {
        let r = role(AgentGroup::Hunters);
        let mut a = cand(
            1,
            1,
            facts(ModelTier::Strong, (1_000_000, 4_000_000), 200_000, 16_000),
        );
        a.probe_not_run = true;
        let b = cand(
            2,
            1,
            facts(ModelTier::Strong, (1_000_000, 4_000_000), 200_000, 16_000),
        );
        let g = rank_group(r, &[a.clone(), b.clone()], None, None);
        let ra = g.candidate(a.model_id).unwrap();
        let rb = g.candidate(b.model_id).unwrap();
        assert!(
            ra.reasons.contains(&ProposalReason::ProbeNotRun),
            "{:?}",
            ra.reasons
        );
        assert!(!ra.reasons.contains(&ProposalReason::NotProbed));
        assert!(rb.reasons.contains(&ProposalReason::NotProbed));
        // Ranked exactly like a model never probed (A = 0.5), not excluded.
        assert_eq!(ra.rule_score, rb.rule_score);
        assert_eq!(ra.excluded, None);
    }
}
