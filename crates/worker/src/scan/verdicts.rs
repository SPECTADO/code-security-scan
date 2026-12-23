//! Applying Critic verdicts (§ 11.3-11.6, § 12, § 14): finding identity and code context
//! fingerprints from the index, the verdict cache, the effect table of `app_core::findings`, and
//! the stored finding with its evidence, controls, events and audit entries.

use std::collections::BTreeMap;
use std::path::Path;

use agents::{CandidateClaim, CodeLocation, CriticOutput, Verdict};
use api_types::audit::actions;
use api_types::findings::{
    AttackComplexity, AttackRequirements, FactAttackComplexity, FactAttackRequirements, FactImpact,
    FactPrivilegesRequired, FactReachability, FactSensitiveData, FactUserInteraction, FindingFacts,
    ImpactLevel, PrivilegesRequired, Reachability, SensitiveData, UserInteraction,
};
use api_types::ws::stage2_events as ev;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::domain::{ControlStatus, FindingOutcome, FindingState, SeveritySource};
use app_core::findings::fingerprint::{
    self, ContextInput, ResolvedKey, context_fingerprint, control_fingerprint, freeze_refs,
    resolve_key, unit_ref,
};
use app_core::findings::verdict::{self, CriticResult, Existing, VerdictEffect};
use app_core::findings::{cvss, severity};
use app_core::repo::findings::{self as frepo, ControlRow, FindingRow, NewFinding, VerdictUpdate};
use app_core::repo::index as repo_index;
use app_core::repo::scans::ScanRow;
use app_core::repo::verdict_cache::{self, CachedVerdict, VerdictKey};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::ScanEnv;
use super::mask::Masker;

/// The indexer's major version (input of the context fingerprint).
pub fn indexer_major() -> u32 {
    indexer::INDEXER_VERSION
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0)
}

/// Major version of the Critic prompt (verdict cache key, § 14.3).
pub fn critic_prompt_major() -> i16 {
    agents::prompts::all()
        .find(|p| p.id.starts_with("critic/"))
        .and_then(|p| p.version.split('.').next().and_then(|m| m.parse().ok()))
        .unwrap_or(1)
}

/// Prefix of a dependency identity (`pkg:<name>`), stored as the finding's symbol.
pub const DEPENDENCY_PREFIX: &str = "pkg:";

/// Identity of a cited flaw, resolved from the index. A `dependency` (`pkg:<name>`, quick-scan
/// candidates from dependency analysers) of a `vulnerable_dependency` flaw makes the identity
/// per package and lockfile (sink kind `dependency`, callee the package) instead of per unit;
/// the lockfile's content hash stands in for a unit body, so upgrading the package changes the
/// finding's code context.
pub async fn resolve(
    pool: &PgPool,
    snapshot: Uuid,
    cwe: &str,
    loc: &CodeLocation,
    dependency: Option<&str>,
) -> anyhow::Result<(ResolvedKey, Option<repo_index::CodeUnitRow>)> {
    if let Some(dep) = dependency.filter(|d| d.starts_with(DEPENDENCY_PREFIX) && d.len() > 4) {
        let key = resolve_key(cwe, &loc.file_path, None, &[])?;
        if key.cwe_class == super::quick::DEPENDENCY_CLASS {
            let file_hash = repo_index::file_by_path(pool, snapshot, &key.file_path)
                .await?
                .map(|f| f.sha256);
            let dep: String = dep.chars().take(300).collect();
            return Ok((
                ResolvedKey {
                    sink_kind: "dependency".into(),
                    sink_callee: dep,
                    enclosing_body_hash: file_hash,
                    ..key
                },
                None,
            ));
        }
    }
    let line = loc.start_line.unwrap_or(1).max(1);
    let enclosing = repo_index::enclosing_unit(pool, snapshot, &loc.file_path, line).await?;
    let end = loc.end_line.unwrap_or(line).max(line);
    let sinks = repo_index::sinks_at(pool, snapshot, &loc.file_path, line, end).await?;
    let key = resolve_key(cwe, &loc.file_path, enclosing.as_ref(), &sinks)?;
    Ok((key, enclosing))
}

/// The frozen unit set of a finding: units on the path, the sink unit and its direct callers and
/// callees (§ 14.2).
pub async fn frozen_refs(
    pool: &PgPool,
    snapshot: Uuid,
    sink: Option<&repo_index::CodeUnitRow>,
    path: &[CodeLocation],
) -> anyhow::Result<Vec<String>> {
    let files = repo_index::files(pool, snapshot).await?;
    let path_of = |file_id: i64| {
        files
            .iter()
            .find(|f| f.id == file_id)
            .map(|f| f.path.clone())
            .unwrap_or_default()
    };
    let mut refs = Vec::new();
    if let Some(u) = sink {
        refs.push(unit_ref(&path_of(u.file_id), &u.qualified_name));
        for incoming in [true, false] {
            for n in repo_index::neighbours(pool, snapshot, u.id, incoming).await? {
                refs.push(unit_ref(&path_of(n.file_id), &n.qualified_name));
            }
        }
    }
    for step in path.iter().take(20) {
        if let Some(line) = step.start_line
            && let Some(u) =
                repo_index::enclosing_unit(pool, snapshot, &step.file_path, line.max(1)).await?
        {
            refs.push(unit_ref(&step.file_path, &u.qualified_name));
        }
    }
    Ok(freeze_refs(refs))
}

/// Context fingerprint over a frozen set in a snapshot (`None` for an empty set).
pub async fn context_fp(
    pool: &PgPool,
    snapshot: Uuid,
    frozen: &[String],
    controls: Vec<String>,
) -> anyhow::Result<Option<String>> {
    if frozen.is_empty() {
        return Ok(None);
    }
    let hashes = repo_index::body_hashes(pool, snapshot, frozen).await?;
    let input = ContextInput::over_frozen(frozen, &hashes, controls, Vec::new(), indexer_major());
    Ok(Some(context_fingerprint(&input)?))
}

/// The context fingerprint stored when a finding has no unit context (file-scope flaw).
pub fn file_scope_fp(key: &ResolvedKey) -> String {
    let input = ContextInput {
        unit_body_hashes: vec![(
            format!("{}#{}", key.file_path, fingerprint::FILE_SCOPE),
            key.enclosing_body_hash.clone().unwrap_or_default(),
        )],
        control_fingerprints: Vec::new(),
        config_hashes: Vec::new(),
        indexer_major: indexer_major(),
    };
    context_fingerprint(&input).unwrap_or_default()
}

/// Control fingerprints of the Critic's controls, resolved in the snapshot (a control that does
/// not resolve gets none).
pub async fn control_rows(
    pool: &PgPool,
    snapshot: Uuid,
    scan_id: Uuid,
    controls: &[agents::ControlClaim],
    sink: Option<&repo_index::CodeUnitRow>,
    m: &Masker,
) -> anyhow::Result<Vec<ControlRow>> {
    let mut out = Vec::new();
    for c in controls.iter().take(20) {
        let mut body = None;
        if let Some(sym) = &c.symbol
            && let Some(file) = repo_index::file_by_path(pool, snapshot, &c.file_path).await?
        {
            body = repo_index::units_of_file(pool, snapshot, file.id)
                .await?
                .into_iter()
                .find(|u| &u.qualified_name == sym || &u.name == sym)
                .map(|u| u.body_hash);
        }
        let applied: Vec<String> = sink.map(|u| u.body_hash.clone()).into_iter().collect();
        let fp = match &body {
            Some(b) if !applied.is_empty() => control_fingerprint(b, &applied).unwrap_or_default(),
            _ => String::new(),
        };
        out.push(ControlRow {
            kind: c.kind,
            file_path: Some(c.file_path.clone()),
            symbol: c.symbol.as_deref().map(|s| m.mask(s)),
            description: m.mask(&c.description).chars().take(2000).collect(),
            applied_at: json!(sink.map(|u| u.qualified_name.clone())),
            control_fingerprint: fp,
            status: ControlStatus::Present,
            last_checked_scan_id: scan_id,
        });
    }
    Ok(out)
}

/// Conservative facts for a finding the Critic gave none for (needs review): every value is the
/// middle of its range and the reason says it was not assessed (§ 29.1, WP5 record).
pub fn default_facts() -> FindingFacts {
    let r = "not assessed: the verification gave no facts".to_owned();
    FindingFacts {
        reachability: FactReachability {
            value: Reachability::Network,
            reason: r.clone(),
        },
        attack_complexity: FactAttackComplexity {
            value: AttackComplexity::Low,
            reason: r.clone(),
        },
        attack_requirements: FactAttackRequirements {
            value: AttackRequirements::Present,
            reason: r.clone(),
        },
        privileges_required: FactPrivilegesRequired {
            value: PrivilegesRequired::User,
            reason: r.clone(),
        },
        user_interaction: FactUserInteraction {
            value: UserInteraction::None,
            reason: r.clone(),
        },
        confidentiality: FactImpact {
            value: ImpactLevel::Low,
            reason: r.clone(),
        },
        integrity: FactImpact {
            value: ImpactLevel::Low,
            reason: r.clone(),
        },
        availability: FactImpact {
            value: ImpactLevel::None,
            reason: r.clone(),
        },
        subsequent_confidentiality: FactImpact {
            value: ImpactLevel::None,
            reason: r.clone(),
        },
        subsequent_integrity: FactImpact {
            value: ImpactLevel::None,
            reason: r.clone(),
        },
        subsequent_availability: FactImpact {
            value: ImpactLevel::None,
            reason: r.clone(),
        },
        sensitive_data: FactSensitiveData {
            value: SensitiveData::None,
            reason: r,
            asset_id: None,
        },
    }
}

/// The Critic's result as the effect table sees it.
pub fn result_of(out: &Result<CriticOutput, agents::AgentError>) -> CriticResult {
    // One mapping, owned by the agents crate (WP6): never "safe" on failure (§ 11.3).
    match out {
        Ok(o) => o.critic_result(),
        Err(e) => agents::critic::failed_result(e),
    }
}

/// Everything needed to store a verdict.
pub struct Apply<'a> {
    pub scan: &'a ScanRow,
    pub snapshot: Uuid,
    pub root: &'a Path,
    pub masker: &'a Masker,
    pub claim: &'a CandidateClaim,
    /// The class of the hunt that produced the claim.
    pub class: app_core::domain::AgentClass,
    pub key: &'a ResolvedKey,
    pub enclosing: Option<&'a repo_index::CodeUnitRow>,
    pub existing: Option<FindingRow>,
    pub entry_points: Vec<String>,
    pub submodule_path: Option<String>,
    /// Package identity of a dependency finding (stored as its symbol).
    pub dependency: Option<String>,
    pub critic: &'a Result<CriticOutput, agents::AgentError>,
    /// Whether a decided verdict may be written to the verdict cache: `false` when a backup
    /// model answered (§ 34.7: the cache holds primary-model verdicts only).
    pub cache: bool,
}

/// What happened to the candidate / finding.
#[derive(Debug, Clone, PartialEq)]
pub enum Applied {
    Rejected,
    Created(Uuid),
    Updated(Uuid),
    Fixed(Uuid),
    Regression(Uuid),
    /// A quick scan would have closed a finding its analysers do not cover: left unchanged
    /// (ADR 0040, D6).
    Kept(Uuid),
    /// The verification of an open finding failed technically: its verdict and severity are
    /// unchanged (ADR 0058).
    NotVerified(Uuid),
    /// An unverified finding the Critic refuted, closed as a false positive (ADR 0043).
    Dismissed(Uuid),
}

/// Stores the verdict in one transaction: new or updated finding, evidence, controls, events,
/// audit entries, the verdict cache.
pub async fn apply(env: &ScanEnv, a: Apply<'_>) -> anyhow::Result<Applied> {
    let pool = &env.pool;
    let m = a.masker;
    let result = result_of(a.critic);
    let fp = a.key.fingerprint()?;
    // An existing finding keeps its frozen unit set (§ 14.2); a new one freezes it now.
    let (frozen, ctx_now) = match a
        .existing
        .as_ref()
        .filter(|f| !f.context_unit_refs.is_empty())
    {
        Some(f) => (
            f.context_unit_refs.clone(),
            recomputed_context(pool, a.snapshot, f)
                .await?
                .unwrap_or_else(|| file_scope_fp(a.key)),
        ),
        None => {
            let frozen = frozen_refs(pool, a.snapshot, a.enclosing, &a.claim.path).await?;
            let ctx = context_fp(pool, a.snapshot, &frozen, Vec::new())
                .await?
                .unwrap_or_else(|| file_scope_fp(a.key));
            (frozen, ctx)
        }
    };
    let existing = a.existing.as_ref().map(|f| Existing {
        state: f.state,
        outcome: f.outcome,
        code_changed: f.code_context_fingerprint != ctx_now,
    });
    let effect = verdict::effect(result, existing)?;
    let out = a.critic.as_ref().ok();

    let mut conn = pool.acquire().await?;
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let applied = match effect {
        VerdictEffect::Reject => Applied::Rejected,
        VerdictEffect::Keep => {
            let f = a.existing.as_ref().expect("keep needs a finding");
            tracing::warn!(scan_id = %a.scan.id, finding_id = %f.id, "verification failed; the finding keeps its earlier verdict");
            frepo::mark_seen(&mut tx, f.id, a.scan.id, &a.entry_points, false).await?;
            Applied::NotVerified(f.id)
        }
        VerdictEffect::Fixed
            if matches!(
                a.scan.kind,
                app_core::domain::ScanKind::Quick | app_core::domain::ScanKind::Targeted
            ) && !super::quick::covers(env, a.scan, a.existing.as_ref()).await? =>
        {
            let f = a.existing.as_ref().expect("fixed needs a finding");
            tracing::info!(scan_id = %a.scan.id, finding_id = %f.id, "quick or targeted scan kept an uncovered finding open");
            Applied::Kept(f.id)
        }
        VerdictEffect::Dismiss
            if matches!(
                a.scan.kind,
                app_core::domain::ScanKind::Quick | app_core::domain::ScanKind::Targeted
            ) && !super::quick::covers(env, a.scan, a.existing.as_ref()).await? =>
        {
            let f = a.existing.as_ref().expect("dismiss needs a finding");
            tracing::info!(scan_id = %a.scan.id, finding_id = %f.id, "quick or targeted scan kept an uncovered unverified finding open");
            Applied::Kept(f.id)
        }
        VerdictEffect::Dismiss => {
            // ADR 0043: the Critic refuted an analyser-only finding nobody decided on.
            let f = a.existing.as_ref().expect("dismiss needs a finding");
            let note = out
                .and_then(|o| o.note.clone())
                .map(|n| m.mask(&n).chars().take(1500).collect::<String>())
                .unwrap_or_default();
            let reason = format!(
                "Refuted by the Critic: the analyser report was not confirmed as a real flaw.{}",
                if note.is_empty() {
                    String::new()
                } else {
                    format!(" {note}")
                }
            );
            frepo::dismiss_unverified(&mut tx, f.id, a.scan.id, &reason).await?;
            audit::record(
                &mut *tx,
                &RequestContext::default(),
                &AuditEvent::new(Actor::system(), actions::FINDING_DISMISSED)
                    .target("finding", f.id)
                    .summary(json!({"project_id": f.project_id, "scan_id": a.scan.id})),
            )
            .await?;
            Applied::Dismissed(f.id)
        }
        VerdictEffect::Fixed => {
            let f = a.existing.as_ref().expect("fixed needs a finding");
            frepo::set_state(&mut tx, f.id, FindingState::Fixed, None, None, None, None).await?;
            audit::record(
                &mut *tx,
                &RequestContext::default(),
                &AuditEvent::new(Actor::system(), actions::FINDING_FIXED)
                    .target("finding", f.id)
                    .summary(json!({"project_id": f.project_id, "scan_id": a.scan.id})),
            )
            .await?;
            Applied::Fixed(f.id)
        }
        VerdictEffect::Set {
            outcome,
            needs_review_reason,
            level,
        } => {
            // A failed verification of an open finding (only `protected` gets here, ADR 0058) has
            // nothing to replace the stored facts, path, evidence and context with.
            let carried = a
                .existing
                .as_ref()
                .filter(|f| out.is_none() && f.state != FindingState::Fixed);
            let facts = match carried {
                Some(f) => serde_json::from_value(f.facts.clone()).ok(),
                None => out.and_then(|o| o.facts.clone()),
            }
            .unwrap_or_else(default_facts);
            let computed = severity::compute(&facts)?;
            let effective = severity::effective(computed, outcome, None)?;
            let (vector, score) = cvss::of_facts(&facts)?;
            let note = out
                .and_then(|o| o.note.clone().or(o.undecided_reason.clone()))
                .map(|n| m.mask(&n).chars().take(2000).collect::<String>());
            let update = VerdictUpdate {
                outcome,
                needs_review_reason,
                needs_review_note: if outcome == FindingOutcome::NeedsReview {
                    note
                } else {
                    None
                },
                level,
                severity: effective,
                computed_severity: computed,
                severity_rule_version: severity::SEVERITY_RULE_VERSION,
                facts: m.mask_json(&serde_json::to_value(&facts)?),
                cvss_vector: Some(vector),
                cvss_score: Some(score),
                exploit_path: out
                    .and_then(|o| o.exploit_path.as_ref())
                    .map(|p| serde_json::to_value(p).map(|v| m.mask_json(&v)))
                    .transpose()?
                    .or_else(|| carried.and_then(|f| f.exploit_path.clone())),
                code_context_fingerprint: carried
                    .map_or_else(|| ctx_now.clone(), |f| f.code_context_fingerprint.clone()),
                context_unit_refs: frozen.clone(),
                scan_id: a.scan.id,
                // A Critic verdict always sets the severity by the fixed rule (ADR 0029); it
                // replaces an unverified finding's tool estimate (ADR 0043).
                severity_source: SeveritySource::Rule,
                severity_estimate: None,
            };
            let (id, applied) = match &a.existing {
                None => {
                    let row = frepo::insert(
                        &mut tx,
                        &NewFinding {
                            project_id: a.scan.project_id,
                            fingerprint: fp.clone(),
                            agent_class: a.class,
                            cwe: app_core::findings::cwe::normalise(&a.claim.cwe)?,
                            cwe_class: a.key.cwe_class.clone(),
                            file_path: a.key.file_path.clone(),
                            submodule_path: a.submodule_path.clone(),
                            symbol: a
                                .dependency
                                .clone()
                                .or_else(|| a.enclosing.map(|u| u.qualified_name.clone())),
                            start_line: a.claim.location.start_line,
                            end_line: a.claim.location.end_line,
                            entry_points: a.entry_points.clone(),
                            title: m.mask(&a.claim.title).chars().take(300).collect(),
                            description: None,
                            verdict: update,
                        },
                    )
                    .await?;
                    audit::record(
                        &mut *tx,
                        &RequestContext::default(),
                        &AuditEvent::new(Actor::system(), actions::FINDING_CREATED)
                            .target("finding", row.id)
                            .summary(json!({
                                "project_id": row.project_id, "scan_id": a.scan.id,
                                "number": row.number, "severity": row.severity.as_str(),
                            })),
                    )
                    .await?;
                    (row.id, Applied::Created(row.id))
                }
                Some(f) if f.state == FindingState::Fixed => {
                    frepo::set_state(
                        &mut tx,
                        f.id,
                        FindingState::New,
                        None,
                        None,
                        Some(true),
                        None,
                    )
                    .await?;
                    frepo::apply_verdict(&mut tx, f.id, &update).await?;
                    audit::record(
                        &mut *tx,
                        &RequestContext::default(),
                        &AuditEvent::new(Actor::system(), actions::FINDING_REGRESSION)
                            .target("finding", f.id)
                            .summary(json!({"project_id": f.project_id, "scan_id": a.scan.id})),
                    )
                    .await?;
                    (f.id, Applied::Regression(f.id))
                }
                Some(f) => {
                    frepo::apply_verdict(&mut tx, f.id, &update).await?;
                    (f.id, Applied::Updated(f.id))
                }
            };
            frepo::mark_seen(&mut tx, id, a.scan.id, &a.entry_points, true).await?;
            if carried.is_none() {
                let rows = super::evidence::of_path(
                    a.root,
                    out.and_then(|o| o.exploit_path.as_ref()),
                    (
                        &a.claim.location.file_path,
                        a.claim.location.start_line,
                        a.claim.location.end_line,
                    ),
                    a.scan.commit_sha.as_deref(),
                    m,
                );
                frepo::replace_evidence(&mut tx, id, a.scan.id, &rows).await?;
            }
            if outcome == FindingOutcome::Protected
                && let Some(o) = out
            {
                let controls =
                    control_rows(pool, a.snapshot, a.scan.id, &o.controls, a.enclosing, m).await?;
                frepo::replace_controls(&mut tx, id, &controls).await?;
            }
            applied
        }
    };
    // Verdict cache (§ 14.3): decided verdicts only.
    // A kept finding's refutation is not cached: a later scan must judge it itself. A verdict a
    // backup model gave is not cached either (§ 34.7).
    if a.cache
        && let Some(o) = out
        && o.verdict != Verdict::Undecided
        && !matches!(applied, Applied::Kept(_))
    {
        let key = VerdictKey {
            project_id: a.scan.project_id,
            finding_fingerprint: fp,
            code_context_fingerprint: ctx_now,
            threat_model_hash: threat_model_hash(env, a.scan).await?,
            critic_prompt_major: critic_prompt_major(),
        };
        verdict_cache::put(
            &mut tx,
            &key,
            &CachedVerdict {
                verdict: m.mask_json(&serde_json::to_value(o)?),
                model_name: critic_model_name(&a.scan.config_snapshot),
                created_scan_id: a.scan.id,
            },
        )
        .await?;
    }
    let event = match &applied {
        Applied::Created(id) => Some((ev::FINDING_CREATED, *id)),
        Applied::Updated(id)
        | Applied::NotVerified(id)
        | Applied::Fixed(id)
        | Applied::Regression(id)
        | Applied::Dismissed(id) => Some((ev::FINDING_UPDATED, *id)),
        Applied::Rejected | Applied::Kept(_) => None,
    };
    if let Some((name, id)) = event {
        super::state::publish(&mut tx, name, a.scan.project_id, json!({"finding_id": id})).await;
    }
    tx.commit().await?;
    Ok(applied)
}

/// The Critic model(s) of the scan as recorded in `config_snapshot.models` (ensemble members
/// joined with `+`), stored with a cached verdict.
pub fn critic_model_name(config_snapshot: &Value) -> String {
    let snap = super::models::ModelSnapshot::of(config_snapshot);
    let names: Vec<String> = snap
        .groups
        .iter()
        .find(|g| g.group == api_types::llm::AgentGroup::Critic)
        .map(|g| {
            let list = if g.ensemble.is_empty() {
                &g.fallback
            } else {
                &g.ensemble
            };
            list.iter().map(|m| m.model_name.clone()).collect()
        })
        .unwrap_or_default();
    let joined: String = names.join("+").chars().take(200).collect();
    if joined.is_empty() {
        "unknown".into()
    } else {
        joined
    }
}

/// The cached verdict of a candidate, if the cache has its key (§ 14.3).
pub async fn cached(
    env: &ScanEnv,
    scan: &ScanRow,
    snapshot: Uuid,
    key: &ResolvedKey,
    enclosing: Option<&repo_index::CodeUnitRow>,
    path: &[CodeLocation],
) -> anyhow::Result<Option<CriticOutput>> {
    let frozen = frozen_refs(&env.pool, snapshot, enclosing, path).await?;
    let ctx = context_fp(&env.pool, snapshot, &frozen, Vec::new())
        .await?
        .unwrap_or_else(|| file_scope_fp(key));
    let vk = VerdictKey {
        project_id: scan.project_id,
        finding_fingerprint: key.fingerprint()?,
        code_context_fingerprint: ctx,
        threat_model_hash: threat_model_hash(env, scan).await?,
        critic_prompt_major: critic_prompt_major(),
    };
    Ok(verdict_cache::get(&env.pool, &vk)
        .await?
        .and_then(|c| serde_json::from_value(c.verdict).ok()))
}

/// SHA-256 of the empty string: the threat model hash of a scan without a threat model
/// (`verdict_cache.threat_model_hash` is always 64 hex characters).
pub const NO_THREAT_MODEL_HASH: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Hash of the threat model the scan uses ([`NO_THREAT_MODEL_HASH`] when none).
pub async fn threat_model_hash(env: &ScanEnv, scan: &ScanRow) -> anyhow::Result<String> {
    let Some(id) = scan.threat_model_version_id else {
        return Ok(NO_THREAT_MODEL_HASH.into());
    };
    Ok(app_core::repo::threat_models::get(&env.pool, id)
        .await?
        .map(|v| v.content_hash)
        .unwrap_or_else(|| NO_THREAT_MODEL_HASH.into()))
}

/// Recomputes a stored finding's context fingerprint in the current snapshot (rescan rules).
pub async fn recomputed_context(
    pool: &PgPool,
    snapshot: Uuid,
    f: &FindingRow,
) -> anyhow::Result<Option<String>> {
    let hashes: BTreeMap<String, String> =
        repo_index::body_hashes(pool, snapshot, &f.context_unit_refs).await?;
    if f.context_unit_refs.is_empty() {
        return Ok(None);
    }
    let input = ContextInput::over_frozen(
        &f.context_unit_refs,
        &hashes,
        Vec::new(),
        Vec::new(),
        indexer_major(),
    );
    Ok(Some(context_fingerprint(&input)?))
}

/// Stores `value` as JSON for task results.
pub fn applied_json(a: &Applied) -> Value {
    match a {
        Applied::Rejected => json!({"effect": "rejected"}),
        Applied::Created(id) => json!({"effect": "created", "finding_id": id}),
        Applied::Updated(id) => json!({"effect": "updated", "finding_id": id}),
        Applied::Fixed(id) => json!({"effect": "fixed", "finding_id": id}),
        Applied::Regression(id) => json!({"effect": "regression", "finding_id": id}),
        Applied::Kept(id) => json!({"effect": "kept", "reason": "not_covered", "finding_id": id}),
        Applied::NotVerified(id) => {
            json!({"effect": "kept", "reason": "verification_failed", "finding_id": id})
        }
        Applied::Dismissed(id) => json!({"effect": "dismissed", "finding_id": id}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_empty_threat_model_hash_is_sha256_of_nothing() {
        use sha2::Digest as _;
        assert_eq!(hex::encode(sha2::Sha256::digest(b"")), NO_THREAT_MODEL_HASH);
    }

    #[test]
    fn the_cached_verdict_names_the_critic_models() {
        let snap = json!({"models": {"groups": [{
            "group": "critic",
            "fallback": [{"id": Uuid::nil(), "connector_id": Uuid::nil(), "model_name": "a"}],
            "ensemble": [],
            "max_iterations": 5,
            "max_output_tokens": null
        }]}});
        assert_eq!(critic_model_name(&snap), "a");
        assert_eq!(critic_model_name(&json!({})), "unknown");
    }
}
