//! The preliminary threat model of a project (`docs/design/stage2.md` § 36.9.5, ADR 0050).
//!
//! - [`ensure`] runs at the end of `profile.build`: it builds the rule-made skeleton from the
//!   profile version and stores it as a draft (origin `profile`) when the project has no approved
//!   and no proposed threat model. No model, no cost.
//! - [`refinable`] and [`store_model_fill`] serve `profile.describe`: when the model layer runs,
//!   one cheap call may add and re-rank threats; the result replaces the draft with a new draft
//!   (`rules_and_model`). A failed call leaves the skeleton as it was.
//!
//! The draft is never approved here, is not used by Mapping and does not make a scan count as
//! threat-modelled; the targeted scan reads its `threats` only to order its questions.

use std::collections::BTreeSet;

use api_types::profile::{ArchitectureMap, ProfileStats, Technology};
use api_types::ws::stage2_events as ev;
use app_core::domain::PreliminaryFill;
use app_core::repo::profiles::ProfileRow;
use app_core::repo::threat_models::{self as tm, ThreatModelVersionRow};
use app_core::threat_prelim::{self, ModelThreat};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

async fn publish(pool: &PgPool, project_id: Uuid, version_id: Uuid) -> anyhow::Result<()> {
    let mut conn = pool.acquire().await?;
    app_core::events::publish(
        &mut conn,
        ev::THREAT_MODEL_UPDATED,
        Some(project_id),
        json!({ "version_id": version_id }),
    )
    .await?;
    Ok(())
}

/// Builds and stores the skeleton for `profile` unless the project already has an approved or
/// proposed version, a draft or rejected version for this profile version, or the stored profile
/// does not parse. Returns the new draft's id. A failure here never fails the profile job: the
/// caller logs it.
pub async fn ensure(pool: &PgPool, profile: &ProfileRow) -> anyhow::Result<Option<Uuid>> {
    if tm::has_preliminary_for(pool, profile.project_id, profile.id).await? {
        return Ok(None);
    }
    let technologies: Vec<Technology> = serde_json::from_value(profile.technologies.clone())?;
    let stats: ProfileStats = serde_json::from_value(profile.stats.clone())?;
    let map: ArchitectureMap = serde_json::from_value(profile.architecture_map.clone())?;
    let sk = threat_prelim::skeleton(&technologies, &stats, &map);
    let content = tm::validate_content(&sk.content)?;
    let hash = tm::content_hash(&content);
    let mut conn = pool.acquire().await?;
    let row = tm::insert_preliminary(
        &mut conn,
        profile.project_id,
        &content,
        &hash,
        &sk.threats,
        profile.id,
        PreliminaryFill::Rules,
        None,
    )
    .await?;
    drop(conn);
    match row {
        Some(r) => {
            publish(pool, profile.project_id, r.id).await?;
            Ok(Some(r.id))
        }
        None => Ok(None),
    }
}

/// The draft the model may refine: the project's current preliminary draft when it was built
/// from `profile_id` by rules only.
pub async fn refinable(
    pool: &PgPool,
    project_id: Uuid,
    profile_id: Uuid,
) -> anyhow::Result<Option<ThreatModelVersionRow>> {
    Ok(tm::preliminary(pool, project_id).await?.filter(|d| {
        d.profile_version_id == Some(profile_id)
            && d.preliminary_fill == Some(PreliminaryFill::Rules)
    }))
}

/// Replaces `draft` with a new draft that carries the model's additions and ranking. `None`
/// when the draft is no longer current (an approval, a proposal or a newer profile came first).
pub async fn store_model_fill(
    pool: &PgPool,
    draft: &ThreatModelVersionRow,
    model: &[ModelThreat],
    known_tech: &BTreeSet<String>,
) -> anyhow::Result<Option<Uuid>> {
    let Some(profile_id) = draft.profile_version_id else {
        return Ok(None);
    };
    let merged = threat_prelim::merge_model_threats(&draft.threat_list(), model, known_tech);
    let mut conn = pool.acquire().await?;
    let row = tm::insert_preliminary(
        &mut conn,
        draft.project_id,
        &draft.content,
        &draft.content_hash,
        &merged,
        profile_id,
        PreliminaryFill::RulesAndModel,
        Some(draft.id),
    )
    .await?;
    drop(conn);
    match row {
        Some(r) => {
            publish(pool, draft.project_id, r.id).await?;
            Ok(Some(r.id))
        }
        None => Ok(None),
    }
}
