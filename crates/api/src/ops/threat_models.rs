//! Threat model: versions, diffs, approval, admin edits, change requests from findings and the
//! verdict cache (docs/design/stage2.md § 3.7, § 14.3, § 16, § 21.1).
//!
//! Members read; resolvers propose typed changes from findings; only project admins approve,
//! reject or edit (the repository can never change the threat model by itself, D2). Every
//! version id named in a call must belong to the project named in it (`not_found` otherwise, WP1
//! gate). Content written here is validated against `threat_model.v1` (§ 16.1) before it is
//! stored. Guard order: session -> role -> project access -> step-up -> validation -> write.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use api_types::UserRef;
use api_types::audit::actions;
use api_types::members::ProjectIdParams;
use api_types::threat_models::{
    ApproveThreatModelParams, ChangeRequestListQuery, ChangeRequestStatus,
    CreateChangeRequestParams, DecideChangeRequestParams, EditThreatModelParams,
    RejectThreatModelParams, ThreatModelChangeRequest, ThreatModelContent, ThreatModelDiff,
    ThreatModelDiffParams, ThreatModelGetParams, ThreatModelOrigin, ThreatModelVersion,
    ThreatModelVersionSummary, TmChangeKind, TmItemChange, TmPatchKind, TmPatchOp, TmSection,
    VerdictCacheInvalidated,
};
use api_types::ws::stage2_events as ev;
use app_core::audit::{self, AuditEvent};
use app_core::repo::threat_models::{self as tm, ChangeRequestRow, ThreatModelVersionRow};
use app_core::repo::{self, ProjectOf, verdict_cache};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::{Value, json};
use uuid::Uuid;

use super::common::{user_ref, user_refs};
use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::AppState;

/// Most patch operations per change request.
const MAX_PATCH_OPS: usize = 50;
/// Sections a change request may touch (§ 16.3).
const PATCHABLE: [TmSection; 5] = [
    TmSection::NotAVulnerability,
    TmSection::SecurityControls,
    TmSection::Assets,
    TmSection::AttackerProfiles,
    TmSection::Assumptions,
];

/// Section key in the content JSON.
fn key(s: TmSection) -> &'static str {
    s.as_str()
}

use app_core::repo::threat_models::{texts_ok, validate_content};

/// Collapses white space in every string (the diff ignores white space, § 16.2).
fn ws_normalised(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(s.split_whitespace().collect::<Vec<_>>().join(" ")),
        Value::Array(a) => Value::Array(a.iter().map(ws_normalised).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), ws_normalised(x)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Items of a section as `id -> item` (`application` is one item named `application`).
fn section_items(content: &Value, s: TmSection) -> BTreeMap<String, Value> {
    if s == TmSection::Application {
        return [("application".to_owned(), content["application"].clone())].into();
    }
    content[key(s)]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|it| Some((it["id"].as_str()?.to_owned(), it.clone())))
        .collect()
}

/// The structural diff of § 16.2: per section and item id, white space ignored.
pub(crate) fn diff_content(before: &Value, after: &Value) -> Vec<TmItemChange> {
    let mut out = Vec::new();
    for s in TmSection::ALL {
        let b = section_items(before, *s);
        let a = section_items(after, *s);
        let ids: BTreeSet<&String> = b.keys().chain(a.keys()).collect();
        for id in ids {
            let change = match (b.get(id), a.get(id)) {
                (None, Some(_)) => TmChangeKind::Added,
                (Some(_), None) => TmChangeKind::Removed,
                (Some(x), Some(y)) if ws_normalised(x) != ws_normalised(y) => TmChangeKind::Changed,
                _ => continue,
            };
            out.push(TmItemChange {
                section: *s,
                item_id: id.clone(),
                change,
                before: b.get(id).cloned(),
                after: a.get(id).cloned(),
            });
        }
    }
    out
}

/// Validates the shape of a change request's operations (§ 16.3).
fn validate_patch(patch: &[TmPatchOp]) -> AppResult<()> {
    if patch.is_empty() || patch.len() > MAX_PATCH_OPS {
        return Err(AppError::invalid_field("patch", "length"));
    }
    for op in patch {
        if !PATCHABLE.contains(&op.section) {
            return Err(AppError::invalid_field("patch", "section_not_allowed"));
        }
        let ok = match op.op {
            TmPatchKind::Add => op.item.is_some(),
            TmPatchKind::Update => op.item_id.is_some() && op.item.is_some(),
            TmPatchKind::Remove => op.item_id.is_some() && op.item.is_none(),
        };
        if !ok
            || op
                .item
                .as_ref()
                .is_some_and(|i| !i.is_object() || !texts_ok(i))
        {
            return Err(AppError::invalid_field("patch", "invalid_format"));
        }
    }
    Ok(())
}

/// Applies a change request's operations to `base`; `conflict` when an operation no longer
/// fits (an added id exists, an updated or removed id is gone) and `validation_failed` when the
/// result is not valid `threat_model.v1`.
pub(crate) fn apply_patch(
    base: &Value,
    patch: &[TmPatchOp],
) -> AppResult<(ThreatModelContent, Value)> {
    let mut v = base.clone();
    for op in patch {
        let list = v[key(op.section)]
            .as_array_mut()
            .ok_or_else(|| AppError::Internal("threat model section is not a list".into()))?;
        let pos = |list: &Vec<Value>, id: &str| list.iter().position(|it| it["id"] == id);
        match op.op {
            TmPatchKind::Add => {
                let item = op.item.clone().unwrap_or_default();
                let id = item["id"].as_str().unwrap_or_default().to_owned();
                if pos(list, &id).is_some() {
                    return Err(AppError::conflict(format!(
                        "item {id} already exists in {}",
                        key(op.section)
                    )));
                }
                list.push(item);
            }
            TmPatchKind::Update => {
                let id = op.item_id.clone().unwrap_or_default();
                let mut item = op.item.clone().unwrap_or_default();
                item["id"] = Value::String(id.clone());
                let i = pos(list, &id).ok_or_else(|| {
                    AppError::conflict(format!("item {id} no longer exists in {}", key(op.section)))
                })?;
                list[i] = item;
            }
            TmPatchKind::Remove => {
                let id = op.item_id.clone().unwrap_or_default();
                let i = pos(list, &id).ok_or_else(|| {
                    AppError::conflict(format!("item {id} no longer exists in {}", key(op.section)))
                })?;
                list.remove(i);
            }
        }
    }
    let typed: ThreatModelContent = serde_json::from_value(v)
        .map_err(|_| AppError::invalid_field("patch", "invalid_format"))?;
    let canonical = validate_content(&typed)?;
    Ok((typed, canonical))
}

fn parse_content(v: &Value) -> AppResult<ThreatModelContent> {
    serde_json::from_value(v.clone())
        .map_err(|_| AppError::Internal("stored threat model does not match its schema".into()))
}

fn version_dto(
    r: &ThreatModelVersionRow,
    users: &HashMap<Uuid, UserRef>,
) -> AppResult<ThreatModelVersion> {
    Ok(ThreatModelVersion {
        id: r.id,
        project_id: r.project_id,
        version_no: r.version_no,
        status: r.status,
        origin: r.origin,
        content: parse_content(&r.content)?,
        content_hash: r.content_hash.clone(),
        base_version_id: r.base_version_id,
        generated_by_scan_id: r.generated_by_scan_id,
        decided_by: user_ref(users, r.decided_by),
        decided_at: r.decided_at,
        decision_note: r.decision_note.clone(),
        threats: r.threat_list(),
        profile_version_id: r.profile_version_id,
        preliminary_fill: r.preliminary_fill,
        created_at: r.created_at,
    })
}

async fn version_view(
    state: &AppState,
    r: &ThreatModelVersionRow,
) -> AppResult<ThreatModelVersion> {
    let users = user_refs(&state.pool, [r.decided_by]).await?;
    version_dto(r, &users)
}

fn request_dto(
    r: &ChangeRequestRow,
    users: &HashMap<Uuid, UserRef>,
) -> AppResult<ThreatModelChangeRequest> {
    Ok(ThreatModelChangeRequest {
        id: r.id,
        project_id: r.project_id,
        finding_id: r.finding_id,
        base_version_id: r.base_version_id,
        patch: serde_json::from_value(r.patch.clone()).map_err(|_| {
            AppError::Internal("stored change request does not match its schema".into())
        })?,
        reason: r.reason.clone(),
        requested_by: user_ref(users, r.requested_by),
        status: r.status,
        decided_by: user_ref(users, r.decided_by),
        decided_at: r.decided_at,
        decision_note: r.decision_note.clone(),
        result_version_id: r.result_version_id,
        created_at: r.created_at,
    })
}

async fn request_view(
    state: &AppState,
    r: &ChangeRequestRow,
) -> AppResult<ThreatModelChangeRequest> {
    let users = user_refs(&state.pool, [r.requested_by, r.decided_by]).await?;
    request_dto(r, &users)
}

/// A version of `project_id`; `not_found` for an unknown id or a version of another project.
async fn version_of(
    state: &AppState,
    project_id: Uuid,
    id: Uuid,
) -> AppResult<ThreatModelVersionRow> {
    tm::get(&state.pool, id)
        .await?
        .filter(|v| v.project_id == project_id)
        .ok_or_else(AppError::not_found)
}

fn note(field: &str, n: Option<&str>) -> AppResult<Option<String>> {
    let Some(n) = n.map(str::trim).filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    if n.chars().count() > 4000 || n.contains('\0') {
        return Err(AppError::invalid_field(field, "length"));
    }
    Ok(Some(n.to_owned()))
}

/// `threat_models.get` — member. The approved version by default (else the pending proposal,
/// else the preliminary draft from the profile, § 36.5); `version_id` must belong to the
/// project.
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ThreatModelGetParams,
) -> AppResult<ThreatModelVersion> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let row = match p.version_id {
        Some(id) => version_of(state, project_id, id).await?,
        None => match tm::approved(&state.pool, project_id).await? {
            Some(v) => v,
            None => match tm::proposed(&state.pool, project_id).await? {
                Some(v) => v,
                None => tm::preliminary(&state.pool, project_id)
                    .await?
                    .ok_or_else(AppError::not_found)?,
            },
        },
    };
    version_view(state, &row).await
}

/// `threat_models.versions` — member. Newest first.
pub async fn versions(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ProjectIdParams,
) -> AppResult<Vec<ThreatModelVersionSummary>> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let rows = tm::versions(&state.pool, project_id).await?;
    let users = user_refs(&state.pool, rows.iter().map(|r| r.decided_by)).await?;
    Ok(rows
        .iter()
        .map(|r| ThreatModelVersionSummary {
            id: r.id,
            version_no: r.version_no,
            status: r.status,
            origin: r.origin,
            generated_by_scan_id: r.generated_by_scan_id,
            decided_by: user_ref(&users, r.decided_by),
            decided_at: r.decided_at,
            created_at: r.created_at,
        })
        .collect())
}

/// `threat_models.diff` — member. Both versions must belong to the project.
pub async fn diff(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ThreatModelDiffParams,
) -> AppResult<ThreatModelDiff> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let from = version_of(state, project_id, p.from).await?;
    let to = version_of(state, project_id, p.to).await?;
    Ok(ThreatModelDiff {
        from: from.id,
        to: to.id,
        changes: diff_content(&from.content, &to.content),
    })
}

/// `threat_models.approve` — project-admin. May carry edited content (validated); the previous
/// approved version becomes superseded.
pub async fn approve(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ApproveThreatModelParams,
) -> AppResult<ThreatModelVersion> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::ThreatModelVersion, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    let note = note("note", p.note.as_deref())?;
    let edited = p.content.as_ref().map(validate_content).transpose()?;
    let hash = edited.as_ref().map(tm::content_hash);
    let mut tx = state.pool.begin().await?;
    let row = tm::approve(
        &mut tx,
        p.id,
        edited.as_ref().zip(hash.as_deref()),
        who.user.id,
        note.as_deref(),
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::THREAT_MODEL_APPROVE)
            .target("threat_model_version", row.id)
            .summary(json!({
                "project_id": project_id,
                "proposal_id": p.id,
                "version_no": row.version_no,
                "edited": edited.is_some(),
                "content_hash": row.content_hash,
            })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::THREAT_MODEL_UPDATED,
            Some(project_id),
            json!({ "version_id": row.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    version_view(state, &row).await
}

/// `threat_models.reject` — project-admin. The note is required.
pub async fn reject(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: RejectThreatModelParams,
) -> AppResult<ThreatModelVersion> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::ThreatModelVersion, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    let note =
        note("note", Some(&p.note))?.ok_or_else(|| AppError::invalid_field("note", "required"))?;
    let mut tx = state.pool.begin().await?;
    let row = tm::reject(&mut tx, p.id, who.user.id, &note).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::THREAT_MODEL_REJECT)
            .target("threat_model_version", row.id)
            .summary(json!({ "project_id": project_id, "version_no": row.version_no })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::THREAT_MODEL_UPDATED,
            Some(project_id),
            json!({ "version_id": row.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    version_view(state, &row).await
}

/// `threat_models.edit` — project-admin. A new approved version (`origin = admin_edit`);
/// `base_version_id`, when sent, must be the current approved version of the project
/// (`conflict` after a concurrent change, `not_found` for a version of another project).
pub async fn edit(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: EditThreatModelParams,
) -> AppResult<ThreatModelVersion> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    let note = note("note", p.note.as_deref())?;
    if let Some(base) = p.base_version_id {
        version_of(state, project_id, base).await?;
        let current = tm::approved(&state.pool, project_id).await?.map(|v| v.id);
        if current != Some(base) {
            return Err(AppError::conflict(
                "the approved threat model changed meanwhile; reload and edit again",
            ));
        }
    }
    let content = validate_content(&p.content)?;
    let hash = tm::content_hash(&content);
    let mut tx = state.pool.begin().await?;
    let row = tm::insert_approved(
        &mut tx,
        project_id,
        ThreatModelOrigin::AdminEdit,
        &content,
        &hash,
        who.user.id,
        note.as_deref(),
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::THREAT_MODEL_EDIT)
            .target("threat_model_version", row.id)
            .summary(json!({
                "project_id": project_id,
                "version_no": row.version_no,
                "base_version_id": row.base_version_id,
                "content_hash": row.content_hash,
            })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::THREAT_MODEL_UPDATED,
            Some(project_id),
            json!({ "version_id": row.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    version_view(state, &row).await
}

/// `threat_models.change_requests.list` — member.
pub async fn change_requests_list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ChangeRequestListQuery,
) -> AppResult<Vec<ThreatModelChangeRequest>> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let rows = tm::change_requests(&state.pool, project_id, p.status).await?;
    let users = user_refs(
        &state.pool,
        rows.iter().flat_map(|r| [r.requested_by, r.decided_by]),
    )
    .await?;
    rows.iter().map(|r| request_dto(r, &users)).collect()
}

/// `threat_models.change_requests.create` — resolver. Typed operations on the approved version
/// (checked to apply cleanly now), optionally linked to a finding of the same project.
pub async fn change_requests_create(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: CreateChangeRequestParams,
) -> AppResult<ThreatModelChangeRequest> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    validate_patch(&p.patch)?;
    let base = tm::approved(&state.pool, project_id)
        .await?
        .ok_or_else(|| AppError::conflict("the project has no approved threat model yet"))?;
    apply_patch(&base.content, &p.patch)?;
    let patch = serde_json::to_value(&p.patch)
        .map_err(|_| AppError::invalid_field("patch", "invalid_format"))?;
    let mut tx = state.pool.begin().await?;
    let row = tm::create_change_request(
        &mut tx,
        project_id,
        p.finding_id,
        base.id,
        &patch,
        p.reason.trim(),
        who.user.id,
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::THREAT_MODEL_CHANGE_REQUEST_CREATE)
            .target("threat_model_change_request", row.id)
            .summary(json!({
                "project_id": project_id,
                "finding_id": row.finding_id,
                "base_version_id": row.base_version_id,
                "operations": p.patch.iter().map(|o| json!({"op": o.op, "section": o.section})).collect::<Vec<_>>(),
            })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::THREAT_MODEL_CHANGE_REQUEST_UPDATED,
            Some(project_id),
            json!({ "change_request_id": row.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    request_view(state, &row).await
}

/// `threat_models.change_requests.decide` — project-admin. Approving applies the operations to
/// the approved version and stores the result as a new approved version
/// (`origin = change_request`); a request whose base is no longer approved (`stale`) can only be
/// rejected (the admin edits the model directly instead, § 16.3).
pub async fn change_requests_decide(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: DecideChangeRequestParams,
) -> AppResult<ThreatModelChangeRequest> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::ChangeRequest, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    let note = note("note", p.note.as_deref())?;
    let cr = tm::change_requests(&state.pool, project_id, None)
        .await?
        .into_iter()
        .find(|r| r.id == p.id)
        .ok_or_else(AppError::not_found)?;
    let mut tx = state.pool.begin().await?;
    let mut pending = Vec::new();
    let row = if p.approve {
        if cr.status != ChangeRequestStatus::Pending {
            return Err(AppError::conflict(
                "only a pending request based on the approved version can be approved",
            ));
        }
        let base = version_of(state, project_id, cr.base_version_id).await?;
        let ops: Vec<TmPatchOp> = serde_json::from_value(cr.patch.clone()).map_err(|_| {
            AppError::Internal("stored change request does not match its schema".into())
        })?;
        let (_, content) = apply_patch(&base.content, &ops)?;
        let hash = tm::content_hash(&content);
        let version = tm::insert_approved(
            &mut tx,
            project_id,
            ThreatModelOrigin::ChangeRequest,
            &content,
            &hash,
            who.user.id,
            note.as_deref(),
        )
        .await?;
        pending.push(
            state
                .notify(
                    &mut tx,
                    ev::THREAT_MODEL_UPDATED,
                    Some(project_id),
                    json!({ "version_id": version.id }),
                )
                .await?,
        );
        tm::decide_change_request(
            &mut tx,
            p.id,
            ChangeRequestStatus::Approved,
            Some(version.id),
            who.user.id,
            note.as_deref(),
        )
        .await?
    } else {
        tm::decide_change_request(
            &mut tx,
            p.id,
            ChangeRequestStatus::Rejected,
            None,
            who.user.id,
            note.as_deref(),
        )
        .await?
    };
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::THREAT_MODEL_CHANGE_REQUEST_DECIDE)
            .target("threat_model_change_request", row.id)
            .summary(json!({
                "project_id": project_id,
                "decision": row.status,
                "result_version_id": row.result_version_id,
            })),
    )
    .await?;
    pending.push(
        state
            .notify(
                &mut tx,
                ev::THREAT_MODEL_CHANGE_REQUEST_UPDATED,
                Some(project_id),
                json!({ "change_request_id": row.id }),
            )
            .await?,
    );
    tx.commit().await?;
    state.emit(pending);
    request_view(state, &row).await
}

/// `verdict_cache.invalidate` — project-admin+reauth.
pub async fn verdict_cache_invalidate(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ProjectIdParams,
) -> AppResult<VerdictCacheInvalidated> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    who.require_recent_auth(state).await?;
    let mut tx = state.pool.begin().await?;
    let deleted = verdict_cache::invalidate_project(&mut tx, project_id).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::VERDICT_CACHE_INVALIDATE)
            .target("project", project_id)
            .summary(json!({ "deleted": deleted })),
    )
    .await?;
    tx.commit().await?;
    Ok(VerdictCacheInvalidated {
        deleted: i64::try_from(deleted).unwrap_or(i64::MAX),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content() -> Value {
        json!({
            "application": {"type": "web api", "purpose": "orders"},
            "assets": [{"id": "asset-1", "name": "orders", "data_classes": ["pii"], "sensitivity": "sensitive"}],
            "trust_boundaries": [],
            "entry_surfaces": [],
            "roles": [],
            "attacker_profiles": [],
            "security_controls": [],
            "not_a_vulnerability": [],
            "assumptions": [{"id": "a-1", "statement": "TLS terminates at the proxy"}]
        })
    }

    #[test]
    fn diff_is_per_item_and_ignores_white_space() {
        let a = content();
        let mut b = content();
        b["assumptions"][0]["statement"] = json!("TLS  terminates\nat the proxy");
        assert!(diff_content(&a, &b).is_empty());
        b["assumptions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "a-2", "statement": "x"}));
        b["assets"][0]["sensitivity"] = json!("highly_sensitive");
        let d = diff_content(&a, &b);
        assert_eq!(d.len(), 2);
        assert_eq!(
            (d[0].section, d[0].change),
            (TmSection::Assets, TmChangeKind::Changed)
        );
        assert_eq!(
            (d[1].section, d[1].change),
            (TmSection::Assumptions, TmChangeKind::Added)
        );
    }

    #[test]
    fn patches_apply_only_to_allowed_sections_and_existing_ids() {
        let base = content();
        let add = TmPatchOp {
            op: TmPatchKind::Add,
            section: TmSection::NotAVulnerability,
            item_id: None,
            item: Some(
                json!({"id": "nav-1", "statement": "health endpoint is public", "scope": "/health"}),
            ),
        };
        validate_patch(std::slice::from_ref(&add)).unwrap();
        let (_, out) = apply_patch(&base, std::slice::from_ref(&add)).unwrap();
        assert_eq!(out["not_a_vulnerability"][0]["id"], "nav-1");
        assert_eq!(
            apply_patch(&out, std::slice::from_ref(&add))
                .unwrap_err()
                .code(),
            api_types::ErrorCode::Conflict
        );
        let roles = TmPatchOp {
            op: TmPatchKind::Remove,
            section: TmSection::Roles,
            item_id: Some("r".into()),
            item: None,
        };
        assert!(validate_patch(&[roles]).is_err());
        let gone = TmPatchOp {
            op: TmPatchKind::Remove,
            section: TmSection::Assumptions,
            item_id: Some("nope".into()),
            item: None,
        };
        assert!(apply_patch(&base, &[gone]).is_err());
        let bad = TmPatchOp {
            op: TmPatchKind::Update,
            section: TmSection::Assets,
            item_id: Some("asset-1".into()),
            item: Some(json!({"name": "orders"})),
        };
        assert!(
            apply_patch(&base, &[bad]).is_err(),
            "result must match the schema"
        );
    }

    #[test]
    fn content_ids_are_unique_and_well_formed() {
        let mut c: ThreatModelContent = serde_json::from_value(content()).unwrap();
        validate_content(&c).unwrap();
        c.assumptions.push(c.assumptions[0].clone());
        assert!(validate_content(&c).is_err());
        c.assumptions.pop();
        c.assumptions[0].id = "has space".into();
        assert!(validate_content(&c).is_err());
    }
}
