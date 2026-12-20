//! `threat_model_versions` and `threat_model_change_requests` (WP7; `docs/design/stage2.md`
//! § 3.7, § 16). D2 is also enforced by a trigger: the worker may only insert proposals and
//! supersede them.

use std::collections::HashSet;

use api_types::threat_models::{ThreatModelContent, TmSection};
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::findings::{advisory_lock, in_tx};
use crate::domain::{ChangeRequestStatus, ThreatModelOrigin, ThreatModelStatus};
use crate::error::{self, AppError, AppResult};
use crate::findings::canonical::json_hash;

#[derive(Debug, Clone, PartialEq)]
pub struct ThreatModelVersionRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub version_no: i32,
    pub status: ThreatModelStatus,
    pub origin: ThreatModelOrigin,
    /// `threat_model.v1` JSON (validated before writing).
    pub content: Value,
    pub content_hash: String,
    pub base_version_id: Option<Uuid>,
    pub diff: Option<Value>,
    pub generated_by_scan_id: Option<Uuid>,
    pub decided_by: Option<Uuid>,
    pub decided_at: Option<OffsetDateTime>,
    pub decision_note: Option<String>,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChangeRequestRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub finding_id: Option<Uuid>,
    pub base_version_id: Uuid,
    pub patch: Value,
    pub reason: String,
    pub requested_by: Option<Uuid>,
    pub status: ChangeRequestStatus,
    pub decided_by: Option<Uuid>,
    pub decided_at: Option<OffsetDateTime>,
    pub decision_note: Option<String>,
    pub result_version_id: Option<Uuid>,
    pub created_at: OffsetDateTime,
}

macro_rules! version_cols {
    () => {
        "id, project_id, version_no, status, origin, content, content_hash, base_version_id, \
         diff, generated_by_scan_id, decided_by, decided_at, decision_note, created_at"
    };
}

macro_rules! request_cols {
    () => {
        "id, project_id, finding_id, base_version_id, patch, reason, requested_by, status, \
         decided_by, decided_at, decision_note, result_version_id, created_at"
    };
}

#[derive(FromRow)]
struct VersionDb {
    id: Uuid,
    project_id: Uuid,
    version_no: i32,
    status: String,
    origin: String,
    content: Value,
    content_hash: String,
    base_version_id: Option<Uuid>,
    diff: Option<Value>,
    generated_by_scan_id: Option<Uuid>,
    decided_by: Option<Uuid>,
    decided_at: Option<OffsetDateTime>,
    decision_note: Option<String>,
    created_at: OffsetDateTime,
}

fn unknown(what: &str, v: &str) -> AppError {
    AppError::Internal(format!("unknown {what} {v:?} in database"))
}

impl VersionDb {
    fn into_row(self) -> AppResult<ThreatModelVersionRow> {
        Ok(ThreatModelVersionRow {
            id: self.id,
            project_id: self.project_id,
            version_no: self.version_no,
            status: ThreatModelStatus::parse(&self.status)
                .ok_or_else(|| unknown("threat model status", &self.status))?,
            origin: ThreatModelOrigin::parse(&self.origin)
                .ok_or_else(|| unknown("threat model origin", &self.origin))?,
            content: self.content,
            content_hash: self.content_hash,
            base_version_id: self.base_version_id,
            diff: self.diff,
            generated_by_scan_id: self.generated_by_scan_id,
            decided_by: self.decided_by,
            decided_at: self.decided_at,
            decision_note: self.decision_note,
            created_at: self.created_at,
        })
    }
}

#[derive(FromRow)]
struct RequestDb {
    id: Uuid,
    project_id: Uuid,
    finding_id: Option<Uuid>,
    base_version_id: Uuid,
    patch: Value,
    reason: String,
    requested_by: Option<Uuid>,
    status: String,
    decided_by: Option<Uuid>,
    decided_at: Option<OffsetDateTime>,
    decision_note: Option<String>,
    result_version_id: Option<Uuid>,
    created_at: OffsetDateTime,
}

impl RequestDb {
    fn into_row(self) -> AppResult<ChangeRequestRow> {
        Ok(ChangeRequestRow {
            id: self.id,
            project_id: self.project_id,
            finding_id: self.finding_id,
            base_version_id: self.base_version_id,
            patch: self.patch,
            reason: self.reason,
            requested_by: self.requested_by,
            status: ChangeRequestStatus::parse(&self.status)
                .ok_or_else(|| unknown("change request status", &self.status))?,
            decided_by: self.decided_by,
            decided_at: self.decided_at,
            decision_note: self.decision_note,
            result_version_id: self.result_version_id,
            created_at: self.created_at,
        })
    }
}

/// Most items per list section.
pub const MAX_ITEMS: usize = 200;
/// Longest text field of an item.
pub const MAX_TEXT: usize = 2000;
/// An item id: 1-64 of `[A-Za-z0-9._-]`.
pub fn item_id_ok(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Every string in `v` is at most [`MAX_TEXT`] characters without control characters other
/// than line breaks and tabs.
pub fn texts_ok(v: &Value) -> bool {
    match v {
        Value::String(s) => {
            s.chars().count() <= MAX_TEXT
                && !s
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        }
        Value::Array(a) => a.len() <= MAX_ITEMS && a.iter().all(texts_ok),
        Value::Object(o) => o.values().all(texts_ok),
        _ => true,
    }
}

/// Validates content against `threat_model.v1` (§ 16.1; API edits and approvals, and the
/// worker's Mapping drafts): the typed schema, unique item ids per
/// section, item counts and text sizes. Returns the canonical JSON.
pub fn validate_content(content: &ThreatModelContent) -> AppResult<Value> {
    let v = serde_json::to_value(content)
        .map_err(|_| AppError::invalid_field("content", "invalid_format"))?;
    if !texts_ok(&v) {
        return Err(AppError::invalid_field("content", "too_long"));
    }
    for s in TmSection::ALL {
        if *s == TmSection::Application {
            continue;
        }
        let items = v[s.as_str()]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        if items.len() > MAX_ITEMS {
            return Err(AppError::invalid_field(s.as_str(), "too_many"));
        }
        let mut seen = HashSet::new();
        for it in items {
            let id = it["id"].as_str().unwrap_or_default();
            if !item_id_ok(id) {
                return Err(AppError::invalid_field(s.as_str(), "invalid_id"));
            }
            if !seen.insert(id.to_owned()) {
                return Err(AppError::invalid_field(s.as_str(), "duplicate_id"));
            }
        }
    }
    Ok(v)
}

/// The content hash of a threat model version: SHA-256 over the canonical JSON (keys sorted,
/// no whitespace), 64 hex characters. It is the `threat_model_hash` of the verdict cache key
/// (§ 14.3), so key order or formatting never invalidates verdicts.
pub fn content_hash(content: &Value) -> String {
    json_hash(content)
}

fn check_hash(content: &Value, hash: &str) -> AppResult<()> {
    if content_hash(content) != hash {
        return Err(AppError::Internal(
            "threat model content_hash does not match its content".into(),
        ));
    }
    Ok(())
}

fn check_note(note: Option<&str>) -> AppResult<()> {
    if note.is_some_and(|n| n.chars().count() > 4000) {
        return Err(AppError::invalid_field("note", "length"));
    }
    Ok(())
}

async fn next_version_no(conn: &mut PgConnection, project_id: Uuid) -> AppResult<i32> {
    advisory_lock(conn, "threat_model", project_id).await?;
    Ok(sqlx::query_scalar(
        "SELECT coalesce(max(version_no), 0) + 1 FROM threat_model_versions WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_one(conn)
    .await?)
}

/// Moves the approved version (if any) to `superseded` and its pending change requests to
/// `stale`; returns its id.
async fn supersede_approved(conn: &mut PgConnection, project_id: Uuid) -> AppResult<Option<Uuid>> {
    let prev: Option<Uuid> = sqlx::query_scalar(
        "UPDATE threat_model_versions SET status = 'superseded'
         WHERE project_id = $1 AND status = 'approved' RETURNING id",
    )
    .bind(project_id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(prev) = prev {
        sqlx::query(
            "UPDATE threat_model_change_requests SET status = 'stale'
             WHERE base_version_id = $1 AND status = 'pending'",
        )
        .bind(prev)
        .execute(conn)
        .await?;
    }
    Ok(prev)
}

async fn lock_version(conn: &mut PgConnection, id: Uuid) -> AppResult<ThreatModelVersionRow> {
    sqlx::query_as::<_, VersionDb>(concat!(
        "SELECT ",
        version_cols!(),
        " FROM threat_model_versions WHERE id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(AppError::not_found)?
    .into_row()
}

/// The project's approved version, if any.
pub async fn approved(pool: &PgPool, project_id: Uuid) -> AppResult<Option<ThreatModelVersionRow>> {
    sqlx::query_as::<_, VersionDb>(concat!(
        "SELECT ",
        version_cols!(),
        " FROM threat_model_versions WHERE project_id = $1 AND status = 'approved'"
    ))
    .bind(project_id)
    .fetch_optional(pool)
    .await?
    .map(VersionDb::into_row)
    .transpose()
}

/// The project's pending proposal, if any.
pub async fn proposed(pool: &PgPool, project_id: Uuid) -> AppResult<Option<ThreatModelVersionRow>> {
    sqlx::query_as::<_, VersionDb>(concat!(
        "SELECT ",
        version_cols!(),
        " FROM threat_model_versions WHERE project_id = $1 AND status = 'proposed'"
    ))
    .bind(project_id)
    .fetch_optional(pool)
    .await?
    .map(VersionDb::into_row)
    .transpose()
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Option<ThreatModelVersionRow>> {
    sqlx::query_as::<_, VersionDb>(concat!(
        "SELECT ",
        version_cols!(),
        " FROM threat_model_versions WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .map(VersionDb::into_row)
    .transpose()
}

/// Newest first.
pub async fn versions(pool: &PgPool, project_id: Uuid) -> AppResult<Vec<ThreatModelVersionRow>> {
    sqlx::query_as::<_, VersionDb>(concat!(
        "SELECT ",
        version_cols!(),
        " FROM threat_model_versions WHERE project_id = $1 ORDER BY version_no DESC"
    ))
    .bind(project_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(VersionDb::into_row)
    .collect()
}

/// Worker: stores a Mapping proposal (supersedes an older proposal in the same transaction).
/// Allowed for `scanner_worker` by the D2 trigger: only `proposed` / `mapping` rows without
/// decision fields, and `proposed -> superseded`. `content_hash` must be [`content_hash`] of
/// `content`; the caller validated `content` against `threat_model.v1` and decided that the diff
/// is not empty (§ 16.2).
pub async fn insert_proposal(
    conn: &mut PgConnection,
    project_id: Uuid,
    content: &Value,
    content_hash: &str,
    base_version_id: Option<Uuid>,
    diff: Option<&Value>,
    scan_id: Uuid,
) -> AppResult<ThreatModelVersionRow> {
    check_hash(content, content_hash)?;
    in_tx(conn, async |tx| {
        let version_no = next_version_no(tx, project_id).await?;
        sqlx::query(
            "UPDATE threat_model_versions SET status = 'superseded'
         WHERE project_id = $1 AND status = 'proposed'",
        )
        .bind(project_id)
        .execute(&mut *tx)
        .await?;
        let row = sqlx::query_as::<_, VersionDb>(concat!(
            "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, \
           content_hash, base_version_id, diff, generated_by_scan_id) \
         VALUES ($1, $2, 'proposed', 'mapping', $3, $4, $5, $6, $7) RETURNING ",
            version_cols!()
        ))
        .bind(project_id)
        .bind(version_no)
        .bind(content)
        .bind(content_hash)
        .bind(base_version_id)
        .bind(diff)
        .bind(scan_id)
        .fetch_one(&mut *tx)
        .await?
        .into_row()?;
        Ok(row)
    })
    .await
}

/// API: approves a proposal, optionally with edited content (then a new version is written);
/// the previous approved version becomes `superseded`, pending change requests on it `stale`.
///
/// Without edits the proposal itself becomes `approved`. With edits the proposal becomes
/// `superseded` (decided by the same admin) and a new `approved` version with origin
/// `admin_edit` and `base_version_id` = the proposal is returned. `conflict` unless the version is
/// `proposed` (or `draft`).
pub async fn approve(
    conn: &mut PgConnection,
    id: Uuid,
    edited: Option<(&Value, &str)>,
    by: Uuid,
    note: Option<&str>,
) -> AppResult<ThreatModelVersionRow> {
    check_note(note)?;
    if let Some((content, hash)) = edited {
        check_hash(content, hash)?;
    }
    in_tx(conn, async |tx| {
    let proposal = lock_version(tx, id).await?;
    if !matches!(
        proposal.status,
        ThreatModelStatus::Proposed | ThreatModelStatus::Draft
    ) {
        return Err(AppError::conflict(
            "only a proposed threat model version can be approved",
        ));
    }
    let version_no = next_version_no(tx, proposal.project_id).await?;
    supersede_approved(tx, proposal.project_id).await?;
    let row = match edited {
        None => sqlx::query_as::<_, VersionDb>(concat!(
            "UPDATE threat_model_versions SET status = 'approved', decided_by = $2, \
               decided_at = now(), decision_note = $3 WHERE id = $1 RETURNING ",
            version_cols!()
        ))
        .bind(id)
        .bind(by)
        .bind(note)
        .fetch_one(&mut *tx)
        .await?
        .into_row()?,
        Some((content, hash)) => {
            sqlx::query(
                "UPDATE threat_model_versions SET status = 'superseded', decided_by = $2,
                   decided_at = now(), decision_note = $3 WHERE id = $1",
            )
            .bind(id)
            .bind(by)
            .bind(note)
            .execute(&mut *tx)
            .await?;
            sqlx::query_as::<_, VersionDb>(concat!(
                "INSERT INTO threat_model_versions (project_id, version_no, status, origin, \
                   content, content_hash, base_version_id, generated_by_scan_id, decided_by, \
                   decided_at, decision_note) \
                 VALUES ($1, $2, 'approved', 'admin_edit', $3, $4, $5, $6, $7, now(), $8) RETURNING ",
                version_cols!()
            ))
            .bind(proposal.project_id)
            .bind(version_no)
            .bind(content)
            .bind(hash)
            .bind(id)
            .bind(proposal.generated_by_scan_id)
            .bind(by)
            .bind(note)
            .fetch_one(&mut *tx)
            .await?
            .into_row()?
        }
    };
        Ok(row)
    })
    .await
}

/// `conflict` unless the version is `proposed` (or `draft`). The note is required (§ 16.2).
pub async fn reject(
    conn: &mut PgConnection,
    id: Uuid,
    by: Uuid,
    note: &str,
) -> AppResult<ThreatModelVersionRow> {
    if note.trim().is_empty() {
        return Err(AppError::invalid_field("note", "required"));
    }
    check_note(Some(note))?;
    in_tx(conn, async |tx| {
        let v = lock_version(tx, id).await?;
        if !matches!(
            v.status,
            ThreatModelStatus::Proposed | ThreatModelStatus::Draft
        ) {
            return Err(AppError::conflict(
                "only a proposed threat model version can be rejected",
            ));
        }
        let row = sqlx::query_as::<_, VersionDb>(concat!(
            "UPDATE threat_model_versions SET status = 'rejected', decided_by = $2, \
           decided_at = now(), decision_note = $3 WHERE id = $1 RETURNING ",
            version_cols!()
        ))
        .bind(id)
        .bind(by)
        .bind(note)
        .fetch_one(&mut *tx)
        .await?
        .into_row()?;
        Ok(row)
    })
    .await
}

/// A new approved version with `origin` `admin_edit` or `change_request`
/// (`base_version_id` = the version it replaces). A pending proposal stays pending.
pub async fn insert_approved(
    conn: &mut PgConnection,
    project_id: Uuid,
    origin: ThreatModelOrigin,
    content: &Value,
    content_hash: &str,
    by: Uuid,
    note: Option<&str>,
) -> AppResult<ThreatModelVersionRow> {
    if origin == ThreatModelOrigin::Mapping {
        return Err(AppError::bad_request(
            "a Mapping draft is approved through its proposal",
        ));
    }
    check_note(note)?;
    check_hash(content, content_hash)?;
    in_tx(conn, async |tx| {
        let version_no = next_version_no(tx, project_id).await?;
        let prev = supersede_approved(tx, project_id).await?;
        let row = sqlx::query_as::<_, VersionDb>(concat!(
            "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, \
           content_hash, base_version_id, decided_by, decided_at, decision_note) \
         VALUES ($1, $2, 'approved', $3, $4, $5, $6, $7, now(), $8) RETURNING ",
            version_cols!()
        ))
        .bind(project_id)
        .bind(version_no)
        .bind(origin.as_str())
        .bind(content)
        .bind(content_hash)
        .bind(prev)
        .bind(by)
        .bind(note)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if error::is_foreign_key_violation(&e) {
                AppError::not_found()
            } else {
                e.into()
            }
        })?
        .into_row()?;
        Ok(row)
    })
    .await
}

/// Newest first, optionally of one status.
pub async fn change_requests(
    pool: &PgPool,
    project_id: Uuid,
    status: Option<ChangeRequestStatus>,
) -> AppResult<Vec<ChangeRequestRow>> {
    sqlx::query_as::<_, RequestDb>(concat!(
        "SELECT ",
        request_cols!(),
        " FROM threat_model_change_requests WHERE project_id = $1 \
          AND ($2::text IS NULL OR status = $2) ORDER BY created_at DESC, id"
    ))
    .bind(project_id)
    .bind(status.map(|s| s.as_str()))
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(RequestDb::into_row)
    .collect()
}

/// `base_version_id` must be the project's approved version (`conflict` otherwise); the reason
/// has 10-4000 characters; `patch` is the validated array of typed operations (§ 16.3).
#[allow(clippy::too_many_arguments)]
pub async fn create_change_request(
    conn: &mut PgConnection,
    project_id: Uuid,
    finding_id: Option<Uuid>,
    base_version_id: Uuid,
    patch: &Value,
    reason: &str,
    by: Uuid,
) -> AppResult<ChangeRequestRow> {
    let n = reason.trim().chars().count();
    if !(10..=4000).contains(&n) {
        return Err(AppError::invalid_field("reason", "length"));
    }
    if !patch.is_array() {
        return Err(AppError::invalid_field("patch", "not_an_array"));
    }
    in_tx(conn, async |tx| {
    let current: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM threat_model_versions WHERE project_id = $1 AND status = 'approved' FOR SHARE",
    )
    .bind(project_id)
    .fetch_optional(&mut *tx)
    .await?;
    if current != Some(base_version_id) {
        return Err(AppError::conflict(
            "a change request must be based on the approved threat model version",
        ));
    }
    if let Some(f) = finding_id {
        let same: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM findings WHERE id = $1 AND project_id = $2)",
        )
        .bind(f)
        .bind(project_id)
        .fetch_one(&mut *tx)
        .await?;
        if !same {
            return Err(AppError::invalid_field("finding_id", "not_found"));
        }
    }
    let row = sqlx::query_as::<_, RequestDb>(concat!(
        "INSERT INTO threat_model_change_requests (project_id, finding_id, base_version_id, \
           patch, reason, requested_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING ",
        request_cols!()
    ))
    .bind(project_id)
    .bind(finding_id)
    .bind(base_version_id)
    .bind(patch)
    .bind(reason.trim())
    .bind(by)
    .fetch_one(&mut *tx)
    .await?
    .into_row()?;
        Ok(row)
    })
    .await
}

/// Approve (with the resulting version) or reject a pending request.
///
/// Approving needs `result_version_id`: an approved-or-later version of the same project with
/// origin `change_request`. Because writing that version ([`insert_approved`]) stales every
/// pending request on the old base, a `stale` request may still be approved when the result
/// version was built on the request's own base (`result.base_version_id = base_version_id`).
/// Rejecting works from `pending` and `stale`. `conflict` otherwise.
pub async fn decide_change_request(
    conn: &mut PgConnection,
    id: Uuid,
    status: ChangeRequestStatus,
    result_version_id: Option<Uuid>,
    by: Uuid,
    note: Option<&str>,
) -> AppResult<ChangeRequestRow> {
    check_note(note)?;
    in_tx(conn, async |tx| {
        let cr = sqlx::query_as::<_, RequestDb>(concat!(
            "SELECT ",
            request_cols!(),
            " FROM threat_model_change_requests WHERE id = $1 FOR UPDATE"
        ))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(AppError::not_found)?
        .into_row()?;
        match status {
            ChangeRequestStatus::Approved => {
                let rid = result_version_id
                    .ok_or_else(|| AppError::invalid_field("result_version_id", "required"))?;
                let result = lock_version(tx, rid).await?;
                if result.project_id != cr.project_id
                    || result.origin != ThreatModelOrigin::ChangeRequest
                    || !matches!(
                        result.status,
                        ThreatModelStatus::Approved | ThreatModelStatus::Superseded
                    )
                {
                    return Err(AppError::invalid_field(
                        "result_version_id",
                        "not_a_change_request_version",
                    ));
                }
                let open = cr.status == ChangeRequestStatus::Pending
                    || (cr.status == ChangeRequestStatus::Stale
                        && result.base_version_id == Some(cr.base_version_id));
                if !open {
                    return Err(AppError::conflict(
                        "the change request is no longer pending",
                    ));
                }
            }
            ChangeRequestStatus::Rejected => {
                if result_version_id.is_some() {
                    return Err(AppError::invalid_field("result_version_id", "not_allowed"));
                }
                if !matches!(
                    cr.status,
                    ChangeRequestStatus::Pending | ChangeRequestStatus::Stale
                ) {
                    return Err(AppError::conflict(
                        "the change request is no longer pending",
                    ));
                }
            }
            _ => {
                return Err(AppError::bad_request(
                    "a change request is approved or rejected",
                ));
            }
        }
        let row = sqlx::query_as::<_, RequestDb>(concat!(
            "UPDATE threat_model_change_requests SET status = $2, result_version_id = $3, \
           decided_by = $4, decided_at = now(), decision_note = $5 WHERE id = $1 RETURNING ",
            request_cols!()
        ))
        .bind(id)
        .bind(status.as_str())
        .bind(result_version_id)
        .bind(by)
        .bind(note)
        .fetch_one(&mut *tx)
        .await?
        .into_row()?;
        Ok(row)
    })
    .await
}
