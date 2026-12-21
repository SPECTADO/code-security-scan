//! Repository of project profiles (`docs/design/stage2.md` § 31): profile versions, model-layer
//! runs and the automatic first-scan ledger.
//!
//! - A new version is inserted only when `code_fingerprint` or `detector_version` differs from
//!   the latest version (§ 31.4); `version_no` = latest + 1 under `SELECT ... FOR UPDATE` of the
//!   project row. A new version carries the previous model layer marked `stale` until its own
//!   run finishes (§ 31.8).
//! - `project_auto_scans` is inserted with `ON CONFLICT DO NOTHING` on `(project_id,
//!   readiness_seq)`: the row is the "exactly once per readiness" guard (§ 31.10).
//! - Spend goes through [`super::llm_spend`].
//!
//! The worker writes profiles, runs and the ledger; the API reads them and sets only a run's
//! cancel columns (§ 3.9).

use serde_json::Value;
use sqlx::{Connection, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{Micros, ProfileModelStatus, ProfileRunStatus, ProfileRunTrigger};
use crate::error;
use crate::repo::scans::parse_db;
use api_types::profile::{ProfileRunInfo, ProfileVersionSummary};

/// One stored profile version. JSON columns are validated by the worker before they are stored
/// and parsed into the wire types by the reader.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub version_no: i32,
    pub source_scan_id: Option<Uuid>,
    pub index_snapshot_id: Option<Uuid>,
    pub commit_sha: String,
    pub code_fingerprint: String,
    pub detector_version: i16,
    pub technologies: Value,
    pub stats: Value,
    pub architecture_map: Value,
    pub model_status: ProfileModelStatus,
    pub model_layer: Option<Value>,
    pub model_layer_from_version: Option<i32>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(FromRow)]
struct ProfileDb {
    id: Uuid,
    project_id: Uuid,
    version_no: i32,
    source_scan_id: Option<Uuid>,
    index_snapshot_id: Option<Uuid>,
    commit_sha: String,
    code_fingerprint: String,
    detector_version: i16,
    technologies: Value,
    stats: Value,
    architecture_map: Value,
    model_status: String,
    model_layer: Option<Value>,
    model_layer_from_version: Option<i32>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl ProfileDb {
    fn into_row(self) -> AppResult<ProfileRow> {
        Ok(ProfileRow {
            id: self.id,
            project_id: self.project_id,
            version_no: self.version_no,
            source_scan_id: self.source_scan_id,
            index_snapshot_id: self.index_snapshot_id,
            commit_sha: self.commit_sha,
            code_fingerprint: self.code_fingerprint,
            detector_version: self.detector_version,
            technologies: self.technologies,
            stats: self.stats,
            architecture_map: self.architecture_map,
            model_status: parse_db(
                &self.model_status,
                ProfileModelStatus::parse,
                "profile model status",
            )?,
            model_layer: self.model_layer,
            model_layer_from_version: self.model_layer_from_version,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

const PROFILE_COLS: &str = "id, project_id, version_no, source_scan_id, index_snapshot_id, \
    commit_sha, code_fingerprint, detector_version, technologies, stats, architecture_map, \
    model_status, model_layer, model_layer_from_version, created_at, updated_at";

fn q(prefix: &str, suffix: &str) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(format!("{prefix} {PROFILE_COLS} {suffix}"))
}

/// The newest version of the project's profile.
pub async fn latest(conn: &mut PgConnection, project_id: Uuid) -> AppResult<Option<ProfileRow>> {
    sqlx::query_as::<_, ProfileDb>(q(
        "SELECT",
        "FROM project_profiles WHERE project_id = $1 ORDER BY version_no DESC LIMIT 1",
    ))
    .bind(project_id)
    .fetch_optional(conn)
    .await?
    .map(ProfileDb::into_row)
    .transpose()
}

/// The newest version (pool variant).
pub async fn latest_of(pool: &PgPool, project_id: Uuid) -> AppResult<Option<ProfileRow>> {
    let mut conn = pool.acquire().await?;
    latest(&mut conn, project_id).await
}

/// One version of the project's profile (`None` when it belongs to another project).
pub async fn get(pool: &PgPool, project_id: Uuid, id: Uuid) -> AppResult<Option<ProfileRow>> {
    sqlx::query_as::<_, ProfileDb>(q(
        "SELECT",
        "FROM project_profiles WHERE project_id = $1 AND id = $2",
    ))
    .bind(project_id)
    .bind(id)
    .fetch_optional(pool)
    .await?
    .map(ProfileDb::into_row)
    .transpose()
}

/// A version by id alone (worker).
pub async fn by_id(pool: &PgPool, id: Uuid) -> AppResult<Option<ProfileRow>> {
    sqlx::query_as::<_, ProfileDb>(q("SELECT", "FROM project_profiles WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .map(ProfileDb::into_row)
        .transpose()
}

/// The version list, newest first (at most `limit`).
pub async fn versions(
    pool: &PgPool,
    project_id: Uuid,
    limit: i64,
) -> AppResult<Vec<ProfileVersionSummary>> {
    let rows: Vec<(Uuid, i32, String, String, i32, OffsetDateTime)> = sqlx::query_as(
        "SELECT id, version_no, commit_sha, model_status, jsonb_array_length(technologies), \
           created_at FROM project_profiles WHERE project_id = $1 \
         ORDER BY version_no DESC LIMIT $2",
    )
    .bind(project_id)
    .bind(limit.clamp(1, 1000))
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(
            |(id, version_no, commit_sha, status, technologies, created_at)| {
                Ok(ProfileVersionSummary {
                    id,
                    version_no,
                    commit_sha,
                    model_status: parse_db(
                        &status,
                        ProfileModelStatus::parse,
                        "profile model status",
                    )?,
                    technologies,
                    created_at,
                })
            },
        )
        .collect()
}

/// The model-free layer of a new version.
#[derive(Debug, Clone, PartialEq)]
pub struct NewProfile {
    pub project_id: Uuid,
    pub source_scan_id: Option<Uuid>,
    pub index_snapshot_id: Option<Uuid>,
    pub commit_sha: String,
    pub code_fingerprint: String,
    pub detector_version: i16,
    pub technologies: Value,
    pub stats: Value,
    pub architecture_map: Value,
}

/// Inserts a new version unless the latest has the same fingerprint and detector version
/// (`None` then). The new version carries the latest version's model layer marked `stale` (and
/// `model_layer_from_version`), so members keep the descriptions until a new run finishes.
pub async fn insert_if_changed(
    conn: &mut PgConnection,
    new: &NewProfile,
) -> AppResult<Option<ProfileRow>> {
    let mut tx = conn.begin().await?;
    let locked: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM projects WHERE id = $1 FOR UPDATE")
            .bind(new.project_id)
            .fetch_optional(&mut *tx)
            .await?;
    if locked.is_none() {
        return Ok(None);
    }
    let prev = latest(&mut tx, new.project_id).await?;
    if let Some(p) = &prev
        && p.code_fingerprint == new.code_fingerprint
        && p.detector_version == new.detector_version
    {
        return Ok(None);
    }
    let (carried, from_version) = match &prev {
        Some(p) => match &p.model_layer {
            Some(layer) => {
                let mut l = layer.clone();
                if let Some(o) = l.as_object_mut() {
                    o.insert("stale".into(), Value::Bool(true));
                }
                (
                    Some(l),
                    Some(p.model_layer_from_version.unwrap_or(p.version_no)),
                )
            }
            None => (None, None),
        },
        None => (None, None),
    };
    let row = sqlx::query_as::<_, ProfileDb>(q(
        "INSERT INTO project_profiles (project_id, version_no, source_scan_id, index_snapshot_id, \
           commit_sha, code_fingerprint, detector_version, technologies, stats, architecture_map, \
           model_layer, model_layer_from_version) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING",
        "",
    ))
    .bind(new.project_id)
    .bind(prev.as_ref().map_or(1, |p| p.version_no + 1))
    .bind(new.source_scan_id)
    .bind(new.index_snapshot_id)
    .bind(&new.commit_sha)
    .bind(&new.code_fingerprint)
    .bind(new.detector_version)
    .bind(&new.technologies)
    .bind(&new.stats)
    .bind(&new.architecture_map)
    .bind(carried)
    .bind(from_version)
    .fetch_one(&mut *tx)
    .await?
    .into_row()?;
    tx.commit().await?;
    Ok(Some(row))
}

/// Sets a version's model status.
pub async fn set_model_status(
    conn: &mut PgConnection,
    profile_id: Uuid,
    status: ProfileModelStatus,
) -> AppResult<()> {
    sqlx::query("UPDATE project_profiles SET model_status = $2 WHERE id = $1")
        .bind(profile_id)
        .bind(status.as_str())
        .execute(conn)
        .await?;
    Ok(())
}

/// Stores a version's own model layer (validated by the caller) and its status.
pub async fn store_model_layer(
    conn: &mut PgConnection,
    profile_id: Uuid,
    layer: &Value,
    status: ProfileModelStatus,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE project_profiles SET model_layer = $2, model_layer_from_version = NULL, \
           model_status = $3 WHERE id = $1",
    )
    .bind(profile_id)
    .bind(layer)
    .bind(status.as_str())
    .execute(conn)
    .await?;
    Ok(())
}

// --- model-layer runs -----------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct RunRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub profile_id: Uuid,
    pub trigger: ProfileRunTrigger,
    pub requested_by: Option<Uuid>,
    pub status: ProfileRunStatus,
    pub model_id: Option<Uuid>,
    pub model_name: Option<String>,
    pub cost_ceiling_micros: Micros,
    pub cost_spent_micros: Micros,
    pub cost_reserved_micros: Micros,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_incomplete: bool,
    pub partial_reasons: Vec<String>,
    pub error: Option<String>,
    pub cancel_requested_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
}

impl RunRow {
    pub fn is_active(&self) -> bool {
        matches!(
            self.status,
            ProfileRunStatus::Queued | ProfileRunStatus::Running
        )
    }

    /// The wire view (members see the cost like scan usage, § 31.13).
    pub fn info(&self) -> ProfileRunInfo {
        ProfileRunInfo {
            id: self.id,
            status: self.status,
            trigger: self.trigger,
            model_name: self.model_name.clone(),
            cost_ceiling_micros: self.cost_ceiling_micros,
            cost_spent_micros: self.cost_spent_micros,
            tokens_in: self.tokens_in,
            tokens_out: self.tokens_out,
            cost_incomplete: self.cost_incomplete,
            partial_reasons: self.partial_reasons.clone(),
            created_at: self.created_at,
            finished_at: self.finished_at,
        }
    }
}

#[derive(FromRow)]
struct RunDb {
    id: Uuid,
    project_id: Uuid,
    profile_id: Uuid,
    trigger: String,
    requested_by: Option<Uuid>,
    status: String,
    model_id: Option<Uuid>,
    model_name: Option<String>,
    cost_ceiling_micros: i64,
    cost_spent_micros: i64,
    cost_reserved_micros: i64,
    tokens_in: i64,
    tokens_out: i64,
    cost_incomplete: bool,
    partial_reasons: Vec<String>,
    error: Option<String>,
    cancel_requested_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    started_at: Option<OffsetDateTime>,
    finished_at: Option<OffsetDateTime>,
}

impl RunDb {
    fn into_row(self) -> AppResult<RunRow> {
        Ok(RunRow {
            id: self.id,
            project_id: self.project_id,
            profile_id: self.profile_id,
            trigger: parse_db(
                &self.trigger,
                ProfileRunTrigger::parse,
                "profile run trigger",
            )?,
            requested_by: self.requested_by,
            status: parse_db(&self.status, ProfileRunStatus::parse, "profile run status")?,
            model_id: self.model_id,
            model_name: self.model_name,
            cost_ceiling_micros: self.cost_ceiling_micros,
            cost_spent_micros: self.cost_spent_micros,
            cost_reserved_micros: self.cost_reserved_micros,
            tokens_in: self.tokens_in,
            tokens_out: self.tokens_out,
            cost_incomplete: self.cost_incomplete,
            partial_reasons: self.partial_reasons,
            error: self.error,
            cancel_requested_at: self.cancel_requested_at,
            created_at: self.created_at,
            started_at: self.started_at,
            finished_at: self.finished_at,
        })
    }
}

const RUN_COLS: &str = "id, project_id, profile_id, trigger, requested_by, status, model_id, \
    model_name, cost_ceiling_micros, cost_spent_micros, cost_reserved_micros, tokens_in, \
    tokens_out, cost_incomplete, partial_reasons, error, cancel_requested_at, created_at, \
    started_at, finished_at";

fn rq(prefix: &str, suffix: &str) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(format!("{prefix} {RUN_COLS} {suffix}"))
}

/// A new model-layer run.
#[derive(Debug, Clone, PartialEq)]
pub struct NewRun {
    pub project_id: Uuid,
    pub profile_id: Uuid,
    pub trigger: ProfileRunTrigger,
    pub requested_by: Option<Uuid>,
    pub cost_ceiling_micros: Micros,
}

/// Creates a queued run; `None` when the project already has an active run (one at a time).
pub async fn create_run(conn: &mut PgConnection, new: &NewRun) -> AppResult<Option<Uuid>> {
    let mut tx = conn.begin().await?;
    let r = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO project_profile_runs (project_id, profile_id, trigger, requested_by, \
           cost_ceiling_micros) VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(new.project_id)
    .bind(new.profile_id)
    .bind(new.trigger.as_str())
    .bind(match new.trigger {
        ProfileRunTrigger::Manual => new.requested_by,
        ProfileRunTrigger::Auto => None,
    })
    .bind(new.cost_ceiling_micros)
    .fetch_one(&mut *tx)
    .await;
    match r {
        Ok(id) => {
            tx.commit().await?;
            Ok(Some(id))
        }
        Err(e) if error::is_unique_violation(&e, Some("project_profile_runs_one_active_uq")) => {
            tx.rollback().await?;
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

pub async fn get_run(pool: &PgPool, id: Uuid) -> AppResult<Option<RunRow>> {
    sqlx::query_as::<_, RunDb>(rq("SELECT", "FROM project_profile_runs WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .map(RunDb::into_row)
        .transpose()
}

/// The project's newest run.
pub async fn latest_run(pool: &PgPool, project_id: Uuid) -> AppResult<Option<RunRow>> {
    sqlx::query_as::<_, RunDb>(rq(
        "SELECT",
        "FROM project_profile_runs WHERE project_id = $1 ORDER BY created_at DESC, id LIMIT 1",
    ))
    .bind(project_id)
    .fetch_optional(pool)
    .await?
    .map(RunDb::into_row)
    .transpose()
}

/// The project's queued or running run.
pub async fn active_run(conn: &mut PgConnection, project_id: Uuid) -> AppResult<Option<RunRow>> {
    sqlx::query_as::<_, RunDb>(rq(
        "SELECT",
        "FROM project_profile_runs WHERE project_id = $1 AND status IN ('queued', 'running')",
    ))
    .bind(project_id)
    .fetch_optional(conn)
    .await?
    .map(RunDb::into_row)
    .transpose()
}

/// Start of the project's last run (`started_at`, else `created_at`): the 24-hour window of
/// § 31.8 counts from it.
pub async fn last_run_start(
    conn: &mut PgConnection,
    project_id: Uuid,
) -> AppResult<Option<OffsetDateTime>> {
    Ok(sqlx::query_scalar(
        "SELECT max(coalesce(started_at, created_at)) FROM project_profile_runs WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_one(conn)
    .await?)
}

/// Moves a queued run to `running` (or returns a running one again: a retried job resumes) and
/// records the model. `None` when the run ended.
pub async fn start_run(
    conn: &mut PgConnection,
    id: Uuid,
    model_id: Option<Uuid>,
    model_name: Option<&str>,
) -> AppResult<Option<RunRow>> {
    sqlx::query_as::<_, RunDb>(rq(
        "UPDATE project_profile_runs SET status = 'running', \
           started_at = coalesce(started_at, now()), model_id = coalesce($2, model_id), \
           model_name = coalesce($3, model_name) \
         WHERE id = $1 AND status IN ('queued', 'running') RETURNING",
        "",
    ))
    .bind(id)
    .bind(model_id)
    .bind(model_name.map(|n| n.chars().take(200).collect::<String>()))
    .fetch_optional(conn)
    .await?
    .map(RunDb::into_row)
    .transpose()
}

/// Ends an active run (no-op when it already ended). Open reservations are dropped.
pub async fn finish_run(
    conn: &mut PgConnection,
    id: Uuid,
    status: ProfileRunStatus,
    partial_reasons: &[&str],
    error: Option<&str>,
) -> AppResult<bool> {
    let n = sqlx::query(
        "UPDATE project_profile_runs SET status = $2, partial_reasons = $3, error = $4, \
           cost_reserved_micros = 0, finished_at = now() \
         WHERE id = $1 AND status IN ('queued', 'running')",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(partial_reasons)
    .bind(error.map(|e| e.chars().take(500).collect::<String>()))
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// API: requests cancellation of the project's active run (the only columns `scanner_app` may
/// update). `None` when there is no active run. A second request keeps the first timestamp.
pub async fn request_cancel(
    conn: &mut PgConnection,
    project_id: Uuid,
    by: Uuid,
) -> AppResult<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "UPDATE project_profile_runs SET cancel_requested_at = coalesce(cancel_requested_at, now()), \
           cancel_requested_by = coalesce(cancel_requested_by, $2) \
         WHERE project_id = $1 AND status IN ('queued', 'running') RETURNING id",
    )
    .bind(project_id)
    .bind(by)
    .fetch_optional(conn)
    .await?)
}

/// Whether cancellation of the run was requested.
pub async fn cancel_requested(pool: &PgPool, id: Uuid) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM project_profile_runs WHERE id = $1 \
           AND cancel_requested_at IS NOT NULL)",
    )
    .bind(id)
    .fetch_one(pool)
    .await?)
}

/// Latest versions waiting for the daily window (`deferred_daily_limit`) whose window has
/// passed at `now` and whose project has no active run: the scheduler tick enqueues them.
pub async fn deferred_due(
    pool: &PgPool,
    now: OffsetDateTime,
    limit: i64,
) -> AppResult<Vec<(Uuid, Uuid)>> {
    Ok(sqlx::query_as(
        "SELECT p.project_id, p.id FROM project_profiles p \
         JOIN projects pr ON pr.id = p.project_id AND pr.archived_at IS NULL \
         WHERE p.model_status = 'deferred_daily_limit' \
           AND p.version_no = (SELECT max(version_no) FROM project_profiles x \
                               WHERE x.project_id = p.project_id) \
           AND NOT EXISTS (SELECT 1 FROM project_profile_runs r WHERE r.project_id = p.project_id \
                 AND (r.status IN ('queued', 'running') \
                      OR coalesce(r.started_at, r.created_at) > $1 - make_interval(secs => $2))) \
         ORDER BY p.created_at LIMIT $3",
    )
    .bind(now)
    .bind(crate::profile::MODEL_LAYER_MIN_INTERVAL_SECS as f64)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

// --- pruning (§ 33.9) ------------------------------------------------------------------------

/// Profile versions kept per project by [`prune`].
pub const PRUNE_KEEP_VERSIONS: i64 = 20;
/// Most versions deleted by one [`prune`] call.
pub const PRUNE_MAX_ROWS: i64 = 1000;

/// Deletes, per project, the profile versions beyond the newest `keep` by `version_no`, at most
/// `max_rows` in one statement, except a version that
/// - (a) has a queued or running model-layer run,
/// - (b) holds the project's most recent run (the daily window of § 31.8 counts from it),
/// - (c) is named by another remaining version's `model_layer_from_version` (it provides that
///   version's carried model layer), or
/// - (d) is the profile a queued or running scan recorded (`config_snapshot.profile_id`), whose
///   plan still reads it for the Hunter hints (§ 33.11).
///
/// Runs of a deleted version go with it (`ON DELETE CASCADE`, carried out with the table
/// owner's rights); their calls stay in `llm_calls`. Returns the number of deleted versions.
pub async fn prune(conn: &mut PgConnection, keep: i64, max_rows: i64) -> AppResult<u64> {
    let r = sqlx::query(
        "WITH ranked AS ( \
           SELECT p.id, p.project_id, p.version_no, \
                  row_number() OVER (PARTITION BY p.project_id ORDER BY p.version_no DESC) AS rn \
           FROM project_profiles p \
         ), victims AS ( \
           SELECT r.id FROM ranked r \
           WHERE r.rn > $1 \
             AND NOT EXISTS (SELECT 1 FROM project_profile_runs a \
                             WHERE a.profile_id = r.id AND a.status IN ('queued', 'running')) \
             AND NOT EXISTS (SELECT 1 FROM project_profile_runs l \
                             WHERE l.profile_id = r.id \
                               AND coalesce(l.started_at, l.created_at) = \
                                   (SELECT max(coalesce(x.started_at, x.created_at)) \
                                    FROM project_profile_runs x WHERE x.project_id = r.project_id)) \
             AND NOT EXISTS (SELECT 1 FROM project_profiles c \
                             WHERE c.project_id = r.project_id AND c.id <> r.id \
                               AND c.model_layer_from_version = r.version_no) \
             AND NOT EXISTS (SELECT 1 FROM scans s \
                             WHERE s.project_id = r.project_id \
                               AND s.status IN ('queued', 'running') \
                               AND s.config_snapshot ->> 'profile_id' = r.id::text) \
           ORDER BY r.project_id, r.version_no \
           LIMIT $2 \
         ) \
         DELETE FROM project_profiles WHERE id IN (SELECT id FROM victims)",
    )
    .bind(keep.max(1))
    .bind(max_rows.clamp(1, PRUNE_MAX_ROWS))
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

// --- usable snapshots ------------------------------------------------------------------------

/// The scan, snapshot and commit a build reads: the given scan's snapshot, or the newest
/// `completed`/`partial` scan of the project with a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSource {
    pub scan_id: Uuid,
    pub snapshot_id: Uuid,
    pub commit_sha: String,
}

pub async fn build_source(
    pool: &PgPool,
    project_id: Uuid,
    scan_id: Option<Uuid>,
) -> AppResult<Option<BuildSource>> {
    let row: Option<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT s.id, s.index_snapshot_id, i.commit_sha FROM scans s \
         JOIN index_snapshots i ON i.id = s.index_snapshot_id \
         WHERE s.project_id = $1 AND s.status IN ('completed', 'partial') \
           AND ($2::uuid IS NULL OR s.id = $2) \
         ORDER BY s.finished_at DESC NULLS LAST, s.created_at DESC LIMIT 1",
    )
    .bind(project_id)
    .bind(scan_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(scan_id, snapshot_id, commit_sha)| BuildSource {
        scan_id,
        snapshot_id,
        commit_sha,
    }))
}

/// Whether the project has any scan at all (for `waiting_for`).
pub async fn has_scan(pool: &PgPool, project_id: Uuid) -> AppResult<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM scans WHERE project_id = $1)")
            .bind(project_id)
            .fetch_one(pool)
            .await?,
    )
}

// --- automatic first scan ---------------------------------------------------------------------

/// Outcome of one automatic first-scan decision (`project_auto_scans.outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoScanOutcome {
    Started,
    SkippedActive,
    SkippedNotReady,
    SkippedDisabled,
    /// The project already has a scan (any trigger or status): readiness flapping never starts
    /// a second automatic scan.
    SkippedScanned,
}

impl AutoScanOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            AutoScanOutcome::Started => "started",
            AutoScanOutcome::SkippedActive => "skipped_active",
            AutoScanOutcome::SkippedNotReady => "skipped_not_ready",
            AutoScanOutcome::SkippedDisabled => "skipped_disabled",
            AutoScanOutcome::SkippedScanned => "skipped_scanned",
        }
    }
}

/// Whether the decision for `(project, readiness_seq)` was already taken.
pub async fn auto_scan_decided(
    conn: &mut PgConnection,
    project_id: Uuid,
    readiness_seq: i32,
) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM project_auto_scans WHERE project_id = $1 AND readiness_seq = $2)",
    )
    .bind(project_id)
    .bind(readiness_seq)
    .fetch_one(conn)
    .await?)
}

/// Records the decision; `false` when another worker recorded one first (the caller rolls back).
pub async fn record_auto_scan(
    conn: &mut PgConnection,
    project_id: Uuid,
    readiness_seq: i32,
    outcome: AutoScanOutcome,
    scan_id: Option<Uuid>,
) -> AppResult<bool> {
    let n = sqlx::query(
        "INSERT INTO project_auto_scans (project_id, readiness_seq, outcome, scan_id) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (project_id, readiness_seq) DO NOTHING",
    )
    .bind(project_id)
    .bind(readiness_seq)
    .bind(outcome.as_str())
    .bind(scan_id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Automatic scans queued or running over all projects (the "no storm" limit, § 31.10).
pub async fn active_auto_scans(conn: &mut PgConnection) -> AppResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM scans WHERE trigger = 'auto' AND status IN ('queued', 'running')",
    )
    .fetch_one(conn)
    .await?)
}

/// Serialises automatic-scan decisions over all projects until the transaction ends.
pub async fn lock_auto_scans(conn: &mut PgConnection) -> AppResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('project.auto_scan', 0))")
        .execute(conn)
        .await?;
    Ok(())
}

/// Whether the project has an automatic scan pending: a queued/running `auto` scan or an
/// undecided readiness (for `waiting_for = first_scan`).
pub async fn auto_scan_pending(pool: &PgPool, project_id: Uuid) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scans WHERE project_id = $1 AND status IN ('queued', 'running')) \
            OR EXISTS (SELECT 1 FROM projects p WHERE p.id = $1 AND p.readiness_seq > 0 \
                AND NOT EXISTS (SELECT 1 FROM project_auto_scans a WHERE a.project_id = p.id \
                                AND a.readiness_seq = p.readiness_seq))",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?)
}
