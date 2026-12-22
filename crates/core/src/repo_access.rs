//! Repository access check with the project's assigned GitHub token (`docs/design/stage2.md`
//! § 35.1, ADR 0052): the rules shared by the API and the worker. The worker's HTTP client and
//! job handlers are in `crates/worker/src/repo_access.rs`.
//!
//! - [`classify`] maps one GitHub answer to a state and reason (the table of § 35.1).
//! - [`store_result`] stores a result (only while the repository, credential and token are still
//!   the checked ones), audits a change, publishes the events and notes a readiness transition.
//! - [`target_changed`] resets the stored result when the repository or credential changes.
//! - [`request_manual_check`] admits a manual check within the per-project limits, counted
//!   under the project's row lock (every API replica enforces the same limit).
//!
//! Nothing here sees a token: the worker reads it for the request only.

use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::{self, Actor, AuditEvent};
use crate::domain::jobs::{REPO_ACCESS_RECHECK_SECS, repo_access_job};
use crate::domain::{RepoAccessReason, RepoAccessState};
use crate::repo::projects::{self, AccessRecorded, AccessTarget, ProjectRow};
use crate::{AppError, AppResult, RequestContext};
use api_types::ErrorCode;
use api_types::ws::stage2_events as names;

/// The only origin the check talks to (outbound policy, § 35.1).
pub const GITHUB_API_ORIGIN: &str = "https://api.github.com";
/// The response header that carries a token's expiry
/// (`YYYY-MM-DD HH:MM:SS UTC` or `YYYY-MM-DD HH:MM:SS +HHMM`).
pub const TOKEN_EXPIRY_HEADER: &str = "github-authentication-token-expiration";
/// The response header that names an organisation's single sign-on requirement.
pub const SSO_HEADER: &str = "x-github-sso";
/// Accepted manual checks per project within one minute.
pub const MANUAL_CHECKS_PER_MINUTE: i64 = 1;
/// Accepted manual checks per project within one hour.
pub const MANUAL_CHECKS_PER_HOUR: i64 = 10;
/// Rows of `repo_access_manual_checks` older than this are deleted by the daily
/// `github.repo_access_daily` job.
pub const MANUAL_CHECKS_KEEP_DAYS: i64 = 2;

/// Whether a stored state makes a project with a credential not ready (§ 35.1): only a refused
/// token or an invisible repository. `unchecked`, `rate_limited` and `unreachable` do not block;
/// the worker's source phase checks again before the clone.
pub fn state_blocks(state: RepoAccessState) -> bool {
    matches!(
        state,
        RepoAccessState::TokenInvalid | RepoAccessState::RepoNotVisible
    )
}

/// The result of one check, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub state: RepoAccessState,
    pub reason: Option<RepoAccessReason>,
    /// GitHub's HTTP status; `None` when GitHub could not be asked.
    pub http_status: Option<u16>,
}

impl Outcome {
    pub fn unreachable() -> Self {
        Self {
            state: RepoAccessState::Unreachable,
            reason: None,
            http_status: None,
        }
    }

    /// What a clone that GitHub refused with the credential stores (§ 35.1: a 200 of the REST
    /// check does not prove that a fine-grained token may read Contents).
    pub fn clone_refused() -> Self {
        Self {
            state: RepoAccessState::RepoNotVisible,
            reason: Some(RepoAccessReason::MissingPermissionOrApproval),
            http_status: None,
        }
    }
}

/// What [`classify`] needs from one `GET /repos/{owner}/{repo}` answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// The `X-GitHub-SSO` header is present.
    pub sso_header: bool,
    /// A `Retry-After` header is present.
    pub retry_after: bool,
    /// `X-RateLimit-Remaining: 0`.
    pub rate_limit_exhausted: bool,
    /// `permissions.pull` of a 200 body; `None` when the body has no permissions object.
    pub pull_permission: Option<bool>,
}

/// The outcome table of § 35.1. `token_expired` needs the known expiry: what GitHub reported
/// (in this answer or before), else what the admin entered.
pub fn classify(a: &Answer, known_expiry: Option<OffsetDateTime>, now: OffsetDateTime) -> Outcome {
    let not_visible = |a: &Answer| Outcome {
        state: RepoAccessState::RepoNotVisible,
        reason: Some(if a.sso_header {
            RepoAccessReason::SsoRequired
        } else {
            RepoAccessReason::MissingPermissionOrApproval
        }),
        http_status: Some(a.status),
    };
    let plain = |state| Outcome {
        state,
        reason: None,
        http_status: Some(a.status),
    };
    match a.status {
        200 if a.pull_permission == Some(false) => not_visible(a),
        200 => plain(RepoAccessState::Ok),
        401 => Outcome {
            state: RepoAccessState::TokenInvalid,
            reason: known_expiry
                .is_some_and(|e| e <= now)
                .then_some(RepoAccessReason::TokenExpired),
            http_status: Some(401),
        },
        429 => plain(RepoAccessState::RateLimited),
        403 if a.retry_after || a.rate_limit_exhausted => plain(RepoAccessState::RateLimited),
        403 | 404 => not_visible(a),
        // 5xx and anything unexpected: GitHub could not answer the question.
        s => Outcome {
            state: RepoAccessState::Unreachable,
            reason: None,
            http_status: Some(s),
        },
    }
}

/// Parses [`TOKEN_EXPIRY_HEADER`]: `2027-03-01 10:00:00 UTC` or `2027-03-01 10:00:00 +0100`.
pub fn parse_expiry_header(value: &str) -> Option<OffsetDateTime> {
    let mut parts = value.split_whitespace();
    let (date, clock, zone) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let num = |s: &str| -> Option<u32> {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    };
    let mut d = date.split('-');
    let (y, mo, day) = (num(d.next()?)?, num(d.next()?)?, num(d.next()?)?);
    let mut c = clock.split(':');
    let (h, mi, sec) = (num(c.next()?)?, num(c.next()?)?, num(c.next()?)?);
    if d.next().is_some() || c.next().is_some() {
        return None;
    }
    let offset_secs: i32 = match zone {
        "UTC" | "GMT" | "Z" => 0,
        z if z.len() == 5 && (z.starts_with('+') || z.starts_with('-')) => {
            let hh = i32::try_from(num(&z[1..3])?).ok()?;
            let mm = i32::try_from(num(&z[3..5])?).ok()?;
            let s = (hh * 60 + mm) * 60;
            if z.starts_with('-') { -s } else { s }
        }
        _ => return None,
    };
    let date = time::Date::from_calendar_date(
        i32::try_from(y).ok()?,
        time::Month::try_from(u8::try_from(mo).ok()?).ok()?,
        u8::try_from(day).ok()?,
    )
    .ok()?;
    let clock = time::Time::from_hms(
        u8::try_from(h).ok()?,
        u8::try_from(mi).ok()?,
        u8::try_from(sec).ok()?,
    )
    .ok()?;
    let offset = time::UtcOffset::from_whole_seconds(offset_secs).ok()?;
    Some(
        time::PrimitiveDateTime::new(date, clock)
            .assume_offset(offset)
            .to_offset(time::UtcOffset::UTC),
    )
}

/// The token's effective expiry: as GitHub reported it, else as the admin entered it.
pub fn effective_expiry(
    expires_at: Option<OffsetDateTime>,
    reported_expires_at: Option<OffsetDateTime>,
) -> Option<OffsetDateTime> {
    reported_expires_at.or(expires_at)
}

/// The expiry is within [`crate::repo::github_credentials::EXPIRY_WARNING_DAYS`] or past.
pub fn expiry_warning(expiry: Option<OffsetDateTime>, now: OffsetDateTime) -> bool {
    let warn_from =
        now + time::Duration::days(crate::repo::github_credentials::EXPIRY_WARNING_DAYS);
    expiry.is_some_and(|e| e <= warn_from)
}

/// Called in the transaction that gave a project a new repository URL or credential (or
/// restored it, § 35.2): resets the stored access result to `unchecked` and, when a credential
/// is assigned to a GitHub project, enqueues [`crate::domain::jobs::repo_access_job`].
pub async fn target_changed(conn: &mut PgConnection, project_id: Uuid) -> AppResult<()> {
    let row: Option<(String, Option<Uuid>, String)> = sqlx::query_as(
        "SELECT source_kind, github_credential_id, repo_access_state FROM projects
          WHERE id = $1 AND archived_at IS NULL",
    )
    .bind(project_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((source_kind, credential, state)) = row else {
        return Ok(());
    };
    projects::reset_access(conn, project_id).await?;
    if source_kind == "github" && credential.is_some() {
        crate::jobs::enqueue(&mut *conn, &repo_access_job(project_id)).await?;
    }
    if state != RepoAccessState::Unchecked.as_str() {
        crate::events::publish(
            conn,
            names::PROJECT_REPO_ACCESS_UPDATED,
            Some(project_id),
            serde_json::json!({}),
        )
        .await?;
    }
    Ok(())
}

/// Called in the transaction that replaced a credential's token: every project of the
/// credential goes back to `unchecked` (the old result was about another token) and the
/// reported expiry is forgotten. The caller enqueues the credential check.
pub async fn token_replaced(conn: &mut PgConnection, credential_id: Uuid) -> AppResult<()> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE projects SET repo_access_state = 'unchecked', repo_access_reason = NULL,
                repo_access_http_status = NULL, repo_access_checked_at = NULL,
                repo_access_changed_at = now()
          WHERE github_credential_id = $1 AND repo_access_state <> 'unchecked'
          RETURNING id",
    )
    .bind(credential_id)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query("UPDATE github_credentials SET reported_expires_at = NULL WHERE id = $1")
        .bind(credential_id)
        .execute(&mut *conn)
        .await?;
    for id in ids {
        crate::events::publish(
            conn,
            names::PROJECT_REPO_ACCESS_UPDATED,
            Some(id),
            serde_json::json!({}),
        )
        .await?;
    }
    Ok(())
}

/// Stores the result of a check of `target` (as the worker): only while the project still has
/// the checked repository, credential and token. A changed state or reason writes the audit
/// entry `project.repo_access_change` (actor `system`; states, reason and HTTP status, never
/// token data) and publishes `github_credential.access_updated`; every stored result publishes
/// `project.repo_access.updated`. A transition back to ready counts as a readiness event.
pub async fn store_result(
    conn: &mut PgConnection,
    project_id: Uuid,
    target: &AccessTarget,
    outcome: Outcome,
) -> AppResult<AccessRecorded> {
    let recorded = projects::record_access(
        conn,
        project_id,
        target,
        outcome.state,
        outcome.reason,
        outcome.http_status,
    )
    .await?;
    let AccessRecorded::Stored {
        before,
        before_reason,
    } = recorded
    else {
        return Ok(recorded);
    };
    if before != outcome.state || before_reason != outcome.reason {
        audit::record(
            &mut *conn,
            &RequestContext::default(),
            &AuditEvent::new(
                Actor::system(),
                api_types::audit::actions::PROJECT_REPO_ACCESS_CHANGE,
            )
            .target("project", project_id)
            .summary(serde_json::json!({
                "before": before.as_str(),
                "after": outcome.state.as_str(),
                "reason": outcome.reason.map(|r| r.as_str()),
                "http_status": outcome.http_status,
            })),
        )
        .await?;
        crate::events::publish(
            conn,
            names::GITHUB_CREDENTIAL_ACCESS_UPDATED,
            None,
            serde_json::json!({ "credential_id": target.credential_id }),
        )
        .await?;
    }
    projects::note_access_readiness(conn, project_id, before).await?;
    crate::events::publish(
        conn,
        names::PROJECT_REPO_ACCESS_UPDATED,
        Some(project_id),
        serde_json::json!({}),
    )
    .await?;
    Ok(recorded)
}

/// Before a scan (API start and continue, the scheduler): when the stored state blocks the
/// project and was determined more than [`REPO_ACCESS_RECHECK_SECS`] ago, a fresh check is
/// enqueued (the start is still refused). Returns whether a job was enqueued.
pub async fn recheck_if_stale(conn: &mut PgConnection, project: &ProjectRow) -> AppResult<bool> {
    if !project.access_blocks() {
        return Ok(false);
    }
    let stale = project.repo_access_checked_at.is_none_or(|t| {
        OffsetDateTime::now_utc() - t > time::Duration::seconds(REPO_ACCESS_RECHECK_SECS)
    });
    if !stale {
        return Ok(false);
    }
    Ok(
        crate::jobs::enqueue(&mut *conn, &repo_access_job(project.id))
            .await?
            .is_some(),
    )
}

/// SQL expression: the earliest time the limits admit the next manual check of the project
/// named by `project_id_expr`, or NULL when one is admitted now. Only accepted checks are rows.
pub fn next_manual_check_sql(project_id_expr: &str) -> String {
    let per_minute = MANUAL_CHECKS_PER_MINUTE - 1;
    let per_hour = MANUAL_CHECKS_PER_HOUR - 1;
    format!(
        "GREATEST(\
           (SELECT c.requested_at + interval '1 minute' FROM repo_access_manual_checks c \
             WHERE c.project_id = {project_id_expr} AND c.requested_at > now() - interval '1 minute' \
             ORDER BY c.requested_at DESC OFFSET {per_minute} LIMIT 1), \
           (SELECT c.requested_at + interval '1 hour' FROM repo_access_manual_checks c \
             WHERE c.project_id = {project_id_expr} AND c.requested_at > now() - interval '1 hour' \
             ORDER BY c.requested_at DESC OFFSET {per_hour} LIMIT 1))"
    )
}

/// [`next_manual_check_sql`] for one project.
pub async fn next_manual_check_at(
    conn: &mut PgConnection,
    project_id: Uuid,
) -> AppResult<Option<OffsetDateTime>> {
    let sql = format!("SELECT {}", next_manual_check_sql("$1"));
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_one(conn)
        .await?)
}

/// An accepted manual check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManualCheck {
    /// `None` when a check of the project was already queued or running.
    pub job_id: Option<Uuid>,
    pub next_manual_check_at: OffsetDateTime,
}

/// Admits a manual check of `project_id` requested by `user_id` (`projects.repo_access.check`),
/// in the caller's transaction: locks the project row, refuses a project without a credential
/// (`validation_failed`, `github_credential`, `required`) and a request over the limits
/// (`too_many_requests` with the seconds until the next admitted one; a refused request does
/// not count), then records the request and enqueues the check. `not_found` for a missing or
/// archived project.
pub async fn request_manual_check(
    conn: &mut PgConnection,
    project_id: Uuid,
    user_id: Uuid,
) -> AppResult<ManualCheck> {
    let project = projects::lock_active(conn, project_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    if project.source_kind != "github" || project.github_credential_id.is_none() {
        return Err(AppError::invalid_field("github_credential", "required"));
    }
    if let Some(next) = next_manual_check_at(conn, project_id).await? {
        let now: OffsetDateTime = sqlx::query_scalar("SELECT now()")
            .fetch_one(&mut *conn)
            .await?;
        let secs = (next - now).whole_seconds().max(1);
        return Err(AppError::throttled(
            ErrorCode::TooManyRequests,
            u64::try_from(secs).unwrap_or(1),
        ));
    }
    sqlx::query("INSERT INTO repo_access_manual_checks (project_id, requested_by) VALUES ($1, $2)")
        .bind(project_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    let job_id = crate::jobs::enqueue(&mut *conn, &repo_access_job(project_id)).await?;
    let next = next_manual_check_at(conn, project_id)
        .await?
        .ok_or_else(|| AppError::Internal("manual check not counted".into()))?;
    Ok(ManualCheck {
        job_id,
        next_manual_check_at: next,
    })
}

/// Deletes manual check rows older than [`MANUAL_CHECKS_KEEP_DAYS`] (the worker, daily).
pub async fn prune_manual_checks(conn: &mut PgConnection) -> AppResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM repo_access_manual_checks WHERE requested_at < now() - make_interval(days => $1)",
    )
    .bind(i32::try_from(MANUAL_CHECKS_KEEP_DAYS).unwrap_or(2))
    .execute(conn)
    .await?
    .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn answer(status: u16) -> Answer {
        Answer {
            status,
            ..Answer::default()
        }
    }

    #[test]
    fn every_github_answer_maps_to_the_table_of_35_1() {
        let now = datetime!(2026-12-22 12:00 UTC);
        let r = |a: Answer, e| {
            let o = classify(&a, e, now);
            (o.state, o.reason, o.http_status)
        };
        use RepoAccessReason as R;
        use RepoAccessState as S;
        assert_eq!(r(answer(200), None), (S::Ok, None, Some(200)));
        let mut a = answer(200);
        a.pull_permission = Some(true);
        assert_eq!(r(a.clone(), None).0, S::Ok);
        a.pull_permission = Some(false);
        assert_eq!(
            r(a, None),
            (
                S::RepoNotVisible,
                Some(R::MissingPermissionOrApproval),
                Some(200)
            )
        );
        assert_eq!(r(answer(401), None), (S::TokenInvalid, None, Some(401)));
        assert_eq!(
            r(answer(401), Some(datetime!(2026-12-01 0:00 UTC))),
            (S::TokenInvalid, Some(R::TokenExpired), Some(401))
        );
        assert_eq!(
            r(answer(401), Some(datetime!(2027-01-01 0:00 UTC))),
            (S::TokenInvalid, None, Some(401))
        );
        for s in [403, 404] {
            assert_eq!(
                r(answer(s), None),
                (
                    S::RepoNotVisible,
                    Some(R::MissingPermissionOrApproval),
                    Some(s)
                )
            );
            let mut a = answer(s);
            a.sso_header = true;
            assert_eq!(r(a, None).1, Some(R::SsoRequired));
        }
        let mut a = answer(403);
        a.retry_after = true;
        assert_eq!(r(a, None).0, S::RateLimited);
        let mut a = answer(403);
        a.rate_limit_exhausted = true;
        assert_eq!(r(a, None).0, S::RateLimited);
        assert_eq!(r(answer(429), None).0, S::RateLimited);
        for s in [500, 502, 503, 301, 418] {
            assert_eq!(r(answer(s), None), (S::Unreachable, None, Some(s)));
        }
    }

    #[test]
    fn only_a_refused_token_or_an_invisible_repository_blocks() {
        use RepoAccessState as S;
        for s in RepoAccessState::ALL {
            assert_eq!(
                state_blocks(*s),
                matches!(s, S::TokenInvalid | S::RepoNotVisible),
                "{s:?}"
            );
        }
    }

    #[test]
    fn the_expiry_header_is_read_in_both_forms() {
        assert_eq!(
            parse_expiry_header("2027-03-01 10:00:00 UTC"),
            Some(datetime!(2027-03-01 10:00 UTC))
        );
        assert_eq!(
            parse_expiry_header("2027-03-01 10:00:00 +0100"),
            Some(datetime!(2027-03-01 09:00 UTC))
        );
        assert_eq!(
            parse_expiry_header("2027-03-01 10:00:00 -0230"),
            Some(datetime!(2027-03-01 12:30 UTC))
        );
        for bad in [
            "",
            "2027-03-01",
            "2027-03-01 10:00 UTC",
            "2027-13-01 10:00:00 UTC",
            "2027-03-01 10:00:00 CET",
            "2027-03-01 10:00:00 +01",
            "2027-03-01 10:00:00 UTC extra",
        ] {
            assert_eq!(parse_expiry_header(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn expiry_warning_uses_the_reported_date_first() {
        let now = datetime!(2026-12-22 12:00 UTC);
        let soon = Some(datetime!(2026-12-30 0:00 UTC));
        let later = Some(datetime!(2027-06-01 0:00 UTC));
        assert_eq!(effective_expiry(later, soon), soon);
        assert_eq!(effective_expiry(later, None), later);
        assert!(expiry_warning(effective_expiry(later, soon), now));
        assert!(!expiry_warning(effective_expiry(soon, later), now));
        assert!(!expiry_warning(None, now));
    }
}
