//! `github.repo_access`, `github.credential_check` and `github.repo_access_daily`
//! (`docs/design/stage2.md` § 35.1, ADR 0052): the worker asks GitHub with a project's assigned
//! token whether the repository can be read, and stores the result on the project and the
//! credential. Only `https://api.github.com` is asked (every resolved address passes
//! `app_core::net_policy::check_address`); the token travels only in the `Authorization` header
//! of that request and never enters a scan container, a log line, an error or a stored result.
//!
//! | job | request | stores |
//! |---|---|---|
//! | `github.repo_access` | `GET /repos/{owner}/{repo}` | `projects.repo_access_*` ([`app_core::repo_access::classify`]) and the reported expiry |
//! | `github.credential_check` | `GET /user` | `check_status`, `check_details`, `last_checked_at`, `reported_expires_at`; then one `github.repo_access` per active project of the credential |
//! | `github.repo_access_daily` | none | one `github.credential_check` per credential in use; prunes old manual check rows |
//!
//! GitHub unreachable (network, TLS, 5xx, an unexpected answer) fails the attempt so the queue
//! retries with backoff; every other answer is stored and ends the job. A redirect is followed
//! only within the origin, at most 3 times; the response is read up to 64 KiB with a 10 s
//! timeout, and of a body only `permissions.pull` (repository) or `login` and `id` (`/user`) are
//! looked at.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context as _;
use api_types::audit::actions;
use api_types::ws::stage2_events;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::crypto::Keyring;
use app_core::domain::RepoAccessState;
use app_core::domain::jobs::{self as k, CredentialJob, ProjectJob};
use app_core::jobs::Job;
use app_core::repo::github_credentials;
use app_core::repo::projects::{self, AccessRecorded};
use app_core::repo_access::{self, Answer, Outcome};
use sqlx::PgPool;
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use crate::handlers::{JobContext, JobHandler};
use crate::repo_visibility::{HttpTransport, Response, parse_github_repo, same_origin};

/// Redirects followed within the origin (a renamed or transferred repository).
const MAX_REDIRECTS: usize = 3;
/// How often the repository, credential or token may change under a running check before the
/// attempt gives up.
const MAX_STALE_ROUNDS: usize = 3;

/// A GitHub token on its way to the request. `Debug` never shows it.
pub struct Token(String);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(«redacted»)")
    }
}

/// One answer of GitHub, or why there was none (the reason never holds the token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Answered {
        status: u16,
        response: ProbeResponse,
    },
    Unreachable(String),
}

/// The parts of an answer the checks read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResponse {
    /// Input of [`repo_access::classify`].
    pub answer: Answer,
    /// [`repo_access::TOKEN_EXPIRY_HEADER`], parsed.
    pub reported_expiry: Option<OffsetDateTime>,
    /// `login` of a `/user` 200 body that also holds a numeric `id`.
    pub login: Option<String>,
}

fn probe_response(r: &Response) -> ProbeResponse {
    let body: Option<serde_json::Value> = (r.status == 200)
        .then(|| serde_json::from_slice(&r.body_prefix).ok())
        .flatten();
    let pull_permission = body
        .as_ref()
        .and_then(|b| b.get("permissions"))
        .and_then(|p| p.get("pull"))
        .and_then(serde_json::Value::as_bool);
    let login = body.as_ref().and_then(|b| {
        b.get("id")?.as_u64()?;
        Some(b.get("login")?.as_str()?.to_owned())
    });
    ProbeResponse {
        answer: Answer {
            status: r.status,
            sso_header: r.header(repo_access::SSO_HEADER).is_some(),
            retry_after: r.header("retry-after").is_some(),
            rate_limit_exhausted: r
                .header("x-ratelimit-remaining")
                .is_some_and(|v| v.trim() == "0"),
            pull_permission,
        },
        reported_expiry: r
            .header(repo_access::TOKEN_EXPIRY_HEADER)
            .and_then(repo_access::parse_expiry_header),
        login,
    }
}

/// Asks the GitHub REST API with a token.
#[derive(Debug, Clone)]
pub struct AccessChecker {
    origin: Url,
    transport: HttpTransport,
}

impl AccessChecker {
    /// The production checker: [`repo_access::GITHUB_API_ORIGIN`], public addresses only.
    pub fn github() -> Self {
        Self {
            origin: Url::parse(repo_access::GITHUB_API_ORIGIN).expect("static URL"),
            transport: HttpTransport::production(),
        }
    }

    /// A checker for a local fake server (`http://127.0.0.1:<port>`). Tests only.
    #[cfg(test)]
    pub(crate) fn local(origin: &str) -> Self {
        Self {
            origin: Url::parse(origin).expect("test origin"),
            transport: HttpTransport::local(),
        }
    }

    /// `GET /repos/{owner}/{repo}` with the token; runs off the async runtime.
    pub async fn repo(self: &Arc<Self>, owner: &str, repo: &str, token: Token) -> Probe {
        self.get(format!("/repos/{owner}/{repo}"), token).await
    }

    /// `GET /user` with the token; runs off the async runtime.
    pub async fn user(self: &Arc<Self>, token: Token) -> Probe {
        self.get("/user".to_owned(), token).await
    }

    async fn get(self: &Arc<Self>, path: String, token: Token) -> Probe {
        let this = self.clone();
        match tokio::task::spawn_blocking(move || this.get_blocking(&path, &token)).await {
            Ok(p) => p,
            Err(e) => Probe::Unreachable(format!("check task failed: {e}")),
        }
    }

    fn get_blocking(&self, first_path: &str, token: &Token) -> Probe {
        // A token is header material: anything but visible ASCII would split the request.
        if token.0.is_empty() || !token.0.bytes().all(|b| b.is_ascii_graphic()) {
            return Probe::Unreachable("the stored token has an invalid format".into());
        }
        let headers = format!(
            "User-Agent: code-security-scan\r\nAccept: application/vnd.github+json\r\n\
             X-GitHub-Api-Version: 2022-11-28\r\nAuthorization: Bearer {}\r\n",
            token.0
        );
        let deadline = Instant::now() + self.transport.timeout * 2;
        // The path is built from a checked owner and name; the origin check is a second line.
        let mut url = match self.origin.join(first_path) {
            Ok(u) if same_origin(&u, &self.origin) => u,
            _ => return Probe::Unreachable("invalid request path".into()),
        };
        for _ in 0..=MAX_REDIRECTS {
            if Instant::now() >= deadline {
                return Probe::Unreachable("timed out".into());
            }
            let r = match self.transport.get(&url, &headers) {
                Ok(r) => r,
                Err(e) => return Probe::Unreachable(e),
            };
            if matches!(r.status, 301 | 302 | 307 | 308) {
                let Some(location) = r.location.as_deref().filter(|l| !l.is_empty()) else {
                    return Probe::Unreachable("redirect without a location".into());
                };
                match url.join(location) {
                    Ok(next) if same_origin(&next, &self.origin) => {
                        url = next;
                        continue;
                    }
                    // The token is never sent to another host.
                    Ok(_) => return Probe::Unreachable("redirect to another host refused".into()),
                    Err(_) => return Probe::Unreachable("invalid redirect location".into()),
                }
            }
            return Probe::Answered {
                status: r.status,
                response: probe_response(&r),
            };
        }
        Probe::Unreachable("too many redirects".into())
    }
}

/// The `github.repo_access` handler; also used by the scan's source phase before the clone.
pub struct RepoAccessJob {
    pub checker: Arc<AccessChecker>,
    pub keyring: Option<Arc<Keyring>>,
}

impl RepoAccessJob {
    pub fn github(keyring: Option<Arc<Keyring>>) -> Self {
        Self {
            checker: Arc::new(AccessChecker::github()),
            keyring,
        }
    }

    /// Checks one project with its assigned token and stores the result; `Ok(None)` when there
    /// is nothing to check (gone, archived, a benchmark project, no credential).
    pub async fn check_project(
        &self,
        pool: &PgPool,
        project_id: Uuid,
    ) -> anyhow::Result<Option<(Outcome, Option<String>)>> {
        let keyring = self
            .keyring
            .as_deref()
            .context("the worker has no master key (MASTER_KEY_FILE)")?;
        for _ in 0..MAX_STALE_ROUNDS {
            let (target, token) = {
                let mut conn = pool.acquire().await?;
                let Some(target) = projects::access_target(&mut conn, project_id).await? else {
                    return Ok(None);
                };
                let token = github_credentials::reveal_token_by_secret(
                    &mut conn,
                    keyring,
                    target.token_secret_id,
                )
                .await
                .map_err(|e| anyhow::anyhow!("the GitHub token could not be read: {e}"))?;
                (target, Token(token))
            };
            let probe = match parse_github_repo(&target.repo_url) {
                Some((owner, repo)) => self.checker.repo(&owner, &repo, token).await,
                None => Probe::Unreachable("repo_url is not a github.com repository".into()),
            };
            let now = OffsetDateTime::now_utc();
            let (outcome, reported, why) = match &probe {
                Probe::Answered { response, .. } => {
                    let reported = response.reported_expiry;
                    let known = repo_access::effective_expiry(
                        target.expires_at,
                        reported.or(target.reported_expires_at),
                    );
                    (
                        repo_access::classify(&response.answer, known, now),
                        reported,
                        None,
                    )
                }
                Probe::Unreachable(reason) => (Outcome::unreachable(), None, Some(reason.clone())),
            };
            let mut tx = pool.begin().await?;
            if let Some(at) = reported {
                github_credentials::record_reported_expiry(
                    &mut tx,
                    target.credential_id,
                    target.token_secret_id,
                    at,
                )
                .await?;
            }
            match repo_access::store_result(&mut tx, project_id, &target, outcome).await? {
                AccessRecorded::Stale => {
                    tx.rollback().await?;
                    continue;
                }
                AccessRecorded::Stored { .. } => {
                    tx.commit().await?;
                    return Ok(Some((outcome, why)));
                }
            }
        }
        anyhow::bail!(
            "the repository or credential changed {MAX_STALE_ROUNDS} times during the check"
        )
    }
}

#[async_trait::async_trait]
impl JobHandler for RepoAccessJob {
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let p: ProjectJob =
            serde_json::from_value(job.payload.clone()).context("invalid job payload")?;
        match self.check_project(&ctx.pool, p.project_id).await? {
            None => Ok(Some(
                serde_json::json!({ "skipped": "no github project with a credential" }),
            )),
            Some((o, why)) if o.state == RepoAccessState::Unreachable => {
                let reason = why.unwrap_or_else(|| {
                    format!("unexpected HTTP {}", o.http_status.unwrap_or_default())
                });
                // Stored as `unreachable`; failing the attempt makes the queue retry with backoff.
                tracing::warn!(project_id = %p.project_id, %reason, "repository access unknown");
                anyhow::bail!("GitHub could not be asked: {reason}")
            }
            Some((o, _)) => {
                if repo_access::state_blocks(o.state) {
                    tracing::info!(
                        project_id = %p.project_id,
                        state = o.state.as_str(),
                        reason = o.reason.map(|r| r.as_str()),
                        http_status = o.http_status,
                        "repository not accessible with the assigned token"
                    );
                }
                Ok(Some(serde_json::json!({
                    "state": o.state.as_str(),
                    "reason": o.reason.map(|r| r.as_str()),
                    "http_status": o.http_status,
                })))
            }
        }
    }
}

/// Stores `repo_not_visible` / `missing_permission_or_approval` after GitHub refused a clone
/// with the project's credential (§ 35.1; the REST check's 200 does not prove that a
/// fine-grained token may read Contents). Nothing is stored for a project without a credential.
pub async fn record_clone_refused(pool: &PgPool, project_id: Uuid) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let Some(target) = projects::access_target(&mut tx, project_id).await? else {
        return Ok(());
    };
    repo_access::store_result(&mut tx, project_id, &target, Outcome::clone_refused()).await?;
    tx.commit().await?;
    Ok(())
}

/// The token-level result of `GET /user`: `(check_status, check_details)`, or `None` when the
/// answer says nothing about the token (rate limited, unreachable, unexpected).
fn classify_user(
    status: u16,
    r: &ProbeResponse,
    known_expiry: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Option<(&'static str, serde_json::Value)> {
    let details = serde_json::json!({ "http_status": status });
    match status {
        200 => {
            let login = r.login.clone()?;
            Some((
                "ok",
                serde_json::json!({ "http_status": 200, "login": login }),
            ))
        }
        401 if known_expiry.is_some_and(|e| e <= now) => Some(("expired", details)),
        401 => Some(("invalid", details)),
        403 if r.answer.retry_after || r.answer.rate_limit_exhausted => None,
        403 => Some(("insufficient_permissions", details)),
        _ => None,
    }
}

/// The `github.credential_check` handler.
pub struct CredentialCheckJob {
    pub checker: Arc<AccessChecker>,
    pub keyring: Option<Arc<Keyring>>,
}

#[async_trait::async_trait]
impl JobHandler for CredentialCheckJob {
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let p: CredentialJob =
            serde_json::from_value(job.payload.clone()).context("invalid job payload")?;
        let keyring = self
            .keyring
            .as_deref()
            .context("the worker has no master key (MASTER_KEY_FILE)")?;
        let (secret_id, expires_at, reported_before, token) = {
            let mut conn = ctx.pool.acquire().await?;
            let Some((secret_id, expires_at, reported)) =
                github_credentials::check_target(&mut conn, p.credential_id).await?
            else {
                return Ok(Some(serde_json::json!({ "skipped": "credential gone" })));
            };
            let token = github_credentials::reveal_token_by_secret(&mut conn, keyring, secret_id)
                .await
                .map_err(|e| anyhow::anyhow!("the GitHub token could not be read: {e}"))?;
            (secret_id, expires_at, reported, Token(token))
        };
        let (status, response) = match self.checker.user(token).await {
            Probe::Answered { status, response } => (status, response),
            Probe::Unreachable(reason) => {
                tracing::warn!(credential_id = %p.credential_id, %reason, "token check failed");
                anyhow::bail!("GitHub could not be asked: {reason}")
            }
        };
        let known =
            repo_access::effective_expiry(expires_at, response.reported_expiry.or(reported_before));
        let Some((check, details)) =
            classify_user(status, &response, known, OffsetDateTime::now_utc())
        else {
            tracing::warn!(credential_id = %p.credential_id, http_status = status, "token check inconclusive");
            anyhow::bail!("GitHub gave no answer about the token (HTTP {status})")
        };
        let mut tx = ctx.pool.begin().await?;
        let Some(before) = github_credentials::record_check(
            &mut tx,
            p.credential_id,
            secret_id,
            check,
            &details,
            response.reported_expiry,
        )
        .await?
        else {
            // The token was replaced meanwhile: its own check is queued.
            tx.rollback().await?;
            return Ok(Some(serde_json::json!({ "skipped": "token replaced" })));
        };
        if before != check {
            audit::record(
                &mut *tx,
                &RequestContext::default(),
                &AuditEvent::new(Actor::system(), actions::GITHUB_CREDENTIAL_CHECK)
                    .target("github_credential", p.credential_id)
                    .summary(serde_json::json!({
                        "before": before,
                        "after": check,
                        "http_status": status,
                    })),
            )
            .await?;
        }
        let ids = projects::ids_with_credential(&mut tx, p.credential_id).await?;
        for id in &ids {
            app_core::jobs::enqueue(&mut *tx, &k::repo_access_job(*id)).await?;
        }
        app_core::events::publish(
            &mut tx,
            stage2_events::GITHUB_CREDENTIAL_ACCESS_UPDATED,
            None,
            serde_json::json!({ "credential_id": p.credential_id }),
        )
        .await?;
        tx.commit().await?;
        Ok(Some(serde_json::json!({
            "check_status": check,
            "projects": ids.len(),
        })))
    }
}

/// The `github.repo_access_daily` handler.
pub struct RepoAccessDaily;

#[async_trait::async_trait]
impl JobHandler for RepoAccessDaily {
    async fn run(&self, ctx: &JobContext, _job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let mut tx = ctx.pool.begin().await?;
        let ids = github_credentials::ids_in_use(&mut tx).await?;
        for id in &ids {
            app_core::jobs::enqueue(&mut *tx, &k::credential_check_job(*id)).await?;
        }
        let pruned = repo_access::prune_manual_checks(&mut tx).await?;
        tx.commit().await?;
        Ok(Some(serde_json::json!({
            "credentials": ids.len(),
            "manual_checks_pruned": pruned,
        })))
    }
}

/// Registers the handlers of § 35.1 (`github.repo_access`, `github.credential_check`,
/// `github.repo_access_daily`).
pub fn register(
    m: &mut HashMap<&'static str, Arc<dyn JobHandler>>,
    env: &Arc<crate::scan::ScanEnv>,
) {
    let checker = Arc::new(AccessChecker::github());
    m.insert(
        k::GITHUB_REPO_ACCESS,
        Arc::new(RepoAccessJob {
            checker: checker.clone(),
            keyring: env.keyring.clone(),
        }),
    );
    m.insert(
        k::GITHUB_CREDENTIAL_CHECK,
        Arc::new(CredentialCheckJob {
            checker,
            keyring: env.keyring.clone(),
        }),
    );
    m.insert(k::GITHUB_REPO_ACCESS_DAILY, Arc::new(RepoAccessDaily));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use app_core::domain::RepoAccessReason;
    use sqlx::postgres::PgPoolOptions;
    use sqlx::{Connection, Executor, PgConnection};

    /// A fine-grained token shape; every test asserts it never shows up outside the request.
    const TOKEN: &str = "github_pat_11TESTONLY0000secretvalue9999";

    struct FakeServer {
        origin: String,
        requests: Arc<Mutex<Vec<String>>>,
    }

    /// Serves `answers` in order, one per connection, on 127.0.0.1.
    fn fake_server(answers: Vec<String>) -> FakeServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for answer in answers {
                let Ok((mut s, _)) = listener.accept() else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&req).into_owned());
                let _ = s.write_all(answer.as_bytes());
            }
        });
        FakeServer { origin, requests }
    }

    fn answer(code: u16, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {code} X\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn repo_body(pull: bool) -> String {
        format!(
            r#"{{"id": 1, "full_name": "acme/shop", "private": true, "permissions": {{"admin": false, "push": false, "pull": {pull}}}}}"#
        )
    }

    fn token() -> Token {
        Token(TOKEN.to_owned())
    }

    /// One repository check against a fake answer, classified as the job does.
    async fn outcome_of(resp: String, known: Option<OffsetDateTime>) -> (Outcome, Probe, String) {
        let server = fake_server(vec![resp]);
        let checker = Arc::new(AccessChecker::local(&server.origin));
        let probe = checker.repo("acme", "shop", token()).await;
        let o = match &probe {
            Probe::Answered { response, .. } => repo_access::classify(
                &response.answer,
                known.or(response.reported_expiry),
                OffsetDateTime::now_utc(),
            ),
            Probe::Unreachable(_) => Outcome::unreachable(),
        };
        let req = server
            .requests
            .lock()
            .unwrap()
            .first()
            .cloned()
            .unwrap_or_default();
        (o, probe, req)
    }

    #[tokio::test]
    async fn every_answer_of_the_fake_server_maps_to_its_state() {
        use RepoAccessReason as R;
        use RepoAccessState as S;
        let cases: Vec<(String, S, Option<R>)> = vec![
            (answer(200, "", &repo_body(true)), S::Ok, None),
            (answer(200, "", r#"{"id": 1}"#), S::Ok, None),
            (
                answer(200, "", &repo_body(false)),
                S::RepoNotVisible,
                Some(R::MissingPermissionOrApproval),
            ),
            (
                answer(401, "", r#"{"message": "Bad credentials"}"#),
                S::TokenInvalid,
                None,
            ),
            (
                answer(
                    401,
                    "github-authentication-token-expiration: 2020-01-01 00:00:00 UTC\r\n",
                    "{}",
                ),
                S::TokenInvalid,
                Some(R::TokenExpired),
            ),
            (
                answer(404, "", r#"{"message": "Not Found"}"#),
                S::RepoNotVisible,
                Some(R::MissingPermissionOrApproval),
            ),
            (
                answer(
                    404,
                    "X-GitHub-SSO: required; url=https://github.com/orgs/acme/sso?authorization_request=x\r\n",
                    "{}",
                ),
                S::RepoNotVisible,
                Some(R::SsoRequired),
            ),
            (
                answer(403, "", r#"{"message": "Resource not accessible"}"#),
                S::RepoNotVisible,
                Some(R::MissingPermissionOrApproval),
            ),
            (
                answer(403, "X-RateLimit-Remaining: 0\r\n", "{}"),
                S::RateLimited,
                None,
            ),
            (
                answer(403, "Retry-After: 60\r\n", "{}"),
                S::RateLimited,
                None,
            ),
            (answer(429, "", "{}"), S::RateLimited, None),
            (answer(503, "", "{}"), S::Unreachable, None),
            ("garbage".to_owned(), S::Unreachable, None),
        ];
        for (resp, state, reason) in cases {
            let (o, _, req) = outcome_of(resp.clone(), None).await;
            assert_eq!((o.state, o.reason), (state, reason), "{resp}");
            if !req.is_empty() {
                assert!(
                    req.starts_with("GET /repos/acme/shop HTTP/1.1\r\n"),
                    "{req}"
                );
                assert!(req.contains(&format!("Authorization: Bearer {TOKEN}\r\n")));
            }
        }
        // A known expiry in the past turns a plain 401 into `token_expired`.
        let past = OffsetDateTime::now_utc() - time::Duration::days(1);
        let (o, _, _) = outcome_of(answer(401, "", "{}"), Some(past)).await;
        assert_eq!(o.reason, Some(R::TokenExpired));
        // The expiry header of a successful answer is read.
        let (o, probe, _) = outcome_of(
            answer(
                200,
                "github-authentication-token-expiration: 2027-03-01 10:00:00 +0100\r\n",
                &repo_body(true),
            ),
            None,
        )
        .await;
        assert_eq!(o.state, S::Ok);
        let Probe::Answered { response, .. } = probe else {
            panic!("answered")
        };
        assert_eq!(
            response.reported_expiry,
            Some(time::macros::datetime!(2027-03-01 09:00 UTC))
        );
    }

    #[tokio::test]
    async fn unreachable_redirects_and_bad_tokens_never_carry_the_token_elsewhere() {
        // Nothing listens on the port any more.
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let checker = Arc::new(AccessChecker::local(&format!("http://127.0.0.1:{port}")));
        let Probe::Unreachable(reason) = checker.repo("acme", "shop", token()).await else {
            panic!("unreachable")
        };
        assert!(!reason.contains(TOKEN));
        // A redirect to another host is refused: the token goes nowhere else.
        let server = fake_server(vec![answer(
            301,
            "Location: https://evil.example/repos/acme/shop\r\n",
            "",
        )]);
        let checker = Arc::new(AccessChecker::local(&server.origin));
        assert_eq!(
            checker.repo("acme", "shop", token()).await,
            Probe::Unreachable("redirect to another host refused".into())
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
        // A renamed repository: followed within the origin.
        let server = fake_server(vec![
            answer(301, "Location: /repositories/42\r\n", ""),
            answer(200, "", &repo_body(true)),
        ]);
        let checker = Arc::new(AccessChecker::local(&server.origin));
        let p = checker.repo("acme", "shop", token()).await;
        assert!(matches!(p, Probe::Answered { status: 200, .. }), "{p:?}");
        assert!(server.requests.lock().unwrap()[1].starts_with("GET /repositories/42 "));
        // A token that would split the request is never sent.
        let checker = Arc::new(AccessChecker::local("http://127.0.0.1:1"));
        let p = checker
            .repo("acme", "shop", Token("abc\r\nX-Evil: 1".into()))
            .await;
        assert_eq!(
            p,
            Probe::Unreachable("the stored token has an invalid format".into())
        );
        assert_eq!(format!("{:?}", token()), "Token(«redacted»)");
        // Production: HTTPS to api.github.com only.
        let c = AccessChecker::github();
        assert_eq!(c.origin.as_str(), "https://api.github.com/");
        assert!(!c.transport.allow_private_network);
    }

    #[test]
    fn user_answers_map_to_the_credential_status() {
        let now = OffsetDateTime::now_utc();
        let r = |status, login: Option<&str>, limited| ProbeResponse {
            answer: Answer {
                status,
                rate_limit_exhausted: limited,
                ..Answer::default()
            },
            reported_expiry: None,
            login: login.map(str::to_owned),
        };
        assert_eq!(
            classify_user(200, &r(200, Some("bot"), false), None, now)
                .unwrap()
                .0,
            "ok"
        );
        assert_eq!(classify_user(200, &r(200, None, false), None, now), None);
        assert_eq!(
            classify_user(401, &r(401, None, false), None, now)
                .unwrap()
                .0,
            "invalid"
        );
        let past = Some(now - time::Duration::days(1));
        assert_eq!(
            classify_user(401, &r(401, None, false), past, now)
                .unwrap()
                .0,
            "expired"
        );
        assert_eq!(
            classify_user(403, &r(403, None, false), None, now)
                .unwrap()
                .0,
            "insufficient_permissions"
        );
        assert_eq!(classify_user(403, &r(403, None, true), None, now), None);
        assert_eq!(classify_user(502, &r(502, None, false), None, now), None);
    }

    // --- with PostgreSQL, as `scanner_worker` -------------------------------------------------

    /// Collects every tracing event and span field of the test's thread.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<String>>);

    struct Fields<'a>(&'a Mutex<String>);

    impl tracing::field::Visit for Fields<'_> {
        fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
            let mut s = self.0.lock().unwrap();
            s.push_str(&format!("{}={v:?} ", f.name()));
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, a: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            a.record(&mut Fields(&self.0));
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, r: &tracing::span::Record<'_>) {
            r.record(&mut Fields(&self.0));
        }
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, e: &tracing::Event<'_>) {
            e.record(&mut Fields(&self.0));
            self.0.lock().unwrap().push('\n');
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    struct Db {
        admin_url: String,
        name: String,
        pool: PgPool,
        worker: PgPool,
    }

    impl Db {
        async fn create() -> Option<Self> {
            let admin_url = app_core::db::test_database_url()?;
            let mut admin = PgConnection::connect(&admin_url).await.unwrap();
            for role in ["scanner_owner", "scanner_app", "scanner_worker"] {
                let _ = admin
                    .execute(sqlx::AssertSqlSafe(format!(
                        "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') \
                         THEN CREATE ROLE {role} NOLOGIN; END IF; END $$"
                    )))
                    .await;
            }
            let name = format!("access_{}", Uuid::new_v4().simple());
            admin
                .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
                .await
                .unwrap();
            let mut url = Url::parse(&admin_url).unwrap();
            url.set_path(&format!("/{name}"));
            let pool = PgPoolOptions::new()
                .max_connections(3)
                .connect(url.as_str())
                .await
                .unwrap();
            app_core::db::migrate(&pool).await.unwrap();
            let worker = PgPoolOptions::new()
                .max_connections(3)
                .after_connect(|c, _| {
                    Box::pin(async move {
                        c.execute("SET ROLE scanner_worker").await?;
                        Ok(())
                    })
                })
                .connect(url.as_str())
                .await
                .unwrap();
            Some(Self {
                admin_url,
                name,
                pool,
                worker,
            })
        }

        async fn drop_db(self) {
            self.worker.close().await;
            self.pool.close().await;
            let mut admin = PgConnection::connect(&self.admin_url).await.unwrap();
            admin
                .execute(sqlx::AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                    self.name
                )))
                .await
                .unwrap();
        }
    }

    fn keyring() -> Arc<Keyring> {
        Arc::new(
            Keyring::new(
                "repo-test",
                "HefBh4+gAlRmTE7/uT//JCS8q3O4c98MiuhKoSSTOkA=",
                &[],
            )
            .unwrap(),
        )
    }

    fn job(kind: &str, payload: serde_json::Value) -> Job {
        Job {
            id: Uuid::new_v4(),
            queue: "default".into(),
            kind: kind.into(),
            payload,
            attempts: 1,
            max_attempts: 4,
            created_at: OffsetDateTime::now_utc(),
        }
    }

    async fn state_of(db: &Db, project: Uuid) -> (String, Option<String>, Option<i16>) {
        sqlx::query_as(
            "SELECT repo_access_state, repo_access_reason, repo_access_http_status FROM projects WHERE id = $1",
        )
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap()
    }

    /// End to end as the worker role: every stored outcome, the audit entries and events, the
    /// readiness transition back to ready, stale results, the credential check and the daily
    /// round; the token appears in no log line, error, job result, audit entry or stored row.
    #[tokio::test]
    async fn jobs_store_audit_publish_and_never_leak_the_token() {
        let Some(db) = Db::create().await else {
            return;
        };
        let capture = Capture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let keyring = keyring();
        let credential: Uuid = {
            let mut conn = db.pool.acquire().await.unwrap();
            let secret = app_core::secrets::create(
                &mut conn,
                &keyring,
                app_core::secrets::SecretPurpose::GithubToken,
                TOKEN.as_bytes(),
            )
            .await
            .unwrap();
            sqlx::query_scalar(
                "INSERT INTO github_credentials (name, token_secret_id, token_hint) \
                 VALUES ('ci', $1, '9999') RETURNING id",
            )
            .bind(secret)
            .fetch_one(&mut *conn)
            .await
            .unwrap()
        };
        let project: Uuid = sqlx::query_scalar(
            "INSERT INTO projects (slug, name, repo_url, github_credential_id) \
             VALUES ('shop', 'Shop', 'https://github.com/acme/shop', $1) RETURNING id",
        )
        .bind(credential)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        let ctx = JobContext {
            pool: db.worker.clone(),
            worker_id: "w-test".into(),
        };
        let handler = |origin: &str| RepoAccessJob {
            checker: Arc::new(AccessChecker::local(origin)),
            keyring: Some(keyring.clone()),
        };
        let run = |h: RepoAccessJob| {
            let ctx = &ctx;
            async move {
                h.run(
                    ctx,
                    &job(
                        k::GITHUB_REPO_ACCESS,
                        serde_json::json!({ "project_id": project }),
                    ),
                )
                .await
            }
        };
        let mut outputs = String::new();
        let mut listener = sqlx::postgres::PgListener::connect_with(&db.pool)
            .await
            .unwrap();
        listener.listen(app_core::events::CHANNEL).await.unwrap();

        // Waiting for the organisation's SSO authorisation: not visible, not ready.
        let server = fake_server(vec![answer(
            404,
            "X-GitHub-SSO: required; url=https://github.com/x\r\n",
            "{}",
        )]);
        let out = run(handler(&server.origin)).await.unwrap().unwrap();
        outputs.push_str(&out.to_string());
        assert_eq!(out["state"], "repo_not_visible");
        assert_eq!(
            state_of(&db, project).await,
            (
                "repo_not_visible".into(),
                Some("sso_required".into()),
                Some(404)
            )
        );
        let row = projects::find_active(&db.pool, project)
            .await
            .unwrap()
            .unwrap();
        assert!(!row.scan_ready() && row.access_blocks());
        let mut names = Vec::new();
        while let Ok(Ok(n)) =
            tokio::time::timeout(std::time::Duration::from_millis(500), listener.recv()).await
        {
            outputs.push_str(n.payload());
            names.push(app_core::events::parse(n.payload()).unwrap().spec.name);
        }
        assert!(
            names.contains(&stage2_events::PROJECT_REPO_ACCESS_UPDATED),
            "{names:?}"
        );
        assert!(
            names.contains(&stage2_events::GITHUB_CREDENTIAL_ACCESS_UPDATED),
            "{names:?}"
        );

        // Approved: ok, the reported expiry is stored, and the project became ready again (a
        // readiness transition: the automatic first scan is queued).
        let seq_before: i32 =
            sqlx::query_scalar("SELECT readiness_seq FROM projects WHERE id = $1")
                .bind(project)
                .fetch_one(&db.pool)
                .await
                .unwrap();
        let server = fake_server(vec![answer(
            200,
            "github-authentication-token-expiration: 2027-03-01 10:00:00 UTC\r\n",
            &repo_body(true),
        )]);
        let out = run(handler(&server.origin)).await.unwrap().unwrap();
        outputs.push_str(&out.to_string());
        assert_eq!(state_of(&db, project).await, ("ok".into(), None, Some(200)));
        let (reported, seq_after): (Option<OffsetDateTime>, i32) = sqlx::query_as(
            "SELECT g.reported_expires_at, p.readiness_seq FROM projects p \
             JOIN github_credentials g ON g.id = p.github_credential_id WHERE p.id = $1",
        )
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(
            reported,
            Some(time::macros::datetime!(2027-03-01 10:00 UTC))
        );
        assert_eq!(seq_after, seq_before + 1);

        // Revoked token whose reported expiry passed: token_invalid / token_expired.
        sqlx::query("UPDATE github_credentials SET reported_expires_at = now() - interval '1 day'")
            .execute(&db.pool)
            .await
            .unwrap();
        let server = fake_server(vec![answer(401, "", r#"{"message":"Bad credentials"}"#)]);
        run(handler(&server.origin)).await.unwrap();
        assert_eq!(
            state_of(&db, project).await,
            (
                "token_invalid".into(),
                Some("token_expired".into()),
                Some(401)
            )
        );
        // Rate limited: stored, the job ends (no retry).
        let server = fake_server(vec![answer(429, "Retry-After: 30\r\n", "{}")]);
        run(handler(&server.origin)).await.unwrap();
        assert_eq!(state_of(&db, project).await.0, "rate_limited");

        // GitHub unreachable: stored as unreachable and the attempt fails for a retry.
        let err = run(handler("http://127.0.0.1:1")).await.unwrap_err();
        let err_text = format!("{err:#}");
        assert!(err_text.contains("GitHub could not be asked"), "{err_text}");
        assert_eq!(state_of(&db, project).await.0, "unreachable");

        // Every change was audited by the system, without token data.
        let audits: Vec<String> = sqlx::query_scalar(
            "SELECT summary::text FROM audit_log WHERE action = $1 AND target_id = $2 ORDER BY id",
        )
        .bind(actions::PROJECT_REPO_ACCESS_CHANGE)
        .bind(project.to_string())
        .fetch_all(&db.pool)
        .await
        .unwrap();
        assert_eq!(audits.len(), 5, "{audits:?}");
        assert!(
            audits[0].contains("\"after\": \"repo_not_visible\""),
            "{}",
            audits[0]
        );

        // A result for a token that is no longer the credential's is never stored.
        let target = {
            let mut c = db.worker.acquire().await.unwrap();
            projects::access_target(&mut c, project)
                .await
                .unwrap()
                .unwrap()
        };
        let mut stale = target.clone();
        stale.token_secret_id = Uuid::new_v4();
        let mut c = db.worker.acquire().await.unwrap();
        let r = repo_access::store_result(&mut c, project, &stale, Outcome::clone_refused())
            .await
            .unwrap();
        assert_eq!(r, AccessRecorded::Stale);
        drop(c);
        assert_eq!(state_of(&db, project).await.0, "unreachable");

        // A clone GitHub refused with the credential stores repo_not_visible.
        record_clone_refused(&db.worker, project).await.unwrap();
        assert_eq!(
            state_of(&db, project).await,
            (
                "repo_not_visible".into(),
                Some("missing_permission_or_approval".into()),
                None
            )
        );

        // The scheduler skips a due run with the typed reason and re-checks an old failure.
        sqlx::query(
            "UPDATE projects SET repo_access_checked_at = now() - interval '1 hour' WHERE id = $1",
        )
        .bind(project)
        .execute(&db.pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM jobs")
            .execute(&db.pool)
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        sqlx::query(
            "INSERT INTO scan_schedules (project_id, cron, time_zone, next_run_at) \
             VALUES ($1, '0 3 * * *', 'UTC', $2)",
        )
        .bind(project)
        .bind(now - time::Duration::minutes(1))
        .execute(&db.pool)
        .await
        .unwrap();
        let tick = crate::scheduler::tick(&db.worker, now).await.unwrap();
        assert_eq!((tick.started.len(), tick.skipped), (0, 1));
        let skipped: String = sqlx::query_scalar(
            "SELECT summary->>'reason' FROM audit_log WHERE action = 'scan.schedule_skipped'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(skipped, "repository_not_accessible");
        let rechecks: i64 =
            sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = 'github.repo_access'")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(rechecks, 1);
        sqlx::query("DELETE FROM jobs")
            .execute(&db.pool)
            .await
            .unwrap();

        // The credential check: GET /user, the status and expiry stored, every project of the
        // credential re-checked, a changed status audited.
        let server = fake_server(vec![answer(
            200,
            "github-authentication-token-expiration: 2027-04-01 00:00:00 UTC\r\n",
            r#"{"login": "ci-bot", "id": 7}"#,
        )]);
        let check = CredentialCheckJob {
            checker: Arc::new(AccessChecker::local(&server.origin)),
            keyring: Some(keyring.clone()),
        };
        let out = check
            .run(
                &ctx,
                &job(
                    k::GITHUB_CREDENTIAL_CHECK,
                    serde_json::json!({ "credential_id": credential }),
                ),
            )
            .await
            .unwrap()
            .unwrap();
        outputs.push_str(&out.to_string());
        assert_eq!(out["check_status"], "ok");
        assert!(server.requests.lock().unwrap()[0].starts_with("GET /user HTTP/1.1"));
        let (status, reported): (String, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT check_status, reported_expires_at FROM github_credentials WHERE id = $1",
        )
        .bind(credential)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(status, "ok");
        assert_eq!(reported, Some(time::macros::datetime!(2027-04-01 0:00 UTC)));
        let queued: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs WHERE kind = 'github.repo_access' AND status = 'queued'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(queued, 1);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log WHERE action = $1")
                .bind(actions::GITHUB_CREDENTIAL_CHECK)
                .fetch_one(&db.pool)
                .await
                .unwrap(),
            1
        );

        // The daily round: one credential check per credential in use; old manual rows pruned.
        sqlx::query(
            "INSERT INTO repo_access_manual_checks (project_id, requested_at) \
             VALUES ($1, now() - interval '3 days'), ($1, now())",
        )
        .bind(project)
        .execute(&db.pool)
        .await
        .unwrap();
        let out = RepoAccessDaily
            .run(
                &ctx,
                &job(k::GITHUB_REPO_ACCESS_DAILY, serde_json::json!({})),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out["credentials"], 1);
        assert_eq!(out["manual_checks_pruned"], 1);

        // Nothing outside the request ever held the token.
        let logs = capture.0.lock().unwrap().clone();
        assert!(logs.contains("repository access unknown"), "{logs}");
        let stored: String = sqlx::query_scalar(
            "SELECT coalesce(string_agg(summary::text, ' '), '') FROM audit_log",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        let details: String = sqlx::query_scalar(
            "SELECT coalesce(check_details::text, '') FROM github_credentials WHERE id = $1",
        )
        .bind(credential)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        for (what, text) in [
            ("logs", &logs),
            ("error", &err_text),
            ("job results and events", &outputs),
            ("audit", &stored),
            ("check details", &details),
        ] {
            assert!(!text.contains(TOKEN), "{what} hold the token");
            assert!(
                !text.contains("secretvalue"),
                "{what} hold part of the token"
            );
        }
        drop(listener);
        db.drop_db().await;
    }
}
