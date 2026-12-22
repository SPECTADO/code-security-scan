//! `scan.source` and the per-replica source copies (§ 6.1, § 6.3, § 7.6, § 7.6a, § 20.3).
//!
//! - GitHub projects: a project **without** a credential re-runs the anonymous visibility check
//!   first (ADR 0039; `private_or_missing` fails the scan with `repository_not_public`, `unknown`
//!   with `repository_visibility_unknown`); with a credential the token goes into the clone's
//!   `http.extraheader` only ([`super::git`]); before the clone the token's access to the
//!   repository is checked fresh (ADR 0052: `token_invalid` or `repo_not_visible` fails the scan
//!   with `repository_not_accessible`), and a clone GitHub refuses stores `repo_not_visible`. The tree hash of the checked-out working tree is
//!   recorded in the phase detail; every other replica materialises the pinned commit itself and
//!   verifies it against that hash before an agent reads a file.
//! - Benchmark projects (`bench_local`) read `BENCH_APPS_DIR/<bench_app>` directly; the commit
//!   id is the first 40 hex characters of the tree hash (same content, same snapshot).
//! - A continuation (§ 32.6, ADR 0046) never resolves the branch: it materialises the pinned
//!   commit of the scan it continues (with that scan's fetched submodules) and requires the
//!   tree hash that scan recorded; anything else fails with `commit_unavailable`.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::Context as _;
use app_core::domain::{
    AgentGroup, DecisionMode, ProjectSourceKind, RepoAccessState, RepoVisibility, ScanErrorCode,
    ScanKind, ScanPhase, SubmoduleMode,
};
use app_core::repo::projects::{self, ProjectRow};
use app_core::repo::scans::{self, ScanRow, SubmoduleRow};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use super::ScanEnv;
use super::state::Outcome;

/// What a source provider needs to fetch a GitHub repository.
#[derive(Clone)]
pub struct SourceRequest {
    pub owner: String,
    pub repo: String,
    pub branch: String,
    /// The GitHub token (credential projects only). Never logged.
    pub token: Option<String>,
    pub submodules: SubmoduleMode,
    pub max_bytes: u64,
    pub max_files: u64,
    pub timeout: std::time::Duration,
}

impl std::fmt::Debug for SourceRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourceRequest")
            .field("owner", &self.owner)
            .field("repo", &self.repo)
            .field("branch", &self.branch)
            .field("token", &self.token.as_ref().map(|_| "«redacted»"))
            .field("submodules", &self.submodules)
            .finish()
    }
}

/// A fetched working tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    pub commit_sha: String,
    pub submodules: Vec<SubmoduleRow>,
}

/// Why a fetch failed.
#[derive(Debug)]
pub enum SourceError {
    /// GitHub refused the repository (missing, private, bad credential).
    NotAccessible(String),
    /// Over `SCAN_MAX_REPO_BYTES` / `SCAN_MAX_FILES`.
    TooLarge(String),
    /// Any other failure (network, git error, timeout).
    Failed(String),
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SourceError::NotAccessible(m) => write!(f, "repository not accessible: {m}"),
            SourceError::TooLarge(m) => write!(f, "repository too large: {m}"),
            SourceError::Failed(m) => write!(f, "fetch failed: {m}"),
        }
    }
}

impl std::error::Error for SourceError {}

/// Fetches repositories (production: [`super::git::GitSource`]).
#[async_trait::async_trait]
pub trait SourceProvider: Send + Sync {
    /// Clones `req.branch` into the empty directory `dest`, handles submodules (D12) and
    /// removes every `.git`.
    async fn fetch(&self, req: &SourceRequest, dest: &Path) -> Result<Fetched, SourceError>;
    /// Materialises `commit_sha` (and the fetched submodules) into `dest` on another replica.
    async fn fetch_pinned(
        &self,
        req: &SourceRequest,
        commit_sha: &str,
        submodules: &[SubmoduleRow],
        dest: &Path,
    ) -> Result<(), SourceError>;
}

/// The GitHub checks before a clone: the anonymous visibility check of ADR 0039 (production:
/// `RepoVisibilityJob::check_project`) and the access check with the assigned token of ADR 0052
/// (production: `RepoAccessJob::check_project`).
#[async_trait::async_trait]
pub trait VisibilityCheck: Send + Sync {
    /// Checks and stores the project's visibility; `None` when there is nothing to check.
    async fn check(
        &self,
        pool: &PgPool,
        project_id: Uuid,
    ) -> anyhow::Result<Option<RepoVisibility>>;

    /// Checks and stores the access with the project's assigned credential (§ 35.1); `None`
    /// when there is nothing to check or no check is wired (the default, used by test fakes).
    async fn check_access(
        &self,
        env: &ScanEnv,
        project_id: Uuid,
    ) -> anyhow::Result<Option<RepoAccessState>> {
        let _ = (env, project_id);
        Ok(None)
    }
}

#[async_trait::async_trait]
impl VisibilityCheck for crate::repo_visibility::RepoVisibilityJob {
    async fn check(
        &self,
        pool: &PgPool,
        project_id: Uuid,
    ) -> anyhow::Result<Option<RepoVisibility>> {
        Ok(self
            .check_project(pool, project_id)
            .await?
            .map(|p| p.visibility()))
    }

    async fn check_access(
        &self,
        env: &ScanEnv,
        project_id: Uuid,
    ) -> anyhow::Result<Option<RepoAccessState>> {
        let job = crate::repo_access::RepoAccessJob::github(env.keyring.clone());
        Ok(job
            .check_project(&env.pool, project_id)
            .await?
            .map(|(o, _)| o.state))
    }
}

/// The scan's scratch directory on this replica.
pub fn scratch_dir(env: &ScanEnv, scan_id: Uuid) -> PathBuf {
    env.cfg.scratch_dir.join(scan_id.to_string())
}

fn tree_marker(env: &ScanEnv, scan_id: Uuid) -> PathBuf {
    scratch_dir(env, scan_id).join("tree.sha256")
}

/// The benchmark app directory (`projects.bench_app` under `BENCH_APPS_DIR`); refuses names
/// that are not plain slugs and symbolic links.
pub fn bench_dir(env: &ScanEnv, app: Option<&str>) -> anyhow::Result<PathBuf> {
    let base = env
        .cfg
        .bench_apps_dir
        .as_ref()
        .context("BENCH_APPS_DIR is not set on this worker")?;
    let app = app.context("benchmark project without an app")?;
    anyhow::ensure!(
        !app.is_empty()
            && app.len() <= 64
            && app
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "invalid benchmark app name"
    );
    let dir = base.join(app);
    let meta = std::fs::symlink_metadata(&dir).context("benchmark app not found")?;
    anyhow::ensure!(
        meta.is_dir(),
        "benchmark app is not a directory (symbolic links are refused)"
    );
    Ok(dir)
}

/// Reads `projects.bench_app` (not in [`ProjectRow`]).
pub async fn load_bench_app(pool: &PgPool, project_id: Uuid) -> anyhow::Result<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT bench_app FROM projects WHERE id = $1")
            .bind(project_id)
            .fetch_optional(pool)
            .await?
            .flatten(),
    )
}

/// Content hash of a working tree ([`app_core::tree::hash`], shared with `scanctl bench run`,
/// which checks that the tree a bench scan read is the suite's).
pub fn tree_hash(root: &Path, max_files: u64, max_bytes: u64) -> anyhow::Result<TreeStats> {
    Ok(app_core::tree::hash(root, max_files, max_bytes)?)
}

pub use app_core::tree::TreeStats;

/// A repository-relative path that stays inside the tree: no absolute path, no `..`, no NUL.
pub fn safe_relative(rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.len() > 1024 {
        return None;
    }
    let p = Path::new(rel);
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(x) => out.push(x),
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

/// Reads a text file of the tree without following symbolic links anywhere on the way (capped
/// at 4 MiB); `None` when it does not exist, escapes the tree or is not a regular file.
pub fn read_text(root: &Path, rel: &str) -> Option<String> {
    let rel = safe_relative(rel)?;
    let mut cur = root.to_path_buf();
    for c in rel.components() {
        cur.push(c);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
    }
    let meta = std::fs::symlink_metadata(&cur).ok()?;
    if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
        return None;
    }
    let bytes = std::fs::read(&cur).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The root of the scan's source on this replica: the benchmark app directory, the clone made
/// by `scan.source` here, or a copy of the pinned commit fetched now and verified against the
/// recorded tree hash (§ 6.3).
pub async fn root(env: &ScanEnv, scan: &ScanRow) -> anyhow::Result<PathBuf> {
    let rt = env.runtime.get_plain(scan.id);
    let mut guard = rt.source.lock().await;
    if let Some(p) = guard.as_ref() {
        return Ok(p.clone());
    }
    let project = projects::find_active(&env.pool, scan.project_id)
        .await?
        .context("project not found")?;
    if project.source_kind == ProjectSourceKind::BenchLocal.as_str() {
        let app = load_bench_app(&env.pool, project.id).await?;
        let dir = bench_dir(env, app.as_deref())?;
        *guard = Some(dir.clone());
        return Ok(dir);
    }
    let mut conn = env.pool.acquire().await?;
    let detail = scans::phase(&mut conn, scan.id, ScanPhase::Source)
        .await?
        .map(|p| p.detail)
        .unwrap_or_default();
    drop(conn);
    let expected = detail
        .get("tree_hash")
        .and_then(|v| v.as_str())
        .context("the source phase recorded no tree hash")?
        .to_owned();
    let dir = scratch_dir(env, scan.id).join("src");
    let marker = tree_marker(env, scan.id);
    if tokio::fs::read_to_string(&marker).await.ok().as_deref() == Some(expected.as_str())
        && tokio::fs::metadata(&dir).await.is_ok_and(|m| m.is_dir())
    {
        *guard = Some(dir.clone());
        return Ok(dir);
    }
    // Another replica: fetch the pinned commit and verify it.
    let commit = scan
        .commit_sha
        .clone()
        .context("the scan has no commit yet")?;
    let req = request_for(env, &project, scan).await?;
    let subs = scans::submodules(&env.pool, scan.id).await?;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    tokio::fs::create_dir_all(&dir).await?;
    env.sources
        .fetch_pinned(&req, &commit, &subs, &dir)
        .await
        .map_err(|e| anyhow::anyhow!("materialising the pinned commit: {e}"))?;
    let stats = tree_hash(&dir, env.cfg.max_files, env.cfg.max_repo_bytes)?;
    anyhow::ensure!(
        stats.hash == expected,
        "the pinned commit does not match the recorded tree hash"
    );
    tokio::fs::write(&marker, &expected).await?;
    *guard = Some(dir.clone());
    Ok(dir)
}

async fn request_for(
    env: &ScanEnv,
    project: &ProjectRow,
    scan: &ScanRow,
) -> anyhow::Result<SourceRequest> {
    let (owner, repo) = crate::repo_visibility::parse_github_repo(&project.repo_url)
        .context("repo_url is not a github.com repository")?;
    let token = match project.github_credential_id {
        Some(id) => {
            let mut conn = env.pool.acquire().await?;
            Some(
                app_core::repo::github_credentials::reveal_token(&mut conn, env.keyring()?, id)
                    .await?,
            )
        }
        None => None,
    };
    Ok(SourceRequest {
        owner,
        repo,
        branch: scan.branch.clone(),
        token,
        submodules: scan.config().submodules,
        max_bytes: env.cfg.max_repo_bytes,
        max_files: env.cfg.max_files,
        timeout: env.timing.clone_timeout,
    })
}

/// Deletes this replica's copies of scans that are no longer queued or running (§ 6.3).
pub async fn sweep_copies(env: &ScanEnv) -> anyhow::Result<usize> {
    let Ok(mut read) = tokio::fs::read_dir(&env.cfg.scratch_dir).await else {
        return Ok(0);
    };
    let mut ids: Vec<Uuid> = Vec::new();
    // Like std's iterator, the listing ends at the first error.
    while let Ok(Some(e)) = read.next_entry().await {
        if let Some(id) = e.file_name().to_str().and_then(|n| Uuid::parse_str(n).ok()) {
            ids.push(id);
        }
    }
    if ids.is_empty() {
        return Ok(0);
    }
    let active = scans::active_among(&env.pool, &ids).await?;
    let mut removed = 0;
    for id in ids.into_iter().filter(|i| !active.contains(i)) {
        if tokio::fs::remove_dir_all(scratch_dir(env, id))
            .await
            .is_ok()
        {
            removed += 1;
        }
        env.runtime.forget(id);
        env.agents.release(id);
    }
    Ok(removed)
}

/// File names that look like benchmark answer keys never enter a scan (§ 20.3).
fn key_like(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "keys" || n.contains("answer") || n.ends_with(".key.toml") || n == "key.toml"
}

fn assert_no_key_files(root: &Path) -> anyhow::Result<()> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            anyhow::ensure!(
                !key_like(&name),
                "the benchmark app contains a key-like file name"
            );
            if std::fs::symlink_metadata(e.path())?.is_dir() {
                stack.push(e.path());
            }
        }
    }
    Ok(())
}

/// Models (D6): resolved once, recorded, checked before anything is cloned. `Some` is the
/// failure outcome (`no_usable_models`).
async fn resolve_models(
    env: &Arc<ScanEnv>,
    scan: &ScanRow,
    project_id: uuid::Uuid,
) -> anyhow::Result<Option<Outcome>> {
    let mut snapshot = env.models.snapshot(&env.pool, project_id).await?;
    // Decision layer (§ 18): with mode `off` the `decision` group is not used at all, so no
    // question is asked (and paid for). `active` runs as `shadow`: the worker records the
    // answers in the first-pass task results but does not reorder yet (§ 29.1 item 26).
    // A quick or targeted scan has no Planner or first pass, so it never asks the decision
    // layer (§ 36.1: decision layer off).
    let decision_mode = match scan.config().decision_mode {
        _ if matches!(scan.kind, ScanKind::Quick | ScanKind::Targeted) => {
            snapshot.groups.retain(|g| g.group != AgentGroup::Decision);
            DecisionMode::Off
        }
        DecisionMode::Off => {
            snapshot.groups.retain(|g| g.group != AgentGroup::Decision);
            DecisionMode::Off
        }
        _ if !snapshot.has(AgentGroup::Decision) => DecisionMode::Off,
        _ => DecisionMode::Shadow,
    };
    let needed: &[AgentGroup] = match scan.kind {
        ScanKind::Full => &[AgentGroup::Hunters, AgentGroup::Critic],
        ScanKind::Reverify => &[AgentGroup::Critic],
        // A quick scan verifies analyser hits and reports (§ 6.8): no hunters.
        ScanKind::Quick => &[AgentGroup::Critic, AgentGroup::Reporter],
        // A targeted scan adds the pack questions, asked by the hunters (§ 36.1).
        ScanKind::Targeted => &[
            AgentGroup::Critic,
            AgentGroup::Reporter,
            AgentGroup::Hunters,
        ],
        ScanKind::ToolsOnly => &[],
    };
    if let Some(g) = needed.iter().find(|g| !snapshot.has(**g)) {
        return Ok(Some(Outcome::fail(
            ScanErrorCode::NoUsableModels,
            &format!("no usable model is configured for the {g} group"),
        )));
    }
    {
        let mut conn = env.pool.acquire().await?;
        scans::merge_config_snapshot(
            &mut conn,
            scan.id,
            &json!({
                "models": snapshot,
                "decision_mode_applied": decision_mode,
                "prompts": agents::prompts::manifest(),
                "indexer_version": indexer::INDEXER_VERSION,
                "severity_rule_version": app_core::findings::severity::SEVERITY_RULE_VERSION,
                "seed": 0x0043_5353,
            }),
        )
        .await?;
    }
    Ok(None)
}

/// The body of `scan.source`.
pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let Some(project) = projects::find_active(&env.pool, scan.project_id).await? else {
        return Ok(Outcome::fail(
            ScanErrorCode::Internal,
            "the project was archived or deleted",
        ));
    };

    // A tools-only scan (§ 6.9, ADR 0042) calls no model: no model is resolved, required or
    // recorded, and it starts without any LLM provider configured.
    if scan.kind == ScanKind::ToolsOnly {
        let mut conn = env.pool.acquire().await?;
        scans::merge_config_snapshot(
            &mut conn,
            scan.id,
            &json!({
                "decision_mode_applied": DecisionMode::Off,
                "indexer_version": indexer::INDEXER_VERSION,
                "severity_rule_version": app_core::findings::severity::SEVERITY_RULE_VERSION,
            }),
        )
        .await?;
    } else if let Some(failed) = resolve_models(env, scan, project.id).await? {
        return Ok(failed);
    }

    // § 32.6: the tree a continuation must see (the earlier link's recorded hash).
    let pinned = match scan.continues_scan_id {
        Some(earlier) => match pinned_tree(env, scan, earlier).await? {
            Ok(p) => Some(p),
            Err(failed) => return Ok(failed),
        },
        None => None,
    };

    if project.source_kind == ProjectSourceKind::BenchLocal.as_str() {
        let app = load_bench_app(&env.pool, project.id).await?;
        let dir = match bench_dir(env, app.as_deref()) {
            Ok(d) => d,
            Err(e) => return Ok(Outcome::fail(ScanErrorCode::CloneFailed, &e.to_string())),
        };
        assert_no_key_files(&dir)?;
        let stats = match tree_hash(&dir, env.cfg.max_files, env.cfg.max_repo_bytes) {
            Ok(s) => s,
            Err(e) => {
                return Ok(Outcome::fail(
                    ScanErrorCode::RepositoryTooLarge,
                    &e.to_string(),
                ));
            }
        };
        let commit = stats.hash[..40].to_owned();
        if let Some(p) = &pinned
            && (stats.hash != p.tree_hash || !stats.hash.starts_with(&p.commit_sha))
        {
            return Ok(commit_unavailable());
        }
        let mut conn = env.pool.acquire().await?;
        scans::set_commit(&mut conn, scan.id, &commit).await?;
        scans::record_submodules(&mut conn, scan.id, &[]).await?;
        return Ok(Outcome::done(json!({
            "tree_hash": stats.hash, "files": stats.files, "bytes": stats.bytes,
            "source": "bench_local",
        })));
    }

    // GitHub (ADR 0039): credential-less projects are re-checked at every scan start.
    let anonymous = project.github_credential_id.is_none();
    if anonymous {
        match env.visibility.check(&env.pool, project.id).await {
            Ok(Some(RepoVisibility::Public)) => {}
            Ok(Some(RepoVisibility::PrivateOrMissing)) => {
                return Ok(Outcome::fail(
                    ScanErrorCode::RepositoryNotPublic,
                    "the repository is not public and the project has no GitHub credential",
                ));
            }
            Ok(_) | Err(_) => {
                return Ok(Outcome::fail(
                    ScanErrorCode::RepositoryVisibilityUnknown,
                    "GitHub could not confirm that the repository is public",
                ));
            }
        }
    }
    // ADR 0052 (§ 35.1): with a credential, a fresh access check before the clone. Only a
    // refused token or an invisible repository stops here; GitHub unreachable or rate limited
    // leaves the decision to the clone.
    if !anonymous {
        match env.visibility.check_access(env, project.id).await {
            Ok(Some(state)) if app_core::repo_access::state_blocks(state) => {
                return Ok(Outcome::fail(
                    ScanErrorCode::RepositoryNotAccessible,
                    "the project's GitHub token cannot read the repository",
                ));
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(scan_id = %scan.id, error = %e, "repository access check failed");
            }
        }
    }
    let req = match request_for(env, &project, scan).await {
        Ok(r) => r,
        Err(e) => return Ok(Outcome::fail(ScanErrorCode::CloneFailed, &e.to_string())),
    };
    let base = scratch_dir(env, scan.id);
    let dir = base.join("src");
    let _ = tokio::fs::remove_dir_all(&dir).await;
    let _ = tokio::fs::remove_file(tree_marker(env, scan.id)).await;
    tokio::fs::create_dir_all(&dir).await?;
    if let Some(p) = pinned {
        return fetch_pinned_tree(env, scan, &project, anonymous, &req, &dir, p).await;
    }
    let fetched = match env.sources.fetch(&req, &dir).await {
        Ok(f) => f,
        Err(SourceError::NotAccessible(m)) => {
            if anonymous {
                let mut conn = env.pool.acquire().await?;
                let _ = projects::record_visibility(
                    &mut conn,
                    project.id,
                    &project.repo_url,
                    RepoVisibility::PrivateOrMissing,
                )
                .await;
            } else if let Err(e) =
                crate::repo_access::record_clone_refused(&env.pool, project.id).await
            {
                // § 35.1: the token passed the REST check but may not read Contents.
                tracing::warn!(scan_id = %scan.id, error = %e, "access result not stored");
            }
            tracing::warn!(scan_id = %scan.id, reason = %m, "repository not accessible");
            return Ok(Outcome::fail(
                ScanErrorCode::RepositoryNotAccessible,
                "GitHub refused the repository",
            ));
        }
        Err(SourceError::TooLarge(m)) => {
            return Ok(Outcome::fail(ScanErrorCode::RepositoryTooLarge, &m));
        }
        Err(SourceError::Failed(m)) => {
            tracing::warn!(scan_id = %scan.id, reason = %m, "clone failed");
            return Ok(Outcome::fail(
                ScanErrorCode::CloneFailed,
                "git clone failed",
            ));
        }
    };
    let stats = match tree_hash(&dir, env.cfg.max_files, env.cfg.max_repo_bytes) {
        Ok(s) => s,
        Err(e) => {
            return Ok(Outcome::fail(
                ScanErrorCode::RepositoryTooLarge,
                &e.to_string(),
            ));
        }
    };
    tokio::fs::write(tree_marker(env, scan.id), &stats.hash).await?;
    let mut conn = env.pool.acquire().await?;
    scans::set_commit(&mut conn, scan.id, &fetched.commit_sha).await?;
    scans::record_submodules(&mut conn, scan.id, &fetched.submodules).await?;
    Ok(Outcome::done(json!({
        "tree_hash": stats.hash, "files": stats.files, "bytes": stats.bytes,
        "submodules": fetched.submodules.len(), "anonymous": anonymous,
    })))
}

/// What a continuation must fetch: the earlier link's commit, tree hash and submodules.
struct PinnedTree {
    commit_sha: String,
    tree_hash: String,
    submodules: Vec<SubmoduleRow>,
}

fn commit_unavailable() -> Outcome {
    Outcome::fail(
        ScanErrorCode::CommitUnavailable,
        "the commit of the scan being continued is no longer in the repository; start a new \
         scan instead",
    )
}

/// The pinned tree of a continuation, or the failure outcome when the earlier link recorded no
/// commit or tree hash (nothing to compare with).
async fn pinned_tree(
    env: &ScanEnv,
    scan: &ScanRow,
    earlier_id: Uuid,
) -> anyhow::Result<Result<PinnedTree, Outcome>> {
    let earlier = scans::get(&env.pool, earlier_id).await?;
    let mut conn = env.pool.acquire().await?;
    let hash = scans::phase(&mut conn, earlier_id, ScanPhase::Source)
        .await?
        .and_then(|p| {
            p.detail
                .get("tree_hash")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        });
    drop(conn);
    let commit = scan
        .commit_sha
        .clone()
        .or_else(|| earlier.as_ref().and_then(|e| e.commit_sha.clone()));
    let (Some(commit_sha), Some(tree_hash)) = (commit, hash) else {
        return Ok(Err(commit_unavailable()));
    };
    Ok(Ok(PinnedTree {
        commit_sha,
        tree_hash,
        submodules: scans::submodules(&env.pool, earlier_id).await?,
    }))
}

/// `scan.source` of a continuation of a GitHub project: the pinned commit, never the branch.
async fn fetch_pinned_tree(
    env: &ScanEnv,
    scan: &ScanRow,
    project: &ProjectRow,
    anonymous: bool,
    req: &SourceRequest,
    dir: &Path,
    p: PinnedTree,
) -> anyhow::Result<Outcome> {
    match env
        .sources
        .fetch_pinned(req, &p.commit_sha, &p.submodules, dir)
        .await
    {
        Ok(()) => {}
        Err(SourceError::NotAccessible(m)) => {
            if anonymous {
                let mut conn = env.pool.acquire().await?;
                let _ = projects::record_visibility(
                    &mut conn,
                    project.id,
                    &project.repo_url,
                    RepoVisibility::PrivateOrMissing,
                )
                .await;
            } else if let Err(e) =
                crate::repo_access::record_clone_refused(&env.pool, project.id).await
            {
                // § 35.1: the token passed the REST check but may not read Contents.
                tracing::warn!(scan_id = %scan.id, error = %e, "access result not stored");
            }
            tracing::warn!(scan_id = %scan.id, reason = %m, "repository not accessible");
            return Ok(Outcome::fail(
                ScanErrorCode::RepositoryNotAccessible,
                "GitHub refused the repository",
            ));
        }
        Err(SourceError::TooLarge(m)) => {
            return Ok(Outcome::fail(ScanErrorCode::RepositoryTooLarge, &m));
        }
        Err(SourceError::Failed(m)) => {
            // The repository answered but the commit is gone (force-push, deleted branch).
            tracing::warn!(scan_id = %scan.id, reason = %m, "pinned commit not fetched");
            return Ok(commit_unavailable());
        }
    }
    let stats = match tree_hash(dir, env.cfg.max_files, env.cfg.max_repo_bytes) {
        Ok(s) => s,
        Err(e) => {
            return Ok(Outcome::fail(
                ScanErrorCode::RepositoryTooLarge,
                &e.to_string(),
            ));
        }
    };
    if stats.hash != p.tree_hash {
        tracing::warn!(scan_id = %scan.id, "the pinned commit's tree differs from the earlier scan's");
        return Ok(commit_unavailable());
    }
    tokio::fs::write(tree_marker(env, scan.id), &stats.hash).await?;
    let mut conn = env.pool.acquire().await?;
    scans::set_commit(&mut conn, scan.id, &p.commit_sha).await?;
    scans::record_submodules(&mut conn, scan.id, &p.submodules).await?;
    Ok(Outcome::done(json!({
        "tree_hash": stats.hash, "files": stats.files, "bytes": stats.bytes,
        "submodules": p.submodules.len(), "anonymous": anonymous, "pinned": true,
        "continues_scan_id": scan.continues_scan_id,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_never_escape() {
        assert!(safe_relative("src/a.ts").is_some());
        assert!(safe_relative("./src/a.ts").is_some());
        for bad in ["", "/etc/passwd", "../x", "a/../../b", "a\0b"] {
            assert!(safe_relative(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn tree_hash_is_stable_ignores_git_and_sees_changes() {
        let d = std::env::temp_dir().join(format!("css-wp5-tree-{}", Uuid::new_v4()));
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::write(d.join("src/a.ts"), "x").unwrap();
        std::fs::write(d.join(".git/HEAD"), "ref").unwrap();
        let a = tree_hash(&d, 10, 1000).unwrap();
        std::fs::write(d.join(".git/HEAD"), "other").unwrap();
        assert_eq!(tree_hash(&d, 10, 1000).unwrap().hash, a.hash);
        std::fs::write(d.join("src/a.ts"), "y").unwrap();
        assert_ne!(tree_hash(&d, 10, 1000).unwrap().hash, a.hash);
        assert!(tree_hash(&d, 0, 1000).is_err());
        assert!(tree_hash(&d, 10, 0).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", d.join("src/link")).unwrap();
            assert!(read_text(&d, "src/link").is_none());
            assert_eq!(read_text(&d, "src/a.ts").as_deref(), Some("y"));
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
