//! The hardened `git` invocations of § 7.6 and submodule handling (ADR 0038 D12).
//!
//! The token travels only in an `http.extraheader` passed through `GIT_CONFIG_COUNT/KEY/VALUE`
//! (never in a URL, never in `.git/config`); every run uses `GIT_CONFIG_NOSYSTEM=1`, a fresh empty
//! `HOME`, hooks and fsmonitor off, `file`/`ext` protocols refused, no submodule recursion, no LFS
//! smudge and no prompts. Only canonical `https://github.com/<owner>/<repo>` URLs built here are
//! ever passed to git; the repository's own URL strings never are. `.gitmodules` is parsed here
//! (never `git submodule`, which would honour options from the repository).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use app_core::domain::{SubmoduleMode, SubmoduleStatus};
use app_core::repo::scans::SubmoduleRow;
use base64::Engine as _;
use tokio::io::AsyncReadExt as _;

use super::source::{Fetched, SourceError, SourceProvider, SourceRequest, safe_relative};

/// The production source provider (the `git` binary of the worker image).
#[derive(Debug, Clone)]
pub struct GitSource {
    pub git: PathBuf,
}

impl Default for GitSource {
    fn default() -> Self {
        Self {
            git: PathBuf::from("git"),
        }
    }
}

/// `https://github.com/<owner>/<repo>` for validated names.
pub fn canonical_url(owner: &str, repo: &str) -> Option<String> {
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    (ok(owner) && ok(repo)).then(|| format!("https://github.com/{owner}/{repo}"))
}

/// A branch name git accepts as a value (no option injection, no revision syntax).
pub fn valid_branch(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 255
        && !b.starts_with('-')
        && !b.contains("..")
        && !b.contains("@{")
        && !b.ends_with('/')
        && !b.ends_with(".lock")
        && b.bytes().all(|c| {
            c.is_ascii_graphic() && !matches!(c, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
}

fn valid_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// One entry of `.gitmodules`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitmodulesEntry {
    pub path: String,
    pub url: String,
}

/// Parses `.gitmodules` (git-config syntax: `[submodule "name"]` sections with `path` and `url`).
/// Anything it does not understand is ignored; values are data only.
pub fn parse_gitmodules(text: &str) -> Vec<GitmodulesEntry> {
    let mut out = Vec::new();
    let mut cur: Option<(Option<String>, Option<String>)> = None;
    let flush = |cur: &mut Option<(Option<String>, Option<String>)>,
                 out: &mut Vec<GitmodulesEntry>| {
        if let Some((Some(path), Some(url))) = cur.take() {
            out.push(GitmodulesEntry { path, url });
        }
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            flush(&mut cur, &mut out);
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("[submodule") {
                cur = Some((None, None));
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim().trim_matches('"').to_owned();
        if let Some((path, url)) = cur.as_mut() {
            match k.as_str() {
                "path" => *path = Some(v.trim_end_matches('/').to_owned()),
                "url" => *url = Some(v),
                _ => {}
            }
        }
    }
    flush(&mut cur, &mut out);
    out
}

/// Where a submodule URL points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmoduleTarget {
    Github { owner: String, repo: String },
    Other { host: Option<String> },
}

/// Classifies a submodule URL; relative URLs resolve against the project's own repository.
pub fn classify_url(url: &str, project_owner: &str, project_repo: &str) -> SubmoduleTarget {
    let strip = |s: &str| s.trim_end_matches('/').trim_end_matches(".git").to_owned();
    let gh = |rest: &str| {
        let rest = strip(rest);
        let mut parts = rest.split('/');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(o), Some(r), None) if canonical_url(o, r).is_some() => {
                Some(SubmoduleTarget::Github {
                    owner: o.to_owned(),
                    repo: r.to_owned(),
                })
            }
            _ => None,
        }
    };
    if let Some(rest) = url.strip_prefix("https://github.com/") {
        return gh(rest).unwrap_or(SubmoduleTarget::Other {
            host: Some("github.com".into()),
        });
    }
    if let Some(rest) = url.strip_prefix("git@github.com:") {
        return gh(rest).unwrap_or(SubmoduleTarget::Other {
            host: Some("github.com".into()),
        });
    }
    if url.starts_with("../") || url.starts_with("./") {
        // Resolve against https://github.com/<owner>/<repo>.
        let mut segs: Vec<String> = vec![project_owner.to_owned(), project_repo.to_owned()];
        for part in url.split('/') {
            match part {
                "." | "" => {}
                ".." => {
                    if segs.pop().is_none() {
                        return SubmoduleTarget::Other {
                            host: Some("github.com".into()),
                        };
                    }
                }
                p => segs.push(p.to_owned()),
            }
        }
        if segs.len() == 2 {
            return gh(&segs.join("/")).unwrap_or(SubmoduleTarget::Other {
                host: Some("github.com".into()),
            });
        }
        return SubmoduleTarget::Other {
            host: Some("github.com".into()),
        };
    }
    let host = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .or_else(|| {
            // scp-like `user@host:path`
            url.split_once(':')
                .and_then(|(h, _)| h.rsplit('@').next())
                .filter(|h| !h.is_empty() && !h.contains('/'))
                .map(str::to_owned)
        });
    SubmoduleTarget::Other {
        host: host.map(|h| h.chars().take(255).collect()),
    }
}

/// Total size and file count of a directory (symbolic links not followed).
pub fn dir_usage(root: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(m) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            if m.is_dir() {
                stack.push(e.path());
            } else {
                bytes += m.len();
                files += 1;
            }
        }
    }
    (bytes, files)
}

struct GitRun<'a> {
    git: &'a Path,
    home: &'a Path,
    token: Option<&'a str>,
}

enum RunError {
    Failed(String),
    TooLarge,
}

impl GitRun<'_> {
    /// Runs git with the hardening of § 7.6; kills it when `watch` grows over the limits or the
    /// deadline passes. Returns stdout.
    async fn run(
        &self,
        args: &[&str],
        cwd: &Path,
        watch: Option<(&Path, u64, u64)>,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, RunError> {
        let mut cmd = tokio::process::Command::new(self.git);
        cmd.current_dir(cwd)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.home)
            .env("XDG_CONFIG_HOME", self.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_LFS_SKIP_SMUDGE", "1")
            .env("GIT_ASKPASS", "/bin/false")
            .env("SSH_ASKPASS", "/bin/false")
            .env("LC_ALL", "C");
        match self.token {
            Some(t) => {
                let b =
                    base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{t}"));
                cmd.env("GIT_CONFIG_COUNT", "1")
                    .env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraheader")
                    .env("GIT_CONFIG_VALUE_0", format!("AUTHORIZATION: basic {b}"));
            }
            None => {
                cmd.env("GIT_CONFIG_COUNT", "0");
            }
        }
        cmd.args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.file.allow=never",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "submodule.recurse=false",
            "-c",
            "advice.detachedHead=false",
            "-c",
            "credential.helper=",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| RunError::Failed(format!("git could not start: {e}")))?;
        let mut stdout = child.stdout.take().expect("piped");
        let mut stderr = child.stderr.take().expect("piped");
        let out_task = tokio::spawn(async move {
            let mut v = Vec::new();
            let _ = stdout.read_to_end(&mut v).await;
            v
        });
        let err_task = tokio::spawn(async move {
            let mut v = Vec::new();
            let _ = (&mut stderr).take(64 * 1024).read_to_end(&mut v).await;
            v
        });
        let status = loop {
            tokio::select! {
                s = child.wait() => break s.map_err(|e| RunError::Failed(e.to_string()))?,
                () = tokio::time::sleep(Duration::from_millis(500)) => {
                    if tokio::time::Instant::now() >= deadline {
                        let _ = child.kill().await;
                        return Err(RunError::Failed("git timed out".into()));
                    }
                    if let Some((dir, max_bytes, max_files)) = watch {
                        let (b, f) = dir_usage(dir);
                        if b > max_bytes || f > max_files {
                            let _ = child.kill().await;
                            return Err(RunError::TooLarge);
                        }
                    }
                }
            }
        };
        let out = out_task.await.unwrap_or_default();
        let err = err_task.await.unwrap_or_default();
        if status.success() {
            Ok(out)
        } else {
            // stderr never contains the header (git does not echo it); kept short for logs.
            let e = String::from_utf8_lossy(&err);
            Err(RunError::Failed(e.chars().take(500).collect()))
        }
    }
}

fn classify_failure(msg: &str) -> SourceError {
    let m = msg.to_ascii_lowercase();
    if m.contains("repository not found")
        || m.contains("authentication failed")
        || m.contains("could not read username")
        || m.contains("403")
        || m.contains("401")
        || m.contains("not found") && m.contains("remote") && !m.contains("remote branch")
    {
        SourceError::NotAccessible(msg.to_owned())
    } else {
        SourceError::Failed(msg.to_owned())
    }
}

fn map_err(e: RunError, what: &str) -> SourceError {
    match e {
        RunError::TooLarge => SourceError::TooLarge(format!("{what}: over the size or file limit")),
        RunError::Failed(m) => classify_failure(&m),
    }
}

/// A fresh empty HOME for one fetch.
fn temp_home() -> Result<PathBuf, SourceError> {
    let d = std::env::temp_dir().join(format!("css-git-home-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).map_err(|e| SourceError::Failed(e.to_string()))?;
    Ok(d)
}

impl GitSource {
    /// `git init` + `git fetch --depth 1 origin <sha>` + checkout, then `.git` removed.
    async fn fetch_commit(
        &self,
        run: &GitRun<'_>,
        url: &str,
        sha: &str,
        dest: &Path,
        watch: (&Path, u64, u64),
        deadline: tokio::time::Instant,
    ) -> Result<(), SourceError> {
        if !valid_sha(sha) {
            return Err(SourceError::Failed("invalid commit id".into()));
        }
        tokio::fs::create_dir_all(dest)
            .await
            .map_err(|e| SourceError::Failed(e.to_string()))?;
        let d = dest.to_str().ok_or(SourceError::Failed("path".into()))?;
        run.run(&["init", "-q", d], dest, None, deadline)
            .await
            .map_err(|e| map_err(e, "init"))?;
        run.run(&["remote", "add", "origin", url], dest, None, deadline)
            .await
            .map_err(|e| map_err(e, "remote"))?;
        run.run(
            &["fetch", "-q", "--depth", "1", "--no-tags", "origin", sha],
            dest,
            Some(watch),
            deadline,
        )
        .await
        .map_err(|e| map_err(e, "fetch"))?;
        run.run(
            &["checkout", "-q", "--detach", "FETCH_HEAD"],
            dest,
            Some(watch),
            deadline,
        )
        .await
        .map_err(|e| map_err(e, "checkout"))?;
        let _ = tokio::fs::remove_dir_all(dest.join(".git")).await;
        Ok(())
    }

    /// Lists submodules (gitlinks joined with `.gitmodules`) of the checked-out tree in `dir`.
    async fn submodules(
        &self,
        run: &GitRun<'_>,
        dir: &Path,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<(String, String, Option<String>)>, SourceError> {
        let out = run
            .run(&["ls-tree", "-r", "-z", "HEAD"], dir, None, deadline)
            .await
            .map_err(|e| map_err(e, "ls-tree"))?;
        let modules = tokio::fs::read_to_string(dir.join(".gitmodules"))
            .await
            .map(|t| parse_gitmodules(&t))
            .unwrap_or_default();
        let mut subs = Vec::new();
        for entry in out.split(|b| *b == 0) {
            let s = String::from_utf8_lossy(entry);
            let Some((meta, path)) = s.split_once('\t') else {
                continue;
            };
            let mut parts = meta.split_whitespace();
            if parts.next() != Some("160000") {
                continue;
            }
            let _kind = parts.next();
            let Some(sha) = parts.next() else { continue };
            let url = modules
                .iter()
                .find(|m| m.path == path)
                .map(|m| m.url.clone());
            subs.push((path.to_owned(), sha.to_owned(), url));
        }
        subs.sort();
        Ok(subs)
    }
}

#[async_trait::async_trait]
impl SourceProvider for GitSource {
    async fn fetch(&self, req: &SourceRequest, dest: &Path) -> Result<Fetched, SourceError> {
        let url = canonical_url(&req.owner, &req.repo)
            .ok_or_else(|| SourceError::Failed("invalid repository name".into()))?;
        if !valid_branch(&req.branch) {
            return Err(SourceError::Failed("invalid branch name".into()));
        }
        let home = temp_home()?;
        let result = async {
            let run = GitRun {
                git: &self.git,
                home: &home,
                token: req.token.as_deref(),
            };
            let deadline = tokio::time::Instant::now() + req.timeout;
            let d = dest.to_str().ok_or(SourceError::Failed("path".into()))?;
            let parent = dest.parent().unwrap_or(dest);
            let watch = (dest, req.max_bytes, req.max_files);
            run.run(
                &[
                    "clone",
                    "-q",
                    "--depth",
                    "1",
                    "--no-tags",
                    "--single-branch",
                    "--no-recurse-submodules",
                    "--branch",
                    &req.branch,
                    "--",
                    &url,
                    d,
                ],
                parent,
                Some(watch),
                deadline,
            )
            .await
            .map_err(|e| map_err(e, "clone"))?;
            let head = run
                .run(&["rev-parse", "HEAD"], dest, None, deadline)
                .await
                .map_err(|e| map_err(e, "rev-parse"))?;
            let commit_sha = String::from_utf8_lossy(&head).trim().to_owned();
            if !valid_sha(&commit_sha) {
                return Err(SourceError::Failed("unexpected HEAD".into()));
            }
            let listed = self.submodules(&run, dest, deadline).await?;
            let _ = tokio::fs::remove_dir_all(dest.join(".git")).await;
            let mut rows = Vec::new();
            for (path, sha, url) in listed {
                let target = url
                    .as_deref()
                    .map(|u| classify_url(u, &req.owner, &req.repo))
                    .unwrap_or(SubmoduleTarget::Other { host: None });
                let (url_host, repo) = match &target {
                    SubmoduleTarget::Github { owner, repo } => (
                        Some("github.com".to_owned()),
                        Some(format!("{owner}/{repo}")),
                    ),
                    SubmoduleTarget::Other { host } => (host.clone(), None),
                };
                let status = match (req.submodules, &target) {
                    (SubmoduleMode::List, _) => SubmoduleStatus::NotFetched,
                    (SubmoduleMode::FetchGithub, SubmoduleTarget::Other { .. }) => {
                        SubmoduleStatus::OtherHost
                    }
                    (SubmoduleMode::FetchGithub, SubmoduleTarget::Github { owner, repo }) => {
                        match safe_relative(&path) {
                            None => SubmoduleStatus::FetchFailed,
                            Some(rel) => {
                                let sub_url = canonical_url(owner, repo).unwrap_or_default();
                                let target_dir = dest.join(rel);
                                let _ = tokio::fs::remove_dir_all(&target_dir).await;
                                match self
                                    .fetch_commit(
                                        &run,
                                        &sub_url,
                                        &sha,
                                        &target_dir,
                                        watch,
                                        deadline,
                                    )
                                    .await
                                {
                                    Ok(()) => SubmoduleStatus::Fetched,
                                    Err(e) => {
                                        let _ = tokio::fs::remove_dir_all(&target_dir).await;
                                        let _ = tokio::fs::create_dir_all(&target_dir).await;
                                        match e {
                                            SourceError::TooLarge(_) => SubmoduleStatus::TooLarge,
                                            SourceError::NotAccessible(_) => {
                                                SubmoduleStatus::NotAccessible
                                            }
                                            SourceError::Failed(_) => SubmoduleStatus::FetchFailed,
                                        }
                                    }
                                }
                            }
                        }
                    }
                };
                rows.push(SubmoduleRow {
                    path,
                    url_host,
                    repo,
                    commit_sha: Some(sha),
                    status,
                });
            }
            Ok(Fetched {
                commit_sha,
                submodules: rows,
            })
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&home).await;
        result
    }

    async fn fetch_pinned(
        &self,
        req: &SourceRequest,
        commit_sha: &str,
        submodules: &[SubmoduleRow],
        dest: &Path,
    ) -> Result<(), SourceError> {
        let url = canonical_url(&req.owner, &req.repo)
            .ok_or_else(|| SourceError::Failed("invalid repository name".into()))?;
        let home = temp_home()?;
        let result = async {
            let run = GitRun {
                git: &self.git,
                home: &home,
                token: req.token.as_deref(),
            };
            let deadline = tokio::time::Instant::now() + req.timeout;
            let watch = (dest, req.max_bytes, req.max_files);
            self.fetch_commit(&run, &url, commit_sha, dest, watch, deadline)
                .await?;
            for s in submodules
                .iter()
                .filter(|s| s.status == SubmoduleStatus::Fetched)
            {
                let (Some(repo), Some(sha), Some(rel)) = (
                    s.repo.as_deref(),
                    s.commit_sha.as_deref(),
                    safe_relative(&s.path),
                ) else {
                    continue;
                };
                let Some((o, r)) = repo.split_once('/') else {
                    continue;
                };
                let sub_url = canonical_url(o, r)
                    .ok_or_else(|| SourceError::Failed("invalid submodule".into()))?;
                let target_dir = dest.join(rel);
                let _ = tokio::fs::remove_dir_all(&target_dir).await;
                self.fetch_commit(&run, &sub_url, sha, &target_dir, watch, deadline)
                    .await?;
            }
            Ok(())
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&home).await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitmodules_parsing_and_url_classes() {
        let t = "[submodule \"lib\"]\n\tpath = vendor/lib\n\turl = https://github.com/acme/lib.git\n\
                 [submodule \"x\"]\n path = x\n url = git@gitlab.com:acme/x.git\n\
                 [core]\n path = nope\n[submodule \"rel\"]\npath=rel\nurl=../other\n";
        let m = parse_gitmodules(t);
        assert_eq!(m.len(), 3);
        assert_eq!(m[0].path, "vendor/lib");
        assert_eq!(
            classify_url(&m[0].url, "o", "r"),
            SubmoduleTarget::Github {
                owner: "acme".into(),
                repo: "lib".into()
            }
        );
        assert_eq!(
            classify_url(&m[1].url, "o", "r"),
            SubmoduleTarget::Other {
                host: Some("gitlab.com".into())
            }
        );
        assert_eq!(
            classify_url(&m[2].url, "o", "r"),
            SubmoduleTarget::Github {
                owner: "o".into(),
                repo: "other".into()
            }
        );
        assert!(matches!(
            classify_url("https://github.com/a/b/c", "o", "r"),
            SubmoduleTarget::Other { .. }
        ));
        assert!(matches!(
            classify_url("file:///etc", "o", "r"),
            SubmoduleTarget::Other { .. }
        ));
        assert!(matches!(
            classify_url("../../../x/y", "o", "r"),
            SubmoduleTarget::Other { .. }
        ));
    }

    #[test]
    fn branch_and_url_validation() {
        assert!(valid_branch("main"));
        assert!(valid_branch("release/1.2"));
        for b in ["-u", "a..b", "x@{1}", "a b", "x:y", ""] {
            assert!(!valid_branch(b), "{b}");
        }
        assert!(canonical_url("acme", "app").is_some());
        assert!(canonical_url("..", "app").is_none());
        assert!(canonical_url("a/b", "app").is_none());
    }
}
