//! Suite files, answer keys and the content hash of an app (`docs/design/stage2.md` § 20).
//!
//! Every path a suite names is resolved against the directory of its `suite.toml` (ADR 0038 D13).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SuiteFile {
    name: String,
    apps_dir: Option<String>,
    keys_dir: Option<String>,
    lint: Option<String>,
    #[serde(default)]
    app: Vec<AppEntry>,
    #[serde(default)]
    profile: Vec<Profile>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppEntry {
    pub id: String,
    pub tier: Tier,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    /// Documentation of the suite file; not used by the commands.
    #[allow(dead_code)]
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Full,
    Basic,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Full => "full",
            Tier::Basic => "basic",
        }
    }
}

/// A loaded suite with every path resolved to an absolute path.
#[derive(Debug, Clone)]
pub struct Suite {
    pub name: String,
    pub apps_dir: PathBuf,
    pub keys_dir: PathBuf,
    pub lint_file: PathBuf,
    pub apps: Vec<AppEntry>,
    pub profiles: Vec<Profile>,
}

pub fn valid_app_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Suite {
    pub fn load(path: &Path) -> anyhow::Result<Suite> {
        let file = fs::canonicalize(path)
            .with_context(|| format!("suite file {} not found", path.display()))?;
        let text =
            fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
        let raw: SuiteFile =
            toml::from_str(&text).with_context(|| format!("parsing {}", file.display()))?;
        let dir = file.parent().context("suite file has no directory")?;
        if raw.name.is_empty() || raw.name.len() > 200 {
            bail!("suite name must be 1-200 characters");
        }
        let mut seen = BTreeSet::new();
        for app in &raw.app {
            if !valid_app_id(&app.id) {
                bail!("app id {:?} must match [a-z0-9-]{{1,64}}", app.id);
            }
            if !seen.insert(app.id.clone()) {
                bail!("app id {:?} is listed twice", app.id);
            }
        }
        if raw.app.is_empty() {
            bail!("the suite lists no apps");
        }
        let mut names = BTreeSet::new();
        for p in &raw.profile {
            if p.name.is_empty() || !names.insert(p.name.clone()) {
                bail!("profile names must be non-empty and unique ({:?})", p.name);
            }
        }
        Ok(Suite {
            name: raw.name,
            apps_dir: dir.join(raw.apps_dir.as_deref().unwrap_or("apps")),
            keys_dir: dir.join(raw.keys_dir.as_deref().unwrap_or("keys")),
            lint_file: dir.join(raw.lint.as_deref().unwrap_or("lint.toml")),
            apps: raw.app,
            profiles: raw.profile,
        })
    }

    pub fn app_dir(&self, id: &str) -> PathBuf {
        self.apps_dir.join(id)
    }

    pub fn key_path(&self, id: &str) -> PathBuf {
        self.keys_dir.join(format!("{id}.toml"))
    }

    pub fn load_key(&self, id: &str) -> anyhow::Result<Key> {
        let path = self.key_path(id);
        let text = fs::read_to_string(&path)
            .with_context(|| format!("reading answer key {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Planted,
    Decoy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    pub app: String,
    pub tier: Tier,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub entry: Vec<Entry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    pub kind: Kind,
    pub cwe_class: String,
    pub file: String,
    #[serde(default)]
    pub symbol: Option<String>,
    pub lines: [u32; 2],
    #[serde(default)]
    pub entry_point: Option<String>,
    #[serde(default)]
    pub expected_min_severity: Option<String>,
    #[serde(default)]
    pub variants: Vec<String>,
    #[serde(default)]
    pub twin: Option<String>,
    /// Documentation of the key; not used by the commands.
    #[allow(dead_code)]
    #[serde(default)]
    pub note: Option<String>,
}

/// `info < low < medium < high < critical`.
pub fn severity_rank(s: &str) -> Option<u8> {
    match s {
        "info" => Some(0),
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        "critical" => Some(4),
        _ => None,
    }
}

/// Every regular file under `dir` (relative path with `/` separators, sorted). Symbolic links
/// are refused: an app tree must be self-contained.
pub fn list_files(dir: &Path) -> anyhow::Result<Vec<String>> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) -> anyhow::Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .with_context(|| format!("reading {}", dir.display()))?
            .collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if e.file_name() == ".DS_Store" {
                continue;
            }
            let ty = e.file_type()?;
            let path = e.path();
            if ty.is_symlink() {
                bail!(
                    "{} is a symbolic link; app trees may not contain any",
                    path.display()
                );
            } else if ty.is_dir() {
                walk(base, &path, out)?;
            } else if ty.is_file() {
                let rel = path
                    .strip_prefix(base)?
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(rel);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out)?;
    out.sort();
    Ok(out)
}

/// Content hash of an app tree: sha256 over the sorted relative paths and file hashes.
pub fn tree_hash(dir: &Path) -> anyhow::Result<String> {
    let mut outer = Sha256::new();
    for rel in list_files(dir)? {
        let bytes = fs::read(dir.join(&rel))?;
        outer.update((rel.len() as u64).to_be_bytes());
        outer.update(rel.as_bytes());
        outer.update(Sha256::digest(&bytes));
    }
    Ok(hex::encode(outer.finalize()))
}
