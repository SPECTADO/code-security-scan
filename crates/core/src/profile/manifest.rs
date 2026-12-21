//! Manifest facts (`docs/design/stage2.md` § 31.5): what the worker reads from a snapshot's
//! manifest files during `scan.index`, stored once per snapshot in `index_snapshots.manifests`.
//!
//! Pure functions only: [`classify`] decides from a repository-relative path whether (and how)
//! a file is read, [`parse_into`] turns its bytes into facts. The worker walks the tree (no
//! symbolic links, skipped directories, depth and count caps) and reads at most
//! [`ManifestKind::cap`] bytes of each file. Parsers are memory-safe and tolerant: a malformed
//! file adds nothing (and is counted in [`ManifestFacts::malformed`]), it never fails the scan.
//! `serde_json` reads `package.json`; everything else is read with line scanners (no YAML or
//! TOML parser: the facts needed are simple, and the rule file names no other format).
//!
//! Every string is repository content (untrusted): control characters are removed and names are
//! cut to [`NAME_CHARS`], versions to [`VERSION_CHARS`] characters.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Version of the stored facts.
pub const FACTS_VERSION: u8 = 1;
/// Most manifest files read per snapshot.
pub const MAX_FILES: usize = 300;
/// Most bytes of facts per snapshot (the column check is 1 MiB of JSON).
pub const MAX_FACTS_BYTES: usize = 1_000_000;
/// Directory depth the walk descends to.
pub const MAX_DEPTH: usize = 8;
/// Directories the walk never enters.
pub const SKIPPED_DIRS: &[&str] = &[".git", "node_modules", "vendor", "dist", "build"];
/// Longest name kept.
pub const NAME_CHARS: usize = 200;
/// Longest version kept.
pub const VERSION_CHARS: usize = 64;
/// Dependencies kept per `package.json` section.
pub const MAX_DEPS_PER_FILE: usize = 500;
/// README bytes kept (added by `scan.finalise`, masked; not part of the fingerprint).
pub const README_BYTES: usize = 4096;

/// How a manifest file is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ManifestKind {
    PackageJson,
    Lockfile,
    GoMod,
    CargoToml,
    Requirements,
    Pyproject,
    Dockerfile,
    Compose,
    Ci,
    Prisma,
    Terraform,
    Helm,
    Kustomize,
    /// A YAML file whose first lines may say `apiVersion:` / `kind:` (Kubernetes manifest).
    MaybeKubernetes,
    Sqlc,
}

impl ManifestKind {
    /// Bytes read from the file; a larger file is ignored (`Some`) or only its head is read
    /// (`MaybeKubernetes`). `None`: the name alone is the fact, nothing is read.
    pub fn cap(self) -> Option<usize> {
        match self {
            ManifestKind::PackageJson => Some(1024 * 1024),
            ManifestKind::Prisma => Some(512 * 1024),
            ManifestKind::GoMod
            | ManifestKind::CargoToml
            | ManifestKind::Requirements
            | ManifestKind::Pyproject
            | ManifestKind::Dockerfile
            | ManifestKind::Compose => Some(256 * 1024),
            ManifestKind::MaybeKubernetes => Some(4096),
            ManifestKind::Lockfile
            | ManifestKind::Ci
            | ManifestKind::Terraform
            | ManifestKind::Helm
            | ManifestKind::Kustomize
            | ManifestKind::Sqlc => None,
        }
    }

    /// Only the head of the file is read (no "too large" refusal).
    pub fn head_only(self) -> bool {
        self == ManifestKind::MaybeKubernetes
    }

    /// The `kind` recorded in [`PresentFile`].
    pub fn label(self) -> &'static str {
        match self {
            ManifestKind::PackageJson => "package_json",
            ManifestKind::Lockfile => "lockfile",
            ManifestKind::GoMod => "go_mod",
            ManifestKind::CargoToml => "cargo_toml",
            ManifestKind::Requirements => "requirements",
            ManifestKind::Pyproject => "pyproject",
            ManifestKind::Dockerfile => "dockerfile",
            ManifestKind::Compose => "compose",
            ManifestKind::Ci => "ci",
            ManifestKind::Prisma => "prisma",
            ManifestKind::Terraform => "terraform",
            ManifestKind::Helm => "helm",
            ManifestKind::Kustomize => "kustomize",
            ManifestKind::MaybeKubernetes => "kubernetes",
            ManifestKind::Sqlc => "sqlc",
        }
    }
}

const LOCKFILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "bun.lock",
    "go.sum",
    "Cargo.lock",
    "poetry.lock",
    "uv.lock",
];

fn yaml_ext(name: &str) -> bool {
    name.ends_with(".yml") || name.ends_with(".yaml")
}

/// How the file at `rel` (repository-relative, `/`-separated) is read, or `None` when it is no
/// manifest. `.env*` files are never read (they may hold secrets).
pub fn classify(rel: &str) -> Option<ManifestKind> {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let lower = name.to_ascii_lowercase();
    if lower.starts_with(".env") {
        return None;
    }
    let dir = rel.strip_suffix(name).unwrap_or("").trim_end_matches('/');
    if name == "package.json" {
        return Some(ManifestKind::PackageJson);
    }
    if LOCKFILES.contains(&name) {
        return Some(ManifestKind::Lockfile);
    }
    match name {
        "go.mod" => return Some(ManifestKind::GoMod),
        "Cargo.toml" => return Some(ManifestKind::CargoToml),
        "pyproject.toml" => return Some(ManifestKind::Pyproject),
        "schema.prisma" => return Some(ManifestKind::Prisma),
        "Chart.yaml" | "Chart.yml" => return Some(ManifestKind::Helm),
        "kustomization.yaml" | "kustomization.yml" => return Some(ManifestKind::Kustomize),
        "sqlc.yaml" | "sqlc.yml" | "sqlc.json" => return Some(ManifestKind::Sqlc),
        "Jenkinsfile"
        | "azure-pipelines.yml"
        | "azure-pipelines.yaml"
        | ".drone.yml"
        | "bitbucket-pipelines.yml" => return Some(ManifestKind::Ci),
        _ => {}
    }
    if (dir.is_empty() && name == ".gitlab-ci.yml")
        || (dir == ".circleci" && (name == "config.yml" || name == "config.yaml"))
        || (dir == ".github/workflows" && yaml_ext(name))
    {
        return Some(ManifestKind::Ci);
    }
    if lower.starts_with("requirements") && lower.ends_with(".txt") {
        return Some(ManifestKind::Requirements);
    }
    if name.starts_with("Dockerfile") || name == "Containerfile" || name.ends_with(".Dockerfile") {
        return Some(ManifestKind::Dockerfile);
    }
    if (lower.starts_with("docker-compose") || lower.starts_with("compose")) && yaml_ext(&lower) {
        return Some(ManifestKind::Compose);
    }
    if lower.ends_with(".tf") {
        return Some(ManifestKind::Terraform);
    }
    if yaml_ext(&lower) && !dir.starts_with(".github") {
        return Some(ManifestKind::MaybeKubernetes);
    }
    None
}

/// A file whose presence is a fact (every recognised manifest is listed).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PresentFile {
    pub path: String,
    /// [`ManifestKind::label`].
    pub kind: String,
}

/// A dependency with its declared range or version.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Dependency {
    pub name: String,
    pub version: Option<String>,
    /// `dependencies`, `devDependencies`, `peerDependencies`, `require`, `dev-dependencies`, ...
    pub section: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NpmManifest {
    pub path: String,
    pub name: Option<String>,
    pub dependencies: Vec<Dependency>,
    pub scripts: Vec<String>,
    pub engines: Vec<(String, String)>,
    pub workspaces: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoModule {
    pub path: String,
    pub module: Option<String>,
    pub go_version: Option<String>,
    pub requires: Vec<Dependency>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoManifest {
    pub path: String,
    pub name: Option<String>,
    pub dependencies: Vec<Dependency>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonManifest {
    pub path: String,
    pub distributions: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerManifest {
    pub path: String,
    /// `FROM` image names without credentials, at most 20.
    pub images: Vec<String>,
    pub exposed_ports: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeManifest {
    pub path: String,
    /// `image:` values without credentials, at most 50.
    pub images: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrismaSchema {
    pub path: String,
    pub provider: Option<String>,
    pub models: i32,
}

/// The manifest facts of one snapshot (`index_snapshots.manifests`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFacts {
    pub version: u8,
    pub present: Vec<PresentFile>,
    pub npm: Vec<NpmManifest>,
    pub go: Vec<GoModule>,
    pub cargo: Vec<CargoManifest>,
    pub python: Vec<PythonManifest>,
    pub docker: Vec<DockerManifest>,
    pub compose: Vec<ComposeManifest>,
    pub prisma: Vec<PrismaSchema>,
    /// Files that could not be parsed (ignored).
    pub malformed: i32,
    /// A cap left files out.
    pub truncated: bool,
    /// README excerpt (masked), added by `scan.finalise`; excluded from the fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readme: Option<String>,
}

impl ManifestFacts {
    pub fn new() -> Self {
        Self {
            version: FACTS_VERSION,
            ..Self::default()
        }
    }

    /// The facts that enter the fingerprint (everything but the README excerpt).
    pub fn for_fingerprint(&self) -> Self {
        Self {
            readme: None,
            ..self.clone()
        }
    }

    /// Sorts every list (the walk order does not matter) and enforces [`MAX_FACTS_BYTES`] by
    /// dropping whole entries from the end of the largest lists.
    pub fn finish(&mut self) {
        self.present.sort();
        self.present.dedup();
        self.npm.sort_by(|a, b| a.path.cmp(&b.path));
        self.go.sort_by(|a, b| a.path.cmp(&b.path));
        self.cargo.sort_by(|a, b| a.path.cmp(&b.path));
        self.python.sort_by(|a, b| a.path.cmp(&b.path));
        self.docker.sort_by(|a, b| a.path.cmp(&b.path));
        self.compose.sort_by(|a, b| a.path.cmp(&b.path));
        self.prisma.sort_by(|a, b| a.path.cmp(&b.path));
        // Drop whole entries from the end of the largest list, a tenth of it at a time (the
        // size is measured once per round).
        while self.size() > MAX_FACTS_BYTES {
            self.truncated = true;
            let lens = [
                self.npm.len(),
                self.go.len(),
                self.cargo.len(),
                self.python.len(),
                self.docker.len(),
                self.compose.len(),
                self.present.len(),
            ];
            let max = lens.iter().copied().max().unwrap_or(0);
            if max == 0 {
                break;
            }
            let keep = max - (max / 10).max(1);
            if self.npm.len() == max {
                self.npm.truncate(keep);
            } else if self.go.len() == max {
                self.go.truncate(keep);
            } else if self.cargo.len() == max {
                self.cargo.truncate(keep);
            } else if self.python.len() == max {
                self.python.truncate(keep);
            } else if self.docker.len() == max {
                self.docker.truncate(keep);
            } else if self.compose.len() == max {
                self.compose.truncate(keep);
            } else {
                self.present.truncate(keep);
            }
        }
    }

    /// Bytes of the stored JSON.
    pub fn size(&self) -> usize {
        serde_json::to_vec(self)
            .map(|v| v.len())
            .unwrap_or(usize::MAX)
    }
}

/// `s` without control characters, cut to `max` characters.
pub fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn name(s: &str) -> String {
    clean(s, NAME_CHARS)
}

fn version(s: &str) -> String {
    clean(s, VERSION_CHARS)
}

/// An image reference without `user:pass@` credentials.
pub fn strip_credentials(image: &str) -> String {
    let image = image.trim().trim_matches(|c| c == '"' || c == '\'');
    match image.rfind('@') {
        // `user:pass@registry/x` (a digest `x@sha256:...` has no ':' before the '@' in the
        // part after the last '/').
        Some(i) if image[..i].contains(':') && !image[i..].starts_with("@sha256:") => {
            name(&image[i + 1..])
        }
        _ => name(image),
    }
}

/// Adds the facts of one file. Returns `false` when the file was malformed (nothing added but
/// its presence).
pub fn parse_into(facts: &mut ManifestFacts, kind: ManifestKind, rel: &str, bytes: &[u8]) -> bool {
    let path = clean(rel, 1024);
    if kind == ManifestKind::MaybeKubernetes && !is_kubernetes(bytes) {
        return true;
    }
    facts.present.push(PresentFile {
        path: path.clone(),
        kind: kind.label().into(),
    });
    let ok = match kind {
        ManifestKind::PackageJson => parse_package_json(bytes, &path).map(|m| facts.npm.push(m)),
        ManifestKind::GoMod => parse_go_mod(bytes, &path).map(|m| facts.go.push(m)),
        ManifestKind::CargoToml => parse_cargo_toml(bytes, &path).map(|m| facts.cargo.push(m)),
        ManifestKind::Requirements => {
            parse_requirements(bytes, &path).map(|m| facts.python.push(m))
        }
        ManifestKind::Pyproject => parse_pyproject(bytes, &path).map(|m| facts.python.push(m)),
        ManifestKind::Dockerfile => parse_dockerfile(bytes, &path).map(|m| facts.docker.push(m)),
        ManifestKind::Compose => parse_compose(bytes, &path).map(|m| facts.compose.push(m)),
        ManifestKind::Prisma => parse_prisma(bytes, &path).map(|m| facts.prisma.push(m)),
        _ => Some(()),
    };
    if ok.is_none() {
        facts.malformed += 1;
    }
    ok.is_some()
}

fn text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok()
}

/// `package.json`: name, dependency names and ranges, script names, engines, workspaces.
pub fn parse_package_json(bytes: &[u8], path: &str) -> Option<NpmManifest> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let o = v.as_object()?;
    let mut m = NpmManifest {
        path: path.to_owned(),
        name: o.get("name").and_then(|n| n.as_str()).map(name),
        workspaces: o.contains_key("workspaces"),
        ..Default::default()
    };
    for section in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(deps) = o.get(section).and_then(|d| d.as_object()) {
            for (k, val) in deps.iter().take(MAX_DEPS_PER_FILE) {
                m.dependencies.push(Dependency {
                    name: name(k),
                    version: val.as_str().map(version),
                    section: section.into(),
                });
            }
        }
    }
    if let Some(s) = o.get("scripts").and_then(|d| d.as_object()) {
        m.scripts = s.keys().take(100).map(|k| name(k)).collect();
    }
    if let Some(e) = o.get("engines").and_then(|d| d.as_object()) {
        m.engines = e
            .iter()
            .take(10)
            .filter_map(|(k, v)| v.as_str().map(|v| (name(k), version(v))))
            .collect();
    }
    Some(m)
}

fn strip_comment<'a>(line: &'a str, marker: &str) -> &'a str {
    match line.find(marker) {
        Some(i) => &line[..i],
        None => line,
    }
}

/// `go.mod`: module path, `go` version, `require` paths and versions (single and block form).
pub fn parse_go_mod(bytes: &[u8], path: &str) -> Option<GoModule> {
    let t = text(bytes)?;
    let mut m = GoModule {
        path: path.to_owned(),
        ..Default::default()
    };
    let mut in_require = false;
    for raw in t.lines() {
        let line = strip_comment(raw, "//").trim();
        if line.is_empty() {
            continue;
        }
        if in_require {
            if line == ")" {
                in_require = false;
                continue;
            }
            push_require(&mut m, line);
            continue;
        }
        if let Some(rest) = line.strip_prefix("module ") {
            m.module = Some(name(rest.trim().trim_matches('"')));
        } else if let Some(rest) = line.strip_prefix("go ") {
            m.go_version = Some(version(rest.trim()));
        } else if let Some(rest) = line.strip_prefix("require") {
            let rest = rest.trim();
            if rest == "(" {
                in_require = true;
            } else if !rest.is_empty() {
                push_require(&mut m, rest);
            }
        }
    }
    (m.module.is_some() || !m.requires.is_empty()).then_some(m)
}

fn push_require(m: &mut GoModule, line: &str) {
    if m.requires.len() >= MAX_DEPS_PER_FILE {
        return;
    }
    let mut parts = line.split_whitespace();
    let Some(p) = parts.next() else { return };
    let v = parts.next();
    m.requires.push(Dependency {
        name: name(p.trim_matches('"')),
        version: v.map(version),
        section: "require".into(),
    });
}

/// `Cargo.toml`: package name and dependency names (line scan of the dependency tables,
/// including `[target.*.dependencies]` and `[dependencies.<name>]` tables).
pub fn parse_cargo_toml(bytes: &[u8], path: &str) -> Option<CargoManifest> {
    let t = text(bytes)?;
    let mut m = CargoManifest {
        path: path.to_owned(),
        ..Default::default()
    };
    let mut table = String::new();
    for raw in t.lines() {
        let line = strip_comment(raw, "#").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            table = line
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_owned();
            // `[dependencies.serde]`
            for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(dep) = table
                    .strip_prefix(&format!("{sec}."))
                    .or_else(|| table.split_once(&format!(".{sec}.")).map(|(_, d)| d))
                {
                    push_cargo(&mut m, dep, sec);
                }
            }
            continue;
        }
        let Some((k, _)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim().trim_matches('"');
        if table == "package" && k == "name" {
            let v = line.split_once('=').map(|x| x.1).unwrap_or("");
            m.name = Some(name(v.trim().trim_matches('"')));
            continue;
        }
        for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if table == sec || table.ends_with(&format!(".{sec}")) {
                push_cargo(&mut m, k, sec);
            }
        }
    }
    Some(m)
}

fn push_cargo(m: &mut CargoManifest, dep: &str, section: &str) {
    if m.dependencies.len() < MAX_DEPS_PER_FILE && !dep.is_empty() {
        m.dependencies.push(Dependency {
            name: name(dep),
            version: None,
            section: section.into(),
        });
    }
}

/// A Python distribution name from a requirement specifier (`Django>=4`, `flask[async]`).
fn distribution(spec: &str) -> Option<String> {
    let s = spec
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == ',');
    if s.is_empty() || s.starts_with('-') || s.starts_with('#') {
        return None;
    }
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
        .unwrap_or(s.len());
    let n = &s[..end];
    (!n.is_empty()).then(|| name(&n.to_ascii_lowercase()))
}

/// `requirements*.txt`: distribution names.
pub fn parse_requirements(bytes: &[u8], path: &str) -> Option<PythonManifest> {
    let t = text(bytes)?;
    let distributions = t
        .lines()
        .filter_map(|l| distribution(strip_comment(l, "#")))
        .take(MAX_DEPS_PER_FILE)
        .collect();
    Some(PythonManifest {
        path: path.to_owned(),
        distributions,
    })
}

/// `pyproject.toml`: names in `dependencies = [...]` and `[tool.poetry.dependencies]`.
pub fn parse_pyproject(bytes: &[u8], path: &str) -> Option<PythonManifest> {
    let t = text(bytes)?;
    let mut out = BTreeSet::new();
    let mut table = String::new();
    let mut in_list = false;
    for raw in t.lines() {
        let line = strip_comment(raw, "#").trim();
        if line.is_empty() {
            continue;
        }
        if in_list {
            for part in line.split(',') {
                let p = part.trim().trim_end_matches(']');
                if let Some(d) = distribution(p) {
                    out.insert(d);
                }
            }
            if line.contains(']') {
                in_list = false;
            }
            continue;
        }
        if line.starts_with('[') {
            table = line
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_owned();
            continue;
        }
        if table == "project" && line.starts_with("dependencies") {
            if let Some((_, v)) = line.split_once('=') {
                let v = v.trim();
                let inner = v.trim_start_matches('[');
                for part in inner.split(',') {
                    if let Some(d) = distribution(part.trim().trim_end_matches(']')) {
                        out.insert(d);
                    }
                }
                in_list = !v.contains(']');
            }
        } else if table == "tool.poetry.dependencies"
            && let Some((k, _)) = line.split_once('=')
            && let Some(d) = distribution(k)
            && d != "python"
        {
            out.insert(d);
        }
        if out.len() >= MAX_DEPS_PER_FILE {
            break;
        }
    }
    Some(PythonManifest {
        path: path.to_owned(),
        distributions: out.into_iter().collect(),
    })
}

/// `Dockerfile`: `FROM` images (credentials stripped, stage names and `scratch` ignored) and
/// `EXPOSE` ports.
pub fn parse_dockerfile(bytes: &[u8], path: &str) -> Option<DockerManifest> {
    let t = text(bytes)?;
    let mut m = DockerManifest {
        path: path.to_owned(),
        ..Default::default()
    };
    let mut stages: Vec<String> = Vec::new();
    for raw in t.lines() {
        let line = raw.trim();
        let upper = line.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("FROM ").map(|_| &line[5..]) {
            let mut parts = rest
                .split_whitespace()
                .filter(|p| !p.starts_with("--"))
                .collect::<Vec<_>>()
                .into_iter();
            let Some(img) = parts.next() else { continue };
            let rest: Vec<&str> = parts.collect();
            if rest.len() >= 2 && rest[0].eq_ignore_ascii_case("as") {
                stages.push(rest[1].to_ascii_lowercase());
            }
            let img = strip_credentials(img);
            if img.eq_ignore_ascii_case("scratch")
                || stages.iter().any(|s| *s == img.to_ascii_lowercase())
                || m.images.len() >= 20
            {
                continue;
            }
            if !m.images.contains(&img) {
                m.images.push(img);
            }
        } else if upper.starts_with("EXPOSE ") {
            for p in line[7..].split_whitespace().take(20) {
                if m.exposed_ports.len() < 20 {
                    m.exposed_ports.push(version(p));
                }
            }
        }
    }
    Some(m)
}

/// Compose files: `image:` values (credentials stripped), at most 50.
pub fn parse_compose(bytes: &[u8], path: &str) -> Option<ComposeManifest> {
    let t = text(bytes)?;
    let mut m = ComposeManifest {
        path: path.to_owned(),
        ..Default::default()
    };
    for raw in t.lines() {
        let line = strip_comment(raw, " #").trim();
        if let Some(v) = line.strip_prefix("image:") {
            let img = strip_credentials(v);
            if !img.is_empty() && m.images.len() < 50 && !m.images.contains(&img) {
                m.images.push(img);
            }
        }
    }
    Some(m)
}

/// `schema.prisma`: the `datasource` block's `provider` and the number of `model` blocks.
pub fn parse_prisma(bytes: &[u8], path: &str) -> Option<PrismaSchema> {
    let t = text(bytes)?;
    let mut m = PrismaSchema {
        path: path.to_owned(),
        ..Default::default()
    };
    let mut in_datasource = false;
    for raw in t.lines() {
        let line = strip_comment(raw, "//").trim();
        if line.starts_with("datasource ") {
            in_datasource = true;
        } else if line.starts_with("model ") && line.ends_with('{') {
            m.models += 1;
        } else if in_datasource && line.starts_with('}') {
            in_datasource = false;
        } else if in_datasource
            && let Some(rest) = line.strip_prefix("provider")
            && let Some((_, v)) = rest.split_once('=')
        {
            m.provider = Some(name(v.trim().trim_matches('"')).to_ascii_lowercase());
        }
    }
    Some(m)
}

/// Whether the head of a YAML file looks like a Kubernetes manifest (`apiVersion:` and `kind:`
/// at the start of a line).
pub fn is_kubernetes(head: &[u8]) -> bool {
    let t = String::from_utf8_lossy(head);
    let mut api = false;
    let mut kind = false;
    for l in t.lines() {
        api |= l.starts_with("apiVersion:");
        kind |= l.starts_with("kind:");
    }
    api && kind
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_follows_the_design_table() {
        let k = |p| classify(p);
        assert_eq!(k("package.json"), Some(ManifestKind::PackageJson));
        assert_eq!(k("web/package.json"), Some(ManifestKind::PackageJson));
        assert_eq!(k("pnpm-lock.yaml"), Some(ManifestKind::Lockfile));
        assert_eq!(k("go.mod"), Some(ManifestKind::GoMod));
        assert_eq!(k("svc/Cargo.toml"), Some(ManifestKind::CargoToml));
        assert_eq!(k("requirements-dev.txt"), Some(ManifestKind::Requirements));
        assert_eq!(k("Dockerfile.prod"), Some(ManifestKind::Dockerfile));
        assert_eq!(k("api.Dockerfile"), Some(ManifestKind::Dockerfile));
        assert_eq!(
            k("docker-compose.override.yml"),
            Some(ManifestKind::Compose)
        );
        assert_eq!(k("compose.yaml"), Some(ManifestKind::Compose));
        assert_eq!(k(".github/workflows/ci.yml"), Some(ManifestKind::Ci));
        assert_eq!(k(".gitlab-ci.yml"), Some(ManifestKind::Ci));
        assert_eq!(k(".circleci/config.yml"), Some(ManifestKind::Ci));
        assert_eq!(k("prisma/schema.prisma"), Some(ManifestKind::Prisma));
        assert_eq!(k("infra/main.tf"), Some(ManifestKind::Terraform));
        assert_eq!(
            k("deploy/k8s/app.yaml"),
            Some(ManifestKind::MaybeKubernetes)
        );
        assert_eq!(k("sqlc.yaml"), Some(ManifestKind::Sqlc));
        // secrets are never read, source files are not manifests
        assert_eq!(k(".env"), None);
        assert_eq!(k(".env.production"), None);
        assert_eq!(k("src/index.ts"), None);
    }

    #[test]
    fn package_json_facts_and_malformed_input() {
        let src = br#"{"name":"app\u0007x","dependencies":{"express":"^4.18.0","@prisma/client":"5.1.0"},
            "devDependencies":{"typescript":"5.4.0"},"scripts":{"build":"tsc"},"engines":{"node":">=20"},
            "workspaces":["packages/*"]}"#;
        let m = parse_package_json(src, "package.json").unwrap();
        assert_eq!(
            m.name.as_deref(),
            Some("appx"),
            "control characters removed"
        );
        assert_eq!(m.dependencies.len(), 3);
        assert!(m.dependencies.iter().any(|d| d.name == "express"
            && d.version.as_deref() == Some("^4.18.0")
            && d.section == "dependencies"));
        assert_eq!(m.scripts, vec!["build"]);
        assert!(m.workspaces);
        assert!(parse_package_json(b"{not json", "package.json").is_none());
        let mut f = ManifestFacts::new();
        assert!(!parse_into(
            &mut f,
            ManifestKind::PackageJson,
            "package.json",
            b"[1,"
        ));
        assert_eq!(f.malformed, 1);
        assert_eq!(
            f.present.len(),
            1,
            "a malformed file still counts as present"
        );
    }

    #[test]
    fn dependency_lists_are_capped() {
        let deps: Vec<String> = (0..800).map(|i| format!("\"d{i}\":\"1\"")).collect();
        let src = format!("{{\"dependencies\":{{{}}}}}", deps.join(","));
        let m = parse_package_json(src.as_bytes(), "package.json").unwrap();
        assert_eq!(m.dependencies.len(), MAX_DEPS_PER_FILE);
        let long = "x".repeat(5000);
        let m = parse_package_json(
            format!("{{\"name\":\"{long}\"}}").as_bytes(),
            "package.json",
        )
        .unwrap();
        assert_eq!(m.name.unwrap().chars().count(), NAME_CHARS);
    }

    #[test]
    fn go_mod_single_and_block_requires() {
        let src = b"module example.com/app // comment\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.1\nrequire (\n\tgorm.io/gorm v1.25.0\n\tgithub.com/jackc/pgx/v5 v5.5.0 // indirect\n)\n";
        let m = parse_go_mod(src, "go.mod").unwrap();
        assert_eq!(m.module.as_deref(), Some("example.com/app"));
        assert_eq!(m.go_version.as_deref(), Some("1.22"));
        let names: Vec<&str> = m.requires.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "github.com/gin-gonic/gin",
                "gorm.io/gorm",
                "github.com/jackc/pgx/v5"
            ]
        );
        assert!(parse_go_mod(b"\xff\xfe", "go.mod").is_none());
    }

    #[test]
    fn cargo_python_docker_compose_prisma() {
        let c = parse_cargo_toml(
            b"[package]\nname = \"svc\"\n[dependencies]\naxum = \"0.7\"\nserde = { version = \"1\" }\n[dev-dependencies]\ntokio-test = \"0.4\"\n[dependencies.sqlx]\nversion = \"0.8\"\n[target.'cfg(unix)'.dependencies]\nnix = \"0.29\"\n",
            "Cargo.toml",
        )
        .unwrap();
        assert_eq!(c.name.as_deref(), Some("svc"));
        let names: BTreeSet<&str> = c.dependencies.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["axum", "nix", "serde", "sqlx", "tokio-test"]
                .into_iter()
                .collect()
        );
        let r = parse_requirements(
            b"Django>=4.2\n# c\nflask[async]==3.0\n-r base.txt\n",
            "r.txt",
        )
        .unwrap();
        assert_eq!(r.distributions, vec!["django", "flask"]);
        let p = parse_pyproject(
            b"[project]\nname='x'\ndependencies = [\n  \"fastapi>=0.1\",\n  \"sqlalchemy\",\n]\n[tool.poetry.dependencies]\npython = \"^3.11\"\nredis = \"5\"\n",
            "pyproject.toml",
        )
        .unwrap();
        assert_eq!(p.distributions, vec!["fastapi", "redis", "sqlalchemy"]);
        let d = parse_dockerfile(
            b"FROM --platform=linux/amd64 user:secret@registry.example.com/node:20 AS build\nFROM build\nFROM scratch\nFROM postgres:16\nEXPOSE 8080 9090/tcp\n",
            "Dockerfile",
        )
        .unwrap();
        assert_eq!(
            d.images,
            vec!["registry.example.com/node:20", "postgres:16"],
            "credentials stripped, stages and scratch ignored"
        );
        assert_eq!(d.exposed_ports, vec!["8080", "9090/tcp"]);
        let co = parse_compose(
            b"services:\n  db:\n    image: postgres:16 # main db\n  cache:\n    image: \"redis:7\"\n",
            "compose.yml",
        )
        .unwrap();
        assert_eq!(co.images, vec!["postgres:16", "redis:7"]);
        let pr = parse_prisma(
            b"datasource db {\n  provider = \"postgresql\"\n  url = env(\"DATABASE_URL\")\n}\nmodel User {\n  id Int @id\n}\nmodel Post {\n}\n",
            "schema.prisma",
        )
        .unwrap();
        assert_eq!(pr.provider.as_deref(), Some("postgresql"));
        assert_eq!(pr.models, 2);
    }

    #[test]
    fn kubernetes_is_recognised_by_its_first_lines() {
        let mut f = ManifestFacts::new();
        parse_into(
            &mut f,
            ManifestKind::MaybeKubernetes,
            "k8s/d.yaml",
            b"apiVersion: apps/v1\nkind: Deployment\n",
        );
        parse_into(
            &mut f,
            ManifestKind::MaybeKubernetes,
            "conf/app.yaml",
            b"port: 1\n",
        );
        assert_eq!(f.present.len(), 1);
        assert_eq!(f.present[0].kind, "kubernetes");
    }

    #[test]
    fn facts_are_capped_in_size_and_sorted() {
        let mut f = ManifestFacts::new();
        for i in 0..3000 {
            f.npm.push(NpmManifest {
                path: format!("p{i:05}/package.json"),
                name: Some("x".repeat(150)),
                dependencies: vec![Dependency {
                    name: "y".repeat(150),
                    version: None,
                    section: "dependencies".into(),
                }],
                ..Default::default()
            });
        }
        f.finish();
        assert!(f.size() <= MAX_FACTS_BYTES);
        assert!(f.truncated);
        assert!(f.npm.windows(2).all(|w| w[0].path <= w[1].path));
    }
}
