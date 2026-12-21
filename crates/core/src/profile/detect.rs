//! Model-free technology detection (`docs/design/stage2.md` § 31.5) from the snapshot's index
//! records and manifest facts with the rules of [`super::rules`].
//!
//! - **Declared** evidence comes from manifests: dependencies, lockfiles and other files present,
//!   container images, the Prisma provider.
//! - **Used** evidence comes from the index: entry-point frameworks, and callee tokens found in a
//!   sink's callee or rule id or in a control marker's text (the index records no import edges
//!   to external packages).
//! - Confidence: `strong` = both, `declared` = manifest only, `used` = code only. At most
//!   [`MAX_EVIDENCE`] evidence items per technology, manifest evidence first.
//! - Languages come from `code_files` (vendored, generated and minified files excluded).
//!
//! The result is deterministic: technologies ordered by category then id, evidence by kind then
//! path.

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{FileTier, MarkerKind, TechCategory, TechConfidence, TechEvidenceKind};
use crate::repo::index::SnapshotGraph;
use api_types::profile::{TechEvidence, Technology};

use super::manifest::{ManifestFacts, clean};
use super::rules::{RuleSet, TechRule, glob_match};

/// Evidence items kept per technology.
pub const MAX_EVIDENCE: usize = 5;

/// What detection found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Detection {
    pub technologies: Vec<Technology>,
    /// Technology ids with code evidence per file (`code_files.id`), for the map.
    pub file_tech: BTreeMap<i64, BTreeSet<String>>,
}

impl Detection {
    pub fn ids(&self) -> BTreeSet<&str> {
        self.technologies.iter().map(|t| t.id.as_str()).collect()
    }
}

/// Whether a file counts as the project's own code (not vendored, generated or minified).
pub fn own_file(flags: &[String]) -> bool {
    !flags
        .iter()
        .any(|f| matches!(f.as_str(), "vendored" | "generated" | "minified"))
}

#[derive(Default)]
struct Found {
    declared: Vec<TechEvidence>,
    used: Vec<TechEvidence>,
    version: Option<String>,
}

fn ev(kind: TechEvidenceKind, path: &str, detail: Option<&str>) -> TechEvidence {
    TechEvidence {
        kind,
        path: Some(clean(path, 1024)),
        detail: detail.map(|d| clean(d, 200)),
    }
}

/// The image name without registry path, tag or digest (`ghcr.io/x/postgres:16` -> `postgres`).
fn image_base(image: &str) -> String {
    let last = image.rsplit('/').next().unwrap_or(image);
    let last = last.split('@').next().unwrap_or(last);
    last.split(':').next().unwrap_or(last).to_ascii_lowercase()
}

/// A Go require path matches a rule path on whole segments.
fn go_match(require: &str, rule: &str) -> bool {
    require == rule
        || require
            .strip_prefix(rule)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn declared(rule: &TechRule, m: &ManifestFacts, f: &mut Found) {
    for n in &m.npm {
        for d in &n.dependencies {
            if rule.npm.contains(&d.name) {
                f.declared.push(ev(
                    TechEvidenceKind::ManifestDependency,
                    &n.path,
                    Some(&d.name),
                ));
                if f.version.is_none() {
                    f.version = d.version.clone();
                }
            }
        }
    }
    for g in &m.go {
        for d in &g.requires {
            if rule.go.iter().any(|x| go_match(&d.name, x)) {
                f.declared.push(ev(
                    TechEvidenceKind::ManifestDependency,
                    &g.path,
                    Some(&d.name),
                ));
                if f.version.is_none() {
                    f.version = d.version.clone();
                }
            }
        }
    }
    for c in &m.cargo {
        for d in &c.dependencies {
            if rule.cargo.contains(&d.name) {
                f.declared.push(ev(
                    TechEvidenceKind::ManifestDependency,
                    &c.path,
                    Some(&d.name),
                ));
            }
        }
    }
    for p in &m.python {
        for d in &p.distributions {
            if rule.pypi.iter().any(|x| x == d) {
                f.declared
                    .push(ev(TechEvidenceKind::ManifestDependency, &p.path, Some(d)));
            }
        }
    }
    for p in &m.prisma {
        if let Some(pr) = &p.provider
            && rule.prisma_providers.iter().any(|x| x == pr)
        {
            f.declared.push(ev(
                TechEvidenceKind::ConfigFile,
                &p.path,
                Some(&format!("provider {pr}")),
            ));
        }
    }
    let images = m
        .docker
        .iter()
        .flat_map(|d| d.images.iter().map(move |i| (&d.path, i)))
        .chain(
            m.compose
                .iter()
                .flat_map(|c| c.images.iter().map(move |i| (&c.path, i))),
        );
    for (path, img) in images {
        if rule.images.iter().any(|x| *x == image_base(img)) {
            f.declared
                .push(ev(TechEvidenceKind::ConfigFile, path, Some(img)));
        }
    }
    for p in &m.present {
        if rule.files.iter().any(|g| glob_match(g, &p.path)) {
            let kind = if p.kind == "lockfile" {
                TechEvidenceKind::Lockfile
            } else {
                TechEvidenceKind::FilePresent
            };
            f.declared.push(ev(kind, &p.path, None));
        } else if rule.kinds.contains(&p.kind) {
            f.declared
                .push(ev(TechEvidenceKind::ConfigFile, &p.path, Some(&p.kind)));
        }
    }
}

/// Detects the technologies of a snapshot. `manifests` is `None` for a snapshot indexed before
/// manifest collection existed (manifest-based detections are then absent).
pub fn detect(rules: &RuleSet, g: &SnapshotGraph, manifests: Option<&ManifestFacts>) -> Detection {
    let files: BTreeMap<i64, &crate::repo::index::CodeFileRow> =
        g.files.iter().map(|f| (f.id, f)).collect();
    let unit_file: BTreeMap<i64, i64> = g.units.iter().map(|u| (u.id, u.file_id)).collect();
    let present_paths: BTreeSet<&str> = manifests
        .map(|m| m.present.iter().map(|p| p.path.as_str()).collect())
        .unwrap_or_default();
    let mut out = Detection::default();
    let mut techs: Vec<Technology> = Vec::new();

    for rule in &rules.rules {
        let Some(category) = rule.category else {
            continue;
        };
        if category == TechCategory::Language {
            continue;
        }
        let mut f = Found::default();
        if let Some(m) = manifests {
            declared(rule, m, &mut f);
        }
        // Files the index saw that the manifest walk does not record (or no manifests at all).
        if !rule.files.is_empty() {
            for file in &g.files {
                if !present_paths.contains(file.path.as_str())
                    && rule.files.iter().any(|p| glob_match(p, &file.path))
                {
                    f.declared
                        .push(ev(TechEvidenceKind::FilePresent, &file.path, None));
                }
            }
        }
        // Code evidence: entry-point frameworks.
        if !rule.entry_frameworks.is_empty() {
            for e in &g.entry_points {
                let Some(fw) = e.framework.as_deref() else {
                    continue;
                };
                if rule
                    .entry_frameworks
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(fw))
                    && let Some(fid) = unit_file.get(&e.unit_id)
                    && let Some(file) = files.get(fid)
                {
                    f.used
                        .push(ev(TechEvidenceKind::EntryPoint, &file.path, Some(fw)));
                    out.file_tech
                        .entry(*fid)
                        .or_default()
                        .insert(rule.id.clone());
                }
            }
        }
        // Code evidence: callee tokens in sinks and control markers.
        if !rule.callees.is_empty() {
            let tokens: Vec<String> = rule.callees.iter().map(|t| t.to_lowercase()).collect();
            let hit = |s: &str| {
                let l = s.to_lowercase();
                tokens.iter().any(|t| l.contains(t.as_str()))
            };
            for s in &g.sinks {
                let callee = s.callee.as_deref().unwrap_or("");
                if (hit(callee) || hit(&s.rule_id))
                    && let Some(fid) = unit_file.get(&s.unit_id)
                    && let Some(file) = files.get(fid)
                {
                    let detail = if callee.is_empty() {
                        s.rule_id.as_str()
                    } else {
                        callee
                    };
                    f.used
                        .push(ev(TechEvidenceKind::Marker, &file.path, Some(detail)));
                    out.file_tech
                        .entry(*fid)
                        .or_default()
                        .insert(rule.id.clone());
                }
            }
            for m in g.markers.iter().filter(|m| m.kind == MarkerKind::Control) {
                if m.detail.as_deref().is_some_and(hit)
                    && let Some(file) = files.get(&m.file_id)
                {
                    f.used
                        .push(ev(TechEvidenceKind::Marker, &file.path, Some(&m.rule_id)));
                    out.file_tech
                        .entry(m.file_id)
                        .or_default()
                        .insert(rule.id.clone());
                }
            }
        }
        if f.declared.is_empty() && f.used.is_empty() {
            continue;
        }
        let confidence = match (f.declared.is_empty(), f.used.is_empty()) {
            (false, false) => TechConfidence::Strong,
            (false, true) => TechConfidence::Declared,
            _ => TechConfidence::Used,
        };
        let mut evidence = dedup(f.declared);
        evidence.extend(dedup(f.used));
        evidence.truncate(MAX_EVIDENCE);
        techs.push(Technology {
            id: rule.id.clone(),
            name: clean(&rule.name, 200),
            category,
            confidence,
            version: f.version.map(|v| clean(&v, 64)),
            evidence,
        });
    }

    // Languages from the index.
    let mut langs: BTreeMap<String, (i64, String)> = BTreeMap::new();
    for file in &g.files {
        if !own_file(&file.flags) || file.tier == FileTier::Text {
            continue;
        }
        let e = langs
            .entry(file.language.clone())
            .or_insert((0, file.path.clone()));
        e.0 += 1;
    }
    for (lang, (n, example)) in langs {
        let rule = rules
            .rules
            .iter()
            .find(|r| r.category == Some(TechCategory::Language) && r.languages.contains(&lang));
        let id: String = match rule {
            Some(r) => r.id.clone(),
            None => lang
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .take(64)
                .collect(),
        };
        if id.is_empty() || techs.iter().any(|t| t.id == id) {
            continue;
        }
        techs.push(Technology {
            id,
            name: rule.map_or_else(|| clean(&lang, 200), |r| clean(&r.name, 200)),
            category: TechCategory::Language,
            confidence: TechConfidence::Used,
            version: None,
            evidence: vec![ev(
                TechEvidenceKind::Language,
                &example,
                Some(&format!("{n} files")),
            )],
        });
    }
    techs.sort_by(|a, b| (a.category, &a.id).cmp(&(b.category, &b.id)));
    out.technologies = techs;
    out
}

fn kind_rank(k: TechEvidenceKind) -> usize {
    TechEvidenceKind::ALL
        .iter()
        .position(|x| *x == k)
        .unwrap_or(usize::MAX)
}

fn dedup(mut v: Vec<TechEvidence>) -> Vec<TechEvidence> {
    v.sort_by(|a, b| {
        (kind_rank(a.kind), &a.path, &a.detail).cmp(&(kind_rank(b.kind), &b.path, &b.detail))
    });
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{EntryPointKind, ParseStatus, UnitKind};
    use crate::profile::manifest::{self, ManifestKind};
    use crate::repo::index::{CodeFileRow, CodeUnitRow, EntryPointRow};

    const RULES: &str = r#"
[[tech]]
id = "express"
name = "Express"
category = "web_framework"
npm = ["express"]
entry_frameworks = ["express"]

[[tech]]
id = "jest"
name = "Jest"
category = "test_framework"
npm = ["jest"]

[[tech]]
id = "nethttp"
name = "net/http"
category = "web_framework"
entry_frameworks = ["net/http"]

[[tech]]
id = "postgresql"
name = "PostgreSQL"
category = "datastore"
images = ["postgres"]
prisma_providers = ["postgresql"]

[[tech]]
id = "typescript"
name = "TypeScript"
category = "language"
languages = ["typescript"]
"#;

    fn file(id: i64, path: &str, lang: &str, flags: &[&str]) -> CodeFileRow {
        CodeFileRow {
            id,
            path: path.into(),
            language: lang.into(),
            tier: FileTier::Full,
            sha256: "0".repeat(64),
            bytes: Some(10),
            lines: Some(10),
            flags: flags.iter().map(|s| s.to_string()).collect(),
            parse_status: ParseStatus::Ok,
        }
    }

    fn unit(id: i64, file_id: i64) -> CodeUnitRow {
        CodeUnitRow {
            id,
            file_id,
            kind: UnitKind::Function,
            name: format!("u{id}"),
            qualified_name: format!("u{id}"),
            start_line: Some(1),
            end_line: Some(2),
            start_byte: None,
            end_byte: None,
            body_hash: "h".into(),
            exported: true,
            entry_distance: None,
            context_hash: "c".into(),
        }
    }

    #[test]
    fn confidence_levels_and_languages() {
        let rules = RuleSet::parse(RULES).unwrap();
        let g = SnapshotGraph {
            files: vec![
                file(1, "src/server.ts", "typescript", &[]),
                file(2, "vendor/x.js", "javascript", &["vendored"]),
                file(3, "main.go", "go", &[]),
            ],
            units: vec![unit(10, 1), unit(30, 3)],
            entry_points: vec![
                EntryPointRow {
                    id: 1,
                    unit_id: 10,
                    kind: EntryPointKind::HttpRoute,
                    framework: Some("express".into()),
                    http_method: Some("GET".into()),
                    route: Some("/".into()),
                    rule_id: "r".into(),
                    source: "index".into(),
                },
                EntryPointRow {
                    id: 2,
                    unit_id: 30,
                    kind: EntryPointKind::HttpRoute,
                    framework: Some("net/http".into()),
                    http_method: None,
                    route: Some("/x".into()),
                    rule_id: "r".into(),
                    source: "index".into(),
                },
            ],
            ..Default::default()
        };
        let mut m = ManifestFacts::new();
        manifest::parse_into(
            &mut m,
            ManifestKind::PackageJson,
            "package.json",
            br#"{"dependencies":{"express":"4.21.2"},"devDependencies":{"jest":"29"}}"#,
        );
        manifest::parse_into(
            &mut m,
            ManifestKind::Compose,
            "compose.yml",
            b"services:\n  db:\n    image: postgres:16\n",
        );
        let d = detect(&rules, &g, Some(&m));
        let by: BTreeMap<&str, &Technology> =
            d.technologies.iter().map(|t| (t.id.as_str(), t)).collect();
        assert_eq!(by["express"].confidence, TechConfidence::Strong);
        assert_eq!(by["express"].version.as_deref(), Some("4.21.2"));
        assert_eq!(by["jest"].confidence, TechConfidence::Declared);
        assert_eq!(by["nethttp"].confidence, TechConfidence::Used);
        assert_eq!(by["postgresql"].confidence, TechConfidence::Declared);
        assert_eq!(by["typescript"].category, TechCategory::Language);
        assert!(
            by.contains_key("go"),
            "a language without a rule gets an id"
        );
        assert!(
            !by.contains_key("javascript"),
            "vendored files do not count"
        );
        assert_eq!(d.file_tech[&1], ["express".to_string()].into());
        // Without manifests only code evidence remains.
        let d2 = detect(&rules, &g, None);
        let ids = d2.ids();
        assert!(ids.contains("express") && !ids.contains("jest"));
        assert_eq!(
            d2.technologies
                .iter()
                .find(|t| t.id == "express")
                .unwrap()
                .confidence,
            TechConfidence::Used
        );
    }

    #[test]
    fn evidence_is_capped_and_ordered() {
        let rules = RuleSet::parse(RULES).unwrap();
        let mut m = ManifestFacts::new();
        for i in 0..9 {
            manifest::parse_into(
                &mut m,
                ManifestKind::PackageJson,
                &format!("p{i}/package.json"),
                br#"{"dependencies":{"express":"4"}}"#,
            );
        }
        let d = detect(&rules, &SnapshotGraph::default(), Some(&m));
        let e = &d.technologies[0].evidence;
        assert_eq!(e.len(), MAX_EVIDENCE);
        assert_eq!(e[0].path.as_deref(), Some("p0/package.json"));
    }

    #[test]
    fn helpers() {
        assert_eq!(image_base("ghcr.io/acme/postgres:16"), "postgres");
        assert_eq!(image_base("redis@sha256:abc"), "redis");
        assert!(go_match("github.com/jackc/pgx/v5", "github.com/jackc/pgx"));
        assert!(!go_match(
            "github.com/jackc/pgxpool",
            "github.com/jackc/pgx"
        ));
    }
}
