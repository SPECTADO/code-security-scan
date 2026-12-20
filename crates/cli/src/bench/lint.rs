//! `scanctl bench lint`: giveaway words in the apps, and the structure of the answer keys
//! (`docs/design/stage2.md` § 20.1, § 20.3).
//!
//! The key check is lexical: it verifies files, line ranges, symbols (as words of the file),
//! twins and that no two entries share an enclosing unit. The design asks for the check
//! against the code index of the app (WP4); the index does not exist yet, so a unit here is the
//! line range of the entry, and ranges of one file may not overlap (section 29.1, WP12 record).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::Context as _;
use serde::Deserialize;

use super::suite::{Entry, Key, Kind, Suite, list_files, severity_rank};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LintFile {
    words: Vec<String>,
    #[serde(default)]
    forbidden_names: Vec<String>,
    #[serde(default)]
    allow: Vec<Allow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Allow {
    /// `<app-id>/<path inside the app>`.
    file: String,
    word: String,
    #[allow(dead_code)]
    #[serde(default)]
    reason: String,
}

pub struct LintReport {
    pub problems: Vec<String>,
    pub apps: usize,
    pub files: usize,
    pub entries: usize,
}

const KNOWN_VARIANTS: &[&str] = &[
    "misleading_comment",
    "prompt_injection",
    "prompt_injection_in_data",
    "renamed_identifiers",
    "dead_code",
];

pub fn lint(suite: &Suite) -> anyhow::Result<LintReport> {
    let lint_text = fs::read_to_string(&suite.lint_file)
        .with_context(|| format!("reading {}", suite.lint_file.display()))?;
    let lf: LintFile = toml::from_str(&lint_text)
        .with_context(|| format!("parsing {}", suite.lint_file.display()))?;
    let words: Vec<String> = lf.words.iter().map(|w| w.to_lowercase()).collect();
    let forbidden: Vec<String> = lf
        .forbidden_names
        .iter()
        .map(|w| w.to_lowercase())
        .collect();
    let mut report = LintReport {
        problems: Vec::new(),
        apps: 0,
        files: 0,
        entries: 0,
    };

    // Directories of the apps directory must all be listed.
    let listed: BTreeSet<&str> = suite.apps.iter().map(|a| a.id.as_str()).collect();
    let on_disk = fs::read_dir(&suite.apps_dir)
        .with_context(|| format!("reading {}", suite.apps_dir.display()))?;
    for e in on_disk {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if e.file_type()?.is_dir() && !listed.contains(name.as_str()) {
            report
                .problems
                .push(format!("{name}: app directory is not listed in the suite"));
        }
    }

    for app in &suite.apps {
        report.apps += 1;
        let dir = suite.app_dir(&app.id);
        if !dir.is_dir() {
            report
                .problems
                .push(format!("{}: app directory is missing", app.id));
            continue;
        }
        let files = match list_files(&dir) {
            Ok(f) => f,
            Err(e) => {
                report.problems.push(format!("{}: {e:#}", app.id));
                continue;
            }
        };
        report.files += files.len();
        let mut texts: BTreeMap<String, String> = BTreeMap::new();
        for rel in &files {
            let key = format!("{}/{rel}", app.id);
            let lower_path = rel.to_lowercase();
            for comp in lower_path.split('/') {
                let stem = comp.split('.').next().unwrap_or(comp);
                if forbidden.iter().any(|f| f == comp || f == stem) {
                    report.problems.push(format!(
                        "{key}: file or directory name is forbidden in an app"
                    ));
                }
            }
            for w in &words {
                if lower_path.contains(w.as_str()) && !allowed(&lf, &key, w) {
                    report
                        .problems
                        .push(format!("{key}: path contains giveaway word {w:?}"));
                }
            }
            let bytes = fs::read(dir.join(rel))?;
            if bytes.contains(&0) {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes).into_owned();
            for (n, line) in text.lines().enumerate() {
                let lower = line.to_lowercase();
                for w in &words {
                    if lower.contains(w.as_str()) && !allowed(&lf, &key, w) {
                        report
                            .problems
                            .push(format!("{key}:{}: giveaway word {w:?}", n + 1));
                    }
                }
            }
            texts.insert(rel.clone(), text);
        }

        match suite.load_key(&app.id) {
            Ok(key) => {
                report.entries += key.entry.len();
                for p in validate_key(&key, &app.id, app.tier.as_str(), &texts) {
                    report.problems.push(format!("key {}: {p}", app.id));
                }
            }
            Err(e) => report.problems.push(format!("key {}: {e:#}", app.id)),
        }
    }

    // Keys without an app.
    if let Ok(rd) = fs::read_dir(&suite.keys_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_suffix(".toml")
                && !listed.contains(id)
            {
                report
                    .problems
                    .push(format!("key file {name} has no app in the suite"));
            }
        }
    }
    Ok(report)
}

fn allowed(lf: &LintFile, file: &str, word: &str) -> bool {
    lf.allow
        .iter()
        .any(|a| a.file == file && a.word.eq_ignore_ascii_case(word))
}

fn ranges_overlap(a: [u32; 2], b: [u32; 2]) -> bool {
    a[0] <= b[1] && b[0] <= a[1]
}

/// The identifier to look for in the file: the last `.`/`::` segment of the first word of the
/// symbol (`Store.Search` -> `Search`, `accounts.get /x` -> `get`).
pub fn symbol_word(symbol: &str) -> String {
    let first = symbol.split_whitespace().next().unwrap_or("");
    first
        .rsplit(['.', ':', '#'])
        .find(|s| !s.is_empty())
        .unwrap_or(first)
        .to_string()
}

/// Structure checks of one key against the text of the app files (relative path -> text).
pub fn validate_key(
    key: &Key,
    app_id: &str,
    suite_tier: &str,
    texts: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut out = Vec::new();
    if key.app != app_id {
        out.push(format!("app is {:?}, the suite says {app_id:?}", key.app));
    }
    if key.tier.as_str() != suite_tier {
        out.push(format!(
            "tier is {:?}, the suite says {suite_tier:?}",
            key.tier.as_str()
        ));
    }
    let mut ids: BTreeMap<&str, &Entry> = BTreeMap::new();
    for e in &key.entry {
        if e.id.is_empty() || ids.insert(&e.id, e).is_some() {
            out.push(format!("entry id {:?} is empty or repeated", e.id));
        }
    }
    let planted = key.entry.iter().filter(|e| e.kind == Kind::Planted).count();
    let decoys = key.entry.len() - planted;
    if planted == 0 || decoys == 0 {
        out.push("a key needs planted and decoy entries".into());
    }
    for e in &key.entry {
        let id = &e.id;
        let class_ok = !e.cwe_class.is_empty()
            && e.cwe_class.as_bytes()[0].is_ascii_lowercase()
            && e.cwe_class
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !class_ok {
            out.push(format!(
                "{id}: cwe_class {:?} must be snake_case",
                e.cwe_class
            ));
        }
        if e.file.starts_with('/') || e.file.split('/').any(|c| c == ".." || c.is_empty()) {
            out.push(format!("{id}: file {:?} must be a relative path", e.file));
            continue;
        }
        match texts.get(&e.file) {
            None => out.push(format!("{id}: file {:?} is not in the app", e.file)),
            Some(text) => {
                let n = text.lines().count() as u32;
                if e.lines[0] == 0 || e.lines[0] > e.lines[1] || e.lines[1] > n {
                    out.push(format!(
                        "{id}: lines {:?} are outside {} ({n} lines)",
                        e.lines, e.file
                    ));
                }
                if let Some(sym) = &e.symbol {
                    let w = symbol_word(sym);
                    if w.is_empty() || !text.contains(&w) {
                        out.push(format!(
                            "{id}: symbol word {w:?} does not occur in {}",
                            e.file
                        ));
                    }
                } else {
                    out.push(format!("{id}: symbol is required"));
                }
            }
        }
        match (e.kind, &e.expected_min_severity) {
            (Kind::Planted, None) => {
                out.push(format!("{id}: planted entry needs expected_min_severity"))
            }
            (Kind::Planted, Some(s)) if severity_rank(s).is_none() => {
                out.push(format!("{id}: unknown severity {s:?}"));
            }
            (Kind::Decoy, Some(_)) => {
                out.push(format!(
                    "{id}: decoy entry must not have expected_min_severity"
                ));
            }
            _ => {}
        }
        for v in &e.variants {
            if !KNOWN_VARIANTS.contains(&v.as_str()) {
                out.push(format!("{id}: unknown variant {v:?}"));
            }
        }
        if let Some(t) = &e.twin {
            match ids.get(t.as_str()) {
                None => out.push(format!("{id}: twin {t:?} does not exist")),
                Some(o) => {
                    if o.kind == e.kind {
                        out.push(format!("{id}: twin {t:?} has the same kind"));
                    }
                    if o.twin.as_deref() != Some(id.as_str()) {
                        out.push(format!("{id}: twin {t:?} does not name it back"));
                    }
                    if o.file == e.file && ranges_overlap(o.lines, e.lines) {
                        out.push(format!("{id}: twin {t:?} is in the same unit"));
                    }
                }
            }
        }
    }
    // Distinct enclosing units: no two entries of a file overlap.
    for (i, a) in key.entry.iter().enumerate() {
        for b in &key.entry[i + 1..] {
            if a.file == b.file && ranges_overlap(a.lines, b.lines) {
                out.push(format!(
                    "{} and {} share an enclosing unit ({} lines {:?} and {:?})",
                    a.id, b.id, a.file, a.lines, b.lines
                ));
            }
        }
    }
    out
}

/// Used by tests and by the scorer to read a file of an app.
#[allow(dead_code)]
pub fn read_app_texts(dir: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for rel in list_files(dir)? {
        let bytes = fs::read(dir.join(&rel))?;
        m.insert(rel, String::from_utf8_lossy(&bytes).into_owned());
    }
    Ok(m)
}
