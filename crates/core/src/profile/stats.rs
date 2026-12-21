//! Statistics of a profiled snapshot (`docs/design/stage2.md` § 31.7) and the code fingerprint
//! (§ 31.4).

use std::collections::BTreeMap;

use api_types::profile::{KindCount, LanguageStat, ProfileStats};

use crate::domain::FileTier;
use crate::findings::canonical::{sha256_hex, to_canonical_string};
use crate::repo::index::SnapshotGraph;

use super::detect::own_file;
use super::manifest::ManifestFacts;

fn i32_of(v: usize) -> i32 {
    i32::try_from(v).unwrap_or(i32::MAX)
}

fn has(flags: &[String], f: &str) -> bool {
    flags.iter().any(|x| x == f)
}

/// `ProfileStats` of a snapshot.
pub fn stats(g: &SnapshotGraph, manifests_missing: bool) -> ProfileStats {
    let mut langs: BTreeMap<&str, (usize, i64)> = BTreeMap::new();
    let mut lines = 0i64;
    for f in &g.files {
        let l = i64::from(f.lines.unwrap_or(0).max(0));
        lines += l;
        if own_file(&f.flags) {
            let e = langs.entry(f.language.as_str()).or_default();
            e.0 += 1;
            e.1 += l;
        }
    }
    let mut languages: Vec<LanguageStat> = langs
        .into_iter()
        .map(|(language, (files, lines))| LanguageStat {
            language: language.to_owned(),
            files: i32_of(files),
            lines,
        })
        .collect();
    languages.sort_by(|a, b| b.files.cmp(&a.files).then(a.language.cmp(&b.language)));
    let mut eps: BTreeMap<&str, usize> = BTreeMap::new();
    for e in &g.entry_points {
        *eps.entry(e.kind.as_str()).or_default() += 1;
    }
    let mut sinks: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &g.sinks {
        *sinks.entry(s.sink_kind.as_str()).or_default() += 1;
    }
    let counts = |m: BTreeMap<&str, usize>| -> Vec<KindCount> {
        m.into_iter()
            .map(|(k, n)| KindCount {
                kind: k.chars().take(64).collect(),
                count: i32_of(n),
            })
            .collect()
    };
    ProfileStats {
        files: i32_of(g.files.len()),
        units: i32_of(g.units.len()),
        lines,
        languages,
        entry_points: i32_of(g.entry_points.len()),
        entry_points_by_kind: counts(eps),
        sinks_by_kind: counts(sinks),
        test_files: i32_of(g.files.iter().filter(|f| has(&f.flags, "test")).count()),
        vendored_files: i32_of(g.files.iter().filter(|f| has(&f.flags, "vendored")).count()),
        generated_files: i32_of(
            g.files
                .iter()
                .filter(|f| has(&f.flags, "generated"))
                .count(),
        ),
        library_mode: g.entry_points.is_empty() && g.files.iter().any(|f| f.tier == FileTier::Full),
        manifests_missing,
    }
}

/// `code_fingerprint` (§ 31.4): SHA-256 over the sorted lines `path \t sha256 \n` of the
/// `full`/`basic` files that are not flagged vendored, generated, minified or test, followed by
/// the canonical JSON of the manifest facts without the README excerpt (`null` when the snapshot
/// has none). A commit that changes only documentation or tests keeps the fingerprint.
pub fn fingerprint(g: &SnapshotGraph, manifests: Option<&ManifestFacts>) -> String {
    let mut lines: Vec<String> =
        g.files
            .iter()
            .filter(|f| {
                matches!(f.tier, FileTier::Full | FileTier::Basic)
                    && !f.flags.iter().any(|x| {
                        matches!(x.as_str(), "vendored" | "generated" | "minified" | "test")
                    })
            })
            .map(|f| format!("{}\t{}\n", f.path, f.sha256))
            .collect();
    lines.sort();
    let mut buf = lines.concat();
    let facts = manifests
        .map(|m| serde_json::to_value(m.for_fingerprint()).unwrap_or(serde_json::Value::Null))
        .unwrap_or(serde_json::Value::Null);
    buf.push_str(&to_canonical_string(&facts));
    sha256_hex(buf.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ParseStatus, TechCategory};
    use crate::repo::index::CodeFileRow;

    fn file(path: &str, sha: char, tier: FileTier, flags: &[&str]) -> CodeFileRow {
        CodeFileRow {
            id: 0,
            path: path.into(),
            language: "typescript".into(),
            tier,
            sha256: sha.to_string().repeat(64),
            bytes: None,
            lines: Some(10),
            flags: flags.iter().map(|s| s.to_string()).collect(),
            parse_status: ParseStatus::Ok,
        }
    }

    #[test]
    fn fingerprint_ignores_order_docs_tests_and_readme() {
        let a = SnapshotGraph {
            files: vec![
                file("src/a.ts", 'a', FileTier::Full, &[]),
                file("src/b.ts", 'b', FileTier::Full, &[]),
                file("README.md", 'r', FileTier::Text, &[]),
                file("src/a.test.ts", 't', FileTier::Full, &["test"]),
            ],
            ..Default::default()
        };
        let mut b = a.clone();
        b.files.reverse();
        b.files[0].sha256 = "x".repeat(64); // the test file changed
        b.files[1].sha256 = "y".repeat(64); // the README changed
        let mut m = ManifestFacts::new();
        let f1 = fingerprint(&a, Some(&m));
        assert_eq!(f1, fingerprint(&b, Some(&m)));
        m.readme = Some("hello".into());
        assert_eq!(f1, fingerprint(&a, Some(&m)), "the README is not code");
        assert_eq!(f1.len(), 64);
        let mut c = a.clone();
        c.files[0].sha256 = "c".repeat(64);
        assert_ne!(f1, fingerprint(&c, Some(&m)));
        m.malformed = 1;
        assert_ne!(f1, fingerprint(&a, Some(&m)), "manifest facts count");
        assert_ne!(fingerprint(&a, None), f1);
        let _ = TechCategory::Orm;
    }

    #[test]
    fn statistics() {
        let g = SnapshotGraph {
            files: vec![
                file("src/a.ts", 'a', FileTier::Full, &[]),
                file("vendor/v.js", 'v', FileTier::Full, &["vendored"]),
                file("src/a.test.ts", 't', FileTier::Full, &["test"]),
            ],
            ..Default::default()
        };
        let s = stats(&g, true);
        assert_eq!(s.files, 3);
        assert_eq!(s.lines, 30);
        assert_eq!(s.vendored_files, 1);
        assert_eq!(s.test_files, 1);
        assert!(s.library_mode);
        assert!(s.manifests_missing);
        assert_eq!(s.languages[0].language, "typescript");
        assert_eq!(s.languages[0].files, 2);
    }
}
