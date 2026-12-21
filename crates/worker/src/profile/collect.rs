//! Manifest collection on the worker (`docs/design/stage2.md` § 31.5): a bounded walk over the
//! scan's pristine source copy in `scan.index`, recording the facts in
//! `index_snapshots.manifests`.
//!
//! - Symbolic links are never followed (files or directories), `.git`, `node_modules`, `vendor`,
//!   `dist` and `build` are skipped, depth at most [`MAX_DEPTH`], `.env*` never read.
//! - Candidates are collected first, then ordered (manifests before YAML files that may be
//!   Kubernetes, shallower first, then path) and at most [`MAX_FILES`] are read, each at most its
//!   kind's cap (a larger file is skipped; a possible Kubernetes file is read only to its head).
//! - Collection never fails a scan: an I/O error skips the file.
//!
//! The file contents are untrusted: the parsers in `app_core::profile::manifest` keep only names,
//! versions and counts, cut to fixed lengths.

use std::fs;
use std::io::Read as _;
use std::path::Path;

use app_core::profile::manifest::{
    MAX_DEPTH, MAX_FILES, ManifestFacts, ManifestKind, README_BYTES, SKIPPED_DIRS, classify,
    parse_into,
};

/// Walks `root` and returns the facts (finished: sorted and size-capped).
pub fn collect(root: &Path) -> ManifestFacts {
    let mut candidates: Vec<(String, ManifestKind)> = Vec::new();
    let mut stack: Vec<(std::path::PathBuf, String, usize)> =
        vec![(root.to_path_buf(), String::new(), 0)];
    let mut seen_dirs = 0usize;
    while let Some((dir, rel, depth)) = stack.pop() {
        seen_dirs += 1;
        if seen_dirs > 100_000 {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut list: Vec<(String, fs::FileType)> = entries
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let ft = e.file_type().ok()?;
                Some((name, ft))
            })
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, ft) in list {
            if ft.is_symlink() {
                continue;
            }
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if ft.is_dir() {
                if depth + 1 < MAX_DEPTH && !SKIPPED_DIRS.contains(&name.as_str()) {
                    stack.push((dir.join(&name), child_rel, depth + 1));
                }
            } else if ft.is_file()
                && let Some(kind) = classify(&child_rel)
            {
                candidates.push((child_rel, kind));
            }
        }
    }
    candidates.sort_by(|a, b| {
        let ka = (
            a.1 == ManifestKind::MaybeKubernetes,
            a.0.matches('/').count(),
            &a.0,
        );
        let kb = (
            b.1 == ManifestKind::MaybeKubernetes,
            b.0.matches('/').count(),
            &b.0,
        );
        ka.cmp(&kb)
    });
    let mut facts = ManifestFacts::new();
    if candidates.len() > MAX_FILES {
        facts.truncated = true;
        candidates.truncate(MAX_FILES);
    }
    for (rel, kind) in candidates {
        let bytes = match kind.cap() {
            None => Vec::new(),
            Some(cap) => match read_capped(&root.join(&rel), cap, kind.head_only()) {
                Some(b) => b,
                None => continue,
            },
        };
        parse_into(&mut facts, kind, &rel, &bytes);
    }
    facts.finish();
    facts
}

/// At most `cap` bytes of the file; `None` when it is larger and not `head_only`, or unreadable.
fn read_capped(path: &Path, cap: usize, head_only: bool) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    if !head_only && meta.len() > cap as u64 {
        return None;
    }
    let f = fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(cap.min(meta.len() as usize));
    f.take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// The README excerpt of the snapshot root (`README.md`, `README`, `readme.md`, ...): at most
/// [`README_BYTES`] bytes, cut at a character boundary. Not masked here.
pub fn readme(root: &Path) -> Option<String> {
    let Ok(entries) = fs::read_dir(root) else {
        return None;
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            let l = n.to_ascii_lowercase();
            l == "readme" || l == "readme.md" || l == "readme.txt" || l == "readme.rst"
        })
        .collect();
    names.sort();
    let name = names.first()?;
    let bytes = read_capped(&root.join(name), README_BYTES, true)?;
    let mut s = String::from_utf8_lossy(&bytes).into_owned();
    if bytes.len() >= README_BYTES {
        // Drop a possibly broken last character.
        s.pop();
    }
    let s: String = s
        .chars()
        .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
        .collect();
    let s = s.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("css-collect-{}", uuid::Uuid::new_v4().simple()));
        for (p, c) in files {
            let f = root.join(p);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, c).unwrap();
        }
        root
    }

    #[test]
    fn walks_reads_and_skips() {
        let root = tree(&[
            ("package.json", r#"{"dependencies":{"express":"4"}}"#),
            ("pnpm-lock.yaml", "lockfileVersion: 9"),
            (".env", "SECRET=x"),
            (
                "node_modules/x/package.json",
                r#"{"dependencies":{"evil":"1"}}"#,
            ),
            ("deploy/app.yaml", "apiVersion: apps/v1\nkind: Deployment\n"),
            ("deploy/other.yaml", "foo: bar\n"),
            (
                "a/b/c/d/e/f/g/h/i/package.json",
                r#"{"dependencies":{"deep":"1"}}"#,
            ),
            ("README.md", "# Demo\nA demo app.\n"),
        ]);
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", root.join("linked")).unwrap();
        let f = collect(&root);
        let kinds: Vec<(&str, &str)> = f
            .present
            .iter()
            .map(|p| (p.path.as_str(), p.kind.as_str()))
            .collect();
        assert!(kinds.contains(&("package.json", "package_json")));
        assert!(kinds.contains(&("pnpm-lock.yaml", "lockfile")));
        assert!(kinds.contains(&("deploy/app.yaml", "kubernetes")));
        assert!(!kinds.iter().any(|(p, _)| p.contains("other.yaml")));
        assert!(!kinds.iter().any(|(p, _)| p.contains("node_modules")));
        assert!(!kinds.iter().any(|(p, _)| p.contains(".env")));
        assert!(!kinds.iter().any(|(p, _)| p.starts_with("a/")), "depth cap");
        assert_eq!(f.npm.len(), 1);
        assert_eq!(readme(&root).as_deref(), Some("# Demo\nA demo app."));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn oversized_manifests_are_skipped() {
        let big = format!(
            r#"{{"dependencies":{{"express":"4"}},"x":"{}"}}"#,
            "a".repeat(1024 * 1024 + 10)
        );
        let root = tree(&[("package.json", &big)]);
        let f = collect(&root);
        assert!(f.npm.is_empty());
        fs::remove_dir_all(&root).unwrap();
    }
}
