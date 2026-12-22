//! Source upload (`PUT /v1/sandboxes/{id}/source`, `docs/design/stage2.md` § 7.2, § 7.4).
//!
//! The broker does not trust the tar it receives: it reads it entry by entry and writes a new
//! one for the Docker archive API, in one streaming pass:
//! - only regular files, directories and symbolic links; hard links, devices, FIFOs and sparse
//!   entries are refused;
//! - paths must be relative and normalised (no `..`, no root); an entry below a path that was
//!   archived as a symlink is refused, so the extraction can never write through a link;
//!   duplicates are refused;
//! - headers are rewritten: uid/gid 0, modes `0644`/`0755` (directories `0755`, links `0777`),
//!   no setuid/setgid/sticky bits;
//! - limits on entries, total file bytes and path length;
//! - the tree lands below `src/`; the broker adds the layout of § 7.4 (`build/`, `home/`,
//!   `cache/` owned by uid 10001) and the bundled semgrep rules below `rules/semgrep/`.
//!
//! Symlink targets are kept as they are: they resolve inside the sandbox container, never in the
//! broker or the worker.

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use tar::{Builder, EntryType, Header};

/// Owner of the writable directories (`SANDBOX_USER`).
pub const SANDBOX_UID: u64 = 10001;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarLimits {
    pub max_entries: u64,
    pub max_bytes: u64,
    pub max_path: usize,
}

impl Default for TarLimits {
    fn default() -> Self {
        Self {
            // 200,000 files (SCAN_MAX_FILES) plus their directories.
            max_entries: 400_000,
            max_bytes: 2 * 1024 * 1024 * 1024,
            max_path: 4096,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TarStats {
    pub entries: u64,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum TarError {
    #[error("entry type not allowed: {0}")]
    EntryType(String),
    #[error("path not allowed: {0}")]
    Path(String),
    #[error("entry below a symbolic link: {0}")]
    BelowSymlink(String),
    #[error("duplicate entry: {0}")]
    Duplicate(String),
    #[error("too many entries")]
    TooManyEntries,
    #[error("source larger than the limit")]
    TooLarge,
    #[error("tar: {0}")]
    Io(#[from] io::Error),
}

/// A file the broker adds below `rules/` (bundled semgrep rules).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraFile {
    /// Relative to `rules/`.
    pub path: String,
    pub data: Vec<u8>,
}

fn normalise_path(p: &Path, max: usize) -> Result<Option<PathBuf>, TarError> {
    let shown = || p.to_string_lossy().chars().take(200).collect::<String>();
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(n) => {
                if n.as_encoded_bytes().contains(&0) {
                    return Err(TarError::Path(shown()));
                }
                out.push(n);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TarError::Path(shown()));
            }
        }
    }
    if out.as_os_str().len() > max {
        return Err(TarError::Path(shown()));
    }
    Ok(if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    })
}

fn dir_header(uid: u64) -> Header {
    let mut h = Header::new_gnu();
    h.set_entry_type(EntryType::Directory);
    // Fixed mode, never taken from the archive: owner-writable only (the writable directories
    // are owned by the sandbox user), traversable by the tools; no setgid/sticky bits.
    h.set_mode(0o755);
    h.set_uid(uid);
    h.set_gid(uid);
    h.set_size(0);
    h.set_mtime(0);
    h
}

/// Writes the normalised tar; returns what was accepted. On error the output is incomplete and
/// must be discarded (the broker then recreates the volume).
pub fn normalise<R: Read, W: Write>(
    input: R,
    output: W,
    limits: TarLimits,
    rules: &[ExtraFile],
) -> Result<TarStats, TarError> {
    let mut b = Builder::new(output);
    b.follow_symlinks(false);
    for (dir, uid) in [
        ("src", 0),
        ("build", SANDBOX_UID),
        ("home", SANDBOX_UID),
        ("cache", SANDBOX_UID),
        ("rules", 0),
        ("rules/semgrep", 0),
    ] {
        b.append_data(&mut dir_header(uid), dir, io::empty())?;
    }
    let mut rule_dirs = HashSet::new();
    for f in rules {
        let rel = normalise_path(Path::new(&f.path), limits.max_path)?
            .ok_or_else(|| TarError::Path(f.path.clone()))?;
        let mut parent = rel.parent();
        let mut dirs = vec![];
        while let Some(p) = parent.filter(|p| !p.as_os_str().is_empty()) {
            dirs.push(p.to_path_buf());
            parent = p.parent();
        }
        for d in dirs.into_iter().rev() {
            if rule_dirs.insert(d.clone()) {
                b.append_data(
                    &mut dir_header(0),
                    Path::new("rules/semgrep").join(&d),
                    io::empty(),
                )?;
            }
        }
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Regular);
        // A bundled rule file: root-owned and read-only for the sandbox user.
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(0);
        h.set_size(f.data.len() as u64);
        b.append_data(
            &mut h,
            Path::new("rules/semgrep").join(&rel),
            f.data.as_slice(),
        )?;
    }

    let mut stats = TarStats::default();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut symlinks: HashSet<PathBuf> = HashSet::new();
    let mut implied_dirs: HashSet<PathBuf> = HashSet::new();
    let mut archive = tar::Archive::new(input);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() {
            continue;
        }
        stats.entries += 1;
        if stats.entries > limits.max_entries {
            return Err(TarError::TooManyEntries);
        }
        let raw = entry.path()?.into_owned();
        let Some(path) = normalise_path(&raw, limits.max_path)? else {
            if kind.is_dir() {
                continue; // "./"
            }
            return Err(TarError::Path(raw.to_string_lossy().into()));
        };
        let shown = || path.to_string_lossy().chars().take(200).collect::<String>();
        // No entry below a symlink, and no symlink or file where a directory is implied.
        let mut anc = path.parent();
        while let Some(a) = anc.filter(|a| !a.as_os_str().is_empty()) {
            if symlinks.contains(a) {
                return Err(TarError::BelowSymlink(shown()));
            }
            implied_dirs.insert(a.to_path_buf());
            anc = a.parent();
        }
        if !seen.insert(path.clone()) {
            return Err(TarError::Duplicate(shown()));
        }
        let target = Path::new("src").join(&path);
        let mtime = entry.header().mtime().unwrap_or(0);
        match kind {
            EntryType::Directory => {
                let mut h = dir_header(0);
                h.set_mtime(mtime);
                b.append_data(&mut h, &target, io::empty())?;
            }
            EntryType::Regular | EntryType::Continuous => {
                if implied_dirs.contains(&path) {
                    return Err(TarError::Duplicate(shown()));
                }
                let size = entry.header().size()?;
                stats.bytes = stats.bytes.saturating_add(size);
                if stats.bytes > limits.max_bytes {
                    return Err(TarError::TooLarge);
                }
                stats.files += 1;
                // Only the "executable" fact survives from the untrusted header; the mode is
                // rebuilt from it, so setuid/setgid/sticky and group/world write never pass.
                let exec = entry.header().mode().unwrap_or(0) & 0o111 != 0;
                let mut h = Header::new_gnu();
                h.set_entry_type(EntryType::Regular);
                h.set_mode(if exec { 0o755 } else { 0o644 });
                h.set_uid(0);
                h.set_gid(0);
                h.set_mtime(mtime);
                h.set_size(size);
                // `append_data` reads exactly `size` bytes; a short entry is an error.
                b.append_data(&mut h, &target, (&mut entry).take(size))?;
            }
            EntryType::Symlink => {
                if implied_dirs.contains(&path) {
                    return Err(TarError::BelowSymlink(shown()));
                }
                let link = entry
                    .link_name()?
                    .ok_or_else(|| TarError::EntryType("symlink without target".into()))?
                    .into_owned();
                let lb = link.as_os_str().as_encoded_bytes();
                if lb.is_empty() || lb.len() > limits.max_path || lb.contains(&0) {
                    return Err(TarError::Path(shown()));
                }
                symlinks.insert(path.clone());
                let mut h = Header::new_gnu();
                h.set_entry_type(EntryType::Symlink);
                // The conventional mode of a link: Linux ignores a symlink's own permissions
                // (access is checked on the target) and Docker's extraction does not chmod links.
                h.set_mode(0o777);
                h.set_uid(0);
                h.set_gid(0);
                h.set_mtime(mtime);
                h.set_size(0);
                b.append_link(&mut h, &target, &link)?;
            }
            other => return Err(TarError::EntryType(format!("{other:?}"))),
        }
    }
    b.into_inner()?.flush()?;
    Ok(stats)
}

#[cfg(test)]
#[allow(clippy::type_complexity)]
mod tests {
    use super::*;

    fn entry(
        b: &mut Builder<Vec<u8>>,
        path: &str,
        kind: EntryType,
        mode: u32,
        data: &[u8],
        link: Option<&str>,
    ) {
        let mut h = Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_uid(1234);
        h.set_gid(1234);
        h.set_size(data.len() as u64);
        // Write the raw name so hostile paths are not normalised by the builder.
        {
            let name = &mut h.as_old_mut().name;
            name[..path.len()].copy_from_slice(path.as_bytes());
        }
        if let Some(l) = link {
            let ln = &mut h.as_old_mut().linkname;
            ln[..l.len()].copy_from_slice(l.as_bytes());
        }
        h.set_cksum();
        b.append(&h, data).unwrap();
    }

    fn tar(entries: &[(&str, EntryType, u32, &[u8], Option<&str>)]) -> Vec<u8> {
        let mut b = Builder::new(Vec::new());
        for (p, k, m, d, l) in entries {
            entry(&mut b, p, *k, *m, d, *l);
        }
        b.into_inner().unwrap()
    }

    fn run(
        input: &[u8],
        limits: TarLimits,
    ) -> Result<
        (
            TarStats,
            Vec<(String, EntryType, u32, u64, u64, Option<String>, Vec<u8>)>,
        ),
        TarError,
    > {
        let mut out = Vec::new();
        let rules = [ExtraFile {
            path: "go/x.yaml".into(),
            data: b"rules: []".to_vec(),
        }];
        let stats = normalise(input, &mut out, limits, &rules)?;
        let mut a = tar::Archive::new(out.as_slice());
        let mut list = vec![];
        for e in a.entries().unwrap() {
            let mut e = e.unwrap();
            let mut data = vec![];
            e.read_to_end(&mut data).unwrap();
            list.push((
                e.path().unwrap().to_string_lossy().to_string(),
                e.header().entry_type(),
                e.header().mode().unwrap(),
                e.header().uid().unwrap(),
                e.header().gid().unwrap(),
                e.link_name()
                    .unwrap()
                    .map(|l| l.to_string_lossy().to_string()),
                data,
            ));
        }
        Ok((stats, list))
    }

    #[test]
    fn headers_are_normalised_and_the_layout_added() {
        let input = tar(&[
            ("./", EntryType::Directory, 0o777, b"", None),
            ("dir/", EntryType::Directory, 0o777, b"", None),
            ("dir/run.sh", EntryType::Regular, 0o4777, b"#!/bin/sh", None),
            ("dir/a.txt", EntryType::Regular, 0o600, b"abc", None),
            (
                "link",
                EntryType::Symlink,
                0o777,
                b"",
                Some("../../etc/passwd"),
            ),
        ]);
        let (stats, list) = run(&input, TarLimits::default()).unwrap();
        assert_eq!(
            stats,
            TarStats {
                entries: 5,
                files: 2,
                bytes: 12
            }
        );
        let find = |p: &str| {
            list.iter()
                .find(|e| e.0.trim_end_matches('/') == p)
                .unwrap_or_else(|| panic!("{p}"))
        };
        for d in ["build", "home", "cache"] {
            let e = find(d);
            assert_eq!(
                (e.1, e.2, e.3, e.4),
                (EntryType::Directory, 0o755, 10001, 10001)
            );
        }
        assert_eq!(find("src").3, 0);
        assert_eq!(find("rules/semgrep/go/x.yaml").6, b"rules: []");
        assert_eq!(find("rules/semgrep/go/x.yaml").3, 0);
        let run_sh = find("src/dir/run.sh");
        assert_eq!(
            (run_sh.2, run_sh.3, run_sh.4),
            (0o755, 0, 0),
            "no setuid, root-owned"
        );
        assert_eq!(find("src/dir/a.txt").2, 0o644);
        assert_eq!(find("src/dir").2, 0o755);
        let l = find("src/link");
        assert_eq!(l.1, EntryType::Symlink);
        assert_eq!(
            l.5.as_deref(),
            Some("../../etc/passwd"),
            "targets are kept, resolved only in the sandbox"
        );
    }

    #[test]
    fn special_and_writable_modes_never_reach_the_tree() {
        let input = tar(&[
            ("sticky/", EntryType::Directory, 0o1777, b"", None),
            ("setgid/", EntryType::Directory, 0o2777, b"", None),
            ("setgid/tool", EntryType::Regular, 0o2755, b"x", None),
            ("setgid/both", EntryType::Regular, 0o6777, b"x", None),
            ("setgid/sticky", EntryType::Regular, 0o1644, b"x", None),
            ("setgid/world", EntryType::Regular, 0o666, b"x", None),
            ("setgid/group", EntryType::Regular, 0o620, b"x", None),
        ]);
        let (_, list) = run(&input, TarLimits::default()).unwrap();
        let mode = |p: &str| {
            list.iter()
                .find(|e| e.0.trim_end_matches('/') == p)
                .unwrap_or_else(|| panic!("{p}"))
                .2
        };
        assert_eq!(mode("src/sticky"), 0o755);
        assert_eq!(mode("src/setgid"), 0o755);
        assert_eq!(mode("src/setgid/tool"), 0o755);
        assert_eq!(mode("src/setgid/both"), 0o755);
        assert_eq!(mode("src/setgid/sticky"), 0o644);
        assert_eq!(mode("src/setgid/world"), 0o644);
        assert_eq!(mode("src/setgid/group"), 0o644);
        for e in &list {
            assert_eq!(e.2 & 0o7000, 0, "special bit on {}", e.0);
            if e.1 != EntryType::Symlink {
                assert_eq!(e.2 & 0o022, 0, "group/world writable {}", e.0);
            }
        }
    }

    #[test]
    fn hostile_entries_are_refused() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "parent",
                tar(&[("../x", EntryType::Regular, 0o644, b"x", None)]),
            ),
            (
                "nested parent",
                tar(&[("a/../../x", EntryType::Regular, 0o644, b"x", None)]),
            ),
            (
                "absolute",
                tar(&[("/etc/x", EntryType::Regular, 0o644, b"x", None)]),
            ),
            (
                "hard link",
                tar(&[
                    ("a", EntryType::Regular, 0o644, b"x", None),
                    ("b", EntryType::Link, 0o644, b"", Some("a")),
                ]),
            ),
            (
                "char device",
                tar(&[("dev", EntryType::Char, 0o644, b"", None)]),
            ),
            (
                "block device",
                tar(&[("dev", EntryType::Block, 0o644, b"", None)]),
            ),
            ("fifo", tar(&[("fifo", EntryType::Fifo, 0o644, b"", None)])),
            (
                "below symlink",
                tar(&[
                    ("l", EntryType::Symlink, 0o777, b"", Some("/work")),
                    ("l/build/x", EntryType::Regular, 0o644, b"x", None),
                ]),
            ),
            (
                "below symlink dir",
                tar(&[
                    ("l", EntryType::Symlink, 0o777, b"", Some("..")),
                    ("l/", EntryType::Directory, 0o755, b"", None),
                ]),
            ),
            (
                "symlink over implied dir",
                tar(&[
                    ("a/b", EntryType::Regular, 0o644, b"x", None),
                    ("a", EntryType::Symlink, 0o777, b"", Some("/")),
                ]),
            ),
            (
                "duplicate",
                tar(&[
                    ("a", EntryType::Regular, 0o644, b"x", None),
                    ("a", EntryType::Regular, 0o644, b"y", None),
                ]),
            ),
            (
                "file then symlink",
                tar(&[
                    ("a", EntryType::Regular, 0o644, b"x", None),
                    ("a", EntryType::Symlink, 0o777, b"", Some("/")),
                ]),
            ),
        ];
        for (name, input) in cases {
            assert!(
                run(&input, TarLimits::default()).is_err(),
                "{name} accepted"
            );
        }
    }

    #[test]
    fn limits_are_enforced() {
        let input = tar(&[
            ("a", EntryType::Regular, 0o644, b"12345", None),
            ("b", EntryType::Regular, 0o644, b"67890", None),
        ]);
        let l = TarLimits::default();
        assert!(matches!(
            run(&input, TarLimits { max_bytes: 9, ..l }),
            Err(TarError::TooLarge)
        ));
        assert!(matches!(
            run(
                &input,
                TarLimits {
                    max_entries: 1,
                    ..l
                }
            ),
            Err(TarError::TooManyEntries)
        ));
        assert!(
            run(
                &input,
                TarLimits {
                    max_bytes: 10,
                    max_entries: 2,
                    ..l
                }
            )
            .is_ok()
        );
        let long = tar(&[("abcdefghij", EntryType::Regular, 0o644, b"", None)]);
        assert!(matches!(
            run(&long, TarLimits { max_path: 9, ..l }),
            Err(TarError::Path(_))
        ));
        // A truncated archive is an error, not a silently shorter tree.
        let full = tar(&[("a", EntryType::Regular, 0o644, &[7u8; 2000], None)]);
        assert!(run(&full[..1200], l).is_err());
    }

    #[test]
    fn long_names_survive() {
        let deep = format!("{}/file.ts", "d".repeat(150));
        let mut b = Builder::new(Vec::new());
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Regular);
        h.set_mode(0o644);
        h.set_size(1);
        b.append_data(&mut h, &deep, &b"x"[..]).unwrap();
        let (_, list) = run(&b.into_inner().unwrap(), TarLimits::default()).unwrap();
        assert!(list.iter().any(|e| e.0 == format!("src/{deep}")));
    }
}
