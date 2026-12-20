//! Read-only access to the scan's pristine snapshot on the worker (§ 5.4 item 1).
//!
//! Paths given by a model are relative to the snapshot root. They are normalised (`./` and
//! empty segments dropped) and refused when absolute, when they contain `..`, a NUL byte or a
//! backslash, or when any component on the way is a symbolic link (checked with `lstat` per
//! component, then the file is opened with `O_NOFOLLOW` and its device and inode compared with
//! the checked entry). Nothing here writes, and nothing follows a link.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Largest file the tools read (bytes); larger files are refused (excerpts of them come from
/// the index line ranges, which are also cut).
pub const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;

/// Largest file `search_code` looks into.
pub const MAX_SEARCH_FILE_BYTES: u64 = 1024 * 1024;

/// Most files `search_code` visits.
pub const MAX_SEARCH_FILES: usize = 20_000;

/// Why a path or file was refused (the message is shown to the model; it names no host path).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    #[error("path refused: {0}")]
    Refused(&'static str),
    #[error("not found")]
    NotFound,
    #[error("file too large")]
    TooLarge,
    #[error("binary file")]
    Binary,
    #[error("read failed")]
    Io,
}

/// The normalised form of a model-supplied relative path (`a/b/c`).
pub fn normalise(rel: &str) -> Result<String, SnapshotError> {
    if rel.is_empty() || rel.len() > 4096 {
        return Err(SnapshotError::Refused("empty or too long"));
    }
    if rel.contains('\0') || rel.contains('\\') || rel.chars().any(char::is_control) {
        return Err(SnapshotError::Refused("invalid character"));
    }
    let mut parts = Vec::new();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(s) => parts.push(
                s.to_str()
                    .ok_or(SnapshotError::Refused("invalid character"))?
                    .to_owned(),
            ),
            Component::CurDir => {}
            Component::ParentDir => return Err(SnapshotError::Refused("'..' is not allowed")),
            Component::RootDir | Component::Prefix(_) => {
                return Err(SnapshotError::Refused("absolute paths are not allowed"));
            }
        }
    }
    if parts.is_empty() {
        return Err(SnapshotError::Refused("empty path"));
    }
    Ok(parts.join("/"))
}

#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const O_NOFOLLOW: i32 = 0x0100;

/// Walks `rel` below `root` without following links; returns the absolute path and its
/// `lstat` metadata.
fn walk(root: &Path, rel: &str) -> Result<(PathBuf, std::fs::Metadata), SnapshotError> {
    let norm = normalise(rel)?;
    let root_meta = std::fs::symlink_metadata(root).map_err(|_| SnapshotError::NotFound)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(SnapshotError::Refused("snapshot root is not a directory"));
    }
    let mut cur = root.to_path_buf();
    let mut meta = root_meta;
    let parts: Vec<&str> = norm.split('/').collect();
    for (i, p) in parts.iter().enumerate() {
        cur.push(p);
        meta = std::fs::symlink_metadata(&cur).map_err(|_| SnapshotError::NotFound)?;
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::Refused("symbolic links are not followed"));
        }
        if i + 1 < parts.len() && !meta.is_dir() {
            return Err(SnapshotError::NotFound);
        }
    }
    Ok((cur, meta))
}

/// Whether `rel` is a directory inside the snapshot (no link on the way).
pub fn is_dir(root: &Path, rel: &str) -> bool {
    walk(root, rel).is_ok_and(|(_, m)| m.is_dir())
}

/// Opens a regular file inside the snapshot (module docs).
pub fn open(root: &Path, rel: &str) -> Result<(File, u64), SnapshotError> {
    let (abs, meta) = walk(root, rel)?;
    if !meta.is_file() {
        return Err(SnapshotError::NotFound);
    }
    let mut oo = OpenOptions::new();
    oo.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.custom_flags(O_NOFOLLOW);
    }
    let file = oo.open(&abs).map_err(|_| SnapshotError::Io)?;
    let opened = file.metadata().map_err(|_| SnapshotError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(SnapshotError::Refused("file changed while opening"));
        }
    }
    if !opened.is_file() {
        return Err(SnapshotError::NotFound);
    }
    Ok((file, opened.len()))
}

/// The whole text of a file (lossy UTF-8), refusing binary files and files above
/// [`MAX_READ_BYTES`].
pub fn read_text(root: &Path, rel: &str) -> Result<String, SnapshotError> {
    let (file, len) = open(root, rel)?;
    if len > MAX_READ_BYTES {
        return Err(SnapshotError::TooLarge);
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(MAX_READ_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| SnapshotError::Io)?;
    if buf.len() as u64 > MAX_READ_BYTES {
        return Err(SnapshotError::TooLarge);
    }
    if buf.iter().take(8192).any(|b| *b == 0) {
        return Err(SnapshotError::Binary);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Lines `start..=end` (1-based, clamped to the file) with their numbers, and the file's line
/// count. `None` bounds mean the start or the end of the file.
pub fn read_lines(
    root: &Path,
    rel: &str,
    start: Option<usize>,
    end: Option<usize>,
) -> Result<(Vec<(usize, String)>, usize), SnapshotError> {
    let text = read_text(root, rel)?;
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let s = start.unwrap_or(1).max(1);
    let e = end.unwrap_or(total).min(total);
    let out = if s > e {
        Vec::new()
    } else {
        lines[s - 1..e]
            .iter()
            .enumerate()
            .map(|(i, l)| (s + i, (*l).to_owned()))
            .collect()
    };
    Ok((out, total))
}

/// Numbered text (`  12| code`) for a fenced excerpt.
pub fn numbered(lines: &[(usize, String)]) -> String {
    let width = lines.last().map(|(n, _)| n.to_string().len()).unwrap_or(1);
    let mut out = String::new();
    for (n, l) in lines {
        out.push_str(&format!("{n:>width$}| {l}\n"));
    }
    out
}

/// The line count of a file, `None` when it cannot be read.
pub fn line_count(root: &Path, rel: &str) -> Option<usize> {
    read_text(root, rel).ok().map(|t| t.lines().count())
}

/// One `search_code` match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub path: String,
    pub line: usize,
    pub text: String,
}

/// Case-sensitive literal search below `prefix` (or the whole snapshot): directories and files
/// in byte order, `.git` skipped, symbolic links never followed, at most [`MAX_SEARCH_FILES`]
/// files and `max_results` matches. Returns the matches and whether the search stopped early.
pub fn search(
    root: &Path,
    query: &str,
    prefix: Option<&str>,
    max_results: usize,
) -> Result<(Vec<Match>, bool), SnapshotError> {
    if query.is_empty() || query.len() > 200 || query.contains('\n') {
        return Err(SnapshotError::Refused(
            "query must be 1-200 characters on one line",
        ));
    }
    let start_rel = match prefix {
        Some(p) if !p.trim().is_empty() && p.trim() != "." => Some(normalise(p)?),
        _ => None,
    };
    let (start, start_meta) = match &start_rel {
        Some(r) => walk(root, r)?,
        None => (
            root.to_path_buf(),
            std::fs::symlink_metadata(root).map_err(|_| SnapshotError::NotFound)?,
        ),
    };
    let mut out = Vec::new();
    let mut visited = 0usize;
    let mut truncated = false;
    // (absolute, relative) work list, depth first, sorted.
    let mut stack: Vec<(PathBuf, String, bool)> = vec![(
        start,
        start_rel.clone().unwrap_or_default(),
        start_meta.is_dir(),
    )];
    while let Some((abs, rel, is_dir)) = stack.pop() {
        if out.len() >= max_results || visited >= MAX_SEARCH_FILES {
            truncated = true;
            break;
        }
        if is_dir {
            let Ok(rd) = std::fs::read_dir(&abs) else {
                continue;
            };
            let mut entries: Vec<(String, PathBuf, bool)> = Vec::new();
            for e in rd.flatten() {
                let Ok(ft) = e.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                let Some(name) = e.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if name == ".git" {
                    continue;
                }
                if ft.is_dir() || ft.is_file() {
                    entries.push((name, e.path(), ft.is_dir()));
                }
            }
            entries.sort_by(|a, b| b.0.cmp(&a.0));
            for (name, p, d) in entries {
                let r = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                stack.push((p, r, d));
            }
            continue;
        }
        visited += 1;
        let Ok((file, len)) = open(root, &rel) else {
            continue;
        };
        if len > MAX_SEARCH_FILE_BYTES {
            continue;
        }
        let mut buf = Vec::new();
        if file
            .take(MAX_SEARCH_FILE_BYTES)
            .read_to_end(&mut buf)
            .is_err()
            || buf.iter().take(8192).any(|b| *b == 0)
        {
            continue;
        }
        let text = String::from_utf8_lossy(&buf);
        for (i, l) in text.lines().enumerate() {
            if l.contains(query) {
                out.push(Match {
                    path: rel.clone(),
                    line: i + 1,
                    text: l.to_owned(),
                });
                if out.len() >= max_results {
                    truncated = true;
                    break;
                }
            }
        }
    }
    Ok((out, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> PathBuf {
        let d = std::env::temp_dir().join(format!("css-agents-snap-{}", crate::fence::nonce()));
        std::fs::create_dir_all(d.join("src/routes")).unwrap();
        std::fs::write(d.join("src/routes/user.ts"), "a\nfind me\nc\n").unwrap();
        std::fs::write(d.join("src/app.ts"), "find me too\n").unwrap();
        std::fs::write(d.join("bin.dat"), [0u8, 1, 2, 3]).unwrap();
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::write(d.join(".git/config"), "find me in git\n").unwrap();
        d
    }

    #[test]
    fn normalisation_refuses_escapes() {
        assert_eq!(normalise("./src//a.ts").unwrap(), "src/a.ts");
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a\\b",
            "a\0b",
            "a/\n",
        ] {
            assert!(normalise(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn reads_inside_and_refuses_outside_and_links() {
        let d = tree();
        let (lines, total) = read_lines(&d, "src/routes/user.ts", Some(2), Some(9)).unwrap();
        assert_eq!(total, 3);
        assert_eq!(lines, vec![(2, "find me".into()), (3, "c".into())]);
        assert_eq!(read_text(&d, "bin.dat"), Err(SnapshotError::Binary));
        assert_eq!(read_text(&d, "nope.ts"), Err(SnapshotError::NotFound));
        assert!(matches!(
            read_text(&d, "../etc/passwd"),
            Err(SnapshotError::Refused(_))
        ));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", d.join("src/link.ts")).unwrap();
            std::os::unix::fs::symlink(d.join("src"), d.join("dirlink")).unwrap();
            assert!(matches!(
                read_text(&d, "src/link.ts"),
                Err(SnapshotError::Refused(_))
            ));
            assert!(matches!(
                read_text(&d, "dirlink/app.ts"),
                Err(SnapshotError::Refused(_))
            ));
            let (m, _) = search(&d, "root:", None, 10).unwrap();
            assert!(m.is_empty(), "search must not follow links: {m:?}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn search_is_ordered_bounded_and_skips_git() {
        let d = tree();
        let (m, truncated) = search(&d, "find me", None, 10).unwrap();
        assert!(!truncated);
        let paths: Vec<&str> = m.iter().map(|x| x.path.as_str()).collect();
        assert_eq!(paths, vec!["src/app.ts", "src/routes/user.ts"]);
        let (m, truncated) = search(&d, "find me", Some("src/routes"), 10).unwrap();
        assert_eq!(m.len(), 1);
        assert!(!truncated);
        let (m, truncated) = search(&d, "find me", None, 1).unwrap();
        assert_eq!(m.len(), 1);
        assert!(truncated);
        assert!(search(&d, "x", Some("../"), 1).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
