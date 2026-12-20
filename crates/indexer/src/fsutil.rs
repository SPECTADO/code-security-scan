//! Walking the snapshot and reading files safely. The tree is untrusted: symlinks are never
//! followed (neither for directories nor files), only regular files are opened, files are opened
//! without following a final symlink and without blocking on a FIFO, and the opened file must be
//! the one that was listed (same device and inode). Paths are repository-relative, UTF-8, made
//! of normal components only, and at most 1024 bytes long.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::Options;

/// Directories never entered (version control metadata).
const SKIP_DIRS: &[&str] = &[".git", ".hg", ".svn"];

#[derive(Debug, Clone)]
pub(crate) struct Entry {
    /// Repository-relative path, forward slashes.
    pub rel: String,
    pub abs: PathBuf,
    pub size: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

#[derive(Debug, Default)]
pub(crate) struct WalkReport {
    pub entries: Vec<Entry>,
    pub skipped_symlinks: u64,
    pub skipped_other: u64,
    pub truncated: bool,
}

/// Lists every regular file under `root` (iteratively, depth- and count-capped), sorted by path.
pub(crate) fn walk(root: &Path, opts: &Options) -> io::Result<WalkReport> {
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "index root is not a directory (symlinks are not followed)",
        ));
    }
    let mut report = WalkReport::default();
    // (absolute dir, relative prefix, depth)
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => {
                report.skipped_other += 1;
                continue;
            }
        };
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for item in rd {
            let Ok(item) = item else {
                report.skipped_other += 1;
                continue;
            };
            let name = item.file_name();
            let Some(name) = name.to_str() else {
                // Non-UTF-8 names cannot be represented in the index.
                report.skipped_other += 1;
                continue;
            };
            if !valid_component(name) {
                report.skipped_other += 1;
                continue;
            }
            children.push((name.to_string(), item.path()));
        }
        children.sort();
        for (name, abs) in children {
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                report.skipped_other += 1;
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                report.skipped_symlinks += 1;
                continue;
            }
            if ft.is_dir() {
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                if depth + 1 > opts.max_depth || rel.len() > opts.max_path_bytes {
                    report.skipped_other += 1;
                    continue;
                }
                stack.push((abs, rel, depth + 1));
                continue;
            }
            if !ft.is_file() {
                // FIFOs, sockets, devices: never opened.
                report.skipped_other += 1;
                continue;
            }
            if rel.len() > opts.max_path_bytes {
                report.skipped_other += 1;
                continue;
            }
            if report.entries.len() >= opts.max_files {
                report.truncated = true;
                continue;
            }
            report.entries.push(Entry {
                rel,
                abs,
                size: meta.len(),
                #[cfg(unix)]
                dev: std::os::unix::fs::MetadataExt::dev(&meta),
                #[cfg(unix)]
                ino: std::os::unix::fs::MetadataExt::ino(&meta),
            });
        }
    }
    report.entries.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(report)
}

fn valid_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && matches!(
            Path::new(name).components().next(),
            Some(Component::Normal(_))
        )
}

#[cfg(target_os = "linux")]
const OPEN_FLAGS: i32 = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const OPEN_FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK

/// Opens a listed file: no final symlink, no blocking open, and it must still be the same
/// regular file that was listed.
pub(crate) fn open(entry: &Entry) -> io::Result<File> {
    let mut oo = OpenOptions::new();
    oo.read(true);
    #[cfg(all(
        unix,
        any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.custom_flags(OPEN_FLAGS);
    }
    let file = oo.open(&entry.abs)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != entry.dev || meta.ino() != entry.ino {
            return Err(io::Error::other("file changed while indexing"));
        }
    }
    Ok(file)
}

/// Reads at most `cap` bytes; `Ok(None)` when the file is larger.
pub(crate) fn read_capped(entry: &Entry, cap: u64) -> io::Result<Option<Vec<u8>>> {
    let file = open(entry)?;
    let mut buf = Vec::new();
    file.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Ok(None);
    }
    Ok(Some(buf))
}

/// Facts computed in one streaming pass over a file's bytes.
#[derive(Debug, Clone)]
pub(crate) struct TextFacts {
    pub sha256: String,
    pub bytes: u64,
    pub lines: u64,
    pub max_line_bytes: u64,
    pub has_nul: bool,
    /// Line windows of `window_lines` lines: (start_line, end_line, start_byte, end_byte,
    /// body_hash). Capped; the last window absorbs the rest of the file.
    pub windows: Vec<(u32, u32, u64, u64, String)>,
}

/// Whitespace normaliser feeding a hasher: runs of ASCII whitespace become one space, leading
/// and trailing whitespace is dropped. Works on raw bytes (invalid UTF-8 is hashed as is).
pub(crate) struct NormHasher {
    hasher: Sha256,
    pending_space: bool,
    started: bool,
}

impl NormHasher {
    pub(crate) fn new() -> Self {
        NormHasher {
            hasher: Sha256::new(),
            pending_space: false,
            started: false,
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let mut run_start = None;
        for (i, &b) in data.iter().enumerate() {
            if b.is_ascii_whitespace() {
                if let Some(s) = run_start.take() {
                    self.hasher.update(&data[s..i]);
                }
                if self.started {
                    self.pending_space = true;
                }
            } else {
                if run_start.is_none() {
                    if self.pending_space {
                        self.hasher.update(b" ");
                        self.pending_space = false;
                    }
                    run_start = Some(i);
                }
                self.started = true;
            }
        }
        if let Some(s) = run_start {
            self.hasher.update(&data[s..]);
        }
    }

    pub(crate) fn finish(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

/// `sha256` of the whitespace-normalised bytes.
pub(crate) fn norm_hash(data: &[u8]) -> String {
    let mut h = NormHasher::new();
    h.update(data);
    h.finish()
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Streams `reader` once: content hash, size, line count, longest line, NUL detection in the
/// first 8 KiB, and normalised hashes of line windows.
pub(crate) fn text_facts(
    mut reader: impl Read,
    window_lines: u32,
    max_windows: usize,
) -> io::Result<TextFacts> {
    let mut sha = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut bytes: u64 = 0;
    let mut newlines: u64 = 0;
    let mut line_len: u64 = 0;
    let mut max_line: u64 = 0;
    let mut has_nul = false;
    let mut last_byte: Option<u8> = None;
    let mut windows = Vec::new();
    let mut win_start_line: u32 = 1;
    let mut win_start_byte: u64 = 0;
    let mut win_hasher = NormHasher::new();
    let mut lines_in_window: u32 = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let chunk = &buf[..n];
        sha.update(chunk);
        if bytes < 8192 {
            let end = ((8192 - bytes) as usize).min(n);
            has_nul |= chunk[..end].contains(&0);
        }
        let mut seg_start = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'\n' {
                newlines += 1;
                max_line = max_line.max(line_len);
                line_len = 0;
                lines_in_window += 1;
                let can_close = windows.len() + 1 < max_windows;
                if lines_in_window >= window_lines && can_close {
                    win_hasher.update(&chunk[seg_start..=i]);
                    seg_start = i + 1;
                    let end_byte = bytes + i as u64 + 1;
                    let end_line = win_start_line + lines_in_window - 1;
                    let h = std::mem::replace(&mut win_hasher, NormHasher::new());
                    windows.push((
                        win_start_line,
                        end_line,
                        win_start_byte,
                        end_byte,
                        h.finish(),
                    ));
                    win_start_line = end_line.saturating_add(1);
                    win_start_byte = end_byte;
                    lines_in_window = 0;
                }
            } else {
                line_len += 1;
            }
        }
        win_hasher.update(&chunk[seg_start..]);
        last_byte = chunk.last().copied().or(last_byte);
        bytes += n as u64;
    }
    max_line = max_line.max(line_len);
    let lines = if bytes == 0 {
        0
    } else if last_byte == Some(b'\n') {
        newlines
    } else {
        newlines + 1
    };
    if bytes > win_start_byte || windows.is_empty() {
        let end_line = (lines as u32).max(win_start_line);
        windows.push((
            win_start_line,
            end_line,
            win_start_byte,
            bytes,
            win_hasher.finish(),
        ));
    }
    Ok(TextFacts {
        sha256: hex::encode(sha.finalize()),
        bytes,
        lines,
        max_line_bytes: max_line,
        has_nul,
        windows,
    })
}

/// Lexically joins `base_dir` (repository-relative) and a relative path; `None` if the result
/// would leave the repository.
pub(crate) fn join_rel(base_dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').collect()
    };
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    Some(parts.join("/"))
}

/// Directory part of a repository-relative path (`""` for top-level files).
pub(crate) fn dir_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[..i],
        None => "",
    }
}

pub(crate) fn file_name(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// File name without its last extension (`a.test.ts` -> `a.test`).
pub(crate) fn file_stem(path: &str) -> &str {
    let name = file_name(path);
    match name.rfind('.') {
        Some(0) | None => name,
        Some(i) => &name[..i],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalised_hash_ignores_whitespace_layout_only() {
        assert_eq!(norm_hash(b"a  b\n\tc"), norm_hash(b"  a b c \n"));
        assert_ne!(norm_hash(b"ab c"), norm_hash(b"a b c"));
        let mut h = NormHasher::new();
        h.update(b"a ");
        h.update(b" b");
        assert_eq!(h.finish(), norm_hash(b"a b"));
    }

    #[test]
    fn text_facts_counts_lines_and_windows() {
        let data = "l1\nl2\nl3\nl4\nl5";
        let f = text_facts(data.as_bytes(), 2, 100).unwrap();
        assert_eq!(f.lines, 5);
        assert_eq!(f.bytes, 14);
        assert_eq!(f.windows.len(), 3);
        assert_eq!(f.windows[0].0, 1);
        assert_eq!(f.windows[0].1, 2);
        assert_eq!(f.windows[2].0, 5);
        assert_eq!(f.windows[2].1, 5);
        assert_eq!(f.sha256, sha256_hex(data.as_bytes()));
        let capped = text_facts(data.as_bytes(), 1, 2).unwrap();
        assert_eq!(capped.windows.len(), 2);
        assert_eq!(capped.windows[1].1, 5);
        let empty = text_facts(&b""[..], 400, 10).unwrap();
        assert_eq!(empty.lines, 0);
        assert_eq!(empty.windows.len(), 1);
    }

    #[test]
    fn join_rel_refuses_to_leave_the_root() {
        assert_eq!(join_rel("a/b", "../c").as_deref(), Some("a/c"));
        assert_eq!(join_rel("a", "../../x"), None);
        assert_eq!(join_rel("", "./x/./y").as_deref(), Some("x/y"));
    }
}
