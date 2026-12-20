//! Content hash of a working tree (`docs/design/stage2.md` § 6.3, § 20.4): the worker records it
//! for every scan's source (`scan.source` phase detail, crash takeover checks it) and
//! `scanctl bench run` computes it over the suite's app directories to prove that a bench scan
//! read exactly the scored tree.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Why a tree could not be hashed.
#[derive(Debug, thiserror::Error)]
pub enum TreeError {
    #[error("reading the working tree: {0}")]
    Io(#[from] std::io::Error),
    #[error("a path is not valid UTF-8")]
    NotUtf8,
    #[error("working tree larger than {0} bytes")]
    TooLarge(u64),
    #[error("working tree has more than {0} files")]
    TooManyFiles(u64),
}

/// Content hash of a working tree: sorted entries (regular files by content hash and executable
/// bit, symbolic links by target, empty directories), `.git` excluded, symbolic links never
/// followed. Also enforces the file and size limits.
pub fn hash(root: &Path, max_files: u64, max_bytes: u64) -> Result<TreeStats, TreeError> {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut bytes = 0u64;
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = root.join(&rel);
        let mut children: Vec<_> = std::fs::read_dir(&dir)?.collect::<Result<_, _>>()?;
        children.sort_by_key(|e| e.file_name());
        for e in children {
            let name = e.file_name();
            if name == ".git" {
                continue;
            }
            let rel_child = rel.join(&name);
            let path_str = rel_child
                .to_str()
                .ok_or(TreeError::NotUtf8)?
                .replace('\\', "/");
            let meta = std::fs::symlink_metadata(e.path())?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                let target = std::fs::read_link(e.path())?;
                entries.push((path_str, format!("l:{}", target.to_string_lossy())));
            } else if ft.is_dir() {
                stack.push(rel_child);
            } else if ft.is_file() {
                bytes += meta.len();
                if bytes > max_bytes {
                    return Err(TreeError::TooLarge(max_bytes));
                }
                let mut h = Sha256::new();
                let mut f = std::fs::File::open(e.path())?;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    h.update(&buf[..n]);
                }
                #[cfg(unix)]
                let exec = {
                    use std::os::unix::fs::PermissionsExt as _;
                    meta.permissions().mode() & 0o111 != 0
                };
                #[cfg(not(unix))]
                let exec = false;
                entries.push((
                    path_str,
                    format!("f:{}:{}", u8::from(exec), hex::encode(h.finalize())),
                ));
            }
            if entries.len() as u64 > max_files {
                return Err(TreeError::TooManyFiles(max_files));
            }
        }
    }
    entries.sort();
    let mut h = Sha256::new();
    for (p, v) in &entries {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
        h.update((v.len() as u64).to_le_bytes());
        h.update(v.as_bytes());
    }
    Ok(TreeStats {
        hash: hex::encode(h.finalize()),
        files: entries.len() as u64,
        bytes,
    })
}

/// Result of [`hash`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeStats {
    pub hash: String,
    pub files: u64,
    pub bytes: u64,
}
