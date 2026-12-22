//! The normalised tar of the working tree uploaded to the sandbox (§ 7.2, § 7.6): owner 0:0,
//! modes 0644/0755, mtime 0, entries sorted, symbolic links kept as links (never followed),
//! `.git` and every special file left out. Written to a file under the scan's scratch directory
//! (a working tree can be up to `SCAN_MAX_REPO_BYTES`) and streamed from there.

use std::path::{Path, PathBuf};

use anyhow::Context as _;

/// Writes the tar of `root` to `dest`; returns the number of entries.
pub fn write_tar(root: &Path, dest: &Path) -> anyhow::Result<u64> {
    let file = std::fs::File::create(dest).context("creating the source tar")?;
    let mut builder = tar::Builder::new(std::io::BufWriter::new(file));
    builder.follow_symlinks(false);
    let mut count = 0u64;
    let mut stack: Vec<PathBuf> = vec![PathBuf::new()];
    let mut entries: Vec<PathBuf> = Vec::new();
    while let Some(rel) = stack.pop() {
        let mut children: Vec<_> =
            std::fs::read_dir(root.join(&rel))?.collect::<Result<Vec<_>, _>>()?;
        children.sort_by_key(|e| e.file_name());
        for e in children {
            if e.file_name() == ".git" {
                continue;
            }
            let child = rel.join(e.file_name());
            let ft = std::fs::symlink_metadata(e.path())?.file_type();
            if ft.is_dir() {
                entries.push(child.clone());
                stack.push(child);
            } else if ft.is_file() || ft.is_symlink() {
                entries.push(child);
            }
        }
    }
    entries.sort();
    for rel in entries {
        let full = root.join(&rel);
        let meta = std::fs::symlink_metadata(&full)?;
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_username("")?;
        header.set_groupname("")?;
        let ft = meta.file_type();
        if ft.is_dir() {
            header.set_entry_type(tar::EntryType::Directory);
            // Fixed modes, never copied from the working tree (the broker rewrites them again).
            header.set_mode(0o755);
            header.set_size(0);
            builder.append_data(&mut header, &rel, std::io::empty())?;
        } else if ft.is_symlink() {
            let target = std::fs::read_link(&full)?;
            header.set_entry_type(tar::EntryType::Symlink);
            // The conventional mode of a link; Linux ignores a symlink's own permissions.
            header.set_mode(0o777);
            header.set_size(0);
            builder.append_link(&mut header, &rel, &target)?;
        } else {
            #[cfg(unix)]
            let exec = {
                use std::os::unix::fs::PermissionsExt as _;
                meta.permissions().mode() & 0o111 != 0
            };
            #[cfg(not(unix))]
            let exec = false;
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(if exec { 0o755 } else { 0o644 });
            header.set_size(meta.len());
            let f = std::fs::File::open(&full)?;
            builder.append_data(&mut header, &rel, f)?;
        }
        count += 1;
    }
    builder
        .into_inner()?
        .into_inner()
        .map_err(|e| e.into_error())?
        .sync_all()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tar_is_normalised_and_skips_git() {
        let d = std::env::temp_dir().join(format!("css-wp5-tar-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(d.join("src/.git")).unwrap();
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::write(d.join("src/a.ts"), "x").unwrap();
        std::fs::write(d.join(".git/config"), "secret").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", d.join("src/l")).unwrap();
        let out = d.with_extension("tar");
        write_tar(&d, &out).unwrap();
        let mut ar = tar::Archive::new(std::fs::File::open(&out).unwrap());
        let mut names = Vec::new();
        for e in ar.entries().unwrap() {
            let e = e.unwrap();
            let h = e.header();
            assert_eq!(h.uid().unwrap(), 0);
            assert_eq!(h.mtime().unwrap(), 0);
            names.push(e.path().unwrap().to_string_lossy().into_owned());
        }
        assert!(names.iter().all(|n| !n.contains(".git")), "{names:?}");
        assert!(names.contains(&"src/a.ts".to_owned()));
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_file(&out).unwrap();
    }

    /// Modes in the (untrusted) working tree never reach the tar: setuid/setgid/sticky and
    /// group/world write are dropped, only "executable or not" survives.
    #[cfg(unix)]
    #[test]
    fn tree_modes_are_not_copied() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("css-tar-modes-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(d.join("open")).unwrap();
        let set = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        for (name, mode) in [("setid", 0o6777), ("world", 0o666), ("sticky", 0o1644)] {
            let p = d.join("open").join(name);
            std::fs::write(&p, "x").unwrap();
            set(&p, mode);
        }
        set(&d.join("open"), 0o1777);
        let out = d.with_extension("tar");
        write_tar(&d, &out).unwrap();
        let mut ar = tar::Archive::new(std::fs::File::open(&out).unwrap());
        let mut modes = std::collections::BTreeMap::new();
        for e in ar.entries().unwrap() {
            let e = e.unwrap();
            let name = e.path().unwrap().to_string_lossy().into_owned();
            modes.insert(name, e.header().mode().unwrap());
        }
        assert_eq!(modes["open"], 0o755);
        assert_eq!(modes["open/setid"], 0o755);
        assert_eq!(modes["open/world"], 0o644);
        assert_eq!(modes["open/sticky"], 0o644);
        set(&d.join("open"), 0o755);
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_file(&out).unwrap();
    }
}
