//! The check packs in `packs/` (docs/design/stage2.md § 36.2, ADR 0048).
//!
//! The manifests are parsed and validated by the loader (`app_core::packs`, unit tests there);
//! this test checks the embedded set once more from outside the crate and runs
//! `packs/validate.rb`, the structure check of the semgrep rule files and their test cases
//! (Ruby standard library only). `semgrep --test` with the pinned engine is run by hand (see
//! `packs/README.md`).

use std::path::PathBuf;
use std::process::Command;

use app_core::packs::PackSet;

#[test]
fn embedded_packs_parse_and_match_the_directory() {
    let set = PackSet::parse_embedded().unwrap_or_else(|e| panic!("{e}"));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
        .expect("packs/")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("pack.toml").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    let embedded: Vec<String> = set.packs.iter().map(|p| p.id.clone()).collect();
    assert_eq!(embedded, on_disk, "every packs/<id>/pack.toml is embedded");
}

#[test]
fn rule_files_are_structurally_valid() {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs/validate.rb");
    assert!(script.exists());
    let out = match Command::new("ruby").arg(&script).output() {
        Ok(o) => o,
        Err(e) => {
            assert!(
                std::env::var_os("REQUIRE_RULE_CHECK").is_none(),
                "ruby is required: {e}"
            );
            eprintln!("skipped: ruby not available ({e})");
            return;
        }
    };
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
