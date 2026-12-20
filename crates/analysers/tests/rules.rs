//! Structure check of our semgrep rules through `analysers/semgrep/validate.rb` (standard
//! library ruby only). The semantic check is `semgrep --test`, see `analysers/semgrep/README.md`.

use std::path::PathBuf;
use std::process::Command;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../analysers/semgrep")
}

#[test]
fn rule_files_are_structurally_valid_and_have_test_cases() {
    let script = dir().join("validate.rb");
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

#[test]
fn every_rule_id_is_in_our_namespace_and_the_parser_keeps_it() {
    // Semgrep prefixes ids with the directory of the rules file; the parser must strip that.
    for f in ["js-ts.yaml", "go.yaml"] {
        let text = std::fs::read_to_string(dir().join(f)).unwrap();
        let ids: Vec<&str> = text
            .lines()
            .filter_map(|l| l.trim_start().strip_prefix("- id: "))
            .collect();
        assert!(!ids.is_empty());
        for id in ids {
            assert!(id.starts_with("css."), "{id}");
            let report = format!(
                r#"{{"results":[{{"check_id":"rules.mounted.here.{id}","path":"a.ts","start":{{"line":1}},"end":{{"line":1}},"extra":{{"message":"m"}}}}]}}"#
            );
            let (hits, _) = analysers::parse_semgrep(report.as_bytes()).unwrap();
            assert_eq!(hits[0].rule_id, id);
        }
    }
}
