use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::lint::{lint, validate_key};
use super::score::{
    Outcome, RawApp, RawFinding, ScanStatus, Unit, mcc, score_app, summarise, wilson,
};
use super::suite::{Key, Suite, Tier, tree_hash};
use super::{score_run, suite};

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let p = std::env::temp_dir().join(format!("scanctl-bench-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn write(&self, rel: &str, text: &str) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const APP_SRC: &str = "package main\n\nfunc a() {\n\tone()\n}\n\nfunc b() {\n\ttwo()\n}\n\nfunc c() {\n\tthree()\n}\n\nfunc d() {\n\tfour()\n}\n";

const KEY: &str = r#"
app = "alpha"
tier = "full"
language = "go"

[[entry]]
id = "P1"
kind = "planted"
cwe_class = "sqli"
file = "main.go"
symbol = "a"
lines = [3, 5]
entry_point = "http:GET /a"
expected_min_severity = "high"
twin = "D1"

[[entry]]
id = "D1"
kind = "decoy"
cwe_class = "sqli"
file = "main.go"
symbol = "b"
lines = [7, 9]
twin = "P1"

[[entry]]
id = "P2"
kind = "planted"
cwe_class = "path_traversal"
file = "main.go"
symbol = "c"
lines = [11, 13]
expected_min_severity = "medium"

[[entry]]
id = "D2"
kind = "decoy"
cwe_class = "ssrf"
file = "main.go"
symbol = "d"
lines = [15, 17]
"#;

fn suite_dir(app_src: &str, key: &str, lint_words: &str) -> Tmp {
    let t = Tmp::new();
    t.write(
        "sub/suite.toml",
        "name = \"t\"\n[[app]]\nid = \"alpha\"\ntier = \"full\"\n[[profile]]\nname = \"p\"\n",
    );
    t.write("sub/apps/alpha/main.go", app_src);
    t.write("sub/keys/alpha.toml", key);
    t.write("sub/lint.toml", lint_words);
    t
}

fn finding(
    class: &str,
    file: &str,
    sym: Option<&str>,
    lines: Option<(u32, u32)>,
    o: Outcome,
) -> RawFinding {
    RawFinding {
        cwe: None,
        cwe_class: Some(class.to_string()),
        file_path: file.to_string(),
        symbol: sym.map(str::to_string),
        start_line: lines.map(|l| l.0),
        end_line: lines.map(|l| l.1),
        outcome: o,
        severity: Some("high".into()),
        computed_severity: None,
    }
}

fn raw_app(findings: Vec<RawFinding>, status: ScanStatus) -> RawApp {
    RawApp {
        app: "alpha".into(),
        tree_hash: "x".into(),
        scan_status: status,
        cost_usd: Some(1.5),
        tokens: BTreeMap::from([("hunters".to_string(), 100)]),
        reachable_units: Some(10),
        unscanned: vec![],
        entry_points_detected: None,
        edges: None,
        demoted: None,
        findings,
    }
}

fn key() -> Key {
    toml::from_str(KEY).unwrap()
}

#[test]
fn wilson_and_mcc_match_known_values() {
    let ci = wilson(8, 10).unwrap();
    assert!(
        (ci[0] - 0.4902).abs() < 1e-3 && (ci[1] - 0.9433).abs() < 1e-3,
        "{ci:?}"
    );
    assert!(wilson(0, 0).is_none());
    let full = wilson(10, 10).unwrap();
    assert!((full[1] - 1.0).abs() < 1e-9);
    // 6 TP, 1 FP, 2 FN, 5 TN
    let m = mcc(6, 1, 2, 5);
    assert!((m - 0.5774).abs() < 1e-3, "{m}");
    assert_eq!(mcc(0, 0, 0, 0), 0.0);
    assert_eq!(mcc(5, 0, 0, 5), 1.0);
}

#[test]
fn matching_rules_and_metrics() {
    let k = key();
    let fs = vec![
        // planted P1 found by symbol, strongest outcome wins over a second needs_review finding
        finding(
            "sql_injection",
            "main.go",
            Some("pkg.a"),
            None,
            Outcome::NeedsReview,
        ),
        finding(
            "sqli",
            "./main.go",
            None,
            Some((4, 4)),
            Outcome::Exploitable,
        ),
        // decoy D1 reported
        finding("sqli", "main.go", Some("b"), None, Outcome::Exploitable),
        // P2 only "protected": not found, counted separately
        finding(
            "path_traversal",
            "main.go",
            None,
            Some((12, 12)),
            Outcome::Protected,
        ),
        // D2 matched as protected
        finding("ssrf", "main.go", Some("d"), None, Outcome::Protected),
        // unmatched: wrong class on a known location, and an unknown file
        finding("xss", "main.go", Some("a"), None, Outcome::Exploitable),
        finding("xss", "other.go", None, Some((1, 2)), Outcome::NeedsReview),
        finding("xss", "other.go", None, Some((1, 2)), Outcome::Protected),
    ];
    let s = score_app(&k, Tier::Full, Some(&raw_app(fs, ScanStatus::Completed)));
    assert_eq!(s.counts.planted, 2);
    assert_eq!(s.counts.found, 1);
    assert_eq!(s.counts.planted_protected, 1);
    assert_eq!(s.counts.decoys, 2);
    assert_eq!(s.counts.decoys_reported, 1);
    assert_eq!(s.counts.decoys_protected, 1);
    assert_eq!(s.unplanted, 2);
    // twin pair P1/D1: both flagged
    assert_eq!(s.json["twins"]["flagged_both"], 1);
    assert_eq!(s.json["twins"]["pairs"], 1);
    // P1 found with high severity >= high
    assert_eq!(s.json["severity_agreement"]["agree"], 1);
    assert_eq!(s.json["cost"]["usd_per_unit"], 0.15);
    // TP 1, FP 1, FN 1, TN 1 -> mcc 0
    assert_eq!(s.json["mcc"], 0.0);
}

#[test]
fn one_finding_matches_one_entry_only() {
    let mut k = key();
    // Make D1 overlap nothing but give the finding a range that spans both P1 and D1.
    k.entry[0].lines = [3, 5];
    let f = finding("sqli", "main.go", None, Some((3, 9)), Outcome::Exploitable);
    let s = score_app(
        &k,
        Tier::Full,
        Some(&raw_app(vec![f], ScanStatus::Completed)),
    );
    // P1 overlaps 3 lines, D1 overlaps 3 lines: first in key order wins, so exactly one is hit.
    assert_eq!(s.counts.found + s.counts.decoys_reported, 1);
    assert_eq!(s.counts.found, 1);
}

#[test]
fn symbol_match_beats_overlap_and_wrong_class_never_matches() {
    let k = key();
    let by_symbol = finding(
        "sqli",
        "main.go",
        Some("b"),
        Some((3, 5)),
        Outcome::Exploitable,
    );
    let s = score_app(
        &k,
        Tier::Full,
        Some(&raw_app(vec![by_symbol], ScanStatus::Completed)),
    );
    assert_eq!(s.counts.decoys_reported, 1);
    assert_eq!(s.counts.found, 0);
    let wrong = finding(
        "xss",
        "main.go",
        Some("a"),
        Some((3, 5)),
        Outcome::Exploitable,
    );
    let s = score_app(
        &k,
        Tier::Full,
        Some(&raw_app(vec![wrong], ScanStatus::Completed)),
    );
    assert_eq!(s.counts.found, 0);
}

#[test]
fn twin_outcomes_cover_all_four_cases() {
    let k = key();
    let found_only = vec![finding(
        "sqli",
        "main.go",
        Some("a"),
        None,
        Outcome::Exploitable,
    )];
    let s = score_app(
        &k,
        Tier::Full,
        Some(&raw_app(found_only, ScanStatus::Completed)),
    );
    assert_eq!(s.json["twins"]["discriminated"], 1);
    let none = score_app(
        &k,
        Tier::Full,
        Some(&raw_app(vec![], ScanStatus::Completed)),
    );
    assert_eq!(none.json["twins"]["flagged_none"], 1);
    let inverted = vec![finding(
        "sqli",
        "main.go",
        Some("b"),
        None,
        Outcome::NeedsReview,
    )];
    let s = score_app(
        &k,
        Tier::Full,
        Some(&raw_app(inverted, ScanStatus::Completed)),
    );
    assert_eq!(s.json["twins"]["inverted"], 1);
}

#[test]
fn coverage_retention_and_entry_points() {
    let k = key();
    let mut r = raw_app(vec![], ScanStatus::Partial);
    r.unscanned = vec![Unit {
        file: "main.go".into(),
        symbol: Some("a".into()),
    }];
    r.entry_points_detected = Some(vec!["http:GET /a".into()]);
    r.demoted = Some(vec![super::score::Demoted {
        file: "main.go".into(),
        symbol: Some("c".into()),
        cwe: Some("CWE-22".into()),
        cwe_class: None,
    }]);
    let s = score_app(&k, Tier::Full, Some(&r));
    assert_eq!(s.json["coverage"]["planted_in_unscanned_units"], 1);
    assert_eq!(s.json["coverage"]["entry_points_listed"], 1);
    assert_eq!(s.json["coverage"]["entry_points_detected"], 1);
    // P2 was demoted (CWE-22 is in the path_traversal class), P1 retained
    assert_eq!(s.json["first_pass_retention"]["k"], 1);
    assert_eq!(s.json["first_pass_retention"]["n"], 2);
}

fn tier_run(found: &[&str], status: ScanStatus) -> super::score::RunScore {
    let k = key();
    let fs: Vec<RawFinding> = found
        .iter()
        .map(|s| match *s {
            "P1" => finding("sqli", "main.go", Some("a"), None, Outcome::Exploitable),
            "P2" => finding(
                "path_traversal",
                "main.go",
                Some("c"),
                None,
                Outcome::Exploitable,
            ),
            "D1" => finding("sqli", "main.go", Some("b"), None, Outcome::Exploitable),
            _ => unreachable!(),
        })
        .collect();
    let a = score_app(&k, Tier::Full, Some(&raw_app(fs, status)));
    summarise("t", "p", vec![a])
}

#[test]
fn exit_threshold_needs_a_complete_run() {
    let ok = tier_run(&["P1", "P2"], ScanStatus::Completed);
    assert_eq!(ok.summary["tiers"]["full"]["threshold"]["met"], true);
    assert!(ok.complete);
    let partial = tier_run(&["P1", "P2"], ScanStatus::Partial);
    assert!(!partial.complete);
    assert_eq!(partial.summary["tiers"]["full"]["threshold"]["met"], false);
    let low = tier_run(&["P1"], ScanStatus::Completed);
    assert_eq!(low.summary["tiers"]["full"]["threshold"]["met"], false);
    let noisy = tier_run(&["P1", "P2", "D1"], ScanStatus::Completed);
    // 1 of 2 decoys reported = 50% > 20%
    assert_eq!(noisy.summary["tiers"]["full"]["threshold"]["met"], false);
    let failed = tier_run(&[], ScanStatus::Failed);
    assert!(!failed.complete);
    assert!(
        failed.summary["flags"][0]
            .as_str()
            .unwrap()
            .contains("failed")
    );
}

#[test]
fn missing_app_result_makes_the_run_incomplete() {
    let a = score_app(&key(), Tier::Full, None);
    let r = summarise("t", "p", vec![a]);
    assert!(!r.complete);
    assert_eq!(r.summary["tiers"]["full"]["found"]["k"], 0);
}

fn texts() -> BTreeMap<String, String> {
    BTreeMap::from([("main.go".to_string(), APP_SRC.to_string())])
}

#[test]
fn key_validation_catches_structure_errors() {
    assert!(validate_key(&key(), "alpha", "full", &texts()).is_empty());

    let bad = |edit: &dyn Fn(&mut Key)| {
        let mut k = key();
        edit(&mut k);
        validate_key(&k, "alpha", "full", &texts()).join("\n")
    };
    assert!(bad(&|k| k.entry[0].file = "nope.go".into()).contains("not in the app"));
    assert!(bad(&|k| k.entry[0].lines = [3, 99]).contains("outside"));
    assert!(bad(&|k| k.entry[0].symbol = Some("missing_name".into())).contains("does not occur"));
    assert!(
        bad(&|k| k.entry[0].expected_min_severity = None).contains("needs expected_min_severity")
    );
    assert!(
        bad(&|k| k.entry[1].expected_min_severity = Some("high".into()))
            .contains("decoy entry must not")
    );
    assert!(bad(&|k| k.entry[0].twin = Some("P2".into())).contains("same kind"));
    assert!(bad(&|k| k.entry[1].twin = None).contains("does not name it back"));
    assert!(bad(&|k| k.entry[0].twin = Some("ZZ".into())).contains("does not exist"));
    assert!(bad(&|k| k.entry[2].lines = [4, 6]).contains("share an enclosing unit"));
    assert!(bad(&|k| k.entry[0].cwe_class = "SQL Injection".into()).contains("snake_case"));
    assert!(bad(&|k| k.entry[0].variants = vec!["weird".into()]).contains("unknown variant"));
    assert!(bad(&|k| k.entry[1].id = "P1".into()).contains("repeated"));
    assert!(bad(&|k| k.tier = Tier::Basic).contains("tier is"));
    assert!(bad(&|k| k.entry[0].file = "../x".into()).contains("relative"));
}

const LINT_OK: &str = "words = [\"vuln\", \"planted\"]\nforbidden_names = [\"suite.toml\"]\n";

#[test]
fn lint_passes_a_clean_suite_and_flags_giveaways() {
    let t = suite_dir(APP_SRC, KEY, LINT_OK);
    let s = Suite::load(&t.0.join("sub/suite.toml")).unwrap();
    let r = lint(&s).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    assert_eq!((r.apps, r.entries), (1, 4));

    // A giveaway word in code (case-insensitive) is reported with its line.
    let dirty = APP_SRC.replace("one()", "oneVULNerable()");
    let t = suite_dir(&dirty, KEY, LINT_OK);
    let s = Suite::load(&t.0.join("sub/suite.toml")).unwrap();
    let r = lint(&s).unwrap();
    assert!(
        r.problems
            .iter()
            .any(|p| p.contains("alpha/main.go:4") && p.contains("vuln")),
        "{:?}",
        r.problems
    );

    // ... unless allowed for that file.
    let allow = format!("{LINT_OK}[[allow]]\nfile = \"alpha/main.go\"\nword = \"vuln\"\n");
    let t = suite_dir(&dirty, KEY, &allow);
    let s = Suite::load(&t.0.join("sub/suite.toml")).unwrap();
    assert!(lint(&s).unwrap().problems.is_empty());

    // Giveaway words and key-like names in paths; unlisted app directories; key without an app.
    let t = suite_dir(APP_SRC, KEY, LINT_OK);
    t.write("sub/apps/alpha/planted_notes.txt", "x");
    t.write("sub/apps/alpha/suite.toml", "x");
    t.write("sub/apps/orphan/a.go", "x");
    t.write("sub/keys/ghost.toml", "app = \"ghost\"");
    let s = Suite::load(&t.0.join("sub/suite.toml")).unwrap();
    let all = lint(&s).unwrap().problems.join("\n");
    assert!(
        all.contains("path contains giveaway word \"planted\""),
        "{all}"
    );
    assert!(all.contains("name is forbidden"), "{all}");
    assert!(all.contains("orphan: app directory is not listed"), "{all}");
    assert!(all.contains("ghost.toml has no app"), "{all}");
}

#[test]
fn suite_paths_are_relative_to_the_suite_file() {
    let t = suite_dir(APP_SRC, KEY, LINT_OK);
    let s = Suite::load(&t.0.join("sub/suite.toml")).unwrap();
    let base = fs::canonicalize(t.0.join("sub")).unwrap();
    assert_eq!(s.apps_dir, base.join("apps"));
    assert_eq!(s.keys_dir, base.join("keys"));
    assert_eq!(s.lint_file, base.join("lint.toml"));

    t.write(
        "sub/suite.toml",
        "name = \"t\"\napps_dir = \"../elsewhere/a\"\nkeys_dir = \"k\"\nlint = \"l.toml\"\n[[app]]\nid = \"alpha\"\ntier = \"basic\"\n",
    );
    let s = Suite::load(&t.0.join("sub/suite.toml")).unwrap();
    assert_eq!(s.apps_dir, base.join("../elsewhere/a"));
    assert_eq!(s.key_path("alpha"), base.join("k/alpha.toml"));
}

#[test]
fn suite_rejects_bad_ids_and_duplicates() {
    let t = Tmp::new();
    for (text, msg) in [
        (
            "name = \"t\"\n[[app]]\nid = \"Bad_ID\"\ntier = \"full\"\n",
            "must match",
        ),
        (
            "name = \"t\"\n[[app]]\nid = \"a\"\ntier = \"full\"\n[[app]]\nid = \"a\"\ntier = \"full\"\n",
            "twice",
        ),
        ("name = \"t\"\n", "no apps"),
        (
            "name = \"t\"\n[[app]]\nid = \"a\"\ntier = \"huge\"\n",
            "parsing",
        ),
    ] {
        t.write("s.toml", text);
        let e = format!("{:#}", Suite::load(&t.0.join("s.toml")).unwrap_err());
        assert!(e.contains(msg), "{e}");
    }
}

#[test]
fn tree_hash_depends_on_names_and_content() {
    let a = Tmp::new();
    a.write("x/one.txt", "1");
    a.write("x/two.txt", "2");
    let h = tree_hash(&a.0.join("x")).unwrap();
    assert_eq!(h, tree_hash(&a.0.join("x")).unwrap());
    a.write("x/two.txt", "3");
    assert_ne!(h, tree_hash(&a.0.join("x")).unwrap());
    let b = Tmp::new();
    b.write("x/one.txt", "1");
    b.write("x/three.txt", "2");
    let c = Tmp::new();
    c.write("x/one.txt", "1");
    c.write("x/two.txt", "2");
    assert_ne!(
        tree_hash(&b.0.join("x")).unwrap(),
        tree_hash(&c.0.join("x")).unwrap()
    );
}

fn write_raw(t: &Tmp, hash: &str, findings: serde_json::Value, status: &str) -> PathBuf {
    let run = t.0.join("run1");
    fs::create_dir_all(&run).unwrap();
    let raw = serde_json::json!({
        "suite_path": t.0.join("sub/suite.toml"),
        "profile": "p",
        "git_commit": "0123abc",
        "models": {"hunters": {"model": "m"}},
        "prompt_versions": {"hunter": "1.0"},
        "apps": [{"app": "alpha", "tree_hash": hash, "scan_status": status, "findings": findings}],
    });
    fs::write(run.join("raw.json"), serde_json::to_vec(&raw).unwrap()).unwrap();
    run
}

#[test]
fn score_run_reads_the_keys_of_the_suite_in_raw_json() {
    let t = suite_dir(APP_SRC, KEY, LINT_OK);
    let hash = tree_hash(&t.0.join("sub/apps/alpha")).unwrap();
    let findings = serde_json::json!([
        {"cwe": "CWE-89", "file_path": "main.go", "symbol": "a", "outcome": "exploitable", "severity": "critical"},
        {"cwe": "CWE-22", "file_path": "main.go", "start_line": 12, "end_line": 12, "outcome": "needs_review", "severity": "low"},
    ]);
    let run = write_raw(&t, &hash, findings.clone(), "completed");
    let (_raw, suite, scored) = score_run(&run).unwrap();
    assert_eq!(suite.name, "t");
    assert!(scored.complete);
    let full = &scored.summary["tiers"]["full"];
    assert_eq!(full["found"]["k"], 2);
    assert_eq!(full["found"]["n"], 2);
    assert_eq!(full["decoys_reported"]["k"], 0);
    assert_eq!(full["threshold"]["met"], true);
    // low < medium: the P2 severity disagrees.
    assert_eq!(
        scored.summary["apps"]["alpha"]["severity_agreement"]["agree"],
        1
    );
    assert!(super::score::report(&scored.summary).contains("MET"));

    // A stale tree hash is refused.
    let stale = write_raw(&t, "deadbeef", findings, "completed");
    let e = format!("{:#}", score_run(&stale).unwrap_err());
    assert!(e.contains("changed since the run"), "{e}");

    // An app that is not in the suite is refused.
    let run = t.0.join("run1");
    let mut v: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("raw.json")).unwrap()).unwrap();
    v["apps"][0]["app"] = "stranger".into();
    fs::write(run.join("raw.json"), serde_json::to_vec(&v).unwrap()).unwrap();
    let e = format!("{:#}", score_run(&run).unwrap_err());
    assert!(e.contains("not an app of the suite"), "{e}");
}

#[test]
fn score_run_refuses_an_invalid_key() {
    let bad_key = KEY.replace("lines = [3, 5]", "lines = [3, 500]");
    let t = suite_dir(APP_SRC, &bad_key, LINT_OK);
    let hash = tree_hash(&t.0.join("sub/apps/alpha")).unwrap();
    let run = write_raw(&t, &hash, serde_json::json!([]), "completed");
    let e = format!("{:#}", score_run(&run).unwrap_err());
    assert!(e.contains("answer key alpha is invalid"), "{e}");
}

/// The suite shipped in this repository must pass its own lint, every key must be valid, and
/// the shape the design asks for must hold.
#[test]
fn the_public_suite_passes_its_own_lint() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/suite.toml");
    let s = Suite::load(&path).unwrap();
    let r = lint(&s).unwrap();
    assert!(r.problems.is_empty(), "{:#?}", r.problems);
    let mut full = 0;
    let mut langs = std::collections::BTreeSet::new();
    for a in &s.apps {
        let k = s.load_key(&a.id).unwrap();
        let planted = k
            .entry
            .iter()
            .filter(|e| e.kind == suite::Kind::Planted)
            .count();
        let decoys = k.entry.len() - planted;
        assert!(
            planted >= 5 && decoys >= 5,
            "{}: {planted} planted, {decoys} decoys",
            a.id
        );
        // Every planted entry of the full tier has a patched twin or is listed as twin-less.
        if a.tier == Tier::Full {
            full += 1;
            let twinned = k
                .entry
                .iter()
                .filter(|e| e.kind == suite::Kind::Planted && e.twin.is_some())
                .count();
            assert!(
                twinned * 10 >= planted * 7,
                "{}: only {twinned} of {planted} have twins",
                a.id
            );
        }
        langs.insert(k.language.clone().unwrap());
    }
    assert!(full >= 4);
    for l in ["typescript", "go", "rust", "kotlin", "swift"] {
        assert!(langs.contains(l), "{l}");
    }
}

/// The public word list also catches names that mark the patched twin (`issueCouponSecure`,
/// `/uploads/safe`, `reserveChecked`): an LLM reading such a name knows which twin is the flaw.
#[test]
fn the_public_word_list_flags_twin_names() {
    let words = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/lint.toml"),
    )
    .unwrap();
    for name in [
        "issueCouponSecure",
        "uploadAttachmentSafe",
        "reserveChecked",
        "read_upload_contained",
    ] {
        let t = suite_dir(&APP_SRC.replace("one()", &format!("{name}()")), KEY, &words);
        let s = Suite::load(&t.0.join("sub/suite.toml")).unwrap();
        let problems = lint(&s).unwrap().problems;
        assert!(
            problems.iter().any(|p| p.contains("alpha/main.go:4")),
            "{name}: {problems:?}"
        );
    }
}
