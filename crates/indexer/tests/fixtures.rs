//! Fixture mini-projects (docs/design/stage2.md § 8.3, § 29 WP4 tests): exact units, edges,
//! imports, entry points, sinks and markers per framework, plus call-graph recall against a
//! hand-written ground truth (`truth` in the expectation file).

mod common;

use std::collections::BTreeSet;

use common::{Views, fixtures_dir, index, render, views};
use indexer::Options;

fn load_expected(name: &str) -> toml::Table {
    let p = fixtures_dir().join(format!("{name}.expected.toml"));
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    toml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn list(t: &toml::Table, key: &str) -> Option<Vec<String>> {
    t.get(key).map(|v| {
        let mut l: Vec<String> = v
            .as_array()
            .unwrap_or_else(|| panic!("{key} is a list"))
            .iter()
            .map(|x| x.as_str().expect("strings").to_string())
            .collect();
        l.sort();
        l.dedup();
        l
    })
}

fn run_fixture(name: &str) -> Views {
    let dir = fixtures_dir().join(name);
    let records = index(&dir, &Options::default());
    views(&records)
}

fn check(name: &str) {
    let v = run_fixture(name);
    let exp = load_expected(name);
    let mut failures = Vec::new();
    for (key, actual) in [
        ("files", &v.files),
        ("units", &v.units),
        ("edges", &v.edges),
        ("imports", &v.imports),
        ("entry_points", &v.entry_points),
        ("sinks", &v.sinks),
        ("markers", &v.markers),
    ] {
        let Some(expected) = list(&exp, key) else {
            continue;
        };
        if &expected != actual {
            let e: BTreeSet<&String> = expected.iter().collect();
            let a: BTreeSet<&String> = actual.iter().collect();
            let missing: Vec<&&String> = e.difference(&a).collect();
            let extra: Vec<&&String> = a.difference(&e).collect();
            failures.push(format!(
                "{key}:\n  missing: {missing:#?}\n  unexpected: {extra:#?}"
            ));
        }
    }
    if let Some(toml::Value::Table(d)) = exp.get("distances") {
        for (k, want) in d {
            let got = v.distances.get(k).copied().flatten();
            let want = want.as_integer().filter(|x| *x >= 0).map(|x| x as u32);
            if got != want {
                failures.push(format!("distance of {k}: expected {want:?}, got {got:?}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "fixture {name} differs:\n{}\n--- actual ---\n{}",
        failures.join("\n"),
        render(&v)
    );
}

/// Prints a fixture's actual views: `FIXTURE=ts-express cargo test -p indexer --test fixtures
/// print_fixture -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_fixture() {
    let name = std::env::var("FIXTURE").expect("FIXTURE=<name>");
    println!("{}", render(&run_fixture(&name)));
}

macro_rules! fixture_tests {
    ($($test:ident => $name:literal),* $(,)?) => {
        $(#[test] fn $test() { check($name); })*
        const ALL: &[&str] = &[$($name),*];
    };
}

fixture_tests! {
    ts_express => "ts-express",
    ts_callgraph => "ts-callgraph",
    ts_nest => "ts-nest",
    ts_next => "ts-next",
    ts_fastify => "ts-fastify",
    ts_koa => "ts-koa",
    ts_hono => "ts-hono",
    ts_node_misc => "ts-node-misc",
    ts_workspace => "ts-workspace",
    go_nethttp => "go-nethttp",
    go_callgraph => "go-callgraph",
    go_gin => "go-gin",
    go_echo => "go-echo",
    go_chi => "go-chi",
    go_fiber => "go-fiber",
    go_gorilla => "go-gorilla",
    go_grpc_cli => "go-grpc-cli",
    rust_basic => "rust-basic",
    kotlin_basic => "kotlin-basic",
    swift_basic => "swift-basic",
    text_tier => "text-tier",
    ts_blind => "ts-blind",
    go_blind => "go-blind",
}

#[test]
fn every_fixture_directory_has_a_test() {
    let mut dirs: Vec<String> = std::fs::read_dir(fixtures_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    dirs.sort();
    let mut all: Vec<String> = ALL.iter().map(|s| s.to_string()).collect();
    all.sort();
    assert_eq!(dirs, all);
}

/// Call-graph recall against the hand-written ground truth of each fixture (`truth`: every
/// call between repository units a reader of the code can see, including ones the indexer cannot
/// resolve; handler references passed to routers are not calls and count as extra edges). The
/// `*-blind` fixtures' truth was written before the indexer ran on them and is reported
/// separately. The full tier must stay at or above 90 % counting resolved edges (`call`,
/// `dispatch`) and `name_only` together.
#[test]
fn call_graph_recall() {
    let mut rows = Vec::new();
    let mut totals: std::collections::BTreeMap<&str, (usize, usize, usize, usize)> =
        Default::default();
    for name in ALL {
        let exp = load_expected(name);
        let Some(truth) = list(&exp, "truth") else {
            continue;
        };
        let v = run_fixture(name);
        let produced: BTreeSet<(String, String)> = v
            .call_pairs
            .iter()
            .map(|(a, b, _)| (a.clone(), b.clone()))
            .collect();
        let resolved: BTreeSet<(String, String)> = v
            .call_pairs
            .iter()
            .filter(|(_, _, k)| k != "name_only")
            .map(|(a, b, _)| (a.clone(), b.clone()))
            .collect();
        let mut hit = 0;
        let mut hit_resolved = 0;
        let mut missed = Vec::new();
        for t in &truth {
            let (a, b) = t
                .split_once(" -> ")
                .unwrap_or_else(|| panic!("{name}: bad truth entry {t}"));
            let pair = (a.trim().to_string(), b.trim().to_string());
            if produced.contains(&pair) {
                hit += 1;
            } else {
                missed.push(t.clone());
            }
            if resolved.contains(&pair) {
                hit_resolved += 1;
            }
        }
        let truth_set: BTreeSet<(String, String)> = truth
            .iter()
            .filter_map(|t| {
                t.split_once(" -> ")
                    .map(|(a, b)| (a.trim().to_string(), b.trim().to_string()))
            })
            .collect();
        let false_pos = produced.difference(&truth_set).count();
        let tier = if name.starts_with("ts-") || name.starts_with("go-") {
            "full"
        } else {
            "basic"
        };
        let mut keys = vec![tier];
        if name.contains("blind") {
            keys.push("full, blind fixtures only");
        }
        for key in keys {
            let e = totals.entry(key).or_default();
            e.0 += truth.len();
            e.1 += hit;
            e.2 += hit_resolved;
            e.3 += false_pos;
        }
        rows.push(format!(
            "{name}: truth {} | found {hit} ({:.1} %) | resolved {hit_resolved} ({:.1} %) | extra edges {false_pos} | missed {missed:?}",
            truth.len(),
            100.0 * hit as f64 / truth.len().max(1) as f64,
            100.0 * hit_resolved as f64 / truth.len().max(1) as f64,
        ));
    }
    for r in &rows {
        println!("{r}");
    }
    for (tier, (n, hit, res, fp)) in &totals {
        println!(
            "TOTAL {tier}: truth {n}, recall {:.1} % (resolved only {:.1} %), edges outside the truth {fp}",
            100.0 * *hit as f64 / *n as f64,
            100.0 * *res as f64 / *n as f64
        );
    }
    let (n, hit, _, _) = totals.get("full").copied().unwrap_or_default();
    assert!(n > 0, "full-tier fixtures have ground truth");
    assert!(hit as f64 / n as f64 >= 0.9, "full-tier recall below 90 %");
}
