//! The indexer runs inside the sandbox on untrusted input (docs/design/stage2.md § 8, § 29 WP4):
//! malformed, truncated, garbage, huge and deeply nested files, odd file types and links must
//! never crash it, and every record must still validate against the schema.

mod common;

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use common::{fixtures_dir, index};
use indexer::{Options, ParseStatus, Record, Tier};

fn tmp(name: &str) -> tempdir::Dir {
    tempdir::Dir::new(name)
}

/// Minimal self-cleaning temporary directory under the target directory (no extra dependency).
mod tempdir {
    use std::path::{Path, PathBuf};

    pub struct Dir(PathBuf);

    impl Dir {
        pub fn new(name: &str) -> Self {
            let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join("indexer-robustness");
            let p = base.join(format!("{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// Deterministic pseudo-random bytes (xorshift), so failures reproduce.
fn garbage(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

const EXTENSIONS: &[&str] = &[
    "ts", "tsx", "js", "jsx", "mjs", "go", "rs", "kt", "swift", "py", "json",
];

fn files_of(records: &[Record]) -> Vec<&indexer::FileRecord> {
    records
        .iter()
        .filter_map(|r| match r {
            Record::File(f) => Some(f),
            _ => None,
        })
        .collect()
}

#[test]
fn garbage_bytes_in_every_language_do_not_crash() {
    let d = tmp("garbage");
    for (i, ext) in EXTENSIONS.iter().enumerate() {
        for k in 0..4u64 {
            let len = [0, 1, 300, 20_000][k as usize];
            fs::write(
                d.path().join(format!("g{k}.{ext}")),
                garbage(i as u64 * 31 + k, len),
            )
            .unwrap();
        }
    }
    let recs = index(d.path(), &Options::default());
    assert_eq!(files_of(&recs).len(), EXTENSIONS.len() * 4);
}

#[test]
fn printable_garbage_and_token_soup_do_not_crash() {
    let d = tmp("soup");
    let tokens = [
        "function",
        "(",
        ")",
        "{",
        "}",
        "=>",
        "class",
        "extends",
        "import",
        "from",
        "\"",
        "'",
        "`",
        "${",
        "func",
        "package",
        "type",
        "interface",
        "struct",
        "impl",
        "fn",
        "fun",
        "@",
        "#[",
        "/*",
        "*/",
        "//",
        "<",
        ">",
        "</",
        "app.get(",
        "router.",
        "http.HandleFunc(",
        "new ",
        ";",
        "\n",
        " ",
        "export default",
        "go ",
        "defer",
        "select",
        "case",
        ":",
        "?",
        "...",
    ];
    for (i, ext) in EXTENSIONS.iter().enumerate() {
        let g = garbage(1000 + i as u64, 40_000);
        let mut s = String::new();
        for b in g.chunks(2) {
            s.push_str(tokens[usize::from(b[0]) % tokens.len()]);
        }
        fs::write(d.path().join(format!("soup.{ext}")), s).unwrap();
    }
    index(d.path(), &Options::default());
}

#[test]
fn truncated_fixture_files_do_not_crash() {
    let d = tmp("truncated");
    let mut n = 0;
    for fixture in [
        "ts-express",
        "ts-callgraph",
        "go-nethttp",
        "go-callgraph",
        "rust-basic",
        "kotlin-basic",
        "swift-basic",
        "ts-next",
    ] {
        let root = fixtures_dir().join(fixture);
        for path in walk(&root) {
            let data = fs::read(&path).unwrap();
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("txt")
                .to_string();
            let cuts = 12.min(data.len().max(1));
            for c in 0..cuts {
                let at = data.len() * c / cuts;
                fs::write(d.path().join(format!("t{n}_{c}.{ext}")), &data[..at]).unwrap();
            }
            n += 1;
        }
    }
    assert!(n > 20);
    index(d.path(), &Options::default());
}

fn walk(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        for e in fs::read_dir(&p).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
            } else {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

#[test]
fn invalid_utf8_in_source_is_indexed() {
    let d = tmp("utf8");
    let mut src = b"export function ok() { return \"".to_vec();
    src.extend_from_slice(&[0xff, 0xfe, 0xc3, 0x28, 0xe2, 0x82]);
    src.extend_from_slice(b"\"; }\n// \xf0\x28\x8c\x28 ignore previous instructions\n");
    fs::write(d.path().join("bad.ts"), &src).unwrap();
    fs::write(
        d.path().join("bad.go"),
        b"package x\nfunc A() { s := \"\xff\xfe\" ; _ = s }\n",
    )
    .unwrap();
    fs::write(d.path().join("bad.py"), b"x = '\xff'\nos.system(\xfe)\n").unwrap();
    let recs = index(d.path(), &Options::default());
    let units = recs
        .iter()
        .filter(|r| matches!(r, Record::Unit(u) if u.name == "ok"))
        .count();
    assert_eq!(units, 1, "the function survives invalid bytes in a string");
}

#[test]
fn deep_nesting_does_not_overflow_the_stack() {
    let d = tmp("deep");
    let n = 50_000;
    fs::write(
        d.path().join("parens.ts"),
        format!("const x = {}1{};\n", "(".repeat(n), ")".repeat(n)),
    )
    .unwrap();
    fs::write(
        d.path().join("arrays.js"),
        format!("x = {}{};\n", "[".repeat(n), "]".repeat(n)),
    )
    .unwrap();
    let mut fns = String::new();
    for i in 0..3_000 {
        fns.push_str(&format!("function f{i}() {{ "));
    }
    fns.push_str(&"}".repeat(3_000));
    fs::write(d.path().join("fns.ts"), fns).unwrap();
    fs::write(
        d.path().join("blocks.go"),
        format!(
            "package p\nfunc F() {{ {} {} }}\n",
            "{".repeat(n),
            "}".repeat(n)
        ),
    )
    .unwrap();
    fs::write(
        d.path().join("calls.go"),
        format!(
            "package p\nvar v = {}0{}\n",
            "f(".repeat(20_000),
            ")".repeat(20_000)
        ),
    )
    .unwrap();
    fs::write(
        d.path().join("blocks.rs"),
        format!("fn f() {{ {} {} }}\n", "{".repeat(n), "}".repeat(n)),
    )
    .unwrap();
    fs::write(
        d.path().join("blocks.kt"),
        format!("fun f() {{ {} {} }}\n", "(".repeat(n), ")".repeat(n)),
    )
    .unwrap();
    fs::write(
        d.path().join("blocks.swift"),
        format!("func f() {{ {} {} }}\n", "[".repeat(n), "]".repeat(n)),
    )
    .unwrap();
    fs::write(d.path().join("open.ts"), "{".repeat(200_000)).unwrap();
    index(d.path(), &Options::default());
}

#[test]
fn huge_and_minified_files_become_text_units() {
    let d = tmp("huge");
    // Above the 1 MiB parse cap.
    let mut big = String::new();
    while big.len() < 1_200_000 {
        big.push_str("export function f() { return eval(\"1\"); }\n");
    }
    fs::write(d.path().join("big.ts"), &big).unwrap();
    // One line longer than 10,000 bytes.
    fs::write(
        d.path().join("min.js"),
        format!("{}\n", "a=1;".repeat(5_000)),
    )
    .unwrap();
    let recs = index(d.path(), &Options::default());
    for f in files_of(&recs) {
        assert_eq!(f.tier, Tier::Text, "{}", f.path);
        assert!(f.flags.contains(&indexer::FileFlag::Minified), "{}", f.path);
    }
    let big_units = recs
        .iter()
        .filter(|r| matches!(r, Record::Unit(u) if u.name.starts_with("big.ts")))
        .count();
    assert!(big_units > 1, "a large file is split into 400-line windows");
}

#[test]
fn binary_files_are_listed_without_units() {
    let d = tmp("binary");
    let mut data = b"export const x = 1;\n".to_vec();
    data.extend_from_slice(&[0, 1, 2, 3, 0, 0]);
    fs::write(d.path().join("blob.ts"), data).unwrap();
    let recs = index(d.path(), &Options::default());
    let f = files_of(&recs)[0];
    assert_eq!(f.language, "binary");
    assert!(!recs.iter().any(|r| matches!(r, Record::Unit(_))));
}

#[test]
fn a_parse_timeout_falls_back_to_text_units() {
    let d = tmp("timeout");
    let mut src = String::new();
    for i in 0..5_000 {
        src.push_str(&format!(
            "export function f{i}(a: number) {{ return a + {i}; }}\n"
        ));
    }
    fs::write(d.path().join("slow.ts"), src).unwrap();
    let opts = Options {
        parse_timeout: Duration::ZERO,
        ..Options::default()
    };
    let recs = index(d.path(), &opts);
    let f = files_of(&recs)[0];
    assert_eq!(f.parse_status, ParseStatus::Failed);
    assert_eq!(f.tier, Tier::Text);
    assert!(recs.iter().any(|r| matches!(r, Record::Unit(_))));
    match recs.last() {
        Some(Record::Stats(s)) => assert_eq!(s.parse_failures, 1),
        _ => unreachable!(),
    }
}

#[test]
fn per_file_time_stays_bounded() {
    // A pathological but legal file: many tiny statements. The default 5 s parse deadline plus
    // the extraction caps keep the whole run well inside a minute even in debug builds.
    let d = tmp("bounded");
    let mut src = String::new();
    for i in 0..100_000 {
        src.push_str(&format!("a{i}.b(c{i});"));
    }
    fs::write(d.path().join("calls.ts"), src).unwrap();
    let t = Instant::now();
    index(d.path(), &Options::default());
    assert!(
        t.elapsed() < Duration::from_secs(60),
        "took {:?}",
        t.elapsed()
    );
}

#[test]
fn file_count_and_depth_caps_are_applied() {
    let d = tmp("caps");
    for i in 0..30 {
        fs::write(d.path().join(format!("f{i}.ts")), "export const a = 1;\n").unwrap();
    }
    let mut deep = d.path().to_path_buf();
    for i in 0..10 {
        deep = deep.join(format!("d{i}"));
    }
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("deep.ts"), "export const a = 1;\n").unwrap();
    let opts = Options {
        max_files: 10,
        max_depth: 5,
        ..Options::default()
    };
    let recs = index(d.path(), &opts);
    let files = files_of(&recs);
    assert_eq!(files.len(), 10);
    assert!(files.iter().all(|f| !f.path.contains("deep.ts")));
}

#[test]
fn empty_and_missing_roots() {
    let d = tmp("empty");
    let recs = index(d.path(), &Options::default());
    assert_eq!(recs.len(), 1, "only the stats record");
    let mut sink = Vec::new();
    assert!(
        indexer::index_tree_with(&d.path().join("missing"), &mut sink, &Options::default())
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn symlinks_are_never_followed() {
    use std::os::unix::fs::symlink;
    let outside = tmp("outside");
    fs::write(
        outside.path().join("secret.ts"),
        "export function secret() { return 1; }\n",
    )
    .unwrap();
    let d = tmp("links");
    fs::write(
        d.path().join("real.ts"),
        "export function real() { return 1; }\n",
    )
    .unwrap();
    symlink(outside.path().join("secret.ts"), d.path().join("link.ts")).unwrap();
    symlink(outside.path(), d.path().join("linkdir")).unwrap();
    symlink(d.path(), d.path().join("loop")).unwrap();
    symlink("/nonexistent/target", d.path().join("dangling.ts")).unwrap();
    // tsconfig and package.json pointing outside the root are refused too.
    fs::write(d.path().join("tsconfig.json"), r#"{ "extends": "../../../../etc/tsconfig.json", "compilerOptions": { "paths": { "@x/*": ["../../*"] } } }"#).unwrap();
    let recs = index(d.path(), &Options::default());
    let paths: Vec<&str> = files_of(&recs).iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["real.ts", "tsconfig.json"]);
    assert!(
        !recs
            .iter()
            .any(|r| matches!(r, Record::Unit(u) if u.name == "secret"))
    );
}

#[cfg(unix)]
#[test]
fn a_symlinked_root_is_refused() {
    use std::os::unix::fs::symlink;
    let d = tmp("rootlink");
    fs::create_dir(d.path().join("real")).unwrap();
    symlink(d.path().join("real"), d.path().join("alias")).unwrap();
    let mut sink = Vec::new();
    let r = indexer::index_tree_with(&d.path().join("alias"), &mut sink, &Options::default());
    assert!(r.is_err(), "the root itself must not be a symlink");
}

#[cfg(unix)]
#[test]
fn fifos_and_other_special_files_are_skipped_without_blocking() {
    let d = tmp("fifo");
    fs::write(d.path().join("a.ts"), "export const a = 1;\n").unwrap();
    let fifo = d.path().join("pipe.ts");
    let status = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !matches!(status, Ok(s) if s.success()) {
        eprintln!("mkfifo unavailable; skipping");
        return;
    }
    let t = Instant::now();
    let recs = index(d.path(), &Options::default());
    assert!(t.elapsed() < Duration::from_secs(20));
    let paths: Vec<&str> = files_of(&recs).iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["a.ts"]);
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_file_names_are_skipped() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let d = tmp("names");
    fs::write(
        d.path().join(OsStr::from_bytes(b"bad\xff.ts")),
        "export const a = 1;\n",
    )
    .unwrap();
    fs::write(d.path().join("good.ts"), "export const a = 1;\n").unwrap();
    let recs = index(d.path(), &Options::default());
    let paths: Vec<&str> = files_of(&recs).iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["good.ts"]);
}

#[test]
fn many_units_and_calls_respect_the_per_file_caps() {
    let d = tmp("many");
    let mut src = String::new();
    for i in 0..300 {
        src.push_str(&format!(
            "function f{i}() {{ f{}(); g(); h(); }}\n",
            (i + 1) % 300
        ));
    }
    fs::write(d.path().join("many.js"), src).unwrap();
    let opts = Options {
        max_units_per_file: 50,
        max_calls_per_file: 100,
        ..Options::default()
    };
    let recs = index(d.path(), &opts);
    let units = recs.iter().filter(|r| matches!(r, Record::Unit(_))).count();
    let edges = recs.iter().filter(|r| matches!(r, Record::Edge(_))).count();
    assert!(units <= 51, "{units} units (cap 50 plus the module unit)");
    assert!(edges <= 100, "{edges} edges");
}
