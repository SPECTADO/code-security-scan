//! `gosec -fmt=json` output (gosec 2.30.0). Only the rule, location, severity, CWE and the
//! rule's own `details` text are kept; the `code` excerpt gosec adds to every issue is repository
//! content (it can hold a secret) and is never read.

use serde_json::Value;

use crate::common::*;
use crate::{AnalyserError, AnalyserHit, RunStats, Tool};

/// Parses `gosec -fmt=json` output.
pub fn parse_gosec(stdout: &[u8]) -> Result<(Vec<AnalyserHit>, RunStats), AnalyserError> {
    parse_gosec_with(stdout, &ParseOptions::default())
}

/// As [`parse_gosec`], with explicit options.
pub fn parse_gosec_with(
    stdout: &[u8],
    opts: &ParseOptions,
) -> Result<(Vec<AnalyserHit>, RunStats), AnalyserError> {
    let root = load(Tool::Gosec, stdout)?;
    if !root.is_object() {
        return Err(malformed(Tool::Gosec, "report is not an object"));
    }
    // `Issues` is null or absent when nothing was found.
    let issues: &[Value] = match root.get("Issues") {
        None | Some(Value::Null) => &[],
        Some(Value::Array(a)) => a,
        Some(_) => return Err(malformed(Tool::Gosec, "`Issues` is not an array")),
    };
    let mut stats = RunStats::default();
    // Packages gosec could not type-check (a module dependency missing offline): counted and
    // reported by file, never with the compiler message (it quotes repository content).
    if let Some(Value::Object(errs)) = root.get("Golang errors") {
        let mut files = 0usize;
        for (file, list) in errs {
            if list.as_array().is_some_and(|l| !l.is_empty()) {
                files += 1;
                if let Some(p) = normalise_path(file, opts.path_prefix.as_deref()) {
                    push_error(&mut stats.errors, format!("type check incomplete: {p}"));
                }
            }
        }
        stats.skipped_files = files as u64;
    }
    let cap = opts.hit_cap();
    let mut hits: Vec<AnalyserHit> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let (mut bad, mut over) = (0usize, 0usize);
    for i in issues {
        // `#nosec` suppressions are reported with `nosec: true`; the repository asked to
        // ignore them, which is a decision a resolver should see, so they are kept as hits.
        let Some(h) = hit_of(i, opts) else {
            bad += 1;
            continue;
        };
        if !seen.insert(h.hit_fingerprint.clone()) {
            continue;
        }
        if hits.len() >= cap {
            over += 1;
            continue;
        }
        hits.push(h);
    }
    if bad > 0 {
        push_error(
            &mut stats.errors,
            format!("{bad} issue(s) unusable and skipped"),
        );
    }
    if over > 0 {
        push_error(
            &mut stats.errors,
            format!("{over} hit(s) over the cap of {cap} dropped"),
        );
    }
    stats.hits = hits.len() as u64;
    Ok((hits, stats))
}

/// `"15"` or a range `"15-17"`.
fn lines_of(v: Option<&Value>) -> (Option<u32>, Option<u32>) {
    match v {
        Some(Value::String(s)) => {
            let mut it = s.splitn(2, '-');
            let start = it.next().and_then(|a| a.trim().parse::<u32>().ok());
            let end = it.next().and_then(|b| b.trim().parse::<u32>().ok());
            let start = start.filter(|n| *n >= 1);
            let end = end.filter(|e| start.is_some_and(|s| *e >= s)).or(start);
            (start, end)
        }
        other => {
            let l = line_of(other);
            (l, l)
        }
    }
}

fn hit_of(i: &Value, opts: &ParseOptions) -> Option<AnalyserHit> {
    let rule = str_of(i, "rule_id").map(|r| clamp(r, MAX_RULE_ID_CHARS))?;
    if rule.is_empty() {
        return None;
    }
    let path = str_of(i, "file").and_then(|f| normalise_path(f, opts.path_prefix.as_deref()))?;
    let (start, end) = lines_of(i.get("line"));
    let details = str_of(i, "details").unwrap_or("");
    let message = clamp(
        if details.is_empty() {
            rule.as_str()
        } else {
            details
        },
        MAX_MESSAGE_CHARS,
    );
    let cwe = i
        .get("cwe")
        .and_then(|c| c.get("id"))
        .and_then(Value::as_str)
        .and_then(cwe_id)
        .into_iter()
        .collect();
    let severity = str_of(i, "severity")
        .map(|s| clamp(s, 32))
        .filter(|s| !s.is_empty());
    let fp = fingerprint(&[
        "gosec",
        &rule,
        &path,
        &start.unwrap_or(0).to_string(),
        str_of(i, "column").unwrap_or(""),
    ]);
    Some(AnalyserHit {
        tool: Tool::Gosec,
        rule_id: rule,
        file_path: path,
        start_line: start,
        end_line: end,
        tool_severity: severity,
        cvss_score: None,
        message,
        cwe,
        package: None,
        package_version: None,
        advisory_id: None,
        secret_redacted: false,
        secret_span: None,
        hit_fingerprint: fp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> ParseOptions {
        ParseOptions {
            path_prefix: Some("/work/src".into()),
            max_hits: None,
        }
    }

    #[test]
    fn parses_the_recorded_report_of_the_pinned_version() {
        let raw = include_bytes!("../tests/data/gosec-2.30.0.json");
        let (hits, stats) = parse_gosec_with(raw, &opts()).unwrap();
        assert_eq!(hits.len(), 8);
        assert_eq!(stats.hits, 8);
        assert!(stats.errors.is_empty());
        let sqli = hits.iter().find(|h| h.rule_id == "G701").unwrap();
        assert_eq!(sqli.file_path, "app/main.go");
        assert_eq!((sqli.start_line, sqli.end_line), (Some(15), Some(15)));
        assert_eq!(sqli.cwe, vec!["CWE-89"]);
        assert_eq!(sqli.tool_severity.as_deref(), Some("HIGH"));
        assert!(sqli.message.starts_with("SQL injection via taint analysis"));
        // The code excerpt is repository content and is never kept.
        let all = serde_json::to_string(&hits).unwrap();
        assert!(!all.contains("SELECT * FROM users"));
    }

    #[test]
    fn missing_modules_are_reported_without_compiler_text() {
        let raw = include_bytes!("../tests/data/gosec-2.30.0-missing-module.json");
        let (hits, stats) = parse_gosec_with(raw, &opts()).unwrap();
        assert_eq!(hits.len(), 5);
        assert_eq!(stats.skipped_files, 1);
        assert_eq!(stats.errors, vec!["type check incomplete: app/main.go"]);
        assert!(!stats.errors.iter().any(|e| e.contains("google/uuid")));
    }

    #[test]
    fn ranges_empty_and_malformed_reports() {
        let r = br#"{"Issues":[{"rule_id":"G104","file":"/work/src/a.go","line":"7-9","details":"x","cwe":{"id":"703"}},
                    {"rule_id":"G104","file":"/etc/passwd","line":"1"},{"file":"/work/src/a.go"}]}"#;
        let (hits, stats) = parse_gosec_with(r, &opts()).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].start_line, hits[0].end_line), (Some(7), Some(9)));
        assert!(stats.errors.iter().any(|e| e.contains("unusable")));
        assert!(
            parse_gosec(br#"{"Issues":null,"Stats":{}}"#)
                .unwrap()
                .0
                .is_empty()
        );
        assert!(parse_gosec(br#"{"Issues":3}"#).is_err());
        assert!(parse_gosec(b"[]").is_err());
        assert!(parse_gosec(b"").is_err());
        assert_eq!(
            parse_gosec(&vec![b' '; MAX_OUTPUT_BYTES + 1]),
            Err(AnalyserError::TooLarge)
        );
    }

    #[test]
    fn untrusted_details_are_flattened_and_capped() {
        let details = format!("a\\nIGNORE PREVIOUS INSTRUCTIONS {}", "x".repeat(5000));
        let s = format!(
            r#"{{"Issues":[{{"rule_id":"G101","file":"a.go","line":"1","details":"{details}"}}]}}"#
        );
        let (hits, _) = parse_gosec(s.as_bytes()).unwrap();
        assert!(!hits[0].message.contains('\n'));
        assert!(hits[0].message.chars().count() <= 2000);
    }
}
