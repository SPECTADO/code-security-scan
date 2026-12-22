//! `semgrep --json` output.

use serde_json::Value;

use crate::common::*;
use crate::{AnalyserError, AnalyserHit, RunStats, Tool};

/// Parses `semgrep --json` output.
pub fn parse_semgrep(stdout: &[u8]) -> Result<(Vec<AnalyserHit>, RunStats), AnalyserError> {
    parse_semgrep_with(stdout, &ParseOptions::default())
}

/// As [`parse_semgrep`], with explicit options.
pub fn parse_semgrep_with(
    stdout: &[u8],
    opts: &ParseOptions,
) -> Result<(Vec<AnalyserHit>, RunStats), AnalyserError> {
    let root = load(Tool::Semgrep, stdout)?;
    let results = match root.get("results") {
        Some(Value::Array(a)) => a,
        _ => return Err(malformed(Tool::Semgrep, "no `results` array")),
    };
    let mut stats = RunStats::default();
    if let Some(Value::Array(errs)) = root.get("errors") {
        for e in errs {
            let level = str_of(e, "level").unwrap_or("error");
            let msg = e
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| str_of(e, "type"))
                .unwrap_or("unknown error");
            push_error(&mut stats.errors, format!("{level}: {msg}"));
        }
    }
    if let Some(Value::Array(skipped)) = root.get("paths").and_then(|p| p.get("skipped")) {
        stats.skipped_files = skipped.len() as u64;
    }

    let cap = opts.hit_cap();
    let mut hits: Vec<AnalyserHit> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut bad = 0usize;
    let mut over = 0usize;
    for r in results {
        let Some(hit) = hit_of(r, opts) else {
            bad += 1;
            continue;
        };
        if !seen.insert(hit.hit_fingerprint.clone()) {
            continue;
        }
        if hits.len() >= cap {
            over += 1;
            continue;
        }
        hits.push(hit);
    }
    if bad > 0 {
        push_error(
            &mut stats.errors,
            format!("{bad} result(s) unusable and skipped"),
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

/// Semgrep prefixes the rule id with the directory of the rules file (`a.b.css.js.x`); keeps the
/// part from our own `css.` namespace on so ids are stable wherever the rules are mounted.
fn rule_id(raw: &str) -> String {
    let id = if raw.starts_with("css.") {
        raw
    } else if let Some(i) = raw.find(".css.") {
        &raw[i + 1..]
    } else {
        raw
    };
    clamp(id, MAX_RULE_ID_CHARS)
}

fn hit_of(r: &Value, opts: &ParseOptions) -> Option<AnalyserHit> {
    let id = rule_id(str_of(r, "check_id")?);
    if id.is_empty() {
        return None;
    }
    let path = normalise_path(str_of(r, "path")?, opts.path_prefix.as_deref())?;
    let start_line = line_of(r.get("start").and_then(|s| s.get("line")));
    let mut end_line = line_of(r.get("end").and_then(|s| s.get("line")));
    if let (Some(s), Some(e)) = (start_line, end_line)
        && e < s
    {
        end_line = Some(s);
    }
    let extra = r.get("extra");
    let message = extra
        .and_then(|e| str_of(e, "message"))
        .map(|m| clamp(m, MAX_MESSAGE_CHARS))
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| id.clone());
    let severity = extra
        .and_then(|e| str_of(e, "severity"))
        .map(|s| clamp(s, 32))
        .filter(|s| !s.is_empty());
    let cwe = cwes_from(
        extra
            .and_then(|e| e.get("metadata"))
            .and_then(|m| m.get("cwe")),
    );
    let fp = fingerprint(&[
        "semgrep",
        &id,
        &path,
        &start_line.unwrap_or(0).to_string(),
        &end_line.unwrap_or(0).to_string(),
    ]);
    Some(AnalyserHit {
        tool: Tool::Semgrep,
        rule_id: id,
        file_path: path,
        start_line,
        end_line,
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

    const SAMPLE: &str = r#"{
      "version": "1.188.0",
      "results": [
        {"check_id": "analysers.semgrep.rules.css.js.sql-injection-concat", "path": "src/store/orders.ts",
         "start": {"line": 41, "col": 5, "offset": 1000}, "end": {"line": 43, "col": 9, "offset": 1100},
         "extra": {"message": "Query built from a variable.\nUse placeholders.", "severity": "ERROR",
                   "lines": "requires login", "fingerprint": "requires login",
                   "metadata": {"cwe": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"], "confidence": "HIGH"}}},
        {"check_id": "css.go.weak-hash", "path": "/src/internal/h.go",
         "start": {"line": 7, "col": 1}, "end": {"line": 7, "col": 20},
         "extra": {"message": "md5", "severity": "WARNING", "metadata": {"cwe": "CWE-328: Use of Weak Hash"}}},
        {"check_id": "css.go.weak-hash", "path": "/src/internal/h.go",
         "start": {"line": 7, "col": 1}, "end": {"line": 7, "col": 20}, "extra": {"message": "dup"}},
        {"check_id": "x", "path": "../../etc/passwd", "start": {"line": 1}, "end": {"line": 1}, "extra": {}},
        {"nonsense": true}
      ],
      "errors": [{"type": "PartialParsing", "level": "warn", "message": "Syntax error at line a.ts:3"}],
      "paths": {"scanned": ["a", "b"], "skipped": [{"path": "big.js", "reason": "too big"}]}
    }"#;

    /// Pack rules ship one directory per pack below the rules directory
    /// (`rules/semgrep/packs/<pack>/<lang>.yaml`, § 36.9); semgrep 1.188.0 prefixes the id with
    /// that whole path (checked against the real engine at the step-2 gate).
    #[test]
    fn pack_rule_ids_from_a_sub_directory_keep_their_namespace() {
        assert_eq!(
            rule_id("work.rules.semgrep.packs.express.css.pack.express.trust-proxy-any"),
            "css.pack.express.trust-proxy-any"
        );
        assert_eq!(
            rule_id("work.rules.semgrep.css.go.request-url-fetched"),
            "css.go.request-url-fetched"
        );
    }

    #[test]
    fn parses_a_recorded_shape_report() {
        let o = ParseOptions {
            path_prefix: Some("/src".into()),
            ..Default::default()
        };
        let (hits, stats) = parse_semgrep_with(SAMPLE.as_bytes(), &o).unwrap();
        assert_eq!(hits.len(), 2);
        let h = &hits[0];
        assert_eq!(h.rule_id, "css.js.sql-injection-concat");
        assert_eq!(h.file_path, "src/store/orders.ts");
        assert_eq!((h.start_line, h.end_line), (Some(41), Some(43)));
        assert_eq!(h.tool_severity.as_deref(), Some("ERROR"));
        assert_eq!(h.message, "Query built from a variable. Use placeholders.");
        assert_eq!(h.cwe, vec!["CWE-89"]);
        assert!(h.secret_span.is_none() && !h.secret_redacted);
        assert_eq!(hits[1].file_path, "internal/h.go");
        assert_eq!(hits[1].cwe, vec!["CWE-328"]);
        assert_eq!(stats.hits, 2);
        assert_eq!(stats.skipped_files, 1);
        assert!(
            stats
                .errors
                .iter()
                .any(|e| e.starts_with("warn: Syntax error"))
        );
        assert!(stats.errors.iter().any(|e| e.contains("unusable")));
    }

    #[test]
    fn fingerprints_are_stable_and_location_specific() {
        let (a, _) = parse_semgrep(SAMPLE.as_bytes()).unwrap();
        let (b, _) = parse_semgrep(SAMPLE.as_bytes()).unwrap();
        assert_eq!(a[0].hit_fingerprint, b[0].hit_fingerprint);
        // Without a prefix the absolute path is dropped, so only the relative one survives.
        assert_eq!(a.len(), 1);
    }

    #[test]
    fn malformed_and_oversized_output_is_an_error_for_that_tool_only() {
        assert!(matches!(
            parse_semgrep(b""),
            Err(AnalyserError::Malformed {
                tool: Tool::Semgrep,
                ..
            })
        ));
        assert!(parse_semgrep(b"{\"results\": 3}").is_err());
        assert!(parse_semgrep(b"[1,2]").is_err());
        assert!(parse_semgrep(b"{\"results\": [").is_err());
        assert!(parse_semgrep(&[0xff, 0xfe, 0x00]).is_err());
        let big = vec![b' '; MAX_OUTPUT_BYTES + 1];
        assert_eq!(parse_semgrep(&big), Err(AnalyserError::TooLarge));
    }

    #[test]
    fn hits_over_the_cap_are_counted_not_stored() {
        let mut s = String::from("{\"results\": [");
        for i in 1..=50 {
            if i > 1 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"check_id\":\"css.r\",\"path\":\"f.ts\",\"start\":{{\"line\":{i}}},\"end\":{{\"line\":{i}}},\"extra\":{{\"message\":\"m\"}}}}"
            ));
        }
        s.push_str("]}");
        let o = ParseOptions {
            max_hits: Some(10),
            ..Default::default()
        };
        let (hits, stats) = parse_semgrep_with(s.as_bytes(), &o).unwrap();
        assert_eq!(hits.len(), 10);
        assert!(
            stats
                .errors
                .iter()
                .any(|e| e.contains("40 hit(s) over the cap"))
        );
    }

    #[test]
    fn odd_values_do_not_panic() {
        let s = r#"{"results":[{"check_id":"css.a","path":"a.ts","start":{"line":-3},"end":{"line":1e30},
          "extra":{"message":null,"severity":5,"metadata":{"cwe":{"x":1}}}},
          {"check_id":"css.b","path":"a.ts","start":{"line":9},"end":{"line":2},"extra":{"message":"m"}}]}"#;
        let (hits, _) = parse_semgrep(s.as_bytes()).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].start_line, None);
        assert_eq!(hits[0].message, "css.a");
        assert_eq!(hits[1].end_line, Some(9));
    }
}
