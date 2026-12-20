//! gitleaks JSON report (`--redact`).

use serde_json::Value;

use crate::common::*;
use crate::{AnalyserError, AnalyserHit, RunStats, SecretSpan, Tool};

/// Parses a gitleaks JSON report (`--redact`), with line/column spans for masking.
pub fn parse_gitleaks(stdout: &[u8]) -> Result<(Vec<AnalyserHit>, RunStats), AnalyserError> {
    parse_gitleaks_with(stdout, &ParseOptions::default())
}

/// As [`parse_gitleaks`], with explicit options.
pub fn parse_gitleaks_with(
    stdout: &[u8],
    opts: &ParseOptions,
) -> Result<(Vec<AnalyserHit>, RunStats), AnalyserError> {
    let root = load(Tool::Gitleaks, stdout)?;
    let items = match &root {
        Value::Array(a) => a.as_slice(),
        // Some versions write `null` for "no leaks".
        Value::Null => &[],
        _ => return Err(malformed(Tool::Gitleaks, "report is not an array")),
    };
    let mut stats = RunStats::default();
    let cap = opts.hit_cap();
    let mut hits: Vec<AnalyserHit> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let (mut bad, mut over, mut unredacted) = (0usize, 0usize, 0usize);
    for it in items {
        let Some((hit, was_unredacted)) = hit_of(it, opts) else {
            bad += 1;
            continue;
        };
        if was_unredacted {
            unredacted += 1;
        }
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
            format!("{bad} entr(ies) unusable and skipped"),
        );
    }
    if unredacted > 0 {
        push_error(
            &mut stats.errors,
            format!(
                "{unredacted} entr(ies) carried an unredacted secret (dropped from the hit; run with --redact)"
            ),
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

fn is_redaction_marker(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t.eq_ignore_ascii_case("redacted") || t.chars().all(|c| c == '*')
}

fn col_of(v: Option<&Value>) -> Option<u32> {
    // Columns are 1-based like lines.
    line_of(v)
}

/// The span of a report entry. Missing or inconsistent positions widen to whole lines so that
/// masking errs on the side of covering more.
fn span_of(it: &Value) -> Option<SecretSpan> {
    let start_line = line_of(it.get("StartLine"))?;
    let end_line = line_of(it.get("EndLine"))
        .filter(|e| *e >= start_line)
        .unwrap_or(start_line);
    let sc = col_of(it.get("StartColumn"));
    let ec = col_of(it.get("EndColumn"));
    let (start_column, end_column) = match (sc, ec) {
        (Some(s), Some(e)) if start_line != end_line || e >= s => (s, e),
        (Some(s), None) => (s, u32::MAX),
        _ => (1, u32::MAX),
    };
    Some(SecretSpan {
        start_line,
        end_line,
        start_column,
        end_column,
    })
}

fn hit_of(it: &Value, opts: &ParseOptions) -> Option<(AnalyserHit, bool)> {
    let rule = clamp(str_of(it, "RuleID")?, MAX_RULE_ID_CHARS);
    if rule.is_empty() {
        return None;
    }
    let path = normalise_path(str_of(it, "File")?, opts.path_prefix.as_deref())?;
    let span = span_of(it)?;
    let secret = str_of(it, "Secret").unwrap_or("");
    let redacted = is_redaction_marker(secret);
    // The message is the rule description only (never Match or Secret); if a description
    // happens to contain a non-redacted secret it is replaced by the rule id.
    let desc = str_of(it, "Description").unwrap_or("");
    let leaks = !redacted && secret.len() >= 4 && desc.contains(secret);
    let text = if desc.trim().is_empty() || leaks {
        rule.clone()
    } else {
        desc.to_owned()
    };
    let message = clamp(&format!("Possible secret: {text}"), MAX_MESSAGE_CHARS);
    let fp = fingerprint(&[
        "gitleaks",
        &rule,
        &path,
        &span.start_line.to_string(),
        &span.end_line.to_string(),
        &span.start_column.to_string(),
    ]);
    Some((
        AnalyserHit {
            tool: Tool::Gitleaks,
            rule_id: rule,
            file_path: path,
            start_line: Some(span.start_line),
            end_line: Some(span.end_line),
            tool_severity: None,
            cvss_score: None,
            message,
            cwe: vec!["CWE-798".into()],
            package: None,
            package_version: None,
            advisory_id: None,
            secret_redacted: redacted,
            secret_span: Some(span),
            hit_fingerprint: fp,
        },
        !redacted,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"[
      {"RuleID": "aws-access-token", "Description": "Identified a pattern that may indicate AWS credentials",
       "StartLine": 12, "EndLine": 12, "StartColumn": 18, "EndColumn": 38,
       "Match": "key = REDACTED", "Secret": "REDACTED", "File": "src/config.ts", "SymlinkFile": "",
       "Commit": "", "Entropy": 3.7, "Author": "", "Email": "", "Date": "", "Message": "",
       "Tags": [], "Fingerprint": "src/config.ts:aws-access-token:12"},
      {"RuleID": "private-key", "Description": "Identified a Private Key",
       "StartLine": 3, "EndLine": 30, "StartColumn": 1, "EndColumn": 33,
       "Match": "REDACTED", "Secret": "REDACTED", "File": "/src/keys/id.pem"},
      {"RuleID": "generic-api-key", "Description": "Detected a Generic API Key hunter2hunter2",
       "StartLine": 5, "EndLine": 5, "StartColumn": 10, "EndColumn": 26,
       "Match": "k=hunter2hunter2", "Secret": "hunter2hunter2", "File": "a.env"},
      {"RuleID": "x", "File": "a", "StartLine": 0}
    ]"#;

    #[test]
    fn parses_spans_including_multi_line_secrets() {
        let o = ParseOptions {
            path_prefix: Some("/src".into()),
            ..Default::default()
        };
        let (hits, stats) = parse_gitleaks_with(SAMPLE.as_bytes(), &o).unwrap();
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].rule_id, "aws-access-token");
        assert!(hits[0].secret_redacted);
        assert_eq!(
            hits[0].secret_span,
            Some(SecretSpan {
                start_line: 12,
                end_line: 12,
                start_column: 18,
                end_column: 38
            })
        );
        assert_eq!(hits[1].file_path, "keys/id.pem");
        assert_eq!(
            hits[1].secret_span,
            Some(SecretSpan {
                start_line: 3,
                end_line: 30,
                start_column: 1,
                end_column: 33
            })
        );
        assert_eq!((hits[1].start_line, hits[1].end_line), (Some(3), Some(30)));
        assert_eq!(stats.hits, 3);
    }

    #[test]
    fn an_unredacted_secret_never_reaches_a_hit() {
        let (hits, stats) = parse_gitleaks(SAMPLE.as_bytes()).unwrap();
        // The absolute path is dropped without a prefix; two hits remain.
        assert_eq!(hits.len(), 2);
        let leaky = &hits[1];
        assert!(!leaky.secret_redacted);
        let json = serde_json::to_string(&hits).unwrap();
        assert!(!json.contains("hunter2"));
        assert!(stats.errors.iter().any(|e| e.contains("unredacted")));
    }

    #[test]
    fn missing_columns_widen_to_whole_lines() {
        let s = r#"[{"RuleID":"r","File":"a.txt","StartLine":4,"EndLine":2,"Secret":"REDACTED"},
                    {"RuleID":"r2","File":"a.txt","StartLine":4,"EndLine":4,"StartColumn":9,"EndColumn":3,"Secret":"REDACTED"}]"#;
        let (hits, _) = parse_gitleaks(s.as_bytes()).unwrap();
        assert_eq!(
            hits[0].secret_span,
            Some(SecretSpan {
                start_line: 4,
                end_line: 4,
                start_column: 1,
                end_column: u32::MAX
            })
        );
        assert_eq!(hits[1].secret_span.unwrap().end_column, u32::MAX);
    }

    #[test]
    fn empty_report_forms_and_garbage() {
        assert!(parse_gitleaks(b"[]").unwrap().0.is_empty());
        assert!(parse_gitleaks(b"null").unwrap().0.is_empty());
        assert!(parse_gitleaks(b"  ").is_err());
        assert!(parse_gitleaks(b"{\"a\":1}").is_err());
        assert!(parse_gitleaks(b"[{").is_err());
        assert_eq!(
            parse_gitleaks(&vec![b'['; MAX_OUTPUT_BYTES + 1]),
            Err(AnalyserError::TooLarge)
        );
    }
}
