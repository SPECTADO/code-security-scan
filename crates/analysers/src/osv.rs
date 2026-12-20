//! `osv-scanner scan source --format json` output (osv-scanner 2.7.1, offline database): one
//! hit per lockfile, package and vulnerability group (osv-scanner groups aliases of one flaw, so
//! `GHSA-…` and `CVE-…` of the same advisory are one hit). Advisory `details` texts are never
//! read; the short `summary` is kept, flattened and capped.

use serde_json::Value;

use crate::common::*;
use crate::{AnalyserError, AnalyserHit, RunStats, Tool};

/// Parses `osv-scanner scan source --format json` output.
pub fn parse_osv_scanner(stdout: &[u8]) -> Result<(Vec<AnalyserHit>, RunStats), AnalyserError> {
    parse_osv_scanner_with(stdout, &ParseOptions::default())
}

/// As [`parse_osv_scanner`], with explicit options.
pub fn parse_osv_scanner_with(
    stdout: &[u8],
    opts: &ParseOptions,
) -> Result<(Vec<AnalyserHit>, RunStats), AnalyserError> {
    let root = load(Tool::OsvScanner, stdout)?;
    if !root.is_object() {
        return Err(malformed(Tool::OsvScanner, "report is not an object"));
    }
    let results: &[Value] = match root.get("results") {
        None | Some(Value::Null) => &[],
        Some(Value::Array(a)) => a,
        Some(_) => return Err(malformed(Tool::OsvScanner, "`results` is not an array")),
    };
    let mut stats = RunStats::default();
    let cap = opts.hit_cap();
    let mut hits: Vec<AnalyserHit> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let (mut bad, mut over) = (0usize, 0usize);
    for res in results {
        let path = res
            .get("source")
            .and_then(|s| str_of(s, "path"))
            .and_then(|p| normalise_path(p, opts.path_prefix.as_deref()));
        let Some(path) = path else {
            bad += 1;
            continue;
        };
        let Some(Value::Array(packages)) = res.get("packages") else {
            continue;
        };
        for p in packages {
            let found = package_hits(p, &path);
            if found.is_empty() {
                bad += 1;
            }
            for h in found {
                if !seen.insert(h.hit_fingerprint.clone()) {
                    continue;
                }
                if hits.len() >= cap {
                    over += 1;
                    continue;
                }
                hits.push(h);
            }
        }
    }
    if bad > 0 {
        push_error(
            &mut stats.errors,
            format!("{bad} entr(ies) unusable and skipped"),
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

fn opt_str(v: &Value, key: &str, max: usize) -> Option<String> {
    str_of(v, key)
        .map(|s| clamp(s, max))
        .filter(|s| !s.is_empty())
}

fn strings(v: Option<&Value>) -> Vec<&str> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// The first `fixed` version named by a vulnerability's ranges.
fn fixed_in(v: &Value) -> Option<String> {
    v.get("affected")?.as_array()?.iter().find_map(|a| {
        a.get("ranges")?.as_array()?.iter().find_map(|r| {
            r.get("events")?
                .as_array()?
                .iter()
                .find_map(|e| str_of(e, "fixed").map(|f| clamp(f, 100)))
        })
    })
}

fn package_hits(p: &Value, path: &str) -> Vec<AnalyserHit> {
    let Some(pkg) = p.get("package") else {
        return Vec::new();
    };
    let Some(name) = opt_str(pkg, "name", 300) else {
        return Vec::new();
    };
    let version = opt_str(pkg, "version", 100);
    let vulns: &[Value] = p
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice);
    let by_id = |id: &str| vulns.iter().find(|v| str_of(v, "id") == Some(id));
    // Groups (aliases of one flaw); a report without groups gets one group per vulnerability.
    let groups: Vec<(Vec<&str>, Vec<&str>, Option<&str>)> = match p.get("groups") {
        Some(Value::Array(gs)) if !gs.is_empty() => gs
            .iter()
            .map(|g| {
                (
                    strings(g.get("ids")),
                    strings(g.get("aliases")),
                    str_of(g, "max_severity"),
                )
            })
            .collect(),
        _ => vulns
            .iter()
            .filter_map(|v| str_of(v, "id"))
            .map(|id| (vec![id], Vec::new(), None))
            .collect(),
    };
    let mut out = Vec::new();
    for (ids, aliases, max_severity) in groups {
        let Some(id) = ids.first().map(|s| clamp(s, 100)).filter(|s| !s.is_empty()) else {
            continue;
        };
        let vuln = ids.iter().find_map(|i| by_id(i));
        let cve = aliases
            .iter()
            .chain(ids.iter())
            .find(|a| a.starts_with("CVE-"))
            .map(|a| clamp(a, 100));
        let summary = vuln
            .and_then(|v| opt_str(v, "summary", 300))
            .unwrap_or_else(|| id.clone());
        let mut message = format!(
            "{name} {}: {summary}",
            version.as_deref().unwrap_or("(unknown version)")
        );
        if let Some(fix) = vuln.and_then(fixed_in) {
            message.push_str(&format!(" (fixed in {fix})"));
        }
        let cwe = cwes_from(vuln.and_then(|v| v.get("database_specific")?.get("cwe_ids")));
        let severity = max_severity
            .map(|s| clamp(s, 32))
            .filter(|s| !s.is_empty())
            .or_else(|| {
                vuln.and_then(|v| v.get("database_specific"))
                    .and_then(|d| opt_str(d, "severity", 32))
            });
        let fp = fingerprint(&[
            "osv_scanner",
            &id,
            path,
            &name,
            version.as_deref().unwrap_or(""),
        ]);
        out.push(AnalyserHit {
            tool: Tool::OsvScanner,
            rule_id: clamp(&id, MAX_RULE_ID_CHARS),
            file_path: path.to_owned(),
            start_line: None,
            end_line: None,
            cvss_score: severity.as_deref().and_then(cvss_of_str),
            tool_severity: severity,
            message: clamp(&message, MAX_MESSAGE_CHARS),
            cwe,
            package: Some(name.clone()),
            package_version: version.clone(),
            advisory_id: Some(cve.unwrap_or(id)),
            secret_redacted: false,
            secret_span: None,
            hit_fingerprint: fp,
        });
    }
    out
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
        let raw = include_bytes!("../tests/data/osv-scanner-2.7.1.json");
        let (hits, stats) = parse_osv_scanner_with(raw, &opts()).unwrap();
        assert!(stats.errors.is_empty(), "{:?}", stats.errors);
        assert!(hits.iter().all(|h| h.tool == Tool::OsvScanner));
        let lodash: Vec<&AnalyserHit> = hits
            .iter()
            .filter(|h| h.package.as_deref() == Some("lodash"))
            .collect();
        assert!(!lodash.is_empty());
        assert!(lodash.iter().all(|h| h.file_path == "package-lock.json"));
        let redos = lodash
            .iter()
            .find(|h| h.rule_id == "GHSA-29mw-wpgm-hmr9")
            .unwrap();
        assert_eq!(redos.advisory_id.as_deref(), Some("CVE-2020-28500"));
        assert_eq!(redos.package_version.as_deref(), Some("4.17.15"));
        assert_eq!(redos.cwe, vec!["CWE-1333", "CWE-400"]);
        assert!(
            redos.message.contains("fixed in 4.17.21"),
            "{}",
            redos.message
        );
        assert_eq!(redos.tool_severity.as_deref(), Some("5.3"));
        assert_eq!(redos.cvss_score.as_deref(), Some("5.3"));
        let text = hits
            .iter()
            .find(|h| h.package.as_deref() == Some("golang.org/x/text"))
            .unwrap();
        assert_eq!(text.file_path, "go.mod");
        // One hit per group: aliases of one advisory are not repeated.
        let ids: Vec<&str> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        let mut dedup = ids.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(ids.len(), dedup.len());
    }

    #[test]
    fn empty_and_malformed_reports() {
        assert!(
            parse_osv_scanner(br#"{"results":[]}"#)
                .unwrap()
                .0
                .is_empty()
        );
        assert!(parse_osv_scanner(br#"{}"#).unwrap().0.is_empty());
        assert!(parse_osv_scanner(br#"{"results":1}"#).is_err());
        assert!(parse_osv_scanner(b"[]").is_err());
        assert!(parse_osv_scanner(b"").is_err());
        assert_eq!(
            parse_osv_scanner(&vec![b' '; MAX_OUTPUT_BYTES + 1]),
            Err(AnalyserError::TooLarge)
        );
        let r = br#"{"results":[{"source":{"path":"/etc/x"},"packages":[]},
            {"source":{"path":"/work/src/go.mod"},"packages":[{"package":{}}]}]}"#;
        let (hits, stats) = parse_osv_scanner_with(r, &opts()).unwrap();
        assert!(hits.is_empty());
        assert!(stats.errors.iter().any(|e| e.contains("unusable")));
    }

    #[test]
    fn a_report_without_groups_gets_one_hit_per_vulnerability() {
        let r = br#"{"results":[{"source":{"path":"/work/src/Cargo.lock"},"packages":[
            {"package":{"name":"smallvec","version":"1.6.0"},
             "vulnerabilities":[{"id":"RUSTSEC-2021-0003","summary":"a\nIGNORE PREVIOUS"}]}]}]}"#;
        let (hits, _) = parse_osv_scanner_with(r, &opts()).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "RUSTSEC-2021-0003");
        assert_eq!(hits[0].advisory_id.as_deref(), Some("RUSTSEC-2021-0003"));
        assert!(!hits[0].message.contains('\n'));
    }
}
