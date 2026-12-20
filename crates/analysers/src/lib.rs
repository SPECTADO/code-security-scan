//! Classic analysers (`docs/design/stage2.md` § 19; ADR 0037, ADR 0040). The normalised
//! [`AnalyserHit`] every parser produces and the parsers for the pinned semgrep, gitleaks, trivy,
//! gosec and osv-scanner versions. Hits are inputs for the agents (full scan) and for the Critic
//! (quick scan, § 6.8), never findings by themselves.

use serde::{Deserialize, Serialize};

mod common;
mod gitleaks;
mod gosec;
mod mask;
mod osv;
mod semgrep;
mod trivy;

pub use common::{MAX_HITS, MAX_OUTPUT_BYTES, ParseOptions};
pub use gitleaks::{parse_gitleaks, parse_gitleaks_with};
pub use gosec::{parse_gosec, parse_gosec_with};
pub use mask::{REDACTION, extract_secret, mask_text, secret_needles};
pub use osv::{parse_osv_scanner, parse_osv_scanner_with};
pub use semgrep::{parse_semgrep, parse_semgrep_with};
pub use trivy::{parse_trivy, parse_trivy_with};

/// The tool that produced a hit (wire strings equal `analyser_hits.tool`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tool {
    Semgrep,
    Gitleaks,
    Trivy,
    Gosec,
    OsvScanner,
}

/// A secret's position, for masking it in everything stored (§ 5.4 item 12). Gitleaks reports
/// `StartLine`/`EndLine`/`StartColumn`/`EndColumn`; a secret can span several lines (private
/// keys, multi-line tokens), so the span keeps both lines. Lines and columns are 1-based and
/// inclusive; `start_column` refers to `start_line`, `end_column` to `end_line`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSpan {
    pub start_line: u32,
    pub end_line: u32,
    pub start_column: u32,
    pub end_column: u32,
}

/// A normalised hit (one `analyser_hits` row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyserHit {
    pub tool: Tool,
    pub rule_id: String,
    /// Repository-relative path.
    pub file_path: String,
    pub start_line: Option<u32>,
    pub end_line: Option<u32>,
    pub tool_severity: Option<String>,
    /// CVSS base score of the advisory (`0.0`..`10.0`, one decimal): trivy's highest V4/V3
    /// score over its sources, osv-scanner's group `max_severity` when it is a number.
    #[serde(default)]
    pub cvss_score: Option<String>,
    /// Never contains a secret value (gitleaks runs with `--redact`; parsers re-check).
    pub message: String,
    pub cwe: Vec<String>,
    pub package: Option<String>,
    pub package_version: Option<String>,
    pub advisory_id: Option<String>,
    pub secret_redacted: bool,
    /// Gitleaks only.
    pub secret_span: Option<SecretSpan>,
    /// Stable per tool, rule and location (dedupe across runs).
    pub hit_fingerprint: String,
}

/// Run statistics of one tool (`analyser_runs.stats`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunStats {
    pub hits: u64,
    pub skipped_files: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnalyserError {
    /// The parser is not written yet (work package `package`). The indexer and analysers keep
    /// their own copy of this error because they do not depend on `app-core`.
    #[error("{item} is not implemented yet (work package {package})")]
    NotImplemented {
        package: &'static str,
        item: &'static str,
    },
    #[error("malformed {tool:?} output: {message}")]
    Malformed { tool: Tool, message: String },
    #[error("output larger than the cap")]
    TooLarge,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_strings_match_the_database() {
        for (t, s) in [
            (Tool::Semgrep, "\"semgrep\""),
            (Tool::Gitleaks, "\"gitleaks\""),
            (Tool::Trivy, "\"trivy\""),
            (Tool::Gosec, "\"gosec\""),
            (Tool::OsvScanner, "\"osv_scanner\""),
        ] {
            assert_eq!(serde_json::to_string(&t).unwrap(), s);
        }
    }
    #[test]
    fn a_secret_span_can_cover_several_lines() {
        // A PEM private key found by gitleaks: lines 3-30, masked from column 1 of line 3 to
        // column 33 of line 30.
        let span = SecretSpan {
            start_line: 3,
            end_line: 30,
            start_column: 1,
            end_column: 33,
        };
        let v = serde_json::to_value(span).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"start_line": 3, "end_line": 30, "start_column": 1, "end_column": 33})
        );
        assert_eq!(serde_json::from_value::<SecretSpan>(v).unwrap(), span);
    }
}
