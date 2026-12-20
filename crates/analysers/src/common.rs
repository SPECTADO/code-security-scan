//! Shared parser helpers: size caps, path normalisation, text clamping, fingerprints.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{AnalyserError, Tool};

/// Largest report a parser accepts (bytes). Larger output fails only that tool.
pub const MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
/// Most hits kept from one report; the rest are counted in `RunStats.errors`.
pub const MAX_HITS: usize = 20_000;
/// Most error strings kept in `RunStats.errors`.
pub(crate) const MAX_ERRORS: usize = 20;

pub(crate) const MAX_MESSAGE_CHARS: usize = 2000;
pub(crate) const MAX_RULE_ID_CHARS: usize = 300;
pub(crate) const MAX_PATH_BYTES: usize = 1024;

/// Options of the `*_with` parsers.
#[derive(Debug, Clone, Default)]
pub struct ParseOptions {
    /// Absolute directory the tool saw the snapshot at (for example `/src`). Paths below it are
    /// made repository-relative; other absolute paths are dropped.
    pub path_prefix: Option<String>,
    /// Overrides [`MAX_HITS`] (smaller values only).
    pub max_hits: Option<usize>,
}

impl ParseOptions {
    pub(crate) fn hit_cap(&self) -> usize {
        self.max_hits.map_or(MAX_HITS, |m| m.min(MAX_HITS))
    }
}

/// Reads the whole report as a JSON value after the size and shape checks.
pub(crate) fn load(tool: Tool, bytes: &[u8]) -> Result<Value, AnalyserError> {
    if bytes.len() > MAX_OUTPUT_BYTES {
        return Err(AnalyserError::TooLarge);
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(AnalyserError::Malformed {
            tool,
            message: "empty output".into(),
        });
    }
    serde_json::from_slice(bytes).map_err(|e| AnalyserError::Malformed {
        tool,
        message: clamp(&e.to_string(), 200),
    })
}

pub(crate) fn malformed(tool: Tool, message: &str) -> AnalyserError {
    AnalyserError::Malformed {
        tool,
        message: message.to_owned(),
    }
}

/// Single-line, control-character-free text of at most `max` characters.
pub(crate) fn clamp(s: &str, max: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.chars().count() <= max {
        cleaned
    } else {
        let mut out: String = cleaned.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

pub(crate) fn push_error(errors: &mut Vec<String>, msg: impl AsRef<str>) {
    if errors.len() < MAX_ERRORS {
        errors.push(clamp(msg.as_ref(), 300));
    } else if errors.len() == MAX_ERRORS {
        errors.push("further errors omitted".into());
    }
}

/// A repository-relative path with `/` separators, or `None` when it cannot be trusted: empty,
/// NUL, `..` component, absolute outside the prefix, or longer than the column allows.
pub(crate) fn normalise_path(raw: &str, prefix: Option<&str>) -> Option<String> {
    if raw.contains('\0') {
        return None;
    }
    let mut p = raw.replace('\\', "/");
    if p.starts_with('/') {
        let prefix = prefix?.replace('\\', "/");
        let prefix = prefix.trim_end_matches('/');
        let rest = p.strip_prefix(prefix)?;
        if !rest.starts_with('/') {
            return None;
        }
        p = rest.to_owned();
    }
    let mut parts = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => return None,
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        return None;
    }
    let out = parts.join("/");
    (out.len() <= MAX_PATH_BYTES).then_some(out)
}

/// A 1-based line number from any JSON number; zero, negatives and overflow give `None`.
pub(crate) fn line_of(v: Option<&Value>) -> Option<u32> {
    let v = v?;
    let n = v.as_u64().or_else(|| {
        v.as_f64()
            .filter(|f| f.is_finite() && *f >= 1.0)
            .map(|f| f as u64)
    })?;
    u32::try_from(n).ok().filter(|n| *n >= 1)
}

pub(crate) fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?.as_str()
}

/// Stable id over the given parts (length-prefixed, so parts cannot run into each other).
pub(crate) fn fingerprint(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    hex::encode(&h.finalize()[..16])
}

/// `CWE-89` from `"CWE-89: Improper Neutralization ..."`, `"89"` or `"cwe-89"`.
pub(crate) fn cwe_id(raw: &str) -> Option<String> {
    let t = raw.trim();
    let lower = t.to_ascii_lowercase();
    let digits_from = if let Some(rest) = lower.strip_prefix("cwe-") {
        rest
    } else {
        lower.as_str()
    };
    let digits: String = digits_from
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if digits.is_empty() || digits.len() > 6 {
        return None;
    }
    // Plain digits only count when the whole string is digits.
    if !lower.starts_with("cwe-") && digits.len() != t.len() {
        return None;
    }
    Some(format!("CWE-{}", digits.trim_start_matches('0'))).filter(|s| s != "CWE-")
}

/// A CVSS base score as stored (`analyser_hits.cvss_score`): `0.0`..`10.0` with one decimal,
/// `None` for anything else (NaN, out of range).
pub(crate) fn cvss_text(score: f64) -> Option<String> {
    (score.is_finite() && (0.0..=10.0).contains(&score)).then(|| format!("{:.1}", score))
}

/// [`cvss_text`] of a string that is a bare number (osv-scanner's `max_severity`).
pub(crate) fn cvss_of_str(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || !t.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    t.parse::<f64>().ok().and_then(cvss_text)
}

pub(crate) fn cwes_from(v: Option<&Value>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |s: &str| {
        if let Some(c) = cwe_id(s)
            && !out.contains(&c)
            && out.len() < 20
        {
            out.push(c);
        }
    };
    match v {
        Some(Value::String(s)) => add(s),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).for_each(&mut add),
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_made_relative_and_unsafe_ones_are_dropped() {
        assert_eq!(normalise_path("./a//b/./c.ts", None).unwrap(), "a/b/c.ts");
        assert_eq!(normalise_path("a\\b.go", None).unwrap(), "a/b.go");
        assert_eq!(
            normalise_path("/src/app/x.ts", Some("/src/")).unwrap(),
            "app/x.ts"
        );
        assert!(normalise_path("/src2/x.ts", Some("/src")).is_none());
        assert!(normalise_path("/etc/passwd", None).is_none());
        assert!(normalise_path("../x", None).is_none());
        assert!(normalise_path("a/../../x", None).is_none());
        assert!(normalise_path("", None).is_none());
        assert!(normalise_path(".", None).is_none());
        assert!(normalise_path("a\0b", None).is_none());
        assert!(normalise_path(&"a".repeat(2000), None).is_none());
    }

    #[test]
    fn cvss_scores_are_validated() {
        assert_eq!(cvss_text(7.45).as_deref(), Some("7.5"));
        assert_eq!(cvss_text(10.0).as_deref(), Some("10.0"));
        assert_eq!(cvss_text(10.1), None);
        assert_eq!(cvss_text(f64::NAN), None);
        assert_eq!(cvss_of_str("5.3").as_deref(), Some("5.3"));
        assert_eq!(cvss_of_str("MODERATE"), None);
        assert_eq!(cvss_of_str("-1"), None);
        assert_eq!(cvss_of_str(""), None);
    }

    #[test]
    fn cwe_ids_are_normalised() {
        assert_eq!(cwe_id("CWE-89: Improper Neutralization").unwrap(), "CWE-89");
        assert_eq!(cwe_id("cwe-079").unwrap(), "CWE-79");
        assert_eq!(cwe_id("22").unwrap(), "CWE-22");
        assert!(cwe_id("OWASP A01").is_none());
        assert!(cwe_id("22abc").is_none());
        assert!(cwe_id("CWE-").is_none());
    }

    #[test]
    fn clamp_strips_control_characters_and_truncates() {
        assert_eq!(clamp("a\nb\u{0}\tc", 10), "a b c");
        let s = clamp(&"x".repeat(50), 10);
        assert_eq!(s.chars().count(), 10);
        assert!(s.ends_with('…'));
    }

    #[test]
    fn fingerprints_do_not_collide_on_shifted_parts() {
        assert_ne!(fingerprint(&["ab", "c"]), fingerprint(&["a", "bc"]));
        assert_eq!(fingerprint(&["a"]).len(), 32);
    }
}
