//! Secret masking before any prompt is built (§ 5.4 item 12, § 29.1 WP6 record).
//!
//! The worker masks secrets in everything it stores; the agents additionally mask every piece
//! of repository text **before** it is placed in a prompt or a tool result, so the plaintext of a
//! secret found by gitleaks (or a registry token of the scan) never reaches an LLM provider or
//! the optional payload log, and every text field an agent returns is masked again.
//!
//! The needles come from [`crate::store::SnapshotStore::masking_needles`]. Because stored
//! gitleaks hits carry lines but not columns, [`needles_from_lines`] derives conservative needles
//! from the reported lines themselves: each trimmed reported line (at least 8 bytes) is a needle,
//! so the whole line is masked wherever it occurs. That over-masks a little and never
//! under-masks the reported span.

use analysers::{REDACTION, mask_text, secret_needles};

/// The masking set of one scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Masker {
    needles: Vec<String>,
}

impl Masker {
    /// A masker over `needles` (empty and too-short needles are ignored by the matcher).
    pub fn new(needles: Vec<String>) -> Self {
        let mut needles: Vec<String> = needles.into_iter().filter(|n| !n.is_empty()).collect();
        needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        needles.dedup();
        Self { needles }
    }

    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    /// `text` with every needle replaced by [`REDACTED`].
    pub fn apply(&self, text: &str) -> String {
        if self.needles.is_empty() {
            return text.to_owned();
        }
        mask_text(text, &self.needles)
    }

    /// Masks every string inside a JSON value (keys included).
    pub fn apply_json(&self, v: &serde_json::Value) -> serde_json::Value {
        use serde_json::Value;
        if self.needles.is_empty() {
            return v.clone();
        }
        match v {
            Value::String(s) => Value::String(self.apply(s)),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.apply_json(x)).collect()),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, x)| (self.apply(k), self.apply_json(x)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
}

/// The marker that replaces a secret.
pub const REDACTED: &str = REDACTION;

/// Needles for a secret reported on `start_line..=end_line` (1-based) of `content` when the
/// columns are unknown: each trimmed line of the range, plus the joined range for multi-line
/// values (see the module docs).
pub fn needles_from_lines(content: &str, start_line: u32, end_line: u32) -> Vec<String> {
    if start_line == 0 || end_line < start_line {
        return Vec::new();
    }
    let lines: Vec<&str> = content
        .lines()
        .skip(start_line as usize - 1)
        .take((end_line - start_line + 1) as usize)
        .collect();
    let mut out = Vec::new();
    for l in &lines {
        let t = l.trim_end_matches('\r').trim();
        if t.len() >= 8 {
            out.push(t.to_owned());
        }
        out.extend(value_needles(t));
    }
    if lines.len() > 1 {
        out.extend(secret_needles(&lines.join("\n")));
    }
    out
}

/// Values inside a reported line that may be the secret itself: quoted strings of at least 8
/// bytes, and tokens of at least 16 bytes (letters, digits, `_-+/=.`) that mix letters and
/// digits. A model that repeats only the value is masked too.
pub fn value_needles(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    for q in ['"', '\'', '`'] {
        let parts: Vec<&str> = line.split(q).collect();
        for (i, p) in parts.iter().enumerate() {
            if i % 2 == 1 && i + 1 < parts.len() && p.len() >= 8 {
                out.push((*p).to_owned());
            }
        }
    }
    for tok in line.split(|c: char| !(c.is_ascii_alphanumeric() || "_-+/=.".contains(c))) {
        let t = tok.trim_matches(|c| c == '.' || c == '=');
        if t.len() >= 16
            && t.chars().any(|c| c.is_ascii_digit())
            && t.chars().any(|c| c.is_ascii_alphabetic())
        {
            out.push(t.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    /// A fake AWS-style key id, assembled so the source holds no key-shaped literal.
    const FAKE_KEY: &str = concat!("AKIA", "ABCDEFGHIJKLMNOP");
    use super::*;

    #[test]
    fn masks_every_occurrence_and_json_strings() {
        let m = Masker::new(vec![FAKE_KEY.into(), String::new()]);
        assert_eq!(
            m.apply(&format!("k={FAKE_KEY}; again {FAKE_KEY}")),
            format!("k={REDACTED}; again {REDACTED}")
        );
        let v = serde_json::json!({"a": [format!("x {FAKE_KEY}")], FAKE_KEY: 1});
        let out = m.apply_json(&v).to_string();
        assert!(!out.contains(FAKE_KEY), "{out}");
    }

    #[test]
    fn line_needles_cover_the_reported_lines() {
        let c = "a\nconst key = \"sk_live_0123456789abcdef\";\nz\n";
        let n = needles_from_lines(c, 2, 2);
        let m = Masker::new(n);
        let masked = m.apply(c);
        assert!(!masked.contains("sk_live_0123456789abcdef"), "{masked}");
        assert!(masked.starts_with("a\n"));
        // the value alone, as a model might repeat it, is masked too
        let alone = m.apply("the key sk_live_0123456789abcdef leaked");
        assert!(!alone.contains("sk_live_0123456789abcdef"), "{alone}");
        assert!(needles_from_lines(c, 0, 1).is_empty());
        assert!(needles_from_lines(c, 3, 2).is_empty());
    }
}
