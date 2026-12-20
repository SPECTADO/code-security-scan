//! Secret masking helpers for the worker (§ 5.4 item 12). Gitleaks runs with `--redact`, so a
//! report carries only a position; the worker reads the secret from the file at that position,
//! and masks every occurrence of it in everything it stores.

use crate::SecretSpan;

/// The replacement text.
pub const REDACTION: &str = "[REDACTED]";

/// Shortest secret (or secret line) that is masked by value; shorter strings would also match
/// ordinary text.
const MIN_NEEDLE: usize = 8;
const MIN_FULL: usize = 4;

/// The text covered by `span` in `content` (columns are 1-based byte offsets, inclusive; line
/// breaks inside a multi-line secret are kept as `\n`). Positions past the end of a line are
/// clamped, a column inside a multi-byte character moves outwards to the character boundary so
/// the result covers at least the reported bytes. `None` when the lines do not exist.
pub fn extract_secret(content: &str, span: &SecretSpan) -> Option<String> {
    if span.start_line == 0 || span.end_line < span.start_line {
        return None;
    }
    let lines: Vec<&str> = content
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let (s, e) = (span.start_line as usize - 1, span.end_line as usize - 1);
    if s >= lines.len() || e >= lines.len() {
        return None;
    }
    let from = |line: &str, col: u32| floor_boundary(line, (col.max(1) - 1) as usize);
    let upto = |line: &str, col: u32| ceil_boundary(line, col as usize);
    if s == e {
        let l = lines[s];
        let (a, b) = (from(l, span.start_column), upto(l, span.end_column));
        return (a < b).then(|| l[a..b].to_owned());
    }
    let mut out = String::new();
    let first = lines[s];
    out.push_str(&first[from(first, span.start_column)..]);
    for l in &lines[s + 1..e] {
        out.push('\n');
        out.push_str(l);
    }
    let last = lines[e];
    out.push('\n');
    out.push_str(&last[..upto(last, span.end_column)]);
    Some(out)
}

fn floor_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Strings to search for when masking `secret`: the whole value, and for a multi-line value each
/// trimmed line of at least 8 characters (a rewrapped or partly quoted private key is still
/// caught). Longest first.
pub fn secret_needles(secret: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let whole = secret.trim();
    if whole.len() >= MIN_FULL {
        out.push(whole.to_owned());
    }
    if whole.contains('\n') {
        for l in whole.lines() {
            let l = l.trim();
            if l.len() >= MIN_NEEDLE && !out.iter().any(|o| o == l) {
                out.push(l.to_owned());
            }
        }
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out
}

/// Replaces every occurrence of every needle in `text` with [`REDACTION`] (longest needles
/// first; `\r\n` variants of multi-line needles are caught too).
pub fn mask_text(text: &str, needles: &[String]) -> String {
    let mut ordered: Vec<&String> = needles.iter().filter(|n| n.len() >= MIN_FULL).collect();
    ordered.sort_by_key(|n| std::cmp::Reverse(n.len()));
    let mut out = text.to_owned();
    for n in ordered {
        out = out.replace(n.as_str(), REDACTION);
        if n.contains('\n') {
            out = out.replace(&n.replace('\n', "\r\n"), REDACTION);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    /// A fake AWS-style key id, assembled so the source holds no key-shaped literal.
    const FAKE_KEY: &str = concat!("AKIA", "ABCDEFGHIJKLMNOP");
    use super::*;

    fn span(sl: u32, el: u32, sc: u32, ec: u32) -> SecretSpan {
        SecretSpan {
            start_line: sl,
            end_line: el,
            start_column: sc,
            end_column: ec,
        }
    }

    #[test]
    fn extracts_a_single_line_secret() {
        let c = format!("a\nconst k = \"{FAKE_KEY}\";\nz");
        assert_eq!(extract_secret(&c, &span(2, 2, 12, 31)).unwrap(), FAKE_KEY);
    }

    #[test]
    fn extracts_a_multi_line_secret_and_survives_crlf() {
        let c = "x\r\nkey = -----BEGIN PRIVATE KEY-----\r\nMIIEvQIBADAN\r\nabcdef\r\n-----END PRIVATE KEY-----\r\nrest";
        let got = extract_secret(c, &span(2, 5, 7, 25)).unwrap();
        assert_eq!(
            got,
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\nabcdef\n-----END PRIVATE KEY-----"
        );
    }

    #[test]
    fn whole_line_spans_and_clamping() {
        let c = "short\nsecret-value-123";
        assert_eq!(
            extract_secret(c, &span(2, 2, 1, u32::MAX)).unwrap(),
            "secret-value-123"
        );
        assert!(extract_secret(c, &span(9, 9, 1, 2)).is_none());
        assert!(extract_secret(c, &span(2, 1, 1, 2)).is_none());
        assert!(extract_secret(c, &span(0, 1, 1, 2)).is_none());
    }

    #[test]
    fn multi_byte_boundaries_do_not_panic() {
        let c = "klíč=tajné-heslo-žluťoučký";
        for sc in 1..12 {
            for ec in 1..30 {
                let _ = extract_secret(c, &span(1, 1, sc, ec));
            }
        }
    }

    #[test]
    fn masks_whole_values_and_rewrapped_key_lines() {
        let key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B\nAQEFAASCBKcwggSjAgEAAoIBAQ\n-----END PRIVATE KEY-----";
        let needles = secret_needles(key);
        let text = "found MIIEvQIBADANBgkqhkiG9w0B in the body, and\r\n".to_owned()
            + &key.replace('\n', "\r\n");
        let masked = mask_text(&text, &needles);
        assert!(!masked.contains("MIIEvQIBADAN"));
        assert!(!masked.contains("AQEFAASC"));
        assert!(masked.contains(REDACTION));
        assert_eq!(
            mask_text(
                "token abc and AKIA12345678",
                &secret_needles("AKIA12345678")
            ),
            "token abc and [REDACTED]"
        );
    }

    #[test]
    fn tiny_secrets_are_not_masked_by_value() {
        assert!(secret_needles("abc").is_empty());
        assert_eq!(mask_text("a b c", &["a".into()]), "a b c");
    }
}
