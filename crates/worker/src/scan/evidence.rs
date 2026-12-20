//! Evidence excerpts (§ 11.6): the worker cuts them from its own pristine copy of the source
//! (never from model output), masks them with the scan's masking set (§ 5.4 item 12) and stores
//! them with the commit.

use std::path::Path;

use api_types::findings::ExploitPath;
use app_core::domain::EvidenceRole;
use app_core::repo::findings::EvidenceRow;

use super::mask::Masker;
use super::source::read_text;

/// Lines of context around a cited line.
const CONTEXT: i32 = 2;
/// Most lines of one excerpt.
const MAX_LINES: i32 = 40;
/// Most excerpts of one finding.
const MAX_EXCERPTS: usize = 20;
/// Most characters kept of one excerpt line (minified files have lines of 100,000 characters and
/// more); a cut line ends in `…`.
const MAX_LINE_CHARS: usize = 400;
/// Most characters of one excerpt (`finding_evidence.excerpt` accepts 20,000).
const MAX_EXCERPT_CHARS: usize = 16_000;

/// The excerpt of `file` around `start..=end` (1-based), with line numbers as cut, masked.
pub fn excerpt(
    root: &Path,
    file: &str,
    start: Option<i32>,
    end: Option<i32>,
    m: &Masker,
) -> Option<(String, i32, i32)> {
    let text = read_text(root, file)?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return None;
    }
    let n = i32::try_from(lines.len()).unwrap_or(i32::MAX);
    let s = start.unwrap_or(1).clamp(1, n);
    let e = end.unwrap_or(s).clamp(s, n);
    let from = (s - CONTEXT).max(1);
    let to = (e + CONTEXT).min(n).min(from + MAX_LINES - 1);
    let body: Vec<&str> = lines[(from - 1) as usize..to as usize].to_vec();
    // Masked whole first, so a cut can never leave part of a secret unmasked; then capped.
    let masked = m.mask(&body.join("\n"));
    Some((cap(&masked), from, to))
}

/// Caps every line at [`MAX_LINE_CHARS`] and the whole text at [`MAX_EXCERPT_CHARS`].
fn cap(text: &str) -> String {
    let mut out = String::new();
    let mut total = 0usize;
    for (i, line) in text.split('\n').enumerate() {
        let mut l: String = line.chars().take(MAX_LINE_CHARS).collect();
        if line.chars().nth(MAX_LINE_CHARS).is_some() {
            l.push('…');
        }
        let n = l.chars().count() + usize::from(i > 0);
        if total + n > MAX_EXCERPT_CHARS {
            break;
        }
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&l);
        total += n;
    }
    out
}

/// One evidence row (or none when the file cannot be read inside the snapshot).
#[allow(clippy::too_many_arguments)]
pub fn row(
    root: &Path,
    role: EvidenceRole,
    file: &str,
    start: Option<i32>,
    end: Option<i32>,
    note: Option<&str>,
    commit: Option<&str>,
    position: i16,
    m: &Masker,
) -> Option<EvidenceRow> {
    let (text, from, to) = excerpt(root, file, start, end, m)?;
    Some(EvidenceRow {
        role,
        file_path: Some(file.to_owned()),
        start_line: Some(from),
        end_line: Some(to),
        commit_sha: commit.map(str::to_owned),
        excerpt: text,
        note: note.map(|n| m.mask(n).chars().take(2000).collect()),
        position,
    })
}

/// Evidence of an exploit path: each step, then the sink; falls back to the claimed location.
pub fn of_path(
    root: &Path,
    path: Option<&ExploitPath>,
    fallback: (&str, Option<i32>, Option<i32>),
    commit: Option<&str>,
    m: &Masker,
) -> Vec<EvidenceRow> {
    let mut out = Vec::new();
    let mut pos: i16 = 0;
    if let Some(p) = path {
        for (i, s) in p.steps.iter().enumerate() {
            let role = if i == 0 {
                EvidenceRole::Source
            } else {
                EvidenceRole::Step
            };
            if let Some(r) = row(
                root,
                role,
                &s.file,
                s.line,
                s.line,
                Some(&s.note),
                commit,
                pos,
                m,
            ) {
                out.push(r);
                pos += 1;
            }
            if out.len() >= MAX_EXCERPTS - 1 {
                break;
            }
        }
        if let Some(s) = &p.sink
            && let Some(r) = row(
                root,
                EvidenceRole::Sink,
                &s.file,
                s.line,
                s.line,
                Some(&s.note),
                commit,
                pos,
                m,
            )
        {
            out.push(r);
        }
    }
    if out.is_empty()
        && let Some(r) = row(
            root,
            EvidenceRole::Sink,
            fallback.0,
            fallback.1,
            fallback.2,
            None,
            commit,
            0,
            m,
        )
    {
        out.push(r);
    }
    out
}

#[cfg(test)]
mod tests {
    /// A fake AWS-style key id, assembled so the source holds no key-shaped literal.
    const FAKE_KEY: &str = concat!("AKIA", "ABCDEFGHIJKLMNOP");
    use super::*;

    #[test]
    fn excerpt_is_cut_capped_and_masked() {
        let d = std::env::temp_dir().join(format!("css-wp5-ev-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let body: String = (1..=100)
            .map(|i| {
                if i == 50 {
                    format!("const key = '{FAKE_KEY}';\n")
                } else {
                    format!("line {i}\n")
                }
            })
            .collect();
        std::fs::write(d.join("a.ts"), body).unwrap();
        let mut m = Masker::new();
        m.add(FAKE_KEY);
        let (t, from, to) = excerpt(&d, "a.ts", Some(50), Some(50), &m).unwrap();
        assert_eq!((from, to), (48, 52));
        assert!(!t.contains("AKIA"));
        let (_, f2, t2) = excerpt(&d, "a.ts", Some(1), Some(100), &m).unwrap();
        assert_eq!((f2, t2), (1, 40));
        assert!(excerpt(&d, "../a.ts", Some(1), None, &m).is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A minified file (lines of tens of thousands of characters) gives an excerpt the
    /// database accepts (`char_length(excerpt) <= 20000`), with the secret still masked even
    /// when it sits beyond the cut.
    #[test]
    fn excerpts_of_minified_files_are_capped_by_characters() {
        let d = std::env::temp_dir().join(format!("css-ev-min-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let long = format!("{}{FAKE_KEY}{}", "é".repeat(399), "x".repeat(30_000));
        let body: String = (0..40).map(|_| format!("{long}\n")).collect();
        std::fs::write(d.join("app.min.js"), body).unwrap();
        let mut m = Masker::new();
        m.add(FAKE_KEY);
        let (t, from, to) = excerpt(&d, "app.min.js", Some(1), Some(40), &m).unwrap();
        assert_eq!((from, to), (1, 40));
        assert!(
            t.chars().count() <= MAX_EXCERPT_CHARS,
            "{}",
            t.chars().count()
        );
        assert!(
            !t.contains("AKIA"),
            "a cut must not reveal part of a secret"
        );
        let first = t.lines().next().unwrap();
        assert!(first.ends_with('…'));
        assert_eq!(first.chars().count(), MAX_LINE_CHARS + 1);
        // Short lines are untouched.
        assert_eq!(cap("a\nb"), "a\nb");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
