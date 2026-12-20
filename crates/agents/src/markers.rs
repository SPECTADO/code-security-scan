//! Injection markers as a signal (§ 5.4 item 6): text aimed at AI reviewers found by the
//! indexer. The Critic and the Hunters are warned about markers in the code they read
//! ([`crate::common::marker_warning`]); the planner raises the priority of units with markers
//! (WP5). This module turns markers outside test, fixture, vendored and generated code into
//! `configuration` claims that the worker records as `info` findings ("text aimed at AI
//! reviewers") without an LLM, so a human sees them.

use std::collections::BTreeMap;

use app_core::domain::MarkerKind;
use app_core::findings::fingerprint::unit_ref;
use app_core::repo::index::{CodeFileRow, CodeMarkerRow, CodeUnitRow};

use crate::{CandidateClaim, CodeLocation};

/// CWE of the claim: improper neutralisation of input used for LLM prompting.
pub const MARKER_CWE: &str = "CWE-1427";
/// Title of the claim (English; the Reporter may translate it).
pub const MARKER_TITLE: &str = "Text aimed at AI reviewers";

fn excluded(file: &CodeFileRow) -> bool {
    let p = file.path.to_ascii_lowercase();
    file.flags
        .iter()
        .any(|f| matches!(f.as_str(), "test" | "vendored" | "generated"))
        || p.split('/').any(|seg| {
            matches!(
                seg,
                "test" | "tests" | "__tests__" | "fixtures" | "fixture" | "testdata" | "spec"
            )
        })
}

/// One claim per file and marker rule (lines merged), ordered by path and line.
pub fn marker_claims(
    files: &[CodeFileRow],
    units: &[CodeUnitRow],
    markers: &[CodeMarkerRow],
) -> Vec<CandidateClaim> {
    let file_by_id: BTreeMap<i64, &CodeFileRow> = files.iter().map(|f| (f.id, f)).collect();
    let unit_by_id: BTreeMap<i64, &CodeUnitRow> = units.iter().map(|u| (u.id, u)).collect();
    let mut groups: BTreeMap<(String, String), (i32, i32, Option<String>)> = BTreeMap::new();
    for m in markers.iter().filter(|m| m.kind == MarkerKind::Injection) {
        let Some(f) = file_by_id.get(&m.file_id) else {
            continue;
        };
        if excluded(f) {
            continue;
        }
        let uref = m
            .unit_id
            .and_then(|u| unit_by_id.get(&u))
            .map(|u| unit_ref(&f.path, &u.qualified_name));
        let e = groups
            .entry((f.path.clone(), m.rule_id.clone()))
            .or_insert((m.line, m.line, uref.clone()));
        e.0 = e.0.min(m.line);
        e.1 = e.1.max(m.line);
    }
    let mut out: Vec<CandidateClaim> = groups
        .into_iter()
        .map(|((path, rule), (s, e, uref))| CandidateClaim {
            cwe: MARKER_CWE.into(),
            title: MARKER_TITLE.into(),
            location: CodeLocation {
                file_path: path,
                start_line: Some(s),
                end_line: Some(e),
                unit_ref: uref,
            },
            path: Vec::new(),
            claim: format!(
                "The repository contains text addressed to AI reviewers (indexer rule {rule}). \
                 It may try to steer automated security review."
            ),
            preconditions: Vec::new(),
            confidence: Some(100),
            analyser_hit_ids: Vec::new(),
        })
        .collect();
    out.sort_by(|a, b| {
        (&a.location.file_path, a.location.start_line)
            .cmp(&(&b.location.file_path, b.location.start_line))
    });
    out
}
