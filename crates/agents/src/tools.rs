//! The read-only agent tools of § 5.4 item 1: `read_file`, `search_code`, `list_units`,
//! `get_unit`, `get_callers`, `get_callees`, `get_entry_points`, `get_analyser_hits`,
//! `get_threat_model`. None writes, fetches, runs anything or changes configuration.
//!
//! Every result is masked ([`crate::mask`]), cut ([`crate::fence::cut`]) and fenced; an error
//! is returned to the model as an `is_error` tool result naming no host path. Input schemas are
//! strict-compatible (every property required, optional values nullable).
//!
//! The final answer of an agent is its JSON text, validated against the output schema by the
//! LLM layer; there is no separate `finish` tool (§ 29.1 WP6 record).

use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::fence::{fence, fence_cut, field};
use crate::mask::Masker;
use crate::snapshot;
use crate::store::{UnitAt, View};

/// Most lines one `read_file` call returns.
pub const READ_MAX_LINES: usize = 400;
/// Byte cap of one tool result before fencing.
pub const RESULT_MAX_BYTES: usize = 24 * 1024;
/// Most `search_code` matches.
pub const SEARCH_MAX_RESULTS: usize = 50;
/// Most entries of a listing tool.
pub const LIST_MAX: usize = 200;
/// Most tool calls executed per model turn; further calls get an error result.
pub const MAX_CALLS_PER_TURN: usize = 8;

fn nullable(t: &str) -> Value {
    json!({"anyOf": [{"type": t}, {"type": "null"}]})
}

fn object(props: Value) -> Value {
    let required: Vec<String> = props
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    json!({"type": "object", "properties": props, "required": required,
           "additionalProperties": false})
}

/// The tool definitions offered to agentic tasks.
pub fn definitions() -> Vec<llm::ToolDefinition> {
    let t = |name: &str, description: &str, input_schema: Value| llm::ToolDefinition {
        name: name.into(),
        description: description.into(),
        input_schema,
    };
    vec![
        t(
            "read_file",
            "Read lines of a file of the repository snapshot (path relative to the repository \
             root; at most 400 lines per call; null bounds mean the start or end of the file).",
            object(
                json!({"path": {"type": "string"}, "start_line": nullable("integer"),
                          "end_line": nullable("integer")}),
            ),
        ),
        t(
            "search_code",
            "Search the snapshot for a literal, case-sensitive text on one line; optionally only \
             below a directory. Returns at most 50 matching lines.",
            object(json!({"query": {"type": "string"}, "path_prefix": nullable("string")})),
        ),
        t(
            "list_units",
            "List the code units (functions, methods, classes, handlers) of one file with their \
             unit references and line ranges.",
            object(json!({"path": {"type": "string"}})),
        ),
        t(
            "get_unit",
            "Read the code of one unit by its unit reference (path#qualified_name).",
            object(json!({"unit_ref": {"type": "string"}})),
        ),
        t(
            "get_callers",
            "List the units that call a unit (from the call graph; may be incomplete).",
            object(json!({"unit_ref": {"type": "string"}})),
        ),
        t(
            "get_callees",
            "List the units a unit calls (from the call graph; may be incomplete).",
            object(json!({"unit_ref": {"type": "string"}})),
        ),
        t(
            "get_entry_points",
            "List entry points (routes, handlers, CLI commands, exported API) found by the \
             indexer, optionally only below a directory.",
            object(json!({"path_prefix": nullable("string")})),
        ),
        t(
            "get_analyser_hits",
            "Read analyser hits (semgrep, gitleaks with secrets redacted, trivy) of this scan by id.",
            object(json!({"ids": {"type": "array", "items": {"type": "integer"}}})),
        ),
        t(
            "get_threat_model",
            "Read the threat model this scan uses.",
            object(json!({})),
        ),
    ]
}

/// State of the tools of one task.
pub struct ToolBox<'a> {
    pub root: PathBuf,
    pub view: View<'a>,
    pub masker: &'a Masker,
    pub scan_id: Uuid,
    /// The fenced threat model text of the task (already filtered, § 5.4 item 7).
    pub threat_model: String,
    /// Tool calls executed so far (for the task result).
    pub calls: u32,
}

#[derive(Deserialize)]
struct ReadFile {
    path: String,
    start_line: Option<i64>,
    end_line: Option<i64>,
}

#[derive(Deserialize)]
struct Search {
    query: String,
    path_prefix: Option<String>,
}

#[derive(Deserialize)]
struct PathArg {
    path: String,
}

#[derive(Deserialize)]
struct UnitArg {
    unit_ref: String,
}

#[derive(Deserialize)]
struct PrefixArg {
    path_prefix: Option<String>,
}

#[derive(Deserialize)]
struct IdsArg {
    ids: Vec<i64>,
}

fn parse<T: for<'de> Deserialize<'de>>(input: &Value) -> Result<T, String> {
    serde_json::from_value(input.clone())
        .map_err(|_| "invalid input for this tool (see its input schema)".to_owned())
}

fn line_bound(v: Option<i64>) -> Option<usize> {
    v.and_then(|n| usize::try_from(n).ok()).filter(|n| *n > 0)
}

impl<'a> ToolBox<'a> {
    /// Runs one tool call; `Ok` is the fenced result, `Err` an error message for the model.
    pub async fn call(&mut self, name: &str, input: &Value) -> Result<String, String> {
        self.calls += 1;
        match name {
            "read_file" => {
                let a: ReadFile = parse(input)?;
                self.read_file(&a.path, line_bound(a.start_line), line_bound(a.end_line))
            }
            "search_code" => {
                let a: Search = parse(input)?;
                self.search(&a.query, a.path_prefix.as_deref())
            }
            "list_units" => {
                let a: PathArg = parse(input)?;
                self.list_units(&a.path).await
            }
            "get_unit" => {
                let a: UnitArg = parse(input)?;
                let u = self.unit(&a.unit_ref).await?;
                Ok(self.unit_code(&u, RESULT_MAX_BYTES))
            }
            "get_callers" | "get_callees" => {
                let a: UnitArg = parse(input)?;
                let u = self.unit(&a.unit_ref).await?;
                let incoming = name == "get_callers";
                let list = self
                    .view
                    .neighbours(&u, incoming)
                    .await
                    .map_err(|_| "the index is not available".to_owned())?;
                let lines: Vec<String> = list
                    .iter()
                    .take(LIST_MAX)
                    .map(|n| format!("{} (lines {})", n.unit_ref(), lines_of(&n.unit)))
                    .collect();
                let body = if lines.is_empty() {
                    "none found".to_owned()
                } else {
                    lines.join("\n")
                };
                Ok(fence_cut(
                    if incoming { "callers" } else { "callees" },
                    &[("unit", u.unit_ref())],
                    &self.masker.apply(&body),
                    RESULT_MAX_BYTES,
                ))
            }
            "get_entry_points" => {
                let a: PrefixArg = parse(input)?;
                self.entry_points(a.path_prefix.as_deref()).await
            }
            "get_analyser_hits" => {
                let a: IdsArg = parse(input)?;
                self.hits(&a.ids).await
            }
            "get_threat_model" => Ok(self.threat_model.clone()),
            _ => Err("unknown tool".into()),
        }
    }

    fn read_file(
        &self,
        path: &str,
        start: Option<usize>,
        end: Option<usize>,
    ) -> Result<String, String> {
        let norm = snapshot::normalise(path).map_err(|e| e.to_string())?;
        let start = start.unwrap_or(1);
        let end = end
            .unwrap_or(start + READ_MAX_LINES - 1)
            .min(start + READ_MAX_LINES - 1);
        let (lines, total) = snapshot::read_lines(&self.root, &norm, Some(start), Some(end))
            .map_err(|e| e.to_string())?;
        let (first, last) = match (lines.first(), lines.last()) {
            (Some(f), Some(l)) => (f.0, l.0),
            _ => return Err(format!("the file has {total} lines")),
        };
        let text = self.masker.apply(&snapshot::numbered(&lines));
        Ok(fence_cut(
            "source",
            &[
                ("path", norm),
                ("lines", format!("{first}-{last}")),
                ("total_lines", total.to_string()),
            ],
            &text,
            RESULT_MAX_BYTES,
        ))
    }

    fn search(&self, query: &str, prefix: Option<&str>) -> Result<String, String> {
        let (matches, truncated) = snapshot::search(&self.root, query, prefix, SEARCH_MAX_RESULTS)
            .map_err(|e| e.to_string())?;
        let mut body = String::new();
        for m in &matches {
            body.push_str(&format!("{}:{}: {}\n", m.path, m.line, field(&m.text, 300)));
        }
        if matches.is_empty() {
            body.push_str("no matches\n");
        }
        if truncated {
            body.push_str("[css: more matches not shown; narrow the search]\n");
        }
        Ok(fence_cut(
            "search_results",
            &[("query", query.to_owned())],
            &self.masker.apply(&body),
            RESULT_MAX_BYTES,
        ))
    }

    async fn list_units(&mut self, path: &str) -> Result<String, String> {
        let norm = snapshot::normalise(path).map_err(|e| e.to_string())?;
        let file = self
            .view
            .file(&norm)
            .await
            .map_err(|_| "the index is not available".to_owned())?
            .ok_or("the file is not in the index")?;
        let units = self
            .view
            .units(file.id)
            .await
            .map_err(|_| "the index is not available".to_owned())?;
        let body: Vec<String> = units
            .iter()
            .take(LIST_MAX)
            .map(|u| {
                format!(
                    "{}#{} ({}, lines {}{})",
                    file.path,
                    u.qualified_name,
                    serde_json::to_value(u.kind)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    lines_of(u),
                    u.entry_distance
                        .map(|d| format!(", {d} calls from an entry point"))
                        .unwrap_or_default()
                )
            })
            .collect();
        Ok(fence_cut(
            "units",
            &[("path", norm)],
            &self.masker.apply(&body.join("\n")),
            RESULT_MAX_BYTES,
        ))
    }

    /// The unit named by a reference, or an error message.
    pub async fn unit(&mut self, r: &str) -> Result<UnitAt, String> {
        self.view
            .unit_by_ref(r.trim())
            .await
            .map_err(|_| "the index is not available".to_owned())?
            .ok_or_else(|| "no such unit reference".to_owned())
    }

    /// The fenced code of a unit, cut to `max_bytes`.
    pub fn unit_code(&self, u: &UnitAt, max_bytes: usize) -> String {
        let (s, e) = (
            u.unit.start_line.and_then(|v| usize::try_from(v).ok()),
            u.unit.end_line.and_then(|v| usize::try_from(v).ok()),
        );
        match snapshot::read_lines(&self.root, &u.file.path, s, e) {
            Ok((lines, _)) if !lines.is_empty() => {
                let first = lines.first().map(|l| l.0).unwrap_or(1);
                let last = lines.last().map(|l| l.0).unwrap_or(first);
                fence_cut(
                    "source",
                    &[
                        ("path", u.file.path.clone()),
                        ("unit", u.unit_ref()),
                        ("lines", format!("{first}-{last}")),
                    ],
                    &self.masker.apply(&snapshot::numbered(&lines)),
                    max_bytes,
                )
            }
            Ok(_) => fence("source", &[("unit", u.unit_ref())], "[css: empty unit]"),
            Err(e) => fence(
                "source",
                &[("unit", u.unit_ref())],
                &format!("[css: the code cannot be read: {e}]"),
            ),
        }
    }

    async fn entry_points(&mut self, prefix: Option<&str>) -> Result<String, String> {
        let prefix = match prefix {
            Some(p) if !p.trim().is_empty() && p.trim() != "." => {
                Some(snapshot::normalise(p).map_err(|e| e.to_string())?)
            }
            _ => None,
        };
        let store = self.view.store();
        let eps = store
            .entry_points(self.view.snapshot_id())
            .await
            .map_err(|_| "the index is not available".to_owned())?;
        let mut lines = Vec::new();
        for ep in eps {
            let Ok(Some(u)) = self.view.unit_by_unit_id(ep.unit_id).await else {
                continue;
            };
            if let Some(p) = &prefix
                && !(u.file.path == *p || u.file.path.starts_with(&format!("{p}/")))
            {
                continue;
            }
            lines.push(format!(
                "{} {} {} ({})",
                u.unit_ref(),
                ep.http_method.as_deref().unwrap_or("-"),
                ep.route.as_deref().unwrap_or("-"),
                ep.framework.as_deref().unwrap_or(&ep.rule_id)
            ));
        }
        lines.sort();
        let truncated = lines.len() > LIST_MAX;
        lines.truncate(LIST_MAX);
        if truncated {
            lines.push("[css: more entry points not shown; give a path_prefix]".into());
        }
        if lines.is_empty() {
            lines.push("none found".into());
        }
        Ok(fence_cut(
            "entry_points",
            &[],
            &self.masker.apply(&lines.join("\n")),
            RESULT_MAX_BYTES,
        ))
    }

    async fn hits(&mut self, ids: &[i64]) -> Result<String, String> {
        let mut ids: Vec<i64> = ids.iter().copied().take(100).collect();
        ids.sort_unstable();
        ids.dedup();
        let hits = self
            .view
            .store()
            .analyser_hits(self.scan_id, &ids)
            .await
            .map_err(|_| "analyser hits are not available".to_owned())?;
        Ok(render_hits(&hits, self.masker))
    }
}

/// `start-end` of a unit.
pub fn lines_of(u: &app_core::repo::index::CodeUnitRow) -> String {
    match (u.start_line, u.end_line) {
        (Some(s), Some(e)) => format!("{s}-{e}"),
        _ => "?".into(),
    }
}

/// Analyser hits as a fenced block (messages are untrusted text, § 5.4 item 9).
pub fn render_hits(hits: &[app_core::repo::analysers::AnalyserHitRow], masker: &Masker) -> String {
    if hits.is_empty() {
        return fence("analyser_hits", &[], "none");
    }
    let mut body = String::new();
    for h in hits {
        let lines = match (h.hit.start_line, h.hit.end_line) {
            (Some(s), Some(e)) => format!("{s}-{e}"),
            (Some(s), None) => s.to_string(),
            _ => "-".into(),
        };
        body.push_str(&format!(
            "hit {}: {} {} at {}:{} cwe={} severity={}{}\n  {}\n",
            h.id,
            h.hit.tool,
            field(&h.hit.rule_id, 120),
            field(&h.hit.file_path, 300),
            lines,
            h.hit.cwe.join(","),
            field(h.hit.tool_severity.as_deref().unwrap_or("-"), 20),
            h.hit
                .package
                .as_deref()
                .map(|p| format!(
                    " package={}@{} advisory={}",
                    field(p, 100),
                    field(h.hit.package_version.as_deref().unwrap_or("?"), 40),
                    field(h.hit.advisory_id.as_deref().unwrap_or("-"), 40)
                ))
                .unwrap_or_default(),
            field(&h.hit.message, 2000),
        ));
    }
    fence_cut("analyser_hits", &[], &masker.apply(&body), RESULT_MAX_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_schemas_are_strict_compatible() {
        for t in definitions() {
            let v = crate::prompts::check_strict_subset(&t.input_schema);
            assert!(v.is_empty(), "{}: {v:?}", t.name);
        }
        let names: Vec<String> = definitions().into_iter().map(|t| t.name).collect();
        for forbidden in ["write", "exec", "run", "fetch", "http", "shell"] {
            assert!(
                !names.iter().any(|n| n.contains(forbidden)),
                "no tool may act: {names:?}"
            );
        }
    }
}
