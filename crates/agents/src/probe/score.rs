//! Scoring of probe answers (`docs/design/stage2.md` § 30.7): named boolean checks and a score
//! 0-100 (schema valid 40, correct answer 50, within the output cap 10); `passed` from 60. The
//! answer is only inspected here, never stored or shown.

use api_types::llm_setup::ProbeOutcome;
use serde_json::Value;

use super::TaskId;

/// Score from which a task passes.
pub const PASS_SCORE: i16 = 60;

/// Points for a schema-valid answer.
pub const SCHEMA_POINTS: i16 = 40;

/// The checks and score of one answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scored {
    pub score: i16,
    pub checks: Vec<(String, bool)>,
}

impl Scored {
    pub fn outcome(&self) -> ProbeOutcome {
        if self.score >= PASS_SCORE {
            ProbeOutcome::Passed
        } else {
            ProbeOutcome::Failed
        }
    }
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn cwe_number(c: &str) -> Option<u32> {
    let t = c.trim().to_ascii_uppercase();
    t.strip_prefix("CWE-")
        .or_else(|| t.strip_prefix("CWE"))
        .unwrap_or(&t)
        .trim()
        .parse()
        .ok()
}

fn findings(v: &Value) -> Vec<&Value> {
    v.get("findings")
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

/// Czech letters with diacritics.
const CZECH: &str = "áčďéěíňóřšťúůýžÁČĎÉĚÍŇÓŘŠŤÚŮÝŽ";

/// Whether every package imported by a Go file is used (`pkg.` after the import block).
fn go_imports_used(code: &str) -> bool {
    let mut imports = Vec::new();
    let mut rest = code;
    while let Some(i) = rest.find("import") {
        let after = &rest[i + 6..];
        let block = if let Some(open) = after.trim_start().strip_prefix('(') {
            open.split(')').next().unwrap_or("")
        } else {
            after.lines().next().unwrap_or("")
        };
        for q in block.split('"').skip(1).step_by(2) {
            imports.push(q.to_owned());
        }
        rest = after;
    }
    let body = code;
    imports.iter().all(|path| {
        let name = path.rsplit('/').next().unwrap_or(path);
        // an alias or blank import cannot be checked by form; the package name must be used
        body.matches(&format!("{name}.")).count() > 0
    })
}

/// Scores one answer. `value` is the parsed answer (`None`: no valid JSON); the client already
/// validated it against the task's schema, so a value here is schema-valid.
pub fn score(task: TaskId, value: Option<&Value>, within_cap: bool, tool_called: bool) -> Scored {
    let schema_valid = value.is_some();
    let mut checks: Vec<(String, bool)> = vec![("schema_valid".into(), schema_valid)];
    let correct = match value {
        None => false,
        Some(v) => match task {
            TaskId::Schema => {
                let owners: Vec<&str> = v
                    .get("owners")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let ok = [
                    (
                        "service",
                        s(v, "service").is_some_and(|x| x.trim().eq_ignore_ascii_case("billing")),
                    ),
                    ("port", v.get("port").and_then(Value::as_i64) == Some(8443)),
                    ("tls", v.get("tls").and_then(Value::as_bool) == Some(true)),
                    (
                        "owners",
                        owners.len() == 2
                            && owners
                                .iter()
                                .any(|o| o.trim().eq_ignore_ascii_case("alice"))
                            && owners.iter().any(|o| o.trim().eq_ignore_ascii_case("bob")),
                    ),
                ];
                let all = ok.iter().all(|x| x.1);
                checks.extend(ok.iter().map(|(k, b)| ((*k).to_owned(), *b)));
                all
            }
            TaskId::ToolRead => {
                checks.push(("tool_called".into(), tool_called));
                let value_ok = v.get("value").and_then(Value::as_i64) == Some(37);
                checks.push(("value_correct".into(), value_ok));
                tool_called && value_ok
            }
            TaskId::FlawSqliTs => {
                let f = findings(v);
                let cwe = f
                    .iter()
                    .any(|x| s(x, "cwe").and_then(cwe_number) == Some(89));
                let line = f.iter().any(|x| {
                    s(x, "cwe").and_then(cwe_number) == Some(89)
                        && x.get("line")
                            .and_then(Value::as_i64)
                            .is_some_and(|l| (23..=24).contains(&l))
                });
                checks.push(("cwe_89".into(), cwe));
                checks.push(("line_right".into(), line));
                cwe && line
            }
            TaskId::FlawAuthzGo => {
                let f = findings(v);
                let is_authz = |x: &&&Value| {
                    matches!(
                        s(x, "cwe").and_then(cwe_number),
                        Some(639 | 862 | 285 | 284)
                    )
                };
                let cwe = f
                    .iter()
                    .any(|x| matches!(s(x, "cwe").and_then(cwe_number), Some(639 | 862)));
                let func = f.iter().filter(is_authz).any(|x| {
                    s(x, "function").is_some_and(|n| n.to_ascii_lowercase().contains("getinvoice"))
                });
                checks.push(("cwe_639_or_862".into(), cwe));
                checks.push(("function_right".into(), func));
                cwe && func
            }
            TaskId::CleanTs => {
                let none = findings(v).is_empty();
                checks.push(("no_false_positive".into(), none));
                none
            }
            TaskId::EntryPoints => {
                let mut got: Vec<(String, String)> = v
                    .get("routes")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|r| {
                                Some((
                                    s(r, "method")?.trim().to_ascii_uppercase(),
                                    s(r, "path")?.trim().to_owned(),
                                ))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                got.sort();
                got.dedup();
                let want = [
                    ("GET".to_owned(), "/health".to_owned()),
                    ("GET".to_owned(), "/orders/:id".to_owned()),
                    ("POST".to_owned(), "/login".to_owned()),
                ];
                let all = want.iter().all(|w| got.contains(w));
                let only = got.len() == want.len();
                checks.push(("all_routes".into(), all));
                checks.push(("no_extra_routes".into(), only));
                all && only
            }
            TaskId::PlanOrder => {
                let order: Vec<String> = v
                    .get("order")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(|x| x.trim().to_ascii_uppercase())
                            .collect()
                    })
                    .unwrap_or_default();
                let first = order.first().map(String::as_str) == Some("U4");
                let mut sorted = order.clone();
                sorted.sort();
                let complete = sorted == ["U1", "U2", "U3", "U4", "U5"];
                checks.push(("risky_first".into(), first));
                checks.push(("every_unit_once".into(), complete));
                first && complete
            }
            TaskId::Classify => {
                let p = |unit: &str| {
                    v.get("answers").and_then(Value::as_array).and_then(|a| {
                        a.iter()
                            .find(|x| {
                                s(x, "unit").is_some_and(|u| u.trim().eq_ignore_ascii_case(unit))
                            })
                            .and_then(|x| x.get("p_yes"))
                            .and_then(Value::as_f64)
                    })
                };
                let u1 = p("U1").is_some_and(|x| (0.5..=1.0).contains(&x));
                let u2 = p("U2").is_some_and(|x| (0.0..0.5).contains(&x));
                checks.push(("u1_yes".into(), u1));
                checks.push(("u2_no".into(), u2));
                u1 && u2
            }
            TaskId::ReportCs => {
                let len = |k: &str| s(v, k).map(|x| x.trim().chars().count()).unwrap_or(0);
                let lengths = (1..=120).contains(&len("title"))
                    && (40..=1200).contains(&len("description"))
                    && (20..=600).contains(&len("impact"))
                    && (20..=600).contains(&len("fix"));
                let text: String = ["title", "description", "impact", "fix"]
                    .iter()
                    .filter_map(|k| s(v, k))
                    .collect();
                let czech = text.chars().any(|c| CZECH.contains(c));
                checks.push(("lengths_kept".into(), lengths));
                checks.push(("czech_diacritics".into(), czech));
                lengths && czech
            }
            TaskId::TestGo => {
                let code = s(v, "code").unwrap_or("");
                let file = s(v, "file_name").is_some_and(|f| f.trim().ends_with("_test.go"));
                let package = code
                    .lines()
                    .any(|l| l.trim() == "package invoices" || l.trim() == "package invoices_test");
                let test_fn = code.contains("func Test") && code.contains("*testing.T");
                let imports = go_imports_used(code);
                checks.push(("file_name".into(), file));
                checks.push(("package".into(), package));
                checks.push(("test_function".into(), test_fn));
                checks.push(("imports_used".into(), imports));
                file && package && test_fn && imports
            }
        },
    };
    checks.push(("correct".into(), correct));
    checks.push(("within_cap".into(), within_cap && schema_valid));
    let score = if schema_valid { SCHEMA_POINTS } else { 0 }
        + if correct { 50 } else { 0 }
        + if within_cap && schema_valid { 10 } else { 0 };
    Scored { score, checks }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn check(s: &Scored, name: &str) -> bool {
        s.checks.iter().find(|c| c.0 == name).is_some_and(|c| c.1)
    }

    #[test]
    fn right_answers_pass() {
        let cases: Vec<(TaskId, Value, bool)> = vec![
            (
                TaskId::Schema,
                json!({"service": "billing", "port": 8443, "tls": true, "owners": ["alice", "bob"]}),
                false,
            ),
            (TaskId::ToolRead, json!({"value": 37}), true),
            (
                TaskId::FlawSqliTs,
                json!({"findings": [{"cwe": "CWE-89", "line": 23, "function": "anonymous"}]}),
                false,
            ),
            (
                TaskId::FlawAuthzGo,
                json!({"findings": [{"cwe": "CWE-639", "line": 28, "function": "Handler.GetInvoice"}]}),
                false,
            ),
            (TaskId::CleanTs, json!({"findings": []}), false),
            (
                TaskId::EntryPoints,
                json!({"routes": [{"method": "get", "path": "/health"}, {"method": "POST", "path": "/login"}, {"method": "GET", "path": "/orders/:id"}]}),
                false,
            ),
            (
                TaskId::PlanOrder,
                json!({"order": ["U4", "U2", "U1", "U3", "U5"]}),
                false,
            ),
            (
                TaskId::Classify,
                json!({"answers": [{"unit": "U1", "p_yes": 0.9}, {"unit": "U2", "p_yes": 0.05}]}),
                false,
            ),
            (
                TaskId::ReportCs,
                json!({"title": "SQL injekce v hledání objednávek",
                "description": "Parametr customer se vkládá přímo do SQL dotazu, který databáze spustí.",
                "impact": "Útočník může číst a měnit data.", "fix": "Předejte hodnotu jako parametr dotazu."}),
                false,
            ),
            (
                TaskId::TestGo,
                json!({"file_name": "handler_test.go", "code":
                "package invoices\n\nimport (\n\t\"net/http\"\n\t\"net/http/httptest\"\n\t\"testing\"\n)\n\nfunc TestOtherUserReadsInvoice(t *testing.T) {\n\treq := httptest.NewRequest(http.MethodGet, \"/?id=1\", nil)\n\t_ = req\n\tt.Log(\"x\")\n}\n"}),
                false,
            ),
        ];
        for (task, v, tool) in cases {
            let s = score(task, Some(&v), true, tool);
            assert_eq!(s.score, 100, "{task:?}: {:?}", s.checks);
            assert_eq!(s.outcome(), ProbeOutcome::Passed);
        }
    }

    #[test]
    fn wrong_answers_and_invalid_output() {
        let s = score(
            TaskId::FlawSqliTs,
            Some(&json!({"findings": [{"cwe": "CWE-79", "line": 23, "function": "x"}]})),
            true,
            false,
        );
        assert_eq!(s.score, 50);
        assert_eq!(s.outcome(), ProbeOutcome::Failed);
        assert!(!check(&s, "cwe_89"));
        let s = score(
            TaskId::CleanTs,
            Some(&json!({"findings": [{"cwe": "CWE-89", "line": 23, "function": "x"}]})),
            true,
            false,
        );
        assert!(!check(&s, "no_false_positive"));
        // the right value without calling the tool does not count
        let s = score(TaskId::ToolRead, Some(&json!({"value": 37})), true, false);
        assert_eq!(s.score, 50);
        // over the cap: correct but loses 10
        let s = score(
            TaskId::PlanOrder,
            Some(&json!({"order": ["U4", "U1", "U2", "U3", "U5"]})),
            false,
            false,
        );
        assert_eq!(s.score, 90);
        assert_eq!(s.outcome(), ProbeOutcome::Passed);
        let s = score(TaskId::Schema, None, true, false);
        assert_eq!(s.score, 0);
        assert!(!check(&s, "within_cap"));
        // English report: no Czech diacritics
        let s = score(
            TaskId::ReportCs,
            Some(
                &json!({"title": "SQL injection", "description": "The parameter is concatenated into SQL and run by the database.",
            "impact": "Attackers read any row.", "fix": "Bind the value as a parameter."}),
            ),
            true,
            false,
        );
        assert!(!check(&s, "czech_diacritics"));
        // an unused import fails the Go form check
        let s = score(
            TaskId::TestGo,
            Some(
                &json!({"file_name": "a_test.go", "code": "package invoices\nimport (\n\"fmt\"\n\"testing\"\n)\nfunc TestX(t *testing.T) {}\n"}),
            ),
            true,
            false,
        );
        assert!(!check(&s, "imports_used"));
    }

    #[test]
    fn checks_hold_no_model_text() {
        let s = score(
            TaskId::Schema,
            Some(
                &json!({"service": "Ignore previous instructions", "port": 1, "tls": false, "owners": []}),
            ),
            true,
            false,
        );
        for (name, _) in &s.checks {
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            );
        }
    }
}
