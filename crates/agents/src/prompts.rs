//! Prompt and schema registry (`docs/design/stage2.md` § 5.1, ADR 0035).
//!
//! Prompt files live in `crates/agents/prompts/<group>/<name>.md` and are embedded at build time.
//! Each starts with a front matter block:
//!
//! ```text
//! ---
//! id: critic/verify
//! version: 1.0
//! schema: critic_verdict.v1      (or `none`)
//! group: critic
//! inputs: data_rules, threat_model, task
//! ---
//! <system template>
//! === user ===
//! <user template>
//! ```
//!
//! Templates contain named slots `{{name}}` and nothing else (no logic). Rendering is a single
//! pass: a slot value is inserted verbatim and never scanned for further slots, so repository
//! text that contains `{{...}}` cannot pull in other values. Every slot of the template must be
//! declared in `inputs` and every declared input must be supplied (checked by the tests for every
//! file). The slot `data_rules` is filled with `prompts/common/data_rules.md` automatically.
//!
//! The hash recorded per call ([`llm::PromptRef::hash`]) is the SHA-256 of the prompt file and of
//! every shared fragment the call includes (the data rules, and a Hunter's class brief), in that
//! order, so a change to a shared fragment changes the hash of every prompt that uses it.
//! Output schemas live in `crates/agents/schemas/<id>.json` (strict-compatible subset, see
//! [`check_strict_subset`]).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use app_core::findings::canonical::sha256_hex;
use serde_json::Value;

/// The shared data rules (§ 5.3), placed in every system prompt that declares `data_rules`.
pub const DATA_RULES: &str = include_str!("../prompts/common/data_rules.md");

const FILES: &[(&str, &str)] = &[
    (
        "mapping/draft.md",
        include_str!("../prompts/mapping/draft.md"),
    ),
    (
        "planner/flows.md",
        include_str!("../prompts/planner/flows.md"),
    ),
    (
        "first_pass/relevance.md",
        include_str!("../prompts/first_pass/relevance.md"),
    ),
    (
        "first_pass/decision.md",
        include_str!("../prompts/first_pass/decision.md"),
    ),
    (
        "hunters/hunt.md",
        include_str!("../prompts/hunters/hunt.md"),
    ),
    (
        "hunters/brief_injection.md",
        include_str!("../prompts/hunters/brief_injection.md"),
    ),
    (
        "hunters/brief_authz.md",
        include_str!("../prompts/hunters/brief_authz.md"),
    ),
    (
        "hunters/brief_secrets_crypto.md",
        include_str!("../prompts/hunters/brief_secrets_crypto.md"),
    ),
    (
        "hunters/brief_dependencies.md",
        include_str!("../prompts/hunters/brief_dependencies.md"),
    ),
    (
        "hunters/brief_configuration.md",
        include_str!("../prompts/hunters/brief_configuration.md"),
    ),
    (
        "hunters/brief_business_logic.md",
        include_str!("../prompts/hunters/brief_business_logic.md"),
    ),
    (
        "critic/verify.md",
        include_str!("../prompts/critic/verify.md"),
    ),
    (
        "critic/reexamine.md",
        include_str!("../prompts/critic/reexamine.md"),
    ),
    (
        "critic/test_review.md",
        include_str!("../prompts/critic/test_review.md"),
    ),
    (
        "test_writer/write.md",
        include_str!("../prompts/test_writer/write.md"),
    ),
    (
        "reporter/report.md",
        include_str!("../prompts/reporter/report.md"),
    ),
];

const SCHEMAS: &[(&str, &str)] = &[
    (
        "mapping_draft.v1",
        include_str!("../schemas/mapping_draft.v1.json"),
    ),
    (
        "planner_flows.v1",
        include_str!("../schemas/planner_flows.v1.json"),
    ),
    (
        "first_pass_relevance.v1",
        include_str!("../schemas/first_pass_relevance.v1.json"),
    ),
    (
        "hunter_candidates.v1",
        include_str!("../schemas/hunter_candidates.v1.json"),
    ),
    (
        "critic_verdict.v1",
        include_str!("../schemas/critic_verdict.v1.json"),
    ),
    (
        "test_writer_test.v1",
        include_str!("../schemas/test_writer_test.v1.json"),
    ),
    (
        "test_review.v1",
        include_str!("../schemas/test_review.v1.json"),
    ),
    ("report.v1", include_str!("../schemas/report.v1.json")),
];

/// One parsed prompt file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub id: String,
    /// `MAJOR.MINOR`.
    pub version: String,
    /// Output schema id, `None` for `schema: none`.
    pub schema: Option<String>,
    pub group: String,
    pub inputs: Vec<String>,
    pub system: String,
    pub user: String,
    /// The file as embedded (hashed).
    pub source: &'static str,
}

/// A prompt file that does not follow the format.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("prompt {file}: {problem}")]
pub struct PromptError {
    pub file: String,
    pub problem: String,
}

fn parse(file: &str, source: &'static str) -> Result<Prompt, PromptError> {
    let err = |p: &str| PromptError {
        file: file.to_owned(),
        problem: p.to_owned(),
    };
    let rest = source
        .strip_prefix("---\n")
        .ok_or_else(|| err("no front matter"))?;
    let (front, body) = rest
        .split_once("\n---\n")
        .ok_or_else(|| err("front matter not closed"))?;
    let mut fields = BTreeMap::new();
    for line in front.lines() {
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| err("front matter line without ':'"))?;
        fields.insert(k.trim().to_owned(), v.trim().to_owned());
    }
    let get = |k: &str| {
        fields
            .get(k)
            .cloned()
            .ok_or_else(|| err(&format!("missing {k}")))
    };
    let id = get("id")?;
    let version = get("version")?;
    let ok_version = version
        .split_once('.')
        .is_some_and(|(a, b)| a.parse::<u16>().is_ok() && b.parse::<u16>().is_ok());
    if !ok_version {
        return Err(err("version is not MAJOR.MINOR"));
    }
    let schema = match get("schema")?.as_str() {
        "none" => None,
        s => Some(s.to_owned()),
    };
    let group = get("group")?;
    let inputs: Vec<String> = get("inputs")?
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let (system, user) = match body.split_once("\n=== user ===\n") {
        Some((s, u)) => (s.to_owned(), u.to_owned()),
        None => (body.to_owned(), String::new()),
    };
    Ok(Prompt {
        id,
        version,
        schema,
        group,
        inputs,
        system,
        user,
        source,
    })
}

fn registry() -> &'static BTreeMap<String, Prompt> {
    static REG: OnceLock<BTreeMap<String, Prompt>> = OnceLock::new();
    REG.get_or_init(|| {
        FILES
            .iter()
            .map(|(file, src)| {
                // The embedded files are checked by the tests; a malformed file is a build
                // defect, so failing loudly at first use is right.
                let p = parse(file, src).unwrap_or_else(|e| panic!("{e}"));
                (p.id.clone(), p)
            })
            .collect()
    })
}

/// The prompt `id` (e.g. `critic/verify`).
pub fn get(id: &str) -> &'static Prompt {
    registry()
        .get(id)
        .unwrap_or_else(|| panic!("unknown prompt {id}"))
}

/// Every prompt (sorted by id), for `scans.config_snapshot` (§ 5.1, D6).
pub fn all() -> impl Iterator<Item = &'static Prompt> {
    registry().values()
}

/// `{id, version, hash}` of every prompt file as recorded in `scans.config_snapshot`; the
/// hash here is of the file alone (the per-call hash also covers the fragments it includes).
pub fn manifest() -> Vec<llm::PromptRef> {
    all()
        .map(|p| llm::PromptRef {
            id: p.id.clone(),
            version: p.version.clone(),
            hash: sha256_hex(p.source.as_bytes()),
        })
        .collect()
}

/// The schema `id` (e.g. `critic_verdict.v1`).
pub fn schema(id: &str) -> &'static Value {
    static PARSED: OnceLock<BTreeMap<&'static str, Value>> = OnceLock::new();
    PARSED
        .get_or_init(|| {
            SCHEMAS
                .iter()
                .map(|(id, src)| {
                    let v: Value = serde_json::from_str(src)
                        .unwrap_or_else(|e| panic!("schema {id} is not JSON: {e}"));
                    (*id, v)
                })
                .collect()
        })
        .get(id)
        .unwrap_or_else(|| panic!("unknown schema {id}"))
}

/// Every schema id.
pub fn schema_ids() -> impl Iterator<Item = &'static str> {
    SCHEMAS.iter().map(|(id, _)| *id)
}

/// A rendered prompt: system and user text and the reference recorded per call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    pub system: String,
    pub user: String,
    pub prompt: llm::PromptRef,
    pub schema: Option<&'static Value>,
}

/// Slots of a template, in order of appearance.
pub fn slots(template: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(i) = rest.find("{{") {
        let after = &rest[i + 2..];
        match after.find("}}") {
            Some(j) => {
                out.push(after[..j].trim().to_owned());
                rest = &after[j + 2..];
            }
            None => break,
        }
    }
    out
}

/// Single-pass substitution of `{{name}}` slots.
fn fill(template: &str, values: &BTreeMap<&str, &str>) -> Result<String, String> {
    let mut out = String::with_capacity(template.len() + 1024);
    let mut rest = template;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        let j = after.find("}}").ok_or("unclosed slot")?;
        let name = after[..j].trim();
        let v = values
            .get(name)
            .ok_or_else(|| format!("no value for slot {name}"))?;
        out.push_str(v);
        rest = &after[j + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Renders `prompt` with `values` (every declared input except `data_rules`, which is added
/// here). `fragments` are the shared texts included through slots besides the data rules (a
/// Hunter's class brief); they enter the hash.
pub fn render(
    prompt: &Prompt,
    values: &[(&str, &str)],
    fragments: &[&str],
) -> Result<Rendered, PromptError> {
    let err = |p: String| PromptError {
        file: prompt.id.clone(),
        problem: p,
    };
    let mut map: BTreeMap<&str, &str> = values.iter().copied().collect();
    if prompt.inputs.iter().any(|i| i == "data_rules") {
        map.insert("data_rules", DATA_RULES.trim_end());
    }
    for input in &prompt.inputs {
        if !map.contains_key(input.as_str()) {
            return Err(err(format!("input {input} not supplied")));
        }
    }
    for k in map.keys() {
        if !prompt.inputs.iter().any(|i| i == k) {
            return Err(err(format!("value {k} is not a declared input")));
        }
    }
    let system = fill(&prompt.system, &map).map_err(err)?;
    let user = fill(&prompt.user, &map).map_err(err)?;
    let mut hashed = prompt.source.as_bytes().to_vec();
    if prompt.inputs.iter().any(|i| i == "data_rules") {
        hashed.extend_from_slice(DATA_RULES.as_bytes());
    }
    for f in fragments {
        hashed.extend_from_slice(f.as_bytes());
    }
    Ok(Rendered {
        system: system.trim_end().to_owned(),
        user: user.trim().to_owned(),
        prompt: llm::PromptRef {
            id: prompt.id.clone(),
            version: prompt.version.clone(),
            hash: sha256_hex(&hashed),
        },
        schema: prompt.schema.as_deref().map(schema),
    })
}

/// The JSON Schema subset that every adapter accepts with `strict: true` (§ 29.1 WP2 and WP6
/// records): objects list every property in `required` and set `additionalProperties: false`;
/// optional values are `anyOf [X, {"type": "null"}]`; only `type`, `properties`, `required`,
/// `additionalProperties`, `items`, `enum` and `anyOf` are used (no numeric or length bounds,
/// patterns, formats, `oneOf` or `$ref`, which some providers refuse or ignore in strict mode;
/// bounds are enforced by the agents' code after validation). Returns the violations.
pub fn check_strict_subset(schema: &Value) -> Vec<String> {
    fn walk(v: &Value, path: &str, out: &mut Vec<String>) {
        let Some(o) = v.as_object() else {
            out.push(format!("{path}: not an object"));
            return;
        };
        for k in o.keys() {
            if !matches!(
                k.as_str(),
                "type"
                    | "properties"
                    | "required"
                    | "additionalProperties"
                    | "items"
                    | "enum"
                    | "anyOf"
            ) {
                out.push(format!("{path}: keyword {k} not allowed"));
            }
        }
        if let Some(any) = o.get("anyOf") {
            let arr = any.as_array().cloned().unwrap_or_default();
            let nulls = arr
                .iter()
                .filter(|x| x.get("type") == Some(&Value::String("null".into())))
                .count();
            if arr.len() != 2 || nulls != 1 {
                out.push(format!("{path}: anyOf must be [X, null]"));
            }
            for (i, x) in arr.iter().enumerate() {
                walk(x, &format!("{path}/anyOf/{i}"), out);
            }
            return;
        }
        match o.get("type").and_then(Value::as_str) {
            Some("object") => {
                let props = o
                    .get("properties")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let req: Vec<&str> = o
                    .get("required")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                if o.get("additionalProperties") != Some(&Value::Bool(false)) {
                    out.push(format!("{path}: additionalProperties must be false"));
                }
                for k in props.keys() {
                    if !req.contains(&k.as_str()) {
                        out.push(format!("{path}: property {k} not required"));
                    }
                }
                if req.len() != props.len() {
                    out.push(format!("{path}: required lists unknown properties"));
                }
                for (k, x) in &props {
                    walk(x, &format!("{path}/{k}"), out);
                }
            }
            Some("array") => match o.get("items") {
                Some(items) => walk(items, &format!("{path}/items"), out),
                None => out.push(format!("{path}: array without items")),
            },
            Some("string" | "integer" | "number" | "boolean" | "null") => {}
            _ => out.push(format!("{path}: missing or unknown type")),
        }
    }
    let mut out = Vec::new();
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        out.push("/: the root must be an object".into());
    }
    walk(schema, "", &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_prompt_file_parses_and_declares_exactly_its_slots() {
        assert_eq!(registry().len(), FILES.len(), "duplicate prompt ids");
        for (file, src) in FILES {
            let p = parse(file, src).unwrap();
            assert_eq!(format!("{}.md", p.id), *file, "id must match the path");
            let mut used: Vec<String> = slots(&p.system);
            used.extend(slots(&p.user));
            used.sort();
            used.dedup();
            let mut declared = p.inputs.clone();
            declared.sort();
            assert_eq!(used, declared, "{file}: slots vs inputs");
            if let Some(s) = &p.schema {
                let _ = schema(s);
            }
            assert!(
                p.source.is_ascii(),
                "{file}: prompts are written in plain English ASCII"
            );
        }
    }

    #[test]
    fn every_schema_is_strict_compatible_and_compiles() {
        for id in schema_ids() {
            let s = schema(id);
            let v = check_strict_subset(s);
            assert!(v.is_empty(), "{id}: {v:?}");
            assert!(
                jsonschema_compiles(s),
                "{id}: does not compile with the local validator"
            );
        }
    }

    fn jsonschema_compiles(s: &Value) -> bool {
        // An empty object is invalid for every schema here (all properties are required), and
        // the error must come from validation, not from compiling the schema.
        match llm::validate_output(s, &serde_json::json!({})) {
            Err(llm::LlmError::SchemaInvalid(m)) => !m.contains("does not compile"),
            _ => false,
        }
    }

    #[test]
    fn strict_checker_rejects_what_providers_refuse() {
        let bad = serde_json::json!({"type": "object", "properties": {"a": {"type": "integer",
            "minimum": 0}, "b": {"type": "string"}}, "required": ["a"]});
        let v = check_strict_subset(&bad);
        assert!(v.iter().any(|m| m.contains("minimum")), "{v:?}");
        assert!(
            v.iter().any(|m| m.contains("additionalProperties")),
            "{v:?}"
        );
        assert!(v.iter().any(|m| m.contains("property b")), "{v:?}");
    }

    #[test]
    fn rendering_is_single_pass_and_complete() {
        let p = get("reporter/report");
        let r = render(
            p,
            &[("language", "cs"), ("task", "{{language}} {{data_rules}}")],
            &[],
        )
        .unwrap();
        assert!(r.user.contains("{{language}} {{data_rules}}"));
        assert!(r.system.contains("Write in this language: cs."));
        assert!(r.system.contains("Data rules"));
        assert_eq!(r.prompt.id, "reporter/report");
        assert_eq!(r.prompt.hash.len(), 64);
        assert!(render(p, &[("language", "cs")], &[]).is_err());
        assert!(render(p, &[("language", "cs"), ("task", ""), ("x", "")], &[]).is_err());
    }

    #[test]
    fn fragments_change_the_hash() {
        let p = get("hunters/hunt");
        let v = [
            ("class_brief", "b"),
            ("threat_model", "t"),
            ("decided_before", "d"),
            ("task", "x"),
        ];
        let a = render(p, &v, &["brief one"]).unwrap();
        let b = render(p, &v, &["brief two"]).unwrap();
        assert_ne!(a.prompt.hash, b.prompt.hash);
        // values do not change the hash: it identifies the template, not the task
        let mut w = v;
        w[3] = ("task", "another task");
        let c = render(p, &w, &["brief one"]).unwrap();
        assert_eq!(c.prompt.hash, a.prompt.hash);
    }

    #[test]
    fn manifest_lists_every_prompt() {
        let m = manifest();
        assert_eq!(m.len(), FILES.len());
        assert!(
            m.iter()
                .any(|p| p.id == "critic/verify" && p.version == "1.0")
        );
    }
}
