//! Language rules as data (`rules/<lang>/*.toml`, docs/design/stage2.md § 8.1). The tables are
//! compiled into the binary (the sandbox has no rule files) and parsed once.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub(crate) struct Classification {
    pub vendored_dirs: Vec<String>,
    pub generated_suffixes: Vec<String>,
    pub generated_prefixes: Vec<String>,
    pub generated_markers: Vec<Vec<String>>,
    pub test_suffixes: Vec<String>,
    pub test_prefixes: Vec<String>,
    pub test_dirs: Vec<String>,
    pub config_names: Vec<String>,
    pub config_prefixes: Vec<String>,
    pub config_suffixes: Vec<String>,
    pub config_dirs: Vec<String>,
    pub kubernetes_markers: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PhraseRule {
    pub id: String,
    pub phrases: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct InjectionRules {
    pub rule: Vec<PhraseRule>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ControlCategory {
    pub name: String,
    pub patterns: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Controls {
    pub category: Vec<ControlCategory>,
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(default)]
pub(crate) struct SinkRule {
    pub id: String,
    pub kind: String,
    pub modules: Vec<String>,
    pub packages: Vec<String>,
    pub names: Vec<String>,
    pub call_module: bool,
    pub globals: Vec<String>,
    pub methods: Vec<String>,
    pub receivers: Vec<String>,
    pub new: Vec<String>,
    pub arg: Option<String>,
    pub arg_index: Option<usize>,
    pub jsx_attributes: Vec<String>,
    pub assign_props: Vec<String>,
    pub requires_import: Vec<String>,
    pub composite: Option<String>,
    pub fields: Vec<String>,
    pub callees: Vec<String>,
    pub languages: Vec<String>,
    pub patterns: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Sinks {
    pub sink: Vec<SinkRule>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct RuleId {
    pub id: String,
    pub kind: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RouteFramework {
    pub name: String,
    pub packages: Vec<String>,
    pub rule: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct NestRules {
    pub http: BTreeMap<String, String>,
    pub message: Vec<String>,
    pub graphql: Vec<String>,
    pub schedule: Vec<String>,
    pub guards: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct NextRules {
    pub route_methods: Vec<String>,
    pub route_files: Vec<String>,
    pub middleware_files: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct TsMisc {
    pub graphql_servers: Vec<String>,
    pub trpc_methods: Vec<String>,
    pub lambda_handler_names: Vec<String>,
    pub http_server_modules: Vec<String>,
    pub queue_modules: Vec<String>,
    pub cron_modules: Vec<String>,
    pub cli_modules: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct TsEntries {
    pub http_verbs: Vec<String>,
    pub route_framework: Vec<RouteFramework>,
    pub nest: NestRules,
    pub next: NextRules,
    pub misc: TsMisc,
    pub rule: Vec<RuleId>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GoFramework {
    pub name: String,
    pub packages: Vec<String>,
    pub handler: String,
    pub rule: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GoMisc {
    pub lambda_packages: Vec<String>,
    pub cobra_packages: Vec<String>,
    pub cobra_fields: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct GoEntries {
    pub upper_verbs: Vec<String>,
    pub camel_verbs: Vec<String>,
    pub group_methods: Vec<String>,
    pub framework: Vec<GoFramework>,
    pub misc: GoMisc,
    pub rule: Vec<RuleId>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct RustEntries {
    pub route_attributes: Vec<String>,
    pub axum_methods: Vec<String>,
    pub rule: Vec<RuleId>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct KotlinEntries {
    pub spring_mappings: BTreeMap<String, String>,
    pub ktor_methods: Vec<String>,
    pub rule: Vec<RuleId>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct SwiftEntries {
    pub vapor_methods: Vec<String>,
    pub rule: Vec<RuleId>,
}

pub(crate) struct Rules {
    pub classification: Classification,
    pub injection: InjectionRules,
    pub controls: Controls,
    pub ts_sinks: Sinks,
    pub go_sinks: Sinks,
    pub rust_sinks: Sinks,
    pub kotlin_sinks: Sinks,
    pub swift_sinks: Sinks,
    pub text_sinks: Sinks,
    pub ts: TsEntries,
    pub go: GoEntries,
    pub rust: RustEntries,
    pub kotlin: KotlinEntries,
    pub swift: SwiftEntries,
}

macro_rules! table {
    ($path:literal) => {
        toml::from_str(include_str!(concat!("../rules/", $path)))
            .unwrap_or_else(|e| panic!("rules/{}: {e}", $path))
    };
}

/// The compiled-in rules. The tables are part of the binary and covered by tests, so a parse
/// failure is a build defect, not an input error.
pub(crate) fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| Rules {
        classification: table!("common/classification.toml"),
        injection: table!("common/injection_markers.toml"),
        controls: table!("common/controls.toml"),
        ts_sinks: table!("typescript/sinks.toml"),
        go_sinks: table!("go/sinks.toml"),
        rust_sinks: table!("rust/sinks.toml"),
        kotlin_sinks: table!("kotlin/sinks.toml"),
        swift_sinks: table!("swift/sinks.toml"),
        text_sinks: table!("text/sinks.toml"),
        ts: table!("typescript/entry_points.toml"),
        go: table!("go/entry_points.toml"),
        rust: table!("rust/entry_points.toml"),
        kotlin: table!("kotlin/entry_points.toml"),
        swift: table!("swift/entry_points.toml"),
    })
}

impl Rules {
    /// Control category of a middleware expression's text, if any.
    pub(crate) fn control_category(&self, text: &str) -> Option<&str> {
        let lower = text.to_ascii_lowercase();
        self.controls
            .category
            .iter()
            .find(|c| c.patterns.iter().any(|p| lower.contains(p.as_str())))
            .map(|c| c.name.as_str())
    }

    /// Every entry-point rule id declared in the tables.
    #[cfg(test)]
    pub(crate) fn entry_rule_ids(&self) -> Vec<&str> {
        self.ts
            .rule
            .iter()
            .chain(&self.go.rule)
            .chain(&self.rust.rule)
            .chain(&self.kotlin.rule)
            .chain(&self.swift.rule)
            .map(|r| r.id.as_str())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_parses_and_ids_are_unique() {
        let r = rules();
        let mut ids: Vec<&str> = r.entry_rule_ids();
        for s in [
            &r.ts_sinks,
            &r.go_sinks,
            &r.rust_sinks,
            &r.kotlin_sinks,
            &r.swift_sinks,
            &r.text_sinks,
        ] {
            for rule in &s.sink {
                assert!(!rule.kind.is_empty(), "{}", rule.id);
                ids.push(&rule.id);
            }
        }
        for rule in &r.injection.rule {
            ids.push(&rule.id);
            for p in &rule.phrases {
                assert_eq!(p, &p.to_lowercase(), "phrases are lower case: {p}");
            }
        }
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(n, ids.len(), "rule ids are unique");
        for id in ids {
            assert!(id.len() <= 200 && !id.is_empty());
        }
        for rule in r.ts.rule.iter().chain(&r.go.rule) {
            assert!(
                [
                    "http_route",
                    "rpc",
                    "cli",
                    "message_handler",
                    "scheduled",
                    "main",
                    "serverless",
                    "exported_api",
                    "server_action"
                ]
                .contains(&rule.kind.as_str()),
                "{}",
                rule.id
            );
        }
    }

    #[test]
    fn control_categories() {
        let r = rules();
        assert_eq!(r.control_category("helmet()"), Some("security_headers"));
        assert_eq!(r.control_category("csrf({ cookie: true })"), Some("csrf"));
        assert_eq!(
            r.control_category("rateLimit({max: 5})"),
            Some("rate_limit")
        );
        assert_eq!(r.control_category("requireAuth"), Some("auth"));
        assert_eq!(r.control_category("requireSession"), Some("auth"));
        assert_eq!(r.control_category("session({ secret })"), Some("session"));
        assert_eq!(r.control_category("express.json()"), None);
    }
}
