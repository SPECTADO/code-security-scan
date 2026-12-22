//! The preliminary threat model (`docs/design/stage2.md` § 36.5, § 36.9.5, ADR 0050).
//!
//! A new project has no threat model until its first full scan has run Mapping. This module
//! builds a starting point from the project profile alone, with no model and no source code:
//!
//! - [`skeleton`]: fixed rules over the detected technologies, entry point kinds and sink kinds
//!   give a [`ThreatModelContent`] (what is protected, where the application is entered, trust
//!   boundaries, the controls that were detected) and a ranked threat list ([`TmThreat`]);
//! - [`merge_model_threats`]: the cheap profile model may add and re-rank threats; its answer is
//!   untrusted text, cleaned here and kept as text;
//! - [`threat_refs`]: the list as the targeted scan's question ordering reads it.
//!
//! The result is stored as a `draft` version with origin `profile` (never approved here) and is
//! used only to order the questions of a targeted scan and to fill `ScanCheck.threat_ids`. It
//! never reaches a prompt of a scan and never makes a scan count as threat-modelled.

use std::collections::{BTreeMap, BTreeSet};

use api_types::profile::{ArchitectureMap, ProfileStats, Technology};
use api_types::threat_models::{
    ThreatModelContent, TmApplication, TmAsset, TmAssumption, TmAttackerProfile, TmEntrySurface,
    TmSecurityControl, TmThreat, TmThreatOrigin, TmTrustBoundary,
};

use crate::domain::{TechCategory, TmExposure, TmSensitivity};
use crate::packs::ThreatRef;
use crate::repo::threat_models::MAX_PRELIMINARY_THREATS;

/// Most threats a model may add to the skeleton.
pub const MAX_MODEL_THREATS: usize = 10;
/// Longest threat title.
pub const MAX_TITLE_CHARS: usize = 120;
/// Most CWE ids of one threat.
pub const MAX_CWE_PER_THREAT: usize = 4;

/// One condition over the profile.
#[derive(Debug, Clone, Copy)]
enum Cond {
    Category(TechCategory),
    Tech(&'static str),
    Entry(&'static str),
    Sink(&'static str),
    Always,
}

/// One rule of the skeleton: the threat applies when any of `any` holds and every one of
/// `needs` holds. Lower `weight` ranks higher.
struct Rule {
    id: &'static str,
    title: &'static str,
    cwe: &'static [&'static str],
    weight: u8,
    any: &'static [Cond],
    needs: &'static [Cond],
}

use Cond::{Always, Category, Entry, Sink, Tech};

/// The fixed rules. Titles describe the flaw in plain words; they are the same for every
/// project (no repository text). CWE ids overlap with the check packs' (`packs/*/pack.toml`),
/// which is how a question check finds its threat.
const RULES: &[Rule] = &[
    Rule {
        id: "t-authz",
        title: "Missing or wrong permission checks on requests",
        cwe: &["CWE-862", "CWE-639", "CWE-285"],
        weight: 10,
        any: &[Entry("http_route"), Entry("rpc"), Entry("server_action")],
        needs: &[],
    },
    Rule {
        id: "t-sqli",
        title: "SQL built from request data",
        cwe: &["CWE-89"],
        weight: 12,
        any: &[
            Sink("sql"),
            Category(TechCategory::Orm),
            Category(TechCategory::DatabaseDriver),
            Tech("postgresql"),
            Tech("mysql"),
            Tech("sqlite"),
        ],
        needs: &[],
    },
    Rule {
        id: "t-authn",
        title: "Weak or bypassable sign-in",
        cwe: &["CWE-287", "CWE-306", "CWE-307"],
        weight: 14,
        any: &[Category(TechCategory::Auth)],
        needs: &[],
    },
    Rule {
        id: "t-session",
        title: "Weak session or token handling",
        cwe: &["CWE-384", "CWE-347", "CWE-613"],
        weight: 16,
        any: &[Category(TechCategory::Auth)],
        needs: &[],
    },
    Rule {
        id: "t-command",
        title: "Operating system commands built from input",
        cwe: &["CWE-78"],
        weight: 18,
        any: &[Sink("command_exec")],
        needs: &[],
    },
    Rule {
        id: "t-xss",
        title: "Script injected into pages",
        cwe: &["CWE-79"],
        weight: 20,
        any: &[
            Category(TechCategory::FrontendFramework),
            Category(TechCategory::Templating),
            Sink("template"),
        ],
        needs: &[],
    },
    Rule {
        id: "t-path",
        title: "Files read or written from request paths",
        cwe: &["CWE-22"],
        weight: 22,
        any: &[Sink("filesystem")],
        needs: &[Entry("http_route")],
    },
    Rule {
        id: "t-ssrf",
        title: "Server fetches an address chosen by the attacker",
        cwe: &["CWE-918"],
        weight: 24,
        any: &[Sink("outbound_http")],
        needs: &[],
    },
    Rule {
        id: "t-nosqli",
        title: "Query operators injected into a document database",
        cwe: &["CWE-943"],
        weight: 26,
        any: &[Tech("mongodb"), Tech("mongoose")],
        needs: &[],
    },
    Rule {
        id: "t-deserialization",
        title: "Unsafe reading of untrusted serialized data",
        cwe: &["CWE-502"],
        weight: 28,
        any: &[Sink("deserialization")],
        needs: &[],
    },
    Rule {
        id: "t-eval",
        title: "Code evaluated from input",
        cwe: &["CWE-94", "CWE-95"],
        weight: 30,
        any: &[Sink("eval")],
        needs: &[],
    },
    Rule {
        id: "t-redirect",
        title: "Open redirect",
        cwe: &["CWE-601"],
        weight: 32,
        any: &[Sink("redirect")],
        needs: &[],
    },
    Rule {
        id: "t-csrf",
        title: "Cross-site request forgery",
        cwe: &["CWE-352"],
        weight: 34,
        any: &[Category(TechCategory::WebFramework)],
        needs: &[Entry("http_route")],
    },
    Rule {
        id: "t-web-config",
        title: "Too open cross-origin access, proxy trust or missing security headers",
        cwe: &["CWE-942", "CWE-346", "CWE-348", "CWE-693"],
        weight: 36,
        any: &[Category(TechCategory::WebFramework)],
        needs: &[],
    },
    Rule {
        id: "t-validation",
        title: "Missing or loose input validation",
        cwe: &["CWE-20", "CWE-843", "CWE-235"],
        weight: 38,
        any: &[Entry("http_route"), Entry("rpc"), Entry("message_handler")],
        needs: &[],
    },
    Rule {
        id: "t-mass-assignment",
        title: "Request data bound straight to stored objects",
        cwe: &["CWE-915"],
        weight: 40,
        any: &[Category(TechCategory::Orm)],
        needs: &[Entry("http_route")],
    },
    Rule {
        id: "t-crypto",
        title: "Weak cryptography or random numbers",
        cwe: &["CWE-327", "CWE-330"],
        weight: 42,
        any: &[Sink("crypto")],
        needs: &[],
    },
    Rule {
        id: "t-graphql",
        title: "Expensive or unauthorised GraphQL queries",
        cwe: &["CWE-400", "CWE-285"],
        weight: 44,
        any: &[Tech("graphql"), Tech("apollo"), Tech("gqlgen")],
        needs: &[],
    },
    Rule {
        id: "t-resources",
        title: "Requests that use too many resources",
        cwe: &["CWE-400", "CWE-770", "CWE-1333"],
        weight: 46,
        any: &[Entry("http_route")],
        needs: &[],
    },
    Rule {
        id: "t-leak",
        title: "Error messages and logs that reveal too much",
        cwe: &["CWE-200", "CWE-209", "CWE-538"],
        weight: 48,
        any: &[Entry("http_route"), Entry("rpc")],
        needs: &[],
    },
    Rule {
        id: "t-secrets",
        title: "Secrets kept in source or configuration files",
        cwe: &["CWE-798"],
        weight: 50,
        any: &[Always],
        needs: &[],
    },
    Rule {
        id: "t-dependencies",
        title: "Dependencies with known vulnerabilities",
        cwe: &["CWE-1395"],
        weight: 52,
        any: &[Category(TechCategory::PackageManager)],
        needs: &[],
    },
    Rule {
        id: "t-pipeline",
        title: "Unsafe build, container or deployment settings",
        cwe: &["CWE-829", "CWE-250"],
        weight: 54,
        any: &[
            Category(TechCategory::Ci),
            Category(TechCategory::Container),
            Category(TechCategory::Iac),
            Category(TechCategory::Orchestration),
        ],
        needs: &[],
    },
];

/// What the rules read from a profile version.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// Technology id -> (name, category).
    techs: BTreeMap<String, (String, TechCategory)>,
    entries: BTreeMap<String, i32>,
    sinks: BTreeSet<String>,
    library_mode: bool,
}

impl Facts {
    pub fn from_profile(technologies: &[Technology], stats: &ProfileStats) -> Self {
        Self {
            techs: technologies
                .iter()
                .map(|t| (t.id.clone(), (t.name.clone(), t.category)))
                .collect(),
            entries: stats
                .entry_points_by_kind
                .iter()
                .filter(|k| k.count > 0)
                .map(|k| (k.kind.clone(), k.count))
                .collect(),
            sinks: stats
                .sinks_by_kind
                .iter()
                .filter(|k| k.count > 0)
                .map(|k| k.kind.clone())
                .collect(),
            library_mode: stats.library_mode,
        }
    }

    /// The technology ids that make `c` true (empty for a kind-only condition); `None` when
    /// the condition does not hold.
    fn holds(&self, c: Cond) -> Option<Vec<&str>> {
        match c {
            Always => Some(Vec::new()),
            Entry(k) => self.entries.contains_key(k).then(Vec::new),
            Sink(k) => self.sinks.contains(k).then(Vec::new),
            Tech(id) => self.techs.get_key_value(id).map(|(k, _)| vec![k.as_str()]),
            Category(cat) => {
                let ids: Vec<&str> = self
                    .techs
                    .iter()
                    .filter(|(_, (_, c))| *c == cat)
                    .map(|(k, _)| k.as_str())
                    .collect();
                (!ids.is_empty()).then_some(ids)
            }
        }
    }

    fn has_category(&self, cat: TechCategory) -> bool {
        self.techs.values().any(|(_, c)| *c == cat)
    }
}

/// The skeleton: the content for the approval screens and the ranked rule threats.
#[derive(Debug, Clone, PartialEq)]
pub struct Skeleton {
    pub content: ThreatModelContent,
    pub threats: Vec<TmThreat>,
}

/// The threats the fixed rules give for `facts`, ranked 1.. by rule weight.
pub fn rule_threats(facts: &Facts) -> Vec<TmThreat> {
    let mut hits: Vec<(u8, &Rule, BTreeSet<String>)> = Vec::new();
    for r in RULES {
        let mut tech: BTreeSet<String> = BTreeSet::new();
        let mut any = false;
        for c in r.any {
            if let Some(ids) = facts.holds(*c) {
                any = true;
                tech.extend(ids.into_iter().map(str::to_owned));
            }
        }
        if any && r.needs.iter().all(|c| facts.holds(*c).is_some()) {
            hits.push((r.weight, r, tech));
        }
    }
    hits.sort_by_key(|(w, r, _)| (*w, r.id));
    hits.into_iter()
        .take(MAX_PRELIMINARY_THREATS)
        .enumerate()
        .map(|(i, (_, r, tech))| TmThreat {
            id: r.id.to_owned(),
            title: r.title.to_owned(),
            cwe: r.cwe.iter().map(|c| (*c).to_owned()).collect(),
            rank: i32::try_from(i + 1).unwrap_or(i32::MAX),
            tech: tech.into_iter().collect(),
            origin: TmThreatOrigin::Rule,
        })
        .collect()
}

fn exposure_of(kind: &str) -> TmExposure {
    match kind {
        "http_route" | "rpc" | "server_action" | "serverless" => TmExposure::Internet,
        "message_handler" | "scheduled" => TmExposure::Internal,
        _ => TmExposure::Local,
    }
}

/// An id piece: lower case `[a-z0-9]` and `-` only (a technology id is already one; this keeps
/// the rule even if a detector rule were ever to use another character).
fn id_piece(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(40)
        .collect()
}

/// Builds the skeleton from the model-free layer of a profile version. Pure; no I/O. Text comes
/// from fixed rules and technology names of the detection rules, never from repository files.
pub fn skeleton(
    technologies: &[Technology],
    stats: &ProfileStats,
    map: &ArchitectureMap,
) -> Skeleton {
    let facts = Facts::from_profile(technologies, stats);
    let threats = rule_threats(&facts);
    let http = facts.entries.contains_key("http_route")
        || facts.entries.contains_key("rpc")
        || facts.entries.contains_key("server_action");
    let kind = if facts.library_mode {
        "library"
    } else if http {
        "web application or API"
    } else if facts.entries.contains_key("cli") {
        "command-line tool"
    } else {
        "application"
    };
    let names: Vec<&str> = technologies
        .iter()
        .filter(|t| {
            matches!(
                t.category,
                TechCategory::Language
                    | TechCategory::Runtime
                    | TechCategory::WebFramework
                    | TechCategory::FrontendFramework
                    | TechCategory::Orm
                    | TechCategory::Datastore
                    | TechCategory::Auth
            )
        })
        .map(|t| t.name.as_str())
        .take(12)
        .collect();
    let purpose = if names.is_empty() {
        "Preliminary description from the project profile. The purpose of the project is not known yet.".to_owned()
    } else {
        format!(
            "Preliminary description from the project profile. Built with {}. What the project does is not known yet.",
            names.join(", ")
        )
    };

    let mut assets = Vec::new();
    for (id, (name, cat)) in &facts.techs {
        if *cat == TechCategory::Datastore {
            assets.push(TmAsset {
                id: format!("a-{}", id_piece(id)),
                name: format!("Data kept in {name}"),
                data_classes: vec!["application data".to_owned()],
                sensitivity: TmSensitivity::Sensitive,
            });
        }
    }
    if facts.has_category(TechCategory::Auth) {
        assets.push(TmAsset {
            id: "a-credentials".to_owned(),
            name: "Accounts, credentials and sessions".to_owned(),
            data_classes: vec!["credentials".to_owned(), "session tokens".to_owned()],
            sensitivity: TmSensitivity::HighlySensitive,
        });
    }

    let mut trust_boundaries = Vec::new();
    if http {
        trust_boundaries.push(TmTrustBoundary {
            id: "tb-internet".to_owned(),
            description: "Between the internet and the request entry points of the application"
                .to_owned(),
        });
    }
    if assets.iter().any(|a| a.id != "a-credentials") {
        trust_boundaries.push(TmTrustBoundary {
            id: "tb-datastore".to_owned(),
            description: "Between the application and its data stores".to_owned(),
        });
    }
    if facts.sinks.contains("outbound_http") || facts.has_category(TechCategory::CloudSdk) {
        trust_boundaries.push(TmTrustBoundary {
            id: "tb-outside-services".to_owned(),
            description: "Between the application and outside services it calls".to_owned(),
        });
    }

    let mut entry_surfaces = Vec::new();
    for (kind, count) in &facts.entries {
        entry_surfaces.push(TmEntrySurface {
            id: format!("e-{}", id_piece(kind)),
            kind: kind.chars().take(64).collect(),
            description: format!("{count} entry point(s) of this kind found in the code"),
            exposure: exposure_of(kind),
        });
    }

    let internet: Vec<String> = entry_surfaces
        .iter()
        .filter(|e| e.exposure == TmExposure::Internet)
        .map(|e| e.id.clone())
        .collect();
    let attacker_profiles = if internet.is_empty() {
        Vec::new()
    } else {
        vec![TmAttackerProfile {
            id: "ap-outside".to_owned(),
            position: "Anonymous attacker on the internet".to_owned(),
            capabilities: vec!["send any request to the public entry points".to_owned()],
            cannot: vec!["reach the data stores or internal services directly".to_owned()],
            entry_via: internet,
        }]
    };

    let mut security_controls = Vec::new();
    for (id, (name, cat)) in &facts.techs {
        if matches!(cat, TechCategory::Auth | TechCategory::Validation) {
            security_controls.push(TmSecurityControl {
                id: format!("sc-{}", id_piece(id)),
                kind: cat.as_str().to_owned(),
                description: format!(
                    "{name} is used. Whether it is applied everywhere has not been checked."
                ),
                r#where: "Detected from the project's dependencies and code".to_owned(),
            });
        }
    }

    let nodes = map.nodes.len();
    let content = ThreatModelContent {
        application: TmApplication {
            r#type: kind.to_owned(),
            purpose,
        },
        assets,
        trust_boundaries,
        entry_surfaces,
        roles: Vec::new(),
        attacker_profiles,
        security_controls,
        not_a_vulnerability: Vec::new(),
        assumptions: vec![TmAssumption {
            id: "as-preliminary".to_owned(),
            statement: format!(
                "This model was prepared from the technologies, entry points and structure ({nodes} \
                 map nodes) in the project profile. No source code was read and no model was asked \
                 about the code. Review it before relying on it."
            ),
        }],
    };
    Skeleton { content, threats }
}

/// One threat proposed by the profile model: untrusted text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelThreat {
    /// The id of a skeleton threat it re-ranks, or empty for a new threat.
    pub reference: String,
    pub title: String,
    pub cwe: Vec<String>,
    pub tech: Vec<String>,
}

/// `CWE-` and 1 to 5 digits.
pub fn cwe_ok(s: &str) -> bool {
    s.strip_prefix("CWE-")
        .is_some_and(|d| (1..=5).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Title text: control characters dropped, white space collapsed, cut to [`MAX_TITLE_CHARS`].
fn clean_title(s: &str) -> String {
    let mut out = String::new();
    for w in s.split_whitespace() {
        let w: String = w.chars().filter(|c| !c.is_control()).collect();
        if w.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&w);
    }
    out.chars()
        .take(MAX_TITLE_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Merges the model's answer into the rule threats (ADR 0050): the model re-ranks and adds,
/// nothing is dropped. Threats named by `reference` keep their rule text and take the model's
/// position; unknown references are treated as new threats; new threats get origin `model`, a
/// cleaned title, valid CWE ids only and technology ids the profile has. Rule threats the model
/// did not mention follow in their old order. At most [`MAX_MODEL_THREATS`] are added and the
/// list is cut to [`MAX_PRELIMINARY_THREATS`]; ranks are 1.. in list order.
pub fn merge_model_threats(
    rules: &[TmThreat],
    model: &[ModelThreat],
    known_tech: &BTreeSet<String>,
) -> Vec<TmThreat> {
    let mut out: Vec<TmThreat> = Vec::new();
    let mut used: BTreeSet<&str> = BTreeSet::new();
    let mut added = 0usize;
    let mut titles: BTreeSet<String> = rules.iter().map(|t| t.title.to_lowercase()).collect();
    for m in model {
        if let Some(r) = rules.iter().find(|r| r.id == m.reference.trim()) {
            if used.insert(r.id.as_str()) {
                out.push(r.clone());
            }
            continue;
        }
        let title = clean_title(&m.title);
        let mut cwe: Vec<String> = Vec::new();
        for c in &m.cwe {
            let c = c.trim().to_ascii_uppercase();
            if cwe_ok(&c) && !cwe.contains(&c) && cwe.len() < MAX_CWE_PER_THREAT {
                cwe.push(c);
            }
        }
        // A threat without a title or without a CWE id cannot be matched to a check.
        if title.is_empty() || cwe.is_empty() || added >= MAX_MODEL_THREATS {
            continue;
        }
        if !titles.insert(title.to_lowercase()) {
            continue;
        }
        added += 1;
        let tech: BTreeSet<String> = m
            .tech
            .iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| known_tech.contains(t))
            .collect();
        out.push(TmThreat {
            id: format!("t-m{added}"),
            title,
            cwe,
            rank: 0,
            tech: tech.into_iter().collect(),
            origin: TmThreatOrigin::Model,
        });
    }
    for r in rules {
        if !used.contains(r.id.as_str()) {
            out.push(r.clone());
        }
    }
    out.truncate(MAX_PRELIMINARY_THREATS);
    for (i, t) in out.iter_mut().enumerate() {
        t.rank = i32::try_from(i + 1).unwrap_or(i32::MAX);
    }
    out
}

/// The list as the targeted scan's question order reads it.
pub fn threat_refs(threats: &[TmThreat]) -> Vec<ThreatRef> {
    threats
        .iter()
        .map(|t| ThreatRef {
            id: t.id.clone(),
            cwe: t.cwe.clone(),
            rank: t.rank,
        })
        .collect()
}

#[cfg(test)]
mod tests;
