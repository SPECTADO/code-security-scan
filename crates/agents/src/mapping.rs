//! Mapping (§ 6.1 "Large repositories and Mapping input", § 16.2): the deterministic index
//! digest, the Mapping agent (application map, evidence-backed threat model changes, promoted
//! entry points), the draft built from the approved version and the structural diff.
//!
//! Deterministic rules applied to the model's answer (§ 29.1 WP6 record):
//! - a change counts only with at least one evidence range that exists in the snapshot; an
//!   `update`/`remove` must name an existing item; an `add` gets a stable id derived from its
//!   content (`<prefix>-<8 hex of sha256>`); the item field must match the section; the first
//!   change of an item wins. Dropped changes are listed in `app_map.css_dropped_changes`.
//! - every item without a valid change keeps the approved text byte for byte; the draft is the
//!   approved version with the valid changes applied, and `changes` is the structural diff
//!   ([`diff`]) between the approved version (empty when none) and the draft.
//! - promoted entry points must be existing units that are not entry points already.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use api_types::threat_models::{
    ThreatModelContent, TmApplication, TmAsset, TmAssumption, TmAttackerProfile, TmChangeKind,
    TmEntrySurface, TmExposure, TmItemChange, TmNotAVulnerability, TmRole, TmSection,
    TmSecurityControl, TmSensitivity, TmTrustBoundary,
};
use app_core::findings::canonical::{sha256_hex, to_canonical_string};
use app_core::findings::fingerprint::unit_ref;
use app_core::repo::index::{CodeFileRow, CodeMarkerRow, CodeSinkRow, CodeUnitRow, EntryPointRow};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::common::{masker, range_exists};
use crate::fence::{fence_cut, field};
use crate::mask::Masker;
use crate::runner::{LoopSpec, run};
use crate::store::View;
use crate::tools::ToolBox;
use crate::{AgentContext, AgentError, LlmAgents, MappingInput, MappingOutput, prompts};

/// Share of the Mapping model's context for the digest (§ 6.1).
pub const DIGEST_SHARE_PERCENT: u32 = 30;
/// Lines of a README/SECURITY excerpt in the digest.
const DOC_LINES: usize = 80;
/// Entry points listed in the Mapping prompt.
const PROMPT_ENTRY_POINTS: usize = 300;
const NAME_CHARS: usize = 200;
const TEXT_CHARS: usize = 2_000;

/// What the digest is built from: the snapshot's index rows.
#[derive(Debug, Clone, Default)]
pub struct DigestInput<'a> {
    pub files: &'a [CodeFileRow],
    pub units: &'a [CodeUnitRow],
    pub entry_points: &'a [EntryPointRow],
    pub sinks: &'a [CodeSinkRow],
    pub markers: &'a [CodeMarkerRow],
}

const MANIFESTS: &[&str] = &[
    "package.json",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Package.swift",
    "pyproject.toml",
    "requirements.txt",
    "composer.json",
    "Gemfile",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

fn top_dir(path: &str) -> String {
    match path.split_once('/') {
        Some((d, _)) => d.to_owned(),
        None => ".".to_owned(),
    }
}

fn module_of(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() <= 1 {
        ".".into()
    } else {
        parts[..parts.len() - 1]
            .iter()
            .take(2)
            .copied()
            .collect::<Vec<_>>()
            .join("/")
    }
}

/// The deterministic digest of § 6.1, at most `max_bytes` of JSON: manifests, top-level
/// directories with file and unit counts per language, entry points grouped by module with the
/// control markers of their units, sink counts, README and SECURITY excerpts (masked, cut to
/// one line per entry). Above the cap it is summarised per top-level module (entry point counts
/// instead of lists, shorter excerpts), and if still too large the excerpts are dropped; the
/// agent drills down with its tools. Same input, same output.
pub fn build_digest(
    root: &Path,
    input: &DigestInput<'_>,
    masker: &Masker,
    max_bytes: usize,
) -> Value {
    let file_by_id: BTreeMap<i64, &CodeFileRow> = input.files.iter().map(|f| (f.id, f)).collect();
    let unit_by_id: BTreeMap<i64, &CodeUnitRow> = input.units.iter().map(|u| (u.id, u)).collect();
    let mut manifests: Vec<String> = input
        .files
        .iter()
        .filter(|f| {
            let name = f.path.rsplit('/').next().unwrap_or(&f.path);
            MANIFESTS.contains(&name) && !f.path.contains("node_modules/")
        })
        .map(|f| f.path.clone())
        .collect();
    manifests.sort();
    manifests.truncate(100);

    let mut dirs: BTreeMap<String, (u64, u64, BTreeMap<String, u64>)> = BTreeMap::new();
    for f in input.files {
        let d = dirs.entry(top_dir(&f.path)).or_default();
        d.0 += 1;
        *d.2.entry(f.language.clone()).or_default() += 1;
    }
    for u in input.units {
        if let Some(f) = file_by_id.get(&u.file_id) {
            dirs.entry(top_dir(&f.path)).or_default().1 += 1;
        }
    }
    let directories: Vec<Value> = dirs
        .iter()
        .map(|(d, (files, units, langs))| {
            json!({"path": d, "files": files, "units": units, "languages": langs})
        })
        .collect();

    // control markers per unit
    let mut controls: BTreeMap<i64, BTreeSet<String>> = BTreeMap::new();
    for m in input.markers {
        if m.kind == app_core::domain::MarkerKind::Control
            && let Some(u) = m.unit_id
        {
            controls.entry(u).or_default().insert(m.rule_id.clone());
        }
    }
    let mut eps: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for ep in input.entry_points {
        let Some(u) = unit_by_id.get(&ep.unit_id) else {
            continue;
        };
        let Some(f) = file_by_id.get(&u.file_id) else {
            continue;
        };
        eps.entry(module_of(&f.path)).or_default().push(json!({
            "unit": unit_ref(&f.path, &u.qualified_name),
            "kind": ep.kind,
            "method": ep.http_method,
            "route": ep.route,
            "framework": ep.framework,
            "controls": controls.get(&u.id).cloned().unwrap_or_default(),
        }));
    }
    for list in eps.values_mut() {
        list.sort_by_key(|v| v.to_string());
    }
    let mut sinks: BTreeMap<String, u64> = BTreeMap::new();
    for s in input.sinks {
        *sinks.entry(s.sink_kind.clone()).or_default() += 1;
    }
    let docs = |lines: usize| -> Vec<Value> {
        let mut out = Vec::new();
        for f in input.files {
            let upper = f.path.to_ascii_uppercase();
            let top_level = !f.path.contains('/') || f.path.starts_with("docs/");
            if top_level
                && (upper.contains("README") || upper.contains("SECURITY"))
                && let Ok((ls, _)) =
                    crate::snapshot::read_lines(root, &f.path, Some(1), Some(lines))
            {
                let text: Vec<String> = ls
                    .iter()
                    .map(|(_, l)| masker.apply(&field(l, 300)))
                    .collect();
                out.push(json!({"path": f.path, "excerpt": text}));
            }
            if out.len() >= 4 {
                break;
            }
        }
        out
    };
    let full = json!({
        "manifests": manifests,
        "directories": directories,
        "entry_points": eps,
        "sink_counts": sinks,
        "docs": docs(DOC_LINES),
    });
    if full.to_string().len() <= max_bytes {
        return full;
    }
    let summary: BTreeMap<&String, usize> = eps.iter().map(|(m, l)| (m, l.len())).collect();
    let summarised = json!({
        "summarised": "the digest was too large: entry points are counted per module; use the tools to list them",
        "manifests": manifests,
        "directories": directories,
        "entry_point_counts": summary,
        "sink_counts": sinks,
        "docs": docs(20),
    });
    if summarised.to_string().len() <= max_bytes {
        return summarised;
    }
    json!({
        "summarised": "the digest was too large: only counts are shown; use the tools to read the repository",
        "manifests": manifests.iter().take(20).collect::<Vec<_>>(),
        "directories": directories.iter().take(50).collect::<Vec<_>>(),
        "sink_counts": sinks,
    })
}

// --- the model's answer (`mapping_draft.v1`) ---

#[derive(Debug, Clone, Deserialize)]
struct Evidence {
    file: String,
    start_line: i64,
    end_line: i64,
}

#[derive(Debug, Deserialize)]
struct AppIn {
    r#type: String,
    purpose: String,
    evidence: Vec<Evidence>,
}

#[derive(Debug, Deserialize)]
struct AssetIn {
    name: String,
    data_classes: Vec<String>,
    sensitivity: TmSensitivity,
}
#[derive(Debug, Deserialize)]
struct DescIn {
    description: String,
}
#[derive(Debug, Deserialize)]
struct SurfaceIn {
    kind: String,
    description: String,
    exposure: TmExposure,
}
#[derive(Debug, Deserialize)]
struct RoleIn {
    name: String,
    privileged: bool,
}
#[derive(Debug, Deserialize)]
struct ProfileIn {
    position: String,
    capabilities: Vec<String>,
    cannot: Vec<String>,
    entry_via: Vec<String>,
}
#[derive(Debug, Deserialize)]
struct ControlIn {
    kind: String,
    description: String,
    r#where: String,
}
#[derive(Debug, Deserialize)]
struct NavIn {
    statement: String,
    scope: String,
}
#[derive(Debug, Deserialize)]
struct StatementIn {
    statement: String,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Op {
    Add,
    Update,
    Remove,
}

#[derive(Debug, Deserialize)]
struct ChangeIn {
    section: TmSection,
    op: Op,
    item_id: Option<String>,
    #[allow(dead_code)]
    reason: String,
    evidence: Vec<Evidence>,
    asset: Option<AssetIn>,
    trust_boundary: Option<DescIn>,
    entry_surface: Option<SurfaceIn>,
    role: Option<RoleIn>,
    attacker_profile: Option<ProfileIn>,
    security_control: Option<ControlIn>,
    not_a_vulnerability: Option<NavIn>,
    assumption: Option<StatementIn>,
}

#[derive(Debug, Deserialize)]
struct PromotedIn {
    unit_ref: String,
    #[allow(dead_code)]
    reason: String,
}

#[derive(Debug, Deserialize)]
struct DraftIn {
    app_map: Value,
    application: Option<AppIn>,
    changes: Vec<ChangeIn>,
    promoted_entry_points: Vec<PromotedIn>,
}

fn list(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = v.iter().map(|s| field(s, NAME_CHARS)).collect();
    out.retain(|s| !s.is_empty());
    out.truncate(50);
    out
}

/// An empty threat model (the base of the first draft).
pub fn empty_model() -> ThreatModelContent {
    ThreatModelContent {
        application: TmApplication {
            r#type: String::new(),
            purpose: String::new(),
        },
        assets: vec![],
        trust_boundaries: vec![],
        entry_surfaces: vec![],
        roles: vec![],
        attacker_profiles: vec![],
        security_controls: vec![],
        not_a_vulnerability: vec![],
        assumptions: vec![],
    }
}

/// The items of one section as `(id, json)`.
fn items(tm: &ThreatModelContent, s: TmSection) -> Vec<(String, Value)> {
    fn pairs<T: serde::Serialize>(v: &[T], id: impl Fn(&T) -> &str) -> Vec<(String, Value)> {
        v.iter()
            .map(|x| {
                (
                    id(x).to_owned(),
                    serde_json::to_value(x).unwrap_or(Value::Null),
                )
            })
            .collect()
    }
    match s {
        TmSection::Application => vec![(
            "application".into(),
            serde_json::to_value(&tm.application).unwrap_or(Value::Null),
        )],
        TmSection::Assets => pairs(&tm.assets, |x| &x.id),
        TmSection::TrustBoundaries => pairs(&tm.trust_boundaries, |x| &x.id),
        TmSection::EntrySurfaces => pairs(&tm.entry_surfaces, |x| &x.id),
        TmSection::Roles => pairs(&tm.roles, |x| &x.id),
        TmSection::AttackerProfiles => pairs(&tm.attacker_profiles, |x| &x.id),
        TmSection::SecurityControls => pairs(&tm.security_controls, |x| &x.id),
        TmSection::NotAVulnerability => pairs(&tm.not_a_vulnerability, |x| &x.id),
        TmSection::Assumptions => pairs(&tm.assumptions, |x| &x.id),
    }
}

/// White space collapsed in every string (the diff ignores white space, § 16.2).
fn ws_normalised(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(s.split_whitespace().collect::<Vec<_>>().join(" ")),
        Value::Array(a) => Value::Array(a.iter().map(ws_normalised).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), ws_normalised(x)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The structural diff of § 16.2: per section and item id, on the schema fields, white space
/// ignored. Order: sections in schema order, then item ids.
pub fn diff(before: &ThreatModelContent, after: &ThreatModelContent) -> Vec<TmItemChange> {
    let mut out = Vec::new();
    for s in TmSection::ALL {
        let b: BTreeMap<String, Value> = items(before, *s).into_iter().collect();
        let a: BTreeMap<String, Value> = items(after, *s).into_iter().collect();
        let ids: BTreeSet<&String> = b.keys().chain(a.keys()).collect();
        for id in ids {
            let change = match (b.get(id), a.get(id)) {
                (None, Some(_)) => TmChangeKind::Added,
                (Some(_), None) => TmChangeKind::Removed,
                (Some(x), Some(y)) if ws_normalised(x) != ws_normalised(y) => TmChangeKind::Changed,
                _ => continue,
            };
            out.push(TmItemChange {
                section: *s,
                item_id: id.clone(),
                change,
                before: b.get(id).cloned(),
                after: a.get(id).cloned(),
            });
        }
    }
    out
}

fn prefix(s: TmSection) -> &'static str {
    match s {
        TmSection::Application => "app",
        TmSection::Assets => "asset",
        TmSection::TrustBoundaries => "tb",
        TmSection::EntrySurfaces => "surface",
        TmSection::Roles => "role",
        TmSection::AttackerProfiles => "attacker",
        TmSection::SecurityControls => "control",
        TmSection::NotAVulnerability => "nav",
        TmSection::Assumptions => "assumption",
    }
}

/// A stable id for a new item: `<prefix>-<first 8 hex of sha256(section | canonical item)>`,
/// with `-2`, `-3`, ... on a collision.
fn new_id(s: TmSection, item: &Value, taken: &BTreeSet<String>) -> String {
    let h = sha256_hex(format!("{}|{}", s.as_str(), to_canonical_string(item)).as_bytes());
    let base = format!("{}-{}", prefix(s), &h[..8]);
    if !taken.contains(&base) {
        return base;
    }
    (2..)
        .map(|n| format!("{base}-{n}"))
        .find(|c| !taken.contains(c))
        .unwrap_or(base)
}

/// Splits an `add` that holds several items into one change per item. Smaller models put a role, an
/// attacker profile and an asset into one change; only the item of its section counted then. The
/// cited evidence holds for all of them. Items that can suppress findings (security controls,
/// assumptions, `not_a_vulnerability`) need a change and evidence of their own and are not taken
/// over, nor is anything from a change whose own item is missing.
fn split(mut c: ChangeIn) -> Vec<ChangeIn> {
    if c.op != Op::Add || item_of(&c, "").is_err() {
        return vec![c];
    }
    let empty = |section: TmSection, c: &ChangeIn| ChangeIn {
        section,
        op: Op::Add,
        item_id: None,
        reason: c.reason.clone(),
        evidence: c.evidence.clone(),
        asset: None,
        trust_boundary: None,
        entry_surface: None,
        role: None,
        attacker_profile: None,
        security_control: None,
        not_a_vulnerability: None,
        assumption: None,
    };
    let mut more = Vec::new();
    macro_rules! take {
        ($section:ident, $field:ident) => {
            if c.section != TmSection::$section
                && let Some(item) = c.$field.take()
            {
                let mut n = empty(TmSection::$section, &c);
                n.$field = Some(item);
                more.push(n);
            }
        };
    }
    take!(Assets, asset);
    take!(TrustBoundaries, trust_boundary);
    take!(EntrySurfaces, entry_surface);
    take!(Roles, role);
    take!(AttackerProfiles, attacker_profile);
    more.insert(0, c);
    more
}

/// The typed item of a change for its section (id filled by the caller), or why not.
fn item_of(c: &ChangeIn, id: &str) -> Result<Value, &'static str> {
    let wrong = "the item field does not match the section";
    let v = match c.section {
        TmSection::Assets => {
            let a = c.asset.as_ref().ok_or(wrong)?;
            serde_json::to_value(TmAsset {
                id: id.into(),
                name: field(&a.name, NAME_CHARS),
                data_classes: list(&a.data_classes),
                sensitivity: a.sensitivity,
            })
        }
        TmSection::TrustBoundaries => {
            let a = c.trust_boundary.as_ref().ok_or(wrong)?;
            serde_json::to_value(TmTrustBoundary {
                id: id.into(),
                description: field(&a.description, TEXT_CHARS),
            })
        }
        TmSection::EntrySurfaces => {
            let a = c.entry_surface.as_ref().ok_or(wrong)?;
            serde_json::to_value(TmEntrySurface {
                id: id.into(),
                kind: field(&a.kind, NAME_CHARS),
                description: field(&a.description, TEXT_CHARS),
                exposure: a.exposure,
            })
        }
        TmSection::Roles => {
            let a = c.role.as_ref().ok_or(wrong)?;
            serde_json::to_value(TmRole {
                id: id.into(),
                name: field(&a.name, NAME_CHARS),
                privileged: a.privileged,
            })
        }
        TmSection::AttackerProfiles => {
            let a = c.attacker_profile.as_ref().ok_or(wrong)?;
            serde_json::to_value(TmAttackerProfile {
                id: id.into(),
                position: field(&a.position, TEXT_CHARS),
                capabilities: list(&a.capabilities),
                cannot: list(&a.cannot),
                entry_via: list(&a.entry_via),
            })
        }
        TmSection::SecurityControls => {
            let a = c.security_control.as_ref().ok_or(wrong)?;
            serde_json::to_value(TmSecurityControl {
                id: id.into(),
                kind: field(&a.kind, NAME_CHARS),
                description: field(&a.description, TEXT_CHARS),
                r#where: field(&a.r#where, TEXT_CHARS),
            })
        }
        TmSection::NotAVulnerability => {
            let a = c.not_a_vulnerability.as_ref().ok_or(wrong)?;
            serde_json::to_value(TmNotAVulnerability {
                id: id.into(),
                statement: field(&a.statement, TEXT_CHARS),
                scope: field(&a.scope, TEXT_CHARS),
            })
        }
        TmSection::Assumptions => {
            let a = c.assumption.as_ref().ok_or(wrong)?;
            serde_json::to_value(TmAssumption {
                id: id.into(),
                statement: field(&a.statement, TEXT_CHARS),
            })
        }
        TmSection::Application => return Err("application changes use the application field"),
    };
    v.map_err(|_| "the item could not be built")
}

/// Rebuilds a section from `(id, json)` pairs.
fn set_items(tm: &mut ThreatModelContent, s: TmSection, v: Vec<(String, Value)>) {
    fn conv<T: for<'de> Deserialize<'de>>(v: Vec<(String, Value)>) -> Vec<T> {
        v.into_iter()
            .filter_map(|(_, x)| serde_json::from_value(x).ok())
            .collect()
    }
    match s {
        TmSection::Application => {}
        TmSection::Assets => tm.assets = conv(v),
        TmSection::TrustBoundaries => tm.trust_boundaries = conv(v),
        TmSection::EntrySurfaces => tm.entry_surfaces = conv(v),
        TmSection::Roles => tm.roles = conv(v),
        TmSection::AttackerProfiles => tm.attacker_profiles = conv(v),
        TmSection::SecurityControls => tm.security_controls = conv(v),
        TmSection::NotAVulnerability => tm.not_a_vulnerability = conv(v),
        TmSection::Assumptions => tm.assumptions = conv(v),
    }
}

/// Bounds and masks the model's application map.
fn clean_map(v: &Value, masker: &Masker, depth: usize) -> Value {
    match v {
        Value::String(s) => Value::String(masker.apply(&field(s, TEXT_CHARS))),
        Value::Array(a) if depth < 6 => Value::Array(
            a.iter()
                .take(100)
                .map(|x| clean_map(x, masker, depth + 1))
                .collect(),
        ),
        Value::Object(o) if depth < 6 => Value::Object(
            o.iter()
                .take(50)
                .map(|(k, x)| (field(k, 100), clean_map(x, masker, depth + 1)))
                .collect(),
        ),
        Value::Array(_) | Value::Object(_) => Value::Null,
        other => other.clone(),
    }
}

/// Applies the model's answer to the approved version (module docs).
async fn apply(
    view: &mut View<'_>,
    root: &Path,
    masker: &Masker,
    approved: Option<&ThreatModelContent>,
    answer: DraftIn,
) -> Result<MappingOutput, AgentError> {
    let base = approved.cloned().unwrap_or_else(empty_model);
    let mut draft = base.clone();
    let mut dropped: Vec<Value> = Vec::new();
    let evidenced = |ev: &[Evidence]| -> Vec<(String, i64, i64)> {
        ev.iter()
            .take(20)
            .map(|e| (e.file.clone(), e.start_line, e.end_line))
            .collect()
    };
    async fn any_valid(
        view: &mut View<'_>,
        root: &Path,
        ev: &[(String, i64, i64)],
    ) -> Result<bool, AgentError> {
        for (f, s, e) in ev {
            if range_exists(view, root, f, *s, *e).await?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }
    if let Some(app) = &answer.application {
        let ev = evidenced(&app.evidence);
        if any_valid(view, root, &ev).await? {
            draft.application = TmApplication {
                r#type: field(&app.r#type, NAME_CHARS),
                purpose: field(&app.purpose, TEXT_CHARS),
            };
        } else {
            dropped.push(json!({"section": "application", "reason": "no valid evidence"}));
        }
    }
    let mut touched: BTreeSet<(TmSection, String)> = BTreeSet::new();
    let changes: Vec<ChangeIn> = answer.changes.into_iter().flat_map(split).collect();
    for c in &changes {
        let mut skip = |reason: &str| {
            dropped.push(
                json!({"section": c.section, "op": format!("{:?}", c.op).to_lowercase(),
                                "item_id": c.item_id.as_deref().map(|i| field(i, 100)),
                                "reason": reason}),
            );
        };
        if c.section == TmSection::Application {
            skip("application changes use the application field");
            continue;
        }
        let ev = evidenced(&c.evidence);
        if !any_valid(view, root, &ev).await? {
            skip("no valid evidence");
            continue;
        }
        let mut current = items(&draft, c.section);
        let existing_ids: BTreeSet<String> = current.iter().map(|(i, _)| i.clone()).collect();
        match c.op {
            Op::Add => {
                let Ok(probe) = item_of(c, "") else {
                    skip("the item field does not match the section");
                    continue;
                };
                let id = new_id(c.section, &probe, &existing_ids);
                if touched.contains(&(c.section, id.clone())) {
                    skip("duplicate change");
                    continue;
                }
                let Ok(item) = item_of(c, &id) else {
                    skip("the item could not be built");
                    continue;
                };
                touched.insert((c.section, id.clone()));
                current.push((id, item));
            }
            Op::Update | Op::Remove => {
                let Some(id) = c.item_id.clone().filter(|i| existing_ids.contains(i)) else {
                    skip("no such item");
                    continue;
                };
                if !touched.insert((c.section, id.clone())) {
                    skip("the item was already changed");
                    continue;
                }
                if c.op == Op::Remove {
                    current.retain(|(i, _)| *i != id);
                } else {
                    let Ok(item) = item_of(c, &id) else {
                        skip("the item field does not match the section");
                        continue;
                    };
                    if let Some(slot) = current.iter_mut().find(|(i, _)| *i == id) {
                        slot.1 = item;
                    }
                }
            }
        }
        set_items(&mut draft, c.section, current);
    }
    let draft: ThreatModelContent = serde_json::from_value(
        masker.apply_json(&serde_json::to_value(&draft).unwrap_or_default()),
    )
    .unwrap_or(draft);
    let changes = diff(&base, &draft);

    // promoted entry points: existing units that are not entry points already
    let store = view.store();
    let eps = store.entry_points(view.snapshot_id()).await?;
    let ep_units: BTreeSet<i64> = eps.iter().map(|e| e.unit_id).collect();
    let mut promoted = BTreeSet::new();
    for p in answer.promoted_entry_points.iter().take(100) {
        if let Some(u) = view.unit_by_ref(p.unit_ref.trim()).await?
            && !ep_units.contains(&u.unit.id)
        {
            promoted.insert(u.unit_ref());
        }
    }
    let mut app_map = clean_map(&answer.app_map, masker, 0);
    if let Value::Object(o) = &mut app_map {
        o.insert("css_dropped_changes".into(), Value::Array(dropped));
    }
    Ok(MappingOutput {
        app_map,
        draft,
        changes,
        promoted_entry_points: promoted.into_iter().collect(),
    })
}

/// The Mapping task.
/// Key of the digest under which the worker passes the project profile hints (§ 31.9).
pub const PROFILE_HINTS_KEY: &str = "profile_hints";

pub async fn mapping(
    agents: &LlmAgents,
    cx: &AgentContext,
    client: &llm::LlmClient,
    input: MappingInput,
) -> Result<MappingOutput, AgentError> {
    let store = agents.store.as_ref();
    let masker = masker(cx, store).await?;
    let group = api_types::llm::AgentGroup::Mapping;
    let budget = agents.settings.input_bytes(group, 100);
    let digest_cap = agents.settings.input_bytes(group, DIGEST_SHARE_PERCENT);
    let mut view = View::new(store, cx.index_snapshot_id);

    let approved = match &input.approved {
        Some(tm) => fence_cut(
            "threat_model",
            &[("status", "approved".into())],
            &masker.apply(&serde_json::to_string_pretty(tm).unwrap_or_default()),
            budget / 5,
        ),
        None => "No approved threat model exists yet.".to_owned(),
    };
    // § 31.9: the project profile travels in the digest as `profile_hints` and is fenced as its
    // own labelled, untrusted block.
    let mut digest_value = input.digest.clone();
    let hints = digest_value
        .as_object_mut()
        .and_then(|o| o.remove(PROFILE_HINTS_KEY));
    let profile_hints = match hints {
        Some(h) if !h.is_null() => fence_cut(
            "profile_hints",
            &[("label", "untrusted profile hints".into())],
            &masker.apply(&serde_json::to_string_pretty(&h).unwrap_or_default()),
            budget / 10,
        ),
        _ => "No project profile exists yet.".to_owned(),
    };
    let digest = fence_cut(
        "index_digest",
        &[],
        &masker.apply(&serde_json::to_string_pretty(&digest_value).unwrap_or_default()),
        digest_cap,
    );
    let eps = store.entry_points(cx.index_snapshot_id).await?;
    let mut lines = Vec::new();
    for ep in eps.iter() {
        if let Some(u) = view.unit_by_unit_id(ep.unit_id).await? {
            lines.push(format!(
                "{} {} {}",
                u.unit_ref(),
                ep.http_method.as_deref().unwrap_or("-"),
                ep.route.as_deref().unwrap_or("-")
            ));
        }
    }
    lines.sort();
    let more = lines.len().saturating_sub(PROMPT_ENTRY_POINTS);
    lines.truncate(PROMPT_ENTRY_POINTS);
    if more > 0 {
        lines.push(format!("[css: {more} more; use get_entry_points]"));
    }
    let entry_points = fence_cut(
        "entry_points",
        &[],
        &masker.apply(&lines.join("\n")),
        budget / 5,
    );
    let rendered = prompts::render(
        prompts::get("mapping/draft"),
        &[
            ("digest", &digest),
            ("approved", &approved),
            ("entry_points", &entry_points),
            ("profile_hints", &profile_hints),
        ],
        &[],
    )
    .map_err(|e| AgentError::Tool(e.to_string()))?;
    let threat_model = crate::common::threat_model_block(cx, &masker);
    let mut tb = ToolBox {
        root: cx.source_root.clone(),
        view: View::new(store, cx.index_snapshot_id),
        masker: &masker,
        scan_id: cx.scan_id,
        threat_model,
        calls: 0,
    };
    let out = run(
        cx,
        client,
        LoopSpec {
            group,
            rendered,
            tools: Some(&mut tb),
            limits: agents.settings.limits(group),
            input_budget: budget,
        },
    )
    .await?;
    let (_, answer) = out
        .answers
        .into_iter()
        .next()
        .ok_or(AgentError::IterationLimit)?;
    let answer: DraftIn = serde_json::from_value(answer).map_err(|_| {
        AgentError::Llm(llm::LlmError::SchemaInvalid(
            "the answer does not match mapping_draft.v1".into(),
        ))
    })?;
    apply(
        &mut view,
        &cx.source_root,
        &masker,
        input.approved.as_ref(),
        answer,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tm() -> ThreatModelContent {
        let mut t = empty_model();
        t.assets.push(TmAsset {
            id: "asset-1".into(),
            name: "Payments".into(),
            data_classes: vec!["card".into()],
            sensitivity: TmSensitivity::HighlySensitive,
        });
        t
    }

    #[test]
    fn diff_ignores_white_space_and_reports_items() {
        let a = tm();
        let mut b = tm();
        b.assets[0].name = "  Payments ".into();
        assert!(diff(&a, &b).is_empty());
        b.assets[0].name = "Card payments".into();
        b.roles.push(TmRole {
            id: "role-1".into(),
            name: "admin".into(),
            privileged: true,
        });
        let d = diff(&a, &b);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].section, TmSection::Assets);
        assert_eq!(d[0].change, TmChangeKind::Changed);
        assert_eq!(d[1].section, TmSection::Roles);
        assert_eq!(d[1].change, TmChangeKind::Added);
        assert!(
            diff(&b, &a)
                .iter()
                .any(|c| c.change == TmChangeKind::Removed)
        );
    }

    #[test]
    fn new_ids_are_stable_and_unique() {
        let item = json!({"name": "x"});
        let none = BTreeSet::new();
        let a = new_id(TmSection::Assets, &item, &none);
        assert_eq!(a, new_id(TmSection::Assets, &item, &none));
        assert!(a.starts_with("asset-"));
        let taken: BTreeSet<String> = [a.clone()].into();
        assert_eq!(new_id(TmSection::Assets, &item, &taken), format!("{a}-2"));
    }
}
