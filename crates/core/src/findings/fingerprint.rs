//! Finding, code-context and control fingerprints (§ 11.4, § 14.1, § 14.2). Every component is
//! resolved by the worker from the index, never taken from model text: [`resolve_key`] takes the
//! index rows (`repo::index::enclosing_unit`, `repo::index::sinks_at` on the cited lines) and the
//! CWE id, nothing else. Entry points are deliberately not part of identity.

use std::collections::BTreeMap;

use uuid::Uuid;

use super::canonical::FieldHasher;
use super::{FindingsError, FindingsResult, cwe};
use crate::repo::index::{CodeSinkRow, CodeUnitRow};

/// Sink kind and callee when the index has no sink on the cited lines (e.g. a missing
/// authorisation check, where the enclosing handler is the location).
pub const NO_SINK: &str = "none";

/// Enclosing name when the cited line lies outside every indexed unit.
pub const FILE_SCOPE: &str = "<file>";

/// Body hash of a frozen ref that no longer resolves in the current snapshot: it can never equal
/// a real hash, so a vanished unit always counts as a change (§ 14.2).
pub const UNRESOLVED: &str = "";

/// Components of the finding fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingKey<'a> {
    pub cwe_class: &'a str,
    /// Repository-relative path, normalised by [`normalise_path`].
    pub file_path: &'a str,
    /// Enclosing unit of the cited vulnerable line.
    pub qualified_name: &'a str,
    /// From the index `sink` record on the cited lines; `none` when there is none.
    pub sink_kind: &'a str,
    /// The dangerous API (`db.query`); `none` when there is no sink.
    pub sink_callee: &'a str,
}

/// [`FindingKey`] with owned components, as resolved from the index.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedKey {
    pub cwe_class: String,
    pub file_path: String,
    pub qualified_name: String,
    pub sink_kind: String,
    pub sink_callee: String,
    /// Body hash of the enclosing unit (input of the move match), `None` outside every unit.
    pub enclosing_body_hash: Option<String>,
}

impl ResolvedKey {
    pub fn as_key(&self) -> FindingKey<'_> {
        FindingKey {
            cwe_class: &self.cwe_class,
            file_path: &self.file_path,
            qualified_name: &self.qualified_name,
            sink_kind: &self.sink_kind,
            sink_callee: &self.sink_callee,
        }
    }

    pub fn fingerprint(&self) -> FindingsResult<String> {
        finding_fingerprint(&self.as_key())
    }

    /// What the secondary (move) match compares.
    pub fn move_key(&self) -> Option<MoveKey> {
        Some(MoveKey {
            cwe_class: self.cwe_class.clone(),
            sink_kind: self.sink_kind.clone(),
            enclosing_body_hash: self.enclosing_body_hash.clone()?,
            file_path: self.file_path.clone(),
            qualified_name: self.qualified_name.clone(),
        })
    }
}

/// Resolves the identity of a cited flaw from the index only.
///
/// - `cwe`: the claimed CWE id; only its equivalence class enters the identity;
/// - `file_path`: the cited file (normalised here);
/// - `enclosing`: the innermost index unit containing the cited vulnerable line;
/// - `sinks`: the index sink records on the cited lines. Only sinks of the enclosing unit count;
///   of several, the first by `(line, sink_kind, callee)` is taken, so the choice never depends on
///   the order the rows arrived in.
pub fn resolve_key(
    cwe: &str,
    file_path: &str,
    enclosing: Option<&CodeUnitRow>,
    sinks: &[CodeSinkRow],
) -> FindingsResult<ResolvedKey> {
    let cwe_class = cwe::class_of(cwe)?;
    let file_path = normalise_path(file_path)?;
    let sink = sinks
        .iter()
        .filter(|s| enclosing.is_none_or(|u| u.id == s.unit_id))
        .min_by(|a, b| (a.line, &a.sink_kind, &a.callee).cmp(&(b.line, &b.sink_kind, &b.callee)));
    let (sink_kind, sink_callee) = match sink {
        Some(s) => (
            s.sink_kind.clone(),
            s.callee
                .clone()
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| NO_SINK.to_string()),
        ),
        None => (NO_SINK.to_string(), NO_SINK.to_string()),
    };
    Ok(ResolvedKey {
        cwe_class,
        file_path,
        qualified_name: enclosing
            .map_or_else(|| FILE_SCOPE.to_string(), |u| u.qualified_name.clone()),
        sink_kind,
        sink_callee,
        enclosing_body_hash: enclosing.map(|u| u.body_hash.clone()),
    })
}

/// `sha256(cwe_class | path | qualified name | sink kind | sink callee)`, 32 hex characters.
/// Components are length-prefixed, so no character inside one can imitate a separator.
pub fn finding_fingerprint(key: &FindingKey<'_>) -> FindingsResult<String> {
    for (name, v) in [
        ("cwe_class", key.cwe_class),
        ("file_path", key.file_path),
        ("qualified_name", key.qualified_name),
        ("sink_kind", key.sink_kind),
        ("sink_callee", key.sink_callee),
    ] {
        if v.is_empty() {
            return Err(FindingsError::Invalid(format!(
                "empty fingerprint component {name}"
            )));
        }
    }
    let mut h = FieldHasher::new("css-finding-v1");
    h.field(key.cwe_class)
        .field(key.file_path)
        .field(key.qualified_name)
        .field(key.sink_kind)
        .field(key.sink_callee);
    let mut fp = h.finish();
    fp.truncate(32);
    Ok(fp)
}

/// Normalised repository path: forward slashes, no `./` or empty segments, no leading slash.
/// `..` segments, absolute paths and NUL are refused. The bytes are otherwise kept as the index
/// stores them (git paths are byte strings; Unicode normalisation could merge two distinct
/// files).
pub fn normalise_path(path: &str) -> FindingsResult<String> {
    if path.contains('\0') {
        return Err(FindingsError::Invalid("path contains NUL".into()));
    }
    let unified = path.replace('\\', "/");
    if unified.starts_with('/') || unified.as_bytes().get(1) == Some(&b':') {
        return Err(FindingsError::Invalid(format!("absolute path {path:?}")));
    }
    let mut parts = Vec::new();
    for seg in unified.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(FindingsError::Invalid(format!(
                    "path {path:?} leaves the repository"
                )));
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        return Err(FindingsError::Invalid("empty path".into()));
    }
    Ok(parts.join("/"))
}

/// The frozen ref of a unit (`findings.context_unit_refs`): `path#qualified_name`.
pub fn unit_ref(path: &str, qualified_name: &str) -> String {
    format!("{path}#{qualified_name}")
}

/// The frozen ref of a config region: `path#L<start>-L<end>`.
pub fn config_ref(path: &str, start_line: i32, end_line: i32) -> String {
    format!("{path}#L{start_line}-L{end_line}")
}

/// The frozen unit set in canonical form (sorted, without duplicates), as stored.
pub fn freeze_refs<I, S>(refs: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut v: Vec<String> = refs.into_iter().map(Into::into).collect();
    v.sort();
    v.dedup();
    v
}

/// Inputs of the code context fingerprint over the finding's frozen unit set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextInput {
    /// `body_hash` of every unit on the exploit path and of the sink unit's direct callers and
    /// callees, keyed by `unit_ref`. A frozen ref that no longer resolves is passed with
    /// [`UNRESOLVED`].
    pub unit_body_hashes: Vec<(String, String)>,
    pub control_fingerprints: Vec<String>,
    /// Content hashes of config files cited as evidence, keyed by path.
    pub config_hashes: Vec<(String, String)>,
    /// Indexer major version of the language tier.
    pub indexer_major: u32,
}

impl ContextInput {
    /// Recomputation over a stored frozen set: `resolved` maps the refs found in the current
    /// snapshot to their body hash; every other frozen ref is [`UNRESOLVED`]. Refs that resolve
    /// but are not frozen are ignored (a different exploit path is not a code change).
    pub fn over_frozen(
        frozen: &[String],
        resolved: &BTreeMap<String, String>,
        control_fingerprints: Vec<String>,
        config_hashes: Vec<(String, String)>,
        indexer_major: u32,
    ) -> Self {
        Self {
            unit_body_hashes: frozen
                .iter()
                .map(|r| {
                    let h = resolved
                        .get(r)
                        .cloned()
                        .unwrap_or_else(|| UNRESOLVED.to_string());
                    (r.clone(), h)
                })
                .collect(),
            control_fingerprints,
            config_hashes,
            indexer_major,
        }
    }
}

fn keyed(section: &str, items: &[(String, String)]) -> FindingsResult<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for (k, v) in items {
        if k.is_empty() {
            return Err(FindingsError::Invalid(format!("empty key in {section}")));
        }
        if let Some(prev) = m.insert(k.clone(), v.clone())
            && prev != *v
        {
            return Err(FindingsError::Invalid(format!(
                "{section}: {k} given twice with different hashes"
            )));
        }
    }
    Ok(m)
}

/// `sha256` over the inputs in canonical order (64 hex characters). The order of the inputs does
/// not matter; a ref given twice with different hashes is refused.
pub fn context_fingerprint(input: &ContextInput) -> FindingsResult<String> {
    let units = keyed("unit_body_hashes", &input.unit_body_hashes)?;
    let configs = keyed("config_hashes", &input.config_hashes)?;
    if units.is_empty() && configs.is_empty() {
        return Err(FindingsError::Invalid(
            "a code context needs at least one unit or config".into(),
        ));
    }
    let mut controls = input.control_fingerprints.clone();
    controls.sort();
    controls.dedup();
    let mut h = FieldHasher::new("css-context-v1");
    h.field(&input.indexer_major.to_string());
    h.field("units").field(&units.len().to_string());
    for (r, b) in &units {
        h.field(r).field(b);
    }
    h.field("controls").field(&controls.len().to_string());
    for c in &controls {
        h.field(c);
    }
    h.field("configs").field(&configs.len().to_string());
    for (p, c) in &configs {
        h.field(p).field(c);
    }
    Ok(h.finish())
}

/// `sha256(body hash of the control | body hash of every unit or region in applied_at)`. A
/// control protects only where it is applied, so `applied_at_hashes` may not be empty; its order
/// does not matter.
pub fn control_fingerprint(
    control_body_hash: &str,
    applied_at_hashes: &[String],
) -> FindingsResult<String> {
    if control_body_hash.is_empty() {
        return Err(FindingsError::Invalid("empty control body hash".into()));
    }
    let mut applied: Vec<&String> = applied_at_hashes.iter().collect();
    if applied.is_empty() || applied.iter().any(|h| h.is_empty()) {
        return Err(FindingsError::Invalid(
            "a control needs the hash of every place it is applied at".into(),
        ));
    }
    applied.sort();
    applied.dedup();
    let mut h = FieldHasher::new("css-control-v1");
    h.field(control_body_hash).field(&applied.len().to_string());
    for a in applied {
        h.field(a);
    }
    Ok(h.finish())
}

/// What the secondary match of § 14.1 compares when the fingerprint misses.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MoveKey {
    pub cwe_class: String,
    pub sink_kind: String,
    pub enclosing_body_hash: String,
    pub file_path: String,
    pub qualified_name: String,
}

/// The finding `new` moved from: same `cwe_class`, same sink kind and an enclosing unit with the
/// same body hash at a new path or name. `old` holds the open findings without a fingerprint hit,
/// keyed by id, with their enclosing unit resolved in the snapshot they were last seen in. Only an
/// unambiguous match counts: two candidates (e.g. identical trivial bodies) give `None`.
pub fn match_move(new: &MoveKey, old: &[(Uuid, MoveKey)]) -> Option<Uuid> {
    let mut hits = old.iter().filter(|(_, o)| {
        o.cwe_class == new.cwe_class
            && o.sink_kind == new.sink_kind
            && o.enclosing_body_hash == new.enclosing_body_hash
            && !o.enclosing_body_hash.is_empty()
            && (o.file_path != new.file_path || o.qualified_name != new.qualified_name)
    });
    let first = hits.next()?;
    if hits.next().is_some() {
        return None;
    }
    Some(first.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::UnitKind;

    fn unit(id: i64, qn: &str, body: &str) -> CodeUnitRow {
        CodeUnitRow {
            id,
            file_id: 1,
            kind: UnitKind::Function,
            name: qn.rsplit('.').next().unwrap().to_string(),
            qualified_name: qn.to_string(),
            start_line: Some(10),
            end_line: Some(40),
            start_byte: None,
            end_byte: None,
            body_hash: body.to_string(),
            exported: true,
            entry_distance: Some(1),
            context_hash: "c".into(),
        }
    }

    fn sink(unit_id: i64, line: i32, kind: &str, callee: Option<&str>) -> CodeSinkRow {
        CodeSinkRow {
            unit_id,
            line,
            sink_kind: kind.into(),
            callee: callee.map(Into::into),
            rule_id: "r".into(),
        }
    }

    #[test]
    fn fingerprint_shape_and_stability() {
        let u = unit(7, "users.findUser", "b1");
        let sinks = [sink(7, 20, "sql", Some("db.query"))];
        let a = resolve_key("CWE-89", "src/users.ts", Some(&u), &sinks).unwrap();
        let fp = a.fingerprint().unwrap();
        assert_eq!(fp.len(), 32);
        assert!(
            fp.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        // A CWE of the same class, another spelling of the path and unordered sink rows do not
        // change identity.
        let reordered = [sink(7, 20, "sql", Some("db.query"))];
        let b = resolve_key("CWE-564", "./src//users.ts", Some(&u), &reordered).unwrap();
        assert_eq!(b.fingerprint().unwrap(), fp);
        // Line numbers are not part of it: the same unit with moved lines.
        let mut moved_lines = u.clone();
        moved_lines.start_line = Some(110);
        let c = resolve_key(
            "CWE-89",
            "src/users.ts",
            Some(&moved_lines),
            &[sink(7, 120, "sql", Some("db.query"))],
        )
        .unwrap();
        assert_eq!(c.fingerprint().unwrap(), fp);
        // Each component does matter.
        for other in [
            resolve_key("CWE-79", "src/users.ts", Some(&u), &sinks),
            resolve_key("CWE-89", "src/user.ts", Some(&u), &sinks),
            resolve_key(
                "CWE-89",
                "src/users.ts",
                Some(&unit(7, "users.findAll", "b1")),
                &sinks,
            ),
            resolve_key(
                "CWE-89",
                "src/users.ts",
                Some(&u),
                &[sink(7, 20, "sql", Some("db.raw"))],
            ),
            resolve_key("CWE-89", "src/users.ts", Some(&u), &[]),
        ] {
            assert_ne!(other.unwrap().fingerprint().unwrap(), fp);
        }
    }

    #[test]
    fn identity_is_independent_of_the_entry_point_a_model_names() {
        // Two runs cite the same shared sink reached from different entry points: the key has no
        // entry-point component at all, so both resolve to one finding.
        let u = unit(3, "db.runQuery", "b");
        let s = [sink(3, 15, "sql", Some("pool.query"))];
        let via_admin = resolve_key("CWE-89", "src/db.ts", Some(&u), &s).unwrap();
        let via_public = resolve_key("CWE-89", "src/db.ts", Some(&u), &s).unwrap();
        assert_eq!(
            via_admin.fingerprint().unwrap(),
            via_public.fingerprint().unwrap()
        );
    }

    #[test]
    fn sink_choice_is_deterministic_and_scoped_to_the_enclosing_unit() {
        let u = unit(1, "a.f", "b");
        let s1 = [
            sink(2, 5, "exec", Some("child.exec")),
            sink(1, 9, "sql", Some("db.query")),
            sink(1, 7, "sql", Some("db.raw")),
        ];
        let mut s2 = s1.clone();
        s2.reverse();
        let a = resolve_key("CWE-89", "a.ts", Some(&u), &s1).unwrap();
        let b = resolve_key("CWE-89", "a.ts", Some(&u), &s2).unwrap();
        assert_eq!(a, b);
        assert_eq!(
            (a.sink_kind.as_str(), a.sink_callee.as_str()),
            ("sql", "db.raw")
        );
        // No sink, no callee, no enclosing unit.
        let none = resolve_key("CWE-862", "a.ts", None, &[sink(1, 3, "authz", None)]).unwrap();
        assert_eq!(none.qualified_name, FILE_SCOPE);
        assert_eq!(none.sink_callee, NO_SINK);
        assert!(none.move_key().is_none());
    }

    #[test]
    fn paths() {
        assert_eq!(normalise_path("./a\\b//c/./d.ts").unwrap(), "a/b/c/d.ts");
        for bad in ["", "/etc/passwd", "a/../../b", "..", "C:/x", "a\0b", "./"] {
            assert!(normalise_path(bad).is_err(), "{bad:?}");
        }
        // Bytes are kept: NFC and NFD spellings stay distinct files.
        assert_ne!(
            normalise_path("caf\u{e9}.ts").unwrap(),
            normalise_path("cafe\u{301}.ts").unwrap()
        );
    }

    #[test]
    fn components_cannot_forge_each_other() {
        let a = FindingKey {
            cwe_class: "x",
            file_path: "a|b",
            qualified_name: "c",
            sink_kind: "none",
            sink_callee: "none",
        };
        let b = FindingKey {
            cwe_class: "x",
            file_path: "a",
            qualified_name: "b|c",
            sink_kind: "none",
            sink_callee: "none",
        };
        assert_ne!(
            finding_fingerprint(&a).unwrap(),
            finding_fingerprint(&b).unwrap()
        );
        let empty = FindingKey {
            qualified_name: "",
            ..a
        };
        assert!(finding_fingerprint(&empty).is_err());
    }

    fn ctx(units: &[(&str, &str)]) -> ContextInput {
        ContextInput {
            unit_body_hashes: units
                .iter()
                .map(|(r, h)| (r.to_string(), h.to_string()))
                .collect(),
            control_fingerprints: vec!["c1".into()],
            config_hashes: vec![],
            indexer_major: 1,
        }
    }

    #[test]
    fn context_fingerprint_is_canonical() {
        let a = context_fingerprint(&ctx(&[("a#f", "1"), ("b#g", "2")])).unwrap();
        let b = context_fingerprint(&ctx(&[("b#g", "2"), ("a#f", "1"), ("a#f", "1")])).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert_ne!(
            a,
            context_fingerprint(&ctx(&[("a#f", "1"), ("b#g", "3")])).unwrap()
        );
        let mut other_major = ctx(&[("a#f", "1"), ("b#g", "2")]);
        other_major.indexer_major = 2;
        assert_ne!(a, context_fingerprint(&other_major).unwrap());
        let mut no_control = ctx(&[("a#f", "1"), ("b#g", "2")]);
        no_control.control_fingerprints.clear();
        assert_ne!(a, context_fingerprint(&no_control).unwrap());
        assert!(context_fingerprint(&ctx(&[("a#f", "1"), ("a#f", "2")])).is_err());
        assert!(context_fingerprint(&ContextInput::default()).is_err());
    }

    #[test]
    fn frozen_set_ignores_a_different_exploit_path_on_unchanged_code() {
        let frozen = freeze_refs(["src/b.ts#b.g", "src/a.ts#a.f", "src/a.ts#a.f"]);
        assert_eq!(frozen, ["src/a.ts#a.f", "src/b.ts#b.g"]);
        let snapshot1: BTreeMap<String, String> = [("src/a.ts#a.f", "1"), ("src/b.ts#b.g", "2")]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let at_verdict = context_fingerprint(&ContextInput::over_frozen(
            &frozen,
            &snapshot1,
            vec![],
            vec![],
            1,
        ))
        .unwrap();
        // Next scan: the Critic describes a path through another unit; the code of the frozen
        // units is unchanged, so the recomputed fingerprint is identical.
        let mut snapshot2 = snapshot1.clone();
        snapshot2.insert("src/c.ts#c.h".into(), "9".into());
        let later = context_fingerprint(&ContextInput::over_frozen(
            &frozen,
            &snapshot2,
            vec![],
            vec![],
            1,
        ))
        .unwrap();
        assert_eq!(later, at_verdict);
        // A frozen unit changed: different.
        let mut changed = snapshot1.clone();
        changed.insert("src/b.ts#b.g".into(), "2x".into());
        assert_ne!(
            context_fingerprint(&ContextInput::over_frozen(
                &frozen,
                &changed,
                vec![],
                vec![],
                1
            ))
            .unwrap(),
            at_verdict
        );
        // A frozen unit vanished: different.
        let mut gone = snapshot1.clone();
        gone.remove("src/b.ts#b.g");
        assert_ne!(
            context_fingerprint(&ContextInput::over_frozen(
                &frozen,
                &gone,
                vec![],
                vec![],
                1
            ))
            .unwrap(),
            at_verdict
        );
    }

    #[test]
    fn control_fingerprint_covers_where_the_control_is_applied() {
        let route = "route-registration-hash".to_string();
        let fp = control_fingerprint("requireAdmin-body", std::slice::from_ref(&route)).unwrap();
        assert_eq!(fp.len(), 64);
        // The control itself unchanged, but removed from the route registration (the
        // registration's body hash changes): the fingerprint changes.
        let without = control_fingerprint(
            "requireAdmin-body",
            &["route-registration-hash-2".to_string()],
        )
        .unwrap();
        assert_ne!(fp, without);
        // Order of application sites does not matter.
        let a = control_fingerprint("c", &["x".into(), "y".into()]).unwrap();
        let b = control_fingerprint("c", &["y".into(), "x".into()]).unwrap();
        assert_eq!(a, b);
        assert!(control_fingerprint("c", &[]).is_err());
        assert!(control_fingerprint("", &["x".into()]).is_err());
    }

    #[test]
    fn move_matching() {
        let old_key = MoveKey {
            cwe_class: "sql_injection".into(),
            sink_kind: "sql".into(),
            enclosing_body_hash: "body".into(),
            file_path: "src/old.ts".into(),
            qualified_name: "old.find".into(),
        };
        let id = Uuid::new_v4();
        let renamed = MoveKey {
            file_path: "src/new.ts".into(),
            qualified_name: "repo.find".into(),
            ..old_key.clone()
        };
        assert_eq!(match_move(&renamed, &[(id, old_key.clone())]), Some(id));
        // Same place is not a move; another class, sink kind or body is not the same flaw.
        assert_eq!(match_move(&old_key, &[(id, old_key.clone())]), None);
        for other in [
            MoveKey {
                cwe_class: "xss".into(),
                ..renamed.clone()
            },
            MoveKey {
                sink_kind: "exec".into(),
                ..renamed.clone()
            },
            MoveKey {
                enclosing_body_hash: "other".into(),
                ..renamed.clone()
            },
        ] {
            assert_eq!(match_move(&other, &[(id, old_key.clone())]), None);
        }
        // Ambiguous: two old findings with the same body.
        let twin = MoveKey {
            file_path: "src/twin.ts".into(),
            ..old_key.clone()
        };
        assert_eq!(
            match_move(&renamed, &[(id, old_key), (Uuid::new_v4(), twin)]),
            None
        );
    }
}
