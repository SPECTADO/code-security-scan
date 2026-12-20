//! Cross-file resolution: import edges, call / dispatch / name_only edges, entry points (with
//! library mode), reachability (`entry_distance`) and context hashes (docs/design/stage2.md
//! § 8.2, § 14.2).

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::fsutil::{dir_of, file_stem};
use crate::lang::go::{CALL_QUAL, default_alias};
use crate::model::{
    Callee, ClassKind, EntryCand, ExportTarget, FileSummary, GoType, HandlerRef, ImportKind, Lang,
    ObjMember, ObjRef, Recv, TyExpr, TypeRef,
};
use crate::resolve::Resolver;
use crate::{EdgeKind, EntryPointKind, Tier, UnitKind};

pub(crate) struct FileIn {
    pub path: String,
    pub tier: Tier,
    pub is_test: bool,
    pub sum: Option<FileSummary>,
}

pub(crate) struct ResolvedEntry {
    pub file: usize,
    pub unit: usize,
    pub kind: EntryPointKind,
    pub framework: Option<String>,
    pub http_method: Option<String>,
    pub route: Option<String>,
    pub rule_id: String,
}

/// (caller, callee, kind) with units as (file, unit) pairs.
pub(crate) type GraphEdge = ((usize, usize), (usize, usize), EdgeKind);

pub(crate) struct GraphOut {
    pub edges: Vec<GraphEdge>,
    pub entries: Vec<ResolvedEntry>,
    pub distance: Vec<Vec<Option<u32>>>,
    pub context: Vec<Vec<String>>,
}

type UKey = (usize, usize);
type ClassKey = (usize, String);

#[derive(Debug, Clone)]
enum Sym {
    Unit(UKey),
    Class(ClassKey),
    Object(usize, String),
    Module(usize),
}

const GO_BUILTINS: &[&str] = &[
    "append", "cap", "clear", "close", "complex", "copy", "delete", "imag", "len", "make", "max",
    "min", "new", "panic", "print", "println", "real", "recover", "string", "int", "int8", "int16",
    "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte", "rune",
    "float32", "float64", "bool", "error", "any",
];

struct G<'a> {
    files: &'a [FileIn],
    res: &'a Resolver,
    max_candidates: usize,
    /// Per file: unit name -> unit indices (no module units).
    names: Vec<HashMap<String, Vec<usize>>>,
    /// Per TS file: specifier -> resolved file.
    ts_specs: Vec<HashMap<String, usize>>,
    /// Per file: files whose units it may call by name (imports, same package or module).
    neighbours: Vec<Vec<usize>>,
    /// Go: directory -> files (summarised Go files).
    go_dirs: HashMap<String, Vec<usize>>,
    /// Go, per file: package alias -> directory in the repository; external aliases map to None.
    go_aliases: Vec<HashMap<String, Option<String>>>,
    /// TS class key -> direct subclasses / implementors.
    ts_subs: HashMap<ClassKey, Vec<ClassKey>>,
    go_impl_cache: HashMap<(String, String), Vec<(String, String)>>,
}

pub(crate) fn build(files: &[FileIn], res: &Resolver, max_candidates: usize) -> GraphOut {
    let mut g = G {
        files,
        res,
        max_candidates,
        names: Vec::with_capacity(files.len()),
        ts_specs: vec![HashMap::new(); files.len()],
        neighbours: vec![Vec::new(); files.len()],
        go_dirs: HashMap::new(),
        go_aliases: vec![HashMap::new(); files.len()],
        ts_subs: HashMap::new(),
        go_impl_cache: HashMap::new(),
    };
    for f in files {
        let mut m: HashMap<String, Vec<usize>> = HashMap::new();
        if let Some(s) = &f.sum {
            for (i, u) in s.units.iter().enumerate() {
                if i == 0 || matches!(u.kind, UnitKind::Module | UnitKind::File) {
                    continue;
                }
                m.entry(u.name.clone()).or_default().push(i);
            }
        }
        g.names.push(m);
    }
    g.prepare();
    let mut edges: Vec<(UKey, UKey, EdgeKind)> = Vec::new();
    g.import_edges(&mut edges);
    g.call_edges(&mut edges);
    let mut entries = g.entries();
    g.library_mode(&mut entries);
    // Dedupe edges; a name_only edge is dropped when a resolved edge links the same pair.
    let mut seen: HashSet<(UKey, UKey, EdgeKind)> = HashSet::new();
    let resolved: HashSet<(UKey, UKey)> = edges
        .iter()
        .filter(|e| matches!(e.2, EdgeKind::Call | EdgeKind::Dispatch))
        .map(|e| (e.0, e.1))
        .collect();
    edges.retain(|e| {
        if e.2 == EdgeKind::NameOnly && resolved.contains(&(e.0, e.1)) {
            return false;
        }
        seen.insert(*e)
    });
    edges.sort();
    let mut ent_seen = HashSet::new();
    entries.retain(|e| {
        ent_seen.insert((
            e.file,
            e.unit,
            e.kind as u8,
            e.http_method.clone(),
            e.route.clone(),
            e.rule_id.clone(),
        ))
    });
    let distance = g.distances(&edges, &entries);
    let context = g.contexts(&edges);
    GraphOut {
        edges,
        entries,
        distance,
        context,
    }
}

impl<'a> G<'a> {
    fn sum(&self, f: usize) -> Option<&'a FileSummary> {
        self.files[f].sum.as_ref()
    }

    fn lang(&self, f: usize) -> Option<Lang> {
        self.sum(f).map(|s| s.lang)
    }

    fn has_units(&self, f: usize) -> bool {
        self.sum(f)
            .map(|s| s.lang != Lang::Text && !s.units.is_empty())
            .unwrap_or(false)
    }

    // -----------------------------------------------------------------------------------------
    // Preparation: import maps, neighbours, class hierarchy

    fn prepare(&mut self) {
        let n = self.files.len();
        // Go directories.
        for f in 0..n {
            if self.lang(f) == Some(Lang::Go) {
                let d = dir_of(&self.files[f].path).to_string();
                self.go_dirs.entry(d).or_default().push(f);
            }
        }
        // Kotlin packages, Swift modules, Rust module paths.
        let mut kt_pkgs: HashMap<String, Vec<usize>> = HashMap::new();
        let mut swift_mods: HashMap<String, Vec<usize>> = HashMap::new();
        let mut rust_mods: HashMap<(String, Vec<String>), usize> = HashMap::new();
        for f in 0..n {
            let Some(s) = self.sum(f) else { continue };
            match s.lang {
                Lang::Kotlin => {
                    let p = s
                        .basic
                        .as_ref()
                        .and_then(|b| b.package.clone())
                        .unwrap_or_default();
                    kt_pkgs.entry(p).or_default().push(f);
                }
                Lang::Swift => {
                    swift_mods
                        .entry(crate::lang::basic::swift_module(&self.files[f].path))
                        .or_default()
                        .push(f);
                }
                Lang::Rust => {
                    let path = &self.files[f].path;
                    let krate = self.res.cargo_dir(path).unwrap_or("").to_string();
                    rust_mods
                        .entry((krate, crate::lang::basic::rust_module_segments(path)))
                        .or_insert(f);
                }
                _ => {}
            }
        }
        for f in 0..n {
            let Some(s) = self.sum(f) else { continue };
            let path = self.files[f].path.clone();
            let mut nb: BTreeSet<usize> = BTreeSet::new();
            match s.lang {
                l if l.is_ts_family() => {
                    if let Some(ts) = &s.ts {
                        for spec in &ts.specs {
                            if let Some(t) = self.res.resolve_ts(&path, spec)
                                && t != f
                            {
                                self.ts_specs[f].insert(spec.clone(), t);
                                nb.insert(t);
                            }
                        }
                        for st in &ts.star_exports {
                            if let Some(t) = self.res.resolve_ts(&path, st) {
                                self.ts_specs[f].insert(st.clone(), t);
                            }
                        }
                        for b in ts.imports.values() {
                            if let Some(t) = self.res.resolve_ts(&path, &b.spec) {
                                self.ts_specs[f].insert(b.spec.clone(), t);
                            }
                        }
                    }
                }
                Lang::Go => {
                    let d = dir_of(&path).to_string();
                    for &o in self.go_dirs.get(&d).into_iter().flatten() {
                        if o != f {
                            nb.insert(o);
                        }
                    }
                    if let Some(go) = &s.go {
                        let mut aliases = HashMap::new();
                        for (alias, ipath) in &go.imports {
                            if alias.as_deref() == Some("_") || alias.as_deref() == Some(".") {
                                continue;
                            }
                            match self.res.resolve_go(ipath) {
                                Some(dir) if self.go_dirs.contains_key(&dir) => {
                                    let pkg_name = self.go_dirs[&dir]
                                        .iter()
                                        .find_map(|x| {
                                            self.sum(*x)
                                                .and_then(|s| s.go.as_ref())
                                                .map(|g| g.package.clone())
                                        })
                                        .unwrap_or_else(|| default_alias(ipath));
                                    let a = alias.clone().unwrap_or(pkg_name);
                                    for &o in &self.go_dirs[&dir] {
                                        if !self.files[o].is_test {
                                            nb.insert(o);
                                        }
                                    }
                                    aliases.insert(a, Some(dir));
                                }
                                _ => {
                                    let a = alias.clone().unwrap_or_else(|| default_alias(ipath));
                                    aliases.insert(a, None);
                                }
                            }
                        }
                        self.go_aliases[f] = aliases;
                    }
                }
                Lang::Kotlin => {
                    let b = s.basic.as_ref();
                    let p = b.and_then(|b| b.package.clone()).unwrap_or_default();
                    for &o in kt_pkgs.get(&p).into_iter().flatten() {
                        if o != f {
                            nb.insert(o);
                        }
                    }
                    for imp in b.map(|b| b.imports.clone()).unwrap_or_default() {
                        let (pkg, last) = match imp.rsplit_once('.') {
                            Some((p, l)) => (p.to_string(), l.to_string()),
                            None => (String::new(), imp.clone()),
                        };
                        if last == "*" {
                            for &o in kt_pkgs.get(&pkg).into_iter().flatten() {
                                nb.insert(o);
                            }
                            continue;
                        }
                        let mut found = false;
                        for &o in kt_pkgs.get(&pkg).into_iter().flatten() {
                            let os = self.sum(o).unwrap();
                            let declares = os
                                .basic
                                .as_ref()
                                .map(|b| b.type_names.contains(&last))
                                .unwrap_or(false);
                            if declares
                                || file_stem(&self.files[o].path) == last
                                || self.names[o].contains_key(&last)
                            {
                                nb.insert(o);
                                found = true;
                            }
                        }
                        if !found {
                            for &o in kt_pkgs.get(&imp).into_iter().flatten() {
                                nb.insert(o);
                            }
                        }
                    }
                }
                Lang::Swift => {
                    let m = crate::lang::basic::swift_module(&path);
                    for &o in swift_mods.get(&m).into_iter().flatten() {
                        if o != f {
                            nb.insert(o);
                        }
                    }
                    for imp in s
                        .basic
                        .as_ref()
                        .map(|b| b.imports.clone())
                        .unwrap_or_default()
                    {
                        for &o in swift_mods.get(&imp).into_iter().flatten() {
                            nb.insert(o);
                        }
                    }
                }
                Lang::Rust => {
                    let krate = self.res.cargo_dir(&path).unwrap_or("").to_string();
                    let segs = crate::lang::basic::rust_module_segments(&path);
                    let b = s.basic.as_ref();
                    for m in b.map(|b| b.mods.clone()).unwrap_or_default() {
                        let mut child = segs.clone();
                        child.push(m);
                        if let Some(&o) = rust_mods.get(&(krate.clone(), child)) {
                            nb.insert(o);
                        }
                    }
                    for u in b.map(|b| b.imports.clone()).unwrap_or_default() {
                        let parts: Vec<String> = u.split("::").map(str::to_string).collect();
                        let target: Vec<String> = match parts.first().map(String::as_str) {
                            Some("crate") => parts[1..].to_vec(),
                            Some("self") => [segs.clone(), parts[1..].to_vec()].concat(),
                            Some("super") => {
                                let mut p = segs.clone();
                                p.pop();
                                [p, parts[1..].to_vec()].concat()
                            }
                            // A path relative to the current module (`use handlers::x` in
                            // the crate root, Rust 2018); external crates match nothing.
                            _ => [segs.clone(), parts.clone()].concat(),
                        };
                        // Longest module prefix that is a file.
                        for len in (0..=target.len()).rev() {
                            if let Some(&o) =
                                rust_mods.get(&(krate.clone(), target[..len].to_vec()))
                            {
                                if o != f {
                                    nb.insert(o);
                                }
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
            self.neighbours[f] = nb.into_iter().collect();
        }
        // TS class hierarchy.
        let mut subs: HashMap<ClassKey, Vec<ClassKey>> = HashMap::new();
        for f in 0..n {
            let Some(ts) = self.sum(f).and_then(|s| s.ts.as_ref()) else {
                continue;
            };
            let mut names: Vec<&String> = ts.classes.keys().collect();
            names.sort();
            for cname in names {
                let ci = &ts.classes[cname];
                for sup in ci.extends.iter().chain(&ci.implements) {
                    if let Some(k) = self.ts_type(f, sup, 0) {
                        subs.entry(k).or_default().push((f, cname.clone()));
                    }
                }
            }
        }
        self.ts_subs = subs;
    }

    fn import_edges(&self, edges: &mut Vec<(UKey, UKey, EdgeKind)>) {
        for f in 0..self.files.len() {
            if !self.has_units(f) {
                continue;
            }
            let targets: BTreeSet<usize> = match self.lang(f) {
                Some(l) if l.is_ts_family() => self.ts_specs[f].values().copied().collect(),
                Some(Lang::Go) => self.go_aliases[f]
                    .values()
                    .flatten()
                    .flat_map(|d| self.go_dirs.get(d).cloned().unwrap_or_default())
                    .filter(|o| !self.files[*o].is_test)
                    .take(64 * 8)
                    .collect(),
                Some(Lang::Rust | Lang::Kotlin | Lang::Swift) => {
                    self.neighbours[f].iter().copied().collect()
                }
                _ => BTreeSet::new(),
            };
            for t in targets {
                if t != f && self.has_units(t) {
                    edges.push(((f, 0), (t, 0), EdgeKind::Import));
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // TypeScript symbols

    fn ts_local(&self, f: usize, scope: Option<usize>, name: &str, depth: usize) -> Option<Sym> {
        if depth > 16 {
            return None;
        }
        let s = self.sum(f)?;
        let ts = s.ts.as_ref()?;
        let mut u = scope.filter(|x| *x != 0);
        while let Some(x) = u {
            if let Some(&t) = ts.scope.get(&(Some(x), name.to_string())) {
                return Some(Sym::Unit((f, t)));
            }
            u = s.units[x].parent;
        }
        if let Some(&t) = ts.scope.get(&(None, name.to_string())) {
            return Some(Sym::Unit((f, t)));
        }
        if ts.classes.contains_key(name) {
            return Some(Sym::Class((f, name.to_string())));
        }
        if ts.objects.contains_key(name) {
            return Some(Sym::Object(f, name.to_string()));
        }
        let b = ts.imports.get(name)?;
        let t = *self.ts_specs[f].get(&b.spec)?;
        match &b.kind {
            ImportKind::Named(n) => self.ts_export(t, n, depth + 1),
            ImportKind::Default => self.ts_export(t, "default", depth + 1),
            ImportKind::Namespace | ImportKind::CjsWhole => Some(Sym::Module(t)),
        }
    }

    fn ts_export(&self, f: usize, name: &str, depth: usize) -> Option<Sym> {
        if depth > 16 {
            return None;
        }
        let ts = self.sum(f)?.ts.as_ref()?;
        if let Some(t) = ts.exports.get(name) {
            return match t {
                ExportTarget::Local(l) => self.ts_local(f, None, l, depth + 1),
                ExportTarget::Unit(u) => Some(Sym::Unit((f, *u))),
                ExportTarget::Reexport { spec, name } => {
                    let target = *self.ts_specs[f].get(spec)?;
                    if name == "*" {
                        Some(Sym::Module(target))
                    } else {
                        self.ts_export(target, name, depth + 1)
                    }
                }
                ExportTarget::Callee(c) => self.ts_callee_sym(f, 0, c, depth + 1),
            };
        }
        for st in &ts.star_exports {
            if let Some(&t) = self.ts_specs[f].get(st)
                && let Some(s) = self.ts_export(t, name, depth + 1)
            {
                return Some(s);
            }
        }
        // CommonJS `module.exports = obj` / class: members of the default export.
        if name != "default"
            && let Some(d) = ts.exports.get("default")
            && !matches!(d, ExportTarget::Unit(_))
            && let Some(sym) = self.ts_export(f, "default", depth + 1)
        {
            return self
                .ts_member(&sym, name, depth + 1)
                .into_iter()
                .next()
                .map(|(k, _)| Sym::Unit(k));
        }
        // Top-level declarations are visible through `require()` too.
        if ts.exports.is_empty() && ts.star_exports.is_empty() {
            return self.ts_local(f, None, name, depth + 1);
        }
        None
    }

    fn ts_callee_sym(&self, f: usize, unit: usize, c: &Callee, depth: usize) -> Option<Sym> {
        match c {
            Callee::Name(n) => self.ts_local(f, Some(unit), n, depth),
            Callee::Member {
                recv: Recv::Var(v),
                name,
            } => {
                let base = self.ts_local(f, Some(unit), v, depth)?;
                self.ts_member(&base, name, depth)
                    .into_iter()
                    .next()
                    .map(|(k, _)| Sym::Unit(k))
            }
            _ => None,
        }
    }

    fn ts_class(&self, k: &ClassKey) -> Option<&'a crate::model::ClassInfo> {
        self.sum(k.0)?.ts.as_ref()?.classes.get(&k.1)
    }

    fn ts_type(&self, f: usize, t: &TypeRef, depth: usize) -> Option<ClassKey> {
        if depth > 16 {
            return None;
        }
        let sym = match &t.qual {
            Some(q) => match self.ts_local(f, None, q, depth + 1)? {
                Sym::Module(m) => self.ts_export(m, &t.name, depth + 1)?,
                _ => return None,
            },
            None => self.ts_local(f, None, &t.name, depth + 1)?,
        };
        match sym {
            Sym::Class(k) => Some(k),
            _ => None,
        }
    }

    /// Method `m` of class `k` or its ancestors.
    fn ts_find_method(&self, k: &ClassKey, m: &str, depth: usize) -> Option<UKey> {
        if depth > 12 {
            return None;
        }
        let ci = self.ts_class(k)?;
        if let Some(&u) = ci.methods.get(m) {
            return Some((k.0, u));
        }
        for sup in &ci.extends {
            if let Some(sk) = self.ts_type(k.0, sup, depth + 1)
                && let Some(u) = self.ts_find_method(&sk, m, depth + 1)
            {
                return Some(u);
            }
        }
        None
    }

    fn ts_implementors(&self, k: &ClassKey) -> Vec<ClassKey> {
        let mut out = Vec::new();
        let mut seen: HashSet<ClassKey> = HashSet::new();
        let mut stack = vec![k.clone()];
        while let Some(c) = stack.pop() {
            for s in self.ts_subs.get(&c).into_iter().flatten() {
                if seen.insert(s.clone()) && out.len() < 256 {
                    out.push(s.clone());
                    stack.push(s.clone());
                }
            }
        }
        out.sort();
        out
    }

    /// Targets of calling `m` on a value of class type `k`.
    fn ts_typed(&self, k: &ClassKey, m: &str) -> Vec<(UKey, EdgeKind)> {
        let Some(ci) = self.ts_class(k) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let concrete = self.ts_find_method(k, m, 0);
        let polymorphic = ci.kind == ClassKind::Interface
            || (ci.kind == ClassKind::Abstract
                && (concrete.is_none() || ci.abstract_methods.iter().any(|x| x == m)));
        if let Some(u) = concrete {
            out.push((u, EdgeKind::Call));
        }
        if polymorphic {
            for sub in self.ts_implementors(k) {
                if let Some(sc) = self.ts_class(&sub) {
                    if let Some(&u) = sc.methods.get(m) {
                        out.push(((sub.0, u), EdgeKind::Dispatch));
                    } else if sc.kind == ClassKind::Class
                        && let Some(u) = self.ts_find_method(&sub, m, 0)
                    {
                        out.push((u, EdgeKind::Dispatch));
                    }
                }
            }
        }
        out
    }

    /// Member `name` of a symbol (module export, static/instance method, object key).
    fn ts_member(&self, base: &Sym, name: &str, depth: usize) -> Vec<(UKey, EdgeKind)> {
        if depth > 16 {
            return Vec::new();
        }
        match base {
            Sym::Module(t) => match self.ts_export(*t, name, depth + 1) {
                Some(Sym::Unit(k)) => vec![(k, EdgeKind::Call)],
                Some(Sym::Class(c)) => self
                    .ts_find_method(&c, "constructor", 0)
                    .map(|k| vec![(k, EdgeKind::Call)])
                    .unwrap_or_default(),
                _ => Vec::new(),
            },
            Sym::Class(c) => self.ts_typed(c, name),
            Sym::Object(of, key) => self.ts_object_member(*of, key, name, depth + 1),
            Sym::Unit(_) => Vec::new(),
        }
    }

    fn ts_object_member(
        &self,
        f: usize,
        key: &str,
        path: &str,
        depth: usize,
    ) -> Vec<(UKey, EdgeKind)> {
        let Some(ts) = self.sum(f).and_then(|s| s.ts.as_ref()) else {
            return Vec::new();
        };
        for (p, m) in ts.objects.get(key).into_iter().flatten() {
            if p == path {
                return match m {
                    ObjMember::Unit(u) => vec![((f, *u), EdgeKind::Call)],
                    ObjMember::Ref(c) => self.ts_targets(f, 0, c, depth + 1),
                };
            }
        }
        Vec::new()
    }

    /// Type of a variable visible from `unit` (unit chain, then module variables).
    fn ts_var_type(&self, f: usize, unit: usize, v: &str) -> Option<&'a TypeRef> {
        let s = self.sum(f)?;
        let mut u = Some(unit).filter(|x| *x != 0);
        while let Some(x) = u {
            if let Some(t) = s.units[x].vars.get(v) {
                return Some(t);
            }
            u = s.units[x].parent;
        }
        s.ts.as_ref()?.top_vars.get(v)
    }

    fn ts_owner_class(&self, f: usize, unit: usize) -> Option<ClassKey> {
        let s = self.sum(f)?;
        let mut u = Some(unit).filter(|x| *x != 0);
        while let Some(x) = u {
            if let Some(o) = &s.units[x].owner {
                return Some((f, o.clone()));
            }
            u = s.units[x].parent;
        }
        None
    }

    fn ts_targets(&self, f: usize, unit: usize, c: &Callee, depth: usize) -> Vec<(UKey, EdgeKind)> {
        if depth > 16 {
            return Vec::new();
        }
        match c {
            Callee::Name(n) => match self.ts_local(f, Some(unit), n, depth + 1) {
                Some(Sym::Unit(k)) => vec![(k, EdgeKind::Call)],
                Some(Sym::Class(k)) => self
                    .ts_find_method(&k, "constructor", 0)
                    .map(|u| vec![(u, EdgeKind::Call)])
                    .unwrap_or_default(),
                _ => Vec::new(),
            },
            Callee::New(t) => self
                .ts_type(f, t, 0)
                .and_then(|k| self.ts_find_method(&k, "constructor", 0))
                .map(|u| vec![(u, EdgeKind::Call)])
                .unwrap_or_default(),
            Callee::SuperCtor => self
                .ts_owner_class(f, unit)
                .and_then(|k| {
                    let ci = self.ts_class(&k)?;
                    let sup = self.ts_type(f, ci.extends.first()?, 0)?;
                    self.ts_find_method(&sup, "constructor", 0)
                })
                .map(|u| vec![(u, EdgeKind::Call)])
                .unwrap_or_default(),
            Callee::Member { recv, name } => match recv {
                Recv::This => self
                    .ts_owner_class(f, unit)
                    .map(|k| self.ts_typed(&k, name))
                    .unwrap_or_default(),
                Recv::Super => self
                    .ts_owner_class(f, unit)
                    .and_then(|k| {
                        let ci = self.ts_class(&k)?;
                        let sup = self.ts_type(f, ci.extends.first()?, 0)?;
                        self.ts_find_method(&sup, name, 0)
                    })
                    .map(|u| vec![(u, EdgeKind::Call)])
                    .unwrap_or_default(),
                Recv::ThisField(fl) => {
                    let Some(k) = self.ts_owner_class(f, unit) else {
                        return Vec::new();
                    };
                    let ty = self.ts_field_type(&k, fl, 0);
                    match ty.and_then(|(cf, t)| self.ts_type(cf, &t, 0)) {
                        Some(ck) => self.ts_typed(&ck, name),
                        None => Vec::new(),
                    }
                }
                Recv::Var(v) => {
                    if let Some(t) = self.ts_var_type(f, unit, v) {
                        if let Some(k) = self.ts_type(f, t, 0) {
                            return self.ts_typed(&k, name);
                        }
                        return Vec::new();
                    }
                    match self.ts_local(f, Some(unit), v, depth + 1) {
                        Some(sym) => self.ts_member(&sym, name, depth + 1),
                        None => Vec::new(),
                    }
                }
                Recv::Field(v, fl) => {
                    if let Some(t) = self.ts_var_type(f, unit, v) {
                        if let Some(k) = self.ts_type(f, t, 0)
                            && let Some((cf, ft)) = self.ts_field_type(&k, fl, 0)
                            && let Some(ck) = self.ts_type(cf, &ft, 0)
                        {
                            return self.ts_typed(&ck, name);
                        }
                        return Vec::new();
                    }
                    match self.ts_local(f, Some(unit), v, depth + 1) {
                        Some(Sym::Object(of, key)) => {
                            self.ts_object_member(of, &key, &format!("{fl}.{name}"), depth + 1)
                        }
                        Some(Sym::Module(m)) => match self.ts_export(m, fl, depth + 1) {
                            Some(sym) => self.ts_member(&sym, name, depth + 1),
                            None => Vec::new(),
                        },
                        _ => Vec::new(),
                    }
                }
                Recv::Type(t) => self
                    .ts_type(f, t, 0)
                    .map(|k| self.ts_typed(&k, name))
                    .unwrap_or_default(),
                Recv::Chain(_) | Recv::Unknown => Vec::new(),
            },
        }
    }

    fn ts_field_type(&self, k: &ClassKey, fl: &str, depth: usize) -> Option<(usize, TypeRef)> {
        if depth > 8 {
            return None;
        }
        let ci = self.ts_class(k)?;
        if let Some(t) = ci.fields.get(fl) {
            return Some((k.0, t.clone()));
        }
        for sup in &ci.extends {
            if let Some(sk) = self.ts_type(k.0, sup, depth + 1)
                && let Some(r) = self.ts_field_type(&sk, fl, depth + 1)
            {
                return Some(r);
            }
        }
        None
    }

    // -----------------------------------------------------------------------------------------
    // Go symbols

    fn go_dir(&self, f: usize) -> String {
        dir_of(&self.files[f].path).to_string()
    }

    fn go_func(&self, dir: &str, name: &str, caller_test: bool) -> Vec<UKey> {
        let mut out = Vec::new();
        for &o in self.go_dirs.get(dir).into_iter().flatten() {
            if self.files[o].is_test && !caller_test {
                continue;
            }
            if let Some(&u) = self
                .sum(o)
                .and_then(|s| s.go.as_ref())
                .and_then(|g| g.funcs.get(name))
            {
                out.push((o, u));
            }
        }
        out
    }

    fn go_method_own(&self, dir: &str, ty: &str, m: &str) -> Option<UKey> {
        for &o in self.go_dirs.get(dir).into_iter().flatten() {
            if let Some(&u) = self
                .sum(o)
                .and_then(|s| s.go.as_ref())
                .and_then(|g| g.methods.get(&(ty.to_string(), m.to_string())))
            {
                return Some((o, u));
            }
        }
        None
    }

    fn go_type_decl(&self, dir: &str, ty: &str) -> Option<(usize, &'a GoType)> {
        for &o in self.go_dirs.get(dir).into_iter().flatten() {
            if let Some(t) = self
                .sum(o)
                .and_then(|s| s.go.as_ref())
                .and_then(|g| g.types.get(ty))
            {
                return Some((o, t));
            }
        }
        None
    }

    /// Resolves a type reference written in file `f` to (directory, type name).
    fn go_type(&self, f: usize, t: &TypeRef, depth: usize) -> Option<(String, String)> {
        if depth > 8 {
            return None;
        }
        match t.qual.as_deref() {
            None => Some((self.go_dir(f), t.name.clone())),
            Some(q) if q == CALL_QUAL => {
                let dir = self.go_dir(f);
                self.go_result(&dir, &t.name, depth + 1)
            }
            Some(q) if q.starts_with(CALL_QUAL) => {
                let alias = q.trim_start_matches(CALL_QUAL).trim_start_matches(':');
                let dir = self.go_aliases[f].get(alias)?.clone()?;
                self.go_result(&dir, &t.name, depth + 1)
            }
            Some(alias) => {
                let dir = self.go_aliases[f].get(alias)?.clone()?;
                Some((dir, t.name.clone()))
            }
        }
    }

    fn go_result(&self, dir: &str, func: &str, depth: usize) -> Option<(String, String)> {
        for &o in self.go_dirs.get(dir).into_iter().flatten() {
            if let Some(t) = self
                .sum(o)
                .and_then(|s| s.go.as_ref())
                .and_then(|g| g.func_results.get(func))
            {
                return self.go_type(o, t, depth + 1);
            }
        }
        None
    }

    fn go_var_type(&self, f: usize, unit: usize, v: &str) -> Option<(String, String)> {
        let s = self.sum(f)?;
        let mut u = Some(unit).filter(|x| *x != 0);
        while let Some(x) = u {
            if let Some(t) = s.units[x].vars.get(v) {
                return self.go_type(f, t, 0);
            }
            u = s.units[x].parent;
        }
        let dir = self.go_dir(f);
        for &o in self.go_dirs.get(&dir).into_iter().flatten() {
            if let Some(t) = self
                .sum(o)
                .and_then(|s| s.go.as_ref())
                .and_then(|g| g.vars.get(v))
            {
                return self.go_type(o, t, 0);
            }
        }
        None
    }

    /// Whether `v` (variable or package alias) certainly refers to something outside the
    /// repository: an external package, or a variable declared with an external type.
    fn go_external_root(&self, f: usize, unit: usize, v: &str) -> bool {
        let Some(s) = self.sum(f) else { return false };
        let mut u = Some(unit).filter(|x| *x != 0);
        while let Some(x) = u {
            if let Some(t) = s.units[x].vars.get(v) {
                return match t.qual.as_deref() {
                    Some(q) if q.starts_with(CALL_QUAL) => {
                        let alias = q.trim_start_matches(CALL_QUAL).trim_start_matches(':');
                        !alias.is_empty() && matches!(self.go_aliases[f].get(alias), Some(None))
                    }
                    Some(q) => matches!(self.go_aliases[f].get(q), Some(None)),
                    None => false,
                };
            }
            u = s.units[x].parent;
        }
        matches!(self.go_aliases[f].get(v), Some(None))
    }

    /// Method lookup with promotion through embedded fields.
    fn go_method(&self, dir: &str, ty: &str, m: &str, depth: usize) -> Option<UKey> {
        if depth > 4 {
            return None;
        }
        if let Some(k) = self.go_method_own(dir, ty, m) {
            return Some(k);
        }
        if let Some((tf, GoType::Struct { embedded, .. })) = self.go_type_decl(dir, ty) {
            for e in embedded {
                if let Some((d2, t2)) = self.go_type(tf, e, 0)
                    && let Some(k) = self.go_method(&d2, &t2, m, depth + 1)
                {
                    return Some(k);
                }
            }
        }
        None
    }

    fn go_field_type(
        &self,
        dir: &str,
        ty: &str,
        fl: &str,
        depth: usize,
    ) -> Option<(String, String)> {
        if depth > 4 {
            return None;
        }
        if let Some((tf, GoType::Struct { fields, embedded })) = self.go_type_decl(dir, ty) {
            if let Some(t) = fields.get(fl) {
                return self.go_type(tf, t, 0);
            }
            for e in embedded {
                if e.name == fl {
                    return self.go_type(tf, e, 0);
                }
                if let Some((d2, t2)) = self.go_type(tf, e, 0)
                    && let Some(r) = self.go_field_type(&d2, &t2, fl, depth + 1)
                {
                    return Some(r);
                }
            }
        }
        None
    }

    fn go_iface_methods(
        &self,
        dir: &str,
        ty: &str,
        depth: usize,
        out: &mut BTreeSet<String>,
    ) -> bool {
        if depth > 4 {
            return false;
        }
        match self.go_type_decl(dir, ty) {
            Some((tf, GoType::Interface { methods, embedded })) => {
                out.extend(methods.iter().cloned());
                for e in embedded {
                    if let Some((d2, t2)) = self.go_type(tf, e, 0) {
                        self.go_iface_methods(&d2, &t2, depth + 1, out);
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn go_method_names(&self, dir: &str, ty: &str, depth: usize, out: &mut BTreeSet<String>) {
        if depth > 3 {
            return;
        }
        for &o in self.go_dirs.get(dir).into_iter().flatten() {
            if let Some(g) = self.sum(o).and_then(|s| s.go.as_ref()) {
                for (t, m) in g.methods.keys() {
                    if t == ty {
                        out.insert(m.clone());
                    }
                }
            }
        }
        if let Some((tf, GoType::Struct { embedded, .. })) = self.go_type_decl(dir, ty) {
            for e in embedded {
                if let Some((d2, t2)) = self.go_type(tf, e, 0) {
                    self.go_method_names(&d2, &t2, depth + 1, out);
                }
            }
        }
    }

    /// Every named type in the repository whose method set covers the interface's methods.
    fn go_implementors(&mut self, dir: &str, iface: &str) -> Vec<(String, String)> {
        let key = (dir.to_string(), iface.to_string());
        if let Some(v) = self.go_impl_cache.get(&key) {
            return v.clone();
        }
        let mut needed = BTreeSet::new();
        self.go_iface_methods(dir, iface, 0, &mut needed);
        let mut out = Vec::new();
        if !needed.is_empty() {
            let mut types: BTreeSet<(String, String)> = BTreeSet::new();
            for (d, fs) in &self.go_dirs {
                for &o in fs {
                    if let Some(g) = self.sum(o).and_then(|s| s.go.as_ref()) {
                        for (name, t) in &g.types {
                            if !matches!(t, GoType::Interface { .. }) {
                                types.insert((d.clone(), name.clone()));
                            }
                        }
                        for (t, _) in g.methods.keys() {
                            types.insert((d.clone(), t.clone()));
                        }
                    }
                }
            }
            for (d, t) in types {
                let mut have = BTreeSet::new();
                self.go_method_names(&d, &t, 0, &mut have);
                if needed.is_subset(&have) {
                    out.push((d, t));
                }
            }
        }
        self.go_impl_cache.insert(key, out.clone());
        out
    }

    fn go_typed(&mut self, dir: &str, ty: &str, m: &str) -> Vec<(UKey, EdgeKind)> {
        if let Some((_, GoType::Interface { .. })) = self.go_type_decl(dir, ty) {
            let mut out = Vec::new();
            for (d, t) in self.go_implementors(dir, ty) {
                if let Some(k) = self.go_method(&d, &t, m, 0) {
                    out.push((k, EdgeKind::Dispatch));
                }
            }
            return out;
        }
        self.go_method(dir, ty, m, 0)
            .map(|k| vec![(k, EdgeKind::Call)])
            .unwrap_or_default()
    }

    /// `None`: unresolved (may fall back to name_only); `Some(vec![])`: deliberately nothing
    /// (builtins, external packages).
    fn go_targets(&mut self, f: usize, unit: usize, c: &Callee) -> Option<Vec<(UKey, EdgeKind)>> {
        let dir = self.go_dir(f);
        let is_test = self.files[f].is_test;
        match c {
            Callee::Name(n) => {
                if GO_BUILTINS.contains(&n.as_str()) {
                    return Some(Vec::new());
                }
                let t = self.go_func(&dir, n, is_test);
                if t.is_empty() {
                    if self.go_var_type(f, unit, n).is_some() {
                        return Some(Vec::new());
                    }
                    None
                } else {
                    Some(t.into_iter().map(|k| (k, EdgeKind::Call)).collect())
                }
            }
            Callee::Member { recv, name } => match recv {
                Recv::Var(v) => {
                    if let Some((d, t)) = self.go_var_type(f, unit, v) {
                        let r = self.go_typed(&d, &t, name);
                        return if r.is_empty() && self.go_type_decl(&d, &t).is_none() {
                            None
                        } else {
                            Some(r)
                        };
                    }
                    match self.go_aliases[f].get(v).cloned() {
                        Some(Some(d)) => Some(
                            self.go_func(&d, name, false)
                                .into_iter()
                                .map(|k| (k, EdgeKind::Call))
                                .collect(),
                        ),
                        Some(None) => Some(Vec::new()),
                        None => None,
                    }
                }
                Recv::Field(v, fl) => {
                    let base = self
                        .go_var_type(f, unit, v)
                        .and_then(|(d, t)| self.go_field_type(&d, &t, fl, 0));
                    if let Some((d, t)) = base {
                        return Some(self.go_typed(&d, &t, name));
                    }
                    if let Some(Some(d)) = self.go_aliases[f].get(v).cloned() {
                        // pkg.Var.Method()
                        for &o in self.go_dirs.get(&d).cloned().unwrap_or_default().iter() {
                            if let Some(t) = self
                                .sum(o)
                                .and_then(|s| s.go.as_ref())
                                .and_then(|g| g.vars.get(fl))
                                && let Some((d2, t2)) = self.go_type(o, t, 0)
                            {
                                return Some(self.go_typed(&d2, &t2, name));
                            }
                        }
                        return Some(Vec::new());
                    }
                    if self.go_external_root(f, unit, v) {
                        return Some(Vec::new());
                    }
                    None
                }
                Recv::Type(t) => {
                    let (d, ty) = self.go_type(f, t, 0)?;
                    Some(self.go_typed(&d, &ty, name))
                }
                Recv::Chain(root) => {
                    if self.go_external_root(f, unit, root) {
                        Some(Vec::new())
                    } else {
                        None
                    }
                }
                _ => None,
            },
            _ => None,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Calls

    /// Units named `name` in the caller's file and its neighbours (`name_only` candidates).
    fn name_candidates(&self, f: usize, name: &str) -> Vec<UKey> {
        let mut out: Vec<UKey> = self.names[f]
            .get(name)
            .into_iter()
            .flatten()
            .map(|u| (f, *u))
            .collect();
        let local = out.len();
        for &o in &self.neighbours[f] {
            if self.files[o].is_test && !self.files[f].is_test {
                continue;
            }
            for &u in self.names[o].get(name).into_iter().flatten() {
                out.push((o, u));
            }
        }
        if out.len() > self.max_candidates {
            if local > 0 && local <= self.max_candidates {
                out.truncate(local);
            } else {
                out.clear();
            }
        }
        out
    }

    fn call_edges(&mut self, edges: &mut Vec<(UKey, UKey, EdgeKind)>) {
        for f in 0..self.files.len() {
            let Some(s) = self.sum(f) else { continue };
            for c in &s.calls {
                let caller = (f, c.unit);
                let resolved: Option<Vec<(UKey, EdgeKind)>> = match s.lang {
                    l if l.is_ts_family() => {
                        let t = self.ts_targets(f, c.unit, &c.callee, 0);
                        if t.is_empty() { None } else { Some(t) }
                    }
                    Lang::Go => self.go_targets(f, c.unit, &c.callee),
                    _ => None,
                };
                match resolved {
                    Some(t) => {
                        for (k, kind) in t {
                            edges.push((caller, k, kind));
                        }
                    }
                    None if !c.is_ref => {
                        if s.lang.is_ts_family() && self.ts_external(f, c.unit, &c.callee) {
                            continue;
                        }
                        if let Some(name) = c.callee.short_name() {
                            if matches!(c.callee, Callee::New(_)) {
                                continue;
                            }
                            // `x.trim()` inside `trim` is not recursion; `trim()` may be.
                            let member = matches!(c.callee, Callee::Member { .. });
                            for k in self.name_candidates(f, name) {
                                if member && k == caller {
                                    continue;
                                }
                                edges.push((caller, k, EdgeKind::NameOnly));
                            }
                        }
                    }
                    None => {}
                }
            }
        }
    }

    /// Calls into packages outside the repository (`express.json()`, an imported `readFile`,
    /// a method on a variable whose declared type is not a repository class) get no
    /// `name_only` candidates.
    fn ts_external(&self, f: usize, unit: usize, c: &Callee) -> bool {
        let Some(ts) = self.sum(f).and_then(|s| s.ts.as_ref()) else {
            return false;
        };
        let external = |name: &str| {
            ts.imports
                .get(name)
                .map(|b| !self.ts_specs[f].contains_key(&b.spec))
                .unwrap_or(false)
        };
        match c {
            Callee::Name(n) => external(n),
            Callee::Member {
                recv: Recv::Var(v) | Recv::Field(v, _) | Recv::Chain(v),
                ..
            } => external(v) || self.ts_var_type(f, unit, v).is_some(),
            Callee::Member {
                recv: Recv::Type(_) | Recv::ThisField(_),
                ..
            } => true,
            _ => false,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Entry points

    fn handler_targets(&mut self, f: usize, h: &HandlerRef) -> Vec<(UKey, Option<String>)> {
        let lang = self.lang(f).unwrap_or(Lang::Text);
        match h {
            HandlerRef::Unit(u) => vec![((f, *u), None)],
            HandlerRef::Module => vec![((f, 0), None)],
            HandlerRef::Callee { unit, callee } => {
                let t: Vec<UKey> = match lang {
                    l if l.is_ts_family() => self
                        .ts_targets(f, *unit, callee, 0)
                        .into_iter()
                        .map(|x| x.0)
                        .collect(),
                    Lang::Go => self
                        .go_targets(f, *unit, callee)
                        .unwrap_or_default()
                        .into_iter()
                        .map(|x| x.0)
                        .collect(),
                    _ => Vec::new(),
                };
                let t = if t.is_empty() {
                    callee
                        .short_name()
                        .map(|n| self.name_candidates(f, n))
                        .unwrap_or_default()
                } else {
                    t
                };
                t.into_iter().map(|k| (k, None)).collect()
            }
            HandlerRef::ServeHttp { unit, ty } => match self.go_tyexpr(f, *unit, ty) {
                Some((d, t)) => self
                    .go_method(&d, &t, "ServeHTTP", 0)
                    .map(|k| vec![(k, None)])
                    .unwrap_or_default(),
                None => Vec::new(),
            },
            HandlerRef::MethodsOf { unit, ty } => {
                let Some((d, t)) = self.go_tyexpr(f, *unit, ty) else {
                    return Vec::new();
                };
                let mut names = BTreeSet::new();
                self.go_method_names(&d, &t, 0, &mut names);
                names
                    .into_iter()
                    .filter(|m| m.chars().next().map(char::is_uppercase).unwrap_or(false))
                    .filter_map(|m| self.go_method(&d, &t, &m, 0).map(|k| (k, Some(m))))
                    .collect()
            }
            HandlerRef::ObjectFns { unit, obj } => {
                let (of, key) = match obj {
                    ObjRef::Inline(k) => (f, k.clone()),
                    ObjRef::Name(n) => match self.ts_local(f, Some(*unit), n, 0) {
                        Some(Sym::Object(of, key)) => (of, key),
                        _ => return Vec::new(),
                    },
                };
                let Some(ts) = self.sum(of).and_then(|s| s.ts.as_ref()) else {
                    return Vec::new();
                };
                let mut out = Vec::new();
                for (path, m) in ts.objects.get(&key).into_iter().flatten() {
                    let targets: Vec<UKey> = match m {
                        ObjMember::Unit(u) => vec![(of, *u)],
                        ObjMember::Ref(c) => self
                            .ts_targets(of, 0, c, 0)
                            .into_iter()
                            .map(|x| x.0)
                            .collect(),
                    };
                    for t in targets {
                        out.push((t, Some(path.clone())));
                    }
                }
                out
            }
            HandlerRef::DefaultExport => match self.ts_export(f, "default", 0) {
                Some(Sym::Unit(k)) => vec![(k, None)],
                _ => Vec::new(),
            },
        }
    }

    fn go_tyexpr(&mut self, f: usize, unit: usize, ty: &TyExpr) -> Option<(String, String)> {
        match ty {
            TyExpr::Type(t) => self.go_type(f, t, 0),
            TyExpr::Var(v) => self.go_var_type(f, unit, v),
            TyExpr::CallResult(c) => match c {
                Callee::Name(n) => {
                    let dir = self.go_dir(f);
                    self.go_result(&dir, n, 0)
                }
                Callee::Member {
                    recv: Recv::Var(a),
                    name,
                } => {
                    let dir = self.go_aliases[f].get(a)?.clone()?;
                    self.go_result(&dir, name, 0)
                }
                _ => None,
            },
        }
    }

    fn entries(&mut self) -> Vec<ResolvedEntry> {
        let mut out = Vec::new();
        for f in 0..self.files.len() {
            let Some(s) = self.sum(f) else { continue };
            let cands: Vec<EntryCand> = s.entries.clone();
            for e in cands {
                for ((tf, tu), extra) in self.handler_targets(f, &e.target) {
                    let route = match (&e.route, extra, e.rule_id.as_str()) {
                        (Some(r), Some(m), "go.grpc.register") => Some(format!("{r}/{m}")),
                        (None, Some(p), _) => Some(p),
                        (r, _, _) => r.clone(),
                    };
                    out.push(ResolvedEntry {
                        file: tf,
                        unit: tu,
                        kind: e.kind,
                        framework: e.framework.clone(),
                        http_method: e.http_method.clone(),
                        route: route.map(|r| crate::syntax::clip(&r, crate::lang::MAX_ROUTE)),
                        rule_id: e.rule_id.clone(),
                    });
                }
            }
        }
        out
    }

    /// Full-tier project roots without any entry point: every exported unit is an entry point
    /// (`exported_api`, "library mode", § 8.2).
    fn library_mode(&self, entries: &mut Vec<ResolvedEntry>) {
        let mut roots_with_entries: HashSet<(String, bool)> = HashSet::new();
        for e in entries.iter() {
            if let Some(l) = self.lang(e.file)
                && l.tier() == Tier::Full
            {
                roots_with_entries.insert((
                    self.res.project_root(&self.files[e.file].path),
                    l == Lang::Go,
                ));
            }
        }
        let mut add = Vec::new();
        for f in 0..self.files.len() {
            let Some(s) = self.sum(f) else { continue };
            if s.lang.tier() != Tier::Full
                || self.files[f].is_test
                || self.files[f].tier != Tier::Full
            {
                continue;
            }
            let go = s.lang == Lang::Go;
            let root = self.res.project_root(&self.files[f].path);
            if roots_with_entries.contains(&(root, go)) {
                continue;
            }
            for (i, u) in s.units.iter().enumerate() {
                if i == 0 || !u.exported {
                    continue;
                }
                add.push(ResolvedEntry {
                    file: f,
                    unit: i,
                    kind: EntryPointKind::ExportedApi,
                    framework: None,
                    http_method: None,
                    route: None,
                    rule_id: if go {
                        "go.library_mode.exported_api".into()
                    } else {
                        "ts.library_mode.exported_api".into()
                    },
                });
            }
        }
        entries.extend(add);
    }

    // -----------------------------------------------------------------------------------------
    // Reachability and context

    fn distances(
        &self,
        edges: &[(UKey, UKey, EdgeKind)],
        entries: &[ResolvedEntry],
    ) -> Vec<Vec<Option<u32>>> {
        let mut dist: Vec<Vec<Option<u32>>> = self
            .files
            .iter()
            .map(|f| vec![None; f.sum.as_ref().map(|s| s.units.len()).unwrap_or(0)])
            .collect();
        let mut adj: HashMap<UKey, Vec<(UKey, u32)>> = HashMap::new();
        for (a, b, k) in edges {
            let w = match k {
                EdgeKind::Call | EdgeKind::Dispatch => 1,
                EdgeKind::NameOnly => {
                    if self.lang(a.0).map(|l| l.tier()) == Some(Tier::Full) {
                        2
                    } else {
                        1
                    }
                }
                EdgeKind::Import => continue,
            };
            adj.entry(*a).or_default().push((*b, w));
        }
        let mut heap = BinaryHeap::new();
        for e in entries {
            if dist[e.file][e.unit].is_none() {
                dist[e.file][e.unit] = Some(0);
                heap.push(Reverse((0u32, e.file, e.unit)));
            }
        }
        while let Some(Reverse((d, f, u))) = heap.pop() {
            if dist[f][u].map(|x| x < d).unwrap_or(false) {
                continue;
            }
            for &((tf, tu), w) in adj.get(&(f, u)).into_iter().flatten() {
                let nd = d + w;
                if dist[tf][tu].map(|x| nd < x).unwrap_or(true) {
                    dist[tf][tu] = Some(nd);
                    heap.push(Reverse((nd, tf, tu)));
                }
            }
        }
        dist
    }

    fn contexts(&self, edges: &[(UKey, UKey, EdgeKind)]) -> Vec<Vec<String>> {
        let mut callers: HashMap<UKey, BTreeSet<&str>> = HashMap::new();
        let mut callees: HashMap<UKey, BTreeSet<&str>> = HashMap::new();
        let body = |k: &UKey| -> &str {
            self.files[k.0]
                .sum
                .as_ref()
                .map(|s| s.units[k.1].body_hash.as_str())
                .unwrap_or("")
        };
        for (a, b, k) in edges {
            if *k == EdgeKind::Import {
                continue;
            }
            callees.entry(*a).or_default().insert(body(b));
            callers.entry(*b).or_default().insert(body(a));
        }
        self.files
            .iter()
            .enumerate()
            .map(|(f, fi)| {
                let Some(s) = &fi.sum else { return Vec::new() };
                (0..s.units.len())
                    .map(|u| {
                        let mut h = Sha256::new();
                        h.update(b"body:");
                        h.update(s.units[u].body_hash.as_bytes());
                        h.update(b"\ncallers:");
                        for c in callers.get(&(f, u)).into_iter().flatten() {
                            h.update(c.as_bytes());
                            h.update(b",");
                        }
                        h.update(b"\ncallees:");
                        for c in callees.get(&(f, u)).into_iter().flatten() {
                            h.update(c.as_bytes());
                            h.update(b",");
                        }
                        hex::encode(h.finalize())
                    })
                    .collect()
            })
            .collect()
    }
}
