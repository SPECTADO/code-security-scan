//! Go extractor (full tier, docs/design/stage2.md § 8.2, § 8.3).
//!
//! Units: functions, methods (`Type.Method`, qualified with the package name) and function
//! literals registered as handlers. Other function literals belong to the enclosing unit.

use std::collections::HashMap;

use tree_sitter::{Node, Tree};

use super::{Base, FileCtx, MAX_ROUTE};
use crate::model::FileSummary;
use crate::model::{Callee, EntryCand, GoInfo, GoType, HandlerRef, Lang, Recv, TyExpr, TypeRef};
use crate::rules::rules;
use crate::syntax::{clip, field, named_children, string_value, text};
use crate::{EntryPointKind, Options, UnitKind};

const PLACEHOLDER: usize = usize::MAX;
const P: &str = "go";
/// `TypeRef.qual` marker for "the result type of calling `name`" (resolved across files).
pub(crate) const CALL_QUAL: &str = "#call";

struct Pending {
    name: String,
    entries: Vec<usize>,
}

struct Go<'a> {
    b: Base<'a>,
    info: GoInfo,
    pending: HashMap<usize, Pending>,
    /// Route prefixes of router variables (gin/echo/fiber groups, chi `Route`), innermost last.
    prefixes: Vec<HashMap<String, String>>,
    /// Function literals whose first parameter gets a route prefix (chi `r.Route(p, func(r))`).
    route_scopes: HashMap<usize, String>,
}

pub(crate) fn extract(
    tree: &Tree,
    src: &[u8],
    path: &str,
    opts: &Options,
    ctx: &FileCtx,
) -> FileSummary {
    let root = tree.root_node();
    let package = named_children(root)
        .into_iter()
        .find(|n| n.kind() == "package_clause")
        .and_then(|p| p.named_child(0))
        .map(|p| text(p, src).into_owned())
        .unwrap_or_default();
    let mut g = Go {
        b: Base::new(src, path, Lang::Go, package.clone(), ".", opts, ctx),
        info: GoInfo {
            package,
            ..Default::default()
        },
        pending: HashMap::new(),
        prefixes: vec![HashMap::new()],
        route_scopes: HashMap::new(),
    };
    if root.has_error() {
        g.b.partial();
    }
    for n in named_children(root) {
        if n.kind() == "import_declaration" {
            g.imports(n);
        }
    }
    g.visit(root, 0);
    let mut sum = g.b.finish();
    sum.entries
        .retain(|e| !matches!(e.target, HandlerRef::Unit(PLACEHOLDER)));
    if ctx.is_test {
        sum.entries.clear();
    }
    sum.go = Some(g.info);
    sum
}

/// Default package name of an import path (`gopkg.in/yaml.v3` -> `yaml`, `.../v5` -> previous
/// element, `go-sqlite3` -> `sqlite3`).
pub(crate) fn default_alias(path: &str) -> String {
    let mut parts: Vec<&str> = path.split('/').collect();
    if parts.len() > 1
        && let Some(last) = parts.last()
        && last.len() > 1
        && last.starts_with('v')
        && last[1..].chars().all(|c| c.is_ascii_digit())
    {
        parts.pop();
    }
    let last = parts.last().copied().unwrap_or(path);
    let last = match last.find(".v") {
        Some(i) if last[i + 2..].chars().all(|c| c.is_ascii_digit()) => &last[..i],
        _ => last,
    };
    let last = last.strip_prefix("go-").unwrap_or(last);
    last.replace('-', "_")
}

pub(crate) fn type_ref(n: Node, src: &[u8]) -> Option<TypeRef> {
    match n.kind() {
        "type_identifier" => Some(TypeRef::plain(text(n, src))),
        "qualified_type" => Some(TypeRef {
            qual: Some(text(field(n, "package")?, src).into_owned()),
            name: text(field(n, "name")?, src).into_owned(),
        }),
        "pointer_type" | "parenthesized_type" => type_ref(n.named_child(0)?, src),
        "generic_type" => type_ref(field(n, "type")?, src),
        _ => None,
    }
}

fn exported_name(name: &str) -> bool {
    name.chars()
        .next()
        .map(|c| c.is_uppercase())
        .unwrap_or(false)
}

fn is_string_lit(n: Node) -> bool {
    matches!(
        n.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    )
}

impl<'a> Go<'a> {
    fn src(&self) -> &'a [u8] {
        self.b.src
    }

    fn txt(&self, n: Node) -> String {
        self.b.text(n)
    }

    fn imports(&mut self, n: Node) {
        let src = self.src();
        let mut specs = Vec::new();
        for c in named_children(n) {
            match c.kind() {
                "import_spec" => specs.push(c),
                "import_spec_list" => specs.extend(
                    named_children(c)
                        .into_iter()
                        .filter(|s| s.kind() == "import_spec"),
                ),
                _ => {}
            }
        }
        for s in specs {
            let Some(path) = field(s, "path").and_then(|p| string_value(p, src)) else {
                continue;
            };
            let alias = field(s, "name").map(|a| text(a, src).into_owned());
            if path.len() <= 1024 {
                self.info.imports.push((alias, path));
            }
        }
    }

    /// Import path of a package alias used in this file.
    fn import_of(&self, alias: &str) -> Option<&str> {
        self.info
            .imports
            .iter()
            .find(|(a, p)| match a {
                Some(a) => a == alias,
                None => default_alias(p) == alias,
            })
            .map(|(_, p)| p.as_str())
    }

    fn imports_any(&self, paths: &[String]) -> bool {
        self.info.imports.iter().any(|(_, p)| paths.contains(p))
    }

    fn visit(&mut self, n: Node, depth: usize) {
        if depth > self.b.opts.max_ast_depth {
            self.b.partial();
            return;
        }
        match n.kind() {
            "import_declaration" | "package_clause" | "comment" => {}
            "function_declaration" => self.func_decl(n, depth),
            "method_declaration" => self.method_decl(n, depth),
            "type_declaration" => {
                self.type_decl(n);
            }
            "func_literal" => self.func_lit(n, depth),
            "call_expression" => self.call(n, depth),
            "composite_literal" => {
                self.composite(n);
                self.visit_children(n, depth);
            }
            "short_var_declaration" => {
                self.short_var(n);
                self.visit_children(n, depth);
            }
            "var_spec" => {
                self.var_spec(n);
                self.visit_children(n, depth);
            }
            _ => self.visit_children(n, depth),
        }
    }

    fn visit_children(&mut self, n: Node, depth: usize) {
        let mut c = n.walk();
        if !c.goto_first_child() {
            return;
        }
        loop {
            let child = c.node();
            if child.is_named() {
                self.visit(child, depth + 1);
            }
            if !c.goto_next_sibling() {
                break;
            }
        }
    }

    fn params_into(&mut self, unit: usize, params: Option<Node>) {
        let src = self.src();
        let Some(params) = params else { return };
        for p in named_children(params) {
            if !matches!(
                p.kind(),
                "parameter_declaration" | "variadic_parameter_declaration"
            ) {
                continue;
            }
            let Some(ty) = field(p, "type").and_then(|t| type_ref(t, src)) else {
                continue;
            };
            let mut c = p.walk();
            for name in p.children_by_field_name("name", &mut c) {
                self.b.sum.units[unit]
                    .vars
                    .insert(text(name, src).into_owned(), ty.clone());
            }
        }
    }

    fn enter(&mut self, idx: Option<usize>, n: Node, depth: usize) {
        self.prefixes.push(HashMap::new());
        if let Some(i) = idx {
            self.b.stack.push(i);
            self.visit_children(n, depth);
            self.b.stack.pop();
        } else {
            self.visit_children(n, depth);
        }
        self.prefixes.pop();
    }

    fn first_result(&self, n: Node) -> Option<TypeRef> {
        let r = field(n, "result")?;
        match r.kind() {
            "parameter_list" => named_children(r)
                .into_iter()
                .find(|p| p.kind() == "parameter_declaration")
                .and_then(|p| field(p, "type"))
                .and_then(|t| type_ref(t, self.src())),
            _ => type_ref(r, self.src()),
        }
    }

    fn func_decl(&mut self, n: Node, depth: usize) {
        let Some(name) = field(n, "name").map(|x| self.txt(x)) else {
            return self.visit_children(n, depth);
        };
        let idx = self.b.add_unit(
            n,
            UnitKind::Function,
            &name,
            Some(name.clone()),
            None,
            exported_name(&name),
        );
        if let Some(i) = idx {
            self.info.funcs.entry(name.clone()).or_insert(i);
            if let Some(t) = self.first_result(n) {
                self.info.func_results.insert(name.clone(), t);
            }
            self.params_into(i, field(n, "parameters"));
            if name == "main" && self.info.package == "main" {
                self.push_entry(
                    EntryPointKind::Main,
                    None,
                    None,
                    None,
                    "go.main",
                    HandlerRef::Unit(i),
                );
            } else if name == "init" {
                self.push_entry(
                    EntryPointKind::Main,
                    None,
                    None,
                    None,
                    "go.init",
                    HandlerRef::Unit(i),
                );
            }
        }
        self.enter(idx, n, depth);
    }

    fn method_decl(&mut self, n: Node, depth: usize) {
        let src = self.src();
        let Some(name) = field(n, "name").map(|x| self.txt(x)) else {
            return self.visit_children(n, depth);
        };
        let recv = field(n, "receiver").and_then(|r| {
            named_children(r)
                .into_iter()
                .find(|p| p.kind() == "parameter_declaration")
        });
        let recv_type = recv
            .and_then(|p| field(p, "type"))
            .and_then(|t| type_ref(t, src))
            .map(|t| t.name);
        let recv_name = recv
            .and_then(|p| field(p, "name"))
            .map(|x| text(x, src).into_owned());
        let idx = self.b.add_unit(
            n,
            UnitKind::Method,
            &name,
            None,
            recv_type.clone(),
            exported_name(&name),
        );
        if let Some(i) = idx {
            if let Some(t) = &recv_type {
                self.info
                    .methods
                    .entry((t.clone(), name.clone()))
                    .or_insert(i);
                if let Some(rn) = recv_name {
                    self.b.sum.units[i]
                        .vars
                        .insert(rn, TypeRef::plain(t.clone()));
                }
            }
            self.params_into(i, field(n, "parameters"));
        }
        self.enter(idx, n, depth);
    }

    fn type_decl(&mut self, n: Node) {
        let src = self.src();
        for spec in named_children(n) {
            if !matches!(spec.kind(), "type_spec" | "type_alias") {
                continue;
            }
            let (Some(name), Some(ty)) = (field(spec, "name"), field(spec, "type")) else {
                continue;
            };
            let name = text(name, src).into_owned();
            let gt = match ty.kind() {
                "struct_type" => {
                    let mut fields = HashMap::new();
                    let mut embedded = Vec::new();
                    if let Some(list) = named_children(ty)
                        .into_iter()
                        .find(|c| c.kind() == "field_declaration_list")
                    {
                        for fd in named_children(list) {
                            if fd.kind() != "field_declaration" {
                                continue;
                            }
                            let Some(t) = field(fd, "type").and_then(|t| type_ref(t, src)) else {
                                continue;
                            };
                            let mut c = fd.walk();
                            let names: Vec<String> = fd
                                .children_by_field_name("name", &mut c)
                                .map(|x| text(x, src).into_owned())
                                .collect();
                            if names.is_empty() {
                                embedded.push(t);
                            } else {
                                for nm in names {
                                    fields.insert(nm, t.clone());
                                }
                            }
                        }
                    }
                    GoType::Struct { fields, embedded }
                }
                "interface_type" => {
                    let mut methods = Vec::new();
                    let mut embedded = Vec::new();
                    for e in named_children(ty) {
                        match e.kind() {
                            "method_elem" | "method_spec" => {
                                if let Some(m) = field(e, "name") {
                                    methods.push(text(m, src).into_owned());
                                }
                            }
                            "type_elem" | "constraint_elem" => {
                                for t in named_children(e) {
                                    if let Some(tr) = type_ref(t, src) {
                                        embedded.push(tr);
                                    }
                                }
                            }
                            _ => {
                                if let Some(tr) = type_ref(e, src) {
                                    embedded.push(tr);
                                }
                            }
                        }
                    }
                    GoType::Interface { methods, embedded }
                }
                _ => GoType::Other,
            };
            self.info.types.insert(name, gt);
        }
    }

    /// Type of an initialiser expression, if it is visible syntactically.
    fn infer(&self, e: Node) -> Option<TypeRef> {
        let src = self.src();
        match e.kind() {
            "composite_literal" => type_ref(field(e, "type")?, src),
            "unary_expression" => self.infer(field(e, "operand")?),
            "parenthesized_expression" => self.infer(e.named_child(0)?),
            "call_expression" => {
                let f = field(e, "function")?;
                match f.kind() {
                    "identifier" => {
                        let name = text(f, src).into_owned();
                        if name == "new" {
                            let arg = named_children(field(e, "arguments")?).into_iter().next()?;
                            return type_ref(arg, src);
                        }
                        Some(TypeRef {
                            qual: Some(CALL_QUAL.into()),
                            name,
                        })
                    }
                    "selector_expression" => {
                        let op = field(f, "operand")?;
                        if op.kind() != "identifier" {
                            return None;
                        }
                        Some(TypeRef {
                            qual: Some(format!("{CALL_QUAL}:{}", text(op, src))),
                            name: text(field(f, "field")?, src).into_owned(),
                        })
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn set_var(&mut self, name: String, ty: TypeRef) {
        match self.b.parent() {
            Some(u) => {
                self.b.sum.units[u].vars.insert(name, ty);
            }
            None => {
                self.info.vars.insert(name, ty);
            }
        }
    }

    fn short_var(&mut self, n: Node) {
        let src = self.src();
        let (Some(l), Some(r)) = (field(n, "left"), field(n, "right")) else {
            return;
        };
        let lefts: Vec<Node> = named_children(l);
        let rights: Vec<Node> = named_children(r);
        for (i, ln) in lefts.iter().enumerate() {
            if ln.kind() != "identifier" {
                continue;
            }
            let rn = if rights.len() == lefts.len() {
                rights.get(i)
            } else if i == 0 {
                rights.first()
            } else {
                None
            };
            let Some(rn) = rn else { continue };
            let name = text(*ln, src).into_owned();
            if let Some(t) = self.infer(*rn) {
                self.set_var(name.clone(), t);
            }
            // Route groups: v1 := r.Group("/api")
            if let Some(p) = self.group_prefix(*rn)
                && let Some(top) = self.prefixes.last_mut()
            {
                top.insert(name, p);
            }
        }
    }

    fn var_spec(&mut self, n: Node) {
        let src = self.src();
        let mut c = n.walk();
        let names: Vec<String> = n
            .children_by_field_name("name", &mut c)
            .map(|x| text(x, src).into_owned())
            .collect();
        let ty = field(n, "type").and_then(|t| type_ref(t, src));
        let values: Vec<Node> = field(n, "value").map(named_children).unwrap_or_default();
        for (i, name) in names.into_iter().enumerate() {
            let t = ty
                .clone()
                .or_else(|| values.get(i).and_then(|v| self.infer(*v)));
            if let Some(t) = t {
                self.set_var(name, t);
            }
        }
    }

    fn func_lit(&mut self, n: Node, depth: usize) {
        let src = self.src();
        let route_prefix = self.route_scopes.remove(&n.id());
        let pending = self.pending.remove(&n.id());
        let idx = match pending {
            Some(p) => {
                let i = self
                    .b
                    .add_unit(n, UnitKind::Function, &p.name, None, None, false);
                if let Some(i) = i {
                    for e in p.entries {
                        self.b.sum.entries[e].target = HandlerRef::Unit(i);
                    }
                }
                i
            }
            None => None,
        };
        self.prefixes.push(HashMap::new());
        if let Some(prefix) = route_prefix {
            let first = field(n, "parameters")
                .and_then(|p| named_children(p).into_iter().next())
                .and_then(|p| field(p, "name"))
                .map(|x| text(x, src).into_owned());
            if let Some(pn) = first {
                self.prefixes.last_mut().unwrap().insert(pn, prefix);
            }
        }
        if let Some(i) = idx {
            self.params_into(i, field(n, "parameters"));
            self.b.stack.push(i);
            self.visit_children(n, depth);
            self.b.stack.pop();
        } else {
            // Parameters of merged literals still give types to the enclosing unit.
            if let Some(u) = self.b.parent() {
                self.params_into(u, field(n, "parameters"));
            }
            self.visit_children(n, depth);
        }
        self.prefixes.pop();
    }

    fn lookup_prefix(&self, var: &str) -> Option<String> {
        self.prefixes.iter().rev().find_map(|m| m.get(var).cloned())
    }

    /// Route prefix of a router expression.
    fn prefix_of(&self, e: Node) -> String {
        match e.kind() {
            "identifier" => self.lookup_prefix(&self.txt(e)).unwrap_or_default(),
            "call_expression" => self.group_prefix(e).unwrap_or_default(),
            "selector_expression" => String::new(),
            _ => String::new(),
        }
    }

    /// `r.Group("/api")` -> prefix of r + "/api".
    fn group_prefix(&self, e: Node) -> Option<String> {
        if e.kind() != "call_expression" {
            return None;
        }
        let f = field(e, "function")?;
        if f.kind() != "selector_expression" {
            return None;
        }
        let m = self.txt(field(f, "field")?);
        if !rules().go.group_methods.contains(&m) {
            return None;
        }
        let args = named_children(field(e, "arguments")?);
        let p = string_value(*args.first()?, self.src())?;
        let base = self.prefix_of(field(f, "operand")?);
        Some(join(&base, &p))
    }

    fn callee_of(&self, f: Node) -> Option<Callee> {
        let src = self.src();
        match f.kind() {
            "identifier" => Some(Callee::Name(text(f, src).into_owned())),
            "parenthesized_expression" => self.callee_of(f.named_child(0)?),
            "selector_expression" => {
                let name = text(field(f, "field")?, src).into_owned();
                let mut op = field(f, "operand")?;
                while op.kind() == "parenthesized_expression" {
                    op = op.named_child(0)?;
                }
                let recv = match op.kind() {
                    "identifier" => Recv::Var(text(op, src).into_owned()),
                    "selector_expression" => {
                        let inner = field(op, "operand");
                        let fld = field(op, "field").map(|x| text(x, src).into_owned());
                        match (inner, fld) {
                            (Some(i), Some(fl)) if i.kind() == "identifier" => {
                                Recv::Field(text(i, src).into_owned(), fl)
                            }
                            _ => match self.segments(op).first() {
                                Some(root) => Recv::Chain(root.clone()),
                                None => Recv::Unknown,
                            },
                        }
                    }
                    "composite_literal" | "unary_expression" => self
                        .infer(op)
                        .filter(|t| !t.qual.as_deref().unwrap_or("").starts_with(CALL_QUAL))
                        .map(Recv::Type)
                        .unwrap_or(Recv::Unknown),
                    _ => match self.segments(op).first() {
                        Some(root) if op.kind() != "func_literal" => Recv::Chain(root.clone()),
                        _ => Recv::Unknown,
                    },
                };
                Some(Callee::Member { recv, name })
            }
            _ => None,
        }
    }

    fn segments(&self, f: Node) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = Some(f);
        let mut guard = 0;
        while let Some(n) = cur {
            guard += 1;
            if guard > 64 {
                break;
            }
            match n.kind() {
                "selector_expression" => {
                    if let Some(x) = field(n, "field") {
                        out.push(self.txt(x));
                    }
                    cur = field(n, "operand");
                }
                "call_expression" => cur = field(n, "function"),
                "parenthesized_expression" | "unary_expression" => cur = n.named_child(0),
                "identifier" => {
                    out.push(self.txt(n));
                    cur = None;
                }
                _ => cur = None,
            }
        }
        out.reverse();
        out
    }

    fn call(&mut self, n: Node, depth: usize) {
        let Some(f) = field(n, "function") else {
            return self.visit_children(n, depth);
        };
        let args: Vec<Node> = field(n, "arguments")
            .map(named_children)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.kind() != "comment")
            .collect();
        if let Some(c) = self.callee_of(f) {
            self.b.add_call(c, false);
        }
        for a in &args {
            if matches!(a.kind(), "identifier" | "selector_expression")
                && let Some(c) = self.callee_of(*a)
            {
                self.b.add_call(c, true);
            }
        }
        self.sinks(n, f, &args);
        self.entries(n, f, &args);
        self.visit_children(n, depth);
    }

    fn sinks(&mut self, n: Node, f: Node, args: &[Node]) {
        let r = rules();
        let segs = self.segments(f);
        if segs.is_empty() {
            return;
        }
        let last = segs.last().unwrap().clone();
        let pkg = if segs.len() == 2 && f.kind() == "selector_expression" {
            field(f, "operand")
                .filter(|o| o.kind() == "identifier")
                .and_then(|o| self.import_of(&self.txt(o)).map(str::to_string))
        } else {
            None
        };
        for rule in &r.go_sinks.sink {
            if rule.composite.is_some() {
                continue;
            }
            let mut hit = false;
            if !rule.packages.is_empty()
                && !rule.names.is_empty()
                && let Some(p) = &pkg
            {
                hit = rule.packages.contains(p) && rule.names.contains(&last);
            }
            if !hit && !rule.methods.is_empty() && segs.len() >= 2 && pkg.is_none() {
                hit = rule.methods.contains(&last)
                    && (rule.requires_import.is_empty() || self.imports_any(&rule.requires_import));
            }
            if hit {
                if let Some(mode) = rule.arg.as_deref() {
                    let a = args.get(rule.arg_index.unwrap_or(0));
                    let ok = match (mode, a) {
                        ("dynamic", Some(a)) => !is_string_lit(*a),
                        ("string", Some(a)) => is_string_lit(*a),
                        _ => false,
                    };
                    if !ok {
                        continue;
                    }
                }
                self.b
                    .add_sink(n, &rule.kind, super::callee_label(&segs), &rule.id);
                return;
            }
        }
    }

    fn composite(&mut self, n: Node) {
        let src = self.src();
        let r = rules();
        let Some(ty) = field(n, "type").and_then(|t| type_ref(t, src)) else {
            return;
        };
        let Some(alias) = ty.qual.clone() else { return };
        let Some(pkg) = self.import_of(&alias).map(str::to_string) else {
            return;
        };
        let Some(body) = field(n, "body") else { return };
        let keyed: Vec<(String, Node)> = named_children(body)
            .into_iter()
            .filter(|e| e.kind() == "keyed_element")
            .filter_map(|e| {
                let k = field(e, "key").or_else(|| e.named_child(0))?;
                let v = field(e, "value").or_else(|| e.named_child(1))?;
                Some((text(k, src).trim().to_string(), v))
            })
            .collect();
        for rule in &r.go_sinks.sink {
            if rule.composite.as_deref() == Some(ty.name.as_str()) && rule.packages.contains(&pkg) {
                for (k, _) in &keyed {
                    if rule.fields.contains(k) {
                        self.b
                            .add_sink(n, &rule.kind, Some(format!("{}.{k}", ty.name)), &rule.id);
                    }
                }
            }
        }
        // cobra.Command{Use: "serve", RunE: run}
        if ty.name == "Command" && r.go.misc.cobra_packages.contains(&pkg) {
            let use_ = keyed.iter().find(|(k, _)| k == "Use").and_then(|(_, v)| {
                let v = if v.kind() == "literal_element" {
                    v.named_child(0)?
                } else {
                    *v
                };
                string_value(v, src)
            });
            let route = use_.map(|u| u.split_whitespace().next().unwrap_or("").to_string());
            for (k, v) in &keyed {
                if !r.go.misc.cobra_fields.contains(k) {
                    continue;
                }
                let v = if v.kind() == "literal_element" {
                    match v.named_child(0) {
                        Some(x) => x,
                        None => continue,
                    }
                } else {
                    *v
                };
                let label = format!("{k}({})", route.clone().unwrap_or_default());
                self.handler_entry(
                    v,
                    &label,
                    EntryPointKind::Cli,
                    Some("cobra"),
                    None,
                    route.clone(),
                    "go.cobra.command",
                );
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Entry points

    fn push_entry(
        &mut self,
        kind: EntryPointKind,
        framework: Option<&str>,
        http_method: Option<String>,
        route: Option<String>,
        rule_id: &str,
        target: HandlerRef,
    ) -> usize {
        self.b.sum.entries.push(EntryCand {
            kind,
            framework: framework.map(|f| clip(f, 64)),
            http_method: http_method.map(|m| clip(&m, 16)),
            route: route.map(|r| clip(&r, MAX_ROUTE)),
            rule_id: rule_id.to_string(),
            target,
        });
        self.b.sum.entries.len() - 1
    }

    /// Function-valued handler expression -> entry (literal, identifier, selector, wrapper).
    #[allow(clippy::too_many_arguments)]
    fn handler_entry(
        &mut self,
        h: Node,
        label: &str,
        kind: EntryPointKind,
        framework: Option<&str>,
        method: Option<String>,
        route: Option<String>,
        rule_id: &str,
    ) {
        self.handler_entry_level(h, label, kind, framework, method, route, rule_id, 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn handler_entry_level(
        &mut self,
        h: Node,
        label: &str,
        kind: EntryPointKind,
        framework: Option<&str>,
        method: Option<String>,
        route: Option<String>,
        rule_id: &str,
        level: usize,
    ) {
        if level > 3 {
            return;
        }
        let unit = self.b.cur();
        match h.kind() {
            "func_literal" => {
                let e = self.push_entry(
                    kind,
                    framework,
                    method,
                    route,
                    rule_id,
                    HandlerRef::Unit(PLACEHOLDER),
                );
                self.pending
                    .entry(h.id())
                    .or_insert(Pending {
                        name: label.to_string(),
                        entries: Vec::new(),
                    })
                    .entries
                    .push(e);
            }
            "identifier" | "selector_expression" => {
                if let Some(c) = self.callee_of(h) {
                    self.push_entry(
                        kind,
                        framework,
                        method,
                        route,
                        rule_id,
                        HandlerRef::Callee { unit, callee: c },
                    );
                }
            }
            "call_expression" => {
                // http.HandlerFunc(f), or a middleware wrapper mw(next).
                let f = field(h, "function");
                let args: Vec<Node> = field(h, "arguments")
                    .map(named_children)
                    .unwrap_or_default();
                if let Some(f) = f {
                    let segs = self.segments(f);
                    if segs.last().map(String::as_str) != Some("HandlerFunc") {
                        self.b.control(f, P, None);
                    }
                }
                if let Some(a) = args.last() {
                    self.handler_entry_level(
                        *a,
                        label,
                        kind,
                        framework,
                        method,
                        route,
                        rule_id,
                        level + 1,
                    );
                }
            }
            _ => {}
        }
    }

    /// `http.Handler` value -> its `ServeHTTP` (or the function inside `http.HandlerFunc(f)`).
    #[allow(clippy::too_many_arguments)]
    fn handler_value_entry(
        &mut self,
        h: Node,
        label: &str,
        framework: Option<&str>,
        method: Option<String>,
        route: Option<String>,
        rule_id: &str,
    ) {
        let unit = self.b.cur();
        let src = self.src();
        match h.kind() {
            "composite_literal" | "unary_expression" => {
                if let Some(t) = self.infer(h) {
                    self.push_entry(
                        EntryPointKind::HttpRoute,
                        framework,
                        method,
                        route,
                        rule_id,
                        HandlerRef::ServeHttp {
                            unit,
                            ty: TyExpr::Type(t),
                        },
                    );
                }
            }
            "identifier" => {
                let v = text(h, src).into_owned();
                if v == "nil" {
                    return;
                }
                self.push_entry(
                    EntryPointKind::HttpRoute,
                    framework,
                    method,
                    route,
                    rule_id,
                    HandlerRef::ServeHttp {
                        unit,
                        ty: TyExpr::Var(v),
                    },
                );
            }
            "call_expression" => {
                let Some(f) = field(h, "function") else {
                    return;
                };
                let segs = self.segments(f);
                let args: Vec<Node> = field(h, "arguments")
                    .map(named_children)
                    .unwrap_or_default();
                if segs.last().map(String::as_str) == Some("HandlerFunc") {
                    if let Some(a) = args.first() {
                        self.handler_entry(
                            *a,
                            label,
                            EntryPointKind::HttpRoute,
                            framework,
                            method,
                            route,
                            rule_id,
                        );
                    }
                    return;
                }
                if let Some(c) = self.callee_of(f) {
                    self.push_entry(
                        EntryPointKind::HttpRoute,
                        framework,
                        method.clone(),
                        route.clone(),
                        rule_id,
                        HandlerRef::ServeHttp {
                            unit,
                            ty: TyExpr::CallResult(c),
                        },
                    );
                }
                // Middleware wrapper mw(next): the wrapped handler is reachable as well.
                if let Some(a) = args.last() {
                    self.b.control(f, P, None);
                    self.handler_value_entry(*a, label, framework, method, route, rule_id);
                }
            }
            "selector_expression" => {
                if let Some(c) = self.callee_of(h) {
                    self.push_entry(
                        EntryPointKind::HttpRoute,
                        framework,
                        method,
                        route,
                        rule_id,
                        HandlerRef::Callee { unit, callee: c },
                    );
                }
            }
            _ => {}
        }
    }

    fn framework_for(&self, upper: bool) -> Option<(String, String, String)> {
        let r = rules();
        r.go.framework
            .iter()
            .filter(|f| {
                let is_upper = matches!(f.name.as_str(), "gin" | "echo");
                is_upper == upper
            })
            .find(|f| self.imports_any(&f.packages))
            .map(|f| (f.name.clone(), f.rule.clone(), f.handler.clone()))
    }

    fn entries(&mut self, n: Node, f: Node, args: &[Node]) {
        let src = self.src();
        let r = rules();
        if f.kind() != "selector_expression" {
            return;
        }
        let Some(name) = field(f, "field").map(|x| self.txt(x)) else {
            return;
        };
        let operand = field(f, "operand");
        let pkg = operand
            .filter(|o| o.kind() == "identifier")
            .and_then(|o| self.import_of(&self.txt(o)).map(str::to_string));
        let first_str = args.first().and_then(|a| string_value(*a, src));

        match name.as_str() {
            "HandleFunc" | "Handle" if args.len() >= 2 && first_str.is_some() => {
                let pattern = first_str.unwrap();
                let (mut method, mut route) = split_pattern(&pattern);
                let base = operand.map(|o| self.prefix_of(o)).unwrap_or_default();
                route = join(&base, &route);
                let gorilla = self.imports_any(
                    &r.go
                        .framework
                        .iter()
                        .find(|f| f.name == "gorilla")
                        .map(|f| f.packages.clone())
                        .unwrap_or_default(),
                );
                let chi = self.imports_any(
                    &r.go
                        .framework
                        .iter()
                        .find(|f| f.name == "chi")
                        .map(|f| f.packages.clone())
                        .unwrap_or_default(),
                );
                let (fw, rule) = if pkg.as_deref() == Some("net/http") {
                    ("net/http", "go.nethttp.handle")
                } else if gorilla {
                    ("gorilla", "go.gorilla.route")
                } else if chi {
                    ("chi", "go.chi.route")
                } else {
                    ("net/http", "go.nethttp.handle")
                };
                if method.is_none() {
                    method = self.gorilla_methods(n);
                }
                let label = format!("{name}(\"{pattern}\")");
                if name == "HandleFunc" {
                    self.handler_entry(
                        args[1],
                        &label,
                        EntryPointKind::HttpRoute,
                        Some(fw),
                        method,
                        Some(route),
                        rule,
                    );
                } else {
                    self.handler_value_entry(args[1], &label, Some(fw), method, Some(route), rule);
                }
            }
            "ListenAndServe" | "ListenAndServeTLS" | "Serve"
                if pkg.as_deref() == Some("net/http") =>
            {
                if let Some(h) = args.last() {
                    self.handler_value_entry(
                        *h,
                        "ListenAndServe()",
                        Some("net/http"),
                        None,
                        None,
                        "go.nethttp.handler_type",
                    );
                }
            }
            "Use" => {
                for a in args {
                    self.b.control(*a, P, None);
                }
            }
            "Start" | "StartWithOptions" | "StartHandler"
                if pkg
                    .as_ref()
                    .map(|p| r.go.misc.lambda_packages.contains(p))
                    .unwrap_or(false) =>
            {
                if let Some(h) = args.first() {
                    self.handler_entry(
                        *h,
                        "lambda.Start()",
                        EntryPointKind::Serverless,
                        Some("aws-lambda"),
                        None,
                        None,
                        "go.lambda.start",
                    );
                }
            }
            "Method" | "MethodFunc" if args.len() >= 3 => {
                if let (Some(m), Some(p)) = (string_value(args[0], src), string_value(args[1], src))
                    && let Some((fw, rule, _)) = self.framework_for(false)
                {
                    let base = operand.map(|o| self.prefix_of(o)).unwrap_or_default();
                    let label = format!("{m}(\"{p}\")");
                    self.handler_entry(
                        args[2],
                        &label,
                        EntryPointKind::HttpRoute,
                        Some(&fw),
                        Some(m.to_ascii_uppercase()),
                        Some(join(&base, &p)),
                        &rule,
                    );
                }
            }
            "Route"
                if args.len() == 2 && first_str.is_some() && args[1].kind() == "func_literal" =>
            {
                let base = operand.map(|o| self.prefix_of(o)).unwrap_or_default();
                self.route_scopes
                    .insert(args[1].id(), join(&base, &first_str.unwrap()));
            }
            v if args.len() >= 2 && first_str.is_some() => {
                let upper = r.go.upper_verbs.iter().any(|x| x == v);
                let camel = r.go.camel_verbs.iter().any(|x| x == v);
                if !(upper || camel) {
                    self.grpc(n, &name, args);
                    return;
                }
                let Some((fw, rule, handler_pos)) = self.framework_for(upper) else {
                    return;
                };
                let p = first_str.unwrap();
                let base = operand.map(|o| self.prefix_of(o)).unwrap_or_default();
                let route = join(&base, &p);
                let h_idx = if handler_pos == "second" {
                    1
                } else {
                    args.len() - 1
                };
                for (i, a) in args.iter().enumerate().skip(1) {
                    if i != h_idx {
                        self.b.control(*a, P, None);
                    }
                }
                let method = match v {
                    "Any" | "All" => "ALL".to_string(),
                    other => other.to_ascii_uppercase(),
                };
                let label = format!("{v}(\"{p}\")");
                self.handler_entry(
                    args[h_idx],
                    &label,
                    EntryPointKind::HttpRoute,
                    Some(&fw),
                    Some(method),
                    Some(route),
                    &rule,
                );
            }
            _ => self.grpc(n, &name, args),
        }
    }

    /// gorilla/mux `r.HandleFunc(p, h).Methods("GET", "POST")`.
    fn gorilla_methods(&self, call: Node) -> Option<String> {
        let sel = call
            .parent()
            .filter(|p| p.kind() == "selector_expression")?;
        if field(sel, "field").map(|x| self.txt(x)).as_deref() != Some("Methods") {
            return None;
        }
        let outer = sel.parent().filter(|p| p.kind() == "call_expression")?;
        let args = named_children(field(outer, "arguments")?);
        let ms: Vec<String> = args
            .iter()
            .filter_map(|a| string_value(*a, self.src()))
            .collect();
        (!ms.is_empty()).then(|| ms.join(","))
    }

    /// `pb.RegisterXServer(s, impl)` -> every exported method of impl's type.
    fn grpc(&mut self, _n: Node, name: &str, args: &[Node]) {
        let Some(service) = name
            .strip_prefix("Register")
            .and_then(|s| s.strip_suffix("Server"))
        else {
            return;
        };
        if service.is_empty() || args.len() != 2 {
            return;
        }
        let unit = self.b.cur();
        let a = args[1];
        let ty = match a.kind() {
            "composite_literal" | "unary_expression" => self.infer(a).map(TyExpr::Type),
            "identifier" => Some(TyExpr::Var(self.txt(a))),
            "call_expression" => field(a, "function")
                .and_then(|f| self.callee_of(f))
                .map(TyExpr::CallResult),
            _ => None,
        };
        if let Some(ty) = ty {
            self.push_entry(
                EntryPointKind::Rpc,
                Some("grpc"),
                None,
                Some(service.to_string()),
                "go.grpc.register",
                HandlerRef::MethodsOf { unit, ty },
            );
        }
    }
}

/// Go 1.22 patterns: `"GET /items/{id}"` -> (Some("GET"), "/items/{id}").
fn split_pattern(p: &str) -> (Option<String>, String) {
    let p = p.trim();
    if let Some((m, rest)) = p.split_once(' ')
        && !m.is_empty()
        && m.chars().all(|c| c.is_ascii_uppercase())
    {
        return (Some(m.to_string()), rest.trim().to_string());
    }
    (None, p.to_string())
}

fn join(base: &str, p: &str) -> String {
    if base.is_empty() {
        return p.to_string();
    }
    let b = base.trim_end_matches('/');
    if p.is_empty() || p == "/" {
        return if b.is_empty() {
            "/".into()
        } else {
            b.to_string()
        };
    }
    if p.starts_with('/') {
        format!("{b}{p}")
    } else {
        format!("{b}/{p}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_patterns_and_joins() {
        assert_eq!(default_alias("gopkg.in/yaml.v3"), "yaml");
        assert_eq!(default_alias("github.com/go-chi/chi/v5"), "chi");
        assert_eq!(default_alias("github.com/mattn/go-sqlite3"), "sqlite3");
        assert_eq!(default_alias("net/http"), "http");
        assert_eq!(
            split_pattern("GET /items/{id}"),
            (Some("GET".into()), "/items/{id}".into())
        );
        assert_eq!(split_pattern("/x"), (None, "/x".into()));
        assert_eq!(join("/api", "/v1"), "/api/v1");
        assert_eq!(join("/api/", "users"), "/api/users");
        assert_eq!(join("", "/x"), "/x");
        assert_eq!(join("/api", "/"), "/api");
    }
}
