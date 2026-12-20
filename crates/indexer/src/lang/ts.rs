//! TypeScript / JavaScript extractor (full tier, docs/design/stage2.md § 8.2, § 8.3).
//!
//! Units: function declarations, functions and arrow functions assigned to names (also object
//! literal members), class methods and function-valued class fields, plus anonymous functions
//! that are registered as handlers (named after the registration, e.g. `get("/items/:id")`).
//! Other anonymous functions belong to the enclosing unit (the module unit at top level).

use std::collections::{HashMap, HashSet};

use tree_sitter::{Node, Tree};

use super::{Base, FileCtx, MAX_ROUTE, callee_label};
use crate::model::FileSummary;
use crate::model::{
    Callee, ClassInfo, ClassKind, EntryCand, ExportTarget, HandlerRef, ImportBinding, ImportKind,
    Lang, ObjMember, ObjRef, Recv, TsInfo, TypeRef,
};
use crate::rules::{SinkRule, rules};
use crate::syntax::{clip, field, named_children, squash, string_value, text};
use crate::{EntryPointKind, Options, UnitKind};

const PLACEHOLDER: usize = usize::MAX;
const P: &str = "ts";

struct Pending {
    name: String,
    entries: Vec<usize>,
    export_default: bool,
}

struct Ts<'a> {
    b: Base<'a>,
    info: TsInfo,
    pending: HashMap<usize, Pending>,
    class_stack: Vec<String>,
    /// Module specifiers imported anywhere in the file.
    modules: HashSet<String>,
    use_server_units: Vec<usize>,
    inline_objects: u32,
}

pub(crate) fn extract(
    tree: &Tree,
    src: &[u8],
    path: &str,
    lang: Lang,
    opts: &Options,
    ctx: &FileCtx,
) -> FileSummary {
    let module = crate::fsutil::file_stem(path).to_string();
    let module = module
        .strip_suffix(".d")
        .map(str::to_string)
        .unwrap_or(module);
    let mut t = Ts {
        b: Base::new(src, path, lang, module, ".", opts, ctx),
        info: TsInfo::default(),
        pending: HashMap::new(),
        class_stack: Vec::new(),
        modules: HashSet::new(),
        use_server_units: Vec::new(),
        inline_objects: 0,
    };
    let root = tree.root_node();
    if root.has_error() {
        t.b.partial();
    }
    t.collect_imports(root);
    t.visit(root, 0);
    t.finalize(root);
    let mut sum = t.b.finish();
    sum.entries
        .retain(|e| !matches!(e.target, HandlerRef::Unit(PLACEHOLDER)));
    if ctx.is_test {
        sum.entries.clear();
    }
    sum.ts = Some(t.info);
    sum
}

/// Base name of a type annotation (`Promise<X>` -> `Promise`, `ns.T` -> qualified).
fn type_of_annotation(n: Node, src: &[u8]) -> Option<TypeRef> {
    let ty = if n.kind() == "type_annotation" {
        named_children(n).into_iter().next()?
    } else {
        n
    };
    match ty.kind() {
        "type_identifier" | "identifier" => Some(TypeRef::plain(text(ty, src))),
        "generic_type" => type_of_annotation(field(ty, "name")?, src),
        "nested_type_identifier" => {
            let m = field(ty, "module")?;
            let name = field(ty, "name")?;
            Some(TypeRef {
                qual: Some(text(m, src).into_owned()),
                name: text(name, src).into_owned(),
            })
        }
        "member_expression" => {
            let o = field(ty, "object")?;
            let p = field(ty, "property")?;
            Some(TypeRef {
                qual: Some(text(o, src).into_owned()),
                name: text(p, src).into_owned(),
            })
        }
        _ => None,
    }
}

fn is_fn(n: Node) -> bool {
    matches!(
        n.kind(),
        "arrow_function" | "function_expression" | "function" | "generator_function"
    )
}

/// Whether the statement list starts with a `"use server"` directive.
fn has_use_server(body: Node, src: &[u8]) -> bool {
    for st in named_children(body) {
        match st.kind() {
            "comment" => continue,
            "expression_statement" => {
                let Some(e) = st.named_child(0) else {
                    return false;
                };
                if let Some(v) = string_value(e, src) {
                    if v == "use server" {
                        return true;
                    }
                    continue; // other directives ("use strict")
                }
                return false;
            }
            _ => return false,
        }
    }
    false
}

fn property_name(n: Node, src: &[u8]) -> Option<String> {
    match n.kind() {
        "property_identifier" | "identifier" | "private_property_identifier" => {
            Some(text(n, src).into_owned())
        }
        "string" => string_value(n, src),
        "number" => Some(text(n, src).into_owned()),
        _ => None,
    }
}

impl<'a> Ts<'a> {
    fn src(&self) -> &'a [u8] {
        self.b.src
    }

    fn txt(&self, n: Node) -> String {
        self.b.text(n)
    }

    // -----------------------------------------------------------------------------------------
    // Imports (pre-pass over the whole tree, iterative)

    fn collect_imports(&mut self, root: Node) {
        let mut cursor = root.walk();
        let mut visited_children = false;
        loop {
            let n = cursor.node();
            if !visited_children {
                match n.kind() {
                    "import_statement" => self.import_statement(n),
                    "variable_declarator" => self.require_declarator(n),
                    "call_expression" => {
                        if let Some(spec) = self.require_spec(n) {
                            self.add_spec(spec);
                        }
                    }
                    "export_statement" => {
                        if let Some(s) =
                            field(n, "source").and_then(|s| string_value(s, self.src()))
                        {
                            self.add_spec(s);
                        }
                    }
                    _ => {}
                }
            }
            if !visited_children && cursor.goto_first_child() {
                continue;
            }
            if cursor.goto_next_sibling() {
                visited_children = false;
                continue;
            }
            if !cursor.goto_parent() {
                break;
            }
            visited_children = true;
        }
    }

    fn add_spec(&mut self, spec: String) {
        if spec.is_empty() || spec.len() > 1024 {
            return;
        }
        self.modules.insert(spec.clone());
        if !self.info.specs.contains(&spec) {
            self.info.specs.push(spec);
        }
    }

    /// `require('x')` or `import('x')` -> `x`.
    fn require_spec(&self, call: Node) -> Option<String> {
        let f = field(call, "function")?;
        let is_req =
            (f.kind() == "identifier" && text(f, self.src()) == "require") || f.kind() == "import";
        if !is_req {
            return None;
        }
        let args = field(call, "arguments")?;
        let first = named_children(args).into_iter().next()?;
        string_value(first, self.src())
    }

    fn bind(&mut self, local: String, spec: &str, kind: ImportKind) {
        self.info.imports.insert(
            local,
            ImportBinding {
                spec: spec.to_string(),
                kind,
            },
        );
    }

    fn import_statement(&mut self, n: Node) {
        let src = self.src();
        let Some(spec) = field(n, "source").and_then(|s| string_value(s, src)) else {
            return;
        };
        self.add_spec(spec.clone());
        for c in named_children(n) {
            if c.kind() == "import_require_clause"
                && let Some(id) = named_children(c)
                    .into_iter()
                    .find(|x| x.kind() == "identifier")
            {
                self.bind(text(id, src).into_owned(), &spec, ImportKind::CjsWhole);
            }
            if c.kind() != "import_clause" {
                continue;
            }
            for part in named_children(c) {
                match part.kind() {
                    "identifier" => {
                        self.bind(text(part, src).into_owned(), &spec, ImportKind::Default)
                    }
                    "namespace_import" => {
                        if let Some(id) = named_children(part)
                            .into_iter()
                            .find(|x| x.kind() == "identifier")
                        {
                            self.bind(text(id, src).into_owned(), &spec, ImportKind::Namespace);
                        }
                    }
                    "named_imports" => {
                        for s in named_children(part) {
                            if s.kind() != "import_specifier" {
                                continue;
                            }
                            let Some(name) = field(s, "name") else {
                                continue;
                            };
                            let name = property_name(name, src).unwrap_or_default();
                            let local = field(s, "alias")
                                .map(|a| text(a, src).into_owned())
                                .unwrap_or_else(|| name.clone());
                            if name == "default" {
                                self.bind(local, &spec, ImportKind::Default);
                            } else {
                                self.bind(local, &spec, ImportKind::Named(name));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn require_declarator(&mut self, n: Node) {
        let src = self.src();
        let (Some(name), Some(value)) = (field(n, "name"), field(n, "value")) else {
            return;
        };
        // const x = require('m') / const x = require('m').y / const { a, b: c } = require('m')
        let (call, member) = match value.kind() {
            "call_expression" => (value, None),
            "member_expression" => match field(value, "object") {
                Some(o) if o.kind() == "call_expression" => (
                    o,
                    field(value, "property").map(|p| text(p, src).into_owned()),
                ),
                _ => return,
            },
            "await_expression" => match value.named_child(0) {
                Some(c) if c.kind() == "call_expression" => (c, None),
                _ => return,
            },
            _ => return,
        };
        let Some(spec) = self.require_spec(call) else {
            return;
        };
        match name.kind() {
            "identifier" => {
                let local = text(name, src).into_owned();
                match member {
                    Some(m) => self.bind(local, &spec, ImportKind::Named(m)),
                    None => self.bind(local, &spec, ImportKind::CjsWhole),
                }
            }
            "object_pattern" => {
                for p in named_children(name) {
                    match p.kind() {
                        "shorthand_property_identifier_pattern" => {
                            let a = text(p, src).into_owned();
                            self.bind(a.clone(), &spec, ImportKind::Named(a));
                        }
                        "pair_pattern" => {
                            let (Some(k), Some(v)) = (field(p, "key"), field(p, "value")) else {
                                continue;
                            };
                            if v.kind() == "identifier" {
                                let key = property_name(k, src).unwrap_or_default();
                                self.bind(text(v, src).into_owned(), &spec, ImportKind::Named(key));
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------------------------
    // Main visit

    fn visit(&mut self, n: Node, depth: usize) {
        if depth > self.b.opts.max_ast_depth {
            self.b.partial();
            return;
        }
        match n.kind() {
            "function_declaration" | "generator_function_declaration" => self.func_decl(n, depth),
            "class_declaration" | "abstract_class_declaration" | "class" => {
                self.class_decl(n, None, depth)
            }
            "interface_declaration" => self.interface_decl(n),
            "variable_declarator" => self.var_decl(n, depth),
            "arrow_function" | "function_expression" | "function" | "generator_function" => {
                self.anon_fn(n, depth)
            }
            "call_expression" => self.call(n, depth),
            "new_expression" => self.new_expr(n, depth),
            "assignment_expression" => self.assign(n, depth),
            "export_statement" => self.export_stmt(n, depth),
            "import_statement" | "comment" => {}
            "jsx_attribute" => {
                self.jsx_attribute(n);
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

    /// Visits a function's parameters and body inside unit `idx`.
    fn in_unit(&mut self, idx: Option<usize>, f: Node, depth: usize) {
        if let Some(i) = idx {
            self.param_types(i, f);
            self.b.stack.push(i);
            self.visit_children(f, depth);
            self.b.stack.pop();
        } else {
            self.visit_children(f, depth);
        }
    }

    fn param_types(&mut self, idx: usize, f: Node) {
        let src = self.src();
        let Some(params) = field(f, "parameters") else {
            return;
        };
        for p in named_children(params) {
            if !matches!(p.kind(), "required_parameter" | "optional_parameter") {
                continue;
            }
            let (Some(pat), Some(ty)) = (field(p, "pattern"), field(p, "type")) else {
                continue;
            };
            if pat.kind() != "identifier" {
                continue;
            }
            if let Some(t) = type_of_annotation(ty, src) {
                self.b.sum.units[idx]
                    .vars
                    .insert(text(pat, src).into_owned(), t);
            }
        }
    }

    fn is_exported_decl(n: Node) -> bool {
        n.parent()
            .map(|p| p.kind() == "export_statement")
            .unwrap_or(false)
    }

    /// Makes unit `idx` visible under its `local_name` in its parent scope.
    fn register_scope(&mut self, idx: usize) {
        let u = &self.b.sum.units[idx];
        if let Some(local) = u.local_name.clone() {
            self.info.scope.entry((u.parent, local)).or_insert(idx);
        }
    }

    fn func_decl(&mut self, n: Node, depth: usize) {
        let Some(name) = field(n, "name").map(|x| self.txt(x)) else {
            return self.visit_children(n, depth);
        };
        let exported = Self::is_exported_decl(n);
        let idx = self.b.add_unit(
            n,
            UnitKind::Function,
            &name,
            Some(name.clone()),
            None,
            exported,
        );
        if let Some(i) = idx {
            self.register_scope(i);
            if field(n, "body").map(|b| has_use_server(b, self.src())) == Some(true) {
                self.use_server_units.push(i);
            }
        }
        self.in_unit(idx, n, depth);
    }

    fn anon_fn(&mut self, n: Node, depth: usize) {
        if let Some(p) = self.pending.remove(&n.id()) {
            let idx = self
                .b
                .add_unit(n, UnitKind::Function, &p.name, None, None, p.export_default);
            if let Some(i) = idx {
                for e in p.entries {
                    self.b.sum.entries[e].target = HandlerRef::Unit(i);
                }
                if p.export_default {
                    self.info
                        .exports
                        .insert("default".into(), ExportTarget::Unit(i));
                }
                if field(n, "body").map(|b| has_use_server(b, self.src())) == Some(true) {
                    self.use_server_units.push(i);
                }
            }
            self.in_unit(idx, n, depth);
        } else {
            self.visit_children(n, depth);
        }
    }

    /// A function value bound to `name` (variable, object member, class field, export).
    fn named_fn(
        &mut self,
        f: Node,
        name: &str,
        local: Option<String>,
        owner: Option<String>,
        exported: bool,
        depth: usize,
    ) -> Option<usize> {
        let kind = if owner.is_some() {
            UnitKind::Method
        } else {
            UnitKind::Function
        };
        let idx = self
            .b
            .add_unit(f, kind, name, local.clone(), owner, exported);
        if let Some(i) = idx {
            self.register_scope(i);
        }
        if let Some(i) = idx {
            if field(f, "body").map(|b| has_use_server(b, self.src())) == Some(true) {
                self.use_server_units.push(i);
            }
            if let Some(p) = self.pending.remove(&f.id()) {
                for e in p.entries {
                    self.b.sum.entries[e].target = HandlerRef::Unit(i);
                }
            }
        }
        self.in_unit(idx, f, depth);
        idx
    }

    fn var_decl(&mut self, n: Node, depth: usize) {
        let src = self.src();
        let (Some(name), value) = (field(n, "name"), field(n, "value")) else {
            return self.visit_children(n, depth);
        };
        if name.kind() != "identifier" {
            return self.visit_children(n, depth);
        }
        let name_s = text(name, src).into_owned();
        let exported = n
            .parent()
            .and_then(|p| p.parent())
            .map(|g| g.kind() == "export_statement")
            .unwrap_or(false);
        if let Some(ty) = field(n, "type").and_then(|t| type_of_annotation(t, src)) {
            self.set_var_type(&name_s, ty);
        }
        let Some(value) = value else { return };
        match value.kind() {
            k if is_fn(value) || k == "generator_function" => {
                self.named_fn(
                    value,
                    &name_s,
                    Some(name_s.clone()),
                    None,
                    exported,
                    depth + 1,
                );
            }
            "class" => self.class_decl(value, Some(name_s), depth + 1),
            "object" => {
                self.object_lit(value, &name_s, &[], depth + 1);
                if exported {
                    self.mark_object_exported(&name_s);
                }
            }
            "new_expression" => {
                if let Some(t) = field(value, "constructor").and_then(|c| self.ctor_type(c)) {
                    self.set_var_type(&name_s, t);
                }
                self.visit(value, depth + 1);
            }
            "call_expression" if self.require_spec(value).is_some() => {}
            _ => self.visit(value, depth + 1),
        }
    }

    fn set_var_type(&mut self, name: &str, ty: TypeRef) {
        match self.b.parent() {
            Some(u) => {
                self.b.sum.units[u].vars.insert(name.to_string(), ty);
            }
            None => {
                self.info.top_vars.insert(name.to_string(), ty);
            }
        }
    }

    fn ctor_type(&self, c: Node) -> Option<TypeRef> {
        let src = self.src();
        match c.kind() {
            "identifier" => Some(TypeRef::plain(text(c, src))),
            "member_expression" => {
                let o = field(c, "object")?;
                let p = field(c, "property")?;
                (o.kind() == "identifier").then(|| TypeRef {
                    qual: Some(text(o, src).into_owned()),
                    name: text(p, src).into_owned(),
                })
            }
            _ => None,
        }
    }

    /// Registers the functions of an object literal under `key` (variable name or inline key)
    /// with their key paths, creating named units.
    fn object_lit(&mut self, obj: Node, key: &str, prefix: &[String], depth: usize) {
        if depth > self.b.opts.max_ast_depth {
            self.b.partial();
            return;
        }
        let src = self.src();
        for c in named_children(obj) {
            match c.kind() {
                "pair" => {
                    let (Some(k), Some(v)) = (field(c, "key"), field(c, "value")) else {
                        continue;
                    };
                    let Some(kname) = property_name(k, src) else {
                        self.visit(v, depth + 1);
                        continue;
                    };
                    let mut path = prefix.to_vec();
                    path.push(kname.clone());
                    if is_fn(v) {
                        let label = self.obj_label(key, &path);
                        if let Some(i) = self.named_fn(v, &label, None, None, false, depth + 1) {
                            self.push_obj(key, path.join("."), ObjMember::Unit(i));
                        }
                    } else if v.kind() == "object" {
                        self.object_lit(v, key, &path, depth + 1);
                    } else {
                        if let Some(cal) = self.ref_callee(v) {
                            self.push_obj(key, path.join("."), ObjMember::Ref(cal));
                        }
                        self.visit(v, depth + 1);
                    }
                }
                "method_definition" => {
                    let Some(kname) = field(c, "name").and_then(|k| property_name(k, src)) else {
                        continue;
                    };
                    let mut path = prefix.to_vec();
                    path.push(kname);
                    let label = self.obj_label(key, &path);
                    if let Some(i) = self.named_fn(c, &label, None, None, false, depth + 1) {
                        self.push_obj(key, path.join("."), ObjMember::Unit(i));
                    }
                }
                "shorthand_property_identifier" => {
                    let id = text(c, src).into_owned();
                    let mut path = prefix.to_vec();
                    path.push(id.clone());
                    self.push_obj(key, path.join("."), ObjMember::Ref(Callee::Name(id)));
                }
                _ => self.visit(c, depth + 1),
            }
        }
    }

    fn mark_object_exported(&mut self, key: &str) {
        let members = self.info.objects.get(key).cloned().unwrap_or_default();
        for (_, m) in members {
            if let ObjMember::Unit(i) = m {
                self.b.sum.units[i].exported = true;
            }
        }
    }

    fn obj_label(&self, key: &str, path: &[String]) -> String {
        if key.starts_with('@') || key == "module.exports" {
            path.join(".")
        } else {
            format!("{key}.{}", path.join("."))
        }
    }

    fn push_obj(&mut self, key: &str, path: String, m: ObjMember) {
        self.info
            .objects
            .entry(key.to_string())
            .or_default()
            .push((path, m));
    }

    /// A reference to a function (identifier or member chain) as a callee shape.
    fn ref_callee(&self, n: Node) -> Option<Callee> {
        match n.kind() {
            "identifier" => Some(Callee::Name(self.txt(n))),
            "member_expression" => self.callee_of(n),
            _ => None,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Classes

    fn decorator_call<'t>(&self, d: Node<'t>) -> Option<(String, Vec<Node<'t>>)> {
        let inner = d.named_child(0)?;
        match inner.kind() {
            "call_expression" => {
                let f = field(inner, "function")?;
                let args = field(inner, "arguments")
                    .map(named_children)
                    .unwrap_or_default();
                Some((self.last_ident(f), args))
            }
            "identifier" | "member_expression" => Some((self.last_ident(inner), Vec::new())),
            _ => None,
        }
    }

    fn last_ident(&self, n: Node) -> String {
        match n.kind() {
            "member_expression" => field(n, "property")
                .map(|p| self.txt(p))
                .unwrap_or_default(),
            _ => self.txt(n),
        }
    }

    fn class_decl(&mut self, n: Node, var_name: Option<String>, depth: usize) {
        let src = self.src();
        let Some(name) = field(n, "name").map(|x| self.txt(x)).or(var_name) else {
            return self.visit_children(n, depth);
        };
        let exported = Self::is_exported_decl(n);
        let kind = if n.kind() == "abstract_class_declaration" {
            ClassKind::Abstract
        } else {
            ClassKind::Class
        };
        let mut info = ClassInfo {
            kind,
            methods: Default::default(),
            abstract_methods: Vec::new(),
            extends: Vec::new(),
            implements: Vec::new(),
            fields: HashMap::new(),
        };
        for c in named_children(n) {
            if c.kind() != "class_heritage" {
                continue;
            }
            for h in named_children(c) {
                match h.kind() {
                    "extends_clause" => {
                        if let Some(v) = field(h, "value").and_then(|v| self.ctor_type(v)) {
                            info.extends.push(v);
                        }
                    }
                    "implements_clause" => {
                        for t in named_children(h) {
                            if let Some(tr) = type_of_annotation(t, src) {
                                info.implements.push(tr);
                            }
                        }
                    }
                    // JavaScript grammar: the heritage holds the expression directly.
                    _ => {
                        if let Some(v) = self.ctor_type(h) {
                            info.extends.push(v);
                        }
                    }
                }
            }
        }
        // Decorators: children of the class node, or of the export statement around it.
        let mut decos: Vec<Node> = named_children(n)
            .into_iter()
            .filter(|c| c.kind() == "decorator")
            .collect();
        if let Some(p) = n.parent().filter(|p| p.kind() == "export_statement") {
            decos.extend(
                named_children(p)
                    .into_iter()
                    .filter(|c| c.kind() == "decorator"),
            );
        }
        let mut controller: Option<String> = None;
        let mut resolver = false;
        for d in &decos {
            let Some((dn, args)) = self.decorator_call(*d) else {
                continue;
            };
            match dn.as_str() {
                "Controller" => {
                    let prefix = args
                        .first()
                        .and_then(|a| {
                            string_value(*a, src).or_else(|| self.object_string(*a, "path"))
                        })
                        .unwrap_or_default();
                    controller = Some(prefix);
                }
                "Resolver" => resolver = true,
                g if rules().ts.nest.guards.iter().any(|x| x == g) => {
                    let default = match g {
                        "Throttle" | "SkipThrottle" => Some("rate_limit"),
                        "UseInterceptors" => None,
                        _ => Some("auth"),
                    };
                    self.b.control(*d, P, default);
                }
                _ => {}
            }
        }
        self.info.classes.insert(name.clone(), info);
        self.class_stack.push(name.clone());
        if let Some(body) = field(n, "body") {
            self.class_body(
                body,
                &name,
                exported,
                controller.as_deref(),
                resolver,
                depth + 1,
            );
        }
        self.class_stack.pop();
    }

    fn object_string(&self, obj: Node, key: &str) -> Option<String> {
        if obj.kind() != "object" {
            return None;
        }
        for p in named_children(obj) {
            if p.kind() != "pair" {
                continue;
            }
            let k = field(p, "key").and_then(|k| property_name(k, self.src()))?;
            if k == key {
                return field(p, "value").and_then(|v| string_value(v, self.src()));
            }
        }
        None
    }

    fn class_body(
        &mut self,
        body: Node,
        class: &str,
        exported: bool,
        controller: Option<&str>,
        resolver: bool,
        depth: usize,
    ) {
        let src = self.src();
        let mut decos: Vec<Node> = Vec::new();
        for m in named_children(body) {
            match m.kind() {
                "decorator" => decos.push(m),
                "method_definition" => {
                    let Some(name) = field(m, "name").and_then(|k| property_name(k, src)) else {
                        decos.clear();
                        continue;
                    };
                    let private = name.starts_with('#')
                        || named_children(m).iter().any(|c| {
                            c.kind() == "accessibility_modifier" && {
                                let t = text(*c, src);
                                t == "private" || t == "protected"
                            }
                        });
                    let idx = self.b.add_unit(
                        m,
                        UnitKind::Method,
                        &name,
                        None,
                        Some(class.to_string()),
                        exported && !private,
                    );
                    if let Some(i) = idx {
                        if let Some(ci) = self.info.classes.get_mut(class) {
                            ci.methods.entry(name.clone()).or_insert(i);
                        }
                        if name == "constructor" {
                            self.param_properties(class, m);
                        }
                        let ds = std::mem::take(&mut decos);
                        self.nest_method(i, &name, &ds, controller, resolver);
                        if field(m, "body").map(|b| has_use_server(b, src)) == Some(true) {
                            self.use_server_units.push(i);
                        }
                    }
                    decos.clear();
                    self.in_unit(idx, m, depth);
                }
                "public_field_definition" | "field_definition" => {
                    decos.clear();
                    let name_node = field(m, "name").or_else(|| field(m, "property"));
                    let Some(name) = name_node.and_then(|k| property_name(k, src)) else {
                        continue;
                    };
                    if let Some(t) = field(m, "type").and_then(|t| type_of_annotation(t, src))
                        && let Some(ci) = self.info.classes.get_mut(class)
                    {
                        ci.fields.insert(name.clone(), t);
                    }
                    if let Some(v) = field(m, "value") {
                        if is_fn(v) {
                            if let Some(i) = self.named_fn(
                                v,
                                &name,
                                None,
                                Some(class.to_string()),
                                exported,
                                depth + 1,
                            ) && let Some(ci) = self.info.classes.get_mut(class)
                            {
                                ci.methods.entry(name.clone()).or_insert(i);
                            }
                        } else {
                            if v.kind() == "new_expression"
                                && let Some(t) =
                                    field(v, "constructor").and_then(|c| self.ctor_type(c))
                                && let Some(ci) = self.info.classes.get_mut(class)
                            {
                                ci.fields.insert(name.clone(), t);
                            }
                            self.visit(v, depth + 1);
                        }
                    }
                }
                "abstract_method_signature" | "method_signature" => {
                    decos.clear();
                    if let Some(name) = field(m, "name").and_then(|k| property_name(k, src))
                        && let Some(ci) = self.info.classes.get_mut(class)
                    {
                        ci.abstract_methods.push(name);
                    }
                }
                _ => {
                    decos.clear();
                    self.visit(m, depth);
                }
            }
        }
    }

    /// TypeScript parameter properties (`constructor(private svc: Service)`) are fields.
    fn param_properties(&mut self, class: &str, ctor: Node) {
        let src = self.src();
        let Some(params) = field(ctor, "parameters") else {
            return;
        };
        for p in named_children(params) {
            let has_modifier = named_children(p)
                .iter()
                .any(|c| matches!(c.kind(), "accessibility_modifier" | "override_modifier"))
                || crate::syntax::children(p)
                    .iter()
                    .any(|c| c.kind() == "readonly");
            if !has_modifier {
                continue;
            }
            let (Some(pat), Some(ty)) = (field(p, "pattern"), field(p, "type")) else {
                continue;
            };
            if let Some(t) = type_of_annotation(ty, src) {
                let pn = text(pat, src).into_owned();
                if let Some(ci) = self.info.classes.get_mut(class) {
                    ci.fields.insert(pn, t);
                }
            }
        }
    }

    fn nest_method(
        &mut self,
        unit: usize,
        method: &str,
        decos: &[Node],
        controller: Option<&str>,
        resolver: bool,
    ) {
        let src = self.src();
        let r = rules();
        for d in decos {
            let Some((dn, args)) = self.decorator_call(*d) else {
                continue;
            };
            let first_str = args.first().and_then(|a| string_value(*a, src));
            if let (Some(prefix), Some(verb)) = (controller, r.ts.nest.http.get(&dn)) {
                let route = join_route(prefix, first_str.as_deref().unwrap_or(""));
                self.push_entry(
                    EntryPointKind::HttpRoute,
                    Some("nestjs"),
                    Some(verb.clone()),
                    Some(route),
                    "ts.nestjs.route",
                    HandlerRef::Unit(unit),
                );
            } else if r.ts.nest.message.contains(&dn) {
                let route = first_str
                    .clone()
                    .or_else(|| args.first().map(|a| squash(&self.txt(*a))));
                self.push_entry(
                    EntryPointKind::MessageHandler,
                    Some("nestjs"),
                    None,
                    route,
                    "ts.nestjs.message",
                    HandlerRef::Unit(unit),
                );
            } else if resolver && r.ts.nest.graphql.contains(&dn) {
                self.push_entry(
                    EntryPointKind::Rpc,
                    Some("nestjs"),
                    None,
                    Some(format!("{dn}.{method}")),
                    "ts.nestjs.graphql",
                    HandlerRef::Unit(unit),
                );
            } else if r.ts.nest.schedule.contains(&dn) {
                let route = first_str
                    .clone()
                    .or_else(|| args.first().map(|a| squash(&self.txt(*a))));
                self.push_entry(
                    EntryPointKind::Scheduled,
                    Some("nestjs"),
                    None,
                    route,
                    "ts.nestjs.schedule",
                    HandlerRef::Unit(unit),
                );
            } else if r.ts.nest.guards.contains(&dn) {
                let default = match dn.as_str() {
                    "Throttle" | "SkipThrottle" => Some("rate_limit"),
                    "UseInterceptors" => None,
                    _ => Some("auth"),
                };
                self.b.stack.push(unit);
                self.b.control(*d, P, default);
                self.b.stack.pop();
            }
        }
    }

    fn interface_decl(&mut self, n: Node) {
        let src = self.src();
        let Some(name) = field(n, "name").map(|x| self.txt(x)) else {
            return;
        };
        let mut info = ClassInfo {
            kind: ClassKind::Interface,
            methods: Default::default(),
            abstract_methods: Vec::new(),
            extends: Vec::new(),
            implements: Vec::new(),
            fields: HashMap::new(),
        };
        for c in named_children(n) {
            if c.kind() == "extends_type_clause" {
                for t in named_children(c) {
                    if let Some(tr) = type_of_annotation(t, src) {
                        info.extends.push(tr);
                    }
                }
            }
        }
        if let Some(body) = field(n, "body") {
            for m in named_children(body) {
                if matches!(m.kind(), "method_signature" | "property_signature")
                    && let Some(mn) = field(m, "name").and_then(|k| property_name(k, src))
                {
                    info.abstract_methods.push(mn);
                }
            }
        }
        self.info.classes.insert(name, info);
    }

    // -----------------------------------------------------------------------------------------
    // Calls

    /// Callee shape of a call's `function` node.
    fn callee_of(&self, f: Node) -> Option<Callee> {
        let src = self.src();
        match f.kind() {
            "identifier" => Some(Callee::Name(text(f, src).into_owned())),
            "super" => Some(Callee::SuperCtor),
            "member_expression" => {
                let prop = field(f, "property")?;
                let name = text(prop, src).into_owned();
                let mut obj = field(f, "object")?;
                while obj.kind() == "parenthesized_expression" {
                    obj = obj.named_child(0)?;
                }
                let recv = match obj.kind() {
                    "this" => Recv::This,
                    "super" => Recv::Super,
                    "identifier" => Recv::Var(text(obj, src).into_owned()),
                    "member_expression" => {
                        let inner = field(obj, "object");
                        let p = field(obj, "property").map(|p| text(p, src).into_owned());
                        match (inner.map(|i| i.kind()), p) {
                            (Some("this"), Some(p)) => Recv::ThisField(p),
                            (Some("identifier"), Some(p)) => {
                                Recv::Field(text(inner.unwrap(), src).into_owned(), p)
                            }
                            _ => self.chain_root(obj),
                        }
                    }
                    "new_expression" => field(obj, "constructor")
                        .and_then(|c| self.ctor_type(c))
                        .map(Recv::Type)
                        .unwrap_or(Recv::Unknown),
                    "call_expression" | "await_expression" | "non_null_expression" => {
                        self.chain_root(obj)
                    }
                    _ => Recv::Unknown,
                };
                Some(Callee::Member { recv, name })
            }
            _ => None,
        }
    }

    fn chain_root(&self, n: Node) -> Recv {
        match self.segments(n).first() {
            Some(r) if r != "this" && r != "super" => Recv::Chain(r.clone()),
            _ => Recv::Unknown,
        }
    }

    /// Identifier segments of a call path: `a.b(c).d` -> `[a, b, d]`.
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
                "member_expression" => {
                    if let Some(p) = field(n, "property") {
                        out.push(self.txt(p));
                    }
                    cur = field(n, "object");
                }
                "call_expression" => cur = field(n, "function"),
                "parenthesized_expression" | "non_null_expression" | "await_expression" => {
                    cur = n.named_child(0)
                }
                "identifier" | "this" | "super" => {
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
        if self.require_spec(n).is_some() {
            return;
        }
        let args: Vec<Node> = field(n, "arguments")
            .filter(|a| a.kind() == "arguments")
            .map(named_children)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.kind() != "comment")
            .collect();
        let callee = self.callee_of(f);
        if let Some(c) = callee.clone() {
            self.b.add_call(c, false);
        }
        for a in &args {
            if matches!(a.kind(), "identifier" | "member_expression")
                && let Some(c) = self.ref_callee(*a)
            {
                self.b.add_call(c, true);
            }
        }
        let segs = self.segments(f);
        self.sinks_for_call(n, &segs, &args, false);
        self.entry_call(n, f, &segs, callee.as_ref(), &args, depth);
        self.visit_children(n, depth);
    }

    fn new_expr(&mut self, n: Node, depth: usize) {
        let Some(c) = field(n, "constructor") else {
            return self.visit_children(n, depth);
        };
        let args: Vec<Node> = field(n, "arguments")
            .map(named_children)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.kind() != "comment")
            .collect();
        if let Some(t) = self.ctor_type(c) {
            self.b.add_call(Callee::New(t), false);
        }
        let segs = self.segments(c);
        self.sinks_for_call(n, &segs, &args, true);
        let r = rules();
        let short = segs.last().cloned().unwrap_or_default();
        if r.ts.misc.graphql_servers.contains(&short) {
            self.graphql_entry(&args, depth);
        } else if short == "Worker" && self.imports_any(&r.ts.misc.queue_modules) {
            if let Some(h) = args.last().copied() {
                let route = args.first().and_then(|a| string_value(*a, self.src()));
                self.handler_entry(
                    h,
                    "worker()",
                    EntryPointKind::MessageHandler,
                    self.first_import_of(&r.ts.misc.queue_modules).as_deref(),
                    None,
                    route,
                    "ts.queue.consumer",
                );
            }
        } else if short == "CronJob" && self.imports_any(&r.ts.misc.cron_modules) && args.len() >= 2
        {
            let route = string_value(args[0], self.src());
            self.handler_entry(
                args[1],
                "cron()",
                EntryPointKind::Scheduled,
                Some("cron"),
                None,
                route,
                "ts.cron.schedule",
            );
        }
        self.visit_children(n, depth);
    }

    fn imports_any(&self, mods: &[String]) -> bool {
        self.first_import_of(mods).is_some()
    }

    fn first_import_of(&self, mods: &[String]) -> Option<String> {
        mods.iter()
            .find(|m| {
                self.modules
                    .iter()
                    .any(|s| s == *m || s.starts_with(&format!("{m}/")))
            })
            .cloned()
    }

    // -----------------------------------------------------------------------------------------
    // Sinks

    fn binding(&self, name: &str) -> Option<&ImportBinding> {
        self.info.imports.get(name)
    }

    fn arg_ok(&self, rule: &SinkRule, args: &[Node]) -> bool {
        let Some(mode) = rule.arg.as_deref() else {
            return true;
        };
        let Some(a) = args.get(rule.arg_index.unwrap_or(0)) else {
            return false;
        };
        let lit = string_value(*a, self.src()).is_some()
            || matches!(a.kind(), "number" | "true" | "false" | "null" | "undefined");
        match mode {
            "dynamic" => !lit,
            "string" => string_value(*a, self.src()).is_some(),
            _ => true,
        }
    }

    fn sinks_for_call(&mut self, n: Node, segs: &[String], args: &[Node], is_new: bool) {
        if segs.is_empty() {
            return;
        }
        let r = rules();
        let last = segs.last().unwrap();
        for rule in &r.ts_sinks.sink {
            let mut hit = false;
            if is_new {
                hit = rule.new.iter().any(|x| x == last) && segs.len() == 1;
            } else {
                if !rule.modules.is_empty() {
                    if segs.len() == 1 {
                        if let Some(b) = self.binding(&segs[0]) {
                            let in_mod = rule.modules.contains(&b.spec);
                            hit = in_mod
                                && match &b.kind {
                                    ImportKind::Named(orig) => rule.names.contains(orig),
                                    _ => rule.call_module,
                                };
                        }
                    } else if let Some(b) = self.binding(&segs[0]) {
                        hit = rule.modules.contains(&b.spec)
                            && !matches!(b.kind, ImportKind::Named(_))
                            && rule.names.contains(last);
                    }
                }
                if !hit && !rule.globals.is_empty() && segs.len() == 1 {
                    hit = rule.globals.contains(last)
                        && self.binding(last).is_none()
                        && !self.info.scope.contains_key(&(None, last.clone()));
                }
                if !hit && !rule.methods.is_empty() && segs.len() >= 2 {
                    let recv = segs[segs.len() - 2].to_ascii_lowercase();
                    hit = rule.methods.contains(last)
                        && (rule.receivers.is_empty() || rule.receivers.contains(&recv));
                }
            }
            if hit && self.arg_ok(rule, args) {
                self.b.add_sink(n, &rule.kind, callee_label(segs), &rule.id);
                return;
            }
        }
    }

    fn jsx_attribute(&mut self, n: Node) {
        let Some(name) = n.named_child(0) else { return };
        let name = self.txt(name);
        let r = rules();
        if let Some(rule) = r
            .ts_sinks
            .sink
            .iter()
            .find(|s| s.jsx_attributes.contains(&name))
        {
            self.b.add_sink(n, &rule.kind, Some(name), &rule.id);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Assignments and exports

    fn assign(&mut self, n: Node, depth: usize) {
        let src = self.src();
        let (Some(left), Some(right)) = (field(n, "left"), field(n, "right")) else {
            return self.visit_children(n, depth);
        };
        if left.kind() == "member_expression" {
            let segs = self.segments(left);
            let segs_s: Vec<&str> = segs.iter().map(String::as_str).collect();
            // Sinks: `el.innerHTML = x`, `window.location = x`.
            if let Some(prop) = segs.last() {
                let r = rules();
                if let Some(rule) = r
                    .ts_sinks
                    .sink
                    .iter()
                    .find(|s| s.assign_props.contains(prop))
                    && string_value(right, src).is_none()
                {
                    self.b
                        .add_sink(n, &rule.kind, callee_label(&segs), &rule.id);
                }
            }
            match segs_s.as_slice() {
                ["module", "exports"] => return self.module_exports(right, depth),
                ["module", "exports", name] | ["exports", name] => {
                    let name = name.to_string();
                    if is_fn(right) {
                        if let Some(i) =
                            self.named_fn(right, &name, Some(name.clone()), None, true, depth + 1)
                        {
                            self.info.exports.insert(name, ExportTarget::Unit(i));
                        }
                        return;
                    }
                    if right.kind() == "identifier" {
                        self.info
                            .exports
                            .insert(name, ExportTarget::Local(text(right, src).into_owned()));
                    }
                }
                ["this", field_name] => {
                    if right.kind() == "new_expression"
                        && let (Some(t), Some(class)) = (
                            field(right, "constructor").and_then(|c| self.ctor_type(c)),
                            self.class_stack.last().cloned(),
                        )
                        && let Some(ci) = self.info.classes.get_mut(&class)
                    {
                        ci.fields.insert(field_name.to_string(), t);
                    }
                }
                _ => {}
            }
        }
        self.visit_children(n, depth);
    }

    fn module_exports(&mut self, right: Node, depth: usize) {
        let src = self.src();
        match right.kind() {
            "identifier" => {
                self.info.exports.insert(
                    "default".into(),
                    ExportTarget::Local(text(right, src).into_owned()),
                );
            }
            "object" => {
                self.object_lit(right, "module.exports", &[], depth + 1);
                let members = self
                    .info
                    .objects
                    .get("module.exports")
                    .cloned()
                    .unwrap_or_default();
                for (path, m) in members {
                    if path.contains('.') {
                        continue;
                    }
                    let target = match m {
                        ObjMember::Unit(i) => {
                            self.b.sum.units[i].exported = true;
                            ExportTarget::Unit(i)
                        }
                        ObjMember::Ref(Callee::Name(l)) => ExportTarget::Local(l),
                        ObjMember::Ref(c) => ExportTarget::Callee(c),
                    };
                    self.info.exports.insert(path, target);
                }
            }
            "call_expression" => {
                if let Some(spec) = self.require_spec(right) {
                    self.info.star_exports.push(spec);
                } else {
                    self.visit(right, depth + 1);
                }
            }
            k if is_fn(right) || k == "class" => {
                let name = field(right, "name")
                    .map(|x| self.txt(x))
                    .unwrap_or_else(|| "default".to_string());
                if k == "class" {
                    self.class_decl(right, Some(name.clone()), depth + 1);
                    self.info
                        .exports
                        .insert("default".into(), ExportTarget::Local(name));
                } else if let Some(i) =
                    self.named_fn(right, &name, Some(name.clone()), None, true, depth + 1)
                {
                    self.info
                        .exports
                        .insert("default".into(), ExportTarget::Unit(i));
                }
            }
            _ => self.visit(right, depth + 1),
        }
    }

    fn export_stmt(&mut self, n: Node, depth: usize) {
        let src = self.src();
        let is_default = crate::syntax::children(n)
            .iter()
            .any(|c| c.kind() == "default");
        let source = field(n, "source").and_then(|s| string_value(s, src));
        for c in named_children(n) {
            match c.kind() {
                "export_clause" => {
                    for s in named_children(c) {
                        if s.kind() != "export_specifier" {
                            continue;
                        }
                        let Some(name) = field(s, "name").and_then(|x| property_name(x, src))
                        else {
                            continue;
                        };
                        let alias = field(s, "alias")
                            .and_then(|x| property_name(x, src))
                            .unwrap_or_else(|| name.clone());
                        let target = match &source {
                            Some(spec) => ExportTarget::Reexport {
                                spec: spec.clone(),
                                name: name.clone(),
                            },
                            None => ExportTarget::Local(name),
                        };
                        self.info.exports.insert(alias, target);
                    }
                }
                "namespace_export" => {}
                _ => {}
            }
        }
        if let Some(source) = source {
            if !named_children(n)
                .iter()
                .any(|c| matches!(c.kind(), "export_clause" | "namespace_export"))
            {
                self.info.star_exports.push(source);
            }
            return;
        }
        if let Some(decl) = field(n, "declaration") {
            match decl.kind() {
                "function_declaration"
                | "generator_function_declaration"
                | "class_declaration"
                | "abstract_class_declaration"
                | "interface_declaration" => {
                    if let Some(name) = field(decl, "name").map(|x| self.txt(x)) {
                        let key = if is_default {
                            "default".to_string()
                        } else {
                            name.clone()
                        };
                        self.info.exports.insert(key, ExportTarget::Local(name));
                    }
                }
                "lexical_declaration" | "variable_declaration" => {
                    for d in named_children(decl) {
                        if d.kind() != "variable_declarator" {
                            continue;
                        }
                        if let Some(nm) = field(d, "name").filter(|x| x.kind() == "identifier") {
                            let nm = text(nm, src).into_owned();
                            self.info
                                .exports
                                .insert(nm.clone(), ExportTarget::Local(nm));
                        }
                    }
                }
                _ => {}
            }
            self.visit(decl, depth + 1);
            // Decorators of an exported class are handled in class_decl.
            return;
        }
        if let Some(v) = field(n, "value") {
            match v.kind() {
                "identifier" => {
                    self.info.exports.insert(
                        "default".into(),
                        ExportTarget::Local(text(v, src).into_owned()),
                    );
                }
                k if is_fn(v) => {
                    let name = field(v, "name")
                        .map(|x| self.txt(x))
                        .unwrap_or_else(|| "default".to_string());
                    let _ = k;
                    if let Some(i) =
                        self.named_fn(v, &name, Some(name.clone()), None, true, depth + 1)
                    {
                        self.info
                            .exports
                            .insert("default".into(), ExportTarget::Unit(i));
                    }
                    return;
                }
                "class" => {
                    let name = field(v, "name")
                        .map(|x| self.txt(x))
                        .unwrap_or_else(|| "default".to_string());
                    self.class_decl(v, Some(name.clone()), depth + 1);
                    self.info
                        .exports
                        .insert("default".into(), ExportTarget::Local(name));
                    return;
                }
                "call_expression" => {
                    // export default wrap(handler) / wrap(async (req, res) => ...)
                    if let Some((callee, anon)) = self.unwrap_handler(v, 0) {
                        match (callee, anon) {
                            (Some(c), _) => {
                                self.info
                                    .exports
                                    .insert("default".into(), ExportTarget::Callee(c));
                            }
                            (None, Some(fnode)) => {
                                self.pending.insert(
                                    fnode.id(),
                                    Pending {
                                        name: "default".into(),
                                        entries: Vec::new(),
                                        export_default: true,
                                    },
                                );
                            }
                            _ => {}
                        }
                    }
                }
                "object" => {
                    self.object_lit(v, "module.exports", &[], depth + 1);
                    return;
                }
                _ => {}
            }
            self.visit(v, depth + 1);
        }
    }

    /// Finds the function inside wrapper calls (`asyncHandler(fn)`, `withAuth(handler)`):
    /// returns a reference callee or an anonymous function node.
    fn unwrap_handler<'t>(
        &self,
        n: Node<'t>,
        level: usize,
    ) -> Option<(Option<Callee>, Option<Node<'t>>)> {
        if level > 3 {
            return None;
        }
        match n.kind() {
            k if is_fn(n) || k == "generator_function" => Some((None, Some(n))),
            "identifier" | "member_expression" => Some((self.ref_callee(n), None)),
            "call_expression" => {
                let args = field(n, "arguments")
                    .map(named_children)
                    .unwrap_or_default();
                args.into_iter()
                    .rev()
                    .filter(|a| {
                        is_fn(*a)
                            || matches!(
                                a.kind(),
                                "identifier" | "member_expression" | "call_expression"
                            )
                    })
                    .find_map(|a| self.unwrap_handler(a, level + 1))
            }
            "parenthesized_expression" | "as_expression" | "satisfies_expression" => {
                self.unwrap_handler(n.named_child(0)?, level + 1)
            }
            _ => None,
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

    /// Registers an entry point whose handler is the expression `h`.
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
    ) -> bool {
        let Some((callee, anon)) = self.unwrap_handler(h, 0) else {
            return false;
        };
        if h.kind() == "call_expression" {
            // A wrapper such as requireAuth(handler) is itself a control.
            if let Some(f) = field(h, "function") {
                self.b.control(f, P, None);
            }
        }
        let unit = self.b.cur();
        match (callee, anon) {
            (Some(c), _) => {
                self.push_entry(
                    kind,
                    framework,
                    method,
                    route,
                    rule_id,
                    HandlerRef::Callee { unit, callee: c },
                );
                true
            }
            (None, Some(fnode)) => {
                let e = self.push_entry(
                    kind,
                    framework,
                    method,
                    route,
                    rule_id,
                    HandlerRef::Unit(PLACEHOLDER),
                );
                let p = self.pending.entry(fnode.id()).or_insert(Pending {
                    name: label.to_string(),
                    entries: Vec::new(),
                    export_default: false,
                });
                p.entries.push(e);
                true
            }
            _ => false,
        }
    }

    fn route_framework(&self) -> (Option<String>, String) {
        let r = rules();
        for fw in &r.ts.route_framework {
            if self.imports_any(&fw.packages) {
                return (Some(fw.name.clone()), fw.rule.clone());
            }
        }
        for fw in &r.ts.route_framework {
            if fw.packages.iter().any(|p| self.b.ctx.deps.contains(p)) {
                return (Some(fw.name.clone()), fw.rule.clone());
            }
        }
        (None, "ts.http.route".into())
    }

    /// `.route('/x')` earlier in a call chain (`router.route('/x').get(h).post(h)`).
    fn chained_route(&self, f: Node) -> Option<String> {
        let mut obj = field(f, "object");
        let mut guard = 0;
        while let Some(o) = obj {
            guard += 1;
            if guard > 16 || o.kind() != "call_expression" {
                return None;
            }
            let of = field(o, "function")?;
            if of.kind() != "member_expression" {
                return None;
            }
            let prop = field(of, "property").map(|p| self.txt(p))?;
            if prop == "route" {
                let args = field(o, "arguments")
                    .map(named_children)
                    .unwrap_or_default();
                return args.first().and_then(|a| string_value(*a, self.src()));
            }
            obj = field(of, "object");
        }
        None
    }

    /// The key of the object pair this call chain is the value of (tRPC routers).
    fn enclosing_pair_key(&self, n: Node) -> Option<String> {
        let mut cur = n.parent();
        let mut guard = 0;
        while let Some(p) = cur {
            guard += 1;
            if guard > 16 {
                return None;
            }
            match p.kind() {
                "pair" => return field(p, "key").and_then(|k| property_name(k, self.src())),
                "member_expression"
                | "call_expression"
                | "arguments"
                | "await_expression"
                | "parenthesized_expression" => cur = p.parent(),
                _ => return None,
            }
        }
        None
    }

    fn recv_is_foreign_import(&self, callee: Option<&Callee>, framework_pkgs: &[String]) -> bool {
        if let Some(Callee::Member {
            recv: Recv::Var(v), ..
        }) = callee
            && let Some(b) = self.binding(v)
        {
            let spec = &b.spec;
            let relative = spec.starts_with('.') || spec.starts_with('/');
            return !relative
                && !framework_pkgs
                    .iter()
                    .any(|p| spec == p || spec.starts_with(&format!("{p}/")));
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn entry_call(
        &mut self,
        n: Node,
        f: Node,
        segs: &[String],
        callee: Option<&Callee>,
        args: &[Node],
        depth: usize,
    ) {
        let src = self.src();
        let r = rules();
        let Some(name) = segs.last().cloned() else {
            return;
        };
        let member = matches!(callee, Some(Callee::Member { .. }));
        let all_fw_pkgs: Vec<String> =
            r.ts.route_framework
                .iter()
                .flat_map(|f| f.packages.clone())
                .collect();

        // tRPC procedures: publicProcedure.input(...).query(fn)
        if member
            && r.ts.misc.trpc_methods.contains(&name)
            && segs
                .iter()
                .take(segs.len() - 1)
                .any(|s| s.ends_with("procedure") || s.ends_with("Procedure"))
        {
            if let Some(h) = args.first() {
                let route = self.enclosing_pair_key(n);
                let label = route.clone().unwrap_or_else(|| format!("{name}()"));
                self.handler_entry(
                    *h,
                    &label,
                    EntryPointKind::Rpc,
                    Some("trpc"),
                    None,
                    route,
                    "ts.trpc.procedure",
                );
            }
            return;
        }

        // HTTP verbs: app.get(path, ...handlers) / router.route(path).get(handler)
        if member && r.ts.http_verbs.contains(&name) {
            let path_arg = args.first().and_then(|a| string_value(*a, src));
            let route = path_arg.clone().or_else(|| self.chained_route(f));
            let min_args = if path_arg.is_some() { 2 } else { 1 };
            let last = args.last().copied();
            let handler_like = last
                .map(|l| {
                    is_fn(l)
                        || matches!(
                            l.kind(),
                            "identifier" | "member_expression" | "call_expression"
                        )
                })
                .unwrap_or(false);
            if route.is_some()
                && args.len() >= min_args
                && handler_like
                && !self.recv_is_foreign_import(callee, &all_fw_pkgs)
            {
                let (fw, rule) = self.route_framework();
                let verb = match name.as_str() {
                    "del" => "DELETE".to_string(),
                    v => v.to_ascii_uppercase(),
                };
                let first_handler = if path_arg.is_some() { 1 } else { 0 };
                for mw in args.iter().take(args.len() - 1).skip(first_handler) {
                    self.b.control(*mw, P, None);
                }
                let label = format!("{name}(\"{}\")", route.clone().unwrap_or_default());
                self.handler_entry(
                    last.unwrap(),
                    &label,
                    EntryPointKind::HttpRoute,
                    fw.as_deref(),
                    Some(verb),
                    route,
                    &rule,
                );
            }
            return;
        }

        match name.as_str() {
            "use" if member => {
                let mut path = None;
                for (i, a) in args.iter().enumerate() {
                    if i == 0
                        && let Some(p) = string_value(*a, src)
                    {
                        path = Some(p);
                        continue;
                    }
                    self.b.control(*a, P, None);
                }
                if let (Some(p), Some(last)) = (path, args.last())
                    && args.len() >= 2
                    && is_fn(*last)
                {
                    let (fw, rule) = self.route_framework();
                    let label = format!("use(\"{p}\")");
                    self.handler_entry(
                        *last,
                        &label,
                        EntryPointKind::HttpRoute,
                        fw.as_deref(),
                        None,
                        Some(p),
                        &rule,
                    );
                }
            }
            "register" if member => {
                for a in args {
                    self.b.control(*a, P, None);
                }
            }
            "route" if member && args.len() == 1 && args[0].kind() == "object" => {
                // fastify.route({ method, url, handler })
                let obj = args[0];
                let mut method = None;
                let mut url = None;
                let mut handler = None;
                for p in named_children(obj) {
                    if p.kind() != "pair" {
                        continue;
                    }
                    let (Some(k), Some(v)) = (field(p, "key"), field(p, "value")) else {
                        continue;
                    };
                    match property_name(k, src).as_deref() {
                        Some("method") => {
                            method = string_value(v, src).or_else(|| {
                                (v.kind() == "array").then(|| {
                                    named_children(v)
                                        .iter()
                                        .filter_map(|x| string_value(*x, src))
                                        .collect::<Vec<_>>()
                                        .join(",")
                                })
                            })
                        }
                        Some("url") | Some("path") => url = string_value(v, src),
                        Some("handler") => handler = Some(v),
                        Some("preHandler") | Some("onRequest") | Some("preValidation") => {
                            self.b.control(v, P, None);
                        }
                        _ => {}
                    }
                }
                if let Some(h) = handler {
                    let label = format!("route(\"{}\")", url.clone().unwrap_or_default());
                    self.handler_entry(
                        h,
                        &label,
                        EntryPointKind::HttpRoute,
                        Some("fastify"),
                        method.map(|m| m.to_ascii_uppercase()),
                        url,
                        "ts.fastify.route_object",
                    );
                }
            }
            "createServer" => {
                let from_http = match callee {
                    Some(Callee::Name(n)) => self
                        .binding(n)
                        .map(|b| r.ts.misc.http_server_modules.contains(&b.spec))
                        .unwrap_or(false),
                    _ => {
                        segs.len() == 2
                            && self
                                .binding(&segs[0])
                                .map(|b| r.ts.misc.http_server_modules.contains(&b.spec))
                                .unwrap_or(false)
                    }
                };
                if from_http
                    && let Some(h) = args.last()
                    && (is_fn(*h) || h.kind() == "identifier" || h.kind() == "member_expression")
                {
                    self.handler_entry(
                        *h,
                        "createServer()",
                        EntryPointKind::HttpRoute,
                        Some("node-http"),
                        None,
                        None,
                        "ts.node.create_server",
                    );
                }
            }
            "action" if member && segs.iter().any(|s| s == "command") => {
                if let Some(h) = args.first() {
                    let route = self.chained_string_arg(f, "command");
                    let label = format!("action(\"{}\")", route.clone().unwrap_or_default());
                    self.handler_entry(
                        *h,
                        &label,
                        EntryPointKind::Cli,
                        Some("commander"),
                        None,
                        route,
                        "ts.commander.action",
                    );
                }
            }
            "command"
                if member
                    && args.len() >= 2
                    && self.imports_any(&r.ts.misc.cli_modules)
                    && args
                        .last()
                        .map(|l| is_fn(*l) || l.kind() == "identifier")
                        .unwrap_or(false) =>
            {
                let route = args.first().and_then(|a| string_value(*a, src));
                let label = format!("command(\"{}\")", route.clone().unwrap_or_default());
                self.handler_entry(
                    *args.last().unwrap(),
                    &label,
                    EntryPointKind::Cli,
                    Some("yargs"),
                    None,
                    route,
                    "ts.yargs.command",
                );
            }
            "process" | "consume" | "subscribe"
                if member && self.imports_any(&r.ts.misc.queue_modules) =>
            {
                if let Some(h) = args.last()
                    && (is_fn(*h) || h.kind() == "identifier" || h.kind() == "member_expression")
                {
                    let route = args.first().and_then(|a| string_value(*a, src));
                    let fw = self.first_import_of(&r.ts.misc.queue_modules);
                    let label = format!("{name}()");
                    self.handler_entry(
                        *h,
                        &label,
                        EntryPointKind::MessageHandler,
                        fw.as_deref(),
                        None,
                        route,
                        "ts.queue.consumer",
                    );
                }
            }
            "run" | "create" if member && self.imports_any(&r.ts.misc.queue_modules) => {
                if let Some(obj) = args.first().filter(|a| a.kind() == "object") {
                    for p in named_children(*obj) {
                        let (Some(k), Some(v)) = (field(p, "key"), field(p, "value")) else {
                            continue;
                        };
                        let key = property_name(k, src).unwrap_or_default();
                        if matches!(
                            key.as_str(),
                            "eachMessage" | "eachBatch" | "handleMessage" | "handleMessageBatch"
                        ) {
                            let fw = self.first_import_of(&r.ts.misc.queue_modules);
                            self.handler_entry(
                                v,
                                &key,
                                EntryPointKind::MessageHandler,
                                fw.as_deref(),
                                None,
                                None,
                                "ts.queue.consumer",
                            );
                        }
                    }
                }
            }
            "schedule" | "scheduleJob"
                if args.len() >= 2 && self.imports_any(&r.ts.misc.cron_modules) =>
            {
                let route = string_value(args[0], src);
                let fw = self.first_import_of(&r.ts.misc.cron_modules);
                self.handler_entry(
                    *args.last().unwrap(),
                    "schedule()",
                    EntryPointKind::Scheduled,
                    fw.as_deref(),
                    None,
                    route,
                    "ts.cron.schedule",
                );
            }
            n2 if r.ts.misc.graphql_servers.iter().any(|g| g == n2) => {
                self.graphql_entry(args, depth);
            }
            _ => {}
        }
    }

    /// First string argument of an earlier call named `method` in the chain.
    fn chained_string_arg(&self, f: Node, method: &str) -> Option<String> {
        let mut obj = field(f, "object");
        let mut guard = 0;
        while let Some(o) = obj {
            guard += 1;
            if guard > 16 || o.kind() != "call_expression" {
                return None;
            }
            let of = field(o, "function")?;
            if of.kind() != "member_expression" {
                return None;
            }
            if field(of, "property").map(|p| self.txt(p)).as_deref() == Some(method) {
                let args = field(o, "arguments")
                    .map(named_children)
                    .unwrap_or_default();
                return args.first().and_then(|a| string_value(*a, self.src()));
            }
            obj = field(of, "object");
        }
        None
    }

    fn graphql_entry(&mut self, args: &[Node], depth: usize) {
        let src = self.src();
        let Some(obj) = args.first().filter(|a| a.kind() == "object") else {
            return;
        };
        let unit = self.b.cur();
        for p in named_children(*obj) {
            let (key, value) = match p.kind() {
                "pair" => (
                    field(p, "key").and_then(|k| property_name(k, src)),
                    field(p, "value"),
                ),
                "shorthand_property_identifier" => (Some(text(p, src).into_owned()), Some(p)),
                _ => continue,
            };
            if key.as_deref() != Some("resolvers") {
                continue;
            }
            let Some(v) = value else { continue };
            let refs: Vec<ObjRef> = match v.kind() {
                "identifier" | "shorthand_property_identifier" => {
                    vec![ObjRef::Name(text(v, src).into_owned())]
                }
                "array" => named_children(v)
                    .into_iter()
                    .filter(|x| x.kind() == "identifier")
                    .map(|x| ObjRef::Name(text(x, src).into_owned()))
                    .collect(),
                "object" => {
                    self.inline_objects += 1;
                    let k = format!("@resolvers{}", self.inline_objects);
                    self.object_lit(v, &k, &[], depth + 1);
                    vec![ObjRef::Inline(k)]
                }
                _ => Vec::new(),
            };
            for obj in refs {
                self.push_entry(
                    EntryPointKind::Rpc,
                    Some("graphql"),
                    None,
                    None,
                    "ts.graphql.resolver",
                    HandlerRef::ObjectFns { unit, obj },
                );
            }
        }
    }

    /// Local unit behind an export name, if it is defined in this file.
    fn export_unit(&self, name: &str) -> Option<usize> {
        match self.info.exports.get(name)? {
            ExportTarget::Unit(i) => Some(*i),
            ExportTarget::Local(l) => self.info.scope.get(&(None, l.clone())).copied(),
            _ => None,
        }
    }

    fn finalize(&mut self, root: Node) {
        let r = rules();
        // Units exported by name (`export { a }`, `module.exports = { a }`).
        let names: Vec<String> = self.info.exports.keys().cloned().collect();
        for n in &names {
            if let Some(u) = self.export_unit(n) {
                self.b.sum.units[u].exported = true;
            }
            if let Some(ExportTarget::Local(l)) = self.info.exports.get(n).cloned()
                && self.info.objects.contains_key(&l)
            {
                self.mark_object_exported(&l);
            }
        }
        let path = self.b.path.to_string();
        let file = crate::fsutil::file_name(&path).to_string();
        // Next.js app router route handlers.
        if r.ts.next.route_files.contains(&file) && is_app_router(&path) {
            let route = next_app_route(&path);
            for m in &r.ts.next.route_methods {
                if let Some(u) = self.export_unit(m) {
                    self.push_entry(
                        EntryPointKind::HttpRoute,
                        Some("nextjs"),
                        Some(m.clone()),
                        Some(route.clone()),
                        "ts.nextjs.route_handler",
                        HandlerRef::Unit(u),
                    );
                }
            }
        }
        // Next.js pages/api.
        if let Some(route) = next_pages_api_route(&path)
            && self.info.exports.contains_key("default")
        {
            self.push_entry(
                EntryPointKind::HttpRoute,
                Some("nextjs"),
                None,
                Some(route),
                "ts.nextjs.pages_api",
                HandlerRef::DefaultExport,
            );
        }
        // Next.js middleware.
        if r.ts.next.middleware_files.contains(&path) {
            let target = self
                .export_unit("middleware")
                .map(HandlerRef::Unit)
                .unwrap_or(HandlerRef::DefaultExport);
            if self.info.exports.contains_key("middleware")
                || self.info.exports.contains_key("default")
            {
                self.push_entry(
                    EntryPointKind::HttpRoute,
                    Some("nextjs"),
                    None,
                    None,
                    "ts.nextjs.middleware",
                    target,
                );
                self.b.sum.markers.push(crate::model::MarkerDraft {
                    line: 1,
                    kind: crate::MarkerKind::Control,
                    rule_id: "ts.control.middleware".into(),
                    detail: Some("middleware: nextjs middleware".into()),
                    unit: Some(0),
                });
            }
        }
        // "use server" (file directive: every exported function; function directive).
        let mut actions: Vec<usize> = std::mem::take(&mut self.use_server_units);
        if has_use_server(root, self.src()) {
            let names: Vec<String> = self.info.exports.keys().cloned().collect();
            for n in names {
                if let Some(u) = self.export_unit(&n) {
                    actions.push(u);
                }
            }
        }
        actions.sort_unstable();
        actions.dedup();
        for u in actions {
            let route = Some(self.b.sum.units[u].name.clone());
            self.push_entry(
                EntryPointKind::ServerAction,
                Some("nextjs"),
                None,
                route,
                "ts.nextjs.server_action",
                HandlerRef::Unit(u),
            );
        }
        // AWS Lambda style handlers.
        for h in &r.ts.misc.lambda_handler_names {
            if let Some(u) = self.export_unit(h) {
                self.push_entry(
                    EntryPointKind::Serverless,
                    Some("aws-lambda"),
                    None,
                    None,
                    "ts.lambda.handler",
                    HandlerRef::Unit(u),
                );
            }
        }
    }
}

fn join_route(prefix: &str, path: &str) -> String {
    let p = prefix.trim_matches('/');
    let s = path.trim_matches('/');
    match (p.is_empty(), s.is_empty()) {
        (true, true) => "/".into(),
        (true, false) => format!("/{s}"),
        (false, true) => format!("/{p}"),
        (false, false) => format!("/{p}/{s}"),
    }
}

fn is_app_router(path: &str) -> bool {
    path.starts_with("app/") || path.contains("/app/")
}

/// `src/app/api/users/[id]/route.ts` -> `/api/users/[id]`; route groups `(x)` and slots `@x`
/// are dropped.
fn next_app_route(path: &str) -> String {
    let dir = crate::fsutil::dir_of(path);
    let segs: Vec<&str> = dir.split('/').collect();
    let start = segs
        .iter()
        .rposition(|s| *s == "app")
        .map(|i| i + 1)
        .unwrap_or(0);
    let parts: Vec<&str> = segs[start..]
        .iter()
        .copied()
        .filter(|s| {
            !(s.starts_with('(') && s.ends_with(')')) && !s.starts_with('@') && !s.is_empty()
        })
        .collect();
    format!("/{}", parts.join("/"))
}

/// `pages/api/users/[id].ts` -> `/api/users/[id]`.
fn next_pages_api_route(path: &str) -> Option<String> {
    let rest = path
        .strip_prefix("pages/api/")
        .or_else(|| path.strip_prefix("src/pages/api/"))
        .or_else(|| {
            path.find("/pages/api/")
                .map(|i| &path[i + "/pages/api/".len()..])
        })?;
    let stem = match rest.rfind('.') {
        Some(i) => &rest[..i],
        None => rest,
    };
    let stem = stem.strip_suffix("/index").unwrap_or(stem);
    let stem = if stem == "index" { "" } else { stem };
    Some(if stem.is_empty() {
        "/api".to_string()
    } else {
        format!("/api/{stem}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_routes() {
        assert_eq!(
            next_app_route("src/app/api/users/[id]/route.ts"),
            "/api/users/[id]"
        );
        assert_eq!(next_app_route("app/(shop)/cart/route.js"), "/cart");
        assert_eq!(next_app_route("app/route.ts"), "/");
        assert_eq!(
            next_pages_api_route("pages/api/users/index.ts").as_deref(),
            Some("/api/users")
        );
        assert_eq!(
            next_pages_api_route("src/pages/api/hello.js").as_deref(),
            Some("/api/hello")
        );
        assert_eq!(next_pages_api_route("src/pages/index.tsx"), None);
        assert_eq!(join_route("users", ":id"), "/users/:id");
        assert_eq!(join_route("", ""), "/");
    }
}
