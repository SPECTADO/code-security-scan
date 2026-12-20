//! Basic-tier extractors for Rust, Kotlin and Swift (docs/design/stage2.md § 8.2): functions and
//! methods, imports, call names (resolved later as `name_only`), cheap entry-point rules and
//! sinks matched on call paths.

use tree_sitter::{Node, Tree};

use super::{Base, FileCtx, MAX_ROUTE, callee_label};
use crate::model::FileSummary;
use crate::model::{BasicInfo, Callee, EntryCand, HandlerRef, Lang, Recv};
use crate::rules::{SinkRule, rules};
use crate::syntax::{clip, field, named_children, string_value, text};
use crate::{EntryPointKind, Options, UnitKind};

struct Basic<'a> {
    b: Base<'a>,
    lang: Lang,
    info: BasicInfo,
    /// Owner (type) names of enclosing impl/class/extension blocks.
    owners: Vec<String>,
    /// Kotlin class-level `@RequestMapping` prefixes, innermost last.
    class_prefixes: Vec<Option<String>>,
    imports_vapor: bool,
}

pub(crate) fn extract(
    tree: &Tree,
    src: &[u8],
    path: &str,
    lang: Lang,
    opts: &Options,
    ctx: &FileCtx,
) -> FileSummary {
    let root = tree.root_node();
    let (module, sep) = match lang {
        Lang::Rust => (rust_module_path(path), "::"),
        Lang::Kotlin => (
            kotlin_package(root, src).unwrap_or_else(|| crate::fsutil::file_stem(path).to_string()),
            ".",
        ),
        _ => (swift_module(path), "."),
    };
    let mut info = BasicInfo::default();
    if lang == Lang::Kotlin {
        info.package = kotlin_package(root, src);
    } else if lang == Lang::Rust {
        info.package = Some(module.clone());
    }
    let mut x = Basic {
        b: Base::new(src, path, lang, module, sep, opts, ctx),
        lang,
        info,
        owners: Vec::new(),
        class_prefixes: Vec::new(),
        imports_vapor: false,
    };
    if root.has_error() {
        x.b.partial();
    }
    x.visit(root, 0);
    if lang == Lang::Swift && crate::fsutil::file_name(path) == "main.swift" {
        x.push_entry(
            EntryPointKind::Main,
            None,
            None,
            None,
            "swift.main",
            HandlerRef::Module,
        );
    }
    let mut sum = x.b.finish();
    if ctx.is_test {
        sum.entries.clear();
    }
    sum.basic = Some(x.info);
    sum
}

/// Rust module path from the file path: `src/handlers/users.rs` -> `handlers::users`,
/// `src/lib.rs` / `src/main.rs` -> `crate`, `src/a/mod.rs` -> `a`.
pub(crate) fn rust_module_segments(path: &str) -> Vec<String> {
    let rel = match path.rfind("src/") {
        Some(i) if i == 0 || path.as_bytes()[i - 1] == b'/' => &path[i + 4..],
        _ => path,
    };
    let rel = rel.strip_suffix(".rs").unwrap_or(rel);
    let mut segs: Vec<String> = rel.split('/').map(str::to_string).collect();
    if segs.first().map(String::as_str) == Some("bin") {
        return Vec::new();
    }
    if matches!(
        segs.last().map(String::as_str),
        Some("mod" | "lib" | "main")
    ) {
        segs.pop();
    }
    segs
}

fn rust_module_path(path: &str) -> String {
    let segs = rust_module_segments(path);
    if segs.is_empty() {
        "crate".into()
    } else {
        segs.join("::")
    }
}

fn kotlin_package(root: Node, src: &[u8]) -> Option<String> {
    named_children(root)
        .into_iter()
        .find(|n| n.kind() == "package_header")
        .and_then(|p| p.named_child(0))
        .map(|q| text(q, src).trim().to_string())
}

/// Swift module of a file: the target directory under `Sources/`, else the first directory.
pub(crate) fn swift_module(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').collect();
    if let Some(i) = parts.iter().position(|p| *p == "Sources" || *p == "Tests")
        && i + 2 < parts.len()
    {
        return parts[i + 1].to_string();
    }
    if parts.len() > 1 {
        parts[0].to_string()
    } else {
        crate::fsutil::file_stem(path).to_string()
    }
}

impl<'a> Basic<'a> {
    fn src(&self) -> &'a [u8] {
        self.b.src
    }

    fn txt(&self, n: Node) -> String {
        self.b.text(n)
    }

    fn visit(&mut self, n: Node, depth: usize) {
        if depth > self.b.opts.max_ast_depth {
            self.b.partial();
            return;
        }
        match self.lang {
            Lang::Rust => self.visit_rust(n, depth),
            Lang::Kotlin => self.visit_kotlin(n, depth),
            _ => self.visit_swift(n, depth),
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

    fn unit(&mut self, n: Node, name: &str, exported: bool, depth: usize) -> Option<usize> {
        let owner = self.owners.last().cloned();
        let kind = if owner.is_some() {
            UnitKind::Method
        } else {
            UnitKind::Function
        };
        let idx = self
            .b
            .add_unit(n, kind, name, Some(name.to_string()), owner, exported);
        if let Some(i) = idx {
            self.b.stack.push(i);
            self.visit_children(n, depth);
            self.b.stack.pop();
        } else {
            self.visit_children(n, depth);
        }
        idx
    }

    fn push_entry(
        &mut self,
        kind: EntryPointKind,
        framework: Option<&str>,
        http_method: Option<String>,
        route: Option<String>,
        rule_id: &str,
        target: HandlerRef,
    ) {
        self.b.sum.entries.push(EntryCand {
            kind,
            framework: framework.map(|f| clip(f, 64)),
            http_method: http_method.map(|m| clip(&m, 16)),
            route: route.map(|r| clip(&r, MAX_ROUTE)),
            rule_id: rule_id.to_string(),
            target,
        });
    }

    fn sinks(&mut self, n: Node, segs: &[String], first_arg: Option<Node>, table: &[SinkRule]) {
        if segs.is_empty() {
            return;
        }
        for rule in table {
            let hit = rule.callees.iter().any(|c| {
                let pat: Vec<&str> = c.split(['.', ':']).filter(|s| !s.is_empty()).collect();
                pat.len() <= segs.len()
                    && segs[segs.len() - pat.len()..]
                        .iter()
                        .zip(&pat)
                        .all(|(a, b)| a == b)
            });
            if !hit {
                continue;
            }
            if rule.arg.as_deref() == Some("dynamic") {
                match first_arg {
                    Some(a)
                        if string_value(a, self.src()).is_none()
                            && !a.kind().contains("string") => {}
                    _ => continue,
                }
            }
            self.b.add_sink(n, &rule.kind, callee_label(segs), &rule.id);
            return;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Rust

    fn rust_type_name(&self, n: Node) -> Option<String> {
        match n.kind() {
            "type_identifier" | "identifier" => Some(self.txt(n)),
            "generic_type" => self.rust_type_name(field(n, "type")?),
            "scoped_type_identifier" => field(n, "name").map(|x| self.txt(x)),
            "reference_type" | "pointer_type" => self.rust_type_name(field(n, "type")?),
            _ => None,
        }
    }

    fn rust_segments(&self, n: Node) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = Some(n);
        let mut guard = 0;
        while let Some(x) = cur {
            guard += 1;
            if guard > 64 {
                break;
            }
            match x.kind() {
                "identifier" | "field_identifier" | "self" | "super" | "crate"
                | "type_identifier" => {
                    out.push(self.txt(x));
                    cur = None;
                }
                "scoped_identifier" | "scoped_type_identifier" => {
                    if let Some(nm) = field(x, "name") {
                        out.push(self.txt(nm));
                    }
                    cur = field(x, "path");
                }
                "field_expression" => {
                    if let Some(f) = field(x, "field") {
                        out.push(self.txt(f));
                    }
                    cur = field(x, "value");
                }
                "call_expression" => cur = field(x, "function"),
                "generic_function" => cur = field(x, "function"),
                "generic_type" => cur = field(x, "type"),
                _ => cur = None,
            }
        }
        out.reverse();
        out
    }

    fn rust_use_paths(&self, n: Node, prefix: &str, out: &mut Vec<String>, depth: usize) {
        if depth > 16 {
            return;
        }
        let join = |p: &str, s: &str| {
            if p.is_empty() {
                s.to_string()
            } else {
                format!("{p}::{s}")
            }
        };
        match n.kind() {
            "identifier" | "crate" | "self" | "super" | "scoped_identifier" => {
                out.push(join(prefix, &self.txt(n).replace(' ', "")))
            }
            "use_as_clause" => {
                if let Some(p) = field(n, "path") {
                    self.rust_use_paths(p, prefix, out, depth + 1);
                }
            }
            "use_wildcard" => {
                if let Some(p) = n.named_child(0) {
                    out.push(join(prefix, &self.txt(p).replace(' ', "")));
                }
            }
            "scoped_use_list" => {
                let p = field(n, "path")
                    .map(|p| join(prefix, &self.txt(p).replace(' ', "")))
                    .unwrap_or_else(|| prefix.to_string());
                if let Some(list) = field(n, "list") {
                    self.rust_use_paths(list, &p, out, depth + 1);
                }
            }
            "use_list" => {
                for c in named_children(n) {
                    self.rust_use_paths(c, prefix, out, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn visit_rust(&mut self, n: Node, depth: usize) {
        let r = rules();
        match n.kind() {
            "function_item" => {
                let Some(name) = field(n, "name").map(|x| self.txt(x)) else {
                    return self.visit_children(n, depth);
                };
                let exported = named_children(n)
                    .iter()
                    .any(|c| c.kind() == "visibility_modifier");
                let top = self.owners.is_empty();
                // Route attributes on the preceding lines: #[get("/x")].
                let mut routes = Vec::new();
                let mut prev = n.prev_named_sibling();
                while let Some(p) = prev {
                    if p.kind() != "attribute_item" {
                        break;
                    }
                    if let Some(attr) = p.named_child(0) {
                        let path = attr.named_child(0).map(|x| self.txt(x)).unwrap_or_default();
                        let last = path.rsplit("::").next().unwrap_or("").to_string();
                        if r.rust.route_attributes.contains(&last) {
                            let t = self.txt(attr);
                            routes.push((last, first_quoted(&t)));
                        }
                    }
                    prev = p.prev_named_sibling();
                }
                let idx = self.unit(n, &name, exported, depth);
                if let Some(i) = idx {
                    if top && name == "main" {
                        self.push_entry(
                            EntryPointKind::Main,
                            None,
                            None,
                            None,
                            "rust.main",
                            HandlerRef::Unit(i),
                        );
                    }
                    for (m, route) in routes {
                        let method = (m != "route").then(|| m.to_ascii_uppercase());
                        self.push_entry(
                            EntryPointKind::HttpRoute,
                            Some("actix-web/rocket"),
                            method,
                            route,
                            "rust.attribute.route",
                            HandlerRef::Unit(i),
                        );
                    }
                }
            }
            "impl_item" => {
                let owner = field(n, "type").and_then(|t| self.rust_type_name(t));
                if let Some(o) = owner {
                    self.owners.push(o);
                    if let Some(body) = field(n, "body") {
                        self.visit_children(body, depth + 1);
                    }
                    self.owners.pop();
                } else {
                    self.visit_children(n, depth);
                }
            }
            "trait_item" => {
                let owner = field(n, "name").map(|x| self.txt(x));
                if let Some(o) = owner {
                    self.info.type_names.push(o.clone());
                    self.owners.push(o);
                    if let Some(body) = field(n, "body") {
                        self.visit_children(body, depth + 1);
                    }
                    self.owners.pop();
                }
            }
            "mod_item" => {
                let name = field(n, "name").map(|x| self.txt(x)).unwrap_or_default();
                match field(n, "body") {
                    Some(body) => {
                        self.owners.push(name);
                        self.visit_children(body, depth + 1);
                        self.owners.pop();
                    }
                    None => self.info.mods.push(name),
                }
            }
            "use_declaration" => {
                if let Some(arg) = field(n, "argument") {
                    let mut out = Vec::new();
                    self.rust_use_paths(arg, "", &mut out, 0);
                    self.info.imports.extend(out);
                }
            }
            "struct_item" | "enum_item" => {
                if let Some(nm) = field(n, "name") {
                    self.info.type_names.push(self.txt(nm));
                }
                self.visit_children(n, depth);
            }
            "call_expression" => {
                let Some(f) = field(n, "function") else {
                    return self.visit_children(n, depth);
                };
                let segs = self.rust_segments(f);
                if let Some(last) = segs.last() {
                    let callee = if f.kind() == "field_expression" {
                        Callee::Member {
                            recv: Recv::Unknown,
                            name: last.clone(),
                        }
                    } else {
                        Callee::Name(last.clone())
                    };
                    self.b.add_call(callee, false);
                }
                let args: Vec<Node> = field(n, "arguments")
                    .map(named_children)
                    .unwrap_or_default();
                self.sinks(n, &segs, args.first().copied(), &r.rust_sinks.sink);
                if segs.last().map(String::as_str) == Some("route")
                    && args.len() >= 2
                    && let Some(route) = string_value(args[0], self.src())
                {
                    self.axum_route(&route, args[1]);
                }
                self.visit_children(n, depth);
            }
            "line_comment" | "block_comment" => {}
            _ => self.visit_children(n, depth),
        }
    }

    /// axum `.route("/x", get(h).post(h2))`.
    fn axum_route(&mut self, route: &str, expr: Node) {
        let r = rules();
        let unit = self.b.cur();
        let mut cur = Some(expr);
        let mut guard = 0;
        while let Some(c) = cur {
            guard += 1;
            if guard > 16 || c.kind() != "call_expression" {
                break;
            }
            let Some(f) = field(c, "function") else { break };
            let args: Vec<Node> = field(c, "arguments")
                .map(named_children)
                .unwrap_or_default();
            let (method, next) = match f.kind() {
                "identifier" | "scoped_identifier" => (self.rust_segments(f).last().cloned(), None),
                "field_expression" => (field(f, "field").map(|x| self.txt(x)), field(f, "value")),
                _ => (None, None),
            };
            if let (Some(m), Some(h)) = (method, args.first())
                && r.rust.axum_methods.contains(&m)
                && let Some(name) = self.rust_segments(*h).last().cloned()
            {
                self.push_entry(
                    EntryPointKind::HttpRoute,
                    Some("axum"),
                    Some(if m == "any" {
                        "ALL".into()
                    } else {
                        m.to_ascii_uppercase()
                    }),
                    Some(route.to_string()),
                    "rust.axum.route",
                    HandlerRef::Callee {
                        unit,
                        callee: Callee::Name(name),
                    },
                );
            }
            cur = next;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Kotlin

    fn kotlin_segments(&self, n: Node) -> Vec<String> {
        let mut out = Vec::new();
        self.kotlin_segs_into(n, &mut out, 0);
        out
    }

    fn kotlin_segs_into(&self, n: Node, out: &mut Vec<String>, depth: usize) {
        if depth > 64 {
            return;
        }
        match n.kind() {
            "identifier" | "simple_identifier" | "this_expression" => out.push(self.txt(n)),
            "navigation_expression" => {
                for c in named_children(n) {
                    self.kotlin_segs_into(c, out, depth + 1);
                }
            }
            "call_expression" => {
                if let Some(c) = n.named_child(0) {
                    self.kotlin_segs_into(c, out, depth + 1);
                }
            }
            "navigation_suffix" => {
                if let Some(c) = n.named_child(0) {
                    self.kotlin_segs_into(c, out, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn kotlin_annotations(&self, n: Node) -> Vec<(String, Option<String>)> {
        let mut out = Vec::new();
        for m in named_children(n) {
            if m.kind() != "modifiers" {
                continue;
            }
            for a in named_children(m) {
                if a.kind() != "annotation" {
                    continue;
                }
                let t = self.txt(a);
                let name = t
                    .trim_start_matches('@')
                    .split(|c: char| c == '(' || c.is_whitespace())
                    .next()
                    .unwrap_or("")
                    .rsplit('.')
                    .next()
                    .unwrap_or("")
                    .to_string();
                out.push((name, first_quoted(&t)));
            }
        }
        out
    }

    /// Class-level `@RequestMapping("/api")`: in `modifiers`, or (grammar quirk) as annotated
    /// expressions preceding the class.
    fn kotlin_class_prefix(&self, class: Node) -> Option<String> {
        for (name, arg) in self.kotlin_annotations(class) {
            if name == "RequestMapping" {
                return arg;
            }
        }
        let mut prev = class.prev_named_sibling();
        let mut guard = 0;
        while let Some(p) = prev {
            guard += 1;
            if guard > 4 || p.kind() != "annotated_expression" {
                break;
            }
            let t = self.txt(p);
            if let Some(i) = t.find("RequestMapping") {
                return first_quoted(&t[i..]);
            }
            prev = p.prev_named_sibling();
        }
        None
    }

    fn visit_kotlin(&mut self, n: Node, depth: usize) {
        let r = rules();
        match n.kind() {
            "import" | "import_header" => {
                if let Some(q) = n.named_child(0) {
                    let mut t = self.txt(q).trim().to_string();
                    if self.txt(n).trim_end().ends_with(".*") && !t.ends_with(".*") {
                        t.push_str(".*");
                    }
                    self.info.imports.push(t);
                }
            }
            "package_header" => {}
            "class_declaration" | "object_declaration" => {
                let Some(name) = field(n, "name").map(|x| self.txt(x)) else {
                    return self.visit_children(n, depth);
                };
                if self.owners.is_empty() {
                    self.info.type_names.push(name.clone());
                }
                let prefix = self.kotlin_class_prefix(n);
                self.owners.push(name);
                self.class_prefixes.push(prefix);
                self.visit_children(n, depth);
                self.class_prefixes.pop();
                self.owners.pop();
            }
            "function_declaration" => {
                let Some(name) = field(n, "name").map(|x| self.txt(x)) else {
                    return self.visit_children(n, depth);
                };
                let private = named_children(n).iter().any(|m| {
                    m.kind() == "modifiers" && {
                        let t = self.txt(*m);
                        t.contains("private") || t.contains("internal")
                    }
                });
                let annotations = self.kotlin_annotations(n);
                let top = self.owners.is_empty();
                let prefix = self.class_prefixes.last().cloned().flatten();
                let idx = self.unit(n, &name, !private, depth);
                if let Some(i) = idx {
                    if top && name == "main" {
                        self.push_entry(
                            EntryPointKind::Main,
                            None,
                            None,
                            None,
                            "kotlin.main",
                            HandlerRef::Unit(i),
                        );
                    }
                    for (a, arg) in annotations {
                        if let Some(m) = r.kotlin.spring_mappings.get(&a) {
                            let route = join_simple(
                                prefix.as_deref().unwrap_or(""),
                                arg.as_deref().unwrap_or(""),
                            );
                            let method = (!m.is_empty()).then(|| m.clone());
                            self.push_entry(
                                EntryPointKind::HttpRoute,
                                Some("spring"),
                                method,
                                Some(route),
                                "kotlin.spring.mapping",
                                HandlerRef::Unit(i),
                            );
                        }
                    }
                }
            }
            "call_expression" => {
                let segs = self.kotlin_segments(n);
                if let Some(last) = segs.last() {
                    let callee = if segs.len() > 1 {
                        Callee::Member {
                            recv: Recv::Unknown,
                            name: last.clone(),
                        }
                    } else {
                        Callee::Name(last.clone())
                    };
                    self.b.add_call(callee, false);
                }
                let args = named_children(n)
                    .into_iter()
                    .find(|c| c.kind() == "value_arguments")
                    .map(named_children)
                    .unwrap_or_default();
                let first = args.first().and_then(|a| a.named_child(0));
                self.sinks(n, &segs, first, &r.kotlin_sinks.sink);
                // Ktor: get("/x") { ... } inside routing { }.
                if segs.len() == 1 && r.kotlin.ktor_methods.contains(&segs[0]) {
                    let has_lambda = named_children(n)
                        .iter()
                        .any(|c| c.kind() == "annotated_lambda")
                        || n.parent()
                            .map(|p| p.kind() == "call_expression")
                            .unwrap_or(false);
                    if let (Some(route), true) =
                        (first.and_then(|a| string_value(a, self.src())), has_lambda)
                    {
                        let unit = self.b.cur();
                        if unit != 0 {
                            self.push_entry(
                                EntryPointKind::HttpRoute,
                                Some("ktor"),
                                Some(segs[0].to_ascii_uppercase()),
                                Some(route),
                                "kotlin.ktor.route",
                                HandlerRef::Unit(unit),
                            );
                        }
                    }
                }
                self.visit_children(n, depth);
            }
            "line_comment" | "block_comment" | "multiline_comment" => {}
            _ => self.visit_children(n, depth),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Swift

    fn swift_segments(&self, n: Node) -> Vec<String> {
        let mut out = Vec::new();
        self.swift_segs_into(n, &mut out, 0);
        out
    }

    fn swift_segs_into(&self, n: Node, out: &mut Vec<String>, depth: usize) {
        if depth > 64 {
            return;
        }
        match n.kind() {
            "simple_identifier" | "self_expression" | "type_identifier" => out.push(self.txt(n)),
            "navigation_expression" => {
                if let Some(t) = field(n, "target") {
                    self.swift_segs_into(t, out, depth + 1);
                }
                if let Some(s) = field(n, "suffix") {
                    self.swift_segs_into(s, out, depth + 1);
                }
            }
            "navigation_suffix" => {
                if let Some(s) = field(n, "suffix") {
                    self.swift_segs_into(s, out, depth + 1);
                }
            }
            "call_expression" => {
                if let Some(c) = n.named_child(0) {
                    self.swift_segs_into(c, out, depth + 1);
                }
            }
            "user_type" => {
                for c in named_children(n) {
                    self.swift_segs_into(c, out, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn visit_swift(&mut self, n: Node, depth: usize) {
        let r = rules();
        match n.kind() {
            "import_declaration" => {
                if let Some(id) = n.named_child(0) {
                    let t = self.txt(id).trim().to_string();
                    if t == "Vapor" {
                        self.imports_vapor = true;
                    }
                    self.info.imports.push(t);
                }
            }
            "class_declaration" | "protocol_declaration" => {
                let name = field(n, "name").map(|x| self.txt(x).trim().to_string());
                let Some(name) = name else {
                    return self.visit_children(n, depth);
                };
                if self.owners.is_empty() {
                    self.info.type_names.push(name.clone());
                }
                if n.kind() == "protocol_declaration" {
                    return;
                }
                self.owners.push(name);
                if let Some(body) = field(n, "body") {
                    self.visit_children(body, depth + 1);
                }
                self.owners.pop();
            }
            "function_declaration" | "init_declaration" => {
                let name = if n.kind() == "init_declaration" {
                    "init".to_string()
                } else {
                    match field(n, "name") {
                        Some(x) => self.txt(x),
                        None => return self.visit_children(n, depth),
                    }
                };
                let public = named_children(n).iter().any(|m| {
                    m.kind() == "modifiers" && {
                        let t = self.txt(*m);
                        t.contains("public") || t.contains("open")
                    }
                });
                self.unit(n, &name, public, depth);
            }
            "call_expression" => {
                let segs = self.swift_segments(n);
                if let Some(last) = segs.last() {
                    let callee = if segs.len() > 1 {
                        Callee::Member {
                            recv: Recv::Unknown,
                            name: last.clone(),
                        }
                    } else {
                        Callee::Name(last.clone())
                    };
                    self.b.add_call(callee, false);
                }
                let suffix = named_children(n)
                    .into_iter()
                    .find(|c| c.kind() == "call_suffix");
                let args: Vec<Node> = suffix
                    .and_then(|s| {
                        named_children(s)
                            .into_iter()
                            .find(|c| c.kind() == "value_arguments")
                    })
                    .map(named_children)
                    .unwrap_or_default();
                let first = args.first().and_then(|a| field(*a, "value"));
                self.sinks(n, &segs, first, &r.swift_sinks.sink);
                if self.imports_vapor
                    && segs.len() >= 2
                    && r.swift.vapor_methods.contains(segs.last().unwrap())
                {
                    self.vapor_route(segs.last().unwrap().clone(), &args, suffix);
                }
                self.visit_children(n, depth);
            }
            "comment" | "multiline_comment" => {}
            _ => self.visit_children(n, depth),
        }
    }

    fn vapor_route(&mut self, method: String, args: &[Node], suffix: Option<Node>) {
        let src = self.src();
        let mut parts = Vec::new();
        let mut handler: Option<String> = None;
        for a in args {
            let label = field(*a, "name").map(|x| self.txt(x).trim().to_string());
            let Some(v) = field(*a, "value") else {
                continue;
            };
            match label.as_deref() {
                Some("use") => handler = Some(self.txt(v).trim().to_string()),
                Some(_) => {}
                None => {
                    if let Some(s) = string_value(v, src) {
                        parts.push(s);
                    } else if v.kind() == "simple_identifier" || v.kind() == "prefix_expression" {
                        parts.push(format!(":{}", self.txt(v).trim().trim_start_matches('.')));
                    }
                }
            }
        }
        let has_lambda = suffix
            .map(|s| {
                named_children(s)
                    .iter()
                    .any(|c| c.kind() == "lambda_literal")
            })
            .unwrap_or(false);
        if handler.is_none() && !has_lambda {
            return;
        }
        let route = format!("/{}", parts.join("/"));
        let unit = self.b.cur();
        let target = match handler {
            Some(h) => HandlerRef::Callee {
                unit,
                callee: Callee::Name(h),
            },
            None if unit != 0 => HandlerRef::Unit(unit),
            None => HandlerRef::Module,
        };
        let m = if method == "on" {
            None
        } else {
            Some(method.to_ascii_uppercase())
        };
        self.push_entry(
            EntryPointKind::HttpRoute,
            Some("vapor"),
            m,
            Some(route),
            "swift.vapor.route",
            target,
        );
    }
}

fn first_quoted(t: &str) -> Option<String> {
    let start = t.find('"')?;
    let rest = &t[start + 1..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn join_simple(prefix: &str, path: &str) -> String {
    let p = prefix.trim_matches('/');
    let s = path.trim_matches('/');
    match (p.is_empty(), s.is_empty()) {
        (true, true) => "/".into(),
        (true, false) => format!("/{s}"),
        (false, true) => format!("/{p}"),
        (false, false) => format!("/{p}/{s}"),
    }
}
