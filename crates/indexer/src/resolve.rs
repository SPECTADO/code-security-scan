//! Module resolution against the in-memory file list (never the file system): TypeScript /
//! JavaScript specifiers (relative paths, `tsconfig` `paths` / `baseUrl`, `index.*`, workspace
//! packages with `package.json` `exports`), Go import paths (module paths from `go.mod`), and
//! the basic-tier import rules (Rust modules, Kotlin packages, Swift targets).

use std::collections::HashMap;

use serde_json::Value;

use crate::fsutil::{dir_of, file_name, join_rel};

const TS_EXTS: &[&str] = &["ts", "tsx", "mts", "cts", "d.ts", "js", "jsx", "mjs", "cjs"];

#[derive(Debug, Clone, Default)]
pub(crate) struct TsConfig {
    /// Repository-relative directory `paths` targets are relative to.
    pub paths_base: String,
    pub base_url: Option<String>,
    pub paths: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Package {
    pub dir: String,
    pub exports: Option<Value>,
    pub entry: Vec<String>,
    pub bin: Vec<String>,
    pub deps: Vec<String>,
}

#[derive(Debug, Default)]
pub(crate) struct Resolver {
    pub by_path: HashMap<String, usize>,
    pub tsconfigs: HashMap<String, TsConfig>,
    pub packages: HashMap<String, Package>,
    /// package.json directory -> package name.
    pub package_dirs: HashMap<String, String>,
    /// (Go module path, directory), longest module path first.
    pub go_modules: Vec<(String, String)>,
    /// Directories holding a `Cargo.toml` (Rust crate roots).
    pub cargo_dirs: Vec<String>,
}

/// Lenient JSONC: strips comments and trailing commas, then parses.
pub(crate) fn parse_jsonc(data: &[u8]) -> Option<Value> {
    let s = String::from_utf8_lossy(data);
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut in_str = false;
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c);
            if c == b'\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 2;
                continue;
            }
            if c == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == b'"' {
            in_str = true;
            out.push(c);
            i += 1;
        } else if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
        } else if c == b',' {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < b.len() && (b[j] == b'}' || b[j] == b']') {
                i += 1;
            } else {
                out.push(c);
                i += 1;
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    serde_json::from_slice(&out).ok()
}

fn strings_of(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

impl Resolver {
    pub(crate) fn new(paths: &[String], configs: &HashMap<String, Vec<u8>>) -> Self {
        let mut r = Resolver {
            by_path: paths
                .iter()
                .enumerate()
                .map(|(i, p)| (p.clone(), i))
                .collect(),
            ..Default::default()
        };
        let mut config_paths: Vec<&String> = configs.keys().collect();
        config_paths.sort();
        for path in config_paths {
            let data = &configs[path];
            let name = file_name(path);
            let dir = dir_of(path).to_string();
            match name {
                "package.json" => {
                    let Some(v) = parse_jsonc(data) else { continue };
                    let mut pkg = Package {
                        dir: dir.clone(),
                        exports: v.get("exports").cloned(),
                        ..Default::default()
                    };
                    for k in ["source", "module", "main", "types", "typings"] {
                        if let Some(s) = v.get(k).and_then(Value::as_str) {
                            pkg.entry.push(s.to_string());
                        }
                    }
                    match v.get("bin") {
                        Some(Value::String(s)) => pkg.bin.push(s.clone()),
                        Some(Value::Object(m)) => {
                            for b in m.values().filter_map(Value::as_str) {
                                pkg.bin.push(b.to_string());
                            }
                        }
                        _ => {}
                    }
                    for k in ["dependencies", "devDependencies", "peerDependencies"] {
                        if let Some(Value::Object(m)) = v.get(k) {
                            pkg.deps.extend(m.keys().cloned());
                        }
                    }
                    let pname = v
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("<dir>{dir}"));
                    r.package_dirs.insert(dir.clone(), pname.clone());
                    r.packages.entry(pname).or_insert(pkg);
                }
                "go.mod" => {
                    let text = String::from_utf8_lossy(data);
                    for line in text.lines() {
                        let l = line.trim();
                        if let Some(rest) = l.strip_prefix("module") {
                            let m = rest.trim().trim_matches('"').to_string();
                            if !m.is_empty() && rest.starts_with([' ', '\t']) {
                                r.go_modules.push((m, dir.clone()));
                            }
                            break;
                        }
                    }
                }
                "Cargo.toml" => r.cargo_dirs.push(dir.clone()),
                _ => {}
            }
        }
        // tsconfig / jsconfig, with `extends` chains of relative paths.
        let mut ts_paths: Vec<&String> = configs
            .keys()
            .filter(|p| matches!(file_name(p), "tsconfig.json" | "jsconfig.json"))
            .collect();
        ts_paths.sort();
        for path in ts_paths {
            let dir = dir_of(path).to_string();
            if r.tsconfigs.contains_key(&dir) {
                continue;
            }
            let cfg = load_tsconfig(path, configs, 0);
            r.tsconfigs.insert(dir, cfg);
        }
        r.go_modules
            .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(a.0.cmp(&b.0)));
        r
    }

    fn nearest<'a, T>(map: &'a HashMap<String, T>, mut dir: &str) -> Option<(&'a String, &'a T)> {
        loop {
            if let Some((k, v)) = map.get_key_value(dir) {
                return Some((k, v));
            }
            if dir.is_empty() {
                return None;
            }
            dir = dir_of(dir);
        }
    }

    /// Dependencies of the nearest package.json.
    pub(crate) fn deps_for(&self, path: &str) -> Vec<String> {
        Self::nearest(&self.package_dirs, dir_of(path))
            .and_then(|(_, name)| self.packages.get(name))
            .map(|p| p.deps.clone())
            .unwrap_or_default()
    }

    /// Directory of the nearest package.json or go.mod ("project root" for library mode).
    pub(crate) fn project_root(&self, path: &str) -> String {
        let mut dir = dir_of(path);
        loop {
            if self.package_dirs.contains_key(dir) || self.go_modules.iter().any(|(_, d)| d == dir)
            {
                return dir.to_string();
            }
            if dir.is_empty() {
                return String::new();
            }
            dir = dir_of(dir);
        }
    }

    fn exists(&self, p: &str) -> Option<usize> {
        self.by_path.get(p).copied()
    }

    /// Probes a path as written, with TS/JS extensions, `.js` -> `.ts`, and `index.*`.
    pub(crate) fn probe(&self, p: &str) -> Option<usize> {
        if let Some(i) = self.exists(p) {
            let name = file_name(p);
            if TS_EXTS.iter().any(|e| name.ends_with(&format!(".{e}"))) {
                return Some(i);
            }
        }
        for e in TS_EXTS {
            if let Some(i) = self.exists(&format!("{p}.{e}")) {
                return Some(i);
            }
        }
        for (js, tss) in [
            (".js", &["ts", "tsx"][..]),
            (".jsx", &["tsx"][..]),
            (".mjs", &["mts"][..]),
            (".cjs", &["cts"][..]),
        ] {
            if let Some(stem) = p.strip_suffix(js) {
                for t in tss {
                    if let Some(i) = self.exists(&format!("{stem}.{t}")) {
                        return Some(i);
                    }
                }
            }
        }
        for e in TS_EXTS {
            if let Some(i) = self.exists(&format!("{p}/index.{e}")) {
                return Some(i);
            }
        }
        if let Some(i) = self.exists(p) {
            return Some(i);
        }
        None
    }

    /// Resolves a TS/JS module specifier written in file `from`.
    pub(crate) fn resolve_ts(&self, from: &str, spec: &str) -> Option<usize> {
        if spec.is_empty() || spec.len() > 1024 || spec.contains('\0') {
            return None;
        }
        if spec == "." || spec == ".." || spec.starts_with("./") || spec.starts_with("../") {
            return self.probe(&join_rel(dir_of(from), spec)?);
        }
        if spec.starts_with('/') {
            return None;
        }
        if let Some((_, cfg)) = Self::nearest(&self.tsconfigs, dir_of(from)) {
            for (pat, targets) in &cfg.paths {
                let captured = match pat.split_once('*') {
                    Some((pre, post)) => {
                        if spec.len() >= pre.len() + post.len()
                            && spec.starts_with(pre)
                            && spec.ends_with(post)
                        {
                            Some(&spec[pre.len()..spec.len() - post.len()])
                        } else {
                            None
                        }
                    }
                    None => (pat == spec).then_some(""),
                };
                let Some(cap) = captured else { continue };
                for t in targets {
                    let t = t.replacen('*', cap, 1);
                    if let Some(p) = join_rel(&cfg.paths_base, &t)
                        && let Some(i) = self.probe(&p).or_else(|| self.probe_dist(&p))
                    {
                        return Some(i);
                    }
                }
            }
            if let Some(base) = &cfg.base_url
                && let Some(p) = join_rel(base, spec)
                && let Some(i) = self.probe(&p)
            {
                return Some(i);
            }
        }
        // Workspace packages.
        let (name, sub) = split_package(spec);
        let pkg = self.packages.get(name)?;
        let targets: Vec<String> = match &pkg.exports {
            Some(exp) => export_targets(exp, sub),
            None => Vec::new(),
        };
        let mut candidates = targets;
        if sub.is_empty() {
            candidates.extend(pkg.entry.iter().cloned());
            candidates.push("index".into());
            candidates.push("src/index".into());
        } else {
            candidates.push(sub.to_string());
            candidates.push(format!("src/{sub}"));
        }
        for c in candidates {
            let Some(p) = join_rel(&pkg.dir, &c) else {
                continue;
            };
            if let Some(i) = self.probe(&p).or_else(|| self.probe_dist(&p)) {
                return Some(i);
            }
        }
        None
    }

    /// `dist/x.js` (build output) -> `src/x.ts`: workspace packages often export build output.
    fn probe_dist(&self, p: &str) -> Option<usize> {
        let mut parts: Vec<&str> = p.split('/').collect();
        let pos = parts
            .iter()
            .position(|s| matches!(*s, "dist" | "lib" | "build" | "out" | "esm" | "cjs"))?;
        parts[pos] = "src";
        // dist/esm/x.js -> src/x.ts
        if parts.len() > pos + 1 && matches!(parts[pos + 1], "esm" | "cjs" | "types") {
            parts.remove(pos + 1);
        }
        let joined = parts.join("/");
        let stem = joined
            .strip_suffix(".d.ts")
            .or_else(|| joined.strip_suffix(".js"))
            .or_else(|| joined.strip_suffix(".mjs"))
            .or_else(|| joined.strip_suffix(".cjs"))
            .unwrap_or(&joined);
        self.probe(stem)
    }

    /// Resolves a package.json `bin` path of the package in `dir`.
    pub(crate) fn resolve_bin(&self, dir: &str, bin: &str) -> Option<usize> {
        let p = join_rel(dir, bin)?;
        self.exists(&p)
            .or_else(|| self.probe(&p))
            .or_else(|| self.probe_dist(&p))
    }

    /// Repository directory of a Go import path, if it belongs to a module in the repository.
    pub(crate) fn resolve_go(&self, import: &str) -> Option<String> {
        for (m, d) in &self.go_modules {
            if import == m {
                return Some(d.clone());
            }
            if let Some(rest) = import.strip_prefix(m.as_str())
                && let Some(rest) = rest.strip_prefix('/')
            {
                return join_rel(d, rest);
            }
        }
        None
    }

    /// Rust crate directory of a file (nearest `Cargo.toml`).
    pub(crate) fn cargo_dir(&self, path: &str) -> Option<&str> {
        let mut dir = dir_of(path);
        loop {
            if let Some(d) = self.cargo_dirs.iter().find(|d| d.as_str() == dir) {
                return Some(d);
            }
            if dir.is_empty() {
                return None;
            }
            dir = dir_of(dir);
        }
    }
}

fn load_tsconfig(path: &str, configs: &HashMap<String, Vec<u8>>, depth: usize) -> TsConfig {
    let dir = dir_of(path).to_string();
    let Some(v) = configs.get(path).and_then(|d| parse_jsonc(d)) else {
        return TsConfig {
            paths_base: dir,
            ..Default::default()
        };
    };
    let mut cfg = TsConfig {
        paths_base: dir.clone(),
        ..Default::default()
    };
    if depth < 5 {
        for ext in strings_of(v.get("extends")) {
            if ext.starts_with('.') {
                let target = join_rel(&dir, &ext).map(|p| {
                    if p.ends_with(".json") {
                        p
                    } else {
                        format!("{p}.json")
                    }
                });
                if let Some(t) = target
                    && configs.contains_key(&t)
                {
                    cfg = load_tsconfig(&t, configs, depth + 1);
                }
            }
        }
    }
    if let Some(co) = v.get("compilerOptions") {
        if let Some(b) = co.get("baseUrl").and_then(Value::as_str)
            && let Some(p) = join_rel(&dir, b)
        {
            cfg.base_url = Some(p.clone());
            cfg.paths_base = p;
        }
        if let Some(Value::Object(m)) = co.get("paths") {
            if cfg.base_url.is_none() {
                cfg.paths_base = dir.clone();
            }
            cfg.paths = m
                .iter()
                .map(|(k, t)| (k.clone(), strings_of(Some(t))))
                .collect();
            cfg.paths.sort_by_key(|p| std::cmp::Reverse(p.0.len()));
        }
    }
    cfg
}

/// `@scope/name/sub/x` -> (`@scope/name`, `sub/x`).
fn split_package(spec: &str) -> (&str, &str) {
    let mut idx = spec.find('/');
    if spec.starts_with('@') {
        idx = idx.and_then(|i| spec[i + 1..].find('/').map(|j| i + 1 + j));
    }
    match idx {
        Some(i) => (&spec[..i], &spec[i + 1..]),
        None => (spec, ""),
    }
}

/// Picks a target from a conditional export value.
fn pick_condition(v: &Value, depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Array(a) => a.iter().find_map(|x| pick_condition(x, depth + 1)),
        Value::Object(m) => {
            for k in [
                "source",
                "development",
                "import",
                "module",
                "default",
                "require",
                "node",
                "types",
            ] {
                if let Some(x) = m.get(k)
                    && let Some(t) = pick_condition(x, depth + 1)
                {
                    return Some(t);
                }
            }
            None
        }
        _ => None,
    }
}

fn export_targets(exp: &Value, sub: &str) -> Vec<String> {
    let key = if sub.is_empty() {
        ".".to_string()
    } else {
        format!("./{sub}")
    };
    let is_subpath_map = matches!(exp, Value::Object(m) if m.keys().any(|k| k.starts_with('.')));
    if !is_subpath_map {
        return if sub.is_empty() {
            pick_condition(exp, 0).into_iter().collect()
        } else {
            Vec::new()
        };
    }
    let Value::Object(m) = exp else {
        return Vec::new();
    };
    if let Some(v) = m.get(&key) {
        return pick_condition(v, 0).into_iter().collect();
    }
    // Wildcard subpaths: "./*": "./src/*.ts".
    for (k, v) in m {
        if let Some((pre, post)) = k.split_once('*')
            && key.starts_with(pre)
            && key.ends_with(post)
            && key.len() >= pre.len() + post.len()
        {
            let cap = &key[pre.len()..key.len() - post.len()];
            if let Some(t) = pick_condition(v, 0) {
                return vec![t.replacen('*', cap, 1)];
            }
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolver(files: &[&str], configs: &[(&str, &str)]) -> Resolver {
        let paths: Vec<String> = files.iter().map(|s| s.to_string()).collect();
        let cfg: HashMap<String, Vec<u8>> = configs
            .iter()
            .map(|(p, c)| (p.to_string(), c.as_bytes().to_vec()))
            .collect();
        Resolver::new(&paths, &cfg)
    }

    #[test]
    fn jsonc_comments_and_trailing_commas() {
        let v = parse_jsonc(
            br#"{ // c
            "a": "x//y", /* block */ "b": [1, 2,], }"#,
        )
        .unwrap();
        assert_eq!(v["a"], "x//y");
        assert_eq!(v["b"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn ts_relative_index_js_to_ts_paths_and_packages() {
        let r = resolver(
            &[
                "src/a.ts",
                "src/lib/index.ts",
                "src/util.ts",
                "packages/core/src/index.ts",
                "packages/core/src/sub.ts",
                "packages/core/package.json",
                "tsconfig.json",
            ],
            &[
                (
                    "tsconfig.json",
                    r#"{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}"#,
                ),
                (
                    "packages/core/package.json",
                    r#"{"name": "@acme/core", "exports": {".": {"import": "./dist/index.js"}, "./sub": "./dist/sub.js"}}"#,
                ),
            ],
        );
        assert_eq!(r.resolve_ts("src/a.ts", "./lib"), Some(1));
        assert_eq!(r.resolve_ts("src/lib/index.ts", "../util.js"), Some(2));
        assert_eq!(r.resolve_ts("src/a.ts", "@/util"), Some(2));
        assert_eq!(r.resolve_ts("src/a.ts", "src/util"), Some(2));
        assert_eq!(r.resolve_ts("src/a.ts", "@acme/core"), Some(3));
        assert_eq!(r.resolve_ts("src/a.ts", "@acme/core/sub"), Some(4));
        assert_eq!(r.resolve_ts("src/a.ts", "express"), None);
        assert_eq!(r.resolve_ts("src/a.ts", "../../../etc/passwd"), None);
    }

    #[test]
    fn go_module_paths() {
        let r = resolver(
            &["go.mod", "internal/db/db.go"],
            &[("go.mod", "// c\nmodule example.com/app\n\ngo 1.22\n")],
        );
        assert_eq!(
            r.resolve_go("example.com/app/internal/db").as_deref(),
            Some("internal/db")
        );
        assert_eq!(r.resolve_go("example.com/app").as_deref(), Some(""));
        assert_eq!(r.resolve_go("example.com/application/x"), None);
        assert_eq!(r.resolve_go("net/http"), None);
    }
}
