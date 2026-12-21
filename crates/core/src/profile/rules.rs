//! Detection rules (`docs/design/stage2.md` § 31.5): one `[[tech]]` table per technology in
//! `crates/worker/data/profile_rules.toml`.
//!
//! The file is ours (embedded at build time, checked by a test), so it is read with a strict
//! parser for the small TOML subset it uses: comments, `[[tech]]` headers, and `key = "string"`
//! or `key = ["string", ...]` (arrays may span lines). Anything else is an error, so a typo
//! never silently disables a rule.

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::TechCategory;

/// One technology rule.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TechRule {
    /// `[a-z0-9-]`, unique; `Technology.id`.
    pub id: String,
    pub name: String,
    pub category: Option<TechCategory>,
    /// `package.json` dependency names (exact).
    pub npm: Vec<String>,
    /// `go.mod` require paths (prefix match on path segments).
    pub go: Vec<String>,
    /// `Cargo.toml` dependency names (exact).
    pub cargo: Vec<String>,
    /// Python distribution names (exact, lower case).
    pub pypi: Vec<String>,
    /// Path globs (`*` matches within a segment); a pattern without `/` matches the file name
    /// anywhere, one with `/` matches the whole repository-relative path.
    pub files: Vec<String>,
    /// Manifest kinds recorded as present (`kubernetes`, `helm`, ...).
    pub kinds: Vec<String>,
    /// Tokens seen in the index: a sink's callee or a control marker's text contains one
    /// (case-insensitive). The index records no import edges to external packages, so this is
    /// the code-side evidence besides entry points.
    pub callees: Vec<String>,
    /// `entry_points.framework` values of the index.
    pub entry_frameworks: Vec<String>,
    /// Container image names (`FROM`, compose `image:`), matched on the last path segment
    /// without tag (`postgres:16` -> `postgres`).
    pub images: Vec<String>,
    /// `schema.prisma` datasource providers.
    pub prisma_providers: Vec<String>,
    /// Ids of datastore rules this driver or ORM talks to (map edges `uses_datastore`).
    pub datastores: Vec<String>,
    /// `code_files.language` values (language rules).
    pub languages: Vec<String>,
}

/// The parsed rule file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleSet {
    pub rules: Vec<TechRule>,
}

impl RuleSet {
    /// Parses and validates the rule file: known keys only, ids `[a-z0-9-]` and unique, every
    /// rule has a name and a category, `datastores` name datastore rules.
    pub fn parse(src: &str) -> Result<Self, String> {
        let mut rules: Vec<TechRule> = Vec::new();
        let mut lines = src.lines().enumerate().peekable();
        while let Some((n, raw)) = lines.next() {
            let line = strip(raw);
            if line.is_empty() {
                continue;
            }
            if line == "[[tech]]" {
                rules.push(TechRule::default());
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("line {}: expected key = value", n + 1))?;
            let key = k.trim();
            let mut value = v.trim().to_owned();
            if value.starts_with('[') {
                while !closed(&value) {
                    let (_, next) = lines
                        .next()
                        .ok_or_else(|| format!("line {}: unclosed array", n + 1))?;
                    value.push(' ');
                    value.push_str(strip(next));
                }
            }
            let rule = rules
                .last_mut()
                .ok_or_else(|| format!("line {}: key before [[tech]]", n + 1))?;
            let err = |m: &str| format!("line {}: {key}: {m}", n + 1);
            match key {
                "id" => rule.id = string(&value).map_err(|e| err(&e))?,
                "name" => rule.name = string(&value).map_err(|e| err(&e))?,
                "category" => {
                    let c = string(&value).map_err(|e| err(&e))?;
                    rule.category =
                        Some(TechCategory::parse(&c).ok_or_else(|| err("unknown category"))?);
                }
                _ => {
                    let list = array(&value).map_err(|e| err(&e))?;
                    let slot = match key {
                        "npm" => &mut rule.npm,
                        "go" => &mut rule.go,
                        "cargo" => &mut rule.cargo,
                        "pypi" => &mut rule.pypi,
                        "files" => &mut rule.files,
                        "kinds" => &mut rule.kinds,
                        "callees" => &mut rule.callees,
                        "entry_frameworks" => &mut rule.entry_frameworks,
                        "images" => &mut rule.images,
                        "prisma_providers" => &mut rule.prisma_providers,
                        "datastores" => &mut rule.datastores,
                        "languages" => &mut rule.languages,
                        _ => return Err(err("unknown key")),
                    };
                    *slot = list;
                }
            }
        }
        let set = Self { rules };
        set.validate()?;
        Ok(set)
    }

    fn validate(&self) -> Result<(), String> {
        let mut ids = BTreeSet::new();
        for r in &self.rules {
            if r.id.is_empty()
                || r.id.len() > 64
                || !r
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(format!("invalid id {:?}", r.id));
            }
            if !ids.insert(r.id.as_str()) {
                return Err(format!("duplicate id {}", r.id));
            }
            if r.name.is_empty() || r.category.is_none() {
                return Err(format!("{}: name and category are required", r.id));
            }
        }
        let datastores: BTreeSet<&str> = self
            .rules
            .iter()
            .filter(|r| r.category == Some(TechCategory::Datastore))
            .map(|r| r.id.as_str())
            .collect();
        for r in &self.rules {
            for d in &r.datastores {
                if !datastores.contains(d.as_str()) {
                    return Err(format!("{}: datastore {d} is not a datastore rule", r.id));
                }
            }
        }
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&TechRule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// Rule ids by category.
    pub fn by_category(&self) -> BTreeMap<TechCategory, Vec<&str>> {
        let mut m: BTreeMap<TechCategory, Vec<&str>> = BTreeMap::new();
        for r in &self.rules {
            if let Some(c) = r.category {
                m.entry(c).or_default().push(&r.id);
            }
        }
        m
    }
}

/// A line without its `#` comment (outside strings) and surrounding blanks.
fn strip(line: &str) -> &str {
    let mut in_str = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_str = !in_str,
            '#' if !in_str => return line[..i].trim(),
            _ => {}
        }
    }
    line.trim()
}

fn closed(v: &str) -> bool {
    let mut in_str = false;
    for c in v.chars() {
        match c {
            '"' => in_str = !in_str,
            ']' if !in_str => return true,
            _ => {}
        }
    }
    false
}

fn string(v: &str) -> Result<String, String> {
    let s = v
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or("expected a string")?;
    if s.contains('"') || s.contains('\\') {
        return Err("quotes and escapes are not supported".into());
    }
    Ok(s.to_owned())
}

fn array(v: &str) -> Result<Vec<String>, String> {
    let inner = v
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or("expected an array of strings")?;
    let mut out = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        out.push(string(p)?);
    }
    Ok(out)
}

/// `*` glob of one path segment (or of the whole path when the pattern contains `/`).
pub fn glob_match(pattern: &str, path: &str) -> bool {
    if pattern.contains('/') {
        let (ps, xs): (Vec<&str>, Vec<&str>) =
            (pattern.split('/').collect(), path.split('/').collect());
        ps.len() == xs.len() && ps.iter().zip(xs.iter()).all(|(p, x)| segment(p, x))
    } else {
        segment(pattern, path.rsplit('/').next().unwrap_or(path))
    }
}

fn segment(pattern: &str, s: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == s;
    }
    let mut rest = s;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_subset_and_refuses_the_rest() {
        let src = r#"
# comment
[[tech]]
id = "express"          # trailing comment
name = "Express"
category = "web_framework"
npm = ["express"]
callees = [
  "express.",   # multi-line
  "app.use",
]

[[tech]]
id = "postgresql"
name = "PostgreSQL"
category = "datastore"
images = ["postgres"]
"#;
        let r = RuleSet::parse(src).unwrap();
        assert_eq!(r.rules.len(), 2);
        assert_eq!(r.rules[0].callees, vec!["express.", "app.use"]);
        assert_eq!(r.rules[0].category, Some(TechCategory::WebFramework));
        for bad in [
            "id = \"x\"",
            "[[tech]]\nid = \"x\"\nname = \"X\"\ncategory = \"nope\"",
            "[[tech]]\nid = \"x\"\nname = \"X\"\ncategory = \"orm\"\nwhatever = []",
            "[[tech]]\nid = \"X!\"\nname = \"X\"\ncategory = \"orm\"",
            "[[tech]]\nid = \"x\"\nname = \"X\"\ncategory = \"orm\"\n[[tech]]\nid = \"x\"\nname = \"Y\"\ncategory = \"orm\"",
            "[[tech]]\nid = \"x\"\nname = \"X\"\ncategory = \"orm\"\ndatastores = [\"nope\"]",
            "[[tech]]\nid = \"x\"\nname = \"X\"\ncategory = \"orm\"\nnpm = [\"a\"",
        ] {
            assert!(RuleSet::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn globs() {
        assert!(glob_match("schema.prisma", "prisma/schema.prisma"));
        assert!(glob_match(
            ".github/workflows/*",
            ".github/workflows/ci.yml"
        ));
        assert!(!glob_match(
            ".github/workflows/*",
            "x/.github/workflows/ci.yml"
        ));
        assert!(glob_match("Dockerfile*", "svc/Dockerfile.prod"));
        assert!(glob_match("*.tf", "infra/main.tf"));
        assert!(!glob_match("*.tf", "infra/main.tfvars"));
    }
}
