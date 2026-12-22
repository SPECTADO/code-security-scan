//! The model catalogue (`docs/design/stage2.md` § 30.5, decision D16): a versioned TOML file in
//! the repository (`crates/core/data/model_catalogue.toml`), compiled in, parsed once, never
//! downloaded or changed at run time. It names model families and tiers, conservative context
//! and capability values and, where the vendor's own price page states them, list prices with
//! their date. The catalogue never overrides a value the provider reports (§ 30.4).

use std::collections::HashSet;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::domain::ModelTier;

/// The compiled-in catalogue file.
pub const CATALOGUE_TOML: &str = include_str!("../../data/model_catalogue.toml");

/// Families every catalogue must cover (§ 30.5).
pub const REQUIRED_FAMILIES: &[&str] = &[
    "claude", "gpt", "gemini", "gemma", "qwen", "deepseek", "llama", "mistral",
];

/// Longest match pattern.
pub const MAX_PATTERN_LEN: usize = 100;

/// The vendor domains a priced entry's `source` may name, per family (§ 33.10): prices come only
/// from the vendor's own price page, never from a reseller. A host matches a domain when it is the
/// domain or a subdomain of it.
pub const PRICE_SOURCE_DOMAINS: &[(&str, &[&str])] = &[
    ("claude", &["anthropic.com", "claude.com"]),
    ("gpt", &["openai.com"]),
    (
        "gemini",
        &["google.dev", "aistudio.google.com", "cloud.google.com"],
    ),
    (
        "gemma",
        &["google.dev", "aistudio.google.com", "cloud.google.com"],
    ),
    ("deepseek", &["deepseek.com"]),
    ("mistral", &["mistral.ai"]),
    ("qwen", &["alibabacloud.com"]),
    ("llama", &["meta.com", "llama.com"]),
    // Jev is served through OpenRouter's Decisions API only (the vendor's hosted API is not
    // supported, § 18): OpenRouter's documented price is the vendor price we can use.
    ("jev", &["openrouter.ai"]),
];

/// Whether `source` is an `https://` URL on one of `family`'s vendor domains.
pub fn price_source_ok(family: &str, source: &str) -> bool {
    let Some(rest) = source.strip_prefix("https://") else {
        return false;
    };
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host.is_empty() || host.contains(['@', ':']) {
        return false;
    }
    PRICE_SOURCE_DOMAINS
        .iter()
        .find(|(f, _)| *f == family)
        .is_some_and(|(_, domains)| {
            domains
                .iter()
                .any(|d| host == *d || host.ends_with(&format!(".{d}")))
        })
}

/// A model family.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Family {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub open_weights: bool,
}

/// List prices of an entry, micro-USD per million tokens.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CataloguePrices {
    pub input: i64,
    pub output: i64,
    #[serde(default)]
    pub cache_read: Option<i64>,
    #[serde(default)]
    pub cache_write: Option<i64>,
    /// `YYYY-MM-DD` the price page was read.
    pub as_of: String,
    /// Free text for reviewers (which page); never shown as data.
    pub source: String,
    /// An open-weights family's entry may carry cache prices only when the vendor documents
    /// them (§ 30.5).
    #[serde(default)]
    pub cache_documented: bool,
}

/// One catalogue entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueModel {
    pub id: String,
    pub family: String,
    #[serde(rename = "match")]
    pub patterns: Vec<String>,
    pub examples: Vec<String>,
    pub tier: ModelTier,
    #[serde(default)]
    pub context_tokens: Option<i32>,
    #[serde(default)]
    pub max_output_tokens: Option<i32>,
    #[serde(default)]
    pub supports_tools: Option<bool>,
    #[serde(default)]
    pub supports_json_schema: Option<bool>,
    #[serde(default)]
    pub supports_sampling_params: Option<bool>,
    #[serde(default)]
    pub supports_seed: Option<bool>,
    #[serde(default)]
    pub prices: Option<CataloguePrices>,
}

/// The whole catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalogue {
    pub version: String,
    #[serde(default)]
    pub family: Vec<Family>,
    #[serde(default)]
    pub model: Vec<CatalogueModel>,
}

/// A catalogue file that does not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("model catalogue: {0}")]
pub struct CatalogueError(pub String);

impl Catalogue {
    /// Parses a catalogue text (format only; [`problems`] checks the content).
    pub fn parse(text: &str) -> Result<Self, CatalogueError> {
        let v = super::toml_subset::parse(text).map_err(|e| CatalogueError(e.to_string()))?;
        serde_json::from_value(v).map_err(|e| CatalogueError(e.to_string()))
    }

    pub fn family(&self, id: &str) -> Option<&Family> {
        self.family.iter().find(|f| f.id == id)
    }

    /// The entry a provider model name matches (§ 30.5): the name is lower-cased and trimmed,
    /// entries are tried in file order, the first whose pattern matches the whole name wins.
    pub fn match_model(&self, model_name: &str) -> Option<&CatalogueModel> {
        let name = normalise(model_name);
        self.model
            .iter()
            .find(|m| m.patterns.iter().any(|p| glob_match(p, &name)))
    }

    /// The wire view of a match.
    pub fn match_view(&self, m: &CatalogueModel) -> api_types::llm_setup::CatalogueMatch {
        api_types::llm_setup::CatalogueMatch {
            entry: m.id.clone(),
            family: m.family.clone(),
            tier: m.tier,
            open_weights: self.family(&m.family).is_some_and(|f| f.open_weights),
            price_as_of: m.prices.as_ref().map(|p| p.as_of.clone()),
        }
    }
}

/// The compiled-in catalogue. The file is checked by `crates/core/tests/model_catalogue.rs`; a
/// malformed file is a build defect, so failing loudly at first use is right.
pub fn catalogue() -> &'static Catalogue {
    static CAT: OnceLock<Catalogue> = OnceLock::new();
    CAT.get_or_init(|| Catalogue::parse(CATALOGUE_TOML).unwrap_or_else(|e| panic!("{e}")))
}

/// Lower case, surrounding white space removed.
pub fn normalise(name: &str) -> String {
    name.trim().to_lowercase()
}

/// Whether `pattern` (`*` = any run of characters, everything else literal) matches the whole of
/// `text`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] != '*' && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// `YYYY-MM-DD` as a date.
pub fn parse_date(s: &str) -> Option<time::Date> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i32 = s.get(0..4)?.parse().ok()?;
    let m: u8 = s.get(5..7)?.parse().ok()?;
    let d: u8 = s.get(8..10)?.parse().ok()?;
    time::Date::from_calendar_date(y, time::Month::try_from(m).ok()?, d).ok()
}

/// `YYYY-MM-DD` or `YYYY-MM-DD.N` (N of 1 to 3 digits): the date part.
pub fn version_date(v: &str) -> Option<time::Date> {
    let (date, suffix) = match v.split_once('.') {
        Some((d, n)) => (d, Some(n)),
        None => (v, None),
    };
    if let Some(n) = suffix
        && (n.is_empty() || n.len() > 3 || !n.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    parse_date(date)
}

fn id_ok(s: &str, extra: &[u8], max: usize) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(c))
}

/// Every rule of the validation test (§ 30.5) that `cat` breaks; empty = valid.
pub fn problems(cat: &Catalogue) -> Vec<String> {
    let mut out = Vec::new();
    let Some(version) = version_date(&cat.version) else {
        return vec![format!("version {:?} is not YYYY-MM-DD[.N]", cat.version)];
    };
    let mut fams = HashSet::new();
    for f in &cat.family {
        if !id_ok(&f.id, b"-", 32) {
            out.push(format!("family id {:?} is not [a-z0-9-]", f.id));
        }
        if !fams.insert(f.id.as_str()) {
            out.push(format!("family id {:?} twice", f.id));
        }
        if f.name.trim().is_empty() || f.vendor.trim().is_empty() {
            out.push(format!("family {:?} without name or vendor", f.id));
        }
    }
    let mut ids = HashSet::new();
    for (i, m) in cat.model.iter().enumerate() {
        let who = format!("model {:?}", m.id);
        if !id_ok(&m.id, b".-", 64) {
            out.push(format!("{who}: id is not [a-z0-9.-]"));
        }
        if !ids.insert(m.id.as_str()) {
            out.push(format!("{who}: id twice"));
        }
        let family = cat.family(&m.family);
        if family.is_none() {
            out.push(format!("{who}: family {:?} does not exist", m.family));
        }
        if m.patterns.is_empty() {
            out.push(format!("{who}: no match pattern"));
        }
        for p in &m.patterns {
            let ok_chars = p
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".:/_*-".contains(&c));
            if !ok_chars || p.is_empty() || p.len() > MAX_PATTERN_LEN || p.chars().all(|c| c == '*')
            {
                out.push(format!("{who}: pattern {p:?} not allowed"));
            }
        }
        if m.examples.is_empty() {
            out.push(format!("{who}: no example"));
        }
        for e in &m.examples {
            let name = normalise(e);
            if !m.patterns.iter().any(|p| glob_match(p, &name)) {
                out.push(format!("{who}: example {e:?} does not match the entry"));
            }
            if let Some(earlier) = cat.model[..i]
                .iter()
                .find(|o| o.patterns.iter().any(|p| glob_match(p, &name)))
            {
                out.push(format!(
                    "{who}: example {e:?} is matched by the earlier entry {:?}",
                    earlier.id
                ));
            }
        }
        if m.context_tokens.is_some_and(|c| c <= 0) {
            out.push(format!("{who}: context_tokens not positive"));
        }
        if m.max_output_tokens.is_some_and(|c| c <= 0) {
            out.push(format!("{who}: max_output_tokens not positive"));
        }
        if let (Some(o), Some(c)) = (m.max_output_tokens, m.context_tokens)
            && o > c
        {
            out.push(format!("{who}: max_output_tokens above context_tokens"));
        }
        if let Some(p) = &m.prices {
            let all = [Some(p.input), Some(p.output), p.cache_read, p.cache_write];
            if all.iter().flatten().any(|v| *v < 0) {
                out.push(format!("{who}: negative price"));
            }
            match parse_date(&p.as_of) {
                None => out.push(format!("{who}: prices.as_of {:?} is not a date", p.as_of)),
                Some(d) => {
                    let earliest = version - time::Duration::days(549);
                    if d > version || d < earliest {
                        out.push(format!(
                            "{who}: prices.as_of {} is not within 18 months before the version",
                            p.as_of
                        ));
                    }
                }
            }
            if p.source.trim().is_empty() {
                out.push(format!("{who}: prices without a source"));
            } else if !price_source_ok(&m.family, p.source.trim()) {
                out.push(format!(
                    "{who}: prices.source {:?} is not an https page of the vendor of {:?}",
                    p.source, m.family
                ));
            }
            if p.cache_read.is_some_and(|c| c > p.input) {
                out.push(format!("{who}: cache_read above input"));
            }
            // One price for everything the entry matches: a `*` only at the end of a pattern
            // (a dated snapshot), never inside it.
            for pat in &m.patterns {
                if pat.trim_end_matches('*').contains('*') || pat.matches('*').count() > 1 {
                    out.push(format!(
                        "{who}: priced pattern {pat:?} has a `*` before its end"
                    ));
                }
            }
            // Unambiguous: no example of this entry is matched by another priced entry with
            // different prices (file order must never decide between two prices).
            for (j, o) in cat.model.iter().enumerate() {
                let Some(op) = &o.prices else { continue };
                if j == i
                    || (op.input, op.output, op.cache_read, op.cache_write)
                        == (p.input, p.output, p.cache_read, p.cache_write)
                {
                    continue;
                }
                for e in &m.examples {
                    let name = normalise(e);
                    if o.patterns.iter().any(|q| glob_match(q, &name)) {
                        out.push(format!(
                            "{who}: example {e:?} is also matched by the priced entry {:?} with other prices",
                            o.id
                        ));
                    }
                }
            }
            if family.is_some_and(|f| f.open_weights)
                && (p.cache_read.is_some() || p.cache_write.is_some())
                && !p.cache_documented
            {
                out.push(format!(
                    "{who}: cache prices for an open-weights family without cache_documented"
                ));
            }
        }
    }
    let mut seen_patterns: HashSet<&str> = HashSet::new();
    for m in &cat.model {
        for p in &m.patterns {
            if !seen_patterns.insert(p.as_str()) {
                out.push(format!("model {:?}: pattern {p:?} appears twice", m.id));
            }
        }
    }
    for req in REQUIRED_FAMILIES {
        if !cat.model.iter().any(|m| m.family == *req) {
            out.push(format!("required family {req:?} has no model"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_whole_names() {
        assert!(glob_match(
            "qwen3-coder-480b*",
            "qwen3-coder-480b-a35b-instruct"
        ));
        assert!(glob_match("qwen/qwen3*", "qwen/qwen3-8b"));
        assert!(glob_match("*gemma3:27b*", "library/gemma3:27b-it-q4"));
        assert!(!glob_match("gemma3:27b*", "gemma3:4b"));
        assert!(!glob_match("gpt-4o", "gpt-4o-mini"));
        assert!(glob_match("a*b*c", "axxbyyc"));
        assert!(!glob_match("a*b*c", "axxbyy"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn dates_and_versions() {
        assert!(version_date("2026-12-20").is_some());
        assert!(version_date("2026-12-20.2").is_some());
        assert!(version_date("2026-12-20.").is_none());
        assert!(version_date("2026-13-01").is_none());
        assert!(version_date("26-12-01").is_none());
    }
}
