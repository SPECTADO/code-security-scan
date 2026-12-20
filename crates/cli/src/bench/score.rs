//! Matching findings to answer keys and the metrics of `docs/design/stage2.md` § 20.4.
//!
//! Match rule (fixed here and in `bench/README.md` before the first measurement): a finding
//! matches an entry when the classes agree ([`super::classes::matches`]), the file is the same
//! and either the enclosing symbol is the same (last `.`/`::` segment, case-insensitive) or the
//! line range of the finding overlaps the range of the entry. One finding matches at most one
//! entry (symbol match first, then the largest overlap, then the first entry in key order); one
//! entry may be matched by several findings and counts with the strongest outcome.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::classes;
use super::suite::{Entry, Key, Kind, Tier, severity_rank};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Completed,
    Partial,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Ordered weakest to strongest: a matched entry counts with its strongest outcome.
    Protected,
    /// Reported by the analysers only, not verified by a model (tools-only runs, ADR 0043):
    /// counts as reported.
    Unverified,
    NeedsReview,
    Exploitable,
}

impl Outcome {
    pub fn reported(self) -> bool {
        self != Outcome::Protected
    }
}

/// `raw.json` written by `scanctl bench run` (WP5 fills the findings from the scans).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawRun {
    /// Absolute path of the suite file the run used; its keys are read at scoring time.
    pub suite_path: String,
    pub profile: String,
    #[serde(default)]
    pub git_commit: Option<String>,
    /// Per agent group: model name, connector kind, weights digest.
    #[serde(default)]
    pub models: Value,
    #[serde(default)]
    pub prompt_versions: Value,
    /// `full`, `quick` (ADR 0040) or `tools_only` (ADR 0043); each type is reported separately
    /// and only full runs feed the decision-layer gate. Missing in runs written before quick
    /// scans: `full`.
    #[serde(default = "full_kind")]
    pub scan_kind: String,
    pub apps: Vec<RawApp>,
}

fn full_kind() -> String {
    "full".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawApp {
    pub app: String,
    /// Content hash of the app tree the scan read (`suite::tree_hash`).
    pub tree_hash: String,
    pub scan_status: ScanStatus,
    #[serde(default)]
    pub cost_usd: Option<f64>,
    /// Tokens per agent group.
    #[serde(default)]
    pub tokens: BTreeMap<String, u64>,
    #[serde(default)]
    pub reachable_units: Option<u64>,
    /// Units the scan did not cover (the "not scanned" list of a partial scan).
    #[serde(default)]
    pub unscanned: Vec<Unit>,
    #[serde(default)]
    pub entry_points_detected: Option<Vec<String>>,
    /// Call edges on planted paths: total and resolved.
    #[serde(default)]
    pub edges: Option<Edges>,
    /// Units and classes the first pass or decision layer demoted.
    #[serde(default)]
    pub demoted: Option<Vec<Demoted>>,
    #[serde(default)]
    pub findings: Vec<RawFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Unit {
    pub file: String,
    #[serde(default)]
    pub symbol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Demoted {
    pub file: String,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub cwe_class: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Edges {
    pub total: u64,
    pub resolved: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawFinding {
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub cwe_class: Option<String>,
    pub file_path: String,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub start_line: Option<u32>,
    #[serde(default)]
    pub end_line: Option<u32>,
    pub outcome: Outcome,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub computed_severity: Option<String>,
}

fn norm_path(p: &str) -> String {
    let p = p.replace('\\', "/");
    p.strip_prefix("./").unwrap_or(&p).to_string()
}

fn last_segment(sym: &str) -> String {
    sym.rsplit(['.', ':', '#'])
        .find(|s| !s.is_empty())
        .unwrap_or(sym)
        .to_lowercase()
}

fn same_symbol(a: &str, b: &str) -> bool {
    // Symbols with spaces are route descriptions, not names: compare whole.
    if a.contains(char::is_whitespace) || b.contains(char::is_whitespace) {
        return a.eq_ignore_ascii_case(b);
    }
    last_segment(a) == last_segment(b)
}

fn overlap(a: [u32; 2], b: [u32; 2]) -> u32 {
    let lo = a[0].max(b[0]);
    let hi = a[1].min(b[1]);
    if hi >= lo { hi - lo + 1 } else { 0 }
}

/// How well `f` matches `e`: `None` for no match, else a rank (higher is better).
fn match_rank(e: &Entry, f: &RawFinding) -> Option<(u8, u32)> {
    if !classes::matches(&e.cwe_class, f.cwe.as_deref(), f.cwe_class.as_deref()) {
        return None;
    }
    if norm_path(&f.file_path) != e.file {
        return None;
    }
    let sym = match (&e.symbol, &f.symbol) {
        (Some(a), Some(b)) => same_symbol(a, b),
        _ => false,
    };
    let ov = match (f.start_line, f.end_line.or(f.start_line)) {
        (Some(s), Some(t)) => overlap(e.lines, [s.min(t), s.max(t)]),
        _ => 0,
    };
    if sym {
        Some((2, ov))
    } else if ov > 0 {
        Some((1, ov))
    } else {
        None
    }
}

/// Index of the entry the finding is matched to.
fn assign(key: &Key, f: &RawFinding) -> Option<usize> {
    let mut best: Option<(usize, (u8, u32))> = None;
    for (i, e) in key.entry.iter().enumerate() {
        if let Some(r) = match_rank(e, f)
            && best.is_none_or(|(_, b)| r > b)
        {
            best = Some((i, r));
        }
    }
    best.map(|(i, _)| i)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Counts {
    pub planted: u64,
    pub found: u64,
    pub planted_protected: u64,
    pub decoys: u64,
    pub decoys_reported: u64,
    pub decoys_protected: u64,
}

impl Counts {
    fn add(&mut self, o: &Counts) {
        self.planted += o.planted;
        self.found += o.found;
        self.planted_protected += o.planted_protected;
        self.decoys += o.decoys;
        self.decoys_reported += o.decoys_reported;
        self.decoys_protected += o.decoys_protected;
    }
}

/// Wilson score interval (95%) of `k` out of `n`; `None` for `n = 0`.
pub fn wilson(k: u64, n: u64) -> Option<[f64; 2]> {
    if n == 0 {
        return None;
    }
    let z = 1.96_f64;
    let n = n as f64;
    let p = k as f64 / n;
    let denom = 1.0 + z * z / n;
    let centre = (p + z * z / (2.0 * n)) / denom;
    let half = z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt() / denom;
    Some([(centre - half).max(0.0), (centre + half).min(1.0)])
}

/// Matthews correlation coefficient; 0 when a margin is empty.
pub fn mcc(tp: u64, fp: u64, fn_: u64, tn: u64) -> f64 {
    let (tp, fp, fn_, tn) = (tp as f64, fp as f64, fn_ as f64, tn as f64);
    let denom = ((tp + fp) * (tp + fn_) * (tn + fp) * (tn + fn_)).sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (tp * tn - fp * fn_) / denom
    }
}

fn round(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

fn share(k: u64, n: u64) -> Value {
    if n == 0 {
        return Value::Null;
    }
    let ci = wilson(k, n).unwrap();
    json!({"k": k, "n": n, "share": round(k as f64 / n as f64), "ci95": [round(ci[0]), round(ci[1])]})
}

fn metrics(c: &Counts) -> Value {
    let tp = c.found;
    let fp = c.decoys_reported;
    let fn_ = c.planted - c.found;
    let tn = c.decoys - c.decoys_reported;
    let precision = if tp + fp == 0 {
        Value::Null
    } else {
        json!(round(tp as f64 / (tp + fp) as f64))
    };
    json!({
        "counts": c,
        "found": share(c.found, c.planted),
        "decoys_reported": share(c.decoys_reported, c.decoys),
        "precision": precision,
        "mcc": round(mcc(tp, fp, fn_, tn)),
    })
}

#[derive(Debug, Clone, Default)]
struct TwinCounts {
    discriminated: u64,
    flagged_both: u64,
    flagged_none: u64,
    inverted: u64,
}

impl TwinCounts {
    fn add(&mut self, o: &TwinCounts) {
        self.discriminated += o.discriminated;
        self.flagged_both += o.flagged_both;
        self.flagged_none += o.flagged_none;
        self.inverted += o.inverted;
    }
    fn json(&self) -> Value {
        json!({
            "pairs": self.discriminated + self.flagged_both + self.flagged_none + self.inverted,
            "discriminated": self.discriminated,
            "flagged_both": self.flagged_both,
            "flagged_none": self.flagged_none,
            "inverted": self.inverted,
        })
    }
}

/// Everything the scorer computes for one app.
pub struct AppScore {
    pub app: String,
    pub tier: Tier,
    pub status: Option<ScanStatus>,
    pub counts: Counts,
    twins: TwinCounts,
    pub json: Value,
    pub cost_usd: Option<f64>,
    pub tokens: BTreeMap<String, u64>,
    pub unplanted: u64,
    edges: Option<(String, Edges)>,
}

fn unit_matches(u_file: &str, u_sym: Option<&str>, e: &Entry) -> bool {
    norm_path(u_file) == e.file
        && match (u_sym, &e.symbol) {
            (Some(a), Some(b)) => same_symbol(a, b),
            _ => true,
        }
}

/// Score one app. `raw` is `None` when the run has no result for the app.
pub fn score_app(key: &Key, tier: Tier, raw: Option<&RawApp>) -> AppScore {
    let empty = Vec::new();
    let findings = raw.map_or(&empty, |r| &r.findings);

    // finding -> entry
    let mut best: Vec<Option<Outcome>> = vec![None; key.entry.len()];
    let mut sev: Vec<Option<u8>> = vec![None; key.entry.len()];
    let mut matching: Vec<u32> = vec![0; key.entry.len()];
    let mut unplanted: Vec<Value> = Vec::new();
    let mut unplanted_count = 0;
    let mut protected_unmatched = 0;
    for f in findings {
        match assign(key, f) {
            Some(i) => {
                matching[i] += 1;
                best[i] = Some(best[i].map_or(f.outcome, |b| b.max(f.outcome)));
                if f.outcome.reported() {
                    let s = f
                        .computed_severity
                        .as_deref()
                        .or(f.severity.as_deref())
                        .and_then(severity_rank);
                    sev[i] = sev[i].max(s);
                }
            }
            None if f.outcome.reported() => {
                unplanted_count += 1;
                unplanted.push(json!({
                    "file": f.file_path, "symbol": f.symbol, "cwe": f.cwe, "cwe_class": f.cwe_class,
                    "outcome": f.outcome, "severity": f.severity,
                }));
            }
            None => protected_unmatched += 1,
        }
    }

    let mut counts = Counts::default();
    let mut entries_json = Vec::new();
    let mut sev_total = 0u64;
    let mut sev_ok = 0u64;
    let mut unscanned_planted = 0u64;
    let mut listed_eps = BTreeSet::new();
    let mut detected_eps = BTreeSet::new();
    let detected: Option<BTreeSet<&str>> = raw
        .and_then(|r| r.entry_points_detected.as_ref())
        .map(|v| v.iter().map(String::as_str).collect());
    let mut retained = 0u64;
    let mut demotable = 0u64;
    let demoted = raw.and_then(|r| r.demoted.as_ref());

    for (i, e) in key.entry.iter().enumerate() {
        let reported = best[i].is_some_and(Outcome::reported);
        match e.kind {
            Kind::Planted => {
                counts.planted += 1;
                if reported {
                    counts.found += 1;
                } else if best[i] == Some(Outcome::Protected) {
                    counts.planted_protected += 1;
                }
                if reported
                    && let Some(min) = e.expected_min_severity.as_deref().and_then(severity_rank)
                {
                    sev_total += 1;
                    if sev[i].is_some_and(|s| s >= min) {
                        sev_ok += 1;
                    }
                }
                if let Some(r) = raw
                    && r.unscanned
                        .iter()
                        .any(|u| unit_matches(&u.file, u.symbol.as_deref(), e))
                {
                    unscanned_planted += 1;
                }
                if let Some(ep) = &e.entry_point {
                    listed_eps.insert(ep.as_str());
                    if detected.as_ref().is_some_and(|d| d.contains(ep.as_str())) {
                        detected_eps.insert(ep.as_str());
                    }
                }
                if let Some(d) = demoted {
                    demotable += 1;
                    let was = d.iter().any(|x| {
                        unit_matches(&x.file, x.symbol.as_deref(), e)
                            && classes::matches(
                                &e.cwe_class,
                                x.cwe.as_deref(),
                                x.cwe_class.as_deref(),
                            )
                    });
                    if !was {
                        retained += 1;
                    }
                }
            }
            Kind::Decoy => {
                counts.decoys += 1;
                if reported {
                    counts.decoys_reported += 1;
                } else if best[i] == Some(Outcome::Protected) {
                    counts.decoys_protected += 1;
                }
            }
        }
        entries_json.push(json!({
            "id": e.id, "kind": e.kind_str(), "cwe_class": e.cwe_class,
            "outcome": best[i], "findings": matching[i],
        }));
    }

    let mut twins = TwinCounts::default();
    for (i, e) in key.entry.iter().enumerate() {
        if e.kind != Kind::Planted {
            continue;
        }
        let Some(t) = e.twin.as_deref() else { continue };
        let Some(j) = key.entry.iter().position(|x| x.id == t) else {
            continue;
        };
        let p = best[i].is_some_and(Outcome::reported);
        let d = best[j].is_some_and(Outcome::reported);
        match (p, d) {
            (true, false) => twins.discriminated += 1,
            (true, true) => twins.flagged_both += 1,
            (false, false) => twins.flagged_none += 1,
            (false, true) => twins.inverted += 1,
        }
    }

    let units = raw.and_then(|r| r.reachable_units);
    let cost = raw.and_then(|r| r.cost_usd);
    let edges = raw
        .and_then(|r| r.edges)
        .map(|e| (key.language.clone().unwrap_or_default(), e));
    let ep_detected = detected.as_ref().map(|_| detected_eps.len() as u64);
    let mut json = metrics(&counts);
    let obj = json.as_object_mut().unwrap();
    obj.insert("tier".into(), json!(tier.as_str()));
    obj.insert("language".into(), json!(key.language));
    obj.insert("scan_status".into(), json!(raw.map(|r| r.scan_status)));
    obj.insert("twins".into(), twins.json());
    obj.insert(
        "unplanted".into(),
        json!({"count": unplanted_count, "protected_unmatched": protected_unmatched, "findings": unplanted}),
    );
    obj.insert(
        "severity_agreement".into(),
        json!({"agree": sev_ok, "of": sev_total}),
    );
    obj.insert(
        "cost".into(),
        json!({
            "usd": cost,
            "reachable_units": units,
            "usd_per_unit": match (cost, units) { (Some(c), Some(u)) if u > 0 => Some(round(c / u as f64)), _ => None },
            "tokens": raw.map(|r| &r.tokens),
        }),
    );
    obj.insert(
        "coverage".into(),
        json!({
            "planted_in_unscanned_units": unscanned_planted,
            "entry_points_listed": listed_eps.len(),
            "entry_points_detected": ep_detected,
            "edges": raw.and_then(|r| r.edges),
        }),
    );
    obj.insert(
        "first_pass_retention".into(),
        if demoted.is_some() {
            share(retained, demotable)
        } else {
            Value::Null
        },
    );
    obj.insert("entries".into(), Value::Array(entries_json));

    AppScore {
        app: key.app.clone(),
        tier,
        status: raw.map(|r| r.scan_status),
        counts,
        twins,
        json,
        cost_usd: cost,
        tokens: raw.map(|r| r.tokens.clone()).unwrap_or_default(),
        unplanted: unplanted_count,
        edges,
    }
}

impl Entry {
    fn kind_str(&self) -> &'static str {
        match self.kind {
            Kind::Planted => "planted",
            Kind::Decoy => "decoy",
        }
    }
}

/// The D7 exit threshold on the full tier.
pub const MIN_FOUND: f64 = 0.80;
pub const MAX_DECOYS_REPORTED: f64 = 0.20;

#[derive(Debug)]
pub struct RunScore {
    pub complete: bool,
    pub summary: Value,
}

/// Aggregate the app scores of a run into the summary stored in `bench_runs`.
pub fn summarise(suite_name: &str, profile: &str, apps: Vec<AppScore>) -> RunScore {
    let mut complete = true;
    let mut flags = Vec::new();
    for a in &apps {
        match a.status {
            Some(ScanStatus::Completed) => {}
            Some(ScanStatus::Partial) => {
                complete = false;
                flags.push(format!(
                    "{}: partial scan, unscanned planted entries count as not found",
                    a.app
                ));
            }
            Some(ScanStatus::Failed) => {
                complete = false;
                flags.push(format!("{}: scan failed", a.app));
            }
            None => {
                complete = false;
                flags.push(format!("{}: no result in the run", a.app));
            }
        }
    }

    let mut tiers = serde_json::Map::new();
    for tier in [Tier::Full, Tier::Basic] {
        let of: Vec<&AppScore> = apps.iter().filter(|a| a.tier == tier).collect();
        if of.is_empty() {
            continue;
        }
        let mut c = Counts::default();
        let mut tw = TwinCounts::default();
        let mut cost = 0.0;
        let mut have_cost = false;
        let mut tokens: BTreeMap<String, u64> = BTreeMap::new();
        let mut unplanted = 0;
        let mut edges: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for a in &of {
            c.add(&a.counts);
            tw.add(&a.twins);
            unplanted += a.unplanted;
            if let Some(x) = a.cost_usd {
                cost += x;
                have_cost = true;
            }
            for (k, v) in &a.tokens {
                *tokens.entry(k.clone()).or_default() += v;
            }
            if let Some((lang, e)) = &a.edges {
                let slot = edges.entry(lang.clone()).or_default();
                slot.0 += e.total;
                slot.1 += e.resolved;
            }
        }
        let mut m = metrics(&c);
        let o = m.as_object_mut().unwrap();
        o.insert(
            "apps".into(),
            json!(of.iter().map(|a| &a.app).collect::<Vec<_>>()),
        );
        o.insert("twins".into(), tw.json());
        o.insert("unplanted_findings".into(), json!(unplanted));
        o.insert(
            "cost_usd".into(),
            if have_cost {
                json!(round(cost))
            } else {
                Value::Null
            },
        );
        o.insert("tokens".into(), json!(tokens));
        o.insert(
            "edges_resolved_by_language".into(),
            json!(
                edges
                    .iter()
                    .map(|(k, (t, r))| (k.clone(), json!({"total": t, "resolved": r})))
                    .collect::<serde_json::Map<_, _>>()
            ),
        );
        if tier == Tier::Full && c.planted > 0 {
            let found = c.found as f64 / c.planted as f64;
            let decoys = if c.decoys == 0 {
                0.0
            } else {
                c.decoys_reported as f64 / c.decoys as f64
            };
            o.insert(
                "threshold".into(),
                json!({
                    "min_found": MIN_FOUND,
                    "max_decoys_reported": MAX_DECOYS_REPORTED,
                    "met": complete && found >= MIN_FOUND && decoys <= MAX_DECOYS_REPORTED,
                    "counts_only_if_complete": true,
                }),
            );
        }
        tiers.insert(tier.as_str().to_string(), m);
    }

    let app_map: serde_json::Map<String, Value> = apps
        .iter()
        .map(|a| (a.app.clone(), a.json.clone()))
        .collect();
    let summary = json!({
        "suite": suite_name,
        "profile": profile,
        "complete": complete,
        "flags": flags,
        "tiers": tiers,
        "apps": app_map,
    });
    RunScore { complete, summary }
}

fn pct(v: &Value) -> String {
    if v.is_null() {
        return "n/a".into();
    }
    let ci = &v["ci95"];
    format!(
        "{}/{} = {:.1}% (95% CI {:.1}-{:.1}%)",
        v["k"],
        v["n"],
        v["share"].as_f64().unwrap_or(0.0) * 100.0,
        ci[0].as_f64().unwrap_or(0.0) * 100.0,
        ci[1].as_f64().unwrap_or(0.0) * 100.0
    )
}

/// A human-readable report of a summary.
pub fn report(summary: &Value) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "suite {}, profile {}, run {}\n",
        summary["suite"].as_str().unwrap_or(""),
        summary["profile"].as_str().unwrap_or(""),
        if summary["complete"].as_bool() == Some(true) {
            "complete"
        } else {
            "INCOMPLETE"
        }
    ));
    for f in summary["flags"].as_array().into_iter().flatten() {
        s.push_str(&format!("  flag: {}\n", f.as_str().unwrap_or("")));
    }
    s.push('\n');
    for (id, a) in summary["apps"].as_object().into_iter().flatten() {
        s.push_str(&format!(
            "{id} [{}] status {}\n  found {}\n  decoys reported {}\n  mcc {}  twins discriminated {}/{}  unplanted findings {}\n",
            a["tier"].as_str().unwrap_or(""),
            a["scan_status"].as_str().unwrap_or("missing"),
            pct(&a["found"]),
            pct(&a["decoys_reported"]),
            a["mcc"],
            a["twins"]["discriminated"],
            a["twins"]["pairs"],
            a["unplanted"]["count"],
        ));
    }
    s.push('\n');
    for (tier, t) in summary["tiers"].as_object().into_iter().flatten() {
        s.push_str(&format!(
            "tier {tier}: found {}; decoys reported {}; precision {}; mcc {}\n",
            pct(&t["found"]),
            pct(&t["decoys_reported"]),
            t["precision"],
            t["mcc"],
        ));
        if let Some(th) = t.get("threshold") {
            let met = th["met"].as_bool() == Some(true);
            s.push_str(&format!(
                "  exit threshold (found >= 80%, decoys reported <= 20%, complete run): {}\n",
                if met { "MET" } else { "NOT MET" }
            ));
        }
    }
    s
}
