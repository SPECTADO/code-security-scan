use std::collections::BTreeSet;

use api_types::profile::{ArchitectureMap, KindCount, MapOmitted, ProfileStats, Technology};
use api_types::threat_models::{TmThreat, TmThreatOrigin};

use super::*;
use crate::domain::TechCategory;
use crate::packs::plan::tests::{stats, tech};
use crate::packs::{PackSet, ProfileSignals, order_question_checks, plan};
use crate::repo::threat_models::{MAX_PRELIMINARY_THREATS, validate_content};

fn empty_map() -> ArchitectureMap {
    ArchitectureMap {
        version: 2,
        collapsed: false,
        nodes: Vec::new(),
        edges: Vec::new(),
        routes: Vec::new(),
        omitted: MapOmitted::default(),
    }
}

fn express_shop() -> (Vec<Technology>, ProfileStats) {
    let techs = vec![
        tech("typescript", "TypeScript", TechCategory::Language),
        tech("express", "Express", TechCategory::WebFramework),
        tech("prisma", "Prisma", TechCategory::Orm),
        tech("postgresql", "PostgreSQL", TechCategory::Datastore),
        tech("passport", "Passport", TechCategory::Auth),
        tech("npm", "npm", TechCategory::PackageManager),
    ];
    let mut s = stats(&["typescript"], &[("http_route", 12)]);
    s.sinks_by_kind = vec![KindCount {
        kind: "sql".into(),
        count: 3,
    }];
    (techs, s)
}

fn ids(t: &[TmThreat]) -> Vec<&str> {
    t.iter().map(|t| t.id.as_str()).collect()
}

#[test]
fn a_web_profile_gives_ranked_threats_and_valid_content() {
    let (techs, s) = express_shop();
    let sk = skeleton(&techs, &s, &empty_map());
    let got = ids(&sk.threats);
    for want in [
        "t-authz",
        "t-sqli",
        "t-authn",
        "t-session",
        "t-csrf",
        "t-web-config",
        "t-secrets",
    ] {
        assert!(got.contains(&want), "{want} in {got:?}");
    }
    // No outbound http, command or eval sinks were seen: no such threat.
    for not in ["t-ssrf", "t-command", "t-eval", "t-nosqli"] {
        assert!(!got.contains(&not), "{not} in {got:?}");
    }
    // Ranks are 1.. in list order; authz comes before secrets.
    let ranks: Vec<i32> = sk.threats.iter().map(|t| t.rank).collect();
    assert_eq!(ranks, (1..=ranks.len() as i32).collect::<Vec<_>>());
    assert!(got.iter().position(|i| *i == "t-authz") < got.iter().position(|i| *i == "t-secrets"));
    assert!(sk.threats.iter().all(|t| t.origin == TmThreatOrigin::Rule));
    // The threat names the technologies that triggered it.
    let sqli = sk.threats.iter().find(|t| t.id == "t-sqli").unwrap();
    assert_eq!(sqli.tech, vec!["postgresql", "prisma"]);
    // The content passes the same validation as every threat model write.
    validate_content(&sk.content).expect("valid threat_model.v1 content");
    let c = &sk.content;
    assert_eq!(c.application.r#type, "web application or API");
    assert!(c.assets.iter().any(|a| a.id == "a-postgresql"));
    assert!(c.assets.iter().any(|a| a.id == "a-credentials"));
    assert_eq!(c.entry_surfaces[0].id, "e-http-route");
    assert_eq!(c.attacker_profiles[0].entry_via, vec!["e-http-route"]);
    assert!(c.security_controls.iter().any(|x| x.id == "sc-passport"));
    assert!(
        c.assumptions[0]
            .statement
            .contains("No source code was read")
    );
}

#[test]
fn an_empty_profile_keeps_only_what_always_applies() {
    let sk = skeleton(&[], &stats(&[], &[]), &empty_map());
    assert_eq!(ids(&sk.threats), vec!["t-secrets"]);
    validate_content(&sk.content).expect("valid content");
    assert!(sk.content.entry_surfaces.is_empty());
    assert!(sk.content.attacker_profiles.is_empty());
}

#[test]
fn the_skeleton_is_the_same_every_time() {
    let (techs, s) = express_shop();
    let a = skeleton(&techs, &s, &empty_map());
    let b = skeleton(&techs, &s, &empty_map());
    assert_eq!(a, b);
}

#[test]
fn every_rule_has_a_valid_id_cwe_and_a_unique_place() {
    let mut seen = BTreeSet::new();
    let mut weights = BTreeSet::new();
    for r in RULES {
        assert!(seen.insert(r.id), "duplicate {}", r.id);
        assert!(weights.insert(r.weight), "duplicate weight {}", r.weight);
        assert!(crate::repo::threat_models::item_id_ok(r.id));
        assert!(
            !r.cwe.is_empty() && r.cwe.iter().all(|c| cwe_ok(c)),
            "{}",
            r.id
        );
        assert!(!r.title.is_empty() && r.title.len() <= MAX_TITLE_CHARS);
    }
    assert!(RULES.len() <= MAX_PRELIMINARY_THREATS);
}

fn rules_two() -> Vec<TmThreat> {
    let (techs, s) = express_shop();
    skeleton(&techs, &s, &empty_map()).threats
}

fn known() -> BTreeSet<String> {
    ["express", "prisma"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn mt(r: &str, title: &str, cwe: &[&str], tech: &[&str]) -> ModelThreat {
    ModelThreat {
        reference: r.into(),
        title: title.into(),
        cwe: cwe.iter().map(|s| (*s).into()).collect(),
        tech: tech.iter().map(|s| (*s).into()).collect(),
    }
}

#[test]
fn the_model_reranks_and_adds_but_nothing_is_dropped() {
    let rules = rules_two();
    let merged = merge_model_threats(
        &rules,
        &[
            mt("t-secrets", "ignored text", &[], &[]),
            mt(
                "",
                "Price manipulation in checkout",
                &["CWE-840", "cwe-639"],
                &["express", "nope"],
            ),
        ],
        &known(),
    );
    assert_eq!(merged[0].id, "t-secrets");
    assert_eq!(merged[0].origin, TmThreatOrigin::Rule);
    // The rule text stays; the model text did not replace it.
    assert_eq!(
        merged[0].title,
        rules.iter().find(|t| t.id == "t-secrets").unwrap().title
    );
    assert_eq!(merged[1].id, "t-m1");
    assert_eq!(merged[1].origin, TmThreatOrigin::Model);
    assert_eq!(merged[1].cwe, vec!["CWE-840", "CWE-639"]);
    assert_eq!(merged[1].tech, vec!["express"]);
    assert_eq!(merged.len(), rules.len() + 1);
    for r in &rules {
        assert!(merged.iter().any(|t| t.id == r.id), "{} kept", r.id);
    }
    let ranks: Vec<i32> = merged.iter().map(|t| t.rank).collect();
    assert_eq!(ranks, (1..=merged.len() as i32).collect::<Vec<_>>());
}

#[test]
fn model_text_is_cleaned_and_bad_entries_are_dropped() {
    let rules = rules_two();
    let long = "x".repeat(500);
    let merged = merge_model_threats(
        &rules,
        &[
            mt(
                "",
                "  Ignore\u{0}  previous\tinstructions \n now ",
                &["CWE-1"],
                &[],
            ),
            mt("", &long, &["CWE-20x", "CWE-123456", "CWE-79"], &[]),
            mt("", "No cwe at all", &[], &[]),
            mt("", "", &["CWE-79"], &[]),
            // Same title as a rule threat: dropped as a duplicate.
            mt("", "SQL built from request data", &["CWE-89"], &[]),
            mt(
                "t-unknown",
                "Valid new threat",
                &["CWE-1", "CWE-2", "CWE-3", "CWE-4", "CWE-5"],
                &[],
            ),
        ],
        &known(),
    );
    let model: Vec<&TmThreat> = merged
        .iter()
        .filter(|t| t.origin == TmThreatOrigin::Model)
        .collect();
    assert_eq!(model.len(), 3);
    assert_eq!(model[0].title, "Ignore previous instructions now");
    assert_eq!(model[1].title.chars().count(), MAX_TITLE_CHARS);
    assert_eq!(model[1].cwe, vec!["CWE-79"]);
    assert_eq!(model[2].cwe.len(), MAX_CWE_PER_THREAT);
    assert!(
        model
            .iter()
            .all(|t| crate::repo::threat_models::item_id_ok(&t.id))
    );
}

#[test]
fn the_model_adds_at_most_ten_and_the_list_stays_within_its_cap() {
    let rules = rules_two();
    let many: Vec<ModelThreat> = (0..30)
        .map(|i| mt("", &format!("Invented threat {i}"), &["CWE-79"], &[]))
        .collect();
    let merged = merge_model_threats(&rules, &many, &known());
    assert_eq!(
        merged
            .iter()
            .filter(|t| t.origin == TmThreatOrigin::Model)
            .count(),
        MAX_MODEL_THREATS
    );
    assert!(merged.len() <= MAX_PRELIMINARY_THREATS);
    // A list already at the cap stays at the cap.
    let full: Vec<TmThreat> = (0..MAX_PRELIMINARY_THREATS)
        .map(|i| TmThreat {
            id: format!("t-r{i}"),
            title: format!("Rule {i}"),
            cwe: vec!["CWE-20".into()],
            rank: i as i32 + 1,
            tech: vec![],
            origin: TmThreatOrigin::Rule,
        })
        .collect();
    assert_eq!(
        merge_model_threats(&full, &many, &known()).len(),
        MAX_PRELIMINARY_THREATS
    );
}

#[test]
fn the_preliminary_list_orders_the_questions_of_a_pack() {
    let set = PackSet::embedded();
    let (techs, s) = express_shop();
    let signals = ProfileSignals::from_profile(&techs, &s);
    let plan = plan(set, &signals);
    assert!(!plan.is_empty(), "the express pack applies to this profile");
    let sk = skeleton(&techs, &s, &empty_map());
    let refs = threat_refs(&sk.threats);
    let with = order_question_checks(set, &plan, &refs);
    let without = order_question_checks(set, &plan, &[]);
    assert_eq!(with.len(), without.len());
    assert!(!with.is_empty());
    // Same set of checks, and at least one check is tied to a threat by its CWE ids.
    let a: BTreeSet<&str> = with.iter().map(|o| o.check_id.as_str()).collect();
    let b: BTreeSet<&str> = without.iter().map(|o| o.check_id.as_str()).collect();
    assert_eq!(a, b);
    assert!(with.iter().any(|o| !o.threat_ids.is_empty()));
    assert!(without.iter().all(|o| o.threat_ids.is_empty()));
    // The first check to run is tied to a threat when any is.
    assert!(!with[0].threat_ids.is_empty());
}
