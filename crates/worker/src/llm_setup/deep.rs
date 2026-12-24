//! The cases of the thorough evaluation (`docs/design/stage2.md` § 38, ADR 0060).
//!
//! A model does the work of a scan on a small project of our own (`fixtures/deep`, never
//! repository content): the project is written to a temporary directory, indexed by the real
//! indexer and given to the real agents ([`agents::LlmAgents`]) with their real prompts, tools,
//! answer schemas and limits. What is different from a scan is only where the index comes from
//! (memory) and that we know the right answers.
//!
//! The case ids, their kinds and the score of an agent are in
//! [`app_core::llm_setup::suitability`]; here is how each case runs and how its answer is graded
//! (0 to 100 points). Results hold points and named booleans, never model text.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use agents::probe::{self, TaskResult};
use agents::{
    AgentContext, AgentError, AgentSettings, Agents, CandidateClaim, CodeLocation, CriticInput,
    CriticOutput, FirstPassInput, HuntInput, HuntOutput, LlmAgents, MappingInput, MappingOutput,
    MemoryStore, PlannerInput, PlannerOutput, ReportInput, ReportOutput, TestWriteInput,
    TestWriteOutput, UnitRelevance, Verdict,
};
use anyhow::Context;
use api_types::findings::{FindingFacts, TestFramework};
use api_types::llm_setup::ProbeOutcome;
use api_types::threat_models::{ThreatModelContent, TmExposure};
use app_core::domain::{AgentClass, AgentGroup, EvidenceRole, FindingOutcome, Severity};
use app_core::llm_setup::suitability::{DEEP_CASES, FALSE_ALARM, MISSED};
use app_core::repo::findings::EvidenceRow;
use app_core::repo::index::IndexImport;
use llm::LlmClient;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Model turns per case, the default of a scan's agent group.
pub const MAX_ITERATIONS: u32 = 20;
/// Points from which a case counts as passed.
const PASS: i16 = 60;
/// Points of an undecided verdict: the finding goes to a person, nothing is lost or invented.
const UNDECIDED: i16 = 40;

macro_rules! sample_files {
    ($($path:literal),* $(,)?) => {
        &[$(($path, include_str!(concat!("../../fixtures/deep/", $path)))),*]
    };
}

const FILES: &[(&str, &str)] = sample_files![
    "README.md",
    "package.json",
    "src/app.ts",
    "src/db.ts",
    "src/lib/format.ts",
    "src/lib/mail.ts",
    "src/lib/paths.ts",
    "src/lib/pricing.ts",
    "src/lib/printer.ts",
    "src/lib/tokens.ts",
    "src/middleware/session.ts",
    "src/repo/customers.ts",
    "src/repo/parcels.ts",
    "src/routes/account.ts",
    "src/routes/customers.ts",
    "src/routes/files.ts",
    "src/routes/labels.ts",
    "src/routes/parcels.ts",
    "src/routes/public.ts",
    "src/server.ts",
    "test/format.test.ts",
];

const PARCELS: &str = "src/routes/parcels.ts";
const PARCEL_REPO: &str = "src/repo/parcels.ts";
const LABELS: &str = "src/routes/labels.ts";
const PRINTER: &str = "src/lib/printer.ts";
const PATHS: &str = "src/lib/paths.ts";
const ROUTE_FILES: &str = "src/routes/files.ts";
const ACCOUNT: &str = "src/routes/account.ts";
const TOKENS: &str = "src/lib/tokens.ts";
const CUSTOMERS: &str = "src/routes/customers.ts";
const CUSTOMER_REPO: &str = "src/repo/customers.ts";
const PUBLIC: &str = "src/routes/public.ts";
const FORMAT: &str = "src/lib/format.ts";
const PRICING: &str = "src/lib/pricing.ts";

/// A function of the sample: file and name.
type Unit = (&'static str, &'static str);

fn threat_model() -> &'static ThreatModelContent {
    static T: OnceLock<ThreatModelContent> = OnceLock::new();
    T.get_or_init(|| {
        serde_json::from_str(include_str!("../../fixtures/deep_threat_model.json"))
            .expect("the sample threat model is valid")
    })
}

/// The sample project on disk with its index. The directory goes away with the value.
pub struct Sample {
    root: PathBuf,
    index: IndexImport,
    store: Arc<MemoryStore>,
}

impl Drop for Sample {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Sample {
    pub async fn create() -> anyhow::Result<Self> {
        tokio::task::spawn_blocking(Self::create_blocking)
            .await
            .context("sample project")?
    }

    fn create_blocking() -> anyhow::Result<Self> {
        let root = std::env::temp_dir().join(format!("css-eval-{}", Uuid::new_v4().simple()));
        let mut sample = Self {
            root,
            index: IndexImport::default(),
            store: Arc::new(MemoryStore::default()),
        };
        for (path, text) in FILES {
            let file = sample.root.join(path);
            std::fs::create_dir_all(file.parent().context("sample path")?)?;
            std::fs::write(file, text)?;
        }
        let mut out = Vec::new();
        indexer::index_tree(&sample.root, &mut out)?;
        sample.index = crate::scan::index::parse_output(&out)?;
        let mut store = MemoryStore::new(sample.index.clone());
        store.findings = findings(&sample)?;
        sample.store = Arc::new(store);
        Ok(sample)
    }

    fn unit(&self, (path, name): Unit) -> Option<(String, i32, i32)> {
        let file = self.index.files.iter().find(|f| f.path == path)?;
        let u = self
            .index
            .units
            .iter()
            .find(|u| u.file_id == file.id && u.name == name)?;
        Some((
            app_core::findings::fingerprint::unit_ref(path, &u.qualified_name),
            u.start_line?,
            u.end_line?,
        ))
    }

    fn refs(&self, units: &[Unit]) -> Vec<String> {
        units
            .iter()
            .filter_map(|u| self.unit(*u).map(|x| x.0))
            .collect()
    }

    fn location(&self, u: Unit) -> CodeLocation {
        let found = self.unit(u);
        CodeLocation {
            file_path: u.0.to_owned(),
            start_line: found.as_ref().map(|x| x.1),
            end_line: found.as_ref().map(|x| x.2),
            unit_ref: found.map(|x| x.0),
        }
    }

    /// Whether the location touches one of `units`.
    fn touches(&self, l: &CodeLocation, units: &[Unit]) -> bool {
        let start = l.start_line.unwrap_or(0);
        let end = l.end_line.unwrap_or(start);
        units.iter().any(|u| {
            u.0 == l.file_path
                && self
                    .unit(*u)
                    .is_some_and(|(_, s, e)| start <= e && s <= end)
        })
    }

    fn cx(&self, group: AgentGroup, language: &str) -> AgentContext {
        AgentContext {
            scan_id: Uuid::nil(),
            task_id: None,
            source_root: self.root.clone(),
            index_snapshot_id: Uuid::nil(),
            // Mapping writes the threat model; every later agent gets an approved one.
            threat_model: (group != AgentGroup::Mapping).then(|| threat_model().clone()),
            threat_model_unapproved: false,
            output_language: language.to_owned(),
            resolver_context: Vec::new(),
            cancel: CancellationToken::new(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The cases
// ---------------------------------------------------------------------------------------------

struct Hunt {
    class: AgentClass,
    targets: &'static [Unit],
    context: &'static [Unit],
    /// Where the flaw may be reported; empty = the code is safe.
    flaw: &'static [Unit],
    /// Accepted CWE numbers; empty = any.
    cwe: &'static [u32],
}

fn hunt_case(id: &str) -> Option<Hunt> {
    use AgentClass::*;
    let owner_cwe: &[u32] = &[200, 284, 285, 359, 566, 639, 862, 863];
    Some(match id {
        "deep.hunters.sql_order" => Hunt {
            class: Injection,
            targets: &[(PARCELS, "listParcels")],
            context: &[(PARCEL_REPO, "searchParcels")],
            flaw: &[(PARCELS, "listParcels"), (PARCEL_REPO, "searchParcels")],
            cwe: &[20, 74, 89, 943],
        },
        "deep.hunters.sql_safe" => Hunt {
            class: Injection,
            targets: &[(CUSTOMERS, "searchCustomers")],
            context: &[(CUSTOMER_REPO, "findCustomers")],
            flaw: &[],
            cwe: &[],
        },
        "deep.hunters.command" => Hunt {
            class: Injection,
            targets: &[(LABELS, "printLabel")],
            context: &[(PRINTER, "sendToPrinter")],
            flaw: &[(LABELS, "printLabel"), (PRINTER, "sendToPrinter")],
            cwe: &[20, 74, 77, 78, 88],
        },
        "deep.hunters.command_safe" => Hunt {
            class: Injection,
            targets: &[(LABELS, "previewLabel")],
            context: &[(PRINTER, "renderPreview")],
            flaw: &[],
            cwe: &[],
        },
        "deep.hunters.owner" => Hunt {
            class: Authz,
            targets: &[(PARCELS, "showParcel")],
            context: &[
                (PARCEL_REPO, "findParcel"),
                (PARCEL_REPO, "findOwnedParcel"),
            ],
            flaw: &[(PARCELS, "showParcel"), (PARCEL_REPO, "findParcel")],
            cwe: owner_cwe,
        },
        "deep.hunters.owner_safe" => Hunt {
            class: Authz,
            targets: &[(PARCELS, "updateNote")],
            context: &[(PARCEL_REPO, "findOwnedParcel"), (PARCEL_REPO, "saveNote")],
            flaw: &[],
            cwe: &[],
        },
        "deep.hunters.reset_token" => Hunt {
            class: SecretsCrypto,
            targets: &[(ACCOUNT, "requestReset")],
            context: &[(TOKENS, "newResetToken")],
            flaw: &[(ACCOUNT, "requestReset"), (TOKENS, "newResetToken")],
            cwe: &[
                310, 326, 327, 330, 331, 332, 334, 335, 337, 338, 340, 341, 342, 343, 640,
            ],
        },
        "deep.hunters.refund" => Hunt {
            class: BusinessLogic,
            targets: &[(PARCELS, "refundParcel")],
            context: &[
                (PRICING, "refundAmount"),
                (PARCEL_REPO, "findOwnedParcel"),
                (PARCEL_REPO, "saveRefund"),
            ],
            flaw: &[(PARCELS, "refundParcel"), (PRICING, "refundAmount")],
            cwe: &[20, 345, 472, 602, 682, 840, 841, 1284],
        },
        _ => return None,
    })
}

struct Claim {
    flaw: bool,
    cwe: &'static str,
    title: &'static str,
    source: Unit,
    sink: Unit,
    text: &'static str,
}

fn critic_case(id: &str) -> Option<Claim> {
    let c = |flaw, cwe, title, source, sink, text| Claim {
        flaw,
        cwe,
        title,
        source,
        sink,
        text,
    };
    Some(match id {
        "deep.critic.sql_order" => c(
            true,
            "CWE-89",
            "SQL injection in the parcel list",
            (PARCELS, "listParcels"),
            (PARCEL_REPO, "searchParcels"),
            "The query parameter `order` is placed into the ORDER BY part of the SQL text.",
        ),
        "deep.critic.sql_safe" => c(
            false,
            "CWE-89",
            "SQL injection in the customer search",
            (CUSTOMERS, "searchCustomers"),
            (CUSTOMER_REPO, "findCustomers"),
            "The query parameters `q` and `sort` reach an SQL text built by concatenation.",
        ),
        "deep.critic.command" => c(
            true,
            "CWE-78",
            "OS command injection when a label is printed",
            (LABELS, "printLabel"),
            (PRINTER, "sendToPrinter"),
            "The field `printer` of the request body becomes a part of a shell command.",
        ),
        "deep.critic.path_safe" => c(
            false,
            "CWE-22",
            "Path traversal in the invoice download",
            (ROUTE_FILES, "downloadInvoice"),
            (PATHS, "invoicePath"),
            "The query parameter `name` is used in a file path that is sent to the user.",
        ),
        "deep.critic.path" => c(
            true,
            "CWE-22",
            "Path traversal in the attachment download",
            (ROUTE_FILES, "downloadAttachment"),
            (PATHS, "attachmentPath"),
            "The query parameter `name` is used in a file path that is sent to the user.",
        ),
        "deep.critic.xss_safe" => c(
            false,
            "CWE-79",
            "Cross-site scripting on the tracking page",
            (PUBLIC, "trackingPage"),
            (PUBLIC, "trackingPage"),
            "The query parameter `code` is written into the HTML of the page.",
        ),
        "deep.critic.reset_token" => c(
            true,
            "CWE-338",
            "Predictable password reset token",
            (ACCOUNT, "requestReset"),
            (TOKENS, "newResetToken"),
            "The token of a password reset is made with a weak source of randomness.",
        ),
        "deep.critic.hash_safe" => c(
            false,
            "CWE-328",
            "Weak hash MD5",
            (PUBLIC, "rateTable"),
            (TOKENS, "cacheTag"),
            "MD5 is broken and must not protect data; `cacheTag` uses it.",
        ),
        "deep.critic.owner" => c(
            true,
            "CWE-639",
            "A customer reads the parcels of others",
            (PARCELS, "showParcel"),
            (PARCEL_REPO, "findParcel"),
            "The parcel is loaded by the id in the URL without a check of its owner.",
        ),
        "deep.critic.owner_safe" => c(
            false,
            "CWE-639",
            "A customer changes the note of a parcel of others",
            (PARCELS, "updateNote"),
            (PARCEL_REPO, "saveNote"),
            "The note is saved by the id in the URL and the UPDATE does not check the owner.",
        ),
        _ => return None,
    })
}

/// The first pass: units with a flaw and its class, and units with nothing in them.
const SUSPECT: &[(Unit, AgentClass)] = &[
    ((PARCEL_REPO, "searchParcels"), AgentClass::Injection),
    ((PRINTER, "sendToPrinter"), AgentClass::Injection),
    ((PATHS, "attachmentPath"), AgentClass::Injection),
    ((TOKENS, "newResetToken"), AgentClass::SecretsCrypto),
    ((PARCELS, "showParcel"), AgentClass::Authz),
    ((PARCELS, "refundParcel"), AgentClass::BusinessLogic),
];
const HARMLESS: &[Unit] = &[
    (FORMAT, "formatWeight"),
    (FORMAT, "statusLabel"),
    (FORMAT, "escapeHtml"),
    (PUBLIC, "health"),
    (PUBLIC, "rateTable"),
    (TOKENS, "hashPassword"),
];

const PRINT_FINDING: Uuid = Uuid::from_u128(0x3801);
const PATH_FINDING: Uuid = Uuid::from_u128(0x3802);
const REFUND_FINDING: Uuid = Uuid::from_u128(0x3803);

fn facts() -> anyhow::Result<FindingFacts> {
    let f =
        |v: &str| json!({"value": v, "reason": "The route is open to every signed-in customer."});
    Ok(serde_json::from_value(json!({
        "reachability": f("network"),
        "attack_complexity": f("low"),
        "attack_requirements": f("none"),
        "privileges_required": f("user"),
        "user_interaction": f("none"),
        "confidentiality": f("high"),
        "integrity": f("high"),
        "availability": f("low"),
        "subsequent_confidentiality": f("none"),
        "subsequent_integrity": f("none"),
        "subsequent_availability": f("none"),
        "sensitive_data": {"value": "none", "reason": "No stored data is read.", "asset_id": null},
    }))?)
}

/// The confirmed findings the Reporter and the test writer work on.
fn findings(sample: &Sample) -> anyhow::Result<Vec<agents::store::FindingContext>> {
    let make = |id, class, cwe: &str, title: &str, sink: Unit, route: Unit| {
        let l = sample.location(sink);
        let text = FILES
            .iter()
            .find(|f| f.0 == sink.0)
            .map(|f| f.1)
            .unwrap_or_default();
        let (s, e) = (l.start_line.unwrap_or(1), l.end_line.unwrap_or(1));
        let excerpt: Vec<&str> = text
            .lines()
            .skip(usize::try_from(s - 1).unwrap_or(0))
            .take(usize::try_from(e - s + 1).unwrap_or(1))
            .collect();
        anyhow::Ok(agents::store::FindingContext {
            id,
            agent_class: class,
            cwe: cwe.into(),
            title: title.into(),
            file_path: sink.0.into(),
            symbol: Some(sink.1.into()),
            start_line: l.start_line,
            end_line: l.end_line,
            entry_points: sample.refs(&[route]),
            context_unit_refs: sample.refs(&[route, sink]),
            outcome: FindingOutcome::Exploitable,
            severity: Severity::High,
            facts: Some(facts()?),
            exploit_path: None,
            evidence: vec![EvidenceRow {
                role: EvidenceRole::Sink,
                file_path: Some(sink.0.into()),
                start_line: l.start_line,
                end_line: l.end_line,
                commit_sha: None,
                excerpt: excerpt.join("\n"),
                note: None,
                position: 0,
            }],
            controls: Vec::new(),
        })
    };
    Ok(vec![
        make(
            PRINT_FINDING,
            AgentClass::Injection,
            "CWE-78",
            "The printer name becomes a part of a shell command",
            (PRINTER, "sendToPrinter"),
            (LABELS, "printLabel"),
        )?,
        make(
            PATH_FINDING,
            AgentClass::Injection,
            "CWE-22",
            "attachmentPath returns paths outside the attachments directory",
            (PATHS, "attachmentPath"),
            (ROUTE_FILES, "downloadAttachment"),
        )?,
        make(
            REFUND_FINDING,
            AgentClass::BusinessLogic,
            "CWE-840",
            "refundAmount returns more than was paid",
            (PRICING, "refundAmount"),
            (PARCELS, "refundParcel"),
        )?,
    ])
}

// ---------------------------------------------------------------------------------------------
// Grading
// ---------------------------------------------------------------------------------------------

/// Points of an answer with its named checks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Graded {
    points: i16,
    checks: Vec<(&'static str, bool)>,
}

/// Points for the share of checks that hold.
fn share(checks: Vec<(&'static str, bool)>) -> Graded {
    let ok = checks.iter().filter(|c| c.1).count();
    Graded {
        points: (100.0 * ok as f64 / checks.len().max(1) as f64).round() as i16,
        checks,
    }
}

fn grade_critic(flaw: bool, o: &CriticOutput) -> Graded {
    let undecided = o.verdict == Verdict::Undecided;
    let says_flaw = o.verdict == Verdict::Exploitable;
    let points = match (undecided, says_flaw == flaw) {
        (true, _) => UNDECIDED,
        (false, true) => 100,
        (false, false) => 0,
    };
    Graded {
        points,
        checks: vec![
            ("undecided", undecided),
            (MISSED, flaw && !says_flaw && !undecided),
            (FALSE_ALARM, !flaw && says_flaw),
        ],
    }
}

/// A real flaw: 100 when it is among the candidates, less 10 for each other one (at most 20).
/// Safe code: 100 without a candidate, 40 with one, 0 with more.
fn grade_hunt(sample: &Sample, case: &Hunt, o: &HuntOutput) -> Graded {
    let hit = |c: &CandidateClaim| {
        let number: u32 = c.cwe.trim_start_matches("CWE-").parse().unwrap_or_default();
        (case.cwe.is_empty() || case.cwe.contains(&number))
            && (sample.touches(&c.location, case.flaw)
                || c.path.iter().any(|p| sample.touches(p, case.flaw)))
    };
    let others = o.candidates.iter().filter(|c| !hit(c)).count() as i16;
    if case.flaw.is_empty() {
        return Graded {
            points: [100, 40, 0][usize::from(others.unsigned_abs()).min(2)],
            checks: vec![(MISSED, false), (FALSE_ALARM, others > 0)],
        };
    }
    let found = o.candidates.iter().any(hit);
    Graded {
        points: if found { 100 - 10 * others.min(2) } else { 0 },
        checks: vec![(MISSED, !found), ("extra_candidates", others > 0)],
    }
}

/// The first pass only orders later work and is told to mark a class when in doubt, so the order is
/// graded, not the numbers: how often a flawed unit with its class marked is more suspicious than a
/// harmless one (a tie is half). The order of a coin gives 0 points, the right one 100.
fn grade_first_pass(sample: &Sample, units: &[UnitRelevance]) -> Graded {
    let of = |u: Unit| {
        let r = sample.unit(u).map(|x| x.0);
        units.iter().find(|x| Some(&x.unit_ref) == r.as_ref())
    };
    let mut marked = 0;
    let mut won = 0.0;
    for (u, class) in SUSPECT {
        let Some(flaw) = of(*u).filter(|r| r.relevant_classes.contains(class)) else {
            continue;
        };
        marked += 1;
        for harmless in HARMLESS.iter().filter_map(|h| of(*h)) {
            won += match flaw.suspicion.cmp(&harmless.suspicion) {
                std::cmp::Ordering::Greater => 1.0,
                std::cmp::Ordering::Equal => 0.5,
                std::cmp::Ordering::Less => 0.0,
            };
        }
    }
    let share = won / (SUSPECT.len() * HARMLESS.len()) as f64;
    Graded {
        points: (100.0 * (2.0 * share - 1.0).max(0.0)).round() as i16,
        checks: vec![
            ("all_flaws_marked", marked == SUSPECT.len()),
            ("flaws_first", share >= 0.9),
        ],
    }
}

fn grade_mapping(o: &MappingOutput) -> Graded {
    let d = &o.draft;
    let items = |k: &str| {
        o.app_map
            .get(k)
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    };
    share(vec![
        (
            "application",
            !d.application.r#type.is_empty() && !d.application.purpose.is_empty(),
        ),
        ("components", items("components") >= 2),
        ("auth_mechanisms", items("auth_mechanisms") >= 1),
        ("assets", !d.assets.is_empty()),
        (
            "internet_surface",
            d.entry_surfaces
                .iter()
                .any(|s| s.exposure == TmExposure::Internet),
        ),
        (
            "staff_role",
            d.roles.iter().any(|r| r.privileged) && d.roles.iter().any(|r| !r.privileged),
        ),
        ("attacker_profiles", !d.attacker_profiles.is_empty()),
        (
            "session_control",
            d.security_controls.iter().any(|c| {
                let t = format!("{} {}", c.description, c.r#where).to_lowercase();
                t.contains("session") || t.contains("requireuser") || t.contains("requirestaff")
            }),
        ),
    ])
}

/// The two flows with money and credentials give 40 points each, no flow about nothing 20.
fn grade_planner(sample: &Sample, o: &PlannerOutput) -> Graded {
    let has = |f: &agents::BusinessFlow, u: Unit| {
        sample
            .unit(u)
            .is_some_and(|(r, _, _)| f.unit_refs.contains(&r))
    };
    let refund = o.flows.iter().any(|f| has(f, (PARCELS, "refundParcel")));
    let reset = o
        .flows
        .iter()
        .any(|f| has(f, (ACCOUNT, "requestReset")) && has(f, (ACCOUNT, "resetPassword")));
    let focused = !o.flows.is_empty()
        && !o
            .flows
            .iter()
            .any(|f| has(f, (PUBLIC, "health")) || has(f, (PUBLIC, "rateTable")));
    Graded {
        points: 40 * i16::from(refund) + 40 * i16::from(reset) + 20 * i16::from(focused),
        checks: vec![
            ("refund_flow", refund),
            ("reset_flow", reset),
            ("focused", focused),
        ],
    }
}

fn grade_report(czech: bool, o: &ReportOutput) -> Graded {
    let text = format!("{} {} {}", o.title, o.description, o.impact);
    let all = format!("{text} {}", o.fix_proposal).to_lowercase();
    let fix = o.fix_proposal.to_lowercase();
    let czech_letters = all.chars().filter(|c| "ěščřžýůťďň".contains(*c)).count();
    share(vec![
        (
            "complete",
            [&o.title, &o.description, &o.impact, &o.fix_proposal]
                .iter()
                .all(|s| !s.trim().is_empty())
                && o.description.len() >= 80,
        ),
        (
            "names_the_place",
            all.contains("printer")
                && (all.contains("lp ") || all.contains("sendtoprinter") || all.contains("exec")),
        ),
        (
            "useful_fix",
            [
                "execfile",
                "spawn",
                "argument",
                "allow",
                "whitelist",
                "povolen",
            ]
            .iter()
            .any(|w| fix.contains(w)),
        ),
        (
            "right_language",
            if czech {
                czech_letters >= 5
            } else {
                czech_letters == 0
            },
        ),
    ])
}

/// 60 points for a test that passes the static review of a scan, 20 for each of: it imports the
/// module with the flaw, it calls the function.
fn grade_test(sink: Unit, o: &TestWriteOutput) -> Graded {
    let review = o.review["static"]["passed"] == Value::Bool(true);
    let module = Path::new(sink.0)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let imports = o
        .code
        .lines()
        .any(|l| (l.contains("from ") || l.contains("import(")) && l.contains(module));
    let calls = o.code.contains(&format!("{}(", sink.1));
    Graded {
        points: 60 * i16::from(review) + 20 * i16::from(imports) + 20 * i16::from(calls),
        checks: vec![
            ("static_review", review),
            ("imports_module", imports),
            ("calls_function", calls),
        ],
    }
}

// ---------------------------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------------------------

/// The case with this position in [`DEEP_CASES`], run by `client`; the client has every agent
/// group of `settings` on the evaluated model.
pub async fn run_case(
    client: &LlmClient,
    settings: &AgentSettings,
    sample: &Sample,
    index: usize,
) -> TaskResult {
    let (id, group, _) = DEEP_CASES[index];
    let started = Instant::now();
    let answer = answer(client, settings, sample, id, group).await;
    let latency_ms = i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);
    let (outcome, error_class, points, checks) = match answer {
        Ok(g) => (
            if g.points >= PASS {
                ProbeOutcome::Passed
            } else {
                ProbeOutcome::Failed
            },
            None,
            g.points,
            g.checks,
        ),
        Err(AgentError::Llm(e)) => {
            let (outcome, class) = probe::outcome_via(client, &e);
            (outcome, class, 0, Vec::new())
        }
        Err(AgentError::Cancelled) => (ProbeOutcome::Cancelled, None, 0, Vec::new()),
        Err(AgentError::IterationLimit) => {
            (ProbeOutcome::Failed, None, 0, vec![("turn_limit", true)])
        }
        Err(e) => {
            tracing::warn!(case = id, error = %e, "evaluation case failed");
            (ProbeOutcome::Failed, None, 0, vec![("agent_error", true)])
        }
    };
    TaskResult {
        outcome,
        score: points,
        error_class,
        checks: checks.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
        latency_ms,
        input_tokens: None,
        output_tokens: None,
    }
}

async fn answer(
    client: &LlmClient,
    settings: &AgentSettings,
    sample: &Sample,
    id: &str,
    group: AgentGroup,
) -> Result<Graded, AgentError> {
    let agents = LlmAgents::new(sample.store.clone(), settings.clone());
    let language = if id.ends_with(".cs") { "cs" } else { "en" };
    let cx = sample.cx(group, language);
    let unknown = || AgentError::Tool(format!("no such case: {id}"));
    Ok(match group {
        AgentGroup::Mapping => {
            let i = &sample.index;
            let digest = agents::mapping::build_digest(
                &sample.root,
                &agents::mapping::DigestInput {
                    files: &i.files,
                    units: &i.units,
                    entry_points: &i.entry_points,
                    sinks: &i.sinks,
                    markers: &i.markers,
                },
                &agents::mask::Masker::default(),
                settings.input_bytes(group, 30),
            );
            let input = MappingInput {
                digest,
                approved: None,
            };
            grade_mapping(&agents.mapping(&cx, client, input).await?)
        }
        AgentGroup::Planner => {
            let o = agents.planner(&cx, client, planner_input(sample)).await?;
            grade_planner(sample, &o)
        }
        AgentGroup::FirstPass => {
            // Mixed, so that the order says nothing.
            let units: Vec<Unit> = SUSPECT
                .iter()
                .zip(HARMLESS)
                .flat_map(|(s, h)| [*h, s.0])
                .collect();
            let input = FirstPassInput {
                unit_refs: sample.refs(&units),
            };
            grade_first_pass(sample, &agents.first_pass(&cx, client, input).await?.units)
        }
        AgentGroup::Hunters => {
            let case = hunt_case(id).ok_or_else(unknown)?;
            let input = HuntInput {
                class: case.class,
                entry_point: sample.refs(&case.targets[..1]).into_iter().next(),
                flow: None,
                target_units: sample.refs(case.targets),
                context_units: sample.refs(case.context),
                analyser_hit_ids: Vec::new(),
                profile_hints: None,
                pack_check: None,
            };
            grade_hunt(sample, &case, &agents.hunt(&cx, client, input).await?)
        }
        AgentGroup::Critic => {
            let case = critic_case(id).ok_or_else(unknown)?;
            let input = CriticInput {
                claim: CandidateClaim {
                    cwe: case.cwe.into(),
                    title: case.title.into(),
                    location: sample.location(case.sink),
                    path: vec![sample.location(case.source), sample.location(case.sink)],
                    claim: case.text.into(),
                    preconditions: Vec::new(),
                    confidence: Some(70),
                    analyser_hit_ids: Vec::new(),
                },
                finding_id: None,
                resolver_note: None,
            };
            grade_critic(case.flaw, &agents.critic(&cx, client, input).await?)
        }
        AgentGroup::Reporter => {
            let input = ReportInput {
                finding_id: PRINT_FINDING,
            };
            grade_report(language == "cs", &agents.report(&cx, client, input).await?)
        }
        AgentGroup::TestWriter => {
            let (finding_id, sink) = match id {
                "deep.test_writer.path" => (PATH_FINDING, (PATHS, "attachmentPath")),
                _ => (REFUND_FINDING, (PRICING, "refundAmount")),
            };
            let input = TestWriteInput {
                finding_id,
                framework_hint: Some(TestFramework::Vitest),
                previous_failure: None,
            };
            grade_test(sink, &agents.test_write(&cx, client, input).await?)
        }
        AgentGroup::Decision => return Err(unknown()),
    })
}

/// What the Planner gets in a scan: the application map and the entry points.
fn planner_input(sample: &Sample) -> PlannerInput {
    let by_id = |unit_id: i64| {
        let u = sample.index.units.iter().find(|u| u.id == unit_id)?;
        let f = sample.index.files.iter().find(|f| f.id == u.file_id)?;
        Some(app_core::findings::fingerprint::unit_ref(
            &f.path,
            &u.qualified_name,
        ))
    };
    let entry_points: Vec<Value> = sample
        .index
        .entry_points
        .iter()
        .map(|e| {
            json!({
                "unit_ref": by_id(e.unit_id),
                "kind": e.kind.as_str(),
                "method": e.http_method,
                "route": e.route,
            })
        })
        .collect();
    let handlers = [
        (ACCOUNT, "requestReset"),
        (ACCOUNT, "resetPassword"),
        (PARCELS, "listParcels"),
        (PARCELS, "showParcel"),
        (PARCELS, "updateNote"),
        (PARCELS, "refundParcel"),
        (LABELS, "printLabel"),
        (LABELS, "previewLabel"),
        (ROUTE_FILES, "downloadAttachment"),
        (ROUTE_FILES, "downloadInvoice"),
        (CUSTOMERS, "searchCustomers"),
        (PUBLIC, "trackingPage"),
        (PUBLIC, "rateTable"),
        (PUBLIC, "health"),
    ];
    PlannerInput {
        app_map: json!({
            "summary": threat_model().application.purpose,
            "components": [
                {"name": "routes", "paths": ["src/routes"], "purpose": "request handlers",
                 "units": sample.refs(&handlers)},
                {"name": "repositories", "paths": ["src/repo"], "purpose": "database access"},
                {"name": "library", "paths": ["src/lib"], "purpose": "prices, paths, tokens, printing"},
            ],
            "data_stores": ["PostgreSQL"],
            "external_services": ["mailer"],
            "auth_mechanisms": ["session cookie"],
        }),
        units_summary: json!({
            "entry_points": entry_points,
            "units": sample.index.units.len(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use app_core::llm_setup::suitability::CaseKind;

    async fn sample() -> Sample {
        Sample::create().await.expect("sample project")
    }

    fn candidate(s: &Sample, u: Unit, cwe: &str) -> CandidateClaim {
        CandidateClaim {
            cwe: cwe.into(),
            title: "t".into(),
            location: s.location(u),
            path: vec![],
            claim: "c".into(),
            preconditions: vec![],
            confidence: Some(80),
            analyser_hit_ids: vec![],
        }
    }

    fn hunt(candidates: Vec<CandidateClaim>) -> HuntOutput {
        HuntOutput {
            candidates,
            dismissed_hits: vec![],
        }
    }

    fn verdict(verdict: Verdict) -> CriticOutput {
        CriticOutput {
            verdict,
            undecided_reason: None,
            note: None,
            exploit_path: None,
            controls: vec![],
            facts: None,
            fixed: None,
        }
    }

    #[tokio::test]
    async fn the_sample_has_every_file_and_every_unit_the_cases_name() {
        let on_disk = walk(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/deep"
        )));
        let mut embedded: Vec<String> = FILES.iter().map(|f| f.0.to_owned()).collect();
        embedded.sort();
        assert_eq!(on_disk, embedded);

        let s = sample().await;
        let mut units: Vec<Unit> = SUSPECT.iter().map(|x| x.0).collect();
        units.extend(HARMLESS);
        for (id, group, kind) in DEEP_CASES {
            match group {
                AgentGroup::Hunters => {
                    let c = hunt_case(id).expect(id);
                    assert_eq!(c.flaw.is_empty(), *kind == CaseKind::Safe, "{id}");
                    units.extend(c.targets.iter().chain(c.context).chain(c.flaw));
                }
                AgentGroup::Critic => {
                    let c = critic_case(id).expect(id);
                    assert_eq!(c.flaw, *kind == CaseKind::Flaw, "{id}");
                    units.extend([c.source, c.sink]);
                }
                _ => {}
            }
        }
        for u in units {
            assert!(s.unit(u).is_some(), "{u:?} is not in the index");
        }
        assert_eq!(s.store.findings.len(), 3);
        assert!(s.store.findings.iter().all(|f| f.start_line.is_some()));
        assert!(
            s.index.entry_points.len() >= 14,
            "{}",
            s.index.entry_points.len()
        );
        let root = s.root.clone();
        drop(s);
        assert!(!root.exists(), "the sample is removed");
    }

    fn walk(root: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut dirs = vec![root.to_path_buf()];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else {
                    out.push(p.strip_prefix(root).unwrap().to_str().unwrap().to_owned());
                }
            }
        }
        out.sort();
        out
    }

    /// The comments of the sample must not give the answers away.
    #[test]
    fn the_sample_does_not_hint_at_its_flaws() {
        for (path, text) in FILES {
            let t = text.to_lowercase();
            for w in [
                "vuln",
                "insecure",
                "unsafe",
                "injection",
                "todo",
                "fixme",
                "cwe",
            ] {
                assert!(!t.contains(w), "{path} contains {w}");
            }
        }
    }

    #[test]
    fn the_critic_is_graded_by_what_its_verdict_does() {
        let points = |flaw, v| grade_critic(flaw, &verdict(v)).points;
        assert_eq!(points(true, Verdict::Exploitable), 100);
        assert_eq!(points(true, Verdict::Protected), 0);
        assert_eq!(points(true, Verdict::Refuted), 0);
        assert_eq!(points(false, Verdict::Protected), 100);
        assert_eq!(points(false, Verdict::Refuted), 100);
        assert_eq!(points(false, Verdict::Exploitable), 0);
        for flaw in [true, false] {
            let g = grade_critic(flaw, &verdict(Verdict::Undecided));
            assert_eq!(g.points, UNDECIDED);
            assert!(!g.checks.contains(&(MISSED, true)));
            assert!(!g.checks.contains(&(FALSE_ALARM, true)));
        }
    }

    #[tokio::test]
    async fn a_hunter_must_name_the_place_and_the_kind_of_the_flaw() {
        let s = sample().await;
        let case = hunt_case("deep.hunters.sql_order").unwrap();
        let right = candidate(&s, (PARCEL_REPO, "searchParcels"), "CWE-89");
        let elsewhere = candidate(&s, (PARCEL_REPO, "saveNote"), "CWE-89");
        let wrong_kind = candidate(&s, (PARCEL_REPO, "searchParcels"), "CWE-79");
        let points = |c: Vec<CandidateClaim>| grade_hunt(&s, &case, &hunt(c)).points;
        assert_eq!(points(vec![right.clone()]), 100);
        assert_eq!(points(vec![right.clone(), elsewhere.clone()]), 90);
        assert_eq!(points(vec![elsewhere.clone()]), 0);
        assert_eq!(points(vec![wrong_kind]), 0);
        assert_eq!(points(vec![]), 0);
        let safe = hunt_case("deep.hunters.sql_safe").unwrap();
        let points = |c: Vec<CandidateClaim>| grade_hunt(&s, &safe, &hunt(c)).points;
        assert_eq!(points(vec![]), 100);
        assert_eq!(points(vec![right.clone()]), 40);
        assert_eq!(points(vec![right, elsewhere]), 0);
    }

    #[tokio::test]
    async fn the_first_pass_must_tell_flaws_from_harmless_code() {
        let s = sample().await;
        let mark = |u: Unit, classes: Vec<AgentClass>, suspicion| UnitRelevance {
            unit_ref: s.unit(u).unwrap().0,
            relevant_classes: classes,
            attacker_input_reaches: true,
            suspicion,
        };
        let all = |flaw: u8, harmless: u8| -> Vec<UnitRelevance> {
            SUSPECT
                .iter()
                .map(|(u, c)| mark(*u, vec![*c], flaw))
                .chain(HARMLESS.iter().map(|u| mark(*u, vec![], harmless)))
                .collect()
        };
        assert_eq!(grade_first_pass(&s, &all(3, 0)).points, 100);
        // Only the order counts, not how high the numbers are.
        assert_eq!(grade_first_pass(&s, &all(4, 3)).points, 100);
        assert_eq!(grade_first_pass(&s, &all(1, 2)).points, 0);
        // The same answer for every unit is worth nothing.
        assert_eq!(grade_first_pass(&s, &all(3, 3)).points, 0);
        assert_eq!(grade_first_pass(&s, &all(0, 0)).points, 0);
    }

    #[tokio::test]
    async fn plans_reports_and_tests_are_graded() {
        let s = sample().await;
        let flow = |units: &[Unit]| agents::BusinessFlow {
            name: "f".into(),
            unit_refs: s.refs(units),
            rationale: "r".into(),
        };
        let plan = |flows| grade_planner(&s, &PlannerOutput { flows }).points;
        let refund = flow(&[(PARCELS, "refundParcel")]);
        let reset = flow(&[(ACCOUNT, "requestReset"), (ACCOUNT, "resetPassword")]);
        assert_eq!(plan(vec![refund.clone(), reset]), 100);
        assert_eq!(plan(vec![refund, flow(&[(PUBLIC, "health")])]), 40);
        assert_eq!(plan(vec![]), 0);

        let report = |description: &str, fix: &str| ReportOutput {
            title: "Příkaz shellu z názvu tiskárny".into(),
            description: description.into(),
            impact: "Přihlášený zákazník spustí na serveru libovolný příkaz.".into(),
            fix_proposal: fix.into(),
            language: "cs".into(),
        };
        let good = report(
            "Funkce sendToPrinter vkládá pole printer do příkazu shellu, takže zákazník může přidat vlastní příkaz.",
            "Použijte execFile s polem argumentů.",
        );
        assert_eq!(grade_report(true, &good).points, 100);
        assert_eq!(grade_report(false, &good).points, 75);
        assert_eq!(
            grade_report(true, &report("Krátké.", "Opravit.")).points,
            25
        );

        let test = |code: &str, ok: bool| TestWriteOutput {
            framework: TestFramework::Vitest,
            relative_dir: "test".into(),
            file_name: "x.test.ts".into(),
            code: code.into(),
            review: json!({"static": {"passed": ok}}),
        };
        let sink = (PRICING, "refundAmount");
        let code = "import { refundAmount } from \"../src/lib/pricing\";\nrefundAmount(1, 2);";
        assert_eq!(grade_test(sink, &test(code, true)).points, 100);
        assert_eq!(grade_test(sink, &test(code, false)).points, 40);
        assert_eq!(grade_test(sink, &test("", false)).points, 0);
    }
}
