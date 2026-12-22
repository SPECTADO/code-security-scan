//! A pack question in the hunt prompt (`docs/design/stage2.md` § 36.2, § 36.9.2): the question
//! and its evidence lists open the task, the code stays fenced as data, the question carries the
//! data sentence, and a candidate whose CWE is not one of the check's is dropped.

mod common;

use agents::{Agents, HuntInput, PackCheckQuestion};
use api_types::llm::AgentGroup;
use api_types::scans::AgentClass;
use common::*;
use serde_json::json;
use tokio_util::sync::CancellationToken;

fn question() -> PackCheckQuestion {
    PackCheckQuestion {
        check_id: "express.send-file-path".into(),
        title: "A request value chooses the file to send".into(),
        cwe: vec!["CWE-22".into()],
        question: format!(
            "Can a value from the HTTP request choose which file is sent? {}",
            app_core::packs::DATA_SENTENCE
        ),
        finding: vec!["The path is built from req.params.".into()],
        not_finding: vec!["A fixed map of allowed files.".into()],
    }
}

fn input(q: Option<PackCheckQuestion>) -> HuntInput {
    HuntInput {
        class: AgentClass::Injection,
        entry_point: None,
        flow: None,
        target_units: vec!["src/routes/user.ts#user.getUser".into()],
        context_units: vec![],
        analyser_hit_ids: vec![],
        profile_hints: None,
        pack_check: q,
    }
}

#[tokio::test]
async fn a_pack_question_opens_the_task_and_keeps_only_its_cwe() {
    let fx = Fixture::new();
    let answer = json!({
        "candidates": [
            {
                "cwe": "CWE-89", "title": "SQL injection", "file": "src/routes/user.ts",
                "symbol": "getUser", "start_line": 5, "end_line": 5, "path": [],
                "claim": "not what the check asks", "preconditions": [], "confidence": 70,
                "analyser_hit_ids": []
            },
            {
                "cwe": "CWE-22", "title": "Path from the request", "file": "src/routes/user.ts",
                "symbol": "getUser", "start_line": 5, "end_line": 5, "path": [],
                "claim": "req value reaches the file call", "preconditions": [], "confidence": 60,
                "analyser_hit_ids": []
            }
        ],
        "dismissed_hits": []
    });
    let m = Scripted::new(vec![text(answer)]);
    let s = setup(
        &fx,
        vec![(AgentGroup::Hunters, vec![m.clone()], vec![])],
        10,
        CancellationToken::new(),
    );
    let out = s
        .agents
        .hunt(&fx.cx(), &s.client, input(Some(question())))
        .await
        .unwrap();
    assert_eq!(out.candidates.len(), 1, "{:?}", out.candidates);
    assert_eq!(out.candidates[0].cwe, "CWE-22");

    let reqs = m.requests();
    assert_eq!(reqs.len(), 1);
    let prompt = all_text(&reqs[0]);
    // The question, its lists and the CWE restriction are in the task, before the code.
    let q = prompt
        .find("Check question of check `express.send-file-path`")
        .expect("question block");
    let units = prompt.find("Target units").expect("units");
    assert!(q < units);
    assert!(prompt.contains(app_core::packs::DATA_SENTENCE));
    assert!(prompt.contains("each with one of these CWE ids: CWE-22"));
    assert!(prompt.contains("- The path is built from req.params."));
    assert!(prompt.contains("- A fixed map of allowed files."));
    // The template says how to treat a check question, for every hunt.
    assert!(prompt.contains("check question of the scanner's own check pack"));
    // The code is fenced as data.
    assert!(prompt[units..].contains("<untrusted"));
}

#[tokio::test]
async fn a_hunt_without_a_question_has_no_block_and_old_inputs_parse() {
    let v = serde_json::to_value(input(None)).unwrap();
    assert!(v.get("pack_check").is_none());
    let parsed: HuntInput = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(parsed.pack_check, None);
    let mut with = v;
    with["pack_check"] = serde_json::to_value(question()).unwrap();
    let parsed: HuntInput = serde_json::from_value(with).unwrap();
    assert_eq!(parsed.pack_check, Some(question()));
}
