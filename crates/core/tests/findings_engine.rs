//! Findings engine repositories (WP7; `docs/design/stage2.md` § 11-16) against a real database:
//! findings and their events, the lifecycle as stored, verdict application with override expiry
//! and control loss, isolated test results, the verdict cache and threat model versions (incl.
//! the worker's D2 limits, run as `SET ROLE scanner_worker`).
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster (superuser), with the
//! service roles, and drops it afterwards. Without `TEST_DATABASE_URL` every test prints
//! `SKIPPED` (fails with `REQUIRE_TEST_DATABASE=1` or `CI=true`).

use api_types::findings::*;
use api_types::{GlobalRole, Locale};
use app_core::domain::{
    AgentClass, CandidateStatus, ChangeRequestStatus, ThreatModelOrigin, ThreatModelStatus,
};
use app_core::findings::{cvss, overrides, severity, verdict};
use app_core::repo::findings::{self as repo, FindingFilter, NewFinding, VerdictUpdate};
use app_core::repo::threat_models as tm;
use app_core::repo::users::{self, NewUser};
use app_core::repo::verdict_cache::{self, CachedVerdict, VerdictKey};
use app_core::{AppError, AppResult};
use serde_json::{Value, json};
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

const ROLES: [&str; 3] = ["scanner_owner", "scanner_app", "scanner_worker"];

struct TempDb {
    admin_url: String,
    name: String,
    pool: PgPool,
}

impl TempDb {
    async fn create() -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        for role in ROLES {
            let sql = format!(
                "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') \
                 THEN CREATE ROLE {role} NOLOGIN; END IF; END $$"
            );
            let _ = admin.execute(sqlx::AssertSqlSafe(sql)).await;
        }
        let name = format!("wp7_{}", Uuid::new_v4().simple());
        admin
            .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .expect("create database");
        let mut url = url::Url::parse(&admin_url).expect("url");
        url.set_path(&format!("/{name}"));
        let pool = PgPool::connect(url.as_str())
            .await
            .expect("connect temp db");
        app_core::db::migrate(&pool).await.expect("migrate");
        Some(Self {
            admin_url,
            name,
            pool,
        })
    }

    async fn drop_db(self) {
        self.pool.close().await;
        let mut admin = PgConnection::connect(&self.admin_url)
            .await
            .expect("connect");
        admin
            .execute(sqlx::AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                self.name
            )))
            .await
            .expect("drop database");
    }

    async fn conn(&self) -> PgConnection {
        self.pool.acquire().await.unwrap().detach()
    }

    /// A connection acting as `role` (detached, so the role never leaks into the pool).
    async fn as_role(&self, role: &str) -> PgConnection {
        let mut c = self.conn().await;
        c.execute(sqlx::AssertSqlSafe(format!("SET ROLE {role}")))
            .await
            .unwrap();
        c
    }
}

struct Seed {
    project: Uuid,
    scan: Uuid,
    scan2: Uuid,
    resolver: Uuid,
    admin: Uuid,
}

async fn seed(db: &TempDb) -> Seed {
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) VALUES ('p', 'P', 'https://github.com/acme/p') RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let mut scans = Vec::new();
    for _ in 0..2 {
        // The second scan may only start after the first ended (one active scan per project).
        sqlx::query("UPDATE scans SET status = 'completed' WHERE project_id = $1")
            .bind(project)
            .execute(&db.pool)
            .await
            .unwrap();
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros) VALUES ($1, 'manual', 'main', 1) RETURNING id",
        )
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        scans.push(id);
    }
    let mut c = db.conn().await;
    let user = |name: &str, role| NewUser {
        username: name.into(),
        display_name: name.into(),
        email: None,
        role,
        locale: Locale::En,
        is_bootstrap_admin: false,
        password_change_required: false,
    };
    let resolver = users::insert(&mut c, &user("resolver", GlobalRole::User))
        .await
        .unwrap()
        .id;
    let admin = users::insert(&mut c, &user("admin", GlobalRole::Admin))
        .await
        .unwrap()
        .id;
    Seed {
        project,
        scan: scans[0],
        scan2: scans[1],
        resolver,
        admin,
    }
}

fn fact_impact(v: ImpactLevel) -> FactImpact {
    FactImpact {
        value: v,
        reason: "r".into(),
    }
}

/// Facts with the given confidentiality/integrity and privileges; `reason` varies the wording.
fn facts(c: ImpactLevel, pr: PrivilegesRequired, reason: &str) -> FindingFacts {
    FindingFacts {
        reachability: FactReachability {
            value: Reachability::Network,
            reason: reason.into(),
        },
        attack_complexity: FactAttackComplexity {
            value: AttackComplexity::Low,
            reason: reason.into(),
        },
        attack_requirements: FactAttackRequirements {
            value: AttackRequirements::None,
            reason: reason.into(),
        },
        privileges_required: FactPrivilegesRequired {
            value: pr,
            reason: reason.into(),
        },
        user_interaction: FactUserInteraction {
            value: UserInteraction::None,
            reason: reason.into(),
        },
        confidentiality: fact_impact(c),
        integrity: fact_impact(c),
        availability: fact_impact(ImpactLevel::None),
        subsequent_confidentiality: fact_impact(ImpactLevel::None),
        subsequent_integrity: fact_impact(ImpactLevel::None),
        subsequent_availability: fact_impact(ImpactLevel::None),
        sensitive_data: FactSensitiveData {
            value: SensitiveData::None,
            reason: reason.into(),
            asset_id: None,
        },
    }
}

fn h64(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

/// A verdict update built the way the worker builds it: effect -> severity rule -> CVSS.
fn update(
    scan: Uuid,
    effect: verdict::VerdictEffect,
    f: &FindingFacts,
    ctx: &str,
) -> VerdictUpdate {
    let verdict::VerdictEffect::Set {
        outcome,
        needs_review_reason,
        level,
    } = effect
    else {
        panic!("not a Set effect");
    };
    let computed = severity::compute(f).unwrap();
    let (vector, score) = cvss::of_facts(f).unwrap();
    VerdictUpdate {
        outcome,
        needs_review_reason,
        needs_review_note: None,
        level,
        severity: severity::effective(computed, outcome, None).unwrap(),
        computed_severity: computed,
        severity_rule_version: severity::SEVERITY_RULE_VERSION,
        facts: serde_json::to_value(f).unwrap(),
        cvss_vector: Some(vector),
        cvss_score: Some(score),
        exploit_path: None,
        code_context_fingerprint: ctx.into(),
        context_unit_refs: vec![
            "src/b.ts#b".into(),
            "src/a.ts#a".into(),
            "src/a.ts#a".into(),
        ],
        scan_id: scan,
        severity_source: SeveritySource::Rule,
        severity_estimate: None,
    }
}

fn new_finding(project: Uuid, fp: char, v: VerdictUpdate) -> NewFinding {
    NewFinding {
        project_id: project,
        fingerprint: std::iter::repeat_n(fp, 32).collect(),
        agent_class: AgentClass::Injection,
        cwe: "CWE-89".into(),
        cwe_class: "sql_injection".into(),
        file_path: format!("src/{fp}.ts"),
        submodule_path: None,
        symbol: Some("users.find".into()),
        start_line: Some(10),
        end_line: Some(12),
        entry_points: vec!["http:GET /b".into(), "http:GET /a".into()],
        title: format!("SQL injection {fp}"),
        description: None,
        verdict: v,
    }
}

fn exploitable() -> verdict::VerdictEffect {
    verdict::effect(verdict::CriticResult::Exploitable, None).unwrap()
}

fn protected() -> verdict::VerdictEffect {
    verdict::effect(verdict::CriticResult::Protected, None).unwrap()
}

async fn kinds(pool: &PgPool, id: Uuid) -> Vec<FindingEventKind> {
    let mut v: Vec<_> = repo::history(pool, id, None, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.event.kind)
        .collect();
    v.reverse();
    v
}

fn conflict(r: AppResult<impl std::fmt::Debug>) {
    match r {
        Err(e @ AppError::Client { .. }) => {
            assert_eq!(e.code(), api_types::ErrorCode::Conflict, "{e:?}")
        }
        other => panic!("expected conflict, got {other:?}"),
    }
}

#[tokio::test]
async fn findings_are_numbered_listed_and_tracked() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    let mut w = db.as_role("scanner_worker").await;
    let high = facts(ImpactLevel::High, PrivilegesRequired::User, "x");
    let a = repo::insert(
        &mut w,
        &new_finding(
            s.project,
            'a',
            update(s.scan, exploitable(), &high, &h64('1')),
        ),
    )
    .await
    .unwrap();
    let low = facts(ImpactLevel::Low, PrivilegesRequired::None, "x");
    let b = repo::insert(
        &mut w,
        &new_finding(s.project, 'b', update(s.scan, protected(), &low, &h64('2'))),
    )
    .await
    .unwrap();
    assert_eq!((a.number, b.number), (1, 2));
    assert_eq!(a.severity, Severity::High);
    // Protected: computed high (low impact = medium, +1 for an easy unauthenticated network
    // attack), shown two levels lower (ADR 0038 D11).
    assert_eq!(b.computed_severity, Severity::High);
    assert_eq!(b.severity, Severity::Low);
    assert_eq!(a.context_unit_refs, ["src/a.ts#a", "src/b.ts#b"]);
    assert_eq!(a.entry_points, ["http:GET /a", "http:GET /b"]);
    assert_eq!(a.last_verified_scan_id, Some(s.scan));
    assert!(
        a.cvss_vector
            .as_deref()
            .unwrap()
            .starts_with("CVSS:4.0/AV:N")
    );
    assert_eq!(kinds(&db.pool, a.id).await, [FindingEventKind::Created]);
    // Same fingerprint twice: conflict.
    conflict(
        repo::insert(
            &mut w,
            &new_finding(
                s.project,
                'a',
                update(s.scan, exploitable(), &high, &h64('1')),
            ),
        )
        .await,
    );
    // A verdict severity that is not the effective one is a caller bug.
    let mut bad = update(s.scan, protected(), &low, &h64('3'));
    bad.severity = bad.computed_severity;
    assert!(
        repo::insert(&mut w, &new_finding(s.project, 'c', bad))
            .await
            .is_err()
    );

    let got = repo::get_by_number(&db.pool, s.project, 2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b);
    assert_eq!(repo::get(&db.pool, a.id).await.unwrap().unwrap(), a);
    let open = repo::open_findings(&db.pool, s.project).await.unwrap();
    assert_eq!(open.len(), 2);
    let (page, total) = repo::list(
        &db.pool,
        &FindingFilter {
            project_id: s.project,
            ..Default::default()
        },
        1,
        50,
    )
    .await
    .unwrap();
    assert_eq!(total, 2);
    assert_eq!(page[0].id, a.id, "most severe first");
    let filter = FindingFilter {
        project_id: s.project,
        outcomes: vec![FindingOutcome::Protected],
        ..Default::default()
    };
    let (page, total) = repo::list(&db.pool, &filter, 1, 50).await.unwrap();
    assert_eq!((total, page[0].id), (1, b.id));
    let text = FindingFilter {
        project_id: s.project,
        text: Some("#2".into()),
        ..Default::default()
    };
    assert_eq!(repo::list(&db.pool, &text, 1, 50).await.unwrap().1, 1);
    let prefix = FindingFilter {
        project_id: s.project,
        path_prefix: Some("src/a".into()),
        ..Default::default()
    };
    assert_eq!(
        repo::list(&db.pool, &prefix, 1, 50).await.unwrap().0[0].id,
        a.id
    );
    let (by_number, _) = repo::list_sorted(
        &db.pool,
        &FindingFilter {
            project_id: s.project,
            ..Default::default()
        },
        FindingSort::Newest,
        1,
        1,
    )
    .await
    .unwrap();
    assert_eq!(by_number[0].id, b.id);

    // Seen again from another entry point: merged, no identity change.
    let seen = repo::mark_seen(
        &mut w,
        a.id,
        s.scan2,
        &["http:POST /c".into(), "http:GET /a".into()],
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        seen.entry_points,
        ["http:GET /a", "http:GET /b", "http:POST /c"]
    );
    assert_eq!(
        (seen.last_seen_scan_id, seen.last_verified_scan_id),
        (s.scan2, Some(s.scan2))
    );

    // Move match: new fingerprint and path, event `moved`.
    let moved = repo::move_finding(
        &mut w,
        a.id,
        &repo::MovedTo {
            fingerprint: "d".repeat(32),
            file_path: "src/new.ts".into(),
            symbol: Some("repo.find".into()),
            start_line: Some(1),
            end_line: Some(2),
            submodule_path: None,
        },
        s.scan2,
    )
    .await
    .unwrap();
    assert_eq!((moved.number, moved.file_path.as_str()), (1, "src/new.ts"));
    assert_eq!(
        *kinds(&db.pool, a.id).await.last().unwrap(),
        FindingEventKind::Moved
    );
    assert!(
        repo::lock_by_fingerprint(&mut w, s.project, &"d".repeat(32))
            .await
            .unwrap()
            .is_some()
    );

    // Candidates.
    let cand = repo::NewCandidate {
        scan_id: s.scan,
        task_id: None,
        fingerprint: "e".repeat(32),
        agent_class: AgentClass::Injection,
        cwe: "CWE-89".into(),
        cwe_class: "sql_injection".into(),
        title: "maybe".into(),
        file_path: "src/e.ts".into(),
        symbol: None,
        start_line: Some(3),
        end_line: None,
        path: json!([]),
        claim: "claim".into(),
        hunter_confidence: Some(40),
        analyser_hit_ids: vec![],
    };
    let cid = repo::insert_candidate(&mut w, &cand).await.unwrap();
    assert_eq!(
        repo::list_candidates(&db.pool, s.scan, &[], 1, 50)
            .await
            .unwrap()
            .1,
        0
    );
    repo::set_candidate_status(&mut w, cid, CandidateStatus::Rejected, None)
        .await
        .unwrap();
    let (list, total) = repo::list_candidates(&db.pool, s.scan, &[], 1, 50)
        .await
        .unwrap();
    assert_eq!((total, list[0].candidate.clone()), (1, cand));
    // The status filter narrows the listed set; a status outside it matches nothing.
    let only = |st: CandidateStatus| {
        let pool = db.pool.clone();
        async move {
            repo::list_candidates(&pool, s.scan, &[st], 1, 50)
                .await
                .unwrap()
                .1
        }
    };
    assert_eq!(only(CandidateStatus::Rejected).await, 1);
    assert_eq!(only(CandidateStatus::UnverifiedBudget).await, 0);
    assert_eq!(only(CandidateStatus::Pending).await, 0);
    drop(w);
    db.drop_db().await;
}

#[tokio::test]
async fn lifecycle_is_enforced_by_the_repository() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    let mut c = db.conn().await;
    let f = facts(ImpactLevel::High, PrivilegesRequired::User, "x");
    let a = repo::insert(
        &mut c,
        &new_finding(s.project, 'a', update(s.scan, exploitable(), &f, &h64('1'))),
    )
    .await
    .unwrap();
    let mut app = db.as_role("scanner_app").await;
    // Users never close as fixed; the scanner never confirms.
    conflict(
        repo::set_state(
            &mut app,
            a.id,
            FindingState::Fixed,
            None,
            None,
            None,
            Some(s.resolver),
        )
        .await,
    );
    conflict(
        repo::set_state(
            &mut c,
            a.id,
            FindingState::Confirmed,
            None,
            None,
            None,
            None,
        )
        .await,
    );
    // False positive needs a reason.
    conflict(
        repo::set_state(
            &mut app,
            a.id,
            FindingState::FalsePositive,
            Some("  "),
            None,
            None,
            Some(s.resolver),
        )
        .await,
    );
    let fp = repo::set_state(
        &mut app,
        a.id,
        FindingState::FalsePositive,
        Some("test fixture"),
        None,
        None,
        Some(s.resolver),
    )
    .await
    .unwrap();
    assert_eq!(fp.false_positive_reason.as_deref(), Some("test fixture"));
    assert_eq!(fp.state_changed_by, Some(s.resolver));
    // FP finding whose code changed: flagged, state kept (§ 14.4).
    let changed = repo::mark_changed_since_decision(&mut c, a.id, s.scan2)
        .await
        .unwrap();
    assert!(changed.changed_since_decision && changed.state == FindingState::FalsePositive);
    // Reopen (reason required), then accept the risk with a review date.
    let reopened = repo::set_state(
        &mut app,
        a.id,
        FindingState::New,
        Some("came back"),
        None,
        None,
        Some(s.resolver),
    )
    .await
    .unwrap();
    assert!(reopened.false_positive_reason.is_none() && !reopened.changed_since_decision);
    let date = time::Date::from_calendar_date(2027, time::Month::January, 31).unwrap();
    assert!(
        repo::set_state(
            &mut app,
            a.id,
            FindingState::Confirmed,
            None,
            Some(date),
            None,
            Some(s.resolver)
        )
        .await
        .is_err()
    );
    let ar = repo::set_state(
        &mut app,
        a.id,
        FindingState::AcceptedRisk,
        Some("internal only"),
        Some(date),
        None,
        Some(s.admin),
    )
    .await
    .unwrap();
    assert_eq!(ar.review_date, Some(date));
    let due = FindingFilter {
        project_id: s.project,
        review_due: Some(true),
        ..Default::default()
    };
    assert_eq!(
        repo::list(&db.pool, &due, 1, 10).await.unwrap().1,
        0,
        "review date in the future"
    );
    repo::set_state(
        &mut app,
        a.id,
        FindingState::New,
        Some("revisit"),
        None,
        None,
        Some(s.admin),
    )
    .await
    .unwrap();
    // Scanner closes as fixed; found again it reopens as a regression.
    repo::set_state(&mut c, a.id, FindingState::Fixed, None, None, None, None)
        .await
        .unwrap();
    conflict(
        repo::set_state(
            &mut app,
            a.id,
            FindingState::New,
            Some("no"),
            None,
            None,
            Some(s.admin),
        )
        .await,
    );
    let reg = repo::set_state(
        &mut c,
        a.id,
        FindingState::New,
        None,
        None,
        Some(true),
        None,
    )
    .await
    .unwrap();
    assert!(reg.is_regression && reg.state == FindingState::New);
    use FindingEventKind::*;
    assert_eq!(
        kinds(&db.pool, a.id).await,
        [
            Created,
            StateChanged,
            Reopened,
            StateChanged,
            Reopened,
            StateChanged,
            Regression
        ]
    );
    let hist = repo::history(&db.pool, a.id, None, 100).await.unwrap();
    assert_eq!(hist[0].event.actor_kind, EventActorKind::System);
    assert_eq!(hist[1].event.actor_kind, EventActorKind::System);
    assert_eq!(hist[2].event.actor_user_id, Some(s.admin));
    // Keyset paging.
    let older = repo::history(&db.pool, a.id, Some(hist[1].id), 100)
        .await
        .unwrap();
    assert_eq!(older.len(), hist.len() - 2);
    // Comments and assignment.
    let comment = repo::add_comment(&mut app, a.id, s.resolver, "looks real")
        .await
        .unwrap();
    assert_eq!(repo::comments(&db.pool, a.id).await.unwrap(), [comment]);
    assert_eq!(*kinds(&db.pool, a.id).await.last().unwrap(), Comment);
    assert_eq!(
        repo::assign(&mut app, a.id, Some(s.resolver))
            .await
            .unwrap()
            .assignee_id,
        Some(s.resolver)
    );
    drop(app);
    drop(c);
    db.drop_db().await;
}

#[tokio::test]
async fn verdicts_overrides_and_controls() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    let mut w = db.as_role("scanner_worker").await;
    let mut app = db.as_role("scanner_app").await;
    let f = facts(ImpactLevel::High, PrivilegesRequired::User, "first wording");
    let a = repo::insert(
        &mut w,
        &new_finding(s.project, 'a', update(s.scan, exploitable(), &f, &h64('1'))),
    )
    .await
    .unwrap();
    assert_eq!(a.severity, Severity::High);

    // Resolver proposes medium; a second pending request conflicts; admin approves.
    let facts_hash = overrides::facts_hash(&a.facts).unwrap();
    let o = repo::propose_override(
        &mut app,
        a.id,
        Severity::Medium,
        "behind the VPN only",
        s.resolver,
        &a.code_context_fingerprint,
        &facts_hash,
    )
    .await
    .unwrap();
    conflict(
        repo::propose_override(
            &mut app,
            a.id,
            Severity::Low,
            "another reason here",
            s.resolver,
            &a.code_context_fingerprint,
            &facts_hash,
        )
        .await,
    );
    assert!(
        repo::propose_override(
            &mut app,
            a.id,
            Severity::Low,
            "short",
            s.resolver,
            &a.code_context_fingerprint,
            &facts_hash
        )
        .await
        .is_err()
    );
    conflict(repo::close_override(&mut app, o.id, OverrideStatus::Approved, None, None).await);
    let approved = repo::close_override(
        &mut app,
        o.id,
        OverrideStatus::Approved,
        Some(s.admin),
        Some("ok"),
    )
    .await
    .unwrap();
    assert_eq!(approved.status, OverrideStatus::Approved);
    let now = repo::get(&db.pool, a.id).await.unwrap().unwrap();
    assert_eq!(
        (now.severity, now.active_override_id),
        (Severity::Medium, Some(o.id))
    );

    // Re-run with the same fact values (other wording) on the same code: override kept.
    let reworded = facts(
        ImpactLevel::High,
        PrivilegesRequired::User,
        "second wording",
    );
    let r = repo::apply_verdict(
        &mut w,
        a.id,
        &update(s.scan2, exploitable(), &reworded, &h64('1')),
    )
    .await
    .unwrap();
    assert_eq!(
        (r.severity, r.active_override_id),
        (Severity::Medium, Some(o.id))
    );
    // Undecided alone keeps it too (no new answer), and the level stays critic.
    let undecided = verdict::effect(
        verdict::CriticResult::Undecided,
        Some(verdict::Existing {
            state: FindingState::New,
            outcome: FindingOutcome::Exploitable,
            code_changed: false,
        }),
    )
    .unwrap();
    let r = repo::apply_verdict(
        &mut w,
        a.id,
        &update(s.scan2, undecided, &reworded, &h64('1')),
    )
    .await
    .unwrap();
    assert_eq!(
        (r.outcome, r.level, r.severity),
        (
            FindingOutcome::NeedsReview,
            VerificationLevel::Critic,
            Severity::Medium
        )
    );
    // The resolver confirms it (level critic, so the schema allows it).
    let confirmed = repo::confirm_review(&mut app, a.id, s.resolver, Some("reproduced"))
        .await
        .unwrap();
    assert_eq!(
        (confirmed.state, confirmed.outcome),
        (FindingState::Confirmed, FindingOutcome::Exploitable)
    );
    conflict(repo::confirm_review(&mut app, a.id, s.resolver, None).await);
    // Protected now (basis was exploitable): the override expires; effective = computed - 2.
    let r = repo::apply_verdict(
        &mut w,
        a.id,
        &update(s.scan2, protected(), &reworded, &h64('1')),
    )
    .await
    .unwrap();
    assert_eq!(r.active_override_id, None);
    assert_eq!(r.severity, Severity::Low);
    assert_eq!(
        repo::get_override(&db.pool, o.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        OverrideStatus::Expired
    );
    // The control is removed from its application site: re-examined exploitable -> control_gone,
    // original computed severity restored.
    let back = repo::apply_verdict(
        &mut w,
        a.id,
        &update(s.scan2, exploitable(), &reworded, &h64('2')),
    )
    .await
    .unwrap();
    assert_eq!(
        (back.outcome, back.severity),
        (FindingOutcome::Exploitable, Severity::High)
    );
    let k = kinds(&db.pool, a.id).await;
    assert!(
        k.contains(&FindingEventKind::ControlGone)
            && k.contains(&FindingEventKind::OverrideExpired)
    );

    // A pending request expires when the code context changes before the decision.
    let fh = overrides::facts_hash(&back.facts).unwrap();
    let p = repo::propose_override(
        &mut app,
        a.id,
        Severity::Low,
        "dead code in production",
        s.resolver,
        &back.code_context_fingerprint,
        &fh,
    )
    .await
    .unwrap();
    repo::apply_verdict(
        &mut w,
        a.id,
        &update(s.scan2, exploitable(), &reworded, &h64('3')),
    )
    .await
    .unwrap();
    assert_eq!(
        repo::get_override(&db.pool, p.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        OverrideStatus::Expired
    );
    conflict(
        repo::close_override(
            &mut app,
            p.id,
            OverrideStatus::Approved,
            Some(s.admin),
            None,
        )
        .await,
    );

    // An approved override expires when the computed severity changes (fewer privileges ->
    // critical), and the worker may expire it itself (status-only grant).
    let cur = repo::get(&db.pool, a.id).await.unwrap().unwrap();
    let fh = overrides::facts_hash(&cur.facts).unwrap();
    let q = repo::propose_override(
        &mut app,
        a.id,
        Severity::Low,
        "mitigated by a WAF rule",
        s.resolver,
        &cur.code_context_fingerprint,
        &fh,
    )
    .await
    .unwrap();
    repo::close_override(
        &mut app,
        q.id,
        OverrideStatus::Approved,
        Some(s.admin),
        None,
    )
    .await
    .unwrap();
    let easier = facts(ImpactLevel::High, PrivilegesRequired::None, "x");
    let r = repo::apply_verdict(
        &mut w,
        a.id,
        &update(
            s.scan2,
            exploitable(),
            &easier,
            &cur.code_context_fingerprint,
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        (r.severity, r.active_override_id),
        (Severity::Critical, None)
    );
    // Explicit expiry by the worker of an approved, active override.
    let fh = overrides::facts_hash(&r.facts).unwrap();
    let z = repo::propose_override(
        &mut app,
        a.id,
        Severity::High,
        "only staff can reach it",
        s.resolver,
        &r.code_context_fingerprint,
        &fh,
    )
    .await
    .unwrap();
    repo::close_override(
        &mut app,
        z.id,
        OverrideStatus::Approved,
        Some(s.admin),
        None,
    )
    .await
    .unwrap();
    let expired = repo::close_override(&mut w, z.id, OverrideStatus::Expired, None, None)
        .await
        .unwrap();
    assert_eq!(expired.status, OverrideStatus::Expired);
    assert_eq!(
        repo::get(&db.pool, a.id).await.unwrap().unwrap().severity,
        Severity::Critical
    );
    assert_eq!(repo::overrides(&db.pool, a.id).await.unwrap().len(), 4);

    // A needs-review finding the Critic never verified (code_only): § 11.5 keeps the level on
    // confirm (migration 20261220000009 relaxed the CHECK; design § 29.1, item 20), and the
    // human-confirmed finding then moves through the lifecycle like any other.
    let undecided_new = verdict::effect(verdict::CriticResult::Undecided, None).unwrap();
    let u = repo::insert(
        &mut w,
        &new_finding(
            s.project,
            'f',
            update(s.scan2, undecided_new, &f, &h64('9')),
        ),
    )
    .await
    .unwrap();
    assert_eq!(u.level, VerificationLevel::CodeOnly);
    let confirmed = repo::confirm_review(&mut app, u.id, s.resolver, None)
        .await
        .unwrap();
    assert_eq!(confirmed.state, FindingState::Confirmed);
    assert_eq!(confirmed.outcome, FindingOutcome::Exploitable);
    assert_eq!(confirmed.level, VerificationLevel::CodeOnly);
    let fp = repo::set_state(
        &mut app,
        u.id,
        FindingState::FalsePositive,
        Some("test data only"),
        None,
        None,
        Some(s.resolver),
    )
    .await
    .unwrap();
    assert_eq!(fp.level, VerificationLevel::CodeOnly);
    let reopened = repo::set_state(
        &mut app,
        u.id,
        FindingState::New,
        Some("the data is real after all"),
        None,
        None,
        Some(s.resolver),
    )
    .await
    .unwrap();
    assert_eq!(
        (reopened.state, reopened.outcome, reopened.level),
        (
            FindingState::New,
            FindingOutcome::Exploitable,
            VerificationLevel::CodeOnly
        )
    );
    // The schema still refuses a protected outcome nobody verified.
    let err = sqlx::query("UPDATE findings SET outcome = 'protected' WHERE id = $1")
        .bind(u.id)
        .execute(&db.pool)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("findings_code_only_not_protected"),
        "{err}"
    );

    // Evidence and controls.
    let ev = repo::EvidenceRow {
        role: EvidenceRole::Sink,
        file_path: Some("src/a.ts".into()),
        start_line: Some(5),
        end_line: Some(9),
        commit_sha: Some("a".repeat(40)),
        excerpt: "db.query(q)".into(),
        note: None,
        position: 0,
    };
    repo::replace_evidence(&mut w, a.id, s.scan2, std::slice::from_ref(&ev))
        .await
        .unwrap();
    repo::replace_evidence(&mut w, a.id, s.scan2, std::slice::from_ref(&ev))
        .await
        .unwrap();
    assert_eq!(repo::evidence(&db.pool, a.id).await.unwrap(), [ev]);
    let control = repo::ControlRow {
        kind: ControlKind::Authorization,
        file_path: Some("src/mw.ts".into()),
        symbol: Some("requireAdmin".into()),
        description: "admin only".into(),
        applied_at: json!([{"file": "src/routes.ts", "line": 4}]),
        control_fingerprint: h64('c'),
        status: ControlStatus::Present,
        last_checked_scan_id: s.scan,
    };
    repo::replace_controls(&mut w, a.id, std::slice::from_ref(&control))
        .await
        .unwrap();
    repo::record_control_check(&mut w, a.id, s.scan2, &[h64('c')])
        .await
        .unwrap();
    let got = repo::controls(&db.pool, a.id).await.unwrap();
    assert_eq!(
        (got[0].status, got[0].last_checked_scan_id),
        (ControlStatus::Gone, s.scan2)
    );
    drop(w);
    drop(app);
    db.drop_db().await;
}

#[tokio::test]
async fn isolated_test_raises_the_level_never_the_severity() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    let mut w = db.as_role("scanner_worker").await;
    let f = facts(ImpactLevel::High, PrivilegesRequired::None, "x");
    let a = repo::insert(
        &mut w,
        &new_finding(s.project, 'a', update(s.scan, exploitable(), &f, &h64('1'))),
    )
    .await
    .unwrap();
    let test = repo::TestRow {
        id: Uuid::new_v4(),
        finding_id: a.id,
        framework: TestFramework::Vitest,
        file_path: "src/css-proof.test.ts".into(),
        code: "test()".into(),
        target_package: None,
        created_scan_id: s.scan,
        review: json!({"passed": true}),
        created_at: time::OffsetDateTime::now_utc(),
    };
    repo::save_test(&mut w, &test).await.unwrap();
    let run = |result, purpose| repo::TestRunRow {
        id: Uuid::new_v4(),
        test_id: test.id,
        scan_id: s.scan,
        purpose,
        result,
        exit_code: Some(0),
        output_tail: None,
        duration_ms: Some(10),
        created_at: time::OffsetDateTime::now_utc(),
    };
    repo::add_test_run(
        &mut w,
        &run(TestRunResult::NotDemonstrated, TestRunPurpose::Confirm),
    )
    .await
    .unwrap();
    assert_eq!(
        repo::get(&db.pool, a.id).await.unwrap().unwrap().level,
        VerificationLevel::Critic
    );
    repo::add_test_run(
        &mut w,
        &run(TestRunResult::Demonstrated, TestRunPurpose::Confirm),
    )
    .await
    .unwrap();
    let after = repo::get(&db.pool, a.id).await.unwrap().unwrap();
    assert_eq!(
        (after.level, after.severity),
        (VerificationLevel::IsolatedTest, a.severity)
    );
    // A later re-examination keeps the achieved level.
    let r = repo::apply_verdict(&mut w, a.id, &update(s.scan2, exploitable(), &f, &h64('2')))
        .await
        .unwrap();
    assert_eq!(r.level, VerificationLevel::IsolatedTest);
    // Fix check still demonstrating: contradiction recorded.
    repo::add_test_run(
        &mut w,
        &run(TestRunResult::Demonstrated, TestRunPurpose::FixCheck),
    )
    .await
    .unwrap();
    let (t, runs) = repo::test_of(&db.pool, a.id).await.unwrap().unwrap();
    assert_eq!((t.id, runs.len()), (test.id, 3));
    let k = kinds(&db.pool, a.id).await;
    assert!(
        k.contains(&FindingEventKind::TestAttached)
            && k.contains(&FindingEventKind::FixContradicted)
    );
    assert!(k.contains(&FindingEventKind::LevelChanged));
    drop(w);
    db.drop_db().await;
}

#[tokio::test]
async fn verdict_cache_key_behaviour() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    let mut w = db.as_role("scanner_worker").await;
    let key = VerdictKey {
        project_id: s.project,
        finding_fingerprint: "a".repeat(32),
        code_context_fingerprint: h64('1'),
        threat_model_hash: h64('2'),
        critic_prompt_major: 1,
    };
    let v = CachedVerdict {
        verdict: json!({"verdict": "exploitable"}),
        model_name: "model-a".into(),
        created_scan_id: s.scan,
    };
    assert!(verdict_cache::get(&db.pool, &key).await.unwrap().is_none());
    verdict_cache::put(&mut w, &key, &v).await.unwrap();
    assert_eq!(
        verdict_cache::get(&db.pool, &key).await.unwrap(),
        Some(v.clone())
    );
    // Each key component matters...
    for other in [
        VerdictKey {
            code_context_fingerprint: h64('3'),
            ..key.clone()
        },
        VerdictKey {
            threat_model_hash: h64('4'),
            ..key.clone()
        },
        VerdictKey {
            critic_prompt_major: 2,
            ..key.clone()
        },
        VerdictKey {
            finding_fingerprint: "b".repeat(32),
            ..key.clone()
        },
    ] {
        assert!(
            verdict_cache::get(&db.pool, &other)
                .await
                .unwrap()
                .is_none()
        );
    }
    // ...the model does not: another model's verdict for the same key replaces it.
    let v2 = CachedVerdict {
        model_name: "model-b".into(),
        created_scan_id: s.scan2,
        ..v
    };
    verdict_cache::put(&mut w, &key, &v2).await.unwrap();
    assert_eq!(
        verdict_cache::get(&db.pool, &key).await.unwrap(),
        Some(v2.clone())
    );
    verdict_cache::put(
        &mut w,
        &VerdictKey {
            critic_prompt_major: 2,
            ..key.clone()
        },
        &v2,
    )
    .await
    .unwrap();
    drop(w);
    let mut app = db.as_role("scanner_app").await;
    assert_eq!(
        verdict_cache::invalidate_project(&mut app, s.project)
            .await
            .unwrap(),
        2
    );
    assert!(verdict_cache::get(&db.pool, &key).await.unwrap().is_none());
    drop(app);
    db.drop_db().await;
}

fn content(purpose: &str) -> Value {
    json!({"application": {"type": "web", "purpose": purpose}, "assets": [], "trust_boundaries": [],
           "entry_surfaces": [], "roles": [], "attacker_profiles": [], "security_controls": [],
           "not_a_vulnerability": [], "assumptions": []})
}

#[tokio::test]
async fn threat_model_versions_and_approval() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    let mut w = db.as_role("scanner_worker").await;
    let c1 = content("shop");
    // Content hash is canonical and checked.
    let reordered: Value = serde_json::from_str(&c1.to_string()).unwrap();
    assert_eq!(tm::content_hash(&c1), tm::content_hash(&reordered));
    assert!(
        tm::insert_proposal(&mut w, s.project, &c1, &h64('0'), None, None, s.scan)
            .await
            .is_err()
    );
    let p1 = tm::insert_proposal(
        &mut w,
        s.project,
        &c1,
        &tm::content_hash(&c1),
        None,
        None,
        s.scan,
    )
    .await
    .unwrap();
    let c2 = content("shop and blog");
    let p2 = tm::insert_proposal(
        &mut w,
        s.project,
        &c2,
        &tm::content_hash(&c2),
        None,
        Some(&json!({"changes": 1})),
        s.scan2,
    )
    .await
    .unwrap();
    assert_eq!((p1.version_no, p2.version_no), (1, 2));
    assert_eq!(
        tm::get(&db.pool, p1.id).await.unwrap().unwrap().status,
        ThreatModelStatus::Superseded
    );
    // D2: the worker cannot approve, the repository function fails under its role.
    assert!(
        tm::approve(&mut w, p2.id, None, s.admin, None)
            .await
            .is_err()
    );
    drop(w);

    let mut app = db.as_role("scanner_app").await;
    let v2 = tm::approve(&mut app, p2.id, None, s.admin, Some("looks right"))
        .await
        .unwrap();
    assert_eq!(
        (v2.status, v2.decided_by),
        (ThreatModelStatus::Approved, Some(s.admin))
    );
    conflict(tm::approve(&mut app, p2.id, None, s.admin, None).await);
    assert_eq!(
        tm::approved(&db.pool, s.project).await.unwrap().unwrap().id,
        p2.id
    );

    // A change request on the approved version; one on an old version conflicts.
    let patch = json!([{"op": "add", "section": "not_a_vulnerability", "item": {"id": "n1"}}]);
    conflict(
        tm::create_change_request(
            &mut app,
            s.project,
            None,
            p1.id,
            &patch,
            "internal endpoint",
            s.resolver,
        )
        .await,
    );
    let cr = tm::create_change_request(
        &mut app,
        s.project,
        None,
        p2.id,
        &patch,
        "internal endpoint",
        s.resolver,
    )
    .await
    .unwrap();
    let cr_other = tm::create_change_request(
        &mut app,
        s.project,
        None,
        p2.id,
        &patch,
        "another request",
        s.resolver,
    )
    .await
    .unwrap();
    // The admin applies the request: a new approved version stales pending requests on the old
    // base, and the applied request can still be approved with that version.
    let c3 = content("shop, blog, internal API");
    let v3 = tm::insert_approved(
        &mut app,
        s.project,
        ThreatModelOrigin::ChangeRequest,
        &c3,
        &tm::content_hash(&c3),
        s.admin,
        None,
    )
    .await
    .unwrap();
    assert_eq!((v3.version_no, v3.base_version_id), (3, Some(p2.id)));
    assert_eq!(
        tm::get(&db.pool, p2.id).await.unwrap().unwrap().status,
        ThreatModelStatus::Superseded
    );
    let decided = tm::decide_change_request(
        &mut app,
        cr.id,
        ChangeRequestStatus::Approved,
        Some(v3.id),
        s.admin,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        (decided.status, decided.result_version_id),
        (ChangeRequestStatus::Approved, Some(v3.id))
    );
    let stale = tm::change_requests(&db.pool, s.project, Some(ChangeRequestStatus::Stale))
        .await
        .unwrap();
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].id, cr_other.id);
    conflict(
        tm::decide_change_request(
            &mut app,
            cr.id,
            ChangeRequestStatus::Rejected,
            None,
            s.admin,
            None,
        )
        .await,
    );
    tm::decide_change_request(
        &mut app,
        cr_other.id,
        ChangeRequestStatus::Rejected,
        None,
        s.admin,
        Some("re-base it"),
    )
    .await
    .unwrap();
    assert!(
        tm::insert_approved(
            &mut app,
            s.project,
            ThreatModelOrigin::Mapping,
            &c3,
            &tm::content_hash(&c3),
            s.admin,
            None
        )
        .await
        .is_err()
    );
    drop(app);

    // Next scan proposes; the admin approves with edits: a new admin_edit version.
    let mut w = db.as_role("scanner_worker").await;
    let c4 = content("drafted");
    let p4 = tm::insert_proposal(
        &mut w,
        s.project,
        &c4,
        &tm::content_hash(&c4),
        Some(v3.id),
        None,
        s.scan2,
    )
    .await
    .unwrap();
    drop(w);
    let mut app = db.as_role("scanner_app").await;
    let c5 = content("edited by admin");
    let v5 = tm::approve(
        &mut app,
        p4.id,
        Some((&c5, &tm::content_hash(&c5))),
        s.admin,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        (v5.origin, v5.base_version_id, v5.version_no),
        (ThreatModelOrigin::AdminEdit, Some(p4.id), 5)
    );
    assert_eq!(
        tm::get(&db.pool, p4.id).await.unwrap().unwrap().status,
        ThreatModelStatus::Superseded
    );
    // Rejecting needs a note and a proposal.
    let mut w = db.as_role("scanner_worker").await;
    let p6 = tm::insert_proposal(
        &mut w,
        s.project,
        &c4,
        &tm::content_hash(&c4),
        Some(v5.id),
        None,
        s.scan2,
    )
    .await
    .unwrap();
    drop(w);
    assert!(tm::reject(&mut app, p6.id, s.admin, " ").await.is_err());
    assert_eq!(
        tm::reject(&mut app, p6.id, s.admin, "no")
            .await
            .unwrap()
            .status,
        ThreatModelStatus::Rejected
    );
    conflict(tm::reject(&mut app, v5.id, s.admin, "no").await);
    let all = tm::versions(&db.pool, s.project).await.unwrap();
    assert_eq!(
        all.iter().map(|v| v.version_no).collect::<Vec<_>>(),
        [6, 5, 4, 3, 2, 1]
    );
    assert_eq!(
        all.iter()
            .filter(|v| v.status == ThreatModelStatus::Approved)
            .count(),
        1
    );
    drop(app);
    db.drop_db().await;
}
