//! `scans.continue` and the continuation fields of `scans.get`, `scans.list` and
//! `scans.availability` (`docs/design/stage2.md` § 32.4, § 32.10, ADR 0046): the authorisation
//! matrix of `scans.start` (non-members get not-found, readers are refused), the refusals of
//! every scan and chain reason, the start reasons refused exactly as `scans.start` refuses them,
//! the daily cap (a continuation counts; admins are not limited), a fresh ceiling, the pinned
//! commit, the audit entry and two concurrent continuations of which exactly one wins. Needs
//! PostgreSQL (`TEST_DATABASE_URL`).

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn opts() -> Options {
    Options {
        ws: app_core::config::WsLimits {
            rate_per_sec: 10_000,
            rate_burst: 10_000,
            ..Default::default()
        },
        // Every operation runs with the production grants (§ 3.9).
        app_role: true,
        ..Default::default()
    }
}

fn field_reason(r: &Resp) -> (String, String) {
    let f = &r.json()["error"]["fields"][0];
    (
        f["field"].as_str().unwrap_or_default().to_owned(),
        f["reason"].as_str().unwrap_or_default().to_owned(),
    )
}

async fn make_public(app: &TestApp, project: Uuid) {
    sqlx::query(
        "UPDATE projects SET repo_visibility = 'public', repo_visibility_checked_at = now() \
         WHERE id = $1",
    )
    .bind(project)
    .execute(&app.pool)
    .await
    .unwrap();
}

/// A priced, tool-capable model configured for every group but `decision`.
async fn configure_models(admin: &mut Client) {
    let r = admin
        .call(
            "llm_connectors.create",
            json!({"name": "main", "kind": "openai_compat", "base_url": "https://llm.example.com/v1",
                   "key": "sk-test-0123456789", "enabled": true}),
        )
        .await;
    r.expect(200);
    let connector = r.json()["id"].as_str().unwrap().to_owned();
    let r = admin
        .call(
            "llm_models.create",
            json!({"connector_id": connector, "model_name": "model-a", "context_tokens": 100000,
                   "max_output_tokens": 8000, "supports_tools": true, "supports_json_schema": true,
                   "supports_sampling_params": true, "supports_seed": true, "price_input": 1000000,
                   "price_output": 2000000, "enabled": true}),
        )
        .await;
    r.expect(200);
    let model = r.json()["id"].as_str().unwrap().to_owned();
    for g in [
        "mapping",
        "planner",
        "first_pass",
        "hunters",
        "critic",
        "reporter",
        "test_writer",
    ] {
        admin
            .call(
                "agent_configs.put",
                json!({"agent_group": g, "primary_model_id": model}),
            )
            .await
            .expect(200);
    }
}

/// An unfinished scan as the worker leaves it: `kind`, `status`, ended `ended_ago` ago, a done
/// plan with one coverage row when `plan`.
async fn unfinished(
    app: &TestApp,
    project: Uuid,
    kind: &str,
    status: &str,
    ended_ago: &str,
    plan: bool,
) -> Uuid {
    let id: Uuid = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO scans (project_id, kind, trigger, branch, commit_sha, status, \
           cost_ceiling_micros, cost_spent_micros, started_at, finished_at, error_code, error) \
         VALUES ($1, $2, 'manual', 'main', $3, $4, 1000, 900, now() - interval '{ended_ago}' - \
           interval '10 minutes', now() - interval '{ended_ago}', \
           CASE WHEN $4 = 'failed' THEN 'internal' END, CASE WHEN $4 = 'failed' THEN 'x' END) \
         RETURNING id"
    )))
    .bind(project)
    .bind(kind)
    .bind(SHA)
    .bind(status)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    if plan {
        sqlx::query("INSERT INTO scan_phases (scan_id, phase, status) VALUES ($1, 'plan', 'done')")
            .bind(id)
            .execute(&app.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO scan_unit_coverage (scan_id, unit_ref, file_path, tier, priority, \
               classes_planned, classes_done) VALUES ($1, 'src/a.ts#f', 'src/a.ts', 1, 1, 1, 0)",
        )
        .bind(id)
        .execute(&app.pool)
        .await
        .unwrap();
    }
    id
}

async fn finish_scans(app: &TestApp, project: Uuid) {
    sqlx::query(
        "UPDATE scans SET status = 'cancelled', finished_at = now() \
         WHERE project_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(project)
    .execute(&app.pool)
    .await
    .unwrap();
}

struct World {
    app: TestApp,
    admin: Actor,
    resolver: Actor,
    reader: Actor,
    outsider: Actor,
    project: Uuid,
}

async fn world() -> Option<World> {
    let app = TestApp::with(opts()).await?;
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Cont").await;
    let mut ids = Vec::new();
    for (name, level) in [
        ("resolver", Some("resolver")),
        ("reader", Some("reader")),
        ("outsider", None),
    ] {
        let id = create_user(&mut admin.client, name, "user").await;
        if let Some(l) = level {
            set_member(&mut admin.client, project, id, l).await;
        }
        ids.push(id);
    }
    let resolver = login_user_full(&app, "resolver", ids[0]).await;
    let reader = login_user_full(&app, "reader", ids[1]).await;
    let outsider = login_user_full(&app, "outsider", ids[2]).await;
    make_public(&app, project).await;
    configure_models(&mut admin.client).await;
    Some(World {
        app,
        admin,
        resolver,
        reader,
        outsider,
        project,
    })
}

fn cont(scan: Uuid) -> Value {
    json!({ "scan_id": scan })
}

#[tokio::test]
async fn scans_continue_follows_the_authorisation_of_scans_start() {
    let Some(mut w) = world().await else {
        return;
    };
    let scan = unfinished(&w.app, w.project, "full", "partial", "1 hour", true).await;
    // A non-member does not learn that the scan exists; neither does anybody for a random id.
    w.outsider
        .client
        .call("scans.continue", cont(scan))
        .await
        .expect_code(404, "not_found");
    w.resolver
        .client
        .call("scans.continue", cont(Uuid::new_v4()))
        .await
        .expect_code(404, "not_found");
    // A reader may read the scan but not continue it; the answer says so.
    w.reader
        .client
        .call("scans.continue", cont(scan))
        .await
        .expect_code(403, "forbidden");
    let r = w.reader.client.call("scans.get", json!({"id": scan})).await;
    r.expect(200);
    assert_eq!(r.json()["continuation"]["reason"], "not_allowed");
    assert_eq!(r.json()["continuation"]["available"], false);
    // A resolver may: same commit and kind, linked, audited, the first phase queued.
    let r = w
        .resolver
        .client
        .call("scans.get", json!({"id": scan}))
        .await;
    assert_eq!(r.json()["continuation"]["available"], true, "{}", r.json());
    let r = w.resolver.client.call("scans.continue", cont(scan)).await;
    r.expect(200);
    let new = r.json();
    let new_id: Uuid = new["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(new["kind"], "full");
    assert_eq!(new["trigger"], "manual");
    assert_eq!(new["status"], "queued");
    assert_eq!(new["commit_sha"], SHA);
    assert_eq!(new["continues_scan_id"], scan.to_string());
    assert_eq!(new["requested_by"]["username"], "resolver");
    assert_eq!(
        new["config_snapshot"]["continuation"]["chain_root_id"],
        scan.to_string()
    );
    // A fresh ceiling from the current settings, not what the earlier scan had left.
    let ceiling: i64 =
        sqlx::query_scalar("SELECT cost_ceiling_micros FROM scan_settings WHERE id = 1")
            .fetch_one(&w.app.pool)
            .await
            .unwrap();
    assert_eq!(new["budget"]["cost_ceiling_micros"], ceiling);
    assert_eq!(new["budget"]["cost_spent_micros"], 0);
    assert_eq!(new["chain"]["links"].as_array().unwrap().len(), 2);
    assert_eq!(w.app.audit_count("scan.continue").await, 1);
    let summary: Value = sqlx::query_scalar(
        "SELECT summary FROM audit_log WHERE action = 'scan.continue' AND target_id = $1",
    )
    .bind(new_id.to_string())
    .fetch_one(&w.app.pool)
    .await
    .unwrap();
    assert_eq!(summary["continues_scan_id"], scan.to_string());
    assert_eq!(summary["commit_sha"], SHA);
    assert_eq!(
        w.app
            .count("SELECT count(*) FROM jobs WHERE kind = 'scan.source'")
            .await,
        1
    );
    // Both scans show the link; the earlier one can no longer be continued.
    let r = w.reader.client.call("scans.get", json!({"id": scan})).await;
    assert_eq!(r.json()["continued_by_scan_id"], new_id.to_string());
    let r = w
        .resolver
        .client
        .call("scans.get", json!({"id": scan}))
        .await;
    assert_eq!(r.json()["continuation"]["reason"], "already_continued");
    assert_eq!(r.json()["chain"]["root_scan_id"], scan.to_string());
    let r = w
        .reader
        .client
        .call("scans.list", json!({"project_id": w.project}))
        .await;
    r.expect(200);
    let items = r.json()["items"].as_array().unwrap().clone();
    assert_eq!(items[0]["id"], new_id.to_string());
    assert_eq!(items[0]["continues_scan_id"], scan.to_string());
    assert_eq!(items[1]["continued_by_scan_id"], new_id.to_string());
    assert_eq!(items[1]["continuation"]["reason"], "not_allowed");
    // An admin may continue as well (here: refused only because it was continued).
    let r = w.admin.client.call("scans.continue", cont(scan)).await;
    r.expect_code(400, "validation_failed");
    assert_eq!(
        field_reason(&r),
        ("scan_id".into(), "already_continued".into())
    );
    w.app.finish().await;
}

#[tokio::test]
async fn every_scan_and_chain_reason_is_refused_on_scan_id() {
    let Some(mut w) = world().await else {
        return;
    };
    let p = w.project;
    // Created first: the completed quick scan below is a later scan of the branch.
    let superseded = unfinished(&w.app, p, "full", "partial", "2 hours", true).await;
    let tools = unfinished(&w.app, p, "tools_only", "partial", "1 hour", true).await;
    let completed = unfinished(&w.app, p, "quick", "completed", "1 hour", true).await;
    let early = unfinished(&w.app, p, "full", "failed", "1 hour", false).await;
    let old = unfinished(&w.app, p, "full", "partial", "15 days", true).await;
    for (scan, reason) in [
        (tools, "kind_not_continuable"),
        (completed, "not_unfinished"),
        (early, "no_usable_work"),
        (old, "too_old"),
    ] {
        let r = w.resolver.client.call("scans.continue", cont(scan)).await;
        r.expect_code(400, "validation_failed");
        assert_eq!(field_reason(&r), ("scan_id".into(), reason.into()));
    }
    // A tools-only scan has no answer at all (it is simply run again).
    let r = w
        .resolver
        .client
        .call("scans.get", json!({"id": tools}))
        .await;
    assert_eq!(r.json()["continuation"], Value::Null);
    // The completed quick scan is newer than the first partial one: superseded.
    let r = w
        .resolver
        .client
        .call("scans.continue", cont(superseded))
        .await;
    assert_eq!(field_reason(&r), ("scan_id".into(), "superseded".into()));
    assert_eq!(w.app.audit_count("scan.continue").await, 0);
    assert_eq!(
        w.app
            .count("SELECT count(*) FROM scans WHERE continues_scan_id IS NOT NULL")
            .await,
        0
    );
    w.app.finish().await;
}

#[tokio::test]
async fn the_start_reasons_and_the_daily_cap_apply_as_to_scans_start() {
    let Some(mut w) = world().await else {
        return;
    };
    let p = w.project;
    let scan = unfinished(&w.app, p, "quick", "partial", "1 hour", true).await;
    // The availability points to it.
    let r = w
        .resolver
        .client
        .call("scans.availability", json!({"project_id": p}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["continuable"]["scan_id"], scan.to_string());
    assert_eq!(r.json()["continuable"]["available"], true);
    // Repository no longer verified public: refused like scans.start.
    sqlx::query(
        "UPDATE projects SET repo_visibility = 'private_or_missing', \
           repo_visibility_checked_at = now() WHERE id = $1",
    )
    .bind(p)
    .execute(&w.app.pool)
    .await
    .unwrap();
    let r = w.resolver.client.call("scans.continue", cont(scan)).await;
    assert_eq!(
        field_reason(&r),
        ("repository".into(), "credential_required".into())
    );
    make_public(&w.app, p).await;
    // The earlier scan counts as one manual scan today; with a cap of 1 the continuation is
    // refused for a resolver, with the retry delay, but not for an admin.
    w.admin
        .client
        .call("scan_settings.put", json!({"manual_scans_per_day": 1}))
        .await
        .expect(200);
    let r = w
        .resolver
        .client
        .call("scans.get", json!({"id": scan}))
        .await;
    assert_eq!(r.json()["continuation"]["reason"], "cap_reached");
    assert_eq!(r.json()["continuation"]["used_today"], 1);
    assert_eq!(r.json()["continuation"]["daily_cap"], 1);
    w.resolver
        .client
        .call("scans.continue", cont(scan))
        .await
        .expect_code(429, "too_many_requests");
    // The cap of 2: the continuation is allowed and counts, so the next manual scan of the day
    // (full or quick) is refused.
    w.admin
        .client
        .call("scan_settings.put", json!({"manual_scans_per_day": 2}))
        .await
        .expect(200);
    // No usable model for the quick scan's groups: refused on `models` like scans.start.
    sqlx::query("UPDATE llm_connectors SET enabled = false")
        .execute(&w.app.pool)
        .await
        .unwrap();
    let r = w.resolver.client.call("scans.continue", cont(scan)).await;
    assert_eq!(field_reason(&r), ("models".into(), "no_connector".into()));
    sqlx::query("UPDATE llm_connectors SET enabled = true")
        .execute(&w.app.pool)
        .await
        .unwrap();
    // Another scan of the branch is active: conflict, like scans.start.
    w.resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": p, "kind": "tools_only"}),
        )
        .await
        .expect(200);
    let r = w
        .resolver
        .client
        .call("scans.get", json!({"id": scan}))
        .await;
    assert_eq!(r.json()["continuation"]["reason"], "scan_active");
    w.resolver
        .client
        .call("scans.continue", cont(scan))
        .await
        .expect_code(409, "conflict");
    finish_scans(&w.app, p).await;
    let r = w.resolver.client.call("scans.continue", cont(scan)).await;
    r.expect(200);
    assert_eq!(r.json()["kind"], "quick");
    finish_scans(&w.app, p).await;
    w.resolver
        .client
        .call("scans.start", json!({"project_id": p}))
        .await
        .expect_code(429, "too_many_requests");
    // Nothing continuable is left (the continuation was cancelled, not partial).
    let r = w
        .resolver
        .client
        .call("scans.availability", json!({"project_id": p}))
        .await;
    assert_eq!(r.json()["continuable"], Value::Null, "{}", r.json());
    w.app.finish().await;
}

#[tokio::test]
async fn two_concurrent_continuations_create_exactly_one_scan() {
    let Some(w) = world().await else {
        return;
    };
    let scan = unfinished(&w.app, w.project, "full", "partial", "1 hour", true).await;
    const N: usize = 5;
    let mut clients = vec![w.resolver.client];
    for _ in 1..N {
        let mut c = w.app.client();
        let r = c
            .post(
                "/auth/login",
                json!({ "username": "resolver", "password": PASSWORD }),
            )
            .await;
        r.expect(200);
        clients.push(c);
    }
    // Open every socket first, so the calls below really overlap.
    for c in &mut clients {
        c.call("scans.list", json!({"project_id": w.project}))
            .await
            .expect(200);
    }
    let calls = clients.into_iter().map(|mut c| async move {
        let r = c.call("scans.continue", cont(scan)).await;
        let reason = field_reason(&r).1;
        (r.status, reason)
    });
    let results = futures_util::future::join_all(calls).await;
    let ok = results.iter().filter(|(s, _)| *s == 200).count();
    let lost = results
        .iter()
        .filter(|(s, r)| *s == 400 && r == "already_continued")
        .count();
    assert_eq!((ok, lost), (1, N - 1), "{results:?}");
    assert_eq!(
        w.app
            .count("SELECT count(*) FROM scans WHERE continues_scan_id IS NOT NULL")
            .await,
        1
    );
    assert_eq!(w.app.audit_count("scan.continue").await, 1);
    w.app.finish().await;
}
