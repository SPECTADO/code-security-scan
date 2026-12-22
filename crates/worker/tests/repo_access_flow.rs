//! The access check before a clone (`docs/design/stage2.md` § 35.1, ADR 0052) in the scan's
//! source phase, against a real database with the fakes of the scan flow tests: a project whose
//! assigned token is refused, or cannot see the repository, fails with
//! `repository_not_accessible` before anything is cloned; a check that only says GitHub is
//! rate limited or unreachable leaves the decision to the clone.
//!
//! The HTTP side of the check (every GitHub answer, redirects, the token never leaving the
//! request) is tested against a local fake server in `crates/worker/src/repo_access.rs`.

// The shared harness serves several test crates; this one uses part of it.
#![allow(dead_code, unused_imports)]

include!("support/scan_harness.rs");

use api_types::projects::RepoAccessState;

/// A fake access check: answers with a fixed state and counts its calls.
struct FakeAccess {
    state: RepoAccessState,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl VisibilityCheck for FakeAccess {
    async fn check(&self, _: &PgPool, _: Uuid) -> anyhow::Result<Option<RepoVisibility>> {
        anyhow::bail!("a project with a credential is never checked anonymously")
    }

    async fn check_access(&self, _: &ScanEnv, _: Uuid) -> anyhow::Result<Option<RepoAccessState>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(self.state))
    }
}

/// The harness with `access` as the GitHub check and a keyring (the token is read for the
/// clone), and a project with an assigned credential.
async fn with_credential(db: &TempDb, h: &Harness, access: Arc<FakeAccess>) -> (Harness, Uuid) {
    let keyring = Arc::new(
        app_core::crypto::Keyring::new(
            "repo-test",
            "HefBh4+gAlRmTE7/uT//JCS8q3O4c98MiuhKoSSTOkA=",
            &[],
        )
        .unwrap(),
    );
    let mut c = db.pool.acquire().await.unwrap();
    let secret = app_core::secrets::create(
        &mut c,
        &keyring,
        app_core::secrets::SecretPurpose::GithubToken,
        b"github_pat_11FLOWTESTONLY0000000000",
    )
    .await
    .unwrap();
    let credential: Uuid = sqlx::query_scalar(
        "INSERT INTO github_credentials (name, token_secret_id, token_hint) \
         VALUES ('ci', $1, '0000') RETURNING id",
    )
    .bind(secret)
    .fetch_one(&mut *c)
    .await
    .unwrap();
    drop(c);
    let project = seed_project(db, "app", "private_or_missing").await;
    sqlx::query("UPDATE projects SET github_credential_id = $2 WHERE id = $1")
        .bind(project)
        .bind(credential)
        .execute(&db.pool)
        .await
        .unwrap();
    let e = &h.env;
    let env = Arc::new(ScanEnv {
        pool: e.pool.clone(),
        cfg: e.cfg.clone(),
        keyring: Some(keyring),
        sandbox: e.sandbox.clone(),
        agents: e.agents.clone(),
        models: e.models.clone(),
        sources: e.sources.clone(),
        visibility: access,
        timing: e.timing.clone(),
        runtime: Default::default(),
    });
    let h2 = Harness {
        env,
        sandbox: h.sandbox.clone(),
        source: h.source.clone(),
        visibility: h.visibility.clone(),
        script: h.script.clone(),
        scratch: h.scratch.clone(),
    };
    (h2, project)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_access_check_stops_the_scan_before_the_clone() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    for state in [
        RepoAccessState::TokenInvalid,
        RepoAccessState::RepoNotVisible,
    ] {
        let access = Arc::new(FakeAccess {
            state,
            calls: AtomicUsize::new(0),
        });
        let (h2, project) = with_credential(&db, &h, access.clone()).await;
        let scan = start_tools_only_scan(&db, project).await;
        drive(&db, &h2, "w1", scan, None, &no_hook).await;
        let (status, error, _) = scan_status(&db, scan).await;
        assert_eq!(status, "failed", "{state:?}");
        assert_eq!(error.as_deref(), Some("repository_not_accessible"));
        assert_eq!(access.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            h.source.fetches.load(Ordering::SeqCst),
            0,
            "nothing is cloned"
        );
        sqlx::query("DELETE FROM projects WHERE id = $1")
            .bind(project)
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM github_credentials")
            .execute(&db.pool)
            .await
            .unwrap();
        std::mem::forget(h2);
    }
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_limited_or_unreachable_leaves_the_decision_to_the_clone() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    let access = Arc::new(FakeAccess {
        state: RepoAccessState::RateLimited,
        calls: AtomicUsize::new(0),
    });
    let (h2, project) = with_credential(&db, &h, access.clone()).await;
    let scan = start_tools_only_scan(&db, project).await;
    drive(&db, &h2, "w1", scan, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, scan).await;
    assert_ne!(
        error.as_deref(),
        Some("repository_not_accessible"),
        "{status}"
    );
    assert_eq!(access.calls.load(Ordering::SeqCst), 1);
    assert_eq!(h.source.fetches.load(Ordering::SeqCst), 1, "the clone ran");
    std::mem::forget(h2);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}
