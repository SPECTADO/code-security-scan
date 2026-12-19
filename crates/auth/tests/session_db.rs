//! Session store integration test (needs `TEST_DATABASE_URL`, see `crates/core/tests/db.rs`).

use std::time::Duration;

use app_core::RequestContext;
use app_core::config::SessionPolicy;
use auth::session::{self, AuthMethod, SessionState};
use sqlx::PgPool;

#[tokio::test]
async fn session_create_resolve_transition_revoke() {
    let Some(url) = app_core::db::test_database_url() else {
        return;
    };
    let pool = PgPool::connect(&url).await.unwrap();
    app_core::db::migrate(&pool).await.unwrap();

    let username = format!("u{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let user_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, display_name) VALUES ($1, 'Test') RETURNING id",
    )
    .bind(&username)
    .fetch_one(&pool)
    .await
    .unwrap();

    let policy = SessionPolicy {
        idle_timeout: Duration::from_secs(600),
        absolute_timeout: Duration::from_secs(3600),
        pending_ttl: Duration::from_secs(300),
    };
    let ctx = RequestContext {
        ip: Some("127.0.0.1".parse().unwrap()),
        ..Default::default()
    };
    let mut conn = pool.acquire().await.unwrap();

    let pending = session::create(
        &mut conn,
        &policy,
        user_id,
        SessionState::PendingSecondFactor,
        &[AuthMethod::Password],
        &ctx,
    )
    .await
    .unwrap();
    let found = session::find_valid(&pool, &policy, &pending.token.value)
        .await
        .unwrap()
        .expect("valid");
    assert_eq!(found.state, SessionState::PendingSecondFactor);

    let full = session::transition(
        &mut conn,
        &policy,
        found.id,
        SessionState::Full,
        Some(AuthMethod::Totp),
    )
    .await
    .unwrap();
    assert!(
        session::find_valid(&pool, &policy, &pending.token.value)
            .await
            .unwrap()
            .is_none(),
        "old token rotated out"
    );
    let s = session::find_valid(&pool, &policy, &full.token.value)
        .await
        .unwrap()
        .expect("valid");
    assert_eq!(s.state, SessionState::Full);
    assert_eq!(s.auth_methods, vec![AuthMethod::Password, AuthMethod::Totp]);

    sqlx::query("UPDATE users SET disabled_at = now() WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        session::find_valid(&pool, &policy, &full.token.value)
            .await
            .unwrap()
            .is_none(),
        "disabled user"
    );
    sqlx::query("UPDATE users SET disabled_at = NULL WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        session::revoke_all_for_user(&mut conn, user_id, None)
            .await
            .unwrap(),
        1
    );
    assert!(
        session::find_valid(&pool, &policy, &full.token.value)
            .await
            .unwrap()
            .is_none(),
        "revoked"
    );
}
