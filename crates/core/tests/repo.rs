//! Repository integration tests (users, credentials, projects, members, GitHub credentials,
//! audit listing, integrity triggers). Run against a throwaway PostgreSQL:
//!
//! ```sh
//! TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/css cargo test -p app-core --test repo
//! ```
//!
//! Without `TEST_DATABASE_URL` every test prints `SKIPPED` and returns early (fails instead with
//! `REQUIRE_TEST_DATABASE=1` or `CI=true`). Tests share one database
//! and run in parallel, so every test uses unique names and never relies on global counts
//! outside a transaction it rolls back.

use api_types::audit::{AuditListQuery, AuditOutcome, actions};
use api_types::{ErrorCode, GlobalRole, Locale, MemberLevel};
use app_core::audit::{self, Actor, AuditEvent};
use app_core::crypto::Keyring;
use app_core::repo::credentials;
use app_core::repo::github_credentials::{self as gh, GithubCredentialPatch};
use app_core::repo::members;
use app_core::repo::projects::{self, NewProject, ProjectPatch, ProjectScope};
use app_core::repo::users::{self, NewUser, UserFilter, UserPatch, UserRow};
use app_core::secrets::{self, SecretPurpose};
use app_core::{AppError, RequestContext};
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

// ------------------------------------------------------------------------------------------------
// helpers
// ------------------------------------------------------------------------------------------------

async fn pool() -> Option<PgPool> {
    let url = app_core::db::test_database_url()?;
    let pool = PgPool::connect(&url).await.expect("connect");
    app_core::db::migrate(&pool).await.expect("migrate");
    Some(pool)
}

/// Fixed test key shared with `tests/db.rs`: its re-encryption test rewraps every secret in
/// the shared database, including the ones these tests leave behind.
const TEST_KEY_ID: &str = "repo-test";
const TEST_KEY_B64: &str = "HefBh4+gAlRmTE7/uT//JCS8q3O4c98MiuhKoSSTOkA=";

fn keyring() -> Keyring {
    Keyring::new(TEST_KEY_ID, TEST_KEY_B64, &[]).unwrap()
}

fn uniq() -> String {
    Uuid::new_v4().simple().to_string()[..10].to_string()
}

fn code(e: &AppError) -> ErrorCode {
    e.code()
}

/// `(field, reason)` of a single-field validation error.
fn field(e: &AppError) -> (String, String) {
    match e {
        AppError::Client { code, fields, .. } if *code == ErrorCode::ValidationFailed => {
            assert_eq!(fields.len(), 1, "{e:?}");
            (fields[0].field.clone(), fields[0].reason.clone())
        }
        other => panic!("expected validation error, got {other:?}"),
    }
}

fn new_user(prefix: &str, role: GlobalRole) -> NewUser {
    let u = uniq();
    NewUser {
        username: format!("{prefix}{u}"),
        display_name: format!("Name {prefix}{u}"),
        email: Some(format!("{prefix}{u}@example.test")),
        role,
        locale: Locale::En,
        is_bootstrap_admin: false,
        password_change_required: true,
    }
}

async fn insert_user(conn: &mut PgConnection, prefix: &str, role: GlobalRole) -> UserRow {
    users::insert(conn, &new_user(prefix, role)).await.unwrap()
}

/// Adds a TOTP credential (with its secret); returns the secret id.
async fn add_totp(conn: &mut PgConnection, ring: &Keyring, user: Uuid, confirmed: bool) -> Uuid {
    let secret = secrets::create(conn, ring, SecretPurpose::TotpSeed, b"0123456789abcdefghij")
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO totp_credentials (user_id, secret_id, confirmed_at)
         VALUES ($1, $2, CASE WHEN $3 THEN now() END)",
    )
    .bind(user)
    .bind(secret)
    .bind(confirmed)
    .execute(&mut *conn)
    .await
    .unwrap();
    secret
}

async fn add_password(conn: &mut PgConnection, user: Uuid) {
    sqlx::query("INSERT INTO password_credentials (user_id, password_hash) VALUES ($1, $2)")
        .bind(user)
        .bind("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2g")
        .execute(&mut *conn)
        .await
        .unwrap();
}

async fn add_recovery_codes(conn: &mut PgConnection, user: Uuid, unused: usize, used: usize) {
    for i in 0..(unused + used) {
        let hash = format!("{:064x}", u128::from_le_bytes(*Uuid::new_v4().as_bytes()));
        sqlx::query(
            "INSERT INTO recovery_codes (user_id, code_hash, used_at)
             VALUES ($1, $2, CASE WHEN $3 THEN now() END)",
        )
        .bind(user)
        .bind(hash)
        .bind(i >= unused)
        .execute(&mut *conn)
        .await
        .unwrap();
    }
}

async fn add_passkey(conn: &mut PgConnection, user: Uuid) {
    sqlx::query(
        "INSERT INTO passkey_credentials (user_id, name, credential_id, passkey)
         VALUES ($1, 'key', $2, '{}'::jsonb)",
    )
    .bind(user)
    .bind(Uuid::new_v4().as_bytes().to_vec())
    .execute(&mut *conn)
    .await
    .unwrap();
}

async fn add_challenge(conn: &mut PgConnection, user: Uuid, purpose: &str) {
    sqlx::query(
        "INSERT INTO webauthn_challenges (purpose, user_id, state, expires_at)
         VALUES ($1, $2, '{}'::jsonb, now() + interval '5 minutes')",
    )
    .bind(purpose)
    .bind(user)
    .execute(&mut *conn)
    .await
    .unwrap();
}

async fn add_session(conn: &mut PgConnection, user: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO sessions (token_hash, user_id, state, expires_at)
         VALUES ($1, $2, 'full', now() + interval '1 hour') RETURNING id",
    )
    .bind(
        [
            Uuid::new_v4().as_bytes().as_slice(),
            Uuid::new_v4().as_bytes().as_slice(),
        ]
        .concat(),
    )
    .bind(user)
    .fetch_one(&mut *conn)
    .await
    .unwrap()
}

async fn secret_exists(conn: &mut PgConnection, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM secrets WHERE id = $1)")
        .bind(id)
        .fetch_one(conn)
        .await
        .unwrap()
}

async fn count(conn: &mut PgConnection, table: &str, user: Uuid) -> i64 {
    let sql = format!("SELECT count(*) FROM {table} WHERE user_id = $1");
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(user)
        .fetch_one(conn)
        .await
        .unwrap()
}

fn new_project(prefix: &str, created_by: Uuid, credential: Option<Uuid>) -> NewProject {
    let u = uniq();
    NewProject {
        slug: format!("{prefix}-{u}"),
        name: format!("{prefix} {u}"),
        description: String::new(),
        repo_url: format!("https://github.com/acme/{prefix}-{u}"),
        default_branch: "main".into(),
        stage_url: Some("https://stage.example.test".into()),
        output_language: "en".into(),
        github_credential_id: credential,
        created_by,
    }
}

/// The bootstrap admin (created once per database; shared by tests).
async fn bootstrap_admin(pool: &PgPool) -> UserRow {
    let find = || async {
        let sql = format!(
            "SELECT {} FROM users WHERE is_bootstrap_admin",
            users::USER_COLUMNS
        );
        sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(sql))
            .fetch_optional(pool)
            .await
            .unwrap()
    };
    if let Some(u) = find().await {
        return u;
    }
    let mut conn = pool.acquire().await.unwrap();
    let mut new = new_user("boot", GlobalRole::Admin);
    new.is_bootstrap_admin = true;
    match users::insert(&mut conn, &new).await {
        Ok(u) => u,
        // Another test created it concurrently.
        Err(e) => {
            assert_eq!(code(&e), ErrorCode::Conflict, "{e:?}");
            find().await.unwrap()
        }
    }
}

// ------------------------------------------------------------------------------------------------
// migration
// ------------------------------------------------------------------------------------------------

#[tokio::test]
async fn migration_adds_reauth_column_and_purpose() {
    let Some(pool) = pool().await else { return };
    let mut conn = pool.acquire().await.unwrap();
    let u = insert_user(&mut conn, "mig", GlobalRole::User).await;
    let s = add_session(&mut conn, u.id).await;
    let at: Option<time::OffsetDateTime> = sqlx::query_scalar(
        "UPDATE sessions SET reauthenticated_at = now() WHERE id = $1 RETURNING reauthenticated_at",
    )
    .bind(s)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert!(at.is_some());
    add_challenge(&mut conn, u.id, "reauth").await;
    assert!(
        sqlx::query(
            "INSERT INTO webauthn_challenges (purpose, user_id, state, expires_at)
             VALUES ('bogus', $1, '{}'::jsonb, now())"
        )
        .bind(u.id)
        .execute(&mut *conn)
        .await
        .is_err()
    );
}

// ------------------------------------------------------------------------------------------------
// users
// ------------------------------------------------------------------------------------------------

#[tokio::test]
async fn users_insert_and_uniqueness() {
    let Some(pool) = pool().await else { return };
    let mut conn = pool.acquire().await.unwrap();
    let new = new_user("uq", GlobalRole::User);
    let u = users::insert(&mut conn, &new).await.unwrap();
    assert_eq!(u.username, new.username);
    assert_eq!(u.role, "user");
    assert_eq!(u.auth_source, "local");
    assert!(u.password_change_required);
    assert!(u.deleted_at.is_none());

    // Username is unique case-insensitively.
    let mut dup = new_user("uq", GlobalRole::User);
    dup.username = new.username.to_uppercase();
    let e = users::insert(&mut conn, &dup).await.unwrap_err();
    assert_eq!(field(&e), ("username".into(), "taken".into()));

    // E-mail too.
    let mut dup = new_user("uq", GlobalRole::User);
    dup.email = new.email.as_ref().map(|e| e.to_uppercase());
    let e = users::insert(&mut conn, &dup).await.unwrap_err();
    assert_eq!(field(&e), ("email".into(), "taken".into()));

    // A soft-deleted user frees both.
    users::soft_delete(&mut conn, u.id).await.unwrap();
    let again = users::insert(&mut conn, &new).await.unwrap();
    assert_ne!(again.id, u.id);

    // Lookups ignore deleted users.
    assert!(users::find_by_id(&pool, u.id).await.unwrap().is_none());
    assert_eq!(
        users::find_by_username(&pool, &new.username.to_uppercase())
            .await
            .unwrap()
            .unwrap()
            .id,
        again.id
    );
}

#[tokio::test]
async fn users_list_filters_paging_and_credentials() {
    let Some(pool) = pool().await else { return };
    let ring = keyring();
    let mut conn = pool.acquire().await.unwrap();
    // A shared, unique marker in every username so the filter isolates this test's rows. The
    // underscore also checks that LIKE wildcards in `q` are matched literally.
    let marker = format!("ls{}_", uniq());
    let mut made = Vec::new();
    for (i, role) in [
        GlobalRole::User,
        GlobalRole::User,
        GlobalRole::Admin,
        GlobalRole::User,
    ]
    .into_iter()
    .enumerate()
    {
        let mut n = new_user("x", role);
        n.username = format!("{marker}{i}");
        made.push(users::insert(&mut conn, &n).await.unwrap());
    }
    // made[1] disabled, made[3] deleted.
    users::update(
        &mut conn,
        made[1].id,
        &UserPatch {
            disabled: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    users::soft_delete(&mut conn, made[3].id).await.unwrap();
    // Credentials on made[0].
    add_totp(&mut conn, &ring, made[0].id, true).await;
    add_passkey(&mut conn, made[0].id).await;
    add_passkey(&mut conn, made[0].id).await;
    add_recovery_codes(&mut conn, made[0].id, 3, 2).await;
    // Unconfirmed TOTP does not count as enabled.
    add_totp(&mut conn, &ring, made[2].id, false).await;

    let filter = |include_disabled, role, page, per_page| UserFilter {
        q: Some(marker.to_uppercase()),
        role,
        include_disabled,
        page,
        per_page,
    };

    let (rows, total) = users::list(&pool, &filter(false, None, 1, 50))
        .await
        .unwrap();
    assert_eq!(total, 2);
    let ids: Vec<Uuid> = rows.iter().map(|r| r.user.id).collect();
    assert_eq!(ids, vec![made[0].id, made[2].id]);
    assert!(rows[0].totp_enabled);
    assert_eq!(rows[0].passkey_count, 2);
    assert_eq!(rows[0].recovery_codes_remaining, 3);
    assert!(!rows[1].totp_enabled);
    assert_eq!(rows[1].passkey_count, 0);

    let (rows, total) = users::list(&pool, &filter(true, None, 1, 50))
        .await
        .unwrap();
    assert_eq!(total, 3, "disabled included, deleted never");
    assert_eq!(rows.len(), 3);

    let (rows, total) = users::list(&pool, &filter(true, Some(GlobalRole::Admin), 1, 50))
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(rows[0].user.id, made[2].id);

    // Paging: page 2 of size 2 holds the third row; total stays the full count.
    let (rows, total) = users::list(&pool, &filter(true, None, 2, 2)).await.unwrap();
    assert_eq!(total, 3);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].user.id, made[2].id);

    // Search by e-mail and display name too; a wildcard-only query matches nothing literal.
    let email_q = made[0].email.clone().unwrap();
    let (rows, _) = users::list(
        &pool,
        &UserFilter {
            q: Some(email_q),
            ..filter(true, None, 1, 50)
        },
    )
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    let (rows, _) = users::list(
        &pool,
        &UserFilter {
            q: Some(format!("{marker}%")),
            ..filter(true, None, 1, 50)
        },
    )
    .await
    .unwrap();
    assert!(rows.is_empty(), "% in q is literal");

    // get_with_credentials
    let g = users::get_with_credentials(&pool, made[0].id)
        .await
        .unwrap()
        .unwrap();
    assert!(g.totp_enabled);
    assert_eq!(g.passkey_count, 2);
    assert_eq!(g.recovery_codes_remaining, 3);
    assert!(
        users::get_with_credentials(&pool, made[3].id)
            .await
            .unwrap()
            .is_none(),
        "deleted"
    );
    assert!(
        users::get_with_credentials(&pool, Uuid::new_v4())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn users_update_fields_and_errors() {
    let Some(pool) = pool().await else { return };
    let mut conn = pool.acquire().await.unwrap();
    let u = insert_user(&mut conn, "up", GlobalRole::User).await;
    let other = insert_user(&mut conn, "up", GlobalRole::User).await;

    // Empty patch is a no-op.
    let r = users::update(&mut conn, u.id, &UserPatch::default())
        .await
        .unwrap();
    assert_eq!(r.before.updated_at, r.after.updated_at);
    assert!(!r.role_changed() && !r.disabled_changed());

    let r = users::update(
        &mut conn,
        u.id,
        &UserPatch {
            display_name: Some("New Name".into()),
            email: Some(None),
            locale: Some(Locale::Cs),
            password_change_required: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r.after.display_name, "New Name");
    assert_eq!(r.after.email, None);
    assert_eq!(r.after.locale, "cs");
    assert!(!r.after.password_change_required);
    assert_eq!(r.before.display_name, u.display_name);

    // E-mail taken by another user.
    let e = users::update(
        &mut conn,
        u.id,
        &UserPatch {
            email: Some(other.email.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(field(&e), ("email".into(), "taken".into()));

    // Disable keeps the first timestamp; enable clears it.
    let d1 = users::update(
        &mut conn,
        u.id,
        &UserPatch {
            disabled: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(d1.disabled_changed());
    let d2 = users::update(
        &mut conn,
        u.id,
        &UserPatch {
            disabled: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(d1.after.disabled_at, d2.after.disabled_at);
    assert!(!d2.disabled_changed());
    let en = users::update(
        &mut conn,
        u.id,
        &UserPatch {
            disabled: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(en.after.disabled_at.is_none());

    // Missing and deleted users are not found.
    let e = users::update(&mut conn, Uuid::new_v4(), &UserPatch::default())
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
    users::soft_delete(&mut conn, other.id).await.unwrap();
    let e = users::update(&mut conn, other.id, &UserPatch::default())
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
}

#[tokio::test]
async fn users_promotion_removes_memberships() {
    let Some(pool) = pool().await else { return };
    let mut conn = pool.acquire().await.unwrap();
    let admin = insert_user(&mut conn, "pa", GlobalRole::Admin).await;
    let u = insert_user(&mut conn, "pu", GlobalRole::User).await;
    let p1 = projects::insert(&mut conn, &new_project("pr", admin.id, None))
        .await
        .unwrap();
    let p2 = projects::insert(&mut conn, &new_project("pr", admin.id, None))
        .await
        .unwrap();
    members::upsert(&mut conn, p1.id, u.id, MemberLevel::Reader, admin.id)
        .await
        .unwrap();
    members::upsert(&mut conn, p2.id, u.id, MemberLevel::Resolver, admin.id)
        .await
        .unwrap();

    // The database refuses a promotion that bypasses the repository.
    let mut tx = conn.begin().await.unwrap();
    let err = sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(u.id)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(app_core::error::is_check_violation(
        &err,
        Some("users_admin_no_memberships")
    ));
    tx.rollback().await.unwrap();

    let r = users::update(
        &mut conn,
        u.id,
        &UserPatch {
            role: Some(GlobalRole::Admin),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(r.role_changed());
    assert_eq!(r.after.role, "admin");
    let mut removed = r.removed_memberships.clone();
    removed.sort_by_key(|m| m.project_id);
    let mut expected = vec![
        members::RemovedMembership {
            project_id: p1.id,
            level: MemberLevel::Reader,
        },
        members::RemovedMembership {
            project_id: p2.id,
            level: MemberLevel::Resolver,
        },
    ];
    expected.sort_by_key(|m| m.project_id);
    assert_eq!(removed, expected);
    assert_eq!(count(&mut conn, "project_members", u.id).await, 0);

    // Demotion back to user removes nothing and keeps working.
    let r = users::update(
        &mut conn,
        u.id,
        &UserPatch {
            role: Some(GlobalRole::User),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(r.removed_memberships.is_empty());
    assert_eq!(r.after.role, "user");
}

#[tokio::test]
async fn bootstrap_admin_is_protected() {
    let Some(pool) = pool().await else { return };
    let boot = bootstrap_admin(&pool).await;
    let mut conn = pool.acquire().await.unwrap();

    // Only one bootstrap admin.
    let mut second = new_user("boot", GlobalRole::Admin);
    second.is_bootstrap_admin = true;
    let e = users::insert(&mut conn, &second).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::Conflict);

    for patch in [
        UserPatch {
            role: Some(GlobalRole::User),
            ..Default::default()
        },
        UserPatch {
            disabled: Some(true),
            ..Default::default()
        },
    ] {
        let e = users::update(&mut conn, boot.id, &patch).await.unwrap_err();
        assert_eq!(code(&e), ErrorCode::BootstrapAdminProtected);
    }
    let e = users::soft_delete(&mut conn, boot.id).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::BootstrapAdminProtected);

    // Harmless updates still work.
    users::update(
        &mut conn,
        boot.id,
        &UserPatch {
            disabled: Some(false),
            locale: Some(Locale::En),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // The database trigger blocks every bypass, each in a rolled-back transaction.
    for sql in [
        "UPDATE users SET disabled_at = now() WHERE id = $1",
        "UPDATE users SET deleted_at = now() WHERE id = $1",
        "UPDATE users SET is_bootstrap_admin = false WHERE id = $1",
        "UPDATE users SET is_bootstrap_admin = false, role = 'user' WHERE id = $1",
        "DELETE FROM users WHERE id = $1",
    ] {
        let mut tx = conn.begin().await.unwrap();
        let err = sqlx::query(sql)
            .bind(boot.id)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert!(
            app_core::error::is_check_violation(
                &err,
                Some(app_core::error::BOOTSTRAP_ADMIN_CONSTRAINT)
            ),
            "{sql}: {err:?}"
        );
        assert_eq!(
            code(&app_core::error::map_bootstrap_admin(err)),
            ErrorCode::BootstrapAdminProtected
        );
        tx.rollback().await.unwrap();
    }
}

#[tokio::test]
async fn last_active_admin_rules() {
    let Some(pool) = pool().await else { return };
    let ring = keyring();
    let mut conn = pool.acquire().await.unwrap();
    let mut tx = conn.begin().await.unwrap();

    let target = insert_user(&mut tx, "la", GlobalRole::Admin).await;
    add_totp(&mut tx, &ring, target.id, true).await;
    // Inside this (rolled back) transaction, make every other admin inactive by removing their
    // TOTP, so the count is deterministic despite other tests sharing the database.
    sqlx::query(
        "DELETE FROM totp_credentials t USING users u
         WHERE t.user_id = u.id AND u.role = 'admin' AND u.id <> $1",
    )
    .bind(target.id)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(users::count_active_admins(&mut tx).await.unwrap(), 1);
    assert!(users::is_active_admin(&mut tx, target.id).await.unwrap());
    let e = users::ensure_not_last_active_admin(&mut tx, target.id)
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::LastAdmin);

    // Admins that are disabled, deleted or without confirmed TOTP do not count.
    let disabled = insert_user(&mut tx, "la", GlobalRole::Admin).await;
    add_totp(&mut tx, &ring, disabled.id, true).await;
    users::update(
        &mut tx,
        disabled.id,
        &UserPatch {
            disabled: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let unconfirmed = insert_user(&mut tx, "la", GlobalRole::Admin).await;
    add_totp(&mut tx, &ring, unconfirmed.id, false).await;
    let deleted = insert_user(&mut tx, "la", GlobalRole::Admin).await;
    add_totp(&mut tx, &ring, deleted.id, true).await;
    users::soft_delete(&mut tx, deleted.id).await.unwrap();
    assert_eq!(users::count_active_admins(&mut tx).await.unwrap(), 1);
    assert!(!users::is_active_admin(&mut tx, disabled.id).await.unwrap());
    assert!(
        !users::is_active_admin(&mut tx, unconfirmed.id)
            .await
            .unwrap()
    );

    // A non-active target is never "the last admin".
    users::ensure_not_last_active_admin(&mut tx, unconfirmed.id)
        .await
        .unwrap();

    // A second active admin lifts the restriction.
    let second = insert_user(&mut tx, "la", GlobalRole::Admin).await;
    add_totp(&mut tx, &ring, second.id, true).await;
    assert_eq!(users::count_active_admins(&mut tx).await.unwrap(), 2);
    users::ensure_not_last_active_admin(&mut tx, target.id)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn soft_delete_removes_credentials_secrets_sessions_and_memberships() {
    let Some(pool) = pool().await else { return };
    let ring = keyring();
    let mut conn = pool.acquire().await.unwrap();
    let admin = insert_user(&mut conn, "sa", GlobalRole::Admin).await;
    let u = insert_user(&mut conn, "sd", GlobalRole::User).await;
    add_password(&mut conn, u.id).await;
    let secret = add_totp(&mut conn, &ring, u.id, true).await;
    add_recovery_codes(&mut conn, u.id, 2, 1).await;
    add_passkey(&mut conn, u.id).await;
    add_challenge(&mut conn, u.id, "register").await;
    let session = add_session(&mut conn, u.id).await;
    let p = projects::insert(&mut conn, &new_project("sd", admin.id, None))
        .await
        .unwrap();
    members::upsert(&mut conn, p.id, u.id, MemberLevel::Reader, admin.id)
        .await
        .unwrap();

    let d = users::soft_delete(&mut conn, u.id).await.unwrap();
    assert_eq!(d.user.id, u.id);
    assert!(d.credentials.password);
    assert!(d.credentials.totp);
    assert_eq!(d.credentials.recovery_codes, 3);
    assert_eq!(d.credentials.passkeys, 1);
    assert_eq!(d.credentials.webauthn_challenges, 1);
    assert_eq!(d.sessions_revoked, 1);
    assert_eq!(
        d.removed_memberships,
        vec![members::RemovedMembership {
            project_id: p.id,
            level: MemberLevel::Reader
        }]
    );

    assert!(
        !secret_exists(&mut conn, secret).await,
        "no orphaned secret"
    );
    for table in [
        "password_credentials",
        "totp_credentials",
        "recovery_codes",
        "passkey_credentials",
        "webauthn_challenges",
        "project_members",
    ] {
        assert_eq!(count(&mut conn, table, u.id).await, 0, "{table}");
    }
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM sessions WHERE id = $1")
            .bind(session)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert!(revoked);
    let (deleted, disabled): (bool, bool) = sqlx::query_as(
        "SELECT deleted_at IS NOT NULL, disabled_at IS NOT NULL FROM users WHERE id = $1",
    )
    .bind(u.id)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert!(deleted && disabled);

    // Twice: not found. Missing: not found.
    let e = users::soft_delete(&mut conn, u.id).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
    let e = users::soft_delete(&mut conn, Uuid::new_v4())
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);

    // A deleted user cannot be made a member, by the repository or behind its back.
    let e = members::upsert(&mut conn, p.id, u.id, MemberLevel::Reader, admin.id)
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
    let err = sqlx::query(
        "INSERT INTO project_members (project_id, user_id, level) VALUES ($1, $2, 'reader')",
    )
    .bind(p.id)
    .bind(u.id)
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert!(app_core::error::is_check_violation(
        &err,
        Some("project_members_user_role")
    ));
}

// ------------------------------------------------------------------------------------------------
// credentials and secret cleanup
// ------------------------------------------------------------------------------------------------

#[tokio::test]
async fn credential_deletion_never_orphans_secrets() {
    let Some(pool) = pool().await else { return };
    let ring = keyring();
    let mut conn = pool.acquire().await.unwrap();

    // delete_totp: TOTP + secret only; recovery codes stay.
    let u = insert_user(&mut conn, "cr", GlobalRole::User).await;
    let s1 = add_totp(&mut conn, &ring, u.id, false).await;
    add_recovery_codes(&mut conn, u.id, 2, 0).await;
    assert!(credentials::delete_totp(&mut conn, u.id).await.unwrap());
    assert!(!secret_exists(&mut conn, s1).await);
    assert_eq!(count(&mut conn, "recovery_codes", u.id).await, 2);
    assert!(!credentials::delete_totp(&mut conn, u.id).await.unwrap());

    // delete_totp_and_recovery_codes (TOTP disable).
    let s2 = add_totp(&mut conn, &ring, u.id, true).await;
    assert!(
        credentials::delete_totp_and_recovery_codes(&mut conn, u.id)
            .await
            .unwrap()
    );
    assert!(!secret_exists(&mut conn, s2).await);
    assert_eq!(count(&mut conn, "recovery_codes", u.id).await, 0);
    assert!(
        !credentials::delete_totp_and_recovery_codes(&mut conn, u.id)
            .await
            .unwrap()
    );

    // delete_mfa keeps the password.
    add_password(&mut conn, u.id).await;
    let s3 = add_totp(&mut conn, &ring, u.id, true).await;
    add_recovery_codes(&mut conn, u.id, 1, 1).await;
    add_passkey(&mut conn, u.id).await;
    add_challenge(&mut conn, u.id, "second_factor").await;
    let r = credentials::delete_mfa(&mut conn, u.id).await.unwrap();
    assert_eq!(
        r,
        credentials::RemovedCredentials {
            password: false,
            totp: true,
            recovery_codes: 2,
            passkeys: 1,
            webauthn_challenges: 1,
        }
    );
    assert!(!secret_exists(&mut conn, s3).await);
    assert_eq!(count(&mut conn, "password_credentials", u.id).await, 1);

    // Re-pointing a TOTP credential to a new secret deletes the old one.
    let s4 = add_totp(&mut conn, &ring, u.id, true).await;
    let s5 = secrets::create(
        &mut conn,
        &ring,
        SecretPurpose::TotpSeed,
        b"another-seed-value",
    )
    .await
    .unwrap();
    sqlx::query("UPDATE totp_credentials SET secret_id = $2 WHERE user_id = $1")
        .bind(u.id)
        .bind(s5)
        .execute(&mut *conn)
        .await
        .unwrap();
    assert!(!secret_exists(&mut conn, s4).await);
    assert!(secret_exists(&mut conn, s5).await);

    // A secret still referenced cannot be deleted directly (FK restrict).
    assert!(secrets::delete(&mut conn, s5).await.is_err());

    // Hard delete of the owner (ON DELETE CASCADE) also removes the secret.
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(u.id)
        .execute(&mut *conn)
        .await
        .unwrap();
    assert!(!secret_exists(&mut conn, s5).await);
}

// ------------------------------------------------------------------------------------------------
// projects
// ------------------------------------------------------------------------------------------------

#[tokio::test]
async fn projects_crud_and_visibility() {
    let Some(pool) = pool().await else { return };
    let ring = keyring();
    let mut conn = pool.acquire().await.unwrap();
    let admin = insert_user(&mut conn, "pa", GlobalRole::Admin).await;
    let member = insert_user(&mut conn, "pm", GlobalRole::User).await;
    let outsider = insert_user(&mut conn, "po", GlobalRole::User).await;
    let cred = gh::insert(
        &mut conn,
        &ring,
        &format!("cred-{}", uniq()),
        "",
        "github_pat_0123456789abcdef",
        None,
        admin.id,
    )
    .await
    .unwrap();

    let marker = format!("vis{}", uniq());
    let mut a = new_project(&marker, admin.id, Some(cred.id));
    a.name = format!("{marker} alpha");
    let a = projects::insert(&mut conn, &a).await.unwrap();
    let mut b = new_project(&marker, admin.id, None);
    b.name = format!("{marker} beta");
    let b = projects::insert(&mut conn, &b).await.unwrap();
    let mut c = new_project(&marker, admin.id, None);
    c.name = format!("{marker} gamma");
    let c = projects::insert(&mut conn, &c).await.unwrap();
    assert_eq!(a.github_credential_id, Some(cred.id));

    // Slug taken; unknown credential.
    let mut dup = new_project(&marker, admin.id, None);
    dup.slug = a.slug.clone();
    let e = projects::insert(&mut conn, &dup).await.unwrap_err();
    assert_eq!(field(&e), ("slug".into(), "taken".into()));
    let e = projects::insert(
        &mut conn,
        &new_project(&marker, admin.id, Some(Uuid::new_v4())),
    )
    .await
    .unwrap_err();
    assert_eq!(
        field(&e),
        ("github_credential_id".into(), "not_found".into())
    );

    members::upsert(&mut conn, a.id, member.id, MemberLevel::Resolver, admin.id)
        .await
        .unwrap();
    members::upsert(&mut conn, b.id, member.id, MemberLevel::Reader, admin.id)
        .await
        .unwrap();

    // Admin scope sees all three (ordered by name) with the credential name.
    let (all, total) = projects::list(&pool, ProjectScope::All, Some(&marker), 1, 50)
        .await
        .unwrap();
    assert_eq!(total, 3);
    let ids: Vec<Uuid> = all.iter().map(|v| v.project.id).collect();
    assert_eq!(ids, vec![a.id, b.id, c.id]);
    assert_eq!(
        all[0].github_credential_name.as_deref(),
        Some(cred.name.as_str())
    );
    assert!(all.iter().all(|v| v.member_level.is_none()));

    // Member scope sees only memberships, with levels.
    let (mine, total) = projects::list(
        &pool,
        ProjectScope::MemberOf(member.id),
        Some(&marker),
        1,
        50,
    )
    .await
    .unwrap();
    assert_eq!(total, 2);
    assert_eq!(mine[0].project.id, a.id);
    assert_eq!(mine[0].member_level, Some(MemberLevel::Resolver));
    assert_eq!(mine[1].member_level, Some(MemberLevel::Reader));
    let (none, total) = projects::list(
        &pool,
        ProjectScope::MemberOf(outsider.id),
        Some(&marker),
        1,
        50,
    )
    .await
    .unwrap();
    assert_eq!(total, 0);
    assert!(none.is_empty());

    // Paging and search on the slug.
    let (page2, total) = projects::list(&pool, ProjectScope::All, Some(&marker), 2, 2)
        .await
        .unwrap();
    assert_eq!(total, 3);
    assert_eq!(page2.len(), 1);
    assert_eq!(page2[0].project.id, c.id);
    let (by_slug, _) = projects::list(&pool, ProjectScope::All, Some(&c.slug), 1, 50)
        .await
        .unwrap();
    assert_eq!(by_slug.len(), 1);

    // get respects the scope.
    assert!(
        projects::get(&pool, a.id, ProjectScope::All)
            .await
            .unwrap()
            .is_some()
    );
    let g = projects::get(&pool, a.id, ProjectScope::MemberOf(member.id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(g.member_level, Some(MemberLevel::Resolver));
    assert!(
        projects::get(&pool, c.id, ProjectScope::MemberOf(member.id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        projects::get(&pool, a.id, ProjectScope::MemberOf(outsider.id))
            .await
            .unwrap()
            .is_none()
    );

    // A disabled member loses visibility.
    users::update(
        &mut conn,
        member.id,
        &UserPatch {
            disabled: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        projects::get(&pool, a.id, ProjectScope::MemberOf(member.id))
            .await
            .unwrap()
            .is_none()
    );
    users::update(
        &mut conn,
        member.id,
        &UserPatch {
            disabled: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Update: before/after, nullable fields, unknown credential, no-op.
    let ch = projects::update(
        &mut conn,
        a.id,
        &ProjectPatch {
            name: Some(format!("{marker} alpha2")),
            stage_url: Some(None),
            github_credential_id: Some(None),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(ch.before.name, a.name);
    assert_eq!(ch.after.name, format!("{marker} alpha2"));
    assert_eq!(ch.after.stage_url, None);
    assert_eq!(ch.after.github_credential_id, None);
    assert_eq!(ch.after.slug, a.slug, "slug is immutable");
    let e = projects::update(
        &mut conn,
        a.id,
        &ProjectPatch {
            github_credential_id: Some(Some(Uuid::new_v4())),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        field(&e),
        ("github_credential_id".into(), "not_found".into())
    );
    let noop = projects::update(&mut conn, a.id, &ProjectPatch::default())
        .await
        .unwrap();
    assert_eq!(noop.before.updated_at, noop.after.updated_at);

    // Archive hides the project everywhere.
    let archived = projects::archive(&mut conn, b.id).await.unwrap();
    assert!(archived.archived_at.is_some());
    let e = projects::archive(&mut conn, b.id).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
    let (all, total) = projects::list(&pool, ProjectScope::All, Some(&marker), 1, 50)
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert!(all.iter().all(|v| v.project.id != b.id));
    assert!(
        projects::get(&pool, b.id, ProjectScope::All)
            .await
            .unwrap()
            .is_none()
    );
    assert!(projects::find_active(&pool, b.id).await.unwrap().is_none());
    assert_eq!(
        members::level_for(&pool, b.id, member.id).await.unwrap(),
        None
    );
    assert!(members::list(&pool, b.id).await.unwrap().is_empty());
    let e = projects::update(&mut conn, b.id, &ProjectPatch::default())
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
    let e = projects::update(&mut conn, Uuid::new_v4(), &ProjectPatch::default())
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
}

// ------------------------------------------------------------------------------------------------
// members
// ------------------------------------------------------------------------------------------------

#[tokio::test]
async fn members_upsert_list_remove() {
    let Some(pool) = pool().await else { return };
    let mut conn = pool.acquire().await.unwrap();
    let admin = insert_user(&mut conn, "ma", GlobalRole::Admin).await;
    let admin2 = insert_user(&mut conn, "ma", GlobalRole::Admin).await;
    let mut ua = new_user("x", GlobalRole::User);
    ua.username = format!("a{}", uniq());
    let ua = users::insert(&mut conn, &ua).await.unwrap();
    let mut ub = new_user("x", GlobalRole::User);
    ub.username = format!("b{}", uniq());
    let ub = users::insert(&mut conn, &ub).await.unwrap();
    let p = projects::insert(&mut conn, &new_project("mem", admin.id, None))
        .await
        .unwrap();

    let (prev, row) = members::upsert(&mut conn, p.id, ub.id, MemberLevel::Reader, admin.id)
        .await
        .unwrap();
    assert_eq!(prev, None);
    assert_eq!(row.level, "reader");
    assert_eq!(row.username, ub.username);
    assert_eq!(row.added_by, Some(admin.id));
    assert_eq!(
        row.added_by_username.as_deref(),
        Some(admin.username.as_str())
    );

    // Idempotent upsert reports the previous level and keeps the original added_by.
    let (prev, row) = members::upsert(&mut conn, p.id, ub.id, MemberLevel::Resolver, admin2.id)
        .await
        .unwrap();
    assert_eq!(prev, Some(MemberLevel::Reader));
    assert_eq!(row.level, "resolver");
    assert_eq!(row.added_by, Some(admin.id));
    let (prev, _) = members::upsert(&mut conn, p.id, ub.id, MemberLevel::Resolver, admin2.id)
        .await
        .unwrap();
    assert_eq!(prev, Some(MemberLevel::Resolver));

    members::upsert(&mut conn, p.id, ua.id, MemberLevel::Reader, admin.id)
        .await
        .unwrap();
    let list = members::list(&pool, p.id).await.unwrap();
    let names: Vec<&str> = list.iter().map(|m| m.username.as_str()).collect();
    assert_eq!(names, vec![ua.username.as_str(), ub.username.as_str()]);
    assert_eq!(
        members::level_for(&pool, p.id, ub.id).await.unwrap(),
        Some(MemberLevel::Resolver)
    );

    // Admin target.
    let e = members::upsert(&mut conn, p.id, admin2.id, MemberLevel::Reader, admin.id)
        .await
        .unwrap_err();
    assert_eq!(field(&e), ("user_id".into(), "admin_has_access".into()));
    // The trigger refuses admins behind the repository's back.
    let err = sqlx::query(
        "INSERT INTO project_members (project_id, user_id, level) VALUES ($1, $2, 'reader')",
    )
    .bind(p.id)
    .bind(admin2.id)
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert!(app_core::error::is_check_violation(
        &err,
        Some("project_members_user_role")
    ));

    // Missing user, missing project, disabled user.
    let e = members::upsert(
        &mut conn,
        p.id,
        Uuid::new_v4(),
        MemberLevel::Reader,
        admin.id,
    )
    .await
    .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
    let e = members::upsert(
        &mut conn,
        Uuid::new_v4(),
        ua.id,
        MemberLevel::Reader,
        admin.id,
    )
    .await
    .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
    let disabled = insert_user(&mut conn, "md", GlobalRole::User).await;
    users::update(
        &mut conn,
        disabled.id,
        &UserPatch {
            disabled: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let e = members::upsert(&mut conn, p.id, disabled.id, MemberLevel::Reader, admin.id)
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);

    // Remove.
    assert_eq!(
        members::remove(&mut conn, p.id, ub.id).await.unwrap(),
        Some(MemberLevel::Resolver)
    );
    assert_eq!(members::remove(&mut conn, p.id, ub.id).await.unwrap(), None);
    assert_eq!(members::level_for(&pool, p.id, ub.id).await.unwrap(), None);

    // Archived project: upsert refused.
    projects::archive(&mut conn, p.id).await.unwrap();
    let e = members::upsert(&mut conn, p.id, ub.id, MemberLevel::Reader, admin.id)
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);

    // remove_all_for_user
    let p2 = projects::insert(&mut conn, &new_project("mem", admin.id, None))
        .await
        .unwrap();
    members::upsert(&mut conn, p2.id, ub.id, MemberLevel::Reader, admin.id)
        .await
        .unwrap();
    let removed = members::remove_all_for_user(&mut conn, ub.id)
        .await
        .unwrap();
    assert_eq!(
        removed,
        vec![members::RemovedMembership {
            project_id: p2.id,
            level: MemberLevel::Reader
        }]
    );
    assert!(
        members::remove_all_for_user(&mut conn, ub.id)
            .await
            .unwrap()
            .is_empty()
    );
}

// ------------------------------------------------------------------------------------------------
// GitHub credentials
// ------------------------------------------------------------------------------------------------

async fn token_secret(conn: &mut PgConnection, id: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT token_secret_id FROM github_credentials WHERE id = $1")
        .bind(id)
        .fetch_one(conn)
        .await
        .unwrap()
}

#[tokio::test]
async fn github_credentials_lifecycle() {
    let Some(pool) = pool().await else { return };
    let ring = keyring();
    let mut conn = pool.acquire().await.unwrap();
    let admin = insert_user(&mut conn, "ga", GlobalRole::Admin).await;
    let name = format!("cred-{}", uniq());
    let expires = time::OffsetDateTime::now_utc() + time::Duration::days(30);
    let row = gh::insert(
        &mut conn,
        &ring,
        &name,
        "desc",
        "github_pat_firsttoken1234",
        Some(expires),
        admin.id,
    )
    .await
    .unwrap();
    assert_eq!(row.token_hint, "1234");
    assert_eq!(row.check_status, "unchecked");
    assert_eq!(row.created_by, Some(admin.id));
    assert_eq!(
        gh::reveal_token(&mut conn, &ring, row.id).await.unwrap(),
        "github_pat_firsttoken1234"
    );

    // Name unique case-insensitively; the failed insert leaves no secret behind. A
    // repeatable-read snapshot makes the secret count independent of parallel tests.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .unwrap();
    let secrets_before: i64 = sqlx::query_scalar("SELECT count(*) FROM secrets")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let e = gh::insert(
        &mut tx,
        &ring,
        &name.to_uppercase(),
        "",
        "github_pat_othertoken9999",
        None,
        admin.id,
    )
    .await
    .unwrap_err();
    assert_eq!(field(&e), ("name".into(), "taken".into()));
    // The savepoint was rolled back: the outer transaction is still usable and holds no secret.
    let secrets_after: i64 = sqlx::query_scalar("SELECT count(*) FROM secrets")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(secrets_after, secrets_before);
    tx.rollback().await.unwrap();

    // View: project count (non-archived only) and creator.
    let p = projects::insert(&mut conn, &new_project("gh", admin.id, Some(row.id)))
        .await
        .unwrap();
    let archived = projects::insert(&mut conn, &new_project("gh", admin.id, Some(row.id)))
        .await
        .unwrap();
    projects::archive(&mut conn, archived.id).await.unwrap();
    let v = gh::get(&pool, row.id).await.unwrap().unwrap();
    assert_eq!(v.project_count, 1);
    assert_eq!(
        v.created_by_username.as_deref(),
        Some(admin.username.as_str())
    );
    assert!(
        gh::list(&pool)
            .await
            .unwrap()
            .iter()
            .any(|v| v.row.id == row.id)
    );
    assert!(gh::get(&pool, Uuid::new_v4()).await.unwrap().is_none());

    // Update without token keeps the secret and the check status.
    sqlx::query(
        "UPDATE github_credentials SET check_status = 'ok', last_checked_at = now() WHERE id = $1",
    )
    .bind(row.id)
    .execute(&mut *conn)
    .await
    .unwrap();
    let old_secret = token_secret(&mut conn, row.id).await;
    let ch = gh::update(
        &mut conn,
        &ring,
        row.id,
        &GithubCredentialPatch {
            name: Some(format!("{name}-renamed")),
            expires_at: Some(None),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(ch.before.name, name);
    assert_eq!(ch.after.name, format!("{name}-renamed"));
    assert_eq!(ch.after.expires_at, None);
    assert_eq!(ch.after.description, "desc");
    assert_eq!(ch.after.check_status, "ok");
    assert_eq!(ch.after.token_secret_id, old_secret);

    // Token replacement: new secret, old one deleted, hint and check reset.
    let ch = gh::update(
        &mut conn,
        &ring,
        row.id,
        &GithubCredentialPatch {
            token: Some("github_pat_secondtokenABCD".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_ne!(ch.after.token_secret_id, old_secret);
    assert!(
        !secret_exists(&mut conn, old_secret).await,
        "old token secret deleted"
    );
    assert_eq!(ch.after.token_hint, "ABCD");
    assert_eq!(ch.after.check_status, "unchecked");
    assert!(ch.after.last_checked_at.is_none());
    assert_eq!(
        gh::reveal_token(&mut conn, &ring, row.id).await.unwrap(),
        "github_pat_secondtokenABCD"
    );

    // Name collision on update.
    let other = gh::insert(
        &mut conn,
        &ring,
        &format!("cred-{}", uniq()),
        "",
        "github_pat_thirdtoken0000",
        None,
        admin.id,
    )
    .await
    .unwrap();
    let e = gh::update(
        &mut conn,
        &ring,
        other.id,
        &GithubCredentialPatch {
            name: Some(ch.after.name.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(field(&e), ("name".into(), "taken".into()));
    let e = gh::update(
        &mut conn,
        &ring,
        Uuid::new_v4(),
        &GithubCredentialPatch::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);

    // Delete: refused while an active project uses it.
    let e = gh::delete(&mut conn, row.id).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::Conflict);
    // FK restrict also guards a direct delete.
    let mut tx = conn.begin().await.unwrap();
    let err = sqlx::query("DELETE FROM github_credentials WHERE id = $1")
        .bind(row.id)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(app_core::error::is_foreign_key_violation(&err));
    tx.rollback().await.unwrap();

    // Once only an archived project references it, delete detaches that project and removes
    // the credential together with its secret.
    projects::update(
        &mut conn,
        p.id,
        &ProjectPatch {
            github_credential_id: Some(None),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let secret = token_secret(&mut conn, row.id).await;
    let deleted = gh::delete(&mut conn, row.id).await.unwrap();
    assert_eq!(deleted.id, row.id);
    assert!(
        !secret_exists(&mut conn, secret).await,
        "token secret deleted"
    );
    let detached: Option<Uuid> =
        sqlx::query_scalar("SELECT github_credential_id FROM projects WHERE id = $1")
            .bind(archived.id)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(detached, None);
    let e = gh::delete(&mut conn, row.id).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
    let e = gh::reveal_token(&mut conn, &ring, row.id)
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotFound);
}

// ------------------------------------------------------------------------------------------------
// audit log
// ------------------------------------------------------------------------------------------------

#[tokio::test]
async fn audit_list_filters_and_cursor() {
    let Some(pool) = pool().await else { return };
    let ctx = RequestContext {
        ip: Some("10.1.2.3".parse().unwrap()),
        user_agent: Some("ua".into()),
        request_id: Some("req-1".into()),
    };
    let target = Uuid::new_v4().to_string();
    let actor_id = Uuid::new_v4();
    let actor = Actor::user(actor_id, "auditor");
    let acts = [
        actions::PROJECT_CREATED,
        actions::PROJECT_MEMBER_SET,
        actions::PROJECT_MEMBER_REMOVED,
        actions::USER_CREATED,
        actions::GITHUB_CREDENTIAL_CREATED,
    ];
    let mut ids = Vec::new();
    for (i, a) in acts.into_iter().enumerate() {
        let who = if i == 3 {
            Actor::system()
        } else {
            actor.clone()
        };
        let ev = AuditEvent::new(who, a)
            .target("project", &target)
            .outcome(if i == 2 {
                AuditOutcome::Denied
            } else {
                AuditOutcome::Success
            })
            .summary(serde_json::json!({"n": i}));
        ids.push(audit::record(&pool, &ctx, &ev).await.unwrap());
    }
    let base = AuditListQuery {
        target_type: Some("project".into()),
        target_id: Some(target.clone()),
        ..Default::default()
    };

    // All, newest first, fields mapped.
    let r = audit::list(&pool, &base).await.unwrap();
    assert_eq!(r.items.len(), 5);
    assert_eq!(r.next_before_id, None);
    let got: Vec<i64> = r.items.iter().map(|e| e.id).collect();
    let mut expected = ids.clone();
    expected.reverse();
    assert_eq!(got, expected);
    let first = r.items.last().unwrap();
    assert_eq!(first.action, actions::PROJECT_CREATED);
    assert_eq!(first.actor.user_id, Some(actor_id));
    assert_eq!(first.actor.label.as_deref(), Some("auditor"));
    assert_eq!(first.ip.as_deref(), Some("10.1.2.3"));
    assert_eq!(first.user_agent.as_deref(), Some("ua"));
    assert_eq!(first.request_id.as_deref(), Some("req-1"));
    assert_eq!(first.summary, serde_json::json!({"n": 0}));
    assert_eq!(r.items[2].outcome, AuditOutcome::Denied);
    assert_eq!(r.items[1].actor.kind, api_types::audit::ActorKind::System);

    // Action: prefix vs exact; LIKE wildcards are literal.
    let q = |action: &str| AuditListQuery {
        action: Some(action.into()),
        ..base.clone()
    };
    assert_eq!(
        audit::list(&pool, &q("project."))
            .await
            .unwrap()
            .items
            .len(),
        3
    );
    assert_eq!(
        audit::list(&pool, &q("project.member."))
            .await
            .unwrap()
            .items
            .len(),
        2
    );
    assert_eq!(
        audit::list(&pool, &q(actions::PROJECT_CREATED))
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        audit::list(&pool, &q("project")).await.unwrap().items.len(),
        0
    );
    assert_eq!(audit::list(&pool, &q("%.")).await.unwrap().items.len(), 0);
    assert_eq!(
        audit::list(&pool, &q("github_credential."))
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        audit::list(&pool, &q("github%credential."))
            .await
            .unwrap()
            .items
            .len(),
        0
    );

    // Actor filter.
    let r = audit::list(
        &pool,
        &AuditListQuery {
            actor_id: Some(actor_id),
            ..base.clone()
        },
    )
    .await
    .unwrap();
    assert_eq!(r.items.len(), 4);

    // Keyset paging with limit 2.
    let mut seen = Vec::new();
    let mut before = None;
    loop {
        let r = audit::list(
            &pool,
            &AuditListQuery {
                limit: Some(2),
                before_id: before,
                ..base.clone()
            },
        )
        .await
        .unwrap();
        assert!(r.items.len() <= 2);
        seen.extend(r.items.iter().map(|e| e.id));
        match r.next_before_id {
            Some(n) => {
                assert_eq!(Some(&n), seen.last());
                before = Some(n);
            }
            None => break,
        }
    }
    assert_eq!(seen, expected);

    // Time window.
    let now = time::OffsetDateTime::now_utc();
    let future = AuditListQuery {
        from: Some(now + time::Duration::hours(1)),
        ..base.clone()
    };
    assert!(audit::list(&pool, &future).await.unwrap().items.is_empty());
    let past = AuditListQuery {
        to: Some(now - time::Duration::hours(1)),
        ..base.clone()
    };
    assert!(audit::list(&pool, &past).await.unwrap().items.is_empty());
    let window = AuditListQuery {
        from: Some(now - time::Duration::hours(1)),
        to: Some(now + time::Duration::hours(1)),
        ..base.clone()
    };
    assert_eq!(audit::list(&pool, &window).await.unwrap().items.len(), 5);

    // Limit is clamped (0 -> 1).
    let r = audit::list(
        &pool,
        &AuditListQuery {
            limit: Some(0),
            ..base.clone()
        },
    )
    .await
    .unwrap();
    assert_eq!(r.items.len(), 1);
    assert!(r.next_before_id.is_some());

    // Append-only: UPDATE, DELETE and TRUNCATE are refused (each in a rolled-back transaction,
    // so a broken trigger could not wipe the shared test database).
    let mut conn = pool.acquire().await.unwrap();
    for sql in [
        "UPDATE audit_log SET outcome = 'failure' WHERE id = $1",
        "DELETE FROM audit_log WHERE id = $1",
    ] {
        let mut tx = conn.begin().await.unwrap();
        assert!(
            sqlx::query(sql)
                .bind(ids[0])
                .execute(&mut *tx)
                .await
                .is_err(),
            "{sql}"
        );
        tx.rollback().await.unwrap();
    }
    let mut tx = conn.begin().await.unwrap();
    assert!(
        sqlx::query("TRUNCATE audit_log")
            .execute(&mut *tx)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    let r = audit::list(&pool, &base).await.unwrap();
    assert_eq!(r.items.len(), 5);
    assert_eq!(r.items[4].outcome, AuditOutcome::Success);
}
