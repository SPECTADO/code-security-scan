//! Shared fixtures for the auth DB integration tests.
//!
//! Every test gets its own freshly migrated database (created next to the one named by
//! `TEST_DATABASE_URL` and dropped at the end), so tests that depend on "no admin exists yet" or
//! on exact counts cannot interfere with each other or with other crates' tests. Without
//! `TEST_DATABASE_URL` the tests return early (as in `crates/core/tests/db.rs`).

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use api_types::ErrorCode;
use api_types::auth::SessionState;
use app_core::config::{ApiConfig, LoginPolicy, SessionPolicy};
use app_core::crypto::Keyring;
use app_core::repo::users::{self, NewUser};
use app_core::secrets::{self, SecretPurpose};
use app_core::{AppResult, RequestContext};
use auth::session::Session;
use auth::{AuthService, LoginOutcome};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection, PgPool};
use totp_rs::{Algorithm, Builder, Secret};
use uuid::Uuid;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

/// Same key as `crates/core/tests/repo.rs`, so the re-encryption test in `crates/core/tests/db.rs`
/// can open secrets these tests leave behind if they ever share a database.
pub const TEST_KEY_ID: &str = "repo-test";
pub const TEST_KEY_B64: &str = "HefBh4+gAlRmTE7/uT//JCS8q3O4c98MiuhKoSSTOkA=";

pub const ORIGIN: &str = "http://localhost:8080";
pub const PASSWORD: &str = "correct horse battery staple";

pub struct Env {
    pub pool: PgPool,
    pub svc: AuthService,
    pub keyring: Arc<Keyring>,
    base_url: String,
    db_name: String,
}

pub struct Options {
    pub mfa_required_for_users: bool,
    pub max_failures: u32,
    pub ip_max_failures: u32,
    pub ip_max_passkey_starts: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            mfa_required_for_users: false,
            max_failures: 3,
            ip_max_failures: 1000,
            ip_max_passkey_starts: 1000,
        }
    }
}

fn with_database(url: &str, db: &str) -> String {
    let mut u = url::Url::parse(url).expect("TEST_DATABASE_URL is a URL");
    u.set_path(&format!("/{db}"));
    u.to_string()
}

pub fn config(opts: &Options) -> ApiConfig {
    ApiConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        public_origin: ORIGIN.parse().unwrap(),
        cookie_secure: false,
        allow_unsecure_web: true,
        trust_proxy_headers: false,
        run_migrations: false,
        mfa_required_for_users: opts.mfa_required_for_users,
        webauthn_rp_id: "localhost".into(),
        webauthn_rp_name: "Code Security Scan".into(),
        totp_issuer: "Code Security Scan".into(),
        sessions: SessionPolicy {
            idle_timeout: Duration::from_secs(1800),
            absolute_timeout: Duration::from_secs(12 * 3600),
            pending_ttl: Duration::from_secs(600),
        },
        login: LoginPolicy {
            max_failures: opts.max_failures,
            lockout: Duration::from_secs(60),
            max_lockout: Duration::from_secs(600),
            ip_max_failures: opts.ip_max_failures,
            ip_window: Duration::from_secs(600),
            ip_max_passkey_starts: opts.ip_max_passkey_starts,
        },
        body_limit_bytes: 1 << 20,
        ws: Default::default(),
        request_timeout: Duration::from_secs(30),
        llm_localhost_is_docker_host: false,
    }
}

impl Env {
    pub async fn new() -> Option<Self> {
        Self::with(Options::default()).await
    }

    pub async fn with(opts: Options) -> Option<Self> {
        let base_url = app_core::db::test_database_url()?;
        let db_name = format!("auth_test_{}", Uuid::new_v4().simple());
        let mut admin = PgConnection::connect(&base_url).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db_name}")))
            .execute(&mut admin)
            .await
            .unwrap();
        admin.close().await.unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&with_database(&base_url, &db_name))
            .await
            .unwrap();
        app_core::db::migrate(&pool).await.unwrap();
        let keyring = Arc::new(Keyring::new(TEST_KEY_ID, TEST_KEY_B64, &[]).unwrap());
        let svc = AuthService::new(pool.clone(), keyring.clone(), Arc::new(config(&opts))).unwrap();
        Some(Self {
            pool,
            svc,
            keyring,
            base_url,
            db_name,
        })
    }

    /// Drops the test database.
    pub async fn finish(self) {
        self.pool.close().await;
        let mut admin = PgConnection::connect(&self.base_url).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.db_name
        )))
        .execute(&mut admin)
        .await
        .unwrap();
        admin.close().await.unwrap();
    }

    /// Inserts a local user with [`PASSWORD`].
    pub async fn user(&self, username: &str, admin: bool, password_change_required: bool) -> Uuid {
        let mut conn = self.pool.acquire().await.unwrap();
        let row = users::insert(
            &mut conn,
            &NewUser {
                username: username.into(),
                display_name: format!("{username} display"),
                email: None,
                role: if admin {
                    api_types::GlobalRole::Admin
                } else {
                    api_types::GlobalRole::User
                },
                locale: api_types::Locale::En,
                is_bootstrap_admin: false,
                password_change_required,
            },
        )
        .await
        .unwrap();
        self.svc
            .set_initial_password(&mut conn, row.id, PASSWORD)
            .await
            .unwrap();
        row.id
    }

    pub async fn login(&self, username: &str) -> LoginOutcome {
        self.svc
            .login_password(username, PASSWORD, &ctx())
            .await
            .unwrap()
    }

    /// Password login that must end in `full` (no factors configured).
    pub async fn full(&self, username: &str) -> Session {
        let out = self.login(username).await;
        assert_eq!(out.issued.session.state, SessionState::Full);
        out.issued.session
    }

    /// Enrols and confirms TOTP on `session` (TE or full). Returns the recovery codes and the
    /// resulting outcome.
    pub async fn enrol_totp(&self, session: &Session) -> (Vec<String>, LoginOutcome) {
        let start = self.svc.totp_enrol_start(session).await.unwrap();
        let seed = Secret::try_from_base32(&start.secret_base32)
            .unwrap()
            .as_ref()
            .to_vec();
        let code = code_for_seed(&seed, 0);
        self.svc
            .totp_enrol_verify(session, &code, &ctx())
            .await
            .unwrap()
    }

    /// Current TOTP code (shifted by `offset_steps` periods) for the user's stored seed.
    pub async fn totp_code(&self, user_id: Uuid, offset_steps: i64) -> String {
        let seed = self.totp_seed(user_id).await;
        code_for_seed(&seed, offset_steps)
    }

    /// The code of the last accepted time step (a replay of it must be rejected).
    pub async fn used_totp_code(&self, user_id: Uuid) -> String {
        let step: i64 =
            sqlx::query_scalar("SELECT last_used_step FROM totp_credentials WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&self.pool)
                .await
                .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let seed = self.totp_seed(user_id).await;
        code_for_seed(&seed, step - now / 30)
    }

    async fn totp_seed(&self, user_id: Uuid) -> Vec<u8> {
        let mut conn = self.pool.acquire().await.unwrap();
        let secret_id: Uuid =
            sqlx::query_scalar("SELECT secret_id FROM totp_credentials WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        secrets::read(&mut conn, &self.keyring, SecretPurpose::TotpSeed, secret_id)
            .await
            .unwrap()
    }

    /// Simulates the passage of time for the TOTP replay guard.
    pub async fn forget_totp_step(&self, user_id: Uuid) {
        sqlx::query("UPDATE totp_credentials SET last_used_step = NULL WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// Moves the session's step-up time out of the window.
    pub async fn make_reauth_stale(&self, session: &Session) {
        sqlx::query(
            "UPDATE sessions SET reauthenticated_at = now() - interval '11 minutes' WHERE id = $1",
        )
        .bind(session.id)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    pub async fn audit_count(&self, action: &str, outcome: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1 AND outcome = $2")
            .bind(action)
            .bind(outcome)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    pub async fn scalar_i64(&self, sql: &'static str, id: Uuid) -> i64 {
        sqlx::query_scalar(sql)
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Registers a software passkey for the (full, recently re-authenticated) session.
    pub async fn register_passkey(&self, session: &Session, key: &mut SoftPasskey) -> Uuid {
        let start = self
            .svc
            .passkey_register_start(session, "Test key")
            .await
            .unwrap();
        let cred = key
            .do_registration(
                ORIGIN.parse().unwrap(),
                serde_json::from_value(start.options).unwrap(),
            )
            .unwrap();
        self.svc
            .passkey_register_finish(
                session,
                start.challenge_id,
                serde_json::to_value(cred).unwrap(),
                &ctx(),
            )
            .await
            .unwrap()
            .id
    }
}

pub fn ctx() -> RequestContext {
    RequestContext {
        ip: Some("10.1.2.3".parse().unwrap()),
        user_agent: Some("auth-tests".into()),
        request_id: None,
    }
}

pub fn code_for_seed(seed: &[u8], offset_steps: i64) -> String {
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_skew(1)
        .with_secret(Secret::from(seed.to_vec()))
        .with_issuer(Some("x"))
        .with_account_name("x")
        .build()
        .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    totp.generate((now + offset_steps * 30) as u64).to_string()
}

/// Answers a `RequestChallengeResponse` with the software authenticator.
pub fn assert_with(key: &mut SoftPasskey, options: serde_json::Value) -> serde_json::Value {
    let cred = key
        .do_authentication(
            ORIGIN.parse().unwrap(),
            serde_json::from_value(options).unwrap(),
        )
        .unwrap();
    serde_json::to_value(cred).unwrap()
}

/// Simulates a discoverable (resident) credential, which `SoftPasskey` does not implement: the
/// discoverable challenge gets the credential id as `allowCredentials` so the soft token can find
/// its key, and the assertion gets the user handle a resident credential would return. Neither
/// field is covered by the signature, so the server-side verification is unchanged.
pub fn discoverable_assertion(
    key: &mut SoftPasskey,
    mut options: serde_json::Value,
    credential_id: &[u8],
    user_id: Uuid,
) -> serde_json::Value {
    options["publicKey"]["allowCredentials"] = serde_json::json!([
        { "type": "public-key", "id": URL_SAFE_NO_PAD.encode(credential_id) }
    ]);
    let mut cred = assert_with(key, options);
    cred["response"]["userHandle"] =
        serde_json::Value::String(URL_SAFE_NO_PAD.encode(user_id.as_bytes()));
    cred
}

pub async fn credential_id(pool: &PgPool, passkey_id: Uuid) -> Vec<u8> {
    sqlx::query_scalar("SELECT credential_id FROM passkey_credentials WHERE id = $1")
        .bind(passkey_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

pub fn code<T: std::fmt::Debug>(r: AppResult<T>) -> ErrorCode {
    r.expect_err("expected an error").code()
}
