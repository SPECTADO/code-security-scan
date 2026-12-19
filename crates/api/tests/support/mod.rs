//! Shared fixtures for the HTTP-level integration tests.
//!
//! Every test gets its own freshly migrated database (created next to the one named by
//! `TEST_DATABASE_URL`, dropped at the end) and its own API server on `127.0.0.1:<random>`,
//! spawned from the real [`api::router`] with connect info, exactly as `main.rs` serves it.
//! Requests go over real TCP through a minimal HTTP/1.1 client that keeps the session cookie
//! like a browser and sends the CSRF headers on writes unless told otherwise. Without
//! `TEST_DATABASE_URL` the tests return early (as in the other crates).

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use api::github_check::GithubCheckConfig;
use api::{AppState, router};
use app_core::config::{ApiConfig, LoginPolicy, SessionPolicy};
use app_core::crypto::Keyring;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection, PgPool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use totp_rs::{Algorithm, Builder, Secret};
use uuid::Uuid;

/// Same key as the core and auth tests, so a shared database stays readable for
/// `crates/core/tests/db.rs` (re-encryption test).
pub const TEST_KEY_ID: &str = "repo-test";
pub const TEST_KEY_B64: &str = "HefBh4+gAlRmTE7/uT//JCS8q3O4c98MiuhKoSSTOkA=";

pub const ORIGIN: &str = "http://localhost:8080";
pub const CLIENT_HEADER: &str = "x-requested-with";
pub const CLIENT_HEADER_VALUE: &str = "code-security-scan";
/// Password of the setup admin and of every user after the forced change.
pub const PASSWORD: &str = "correct horse battery staple";
/// Initial password given by the admin when creating a user.
pub const INITIAL_PASSWORD: &str = "temporary password 2026";

pub struct Options {
    pub mfa_required_for_users: bool,
    pub github_check: Option<GithubCheckConfig>,
    pub ws_revalidate: Duration,
    pub request_timeout: Duration,
    pub body_limit_bytes: usize,
    pub ip_max_passkey_starts: u32,
    pub ip_max_failures: u32,
    pub max_failures: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            mfa_required_for_users: false,
            github_check: None,
            ws_revalidate: Duration::from_secs(60),
            request_timeout: Duration::from_secs(30),
            body_limit_bytes: 1 << 20,
            ip_max_passkey_starts: 100_000,
            ip_max_failures: 100_000,
            max_failures: 100,
        }
    }
}

pub struct TestApp {
    pub addr: SocketAddr,
    pub pool: PgPool,
    pub state: AppState,
    base_url: String,
    db_name: String,
    shutdown: Option<oneshot::Sender<()>>,
    server: Option<JoinHandle<()>>,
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
            // The matrix deliberately sends some wrong factors; keep lockout and IP limits out
            // of the way except in the tests that probe them.
            max_failures: opts.max_failures,
            lockout: Duration::from_secs(60),
            max_lockout: Duration::from_secs(600),
            ip_max_failures: opts.ip_max_failures,
            ip_window: Duration::from_secs(600),
            ip_max_passkey_starts: opts.ip_max_passkey_starts,
        },
        body_limit_bytes: opts.body_limit_bytes,
        request_timeout: opts.request_timeout,
    }
}

impl TestApp {
    pub async fn start() -> Option<Self> {
        Self::with(Options::default()).await
    }

    pub async fn with(opts: Options) -> Option<Self> {
        let base_url = app_core::db::test_database_url()?;
        let db_name = format!("api_test_{}", Uuid::new_v4().simple());
        let mut admin = PgConnection::connect(&base_url).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db_name}")))
            .execute(&mut admin)
            .await
            .unwrap();
        admin.close().await.unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(&with_database(&base_url, &db_name))
            .await
            .unwrap();
        app_core::db::migrate(&pool).await.unwrap();
        let keyring = Arc::new(Keyring::new(TEST_KEY_ID, TEST_KEY_B64, &[]).unwrap());
        let state = AppState::new(pool.clone(), Arc::new(config(&opts)), keyring)
            .unwrap()
            .with_github_check(opts.github_check)
            .with_ws_revalidate(opts.ws_revalidate);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(state.clone());
        let (tx, rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
        Some(Self {
            addr,
            pool,
            state,
            base_url,
            db_name,
            shutdown: Some(tx),
            server: Some(server),
        })
    }

    pub fn client(&self) -> Client {
        Client {
            addr: self.addr,
            cookie: None,
        }
    }

    /// Stops the server and drops the test database.
    pub async fn finish(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(server) = self.server.take() {
            // Open WebSockets keep graceful shutdown waiting; do not hang the test on them.
            if tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .is_err()
            {
                eprintln!("server did not stop within 5 s");
            }
        }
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

    /// Moves every step-up time of the user's sessions out of the 10-minute window.
    pub async fn make_reauth_stale(&self, user_id: Uuid) {
        sqlx::query(
            "UPDATE sessions SET reauthenticated_at = now() - interval '11 minutes'
             WHERE user_id = $1",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Simulates the passage of time for the TOTP replay guard.
    pub async fn forget_totp_step(&self, user_id: Uuid) {
        sqlx::query("UPDATE totp_credentials SET last_used_step = NULL WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    pub async fn setup_token(&self) -> String {
        auth::service::bootstrap::issue_setup_token(
            &self.pool,
            Duration::from_secs(600),
            &auth::service::bootstrap::CliOperator::named("test"),
        )
        .await
        .unwrap()
        .value
    }

    pub async fn audit_count(&self, action: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
            .bind(action)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    pub async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

// --- HTTP client -------------------------------------------------------------------------

/// How a write request handles the CSRF headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Csrf {
    /// Same-origin `Origin` and `x-requested-with` (what the real frontend sends).
    Ok,
    /// Neither header.
    Missing,
    /// `Origin` only.
    NoClientHeader,
    /// `x-requested-with` only.
    NoOrigin,
    /// Both, but a foreign `Origin`.
    ForeignOrigin,
}

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// `error.code` of an error envelope.
    pub fn code(&self) -> Option<String> {
        self.json()["error"]["code"].as_str().map(str::to_owned)
    }

    #[track_caller]
    pub fn expect(&self, status: u16) -> &Self {
        assert_eq!(
            self.status,
            status,
            "unexpected status, body: {}",
            self.text()
        );
        self
    }

    #[track_caller]
    pub fn expect_code(&self, status: u16, code: &str) -> &Self {
        assert_eq!(
            (self.status, self.code().as_deref()),
            (status, Some(code)),
            "body: {}",
            self.text()
        );
        self
    }
}

/// A browser-like client: one cookie jar (the session cookie), same-origin headers.
#[derive(Debug, Clone)]
pub struct Client {
    pub addr: SocketAddr,
    pub cookie: Option<String>,
}

const COOKIE_NAME: &str = "css_session";

impl Client {
    pub async fn get(&mut self, path: &str) -> Resp {
        self.send("GET", path, None, Csrf::Ok).await
    }

    pub async fn post(&mut self, path: &str, body: Value) -> Resp {
        self.send("POST", path, Some(body), Csrf::Ok).await
    }

    /// POST without a body (the contract's "No body" endpoints).
    pub async fn post_empty(&mut self, path: &str) -> Resp {
        self.send("POST", path, None, Csrf::Ok).await
    }

    pub async fn patch(&mut self, path: &str, body: Value) -> Resp {
        self.send("PATCH", path, Some(body), Csrf::Ok).await
    }

    pub async fn put(&mut self, path: &str, body: Value) -> Resp {
        self.send("PUT", path, Some(body), Csrf::Ok).await
    }

    pub async fn delete(&mut self, path: &str) -> Resp {
        self.send("DELETE", path, None, Csrf::Ok).await
    }

    /// Sends a request under `/api/v1` and stores any `Set-Cookie` for the session cookie.
    pub async fn send(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
        csrf: Csrf,
    ) -> Resp {
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(c) = &self.cookie {
            headers.push(("Cookie".into(), format!("{COOKIE_NAME}={c}")));
        }
        let (origin, client_header) = match csrf {
            Csrf::Ok => (Some(ORIGIN), true),
            Csrf::Missing => (None, false),
            Csrf::NoClientHeader => (Some(ORIGIN), false),
            Csrf::NoOrigin => (None, true),
            Csrf::ForeignOrigin => (Some("https://evil.example"), true),
        };
        if let Some(o) = origin {
            headers.push(("Origin".into(), o.into()));
        }
        if client_header {
            headers.push((CLIENT_HEADER.into(), CLIENT_HEADER_VALUE.into()));
        }
        let body = body.map(|b| serde_json::to_vec(&b).unwrap());
        if body.is_some() {
            headers.push(("Content-Type".into(), "application/json".into()));
        }
        let resp = raw_request(
            self.addr,
            method,
            &format!("/api/v1{path}"),
            &headers,
            body.as_deref(),
        )
        .await;
        for (name, value) in &resp.headers {
            if !name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let Some(rest) = value.strip_prefix(&format!("{COOKIE_NAME}=")) else {
                continue;
            };
            let val = rest.split(';').next().unwrap_or_default().to_owned();
            if value.to_ascii_lowercase().contains("max-age=0") || val.is_empty() {
                self.cookie = None;
            } else {
                self.cookie = Some(val);
            }
        }
        resp
    }
}

/// One HTTP/1.1 request with `Connection: close`; reads the whole response.
pub async fn raw_request(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Resp {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (n, v) in headers {
        req.push_str(&format!("{n}: {v}\r\n"));
    }
    req.push_str(&format!(
        "Content-Length: {}\r\n\r\n",
        body.map_or(0, <[u8]>::len)
    ));
    // One write, so the server has the whole (small) request before it answers; a server that
    // rejects early and closes with unread bytes in the socket would otherwise reset us.
    let mut bytes = req.into_bytes();
    if let Some(b) = body {
        bytes.extend_from_slice(b);
    }
    stream.write_all(&bytes).await.unwrap();
    let mut raw = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut raw))
        .await
        .expect("response within 30 s");
    match read {
        Ok(_) => {}
        // The response may already be complete when the peer resets the connection.
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {}
        Err(e) => panic!("reading the response failed: {e}"),
    }
    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> Resp {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("complete HTTP head");
    let head = std::str::from_utf8(&raw[..head_end]).unwrap();
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let rest = &raw[head_end + 4..];
    let chunked = headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        let mut out = Vec::new();
        let mut data = rest;
        loop {
            let end = data.windows(2).position(|w| w == b"\r\n").unwrap();
            let size = usize::from_str_radix(std::str::from_utf8(&data[..end]).unwrap().trim(), 16)
                .unwrap();
            data = &data[end + 2..];
            if size == 0 {
                break;
            }
            out.extend_from_slice(&data[..size]);
            data = &data[size + 2..];
        }
        out
    } else {
        rest.to_vec()
    };
    Resp {
        status,
        headers,
        body,
    }
}

// --- TOTP --------------------------------------------------------------------------------

/// TOTP code for `seed` at the current time.
pub fn totp_now(seed: &[u8]) -> String {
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
        .as_secs();
    totp.generate(now).to_string()
}

pub fn seed_from_base32(b32: &str) -> Vec<u8> {
    Secret::try_from_base32(b32).unwrap().as_ref().to_vec()
}

// --- fixtures ----------------------------------------------------------------------------

/// A logged-in actor.
pub struct Actor {
    pub client: Client,
    pub user_id: Uuid,
    pub username: String,
    /// TOTP seed when enrolled.
    pub seed: Option<Vec<u8>>,
}

/// Creates the bootstrap admin through `POST /setup` and enrols TOTP (state machine row 11).
/// Returns the admin with a `full` session.
pub async fn setup_admin(app: &TestApp) -> Actor {
    let token = app.setup_token().await;
    let mut c = app.client();
    let r = c
        .post(
            "/setup",
            json!({
                "setup_token": token, "username": "admin", "display_name": "Main Admin",
                "email": null, "password": PASSWORD, "locale": "en"
            }),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "pending_totp_enrolment");
    let (seed, _codes) = enrol_totp(&mut c).await;
    let me = c.get("/me").await;
    me.expect(200);
    Actor {
        user_id: me.json()["user"]["id"].as_str().unwrap().parse().unwrap(),
        username: "admin".into(),
        client: c,
        seed: Some(seed),
    }
}

/// `POST /me/totp/enrol` + `POST /me/totp/verify`; returns the seed and the recovery codes.
pub async fn enrol_totp(c: &mut Client) -> (Vec<u8>, Vec<String>) {
    let start = c.post_empty("/me/totp/enrol").await;
    start.expect(200);
    let seed = seed_from_base32(start.json()["secret_base32"].as_str().unwrap());
    let v = c
        .post("/me/totp/verify", json!({ "code": totp_now(&seed) }))
        .await;
    v.expect(200);
    assert_eq!(v.json()["login"]["status"], "full");
    let codes = v.json()["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    (seed, codes)
}

/// `POST /users` as `admin`; returns the new user's id.
pub async fn create_user(admin: &mut Client, username: &str, role: &str) -> Uuid {
    let r = admin
        .post(
            "/users",
            json!({
                "username": username, "display_name": format!("{username} name"),
                "email": format!("{username}@example.com"), "role": role, "locale": "en",
                "initial_password": INITIAL_PASSWORD
            }),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["password_change_required"], true);
    r.json()["id"].as_str().unwrap().parse().unwrap()
}

/// Password login with the initial password; the session stops at `pending_password_change`.
pub async fn login_pending(app: &TestApp, username: &str) -> Client {
    let mut c = app.client();
    let r = c
        .post(
            "/auth/login",
            json!({ "username": username, "password": INITIAL_PASSWORD }),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "pending_password_change");
    c
}

/// Logs a freshly created user in and completes the forced password change (row 10 -> 1).
pub async fn login_user_full(app: &TestApp, username: &str, user_id: Uuid) -> Actor {
    let mut c = login_pending(app, username).await;
    let r = c
        .post(
            "/me/password",
            json!({ "current_password": INITIAL_PASSWORD, "new_password": PASSWORD }),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "full");
    Actor {
        client: c,
        user_id,
        username: username.into(),
        seed: None,
    }
}

/// `POST /projects` as admin; returns the project id.
pub async fn create_project(admin: &mut Client, name: &str) -> Uuid {
    let r = admin
        .post(
            "/projects",
            json!({ "name": name, "repo_url": format!("https://github.com/acme/{}.git", name.to_lowercase()) }),
        )
        .await;
    r.expect(200);
    r.json()["id"].as_str().unwrap().parse().unwrap()
}

pub async fn set_member(admin: &mut Client, project: Uuid, user: Uuid, level: &str) {
    admin
        .put(
            &format!("/projects/{project}/members/{user}"),
            json!({ "level": level }),
        )
        .await
        .expect(200);
}
