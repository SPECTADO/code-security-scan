//! Runs the real `scanctl` binary against a throwaway database (one per test, created next to
//! the one named by `TEST_DATABASE_URL` and dropped at the end). Without `TEST_DATABASE_URL`
//! only the database-free commands are tested.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use base64::Engine as _;
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
/// Same key as the other crates' tests (keeps a shared database readable).
const OLD_KEY_ID: &str = "repo-test";
const OLD_KEY_B64: &str = "HefBh4+gAlRmTE7/uT//JCS8q3O4c98MiuhKoSSTOkA=";
/// Operator name for the break-glass commands (`--operator` via its environment variable).
const OPERATOR: (&str, &str) = ("SCANCTL_OPERATOR", "test-operator");

fn scanctl(
    db_url: Option<&str>,
    args: &[&str],
    stdin: Option<&str>,
    env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scanctl"));
    cmd.args(args)
        .env_remove("DATABASE_URL")
        .env_remove("MASTER_KEY")
        .env_remove("MASTER_KEY_FILE")
        .env_remove("MASTER_KEY_ID")
        .env_remove("MASTER_KEYS_RETIRED")
        .env_remove("MASTER_KEYS_RETIRED_FILE")
        .env_remove("RUST_LOG")
        .env_remove("LOG_FORMAT")
        .env_remove("SCANCTL_OPERATOR")
        .env_remove("SCANCTL_REASON")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(url) = db_url {
        cmd.env("DATABASE_URL", url);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("scanctl starts");
    {
        let mut pipe = child.stdin.take().unwrap();
        if let Some(input) = stdin {
            pipe.write_all(input.as_bytes()).unwrap();
        }
    }
    child.wait_with_output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[track_caller]
fn ok(o: &Output) -> String {
    assert!(
        o.status.success(),
        "scanctl failed: {}\n{}",
        stdout(o),
        String::from_utf8_lossy(&o.stderr)
    );
    stdout(o)
}

struct Db {
    url: String,
    base: String,
    name: String,
}

impl Db {
    async fn create() -> Option<Self> {
        let base = app_core::db::test_database_url()?;
        let name = format!("cli_test_{}", Uuid::new_v4().simple());
        let mut admin = PgConnection::connect(&base).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut admin)
            .await
            .unwrap();
        admin.close().await.unwrap();
        let (prefix, _) = base.rsplit_once('/').expect("URL with a database path");
        let url = format!("{prefix}/{name}");
        Some(Self { url, base, name })
    }

    async fn pool(&self) -> PgPool {
        PgPool::connect(&self.url).await.unwrap()
    }

    async fn drop(self) {
        let mut admin = PgConnection::connect(&self.base).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.name
        )))
        .execute(&mut admin)
        .await
        .unwrap();
        admin.close().await.unwrap();
    }
}

async fn audit_count(pool: &PgPool, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1 AND actor_kind = 'cli'")
        .bind(action)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[test]
fn keys_generate_prints_a_256_bit_key() {
    // Even with verbose logging, stdout holds only the key (logs go to stderr).
    let out = ok(&scanctl(
        None,
        &["keys", "generate"],
        None,
        &[("RUST_LOG", "debug")],
    ));
    assert_eq!(out.lines().count(), 1, "{out}");
    let key = base64::engine::general_purpose::STANDARD
        .decode(out.trim())
        .unwrap();
    assert_eq!(key.len(), 32);
    let other = ok(&scanctl(None, &["keys", "generate"], None, &[]));
    assert_ne!(out, other);
}

/// `bench run` validates the suite and profile before it touches the database: an unknown
/// profile fails without a connection.
#[test]
fn bench_run_refuses_an_unknown_profile() {
    let suite = concat!(env!("CARGO_MANIFEST_DIR"), "/../../bench/suite.toml");
    let args = [
        "bench",
        "run",
        "--suite",
        suite,
        "--profile",
        "no-such-profile",
    ];
    let o = scanctl(
        None,
        &args,
        None,
        &[("DATABASE_URL", "postgres://127.0.0.1:9/x")],
    );
    assert!(!o.status.success(), "{args:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("is not a profile of the suite"),
        "{args:?}: {err}"
    );
}

/// `scanctl doctor` (WP3) is implemented: without a broker token and without a database it
/// reports a failed broker check and a skipped connector check, and exits non-zero.
#[test]
fn doctor_reports_failed_checks() {
    let o = scanctl(
        None,
        &["doctor"],
        None,
        &[
            ("BROKER_TOKEN_FILE", "/nonexistent"),
            ("BROKER_URL", "http://127.0.0.1:9"),
        ],
    );
    assert!(!o.status.success());
    let out = stdout(&o);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(out.contains("FAIL broker"), "{out}");
    assert!(out.contains("WARN connectors"), "{out}");
    assert!(err.contains("at least one check failed"), "{err}");
}

#[test]
fn commands_need_database_url() {
    let o = scanctl(None, &["migrate"], None, &[]);
    assert!(!o.status.success());
}

#[tokio::test]
async fn bootstrap_and_maintenance_commands() {
    let Some(db) = Db::create().await else {
        return;
    };
    let url = db.url.clone();
    assert!(ok(&scanctl(Some(&url), &["migrate"], None, &[])).contains("migrations applied"));
    // Idempotent.
    ok(&scanctl(Some(&url), &["migrate"], None, &[]));
    let pool = db.pool().await;

    // Setup token while no admin exists.
    let token = ok(&scanctl(
        Some(&url),
        &["setup-token", "--ttl-minutes", "5"],
        None,
        &[],
    ));
    assert!(token.trim().len() >= 32);
    assert_eq!(
        token.lines().count(),
        1,
        "stdout holds only the token: {token}"
    );
    assert_eq!(audit_count(&pool, "setup.token.issued").await, 1);

    // Bootstrap admin: weak password refused, then created; a second one refused.
    let weak = scanctl(
        Some(&url),
        &[
            "bootstrap-admin",
            "--username",
            "admin",
            "--display-name",
            "Admin",
        ],
        Some("short\n"),
        &[],
    );
    assert!(!weak.status.success());
    let out = ok(&scanctl(
        Some(&url),
        &[
            "bootstrap-admin",
            "--username",
            "admin",
            "--display-name",
            "Admin",
            "--locale",
            "cs",
        ],
        Some(&format!("{PASSWORD}\n")),
        &[],
    ));
    assert!(out.contains("bootstrap admin created"));
    let (role, bootstrap, locale): (String, bool, String) = sqlx::query_as(
        "SELECT role, is_bootstrap_admin, locale FROM users WHERE username = 'admin'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (role.as_str(), bootstrap, locale.as_str()),
        ("admin", true, "cs")
    );
    let again = scanctl(
        Some(&url),
        &[
            "bootstrap-admin",
            "--username",
            "admin2",
            "--display-name",
            "Admin 2",
        ],
        Some(&format!("{PASSWORD}\n")),
        &[],
    );
    assert!(!again.status.success());
    assert!(
        !scanctl(Some(&url), &["setup-token"], None, &[])
            .status
            .success()
    );

    // Unlock.
    sqlx::query(
        "UPDATE users SET failed_login_count = 7, locked_until = now() + interval '1 hour'
         WHERE username = 'admin'",
    )
    .execute(&pool)
    .await
    .unwrap();
    // Break-glass commands need an operator name for the audit log.
    let no_op = scanctl(Some(&url), &["user", "unlock", "admin"], None, &[]);
    assert!(!no_op.status.success());
    assert!(
        String::from_utf8_lossy(&no_op.stderr).contains("--operator"),
        "{}",
        String::from_utf8_lossy(&no_op.stderr)
    );
    ok(&scanctl(
        Some(&url),
        &[
            "user",
            "unlock",
            "admin",
            "--operator",
            "alice",
            "--reason",
            "ticket 42",
        ],
        None,
        &[("HOSTNAME", "api-container-1")],
    ));
    let (label, agent): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT actor_label, user_agent FROM audit_log WHERE action = 'user.unlocked'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(label.as_deref(), Some("alice"));
    let agent = agent.unwrap();
    assert!(
        agent.contains("host=api-container-1") && agent.contains("reason=ticket 42"),
        "{agent}"
    );
    let (count, locked): (i32, Option<time::OffsetDateTime>) = sqlx::query_as(
        "SELECT failed_login_count, locked_until FROM users WHERE username = 'admin'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((count, locked), (0, None));
    assert!(
        !scanctl(Some(&url), &["user", "unlock", "nobody"], None, &[OPERATOR])
            .status
            .success()
    );

    // Sessions revoke-all (all, and per user).
    let admin_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = 'admin'")
        .fetch_one(&pool)
        .await
        .unwrap();
    for _ in 0..2 {
        sqlx::query(
            "INSERT INTO sessions (token_hash, user_id, state, expires_at)
             VALUES (sha256(gen_random_uuid()::text::bytea), $1, 'full', now() + interval '1 hour')",
        )
        .bind(admin_id)
        .execute(&pool)
        .await
        .unwrap();
    }
    let out = ok(&scanctl(
        Some(&url),
        &["sessions", "revoke-all", "--username", "admin"],
        None,
        &[OPERATOR],
    ));
    assert!(out.contains("2 sessions revoked"), "{out}");
    assert!(
        !scanctl(Some(&url), &["sessions", "revoke-all"], None, &[])
            .status
            .success()
    );
    let out = ok(&scanctl(
        Some(&url),
        &["sessions", "revoke-all"],
        None,
        &[OPERATOR],
    ));
    assert!(out.contains("0 sessions revoked"), "{out}");

    // Reset MFA (the documented way back in for an admin who lost the authenticator).
    let ring = app_core::crypto::Keyring::new(OLD_KEY_ID, OLD_KEY_B64, &[]).unwrap();
    {
        let mut conn = pool.acquire().await.unwrap();
        let secret = app_core::secrets::create(
            &mut conn,
            &ring,
            app_core::secrets::SecretPurpose::TotpSeed,
            b"01234567890123456789",
        )
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO totp_credentials (user_id, secret_id, confirmed_at) VALUES ($1, $2, now())",
        )
        .bind(admin_id)
        .bind(secret)
        .execute(&mut *conn)
        .await
        .unwrap();
    }
    ok(&scanctl(
        Some(&url),
        &["user", "reset-mfa", "admin"],
        None,
        &[OPERATOR],
    ));
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM totp_credentials) + (SELECT count(*) FROM secrets)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0, "TOTP credential and its secret are gone");
    assert_eq!(audit_count(&pool, "user.mfa.reset").await, 1);

    // Re-encrypt secrets after a key rotation.
    {
        let mut conn = pool.acquire().await.unwrap();
        for _ in 0..3 {
            app_core::secrets::create(
                &mut conn,
                &ring,
                app_core::secrets::SecretPurpose::GithubToken,
                b"github_pat_example_token_value",
            )
            .await
            .unwrap();
        }
    }
    let new_key = ok(&scanctl(None, &["keys", "generate"], None, &[]));
    let retired = format!("{OLD_KEY_ID}:{OLD_KEY_B64}");
    let env = [
        ("MASTER_KEY", new_key.trim()),
        ("MASTER_KEY_ID", "k2"),
        OPERATOR,
        ("MASTER_KEYS_RETIRED", retired.as_str()),
    ];
    let out = ok(&scanctl(Some(&url), &["reencrypt-secrets"], None, &env));
    assert!(out.contains("3 secrets re-encrypted with key k2"), "{out}");
    let remaining_old: i64 =
        sqlx::query_scalar("SELECT count(*) FROM secrets WHERE key_id <> 'k2'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining_old, 0);
    assert_eq!(audit_count(&pool, "secrets.reencrypted").await, 1);
    // Without the retired key the old ciphertexts cannot be opened: nothing to do now, though.
    let out = ok(&scanctl(
        Some(&url),
        &["reencrypt-secrets"],
        None,
        &env[..3],
    ));
    assert!(out.contains("0 secrets re-encrypted"), "{out}");

    pool.close().await;
    db.drop().await;
}

async fn github_secret(conn: &mut PgConnection, ring: &app_core::crypto::Keyring) -> Uuid {
    app_core::secrets::create(
        conn,
        ring,
        app_core::secrets::SecretPurpose::GithubToken,
        b"github_pat_example_token_value",
    )
    .await
    .unwrap()
}

/// data-4: a wrong key under a known key id (or a missing retired key) is refused before any
/// secret is touched, instead of failing every decryption and mixing keys under one id.
#[tokio::test]
async fn keyring_check_refuses_a_wrong_key() {
    let Some(db) = Db::create().await else {
        return;
    };
    let url = db.url.clone();
    ok(&scanctl(Some(&url), &["migrate"], None, &[]));
    let pool = db.pool().await;
    let k1 = app_core::crypto::Keyring::generate_key_base64().unwrap();
    let ring = app_core::crypto::Keyring::new("k1", &k1, &[]).unwrap();
    // Secrets written before the check existed (no master_key_checks row yet).
    {
        let mut conn = pool.acquire().await.unwrap();
        github_secret(&mut conn, &ring).await;
    }
    // Wrong key under the same id: refused, nothing recorded.
    let wrong = app_core::crypto::Keyring::new(
        "k1",
        &app_core::crypto::Keyring::generate_key_base64().unwrap(),
        &[],
    )
    .unwrap();
    let err = app_core::secrets::verify_keyring(&pool, &wrong)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM master_key_checks")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    // The right key passes and records its check value; afterwards a wrong key is refused even
    // without any secret to compare against.
    app_core::secrets::verify_keyring(&pool, &ring)
        .await
        .unwrap();
    sqlx::query("DELETE FROM secrets")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        app_core::secrets::verify_keyring(&pool, &wrong)
            .await
            .is_err()
    );
    app_core::secrets::verify_keyring(&pool, &ring)
        .await
        .unwrap();
    // A key id that sealed secrets but is not configured any more.
    {
        let mut conn = pool.acquire().await.unwrap();
        github_secret(&mut conn, &ring).await;
    }
    let rotated = app_core::crypto::Keyring::new(
        "k2",
        &app_core::crypto::Keyring::generate_key_base64().unwrap(),
        &[],
    )
    .unwrap();
    let err = app_core::secrets::verify_keyring(&pool, &rotated)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not configured"), "{err}");

    // scanctl refuses to re-encrypt with the wrong key.
    let o = scanctl(
        Some(&url),
        &["reencrypt-secrets"],
        None,
        &[
            (
                "MASTER_KEY",
                &app_core::crypto::Keyring::generate_key_base64().unwrap(),
            ),
            ("MASTER_KEY_ID", "k1"),
            OPERATOR,
        ],
    );
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("does not match"));
    let unchanged: i64 = sqlx::query_scalar("SELECT count(*) FROM secrets WHERE key_id = 'k1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(unchanged, 1);
    pool.close().await;
    db.drop().await;
}

/// data-7: every committed re-encryption batch has its audit entry, even when a later batch
/// fails.
#[tokio::test]
async fn reencryption_audits_each_committed_batch() {
    let Some(db) = Db::create().await else {
        return;
    };
    ok(&scanctl(Some(&db.url), &["migrate"], None, &[]));
    let pool = db.pool().await;
    let old = app_core::crypto::Keyring::generate_key_base64().unwrap();
    let ring1 = app_core::crypto::Keyring::new("k1", &old, &[]).unwrap();
    {
        let mut conn = pool.acquire().await.unwrap();
        for _ in 0..2 {
            github_secret(&mut conn, &ring1).await;
        }
    }
    // Sorts last (ids are processed in order) and cannot be opened: unknown key id.
    sqlx::query(
        "INSERT INTO secrets (id, purpose, key_id, ciphertext)
         VALUES ('ffffffff-ffff-4fff-bfff-ffffffffffff', 'github_token', 'lost', $1)",
    )
    .bind(vec![0u8; 48])
    .execute(&pool)
    .await
    .unwrap();
    let ring2 = app_core::crypto::Keyring::new(
        "k2",
        &app_core::crypto::Keyring::generate_key_base64().unwrap(),
        &[("k1", &old)],
    )
    .unwrap();
    let res = app_core::secrets::reencrypt_all_in_batches(
        &pool,
        &ring2,
        &app_core::audit::Actor::cli(Some("tester")),
        &app_core::RequestContext::default(),
        2,
    )
    .await;
    assert!(res.is_err(), "the unknown key id stops the run");
    let moved: i64 = sqlx::query_scalar("SELECT count(*) FROM secrets WHERE key_id = 'k2'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(moved, 2, "the first batch was committed");
    let (n, label, summary): (i64, Option<String>, serde_json::Value) = sqlx::query_as(
        "SELECT count(*) OVER (), actor_label, summary FROM audit_log
         WHERE action = 'secrets.reencrypted'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    assert_eq!(label.as_deref(), Some("tester"));
    assert_eq!(summary["count"], 2);
    assert_eq!(summary["from_key_ids"], serde_json::json!(["k1"]));
    assert_eq!(summary["key_id"], "k2");
    pool.close().await;
    db.drop().await;
}

// ------------------------------------------------------------------------------------------------
// bench lint and score (WP12)
// ------------------------------------------------------------------------------------------------

fn bench_suite_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/suite.toml")
}

/// `bench lint` works from any directory and passes on the suite shipped in the repository.
#[test]
fn bench_lint_passes_on_the_public_suite_from_any_directory() {
    let suite = bench_suite_path();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scanctl"));
    cmd.args(["bench", "lint", "--suite"])
        .arg(&suite)
        .current_dir(std::env::temp_dir())
        .env_remove("DATABASE_URL");
    let o = cmd.output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(stdout(&o).contains("bench lint: ok"), "{}", stdout(&o));
}

fn tiny_suite(dir: &std::path::Path) {
    let w = |rel: &str, text: &str| {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    w(
        "s/suite.toml",
        "name = \"tiny\"\n[[app]]\nid = \"alpha\"\ntier = \"full\"\n",
    );
    w("s/lint.toml", "words = [\"vuln\"]\n");
    w(
        "s/apps/alpha/main.go",
        "package main\n\nfunc a() {\n\tone()\n}\n\nfunc b() {\n\ttwo()\n}\n",
    );
    w(
        "s/keys/alpha.toml",
        "app = \"alpha\"\ntier = \"full\"\n\n\
         [[entry]]\nid = \"P1\"\nkind = \"planted\"\ncwe_class = \"sqli\"\nfile = \"main.go\"\nsymbol = \"a\"\nlines = [3, 5]\nexpected_min_severity = \"high\"\ntwin = \"D1\"\n\n\
         [[entry]]\nid = \"D1\"\nkind = \"decoy\"\ncwe_class = \"sqli\"\nfile = \"main.go\"\nsymbol = \"b\"\nlines = [7, 9]\ntwin = \"P1\"\n",
    );
}

/// The same algorithm as `suite::tree_hash` (paths and content hashes, sorted).
fn tree_hash(dir: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    fn files(base: &std::path::Path, dir: &std::path::Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                files(base, &p, out);
            } else {
                out.push(p.strip_prefix(base).unwrap().to_string_lossy().into_owned());
            }
        }
    }
    let mut v = Vec::new();
    files(dir, dir, &mut v);
    v.sort();
    let mut h = Sha256::new();
    for rel in v {
        h.update((rel.len() as u64).to_be_bytes());
        h.update(rel.as_bytes());
        h.update(Sha256::digest(std::fs::read(dir.join(&rel)).unwrap()));
    }
    hex::encode(h.finalize())
}

#[tokio::test]
async fn bench_score_writes_score_json_and_a_bench_runs_row() {
    let root = std::env::temp_dir().join(format!("scanctl-bench-it-{}", Uuid::new_v4()));
    tiny_suite(&root);
    let run = root.join("run");
    std::fs::create_dir_all(&run).unwrap();
    let raw = serde_json::json!({
        "suite_path": root.join("s/suite.toml"),
        "profile": "p",
        "git_commit": "0123abc",
        "models": {"hunters": {"model": "m"}},
        "prompt_versions": {"hunter": "1.0"},
        "apps": [{
            "app": "alpha",
            "tree_hash": tree_hash(&root.join("s/apps/alpha")),
            "scan_status": "completed",
            "findings": [{"cwe": "CWE-89", "file_path": "main.go", "symbol": "a", "outcome": "exploitable", "severity": "high"}],
        }],
    });
    std::fs::write(run.join("raw.json"), serde_json::to_vec(&raw).unwrap()).unwrap();
    let run_s = run.to_string_lossy().into_owned();

    // Without a database: report and score.json only.
    let out = ok(&scanctl(
        None,
        &["bench", "score", "--run", &run_s, "--no-db"],
        None,
        &[],
    ));
    assert!(out.contains("found 1/1"), "{out}");
    let score: serde_json::Value =
        serde_json::from_slice(&std::fs::read(run.join("score.json")).unwrap()).unwrap();
    assert_eq!(score["complete"], true);
    assert_eq!(score["tiers"]["full"]["found"]["k"], 1);

    // With a database: one bench_runs row.
    if let Some(db) = Db::create().await {
        let url = db.url.clone();
        ok(&scanctl(Some(&url), &["migrate"], None, &[]));
        let out = ok(&scanctl(
            Some(&url),
            &["bench", "score", "--run", &run_s],
            None,
            &[],
        ));
        assert!(out.contains("bench_runs row"), "{out}");
        let pool = db.pool().await;
        let (suite, profile, complete, commit): (String, String, bool, Option<String>) =
            sqlx::query_as("SELECT suite, profile, complete, git_commit FROM bench_runs")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            (suite.as_str(), profile.as_str(), complete),
            ("tiny", "p", true)
        );
        assert_eq!(commit.as_deref(), Some("0123abc"));
        pool.close().await;
        db.drop().await;
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn bench_score_fails_clearly_without_a_run() {
    let o = scanctl(
        None,
        &["bench", "score", "--run", "/nonexistent/run", "--no-db"],
        None,
        &[],
    );
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("raw.json"));
}

#[test]
fn bench_run_fails_clearly_without_a_suite() {
    let o = scanctl(
        None,
        &[
            "bench",
            "run",
            "--suite",
            "/nonexistent/suite.toml",
            "--profile",
            "local",
        ],
        None,
        &[],
    );
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("suite file"));
}
