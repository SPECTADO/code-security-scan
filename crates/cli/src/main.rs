//! `scanctl`: admin bootstrap and maintenance commands. Run inside the API container, e.g.
//! `docker compose exec api scanctl bootstrap-admin --username admin --display-name "Admin"`.
//!
//! Every command that changes data writes an audit entry with actor kind `cli`, labelled with
//! `--operator` (or `SCANCTL_OPERATOR`). The break-glass commands (`user reset-mfa`,
//! `user unlock`, `sessions revoke-all`, `reencrypt-secrets`) refuse to run without it; `--reason`
//! and the host name are recorded too.

use std::io::{BufRead, IsTerminal, Write};
use std::time::Duration;

use anyhow::{Context as _, bail};
use app_core::config::DatabaseConfig;
use app_core::crypto::Keyring;
use clap::{Parser, Subcommand};

mod bench;
mod doctor;

#[derive(Parser)]
#[command(name = "scanctl", version, about = "Code Security Scan administration")]
struct Cli {
    /// Who runs the command (recorded in the audit log). Required for reset-mfa, unlock,
    /// revoke-all and reencrypt-secrets.
    #[arg(long, global = true, env = "SCANCTL_OPERATOR")]
    operator: Option<String>,
    /// Why (recorded in the audit log).
    #[arg(long, global = true, env = "SCANCTL_REASON")]
    reason: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Apply pending database migrations.
    Migrate,
    /// Create the main (bootstrap) admin. Reads the password from stdin. The admin must enrol
    /// TOTP at first login.
    BootstrapAdmin {
        #[arg(long)]
        username: String,
        #[arg(long)]
        display_name: String,
        #[arg(long)]
        email: Option<String>,
        /// UI language: en or cs.
        #[arg(long, default_value = "en")]
        locale: String,
    },
    /// Issue a one-time token for creating the first admin in the web UI.
    SetupToken {
        /// Validity in minutes.
        #[arg(long, default_value_t = 60)]
        ttl_minutes: u64,
    },
    /// User maintenance.
    #[command(subcommand)]
    User(UserCommand),
    /// Session maintenance.
    #[command(subcommand)]
    Sessions(SessionsCommand),
    /// Master key utilities.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Re-encrypt every secret with the active master key (after rotating MASTER_KEY).
    ReencryptSecrets,
    /// Benchmark: score a run and lint the apps; `run` waits for the scan pipeline (stage 2).
    #[command(subcommand)]
    Bench(bench::BenchCommand),
    /// Check the scan broker, sandbox images, trivy DB and LLM connectors (stage 2, not
    /// implemented yet).
    Doctor,
}

#[derive(Subcommand)]
enum UserCommand {
    /// Remove TOTP, recovery codes and passkeys of a user and revoke their sessions.
    ResetMfa { username: String },
    /// Clear a login lockout.
    Unlock { username: String },
}

#[derive(Subcommand)]
enum SessionsCommand {
    /// Revoke all sessions, or only those of one user.
    RevokeAll {
        #[arg(long)]
        username: Option<String>,
    },
}

#[derive(Subcommand)]
enum KeysCommand {
    /// Print a new random 256-bit master key (base64) for MASTER_KEY.
    Generate,
}

fn read_password() -> anyhow::Result<String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("Password (input is visible; prefer piping it in): ");
        std::io::stderr().flush().ok();
    }
    let mut line = String::new();
    stdin
        .lock()
        .read_line(&mut line)
        .context("reading password from stdin")?;
    let pw = line.trim_end_matches(['\r', '\n']).to_owned();
    if pw.is_empty() {
        bail!("empty password");
    }
    Ok(pw)
}

/// Logs go to stderr (default level `warn`, `RUST_LOG` overrides; `LOG_FORMAT=json` for JSON):
/// stdout carries only command results, so `MASTER_KEY=$(scanctl keys generate)` and
/// `TOKEN=$(scanctl setup-token)` capture exactly the key or token.
fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    let json = std::env::var("LOG_FORMAT").is_ok_and(|v| v.eq_ignore_ascii_case("json"));
    // A second initialisation cannot happen in this binary; ignore the error either way.
    let _ = if json {
        builder.json().try_init()
    } else {
        builder.try_init()
    };
}

async fn pool() -> anyhow::Result<sqlx::PgPool> {
    let cfg = DatabaseConfig::from_env()?;
    app_core::db::connect(&cfg)
        .await
        .context("connecting to PostgreSQL")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_logging();
    let cli = Cli::parse();
    let op = auth::service::bootstrap::CliOperator {
        name: cli.operator.clone(),
        reason: cli.reason.clone(),
    };
    match cli.command {
        Command::Bench(cmd) => bench::run(cmd, op.clone()).await?,
        Command::Doctor => doctor::run()?,
        Command::Keys(KeysCommand::Generate) => {
            println!("{}", Keyring::generate_key_base64()?);
        }
        Command::Migrate => {
            let pool = pool().await?;
            app_core::db::migrate(&pool).await?;
            println!("migrations applied");
        }
        Command::BootstrapAdmin {
            username,
            display_name,
            email,
            locale,
        } => {
            let locale = api_types::Locale::parse(&locale).context("locale must be en or cs")?;
            let password = read_password()?;
            auth::password::validate_policy(&password, &username)?;
            let pool = pool().await?;
            let id = auth::service::bootstrap::create_bootstrap_admin(
                &pool,
                auth::service::NewAdmin {
                    username,
                    display_name,
                    email,
                    password,
                    locale,
                },
                &op,
            )
            .await?;
            println!("bootstrap admin created: {id}\nLog in and enrol TOTP to finish.");
        }
        Command::SetupToken { ttl_minutes } => {
            let pool = pool().await?;
            let token = auth::service::bootstrap::issue_setup_token(
                &pool,
                Duration::from_secs(ttl_minutes * 60),
                &op,
            )
            .await?;
            println!("{}", token.value);
            eprintln!("valid for {ttl_minutes} minutes, single use");
        }
        Command::User(UserCommand::ResetMfa { username }) => {
            op.require_name()?;
            let pool = pool().await?;
            auth::service::bootstrap::reset_mfa(&pool, &username, &op).await?;
            println!("MFA reset for {username}");
        }
        Command::User(UserCommand::Unlock { username }) => {
            op.require_name()?;
            let pool = pool().await?;
            auth::service::bootstrap::unlock(&pool, &username, &op).await?;
            println!("{username} unlocked");
        }
        Command::Sessions(SessionsCommand::RevokeAll { username }) => {
            op.require_name()?;
            let pool = pool().await?;
            let n =
                auth::service::bootstrap::revoke_sessions(&pool, username.as_deref(), &op).await?;
            println!("{n} sessions revoked");
        }
        Command::ReencryptSecrets => {
            op.require_name()?;
            let keyring = Keyring::from_env()?;
            let pool = pool().await?;
            app_core::secrets::verify_keyring(&pool, &keyring)
                .await
                .context("checking the master keyring against the database")?;
            // One audit entry per committed batch, written in the batch's transaction.
            let n = app_core::secrets::reencrypt_all(
                &pool,
                &keyring,
                &app_core::audit::Actor::cli(op.name.as_deref()),
                &op.context(),
            )
            .await?;
            println!(
                "{n} secrets re-encrypted with key {}",
                keyring.active_key_id()
            );
        }
    }
    Ok(())
}
