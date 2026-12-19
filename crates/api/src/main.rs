//! `api` binary: the HTTP API under `/api/v1`, served behind the reverse proxy.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context as _;
use api::github_check::GithubCheckConfig;
use app_core::config::{ApiConfig, DatabaseConfig};
use app_core::crypto::Keyring;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    app_core::telemetry::init("api");

    let db_cfg = DatabaseConfig::from_env()?;
    let cfg = Arc::new(ApiConfig::from_env()?);
    let keyring = Arc::new(Keyring::from_env().context("loading master key")?);
    let github_check = GithubCheckConfig::from_env()?;
    tracing::info!(
        active_key = keyring.active_key_id(),
        origin = %cfg.public_origin,
        allow_unsecure_web = cfg.allow_unsecure_web,
        github_token_check = github_check.is_some(),
        "configuration loaded"
    );

    if cfg.allow_unsecure_web {
        tracing::warn!(
            "ALLOW_UNSECURE_WEB=true: plain HTTP/ws is accepted and TLS is not enforced. \
             Local development only; never use real credentials."
        );
    }

    let pool = app_core::db::connect(&db_cfg)
        .await
        .context("connecting to PostgreSQL")?;
    if cfg.run_migrations {
        app_core::db::migrate(&pool)
            .await
            .context("running migrations")?;
        tracing::info!("migrations applied");
    }

    app_core::secrets::verify_keyring(&pool, &keyring)
        .await
        .context("checking the master keyring against the database")?;
    tracing::info!(keys = ?keyring.key_ids(), "master keyring verified");

    let state = api::AppState::new(pool, cfg.clone(), keyring)?.with_github_check(github_check);
    let app = api::router(state);

    let listener = tokio::net::TcpListener::bind(cfg.bind_addr)
        .await
        .context("binding API_BIND_ADDR")?;
    tracing::info!(addr = %cfg.bind_addr, "API listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    tracing::info!("API stopped");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
