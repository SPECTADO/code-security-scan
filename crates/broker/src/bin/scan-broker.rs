//! `scan-broker`: the only Docker API client of the deployment (`docs/design/stage2.md` § 7.2).

use broker::server::{Broker, router};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    app_core::telemetry::init("scan-broker");
    let cfg = broker::server::BrokerConfig::from_env()?;
    let listen = cfg.listen;
    let b = Broker::new(cfg)?;
    b.startup().await?;
    tokio::spawn(b.clone().sweep_loop());
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, "scan-broker listening");
    axum::serve(listener, router(b))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
