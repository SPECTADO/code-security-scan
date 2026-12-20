//! `css-egress`: CONNECT-only allow-list proxy of the sandbox install and build steps
//! (`docs/design/stage2.md` § 7.5).

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use broker::config::EgressConfig;
use broker::egress::{Egress, SystemResolver, public_only};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    app_core::telemetry::init("css-egress");
    let cfg = EgressConfig::from_env()?;
    let egress = Arc::new(Egress::new(
        Arc::new(SystemResolver),
        public_only,
        cfg.max_connections,
    ));
    // The control API listens on the egress_ctl address only: resolve the alias (retrying while
    // Docker's DNS registers the container).
    let mut ctl_addr = None;
    for _ in 0..30 {
        if let Ok(mut a) = tokio::net::lookup_host(&cfg.ctl_listen).await
            && let Some(a) = a.next()
        {
            ctl_addr = Some(a);
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let ctl_addr =
        ctl_addr.with_context(|| format!("resolving EGRESS_CTL_LISTEN {}", cfg.ctl_listen))?;
    let ctl = tokio::net::TcpListener::bind(ctl_addr).await?;
    let proxy = tokio::net::TcpListener::bind(&cfg.listen).await?;
    tracing::info!(proxy = %cfg.listen, control = %ctl_addr, "css-egress listening");
    tokio::spawn(egress.clone().prune_loop(Duration::from_secs(30)));
    let router = egress.clone().control_router(cfg.token);
    tokio::spawn(async move {
        if let Err(e) = axum::serve(ctl, router).await {
            tracing::error!(error = %e, "control API stopped");
        }
    });
    tokio::select! {
        r = egress.serve_proxy(proxy) => r?,
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}
