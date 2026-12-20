//! Environment configuration of `scan-broker` and `css-egress` (`docs/design/stage2.md` § 25).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, bail};

use crate::images::Images;
use crate::server::BrokerConfig;
use crate::tarball::TarLimits;
use crate::templates::{Limits, Settings};

const GIB: u64 = 1024 * 1024 * 1024;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// The configured `css.deployment` label: empty unless `SANDBOX_DEPLOYMENT` is set, so the broker
/// derives it from its own compose project (`Broker::discover`). A fixed default here made every
/// compose deployment on one Docker host share one label, and each broker's start-up sweep then
/// removed the other deployments' sandbox objects.
fn deployment_label(configured: Option<String>) -> String {
    configured.unwrap_or_default()
}

/// `1234`, `512k`, `4m`, `2g` (binary units).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_lowercase();
    let s = s.strip_suffix('b').unwrap_or(&s);
    let (num, mul) = match s.chars().last()? {
        'k' => (&s[..s.len() - 1], 1024u64),
        'm' => (&s[..s.len() - 1], 1024 * 1024),
        'g' => (&s[..s.len() - 1], GIB),
        _ => (s, 1),
    };
    num.trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(mul)
        .filter(|v| *v > 0)
}

/// `2`, `1.5`, `0.25` CPUs -> nano CPUs.
pub fn parse_cpus(s: &str) -> Option<i64> {
    let v: f64 = s.trim().parse().ok()?;
    (v > 0.0 && v <= 256.0).then(|| (v * 1e9).round() as i64)
}

fn size(name: &str, default: u64) -> anyhow::Result<u64> {
    match var(name) {
        Some(v) => parse_size(&v).with_context(|| format!("{name}: expected a size such as 4g")),
        None => Ok(default),
    }
}

impl BrokerConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let token_file = PathBuf::from(
            var("BROKER_TOKEN_FILE").unwrap_or_else(|| "/run/secrets/broker_token".into()),
        );
        let egress_token_file = PathBuf::from(
            var("EGRESS_CTL_TOKEN_FILE").unwrap_or_else(|| "/run/secrets/egress_token".into()),
        );
        let images_file =
            var("SANDBOX_IMAGES_FILE").unwrap_or_else(|| "/etc/css/images.toml".into());
        let images = Images::parse(
            &std::fs::read_to_string(&images_file)
                .with_context(|| format!("reading {images_file}"))?,
        )?;
        let d = Limits::default();
        let limits = Limits {
            nano_cpus: match var("SANDBOX_CPU") {
                Some(v) => {
                    parse_cpus(&v).context("SANDBOX_CPU: expected a number of CPUs such as 2")?
                }
                None => d.nano_cpus,
            },
            memory_prepare: size("SANDBOX_MEMORY_PREPARE", d.memory_prepare as u64)? as i64,
            memory: size("SANDBOX_MEMORY", d.memory as u64)? as i64,
            pids: match var("SANDBOX_PIDS") {
                Some(v) => v
                    .parse()
                    .ok()
                    .filter(|p: &i64| *p > 0)
                    .context("SANDBOX_PIDS")?,
                None => d.pids,
            },
            tmpfs_bytes: size("SANDBOX_TMPFS", d.tmpfs_bytes)?,
        };
        let runtime = var("SANDBOX_RUNTIME");
        if let Some(r) = &runtime
            && !r
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            bail!("SANDBOX_RUNTIME: invalid runtime name");
        }
        let extra_rules = var("SEMGREP_EXTRA_RULES_VOLUME");
        for v in extra_rules.iter() {
            if v.starts_with('/')
                || v.contains("..")
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                bail!("SEMGREP_EXTRA_RULES_VOLUME must be a named Docker volume, not a path");
            }
        }
        let tar_d = TarLimits::default();
        Ok(Self {
            listen: var("BROKER_LISTEN")
                .unwrap_or_else(|| "0.0.0.0:8090".into())
                .parse()
                .context("BROKER_LISTEN")?,
            token: crate::read_token_file(&token_file)?,
            docker_host: var("DOCKER_HOST")
                .unwrap_or_else(|| "tcp://docker-socket-proxy:2375".into()),
            settings: Settings {
                images,
                limits,
                runtime,
                deployment: deployment_label(var("SANDBOX_DEPLOYMENT")),
                trivy_db_volume: var("SANDBOX_TRIVY_DB_VOLUME")
                    .unwrap_or_else(|| "css_trivy_db".into()),
                trivy_network: var("SANDBOX_TRIVY_NETWORK")
                    .unwrap_or_else(|| "css_trivy_egress".into()),
                osv_db_volume: var("SANDBOX_OSV_DB_VOLUME").unwrap_or_else(|| "css_osv_db".into()),
                semgrep_extra_rules_volume: extra_rules,
            },
            egress_ctl_url: var("EGRESS_CTL_URL")
                .unwrap_or_else(|| "http://css-egress-ctl:3129".into()),
            egress_token: crate::read_token_file(&egress_token_file)?,
            // Empty: the `css-egress` service of the broker's compose project.
            egress_container: var("EGRESS_CONTAINER").unwrap_or_default(),
            egress_proxy: var("EGRESS_PROXY").unwrap_or_else(|| "css-egress:3128".into()),
            max_volume_bytes: size("SANDBOX_MAX_VOLUME_BYTES", 20 * GIB)?,
            tar_limits: TarLimits {
                max_bytes: size("SANDBOX_MAX_SOURCE_BYTES", tar_d.max_bytes)?,
                max_entries: match var("SANDBOX_MAX_SOURCE_ENTRIES") {
                    Some(v) => v
                        .parse()
                        .ok()
                        .filter(|n: &u64| *n > 0)
                        .context("SANDBOX_MAX_SOURCE_ENTRIES")?,
                    None => tar_d.max_entries,
                },
                ..tar_d
            },
            rules_dir: Some(PathBuf::from(
                var("SANDBOX_SEMGREP_RULES_DIR").unwrap_or_else(|| "/etc/css/semgrep-rules".into()),
            )),
            sweep_after: Duration::from_secs(24 * 3600),
            sweep_every: Duration::from_secs(600),
        })
    }
}

/// `css-egress` settings.
#[derive(Debug, Clone)]
pub struct EgressConfig {
    pub listen: String,
    /// `host:port` of the control API; the host is resolved and the listener bound to that
    /// address only (the `egress_ctl` network alias).
    pub ctl_listen: String,
    pub token: String,
    pub max_connections: usize,
}

impl EgressConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let token_file = PathBuf::from(
            var("EGRESS_CTL_TOKEN_FILE").unwrap_or_else(|| "/run/secrets/egress_token".into()),
        );
        Ok(Self {
            listen: var("EGRESS_LISTEN").unwrap_or_else(|| "0.0.0.0:3128".into()),
            ctl_listen: var("EGRESS_CTL_LISTEN").unwrap_or_else(|| "css-egress-ctl:3129".into()),
            token: crate::read_token_file(&token_file)?,
            max_connections: match var("EGRESS_MAX_CONNECTIONS") {
                Some(v) => v
                    .parse()
                    .ok()
                    .filter(|n: &usize| *n > 0)
                    .context("EGRESS_MAX_CONNECTIONS")?,
                None => 512,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_deployment_label_is_discovered_unless_configured() {
        assert_eq!(
            deployment_label(None),
            "",
            "empty: discovered from the compose project"
        );
        assert_eq!(deployment_label(Some("prod".into())), "prod");
    }

    #[test]
    fn sizes_and_cpus() {
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("512k"), Some(512 * 1024));
        assert_eq!(parse_size("4G"), Some(4 * GIB));
        assert_eq!(parse_size("2gb"), Some(2 * GIB));
        assert_eq!(parse_size("0"), None);
        assert_eq!(parse_size("-1"), None);
        assert_eq!(parse_size("lots"), None);
        assert_eq!(parse_cpus("2"), Some(2_000_000_000));
        assert_eq!(parse_cpus("0.5"), Some(500_000_000));
        assert_eq!(parse_cpus("0"), None);
        assert_eq!(parse_cpus("x"), None);
    }
}
