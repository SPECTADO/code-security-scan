//! `scan.prepare` (§ 6.1, § 7.5, § 7.8, § 13): install, then build, per detected toolchain.
//!
//! Prepare exists for the isolated tests (D5); index and analysers do not need it. It runs only
//! when isolated tests are enabled for the scan and a toolchain is found (or a custom command is
//! configured). Its failure never fails the scan: it is recorded in the phase detail and isolated
//! tests are then not run. Only the install steps carry the project's private registries; their
//! tokens join the scan's masking set before anything derived from the output is stored.

use std::path::Path;
use std::sync::Arc;

use app_core::domain::CommandMode;
use app_core::repo::registries;
use app_core::repo::scans::ScanRow;
use broker::client::{PackageManager, RegistryAuth, SecretToken, Step};
use serde_json::{Value, json};

use super::ScanEnv;
use super::state::Outcome;

/// A detected toolchain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Toolchain {
    Node(PackageManager),
    Go,
}

impl Toolchain {
    fn name(self) -> &'static str {
        match self {
            Toolchain::Node(PackageManager::Npm) => "node_npm",
            Toolchain::Node(PackageManager::Pnpm) => "node_pnpm",
            Toolchain::Node(PackageManager::Yarn) => "node_yarn",
            Toolchain::Go => "go",
        }
    }
}

/// Toolchains at the repository root (lockfile decides the package manager).
pub fn detect(root: &Path) -> Vec<Toolchain> {
    let has = |f: &str| {
        std::fs::symlink_metadata(root.join(f))
            .map(|m| m.is_file())
            .unwrap_or(false)
    };
    let mut out = Vec::new();
    if has("package.json") {
        let pm = if has("pnpm-lock.yaml") {
            Some(PackageManager::Pnpm)
        } else if has("yarn.lock") {
            Some(PackageManager::Yarn)
        } else if has("package-lock.json") || has("npm-shrinkwrap.json") {
            Some(PackageManager::Npm)
        } else {
            None
        };
        if let Some(pm) = pm {
            out.push(Toolchain::Node(pm));
        }
    }
    if has("go.mod") {
        out.push(Toolchain::Go);
    }
    out
}

/// Whether the prepare phase succeeded for at least one toolchain (isolated tests need it).
pub fn prepared(detail: &Value) -> bool {
    detail
        .get("ready")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let cfg = scan.config();
    if !cfg.isolated_tests {
        return Ok(Outcome::Skipped(json!({"reason": "isolated_tests_off"})));
    }
    if cfg.install_mode == CommandMode::Skip {
        return Ok(Outcome::Skipped(json!({"reason": "install_skipped"})));
    }
    let root = super::source::root(env, scan).await?;
    let toolchains = detect(&root);
    let custom_install = (cfg.install_mode == CommandMode::Custom)
        .then(|| cfg.install_command.clone())
        .flatten();
    if toolchains.is_empty() && custom_install.is_none() {
        return Ok(Outcome::Skipped(json!({"reason": "no_toolchain"})));
    }
    let Some(sandbox) = super::sandbox::sandbox_id(env, scan.id).await? else {
        anyhow::bail!("no sandbox");
    };
    let regs: Vec<RegistryAuth> = match env.keyring.as_deref() {
        Some(k) => {
            let mut conn = env.pool.acquire().await?;
            registries::for_scan(&mut conn, k, scan.project_id)
                .await?
                .into_iter()
                .map(|r| RegistryAuth {
                    kind: r.kind,
                    url: r.url,
                    scope: r.scope,
                    token: r.token.map(|t| SecretToken(t.0)),
                })
                .collect()
        }
        None => Vec::new(),
    };
    let rt = env.runtime.get(env, scan.id);
    let egress = cfg.egress_hosts.clone();

    let mut installs: Vec<(String, Step)> = Vec::new();
    if let Some(cmd) = &custom_install {
        installs.push((
            "custom".into(),
            Step::PrepareCustom {
                command: cmd.clone(),
                egress_hosts: egress.clone(),
                registries: regs.clone(),
            },
        ));
    } else {
        for t in &toolchains {
            let step = match t {
                Toolchain::Node(pm) => Step::PrepareNode {
                    package_manager: *pm,
                    ignore_scripts: cfg.ignore_install_scripts,
                    egress_hosts: egress.clone(),
                    registries: regs.clone(),
                },
                Toolchain::Go => Step::PrepareGo {
                    egress_hosts: egress.clone(),
                    registries: regs.clone(),
                },
            };
            installs.push((t.name().into(), step));
        }
    }
    // The tokens join the masking set before any output is looked at.
    let tokens: Vec<String> = installs
        .iter()
        .flat_map(|(_, s)| s.registry_tokens().map(str::to_owned))
        .collect();
    rt.add_secrets(&tokens).await;
    let masker = {
        let m = rt.masker(env, scan).await?;
        let mut m = (*m).clone();
        for t in &tokens {
            m.add_token(t);
        }
        m
    };

    let mut results = Vec::new();
    let mut ready = false;
    for (name, step) in installs {
        let r = super::sandbox::run_step(env, &sandbox, &step, &rt.cancel).await?;
        let mut entry = json!({
            "toolchain": name,
            "install_exit_code": r.status.exit_code,
            "install_timed_out": r.status.timed_out,
            "install_oom": r.status.oom_killed,
        });
        if !r.ok() {
            entry["install_error"] = json!(masker.mask(&tail(&r.status.stderr_tail)));
            results.push(entry);
            continue;
        }
        let build = match (cfg.build_mode, name.as_str()) {
            (CommandMode::Skip, _) => None,
            (CommandMode::Custom, _) => cfg.build_command.clone().map(|c| Step::BuildCustom {
                command: c,
                egress_hosts: egress.clone(),
            }),
            (CommandMode::Auto, "go") => Some(Step::BuildGo {
                egress_hosts: egress.clone(),
            }),
            (CommandMode::Auto, n) if n.starts_with("node_") => {
                let pm = match n {
                    "node_pnpm" => PackageManager::Pnpm,
                    "node_yarn" => PackageManager::Yarn,
                    _ => PackageManager::Npm,
                };
                Some(Step::BuildNode {
                    package_manager: pm,
                    egress_hosts: egress.clone(),
                })
            }
            _ => None,
        };
        let mut ok = true;
        if let Some(b) = build {
            let br = super::sandbox::run_step(env, &sandbox, &b, &rt.cancel).await?;
            entry["build_exit_code"] = json!(br.status.exit_code);
            entry["build_timed_out"] = json!(br.status.timed_out);
            if !br.ok() {
                ok = false;
                entry["build_error"] = json!(masker.mask(&tail(&br.status.stderr_tail)));
            }
        }
        entry["ok"] = json!(ok);
        ready |= ok;
        results.push(entry);
    }
    let detail = json!({"ready": ready, "toolchains": results});
    Ok(if ready {
        Outcome::Done(detail)
    } else {
        Outcome::PhaseFailed(detail)
    })
}

/// Last 1000 characters of a tail (for the scan detail; masked by the caller).
fn tail(s: &str) -> String {
    let n = s.chars().count();
    s.chars().skip(n.saturating_sub(1000)).collect()
}
