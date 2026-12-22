//! Global scan settings and per-project scan configuration (docs/design/stage2.md § 3.3, § 18,
//! § 21.1).
//!
//! Only admins change what is scanned and how: `scan_settings.*` is admin-only and
//! `projects.scan_config.put` is project-admin (that is, a global admin). Members read the
//! project's configuration without the admin-only part (install/build commands and egress
//! hosts, where an admin might wrongly paste a credential). Custom install/build commands run
//! code in the sandbox, so sending one needs a recent step-up. Guard order: session -> role ->
//! project access -> step-up -> validation -> write.

use api_types::audit::actions;
use api_types::members::ProjectIdParams;
use api_types::settings::{
    CommandMode, DecisionMode, EffectiveScanConfig, ProjectDecisionMode, ProjectScanConfig,
    ProjectScanConfigAdmin, ScanSettings, UpdateProjectScanConfigParams,
    UpdateProjectScanConfigRequest, UpdateScanSettingsRequest,
};
use api_types::ws::stage2_events as ev;
use api_types::{NoParams, llm::AgentGroup};
use app_core::audit::{self, AuditEvent};
use app_core::repo::settings::{
    self, ProjectScanConfigPatch, ProjectScanConfigRow, ScanSettingsPatch, ScanSettingsRow,
};
use app_core::{AppResult, RequestContext};
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::common::{changed, user_ref, user_refs};
use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::AppState;
use crate::validate::{self, Validator};

/// Most egress hosts per list (global 200, project 100: the CHECKs of § 3.3).
/// Highest profile model-layer ceiling (USD 100; § 31.8, the migration's CHECK).
const PROFILE_CEILING_MAX: i64 = 100_000_000;
const MAX_GLOBAL_EGRESS: usize = 200;
const MAX_PROJECT_EGRESS: usize = 100;
/// Most deprioritised path globs.
const MAX_DEPRIORITISED: usize = 200;
/// First-pass retention a decision model needs on the benchmark before `active` (§ 18).
const DECISION_GATE_RETENTION: f64 = 0.95;

/// A host name css-egress can tunnel to: a lower-case DNS name with at least two labels, no IP
/// literal (css-egress refuses those), no port, at most 253 characters.
pub(crate) fn egress_host(h: &str) -> bool {
    let labels: Vec<&str> = h.split('.').collect();
    h.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        // The last label of a DNS name is never all digits (that would be an IPv4 literal).
        && !labels.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
}

/// A deprioritised path glob: relative, at most 512 characters, no control characters, no `..`.
fn path_glob(g: &str) -> bool {
    !g.is_empty()
        && g.len() <= 512
        && !g.starts_with('/')
        && !g.split('/').any(|s| s == "..")
        && !g.chars().any(char::is_control)
}

fn check_hosts(v: &mut Validator, field: &str, hosts: &[String], max: usize) {
    v.check(hosts.len() <= max, field, "too_many").check(
        hosts.iter().all(|h| egress_host(h)),
        field,
        "invalid_format",
    );
}

fn dto(
    row: &ScanSettingsRow,
    users: &std::collections::HashMap<Uuid, api_types::UserRef>,
) -> ScanSettings {
    ScanSettings {
        cost_ceiling_micros: row.cost_ceiling_micros,
        token_ceiling: row.token_ceiling,
        wall_clock_limit_secs: row.wall_clock_limit_secs,
        critic_reserve_pct: row.critic_reserve_pct,
        reverify_ceiling_micros: row.reverify_ceiling_micros,
        isolated_tests_default: row.isolated_tests_default,
        egress_hosts: row.egress_hosts.clone(),
        llm_debug_log_days: row.llm_debug_log_days,
        carry_over_first: row.carry_over_first,
        decision_mode_default: row.decision_mode_default,
        manual_scans_per_day: row.manual_scans_per_day,
        reverify_per_day: row.reverify_per_day,
        tools_only_scans_per_day: row.tools_only_scans_per_day,
        profile_ceiling_micros: row.profile_ceiling_micros,
        targeted_cost_ceiling_micros: row.targeted_cost_ceiling_micros,
        auto_first_scan: row.auto_first_scan,
        updated_by: user_ref(users, row.updated_by),
        updated_at: row.updated_at,
    }
}

async fn load_settings(pool: &PgPool) -> AppResult<ScanSettings> {
    let row = settings::get(pool).await?;
    let users = user_refs(pool, [row.updated_by]).await?;
    Ok(dto(&row, &users))
}

/// Audit view of the global settings (no secrets exist there).
fn settings_fields(r: &ScanSettingsRow) -> Map<String, Value> {
    let v = json!({
        "cost_ceiling_micros": r.cost_ceiling_micros,
        "token_ceiling": r.token_ceiling,
        "wall_clock_limit_secs": r.wall_clock_limit_secs,
        "critic_reserve_pct": r.critic_reserve_pct,
        "reverify_ceiling_micros": r.reverify_ceiling_micros,
        "isolated_tests_default": r.isolated_tests_default,
        "egress_hosts": r.egress_hosts,
        "llm_debug_log_days": r.llm_debug_log_days,
        "carry_over_first": r.carry_over_first,
        "decision_mode_default": r.decision_mode_default,
        "manual_scans_per_day": r.manual_scans_per_day,
        "reverify_per_day": r.reverify_per_day,
        "tools_only_scans_per_day": r.tools_only_scans_per_day,
        "profile_ceiling_micros": r.profile_ceiling_micros,
        "targeted_cost_ceiling_micros": r.targeted_cost_ceiling_micros,
        "auto_first_scan": r.auto_first_scan,
    });
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// `scan_settings.get` — admin.
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<ScanSettings> {
    who.require_admin()?;
    load_settings(&state.pool).await
}

fn validate_settings(p: &UpdateScanSettingsRequest) -> AppResult<()> {
    let mut v = Validator::new();
    v.check(
        p.cost_ceiling_micros.is_none_or(|c| c >= 0),
        "cost_ceiling_micros",
        "out_of_range",
    )
    .check(
        p.token_ceiling.flatten().is_none_or(|t| t > 0),
        "token_ceiling",
        "out_of_range",
    )
    .check(
        p.wall_clock_limit_secs
            .is_none_or(|s| (300..=172_800).contains(&s)),
        "wall_clock_limit_secs",
        "out_of_range",
    )
    .check(
        p.critic_reserve_pct.is_none_or(|s| (0..=90).contains(&s)),
        "critic_reserve_pct",
        "out_of_range",
    )
    .check(
        p.reverify_ceiling_micros.is_none_or(|c| c >= 0),
        "reverify_ceiling_micros",
        "out_of_range",
    )
    .check(
        p.llm_debug_log_days.is_none_or(|d| (0..=90).contains(&d)),
        "llm_debug_log_days",
        "out_of_range",
    )
    .check(
        p.manual_scans_per_day
            .is_none_or(|d| (0..=1000).contains(&d)),
        "manual_scans_per_day",
        "out_of_range",
    )
    .check(
        p.reverify_per_day.is_none_or(|d| (0..=1000).contains(&d)),
        "reverify_per_day",
        "out_of_range",
    )
    .check(
        p.tools_only_scans_per_day
            .is_none_or(|d| (0..=1000).contains(&d)),
        "tools_only_scans_per_day",
        "out_of_range",
    )
    .check(
        p.profile_ceiling_micros
            .is_none_or(|c| (0..=PROFILE_CEILING_MAX).contains(&c)),
        "profile_ceiling_micros",
        "out_of_range",
    )
    .check(
        p.targeted_cost_ceiling_micros
            .flatten()
            .is_none_or(|c| c >= 0),
        "targeted_cost_ceiling_micros",
        "out_of_range",
    );
    if let Some(h) = &p.egress_hosts {
        check_hosts(&mut v, "egress_hosts", h, MAX_GLOBAL_EGRESS);
    }
    v.finish()
}

/// `scan_settings.put` — admin. PATCH semantics; `decision_mode_default = active` needs the
/// benchmark gate of the global decision model (§ 18).
pub async fn put(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: UpdateScanSettingsRequest,
) -> AppResult<ScanSettings> {
    who.require_admin()?;
    validate_settings(&p)?;
    if p.decision_mode_default == Some(DecisionMode::Active)
        && !decision_gate_passed(&state.pool, None).await?
    {
        return Err(app_core::AppError::invalid_field(
            "decision_mode_default",
            "benchmark_gate",
        ));
    }
    let patch = ScanSettingsPatch {
        cost_ceiling_micros: p.cost_ceiling_micros,
        token_ceiling: p.token_ceiling,
        wall_clock_limit_secs: p.wall_clock_limit_secs,
        critic_reserve_pct: p.critic_reserve_pct,
        reverify_ceiling_micros: p.reverify_ceiling_micros,
        isolated_tests_default: p.isolated_tests_default,
        egress_hosts: p.egress_hosts.map(dedup),
        llm_debug_log_days: p.llm_debug_log_days,
        carry_over_first: p.carry_over_first,
        decision_mode_default: p.decision_mode_default,
        manual_scans_per_day: p.manual_scans_per_day,
        reverify_per_day: p.reverify_per_day,
        tools_only_scans_per_day: p.tools_only_scans_per_day,
        profile_ceiling_micros: p.profile_ceiling_micros,
        targeted_cost_ceiling_micros: p.targeted_cost_ceiling_micros,
        auto_first_scan: p.auto_first_scan,
    };
    let mut tx = state.pool.begin().await?;
    let change = settings::update(&mut tx, &patch, who.user.id).await?;
    let (before, after) = changed(
        &settings_fields(&change.before),
        &settings_fields(&change.after),
    );
    let mut pending = Vec::new();
    if !after.is_empty() {
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::SCAN_SETTINGS_UPDATE)
                .target("scan_settings", 1)
                .summary(json!({ "before": before, "after": after })),
        )
        .await?;
        pending.push(
            state
                .notify(&mut tx, ev::SCAN_SETTINGS_UPDATED, None, json!({}))
                .await?,
        );
    }
    tx.commit().await?;
    state.emit(pending);
    load_settings(&state.pool).await
}

fn dedup(mut v: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    v.retain(|s| seen.insert(s.clone()));
    v
}

/// Whether the decision model of the project (or the global one) passed the benchmark gate:
/// a complete `bench_runs` row naming the same model name and `weights_digest` for the
/// `decision` group whose first-pass retention, summed over its apps, is at least 95 % (§ 18).
pub(crate) async fn decision_gate_passed(
    pool: &PgPool,
    project_id: Option<Uuid>,
) -> AppResult<bool> {
    use app_core::repo::{agent_configs, bench, llm_models};
    let configs = match project_id {
        Some(p) => agent_configs::resolve(pool, p).await?,
        None => agent_configs::list_global(pool).await?,
    };
    let Some(cfg) = configs
        .into_iter()
        .find(|c| c.agent_group == AgentGroup::Decision)
    else {
        return Ok(false);
    };
    let Some(model) = llm_models::get(pool, cfg.primary_model_id).await? else {
        return Ok(false);
    };
    let Some(digest) = model.weights_digest.as_deref() else {
        return Ok(false);
    };
    let runs = bench::list(pool, 50).await?;
    // Only complete full-scan runs count (a quick run never exercises the decision layer).
    Ok(runs
        .iter()
        .filter(|r| r.complete && r.scan_kind == "full")
        .any(|r| {
            let m = &r.models["decision"];
            let name = m["model_name"].as_str().or_else(|| m["model"].as_str());
            name == Some(model.model_name.as_str())
                && m["weights_digest"].as_str() == Some(digest)
                && retention(&r.summary).is_some_and(|s| s >= DECISION_GATE_RETENTION)
        }))
}

/// First-pass retention of a scored run: `sum k / sum n` over the apps' `first_pass_retention`.
fn retention(summary: &Value) -> Option<f64> {
    let (mut k, mut n) = (0u64, 0u64);
    for app in summary["apps"].as_object()?.values() {
        let r = &app["first_pass_retention"];
        if let (Some(rk), Some(rn)) = (r["k"].as_u64(), r["n"].as_u64()) {
            k += rk;
            n += rn;
        }
    }
    (n > 0).then(|| k as f64 / n as f64)
}

/// The response for `access` (admins see the admin-only part).
async fn project_dto(
    state: &AppState,
    project_id: Uuid,
    admin: bool,
) -> AppResult<ProjectScanConfig> {
    let pool = &state.pool;
    let row = settings::get_project(pool, project_id).await?;
    let mut conn = pool.acquire().await?;
    let eff = settings::effective(&mut conn, project_id).await?;
    drop(conn);
    let gate = decision_gate_passed(pool, Some(project_id)).await?;
    let users = user_refs(pool, [row.as_ref().and_then(|r| r.updated_by)]).await?;
    let effective = EffectiveScanConfig {
        branch: eff.branch,
        cost_ceiling_micros: eff.cost_ceiling_micros,
        token_ceiling: eff.token_ceiling,
        wall_clock_limit_secs: eff.wall_clock_limit_secs,
        isolated_tests: eff.isolated_tests,
        decision_mode: eff.decision_mode,
        manual_scans_per_day: eff.manual_scans_per_day,
        reverify_per_day: eff.reverify_per_day,
        tools_only_scans_per_day: eff.tools_only_scans_per_day,
        profile_ceiling_micros: eff.profile_ceiling_micros,
        targeted_cost_ceiling_micros: eff.targeted_cost_ceiling_micros,
    };
    let admin_part = |r: Option<&ProjectScanConfigRow>| {
        admin.then(|| ProjectScanConfigAdmin {
            install_command: r.and_then(|r| r.install_command.clone()),
            build_command: r.and_then(|r| r.build_command.clone()),
            extra_egress_hosts: r.map(|r| r.extra_egress_hosts.clone()).unwrap_or_default(),
        })
    };
    Ok(match &row {
        Some(r) => ProjectScanConfig {
            project_id,
            branch: r.branch.clone(),
            cost_ceiling_micros: r.cost_ceiling_micros,
            token_ceiling: r.token_ceiling,
            wall_clock_limit_secs: r.wall_clock_limit_secs,
            isolated_tests: r.isolated_tests,
            decision_mode: r.decision_mode,
            install_mode: r.install_mode,
            build_mode: r.build_mode,
            ignore_install_scripts: r.ignore_install_scripts,
            deprioritised_paths: r.deprioritised_paths.clone(),
            manual_scans_per_day: r.manual_scans_per_day,
            reverify_per_day: r.reverify_per_day,
            tools_only_scans_per_day: r.tools_only_scans_per_day,
            profile_ceiling_micros: r.profile_ceiling_micros,
            targeted_cost_ceiling_micros: r.targeted_cost_ceiling_micros,
            submodules: r.submodules,
            admin: admin_part(Some(r)),
            effective,
            decision_gate_passed: gate,
            updated_by: user_ref(&users, r.updated_by),
            updated_at: Some(r.updated_at),
        },
        None => ProjectScanConfig {
            project_id,
            branch: None,
            cost_ceiling_micros: None,
            token_ceiling: None,
            wall_clock_limit_secs: None,
            isolated_tests: None,
            decision_mode: ProjectDecisionMode::Inherit,
            install_mode: CommandMode::Auto,
            build_mode: CommandMode::Auto,
            ignore_install_scripts: false,
            deprioritised_paths: Vec::new(),
            manual_scans_per_day: None,
            reverify_per_day: None,
            tools_only_scans_per_day: None,
            profile_ceiling_micros: None,
            targeted_cost_ceiling_micros: None,
            submodules: api_types::settings::SubmoduleMode::List,
            admin: admin_part(None),
            effective,
            decision_gate_passed: gate,
            updated_by: None,
            updated_at: None,
        },
    })
}

/// `projects.scan_config.get` — member. Readers and resolvers get no `admin` part.
pub async fn project_get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ProjectIdParams,
) -> AppResult<ProjectScanConfig> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    project_dto(state, project_id, who.is_admin()).await
}

/// Whether the patch sends a guarded field: custom commands run code in the sandbox (§ 21.1).
/// Conditional step-up fires whenever such a field is *sent* (WP1 gate), including a mode switch
/// to `custom`, never only when the value changes.
fn needs_step_up(p: &UpdateProjectScanConfigRequest) -> bool {
    p.install_command.is_some()
        || p.build_command.is_some()
        || p.install_mode == Some(CommandMode::Custom)
        || p.build_mode == Some(CommandMode::Custom)
}

fn validate_project(p: &UpdateProjectScanConfigRequest) -> AppResult<()> {
    let mut v = Validator::new();
    let cmd_ok = |c: &Option<Option<String>>| {
        c.as_ref().and_then(|c| c.as_deref()).is_none_or(|c| {
            let n = c.chars().count();
            (1..=4000).contains(&n) && !c.trim().is_empty() && !c.contains('\0')
        })
    };
    v.check(
        p.branch
            .as_ref()
            .and_then(|b| b.as_deref())
            .is_none_or(validate::branch),
        "branch",
        "invalid_format",
    )
    .check(
        p.cost_ceiling_micros.flatten().is_none_or(|c| c >= 0),
        "cost_ceiling_micros",
        "out_of_range",
    )
    .check(
        p.token_ceiling.flatten().is_none_or(|t| t > 0),
        "token_ceiling",
        "out_of_range",
    )
    .check(
        p.wall_clock_limit_secs
            .flatten()
            .is_none_or(|s| (300..=172_800).contains(&s)),
        "wall_clock_limit_secs",
        "out_of_range",
    )
    .check(
        cmd_ok(&p.install_command),
        "install_command",
        "invalid_format",
    )
    .check(cmd_ok(&p.build_command), "build_command", "invalid_format")
    .check(
        p.manual_scans_per_day
            .flatten()
            .is_none_or(|d| (0..=1000).contains(&d)),
        "manual_scans_per_day",
        "out_of_range",
    )
    .check(
        p.reverify_per_day
            .flatten()
            .is_none_or(|d| (0..=1000).contains(&d)),
        "reverify_per_day",
        "out_of_range",
    )
    .check(
        p.tools_only_scans_per_day
            .flatten()
            .is_none_or(|d| (0..=1000).contains(&d)),
        "tools_only_scans_per_day",
        "out_of_range",
    )
    .check(
        p.profile_ceiling_micros
            .flatten()
            .is_none_or(|c| (0..=PROFILE_CEILING_MAX).contains(&c)),
        "profile_ceiling_micros",
        "out_of_range",
    )
    .check(
        p.targeted_cost_ceiling_micros
            .flatten()
            .is_none_or(|c| c >= 0),
        "targeted_cost_ceiling_micros",
        "out_of_range",
    );
    if let Some(h) = &p.extra_egress_hosts {
        check_hosts(&mut v, "extra_egress_hosts", h, MAX_PROJECT_EGRESS);
    }
    if let Some(d) = &p.deprioritised_paths {
        v.check(
            d.len() <= MAX_DEPRIORITISED,
            "deprioritised_paths",
            "too_many",
        )
        .check(
            d.iter().all(|g| path_glob(g)),
            "deprioritised_paths",
            "invalid_format",
        );
    }
    v.finish()
}

/// Audit view of a project configuration. Commands are reported as changed, never by value
/// (an admin might have pasted a credential into one; the UI warns against it).
fn project_fields(r: Option<&ProjectScanConfigRow>) -> Map<String, Value> {
    let Some(r) = r else {
        return Map::new();
    };
    let digest = |c: &Option<String>| {
        c.as_ref()
            .map(|c| app_core::findings::canonical::sha256_hex(c.as_bytes())[..12].to_owned())
    };
    let v = json!({
        "branch": r.branch,
        "cost_ceiling_micros": r.cost_ceiling_micros,
        "token_ceiling": r.token_ceiling,
        "wall_clock_limit_secs": r.wall_clock_limit_secs,
        "isolated_tests": r.isolated_tests,
        "decision_mode": r.decision_mode,
        "install_mode": r.install_mode,
        "install_command_sha256": digest(&r.install_command),
        "build_mode": r.build_mode,
        "build_command_sha256": digest(&r.build_command),
        "ignore_install_scripts": r.ignore_install_scripts,
        "extra_egress_hosts": r.extra_egress_hosts,
        "deprioritised_paths": r.deprioritised_paths,
        "manual_scans_per_day": r.manual_scans_per_day,
        "reverify_per_day": r.reverify_per_day,
        "tools_only_scans_per_day": r.tools_only_scans_per_day,
        "profile_ceiling_micros": r.profile_ceiling_micros,
        "targeted_cost_ceiling_micros": r.targeted_cost_ceiling_micros,
        "submodules": r.submodules,
    });
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// `projects.scan_config.put` — project-admin, +reauth whenever a custom install/build command
/// or mode is sent. `decision_mode = active` needs the benchmark gate (§ 18).
pub async fn project_put(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: UpdateProjectScanConfigParams,
) -> AppResult<ProjectScanConfig> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    if needs_step_up(&p.patch) {
        who.require_recent_auth(state).await?;
    }
    let req = p.patch;
    validate_project(&req)?;
    if req.decision_mode == Some(ProjectDecisionMode::Active)
        && !decision_gate_passed(&state.pool, Some(project_id)).await?
    {
        return Err(app_core::AppError::invalid_field(
            "decision_mode",
            "benchmark_gate",
        ));
    }
    let patch = ProjectScanConfigPatch {
        branch: req.branch,
        cost_ceiling_micros: req.cost_ceiling_micros,
        token_ceiling: req.token_ceiling,
        wall_clock_limit_secs: req.wall_clock_limit_secs,
        isolated_tests: req.isolated_tests,
        decision_mode: req.decision_mode,
        install_mode: req.install_mode,
        install_command: req.install_command,
        build_mode: req.build_mode,
        build_command: req.build_command,
        ignore_install_scripts: req.ignore_install_scripts,
        extra_egress_hosts: req.extra_egress_hosts.map(dedup),
        deprioritised_paths: req.deprioritised_paths,
        manual_scans_per_day: req.manual_scans_per_day,
        reverify_per_day: req.reverify_per_day,
        tools_only_scans_per_day: req.tools_only_scans_per_day,
        profile_ceiling_micros: req.profile_ceiling_micros,
        targeted_cost_ceiling_micros: req.targeted_cost_ceiling_micros,
        submodules: req.submodules,
    };
    let mut tx = state.pool.begin().await?;
    let (before_row, after_row) =
        settings::upsert_project(&mut tx, project_id, &patch, who.user.id).await?;
    let (before, after) = changed(
        &project_fields(before_row.as_ref()),
        &project_fields(Some(&after_row)),
    );
    let mut pending = Vec::new();
    if !after.is_empty() {
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::PROJECT_SCAN_CONFIG_UPDATE)
                .target("project", project_id)
                .summary(json!({ "before": before, "after": after })),
        )
        .await?;
        pending.push(
            state
                .notify(
                    &mut tx,
                    ev::PROJECT_SCAN_CONFIG_UPDATED,
                    Some(project_id),
                    json!({}),
                )
                .await?,
        );
    }
    tx.commit().await?;
    state.emit(pending);
    project_dto(state, project_id, true).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_hosts_are_dns_names_only() {
        for ok in [
            "registry.npmjs.org",
            "proxy.golang.org",
            "npm.pkg.acme-corp.example",
        ] {
            assert!(egress_host(ok), "{ok}");
        }
        for bad in [
            "localhost",
            "10.0.0.1",
            "Registry.npmjs.org",
            "registry.npmjs.org:443",
            "https://registry.npmjs.org",
            "-bad.example",
            "a..example",
            "[::1]",
            "*.example.com",
        ] {
            assert!(!egress_host(bad), "{bad}");
        }
    }

    #[test]
    fn step_up_fires_whenever_a_command_field_is_sent() {
        let mut p = UpdateProjectScanConfigRequest::default();
        assert!(!needs_step_up(&p));
        p.install_command = Some(None);
        assert!(needs_step_up(&p), "clearing is still sending");
        let p = UpdateProjectScanConfigRequest {
            build_mode: Some(CommandMode::Custom),
            ..Default::default()
        };
        assert!(needs_step_up(&p));
        let p = UpdateProjectScanConfigRequest {
            build_mode: Some(CommandMode::Skip),
            branch: Some(Some("dev".into())),
            ..Default::default()
        };
        assert!(!needs_step_up(&p));
    }

    #[test]
    fn retention_sums_over_apps() {
        let s = json!({"apps": {
            "a": {"first_pass_retention": {"k": 9, "n": 10}},
            "b": {"first_pass_retention": {"k": 10, "n": 10}},
            "c": {"first_pass_retention": null}
        }});
        assert_eq!(retention(&s), Some(0.95));
        assert_eq!(retention(&json!({"apps": {}})), None);
    }
}
