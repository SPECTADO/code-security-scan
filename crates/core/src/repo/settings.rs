//! `scan_settings` (one row) and `project_scan_configs` (WP8; `docs/design/stage2.md` § 3.3).

use sqlx::{Connection, FromRow, PgConnection, PgPool, Postgres, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{CommandMode, DecisionMode, Micros, ProjectDecisionMode, SubmoduleMode};
use crate::error::{self, AppError, AppResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSettingsRow {
    pub cost_ceiling_micros: Micros,
    pub token_ceiling: Option<i64>,
    pub wall_clock_limit_secs: i32,
    pub critic_reserve_pct: i16,
    pub reverify_ceiling_micros: Micros,
    pub isolated_tests_default: bool,
    pub egress_hosts: Vec<String>,
    pub llm_debug_log_days: i16,
    pub carry_over_first: bool,
    pub decision_mode_default: DecisionMode,
    pub manual_scans_per_day: i16,
    pub reverify_per_day: i16,
    pub tools_only_scans_per_day: i16,
    /// § 31.8: ceiling of one profile model-layer run (0 = off).
    pub profile_ceiling_micros: Micros,
    /// § 36.9: targeted-scan ceiling; `None` = half of the effective full-scan ceiling.
    pub targeted_cost_ceiling_micros: Option<Micros>,
    /// § 31.10: start a tools-only scan when a project becomes ready.
    pub auto_first_scan: bool,
    pub updated_by: Option<Uuid>,
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanSettingsPatch {
    pub cost_ceiling_micros: Option<Micros>,
    pub token_ceiling: Option<Option<i64>>,
    pub wall_clock_limit_secs: Option<i32>,
    pub critic_reserve_pct: Option<i16>,
    pub reverify_ceiling_micros: Option<Micros>,
    pub isolated_tests_default: Option<bool>,
    pub egress_hosts: Option<Vec<String>>,
    pub llm_debug_log_days: Option<i16>,
    pub carry_over_first: Option<bool>,
    pub decision_mode_default: Option<DecisionMode>,
    pub manual_scans_per_day: Option<i16>,
    pub reverify_per_day: Option<i16>,
    pub tools_only_scans_per_day: Option<i16>,
    pub profile_ceiling_micros: Option<Micros>,
    pub targeted_cost_ceiling_micros: Option<Option<Micros>>,
    pub auto_first_scan: Option<bool>,
}

/// A project's overrides; `None` columns inherit the global value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectScanConfigRow {
    pub project_id: Uuid,
    pub branch: Option<String>,
    pub cost_ceiling_micros: Option<Micros>,
    pub token_ceiling: Option<i64>,
    pub wall_clock_limit_secs: Option<i32>,
    pub isolated_tests: Option<bool>,
    pub decision_mode: ProjectDecisionMode,
    pub install_mode: CommandMode,
    pub install_command: Option<String>,
    pub build_mode: CommandMode,
    pub build_command: Option<String>,
    pub ignore_install_scripts: bool,
    pub extra_egress_hosts: Vec<String>,
    pub deprioritised_paths: Vec<String>,
    pub manual_scans_per_day: Option<i16>,
    pub reverify_per_day: Option<i16>,
    pub tools_only_scans_per_day: Option<i16>,
    /// § 31.8: profile model-layer ceiling override.
    pub profile_ceiling_micros: Option<Micros>,
    /// § 36.9: targeted-scan ceiling override.
    pub targeted_cost_ceiling_micros: Option<Micros>,
    /// Git submodule policy (ADR 0038 D12).
    pub submodules: SubmoduleMode,
    pub updated_by: Option<Uuid>,
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectScanConfigPatch {
    pub branch: Option<Option<String>>,
    pub cost_ceiling_micros: Option<Option<Micros>>,
    pub token_ceiling: Option<Option<i64>>,
    pub wall_clock_limit_secs: Option<Option<i32>>,
    pub isolated_tests: Option<Option<bool>>,
    pub decision_mode: Option<ProjectDecisionMode>,
    pub install_mode: Option<CommandMode>,
    pub install_command: Option<Option<String>>,
    pub build_mode: Option<CommandMode>,
    pub build_command: Option<Option<String>>,
    pub ignore_install_scripts: Option<bool>,
    pub extra_egress_hosts: Option<Vec<String>>,
    pub deprioritised_paths: Option<Vec<String>>,
    pub manual_scans_per_day: Option<Option<i16>>,
    pub reverify_per_day: Option<Option<i16>>,
    pub tools_only_scans_per_day: Option<Option<i16>>,
    pub profile_ceiling_micros: Option<Option<Micros>>,
    pub targeted_cost_ceiling_micros: Option<Option<Micros>>,
    pub submodules: Option<SubmoduleMode>,
}

/// Project override else global, as a scan started now would use it (copied into
/// `scans.config_snapshot` at start, § 9.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveSettings {
    pub branch: String,
    pub cost_ceiling_micros: Micros,
    pub token_ceiling: Option<i64>,
    pub wall_clock_limit_secs: i32,
    pub critic_reserve_pct: i16,
    pub reverify_ceiling_micros: Micros,
    pub isolated_tests: bool,
    pub decision_mode: DecisionMode,
    pub install_mode: CommandMode,
    pub install_command: Option<String>,
    pub build_mode: CommandMode,
    pub build_command: Option<String>,
    pub ignore_install_scripts: bool,
    pub egress_hosts: Vec<String>,
    pub deprioritised_paths: Vec<String>,
    pub carry_over_first: bool,
    pub llm_debug_log_days: i16,
    pub manual_scans_per_day: i16,
    pub reverify_per_day: i16,
    pub tools_only_scans_per_day: i16,
    /// § 31.8: profile model-layer ceiling (project override else global).
    pub profile_ceiling_micros: Micros,
    /// § 36.9: targeted-scan ceiling (project override, else global, else half of
    /// `cost_ceiling_micros`).
    pub targeted_cost_ceiling_micros: Micros,
    /// § 31.10 (global only).
    pub auto_first_scan: bool,
    /// `list` when the project has no configuration row (D12 default).
    pub submodules: SubmoduleMode,
}

const SETTINGS_COLUMNS: &str = "cost_ceiling_micros, token_ceiling, wall_clock_limit_secs, \
    critic_reserve_pct, reverify_ceiling_micros, isolated_tests_default, egress_hosts, \
    llm_debug_log_days, carry_over_first, decision_mode_default, manual_scans_per_day, \
    reverify_per_day, tools_only_scans_per_day, profile_ceiling_micros, targeted_cost_ceiling_micros, \
    auto_first_scan, updated_by, updated_at";

const PROJECT_COLUMNS: &str = "project_id, branch, cost_ceiling_micros, token_ceiling, \
    wall_clock_limit_secs, isolated_tests, decision_mode, install_mode, install_command, \
    build_mode, build_command, ignore_install_scripts, extra_egress_hosts, deprioritised_paths, \
    manual_scans_per_day, reverify_per_day, tools_only_scans_per_day, profile_ceiling_micros, \
    targeted_cost_ceiling_micros, submodules, updated_by, updated_at";

#[derive(FromRow)]
struct SettingsDb {
    cost_ceiling_micros: i64,
    token_ceiling: Option<i64>,
    wall_clock_limit_secs: i32,
    critic_reserve_pct: i16,
    reverify_ceiling_micros: i64,
    isolated_tests_default: bool,
    egress_hosts: Vec<String>,
    llm_debug_log_days: i16,
    carry_over_first: bool,
    decision_mode_default: String,
    manual_scans_per_day: i16,
    reverify_per_day: i16,
    tools_only_scans_per_day: i16,
    profile_ceiling_micros: i64,
    targeted_cost_ceiling_micros: Option<i64>,
    auto_first_scan: bool,
    updated_by: Option<Uuid>,
    updated_at: OffsetDateTime,
}

fn parse<T>(value: &str, parse: fn(&str) -> Option<T>, what: &str) -> AppResult<T> {
    parse(value).ok_or_else(|| AppError::Internal(format!("unknown {what} {value:?} in database")))
}

impl SettingsDb {
    fn into_row(self) -> AppResult<ScanSettingsRow> {
        Ok(ScanSettingsRow {
            cost_ceiling_micros: self.cost_ceiling_micros,
            token_ceiling: self.token_ceiling,
            wall_clock_limit_secs: self.wall_clock_limit_secs,
            critic_reserve_pct: self.critic_reserve_pct,
            reverify_ceiling_micros: self.reverify_ceiling_micros,
            isolated_tests_default: self.isolated_tests_default,
            egress_hosts: self.egress_hosts,
            llm_debug_log_days: self.llm_debug_log_days,
            carry_over_first: self.carry_over_first,
            decision_mode_default: parse(
                &self.decision_mode_default,
                DecisionMode::parse,
                "decision mode",
            )?,
            manual_scans_per_day: self.manual_scans_per_day,
            reverify_per_day: self.reverify_per_day,
            tools_only_scans_per_day: self.tools_only_scans_per_day,
            profile_ceiling_micros: self.profile_ceiling_micros,
            targeted_cost_ceiling_micros: self.targeted_cost_ceiling_micros,
            auto_first_scan: self.auto_first_scan,
            updated_by: self.updated_by,
            updated_at: self.updated_at,
        })
    }
}

#[derive(FromRow)]
struct ProjectDb {
    project_id: Uuid,
    branch: Option<String>,
    cost_ceiling_micros: Option<i64>,
    token_ceiling: Option<i64>,
    wall_clock_limit_secs: Option<i32>,
    isolated_tests: Option<bool>,
    decision_mode: String,
    install_mode: String,
    install_command: Option<String>,
    build_mode: String,
    build_command: Option<String>,
    ignore_install_scripts: bool,
    extra_egress_hosts: Vec<String>,
    deprioritised_paths: Vec<String>,
    manual_scans_per_day: Option<i16>,
    reverify_per_day: Option<i16>,
    tools_only_scans_per_day: Option<i16>,
    profile_ceiling_micros: Option<i64>,
    targeted_cost_ceiling_micros: Option<i64>,
    submodules: String,
    updated_by: Option<Uuid>,
    updated_at: OffsetDateTime,
}

impl ProjectDb {
    fn into_row(self) -> AppResult<ProjectScanConfigRow> {
        Ok(ProjectScanConfigRow {
            project_id: self.project_id,
            branch: self.branch,
            cost_ceiling_micros: self.cost_ceiling_micros,
            token_ceiling: self.token_ceiling,
            wall_clock_limit_secs: self.wall_clock_limit_secs,
            isolated_tests: self.isolated_tests,
            decision_mode: parse(
                &self.decision_mode,
                ProjectDecisionMode::parse,
                "project decision mode",
            )?,
            install_mode: parse(&self.install_mode, CommandMode::parse, "install mode")?,
            install_command: self.install_command,
            build_mode: parse(&self.build_mode, CommandMode::parse, "build mode")?,
            build_command: self.build_command,
            ignore_install_scripts: self.ignore_install_scripts,
            extra_egress_hosts: self.extra_egress_hosts,
            deprioritised_paths: self.deprioritised_paths,
            manual_scans_per_day: self.manual_scans_per_day,
            reverify_per_day: self.reverify_per_day,
            tools_only_scans_per_day: self.tools_only_scans_per_day,
            profile_ceiling_micros: self.profile_ceiling_micros,
            targeted_cost_ceiling_micros: self.targeted_cost_ceiling_micros,
            submodules: parse(&self.submodules, SubmoduleMode::parse, "submodule mode")?,
            updated_by: self.updated_by,
            updated_at: self.updated_at,
        })
    }
}

/// A CHECK violation of these tables is an input the API should have refused; report it as a
/// validation error on the constraint's column instead of a server fault.
fn map_write(e: sqlx::Error) -> AppError {
    if error::is_check_violation(&e, None) {
        let field = error::constraint_name(&e)
            .map(|c| {
                c.trim_start_matches("scan_settings_")
                    .trim_start_matches("project_scan_configs_")
                    .trim_end_matches("_check")
                    .to_owned()
            })
            .unwrap_or_else(|| "settings".into());
        return AppError::invalid_field(&field, "out_of_range");
    }
    e.into()
}

async fn get_conn(conn: &mut PgConnection, lock: bool) -> AppResult<ScanSettingsRow> {
    let sql = format!(
        "SELECT {SETTINGS_COLUMNS} FROM scan_settings WHERE id = 1{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, SettingsDb>(sqlx::AssertSqlSafe(sql))
        .fetch_optional(conn)
        .await?
        .ok_or_else(|| AppError::Internal("scan_settings has no row".into()))?
        .into_row()
}

/// The global scan settings (the single row created by the migration).
pub async fn get(pool: &PgPool) -> AppResult<ScanSettingsRow> {
    let mut conn = pool.acquire().await?;
    get_conn(&mut conn, false).await
}

/// PATCH of the global settings; returns the row before and after (equal when nothing was
/// sent). CHECK violations answer `validation_failed` naming the column.
pub async fn update(
    conn: &mut PgConnection,
    patch: &ScanSettingsPatch,
    by: Uuid,
) -> AppResult<super::Changed<ScanSettingsRow>> {
    let mut tx = conn.begin().await?;
    let before = get_conn(&mut tx, true).await?;
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("UPDATE scan_settings SET ");
    let mut any = false;
    {
        let mut set = qb.separated(", ");
        macro_rules! col {
            ($field:ident) => {
                if let Some(v) = &patch.$field {
                    set.push(concat!(stringify!($field), " = "))
                        .push_bind_unseparated(v.clone());
                    any = true;
                }
            };
        }
        col!(cost_ceiling_micros);
        col!(token_ceiling);
        col!(wall_clock_limit_secs);
        col!(critic_reserve_pct);
        col!(reverify_ceiling_micros);
        col!(isolated_tests_default);
        col!(egress_hosts);
        col!(llm_debug_log_days);
        col!(carry_over_first);
        if let Some(v) = patch.decision_mode_default {
            set.push("decision_mode_default = ")
                .push_bind_unseparated(v.as_str());
            any = true;
        }
        col!(manual_scans_per_day);
        col!(reverify_per_day);
        col!(tools_only_scans_per_day);
        col!(profile_ceiling_micros);
        col!(targeted_cost_ceiling_micros);
        col!(auto_first_scan);
        if any {
            set.push("updated_by = ").push_bind_unseparated(by);
        }
    }
    if !any {
        tx.commit().await?;
        return Ok(super::Changed {
            after: before.clone(),
            before,
        });
    }
    qb.push(" WHERE id = 1");
    qb.build().execute(&mut *tx).await.map_err(map_write)?;
    let after = get_conn(&mut tx, false).await?;
    tx.commit().await?;
    Ok(super::Changed { before, after })
}

async fn get_project_conn(
    conn: &mut PgConnection,
    project_id: Uuid,
    lock: bool,
) -> AppResult<Option<ProjectScanConfigRow>> {
    let sql = format!(
        "SELECT {PROJECT_COLUMNS} FROM project_scan_configs WHERE project_id = $1{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, ProjectDb>(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_optional(conn)
        .await?
        .map(ProjectDb::into_row)
        .transpose()
}

/// The project's overrides; `None` when the project never had a configuration written.
pub async fn get_project(
    pool: &PgPool,
    project_id: Uuid,
) -> AppResult<Option<ProjectScanConfigRow>> {
    let mut conn = pool.acquire().await?;
    get_project_conn(&mut conn, project_id, false).await
}

/// Creates the project's row on first write.
///
/// Returns the row before (`None` for the first write) and after. The install and build
/// commands follow their mode: a `custom` mode needs a command, any other mode clears it, so a
/// patch that only switches the mode away from `custom` never leaves a stale command behind
/// (`validation_failed` `install_command|build_command` `required` otherwise). CHECK violations
/// answer `validation_failed` naming the column.
pub async fn upsert_project(
    conn: &mut PgConnection,
    project_id: Uuid,
    patch: &ProjectScanConfigPatch,
    by: Uuid,
) -> AppResult<(Option<ProjectScanConfigRow>, ProjectScanConfigRow)> {
    let mut tx = conn.begin().await?;
    let before = match get_project_conn(&mut tx, project_id, true).await? {
        Some(row) => Some(row),
        None => {
            let inserted: Option<Uuid> = sqlx::query_scalar(
                "INSERT INTO project_scan_configs (project_id, updated_by) VALUES ($1, $2) \
                 ON CONFLICT (project_id) DO NOTHING RETURNING project_id",
            )
            .bind(project_id)
            .bind(by)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                if error::is_foreign_key_violation(&e) {
                    AppError::not_found()
                } else {
                    e.into()
                }
            })?;
            match inserted {
                Some(_) => None,
                // A concurrent first write won the insert: its row is the state before ours.
                None => get_project_conn(&mut tx, project_id, true).await?,
            }
        }
    };
    let current = match &before {
        Some(row) => row.clone(),
        None => get_project_conn(&mut tx, project_id, true)
            .await?
            .ok_or_else(|| AppError::Internal("project scan config vanished".into()))?,
    };

    let install_mode = patch.install_mode.unwrap_or(current.install_mode);
    let install_command = match (install_mode, &patch.install_command) {
        (CommandMode::Custom, Some(c)) => c.clone(),
        (CommandMode::Custom, None) => current.install_command.clone(),
        (_, _) => None,
    };
    let build_mode = patch.build_mode.unwrap_or(current.build_mode);
    let build_command = match (build_mode, &patch.build_command) {
        (CommandMode::Custom, Some(c)) => c.clone(),
        (CommandMode::Custom, None) => current.build_command.clone(),
        (_, _) => None,
    };
    if install_mode == CommandMode::Custom && install_command.is_none() {
        return Err(AppError::invalid_field("install_command", "required"));
    }
    if build_mode == CommandMode::Custom && build_command.is_none() {
        return Err(AppError::invalid_field("build_command", "required"));
    }

    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("UPDATE project_scan_configs SET ");
    {
        let mut set = qb.separated(", ");
        macro_rules! col {
            ($field:ident) => {
                if let Some(v) = &patch.$field {
                    set.push(concat!(stringify!($field), " = "))
                        .push_bind_unseparated(v.clone());
                }
            };
        }
        col!(branch);
        col!(cost_ceiling_micros);
        col!(token_ceiling);
        col!(wall_clock_limit_secs);
        col!(isolated_tests);
        if let Some(v) = patch.decision_mode {
            set.push("decision_mode = ")
                .push_bind_unseparated(v.as_str());
        }
        set.push("install_mode = ")
            .push_bind_unseparated(install_mode.as_str());
        set.push("install_command = ")
            .push_bind_unseparated(install_command);
        set.push("build_mode = ")
            .push_bind_unseparated(build_mode.as_str());
        set.push("build_command = ")
            .push_bind_unseparated(build_command);
        col!(ignore_install_scripts);
        col!(extra_egress_hosts);
        col!(deprioritised_paths);
        col!(manual_scans_per_day);
        col!(reverify_per_day);
        col!(tools_only_scans_per_day);
        col!(profile_ceiling_micros);
        col!(targeted_cost_ceiling_micros);
        if let Some(v) = patch.submodules {
            set.push("submodules = ").push_bind_unseparated(v.as_str());
        }
        set.push("updated_by = ").push_bind_unseparated(by);
    }
    qb.push(" WHERE project_id = ").push_bind(project_id);
    qb.build().execute(&mut *tx).await.map_err(map_write)?;
    let after = get_project_conn(&mut tx, project_id, false)
        .await?
        .ok_or_else(|| AppError::Internal("project scan config vanished".into()))?;
    tx.commit().await?;
    Ok((before, after))
}

/// Project override else global, as a scan started now would use it. The branch falls back to
/// the project's default branch. `not_found` for a missing or archived project.
///
/// Takes a connection so the worker can read it inside the transaction that creates a scan.
pub async fn effective(conn: &mut PgConnection, project_id: Uuid) -> AppResult<EffectiveSettings> {
    let default_branch: String = sqlx::query_scalar(
        "SELECT default_branch FROM projects WHERE id = $1 AND archived_at IS NULL",
    )
    .bind(project_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(AppError::not_found)?;
    let global = get_conn(&mut *conn, false).await?;
    let project = get_project_conn(&mut *conn, project_id, false).await?;
    Ok(merge(&global, project.as_ref(), default_branch))
}

/// The merge rule of [`effective`] (pure, unit-tested).
pub fn merge(
    global: &ScanSettingsRow,
    project: Option<&ProjectScanConfigRow>,
    default_branch: String,
) -> EffectiveSettings {
    let decision_mode = match project.map(|p| p.decision_mode) {
        None | Some(ProjectDecisionMode::Inherit) => global.decision_mode_default,
        Some(ProjectDecisionMode::Off) => DecisionMode::Off,
        Some(ProjectDecisionMode::Shadow) => DecisionMode::Shadow,
        Some(ProjectDecisionMode::Active) => DecisionMode::Active,
    };
    let mut egress_hosts = global.egress_hosts.clone();
    if let Some(p) = project {
        for h in &p.extra_egress_hosts {
            if !egress_hosts.contains(h) {
                egress_hosts.push(h.clone());
            }
        }
    }
    let cost_ceiling_micros = project
        .and_then(|p| p.cost_ceiling_micros)
        .unwrap_or(global.cost_ceiling_micros);
    EffectiveSettings {
        branch: project
            .and_then(|p| p.branch.clone())
            .unwrap_or(default_branch),
        cost_ceiling_micros,
        token_ceiling: project
            .and_then(|p| p.token_ceiling)
            .or(global.token_ceiling),
        wall_clock_limit_secs: project
            .and_then(|p| p.wall_clock_limit_secs)
            .unwrap_or(global.wall_clock_limit_secs),
        critic_reserve_pct: global.critic_reserve_pct,
        reverify_ceiling_micros: global.reverify_ceiling_micros,
        isolated_tests: project
            .and_then(|p| p.isolated_tests)
            .unwrap_or(global.isolated_tests_default),
        decision_mode,
        install_mode: project.map_or(CommandMode::Auto, |p| p.install_mode),
        install_command: project.and_then(|p| p.install_command.clone()),
        build_mode: project.map_or(CommandMode::Auto, |p| p.build_mode),
        build_command: project.and_then(|p| p.build_command.clone()),
        ignore_install_scripts: project.is_some_and(|p| p.ignore_install_scripts),
        egress_hosts,
        deprioritised_paths: project
            .map(|p| p.deprioritised_paths.clone())
            .unwrap_or_default(),
        carry_over_first: global.carry_over_first,
        llm_debug_log_days: global.llm_debug_log_days,
        manual_scans_per_day: project
            .and_then(|p| p.manual_scans_per_day)
            .unwrap_or(global.manual_scans_per_day),
        reverify_per_day: project
            .and_then(|p| p.reverify_per_day)
            .unwrap_or(global.reverify_per_day),
        tools_only_scans_per_day: project
            .and_then(|p| p.tools_only_scans_per_day)
            .unwrap_or(global.tools_only_scans_per_day),
        profile_ceiling_micros: project
            .and_then(|p| p.profile_ceiling_micros)
            .unwrap_or(global.profile_ceiling_micros),
        targeted_cost_ceiling_micros: project
            .and_then(|p| p.targeted_cost_ceiling_micros)
            .or(global.targeted_cost_ceiling_micros)
            .unwrap_or(cost_ceiling_micros / 2),
        auto_first_scan: global.auto_first_scan,
        submodules: project.map_or(SubmoduleMode::List, |p| p.submodules),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global() -> ScanSettingsRow {
        ScanSettingsRow {
            cost_ceiling_micros: 20_000_000,
            token_ceiling: None,
            wall_clock_limit_secs: 21600,
            critic_reserve_pct: 25,
            reverify_ceiling_micros: 2_000_000,
            isolated_tests_default: false,
            egress_hosts: vec!["registry.npmjs.org".into()],
            llm_debug_log_days: 0,
            carry_over_first: true,
            decision_mode_default: DecisionMode::Shadow,
            manual_scans_per_day: 4,
            reverify_per_day: 20,
            tools_only_scans_per_day: 24,
            profile_ceiling_micros: 2_000_000,
            targeted_cost_ceiling_micros: None,
            auto_first_scan: true,
            updated_by: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn without_a_project_row_everything_is_global() {
        let e = merge(&global(), None, "main".into());
        assert_eq!(e.branch, "main");
        assert_eq!(e.cost_ceiling_micros, 20_000_000);
        assert_eq!(e.decision_mode, DecisionMode::Shadow);
        assert_eq!(e.install_mode, CommandMode::Auto);
        assert_eq!(e.submodules, SubmoduleMode::List);
        assert_eq!((e.manual_scans_per_day, e.reverify_per_day), (4, 20));
        assert_eq!(e.tools_only_scans_per_day, 24);
        assert_eq!(e.profile_ceiling_micros, 2_000_000);
        assert_eq!(
            e.targeted_cost_ceiling_micros, 10_000_000,
            "half of the full ceiling"
        );
        assert!(e.auto_first_scan);
    }

    #[test]
    fn targeted_ceiling_follows_the_full_ceiling_until_set() {
        let mut p = ProjectScanConfigRow {
            project_id: Uuid::nil(),
            branch: None,
            cost_ceiling_micros: Some(8_000_001),
            token_ceiling: None,
            wall_clock_limit_secs: None,
            isolated_tests: None,
            decision_mode: ProjectDecisionMode::Inherit,
            install_mode: CommandMode::Auto,
            install_command: None,
            build_mode: CommandMode::Auto,
            build_command: None,
            ignore_install_scripts: false,
            extra_egress_hosts: vec![],
            deprioritised_paths: vec![],
            manual_scans_per_day: None,
            reverify_per_day: None,
            tools_only_scans_per_day: None,
            profile_ceiling_micros: None,
            targeted_cost_ceiling_micros: None,
            submodules: SubmoduleMode::List,
            updated_by: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        };
        // Half of the project's own full ceiling, rounded down.
        assert_eq!(
            merge(&global(), Some(&p), "m".into()).targeted_cost_ceiling_micros,
            4_000_000
        );
        let mut g = global();
        g.targeted_cost_ceiling_micros = Some(3_000_000);
        assert_eq!(
            merge(&g, Some(&p), "m".into()).targeted_cost_ceiling_micros,
            3_000_000
        );
        p.targeted_cost_ceiling_micros = Some(1);
        assert_eq!(
            merge(&g, Some(&p), "m".into()).targeted_cost_ceiling_micros,
            1
        );
    }

    #[test]
    fn project_overrides_win_and_egress_hosts_are_merged() {
        let p = ProjectScanConfigRow {
            project_id: Uuid::nil(),
            branch: Some("dev".into()),
            cost_ceiling_micros: Some(5),
            token_ceiling: Some(100),
            wall_clock_limit_secs: None,
            isolated_tests: Some(true),
            decision_mode: ProjectDecisionMode::Off,
            install_mode: CommandMode::Custom,
            install_command: Some("npm ci".into()),
            build_mode: CommandMode::Skip,
            build_command: None,
            ignore_install_scripts: true,
            extra_egress_hosts: vec!["registry.npmjs.org".into(), "npm.acme.example".into()],
            deprioritised_paths: vec!["vendor/**".into()],
            manual_scans_per_day: Some(0),
            reverify_per_day: None,
            tools_only_scans_per_day: Some(50),
            profile_ceiling_micros: Some(0),
            targeted_cost_ceiling_micros: None,
            submodules: SubmoduleMode::FetchGithub,
            updated_by: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        };
        let e = merge(&global(), Some(&p), "main".into());
        assert_eq!(e.branch, "dev");
        assert_eq!(e.cost_ceiling_micros, 5);
        assert_eq!(e.token_ceiling, Some(100));
        assert_eq!(e.wall_clock_limit_secs, 21600);
        assert!(e.isolated_tests);
        assert_eq!(e.decision_mode, DecisionMode::Off);
        assert_eq!(
            e.egress_hosts,
            vec!["registry.npmjs.org", "npm.acme.example"]
        );
        assert_eq!((e.manual_scans_per_day, e.reverify_per_day), (0, 20));
        assert_eq!(e.tools_only_scans_per_day, 50);
        // Zero is an override (model layer off), not "inherit".
        assert_eq!(e.profile_ceiling_micros, 0);
        assert_eq!(e.submodules, SubmoduleMode::FetchGithub);
    }
}
