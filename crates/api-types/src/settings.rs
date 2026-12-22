//! Global scan settings, per-project scan configuration and schedules (docs/design/stage2.md
//! § 3.3, § 17, § 21.1). Money is integer micro-USD (1 USD = 1,000,000).
//!
//! The TypeScript mirror is `web/src/api/types.stage2.ts`; the wire contract test
//! (`crates/api/tests/wire_contract.rs`) keeps both in step.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::UserRef;

crate::wire_enum! {
    /// Decision layer mode (§ 18).
    pub enum DecisionMode {
        Off => "off",
        Shadow => "shadow",
        Active => "active",
    }
}

crate::wire_enum! {
    /// Project decision layer mode; `inherit` uses the global default.
    pub enum ProjectDecisionMode {
        Inherit => "inherit",
        Off => "off",
        Shadow => "shadow",
        Active => "active",
    }
}

crate::wire_enum! {
    /// Install/build step mode of a project (§ 7).
    pub enum CommandMode {
        Auto => "auto",
        Skip => "skip",
        Custom => "custom",
    }
}

crate::wire_enum! {
    /// Git submodule policy of a project (ADR 0038 D12). `list` (default): never fetched, every
    /// submodule is listed among the parts not scanned; `fetch_github`: submodules hosted on
    /// github.com are fetched with the project's credential (anonymously for a public project),
    /// the rest is listed.
    pub enum SubmoduleMode {
        List => "list",
        FetchGithub => "fetch_github",
    }
}

crate::wire_enum! {
    /// Kind of a private package registry (ADR 0038 D9).
    pub enum RegistryKind {
        Npm => "npm",
        GoProxy => "go_proxy",
    }
}

/// A private package registry of a project (ADR 0038 D9; `docs/design/stage2.md` § 7.8). The
/// token is write-only: only `token_hint` (its last four characters) is ever returned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectRegistry {
    pub id: uuid::Uuid,
    pub project_id: uuid::Uuid,
    pub kind: RegistryKind,
    /// Canonical `https` URL; its host joins the egress allow-list of the install step.
    pub url: String,
    /// npm: package scope (`@acme`), `null` = every package; Go: module path pattern (required).
    pub scope: Option<String>,
    pub token_hint: Option<String>,
    pub updated_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `projects.registries.put` (project-admin + step-up): creates (`id` absent) or replaces a
/// registry. `token` absent keeps the stored token unless `url`, `kind` or `scope` changes, which
/// clears it (the token must never follow a changed address); `null` removes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PutRegistryParams {
    pub project_id: uuid::Uuid,
    #[serde(default)]
    pub id: Option<uuid::Uuid>,
    pub kind: RegistryKind,
    pub url: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub token: Option<Option<String>>,
}

/// Global scan settings (one row).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanSettings {
    pub cost_ceiling_micros: i64,
    pub token_ceiling: Option<i64>,
    pub wall_clock_limit_secs: i32,
    pub critic_reserve_pct: i16,
    pub reverify_ceiling_micros: i64,
    pub isolated_tests_default: bool,
    pub egress_hosts: Vec<String>,
    pub llm_debug_log_days: i16,
    pub carry_over_first: bool,
    pub decision_mode_default: DecisionMode,
    pub manual_scans_per_day: i16,
    pub reverify_per_day: i16,
    /// User-started tools-only scans per project and UTC day (D10, ADR 0043); a separate cap
    /// from `manual_scans_per_day`.
    pub tools_only_scans_per_day: i16,
    /// Ceiling of one model-layer run of a project profile (§ 31.8; default USD 2, 0 = the
    /// model layer is off).
    pub profile_ceiling_micros: i64,
    /// Ceiling of a targeted scan (§ 36.9); `null` = half of `cost_ceiling_micros` (the
    /// default, ADR 0048).
    pub targeted_cost_ceiling_micros: Option<i64>,
    /// Start a tools-only scan automatically when a project becomes ready (§ 31.10).
    pub auto_first_scan: bool,
    pub updated_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `scan_settings.put` (admin): PATCH semantics.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpdateScanSettingsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_ceiling_micros: Option<i64>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub token_ceiling: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_clock_limit_secs: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critic_reserve_pct: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverify_ceiling_micros: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolated_tests_default: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_hosts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_debug_log_days: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carry_over_first: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_mode_default: Option<DecisionMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_scans_per_day: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverify_per_day: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_only_scans_per_day: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_ceiling_micros: Option<i64>,
    /// `null` = back to half of the full-scan ceiling.
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub targeted_cost_ceiling_micros: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_first_scan: Option<bool>,
}

/// Admin-only part of a project's scan configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectScanConfigAdmin {
    pub install_command: Option<String>,
    pub build_command: Option<String>,
    pub extra_egress_hosts: Vec<String>,
}

/// Project override or global default, as the next scan would use it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectiveScanConfig {
    pub branch: String,
    pub cost_ceiling_micros: i64,
    pub token_ceiling: Option<i64>,
    pub wall_clock_limit_secs: i32,
    pub isolated_tests: bool,
    pub decision_mode: DecisionMode,
    pub manual_scans_per_day: i16,
    pub reverify_per_day: i16,
    pub tools_only_scans_per_day: i16,
    /// Profile model-layer ceiling (§ 31.8).
    pub profile_ceiling_micros: i64,
    /// Targeted-scan ceiling (§ 36.9): the project override, else the global value, else half
    /// of the effective `cost_ceiling_micros`.
    pub targeted_cost_ceiling_micros: i64,
}

/// A project's scan configuration. Commands and egress hosts only for admins (`admin`, § 21.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectScanConfig {
    pub project_id: uuid::Uuid,
    pub branch: Option<String>,
    pub cost_ceiling_micros: Option<i64>,
    pub token_ceiling: Option<i64>,
    pub wall_clock_limit_secs: Option<i32>,
    pub isolated_tests: Option<bool>,
    pub decision_mode: ProjectDecisionMode,
    pub install_mode: CommandMode,
    pub build_mode: CommandMode,
    pub ignore_install_scripts: bool,
    pub deprioritised_paths: Vec<String>,
    pub manual_scans_per_day: Option<i16>,
    pub reverify_per_day: Option<i16>,
    pub tools_only_scans_per_day: Option<i16>,
    /// Profile model-layer ceiling override (§ 31.8); `null` = inherit.
    pub profile_ceiling_micros: Option<i64>,
    /// Targeted-scan ceiling override (§ 36.9); `null` = inherit.
    pub targeted_cost_ceiling_micros: Option<i64>,
    /// Git submodule policy (D12).
    pub submodules: SubmoduleMode,
    pub admin: Option<ProjectScanConfigAdmin>,
    pub effective: EffectiveScanConfig,
    /// Benchmark gate of the decision layer (§ 18).
    pub decision_gate_passed: bool,
    pub updated_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<Timestamp>,
}

/// PATCH of a project's scan configuration; `null` clears an override. Custom commands need re-auth.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpdateProjectScanConfigRequest {
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub branch: Option<Option<String>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub cost_ceiling_micros: Option<Option<i64>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub token_ceiling: Option<Option<i64>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub wall_clock_limit_secs: Option<Option<i32>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub isolated_tests: Option<Option<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_mode: Option<ProjectDecisionMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_mode: Option<CommandMode>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub install_command: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_mode: Option<CommandMode>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub build_command: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_install_scripts: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_egress_hosts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprioritised_paths: Option<Vec<String>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub manual_scans_per_day: Option<Option<i16>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub reverify_per_day: Option<Option<i16>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub tools_only_scans_per_day: Option<Option<i16>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile_ceiling_micros: Option<Option<i64>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub targeted_cost_ceiling_micros: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submodules: Option<SubmoduleMode>,
}

/// `projects.scan_config.put` params.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateProjectScanConfigParams {
    pub project_id: uuid::Uuid,
    pub patch: UpdateProjectScanConfigRequest,
}

/// A cron schedule of a project (§ 17).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanSchedule {
    pub id: uuid::Uuid,
    pub project_id: uuid::Uuid,
    pub cron: String,
    pub time_zone: String,
    pub branch: Option<String>,
    /// `full`, `quick` (ADR 0040) or `tools_only` (ADR 0042).
    pub kind: crate::scans::ScanKind,
    pub enabled: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_run_at: Option<Timestamp>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_run_at: Option<Timestamp>,
    pub last_scan_id: Option<uuid::Uuid>,
    /// The next three occurrences (preview).
    #[serde(with = "crate::rfc3339_vec")]
    pub next_runs: Vec<Timestamp>,
    pub created_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `projects.schedules.put`: creates (`id` absent) or replaces a schedule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PutScheduleParams {
    pub project_id: uuid::Uuid,
    #[serde(default)]
    pub id: Option<uuid::Uuid>,
    pub cron: String,
    /// IANA name; default `UTC`.
    #[serde(default)]
    pub time_zone: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    /// `full` (default) or `quick`; `reverify` is refused (`validation_failed`, field `kind`,
    /// reason `not_allowed`).
    #[serde(default)]
    pub kind: Option<crate::scans::ScanKind>,
    #[serde(default)]
    pub enabled: bool,
}
