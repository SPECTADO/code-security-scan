//! LLM settings domain logic (`docs/design/stage2.md` § 30 and § 34, ADR 0044, ADR 0049): the
//! model catalogue (§ 30.5), the fixed agent roles (§ 30.6), the tier estimate and parameter
//! resolution of an import (§ 30.4, § 34.11), the import suggestions (§ 30.3), the probe plan with
//! the decision task set (§ 30.7, § 34.14), the evaluation states (§ 34.12), the decision-model
//! rule (§ 34.14) and the ranking rule `rank.v2` with primary and two backups (§ 34.13). Pure
//! functions, no I/O.

pub mod catalogue;
pub mod evaluation;
pub mod import;
pub mod plan;
pub mod proposal;
pub mod rank;
pub mod roles;
pub mod suggest;
pub mod suitability;
pub mod toml_subset;

/// Version of the fixed ranking rule (§ 30.8, `rank.v2` § 34.13, `rank.v3` § 38), stored with every proposal.
pub const RANK_RULE_VERSION: i16 = 3;
/// Version of the aptitude probe task set of the chat groups (§ 30.7), stored with every probe
/// run and, for an evaluated model, in `llm_models.evaluation_version`.
pub const PROBE_VERSION: i16 = 1;
/// Version of the decision task set (§ 34.14), stored in `llm_probe_runs.decision_version` and
/// `llm_models.evaluation_decision_version`.
pub const DECISION_PROBE_VERSION: i16 = 1;
/// Version of the cases of the thorough evaluation (§ 38), the `probe_version` of its runs.
pub const DEEP_PROBE_VERSION: i16 = 1;
/// Default ceiling of a thorough evaluation, micro-USD (§ 38).
pub const DEEP_CEILING_DEFAULT: i64 = 2_000_000;
/// Highest ceiling of one probe run, micro-USD (§ 30.7; the migration's CHECK).
pub const PROBE_CEILING_MAX: i64 = 5_000_000;
/// Ceiling of the referee calls of one proposal, micro-USD (§ 30.9, § 34.13).
pub const REFEREE_CEILING: i64 = 200_000;
/// Most models of one probe run and most tasks in all (§ 30.7).
pub const PROBE_MAX_MODELS: usize = 20;
pub const PROBE_MAX_TASKS: usize = 200;
/// Bounds and default of the evaluation ceiling per model, micro-USD (§ 34.12: USD 0.05 to
/// 5.00, default 0.50; the CHECK of `llm_settings` and `llm_models`).
pub const EVALUATION_CEILING_MIN: i64 = 50_000;
pub const EVALUATION_CEILING_MAX: i64 = 5_000_000;
pub const EVALUATION_CEILING_DEFAULT: i64 = 500_000;
/// Most models of one `llm_models.evaluate` request and most models queued at once (§ 34.12).
pub const EVALUATE_MAX_REQUEST: usize = 50;
pub const EVALUATION_MAX_QUEUED: i64 = 200;
/// A proposed primary must score at least this much above the current one to flag a group as
/// `better` (§ 34.13 (a)).
pub const BETTER_PRIMARY_MARGIN: i16 = 5;
