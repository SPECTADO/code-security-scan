//! Append-only audit log (admin read only).

use serde::{Deserialize, Serialize};

use crate::Timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    User,
    /// Background jobs and the server itself.
    System,
    /// `scanctl` maintenance commands.
    Cli,
    /// Unauthenticated requests (e.g. failed logins).
    Anonymous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditActor {
    pub kind: ActorKind,
    pub user_id: Option<uuid::Uuid>,
    /// Snapshot of the username (or attempted username) at the time of the event.
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: Timestamp,
    pub actor: AuditActor,
    /// Dotted action name, see [`actions`].
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,
    /// `{"before": {...}, "after": {...}, ...}` — never contains secrets.
    pub summary: serde_json::Value,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
}

/// `GET /audit-log` query. Keyset pagination: pass the previous response's `next_before_id`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuditListQuery {
    #[serde(default)]
    pub actor_id: Option<uuid::Uuid>,
    /// Exact action, or a prefix ending in `.` (e.g. `auth.`).
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub target_type: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub from: Option<Timestamp>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub to: Option<Timestamp>,
    #[serde(default)]
    pub before_id: Option<i64>,
    /// Default 50, max 200.
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditListResponse {
    /// Newest first.
    pub items: Vec<AuditEntry>,
    pub next_before_id: Option<i64>,
}

/// Canonical audit action names. The UI translates them; the backend must only use these.
pub mod actions {
    // auth
    pub const AUTH_LOGIN_PASSWORD: &str = "auth.login.password";
    pub const AUTH_LOGIN_TOTP: &str = "auth.login.totp";
    pub const AUTH_LOGIN_RECOVERY_CODE: &str = "auth.login.recovery_code";
    pub const AUTH_LOGIN_PASSKEY: &str = "auth.login.passkey";
    pub const AUTH_LOGIN_PASSWORDLESS: &str = "auth.login.passwordless";
    pub const AUTH_LOCKOUT: &str = "auth.lockout";
    pub const AUTH_LOGOUT: &str = "auth.logout";
    /// Step-up re-authentication (`/auth/reauth*`), success and failure; summary `{"method"}`.
    pub const AUTH_REAUTH: &str = "auth.reauth";
    pub const AUTH_SESSION_REVOKED: &str = "auth.session.revoked";
    pub const AUTH_PASSWORD_CHANGED: &str = "auth.password.changed";
    pub const AUTH_TOTP_ENROLLED: &str = "auth.totp.enrolled";
    pub const AUTH_TOTP_DISABLED: &str = "auth.totp.disabled";
    pub const AUTH_RECOVERY_CODES_REGENERATED: &str = "auth.recovery_codes.regenerated";
    pub const AUTH_PASSKEY_REGISTERED: &str = "auth.passkey.registered";
    pub const AUTH_PASSKEY_RENAMED: &str = "auth.passkey.renamed";
    pub const AUTH_PASSKEY_DELETED: &str = "auth.passkey.deleted";
    // setup
    pub const SETUP_TOKEN_ISSUED: &str = "setup.token.issued";
    pub const SETUP_COMPLETED: &str = "setup.completed";
    // users
    pub const USER_CREATED: &str = "user.created";
    pub const USER_UPDATED: &str = "user.updated";
    pub const USER_ROLE_CHANGED: &str = "user.role.changed";
    pub const USER_DISABLED: &str = "user.disabled";
    pub const USER_ENABLED: &str = "user.enabled";
    pub const USER_DELETED: &str = "user.deleted";
    pub const USER_PASSWORD_RESET: &str = "user.password.reset";
    pub const USER_MFA_RESET: &str = "user.mfa.reset";
    pub const USER_UNLOCKED: &str = "user.unlocked";
    pub const USER_PREFERENCES_UPDATED: &str = "user.preferences.updated";
    // projects & access
    pub const PROJECT_CREATED: &str = "project.created";
    pub const PROJECT_UPDATED: &str = "project.updated";
    pub const PROJECT_ARCHIVED: &str = "project.archived";
    pub const PROJECT_MEMBER_SET: &str = "project.member.set";
    pub const PROJECT_MEMBER_REMOVED: &str = "project.member.removed";
    // credentials
    pub const GITHUB_CREDENTIAL_CREATED: &str = "github_credential.created";
    pub const GITHUB_CREDENTIAL_UPDATED: &str = "github_credential.updated";
    pub const GITHUB_CREDENTIAL_TOKEN_REPLACED: &str = "github_credential.token_replaced";
    pub const GITHUB_CREDENTIAL_DELETED: &str = "github_credential.deleted";
    // maintenance
    pub const SECRETS_REENCRYPTED: &str = "secrets.reencrypted";
    // stage 2 (docs/design/stage2.md § 23): LLM configuration
    pub const LLM_CONNECTOR_CREATE: &str = "llm_connector.create";
    pub const LLM_CONNECTOR_UPDATE: &str = "llm_connector.update";
    pub const LLM_CONNECTOR_DELETE: &str = "llm_connector.delete";
    pub const LLM_CONNECTOR_TEST: &str = "llm_connector.test";
    pub const LLM_MODEL_CREATE: &str = "llm_model.create";
    pub const LLM_MODEL_UPDATE: &str = "llm_model.update";
    pub const LLM_MODEL_DELETE: &str = "llm_model.delete";
    pub const LLM_MODEL_IMPORT_PRICES: &str = "llm_model.import_prices";
    pub const AGENT_CONFIG_UPDATE: &str = "agent_config.update";
    pub const AGENT_CONFIG_DELETE: &str = "agent_config.delete";
    // stage 2: scan configuration
    pub const SCAN_SETTINGS_UPDATE: &str = "scan_settings.update";
    pub const PROJECT_SCAN_CONFIG_UPDATE: &str = "project.scan_config.update";
    // private package registries (ADR 0038 D9; summaries: kind, url host, scope, whether a token
    // is set; never the token)
    pub const PROJECT_REGISTRY_CREATE: &str = "project.registry.create";
    pub const PROJECT_REGISTRY_UPDATE: &str = "project.registry.update";
    pub const PROJECT_REGISTRY_DELETE: &str = "project.registry.delete";
    // repository visibility changed (system, ADR 0039; summary: before, after)
    pub const PROJECT_REPO_VISIBILITY_CHANGE: &str = "project.repo_visibility_change";
    pub const SCAN_SCHEDULE_CREATE: &str = "scan_schedule.create";
    pub const SCAN_SCHEDULE_UPDATE: &str = "scan_schedule.update";
    pub const SCAN_SCHEDULE_DELETE: &str = "scan_schedule.delete";
    // stage 2: scans (user: start, cancel; system: finish, schedule_skipped)
    pub const SCAN_START: &str = "scan.start";
    pub const SCAN_CANCEL: &str = "scan.cancel";
    pub const SCAN_FINISH: &str = "scan.finish";
    pub const SCAN_SCHEDULE_SKIPPED: &str = "scan.schedule_skipped";
    // stage 2: continuing an unfinished scan (user; § 32.10, ADR 0046)
    pub const SCAN_CONTINUE: &str = "scan.continue";
    // stage 2: findings (system: created, fixed, regression, dismissed)
    pub const FINDING_STATE_CHANGE: &str = "finding.state_change";
    pub const FINDING_ASSIGN: &str = "finding.assign";
    pub const FINDING_COMMENT: &str = "finding.comment";
    pub const FINDING_REVERIFY: &str = "finding.reverify";
    pub const FINDING_RESOLVE_REVIEW: &str = "finding.resolve_review";
    pub const FINDING_SEVERITY_PROPOSE: &str = "finding.severity_propose";
    pub const FINDING_SEVERITY_DECIDE: &str = "finding.severity_decide";
    pub const FINDING_SEVERITY_WITHDRAW: &str = "finding.severity_withdraw";
    pub const FINDING_CREATED: &str = "finding.created";
    pub const FINDING_FIXED: &str = "finding.fixed";
    pub const FINDING_REGRESSION: &str = "finding.regression";
    /// The Critic refuted an unverified (analyser-only) finding; closed as a false positive by
    /// the scanner (ADR 0043).
    pub const FINDING_DISMISSED: &str = "finding.dismissed";
    // stage 2: threat model (system: propose)
    pub const THREAT_MODEL_PROPOSE: &str = "threat_model.propose";
    pub const THREAT_MODEL_APPROVE: &str = "threat_model.approve";
    pub const THREAT_MODEL_REJECT: &str = "threat_model.reject";
    pub const THREAT_MODEL_EDIT: &str = "threat_model.edit";
    pub const THREAT_MODEL_CHANGE_REQUEST_CREATE: &str = "threat_model.change_request.create";
    pub const THREAT_MODEL_CHANGE_REQUEST_DECIDE: &str = "threat_model.change_request.decide";
    // stage 2: other (system: sandbox.*; cli: bench.run)
    pub const VERDICT_CACHE_INVALIDATE: &str = "verdict_cache.invalidate";
    pub const LLM_PAYLOAD_VIEW: &str = "llm_payload.view";
    pub const SANDBOX_CREATE: &str = "sandbox.create";
    pub const SANDBOX_DESTROY: &str = "sandbox.destroy";
    pub const BENCH_RUN: &str = "bench.run";
    // LLM settings (docs/design/stage2.md § 30.13, § 34.18; system: llm_probe.finish)
    pub const LLM_CONNECTOR_LIST_MODELS: &str = "llm_connector.list_models";
    pub const LLM_MODEL_IMPORT: &str = "llm_model.import";
    pub const LLM_PROBE_FINISH: &str = "llm_probe.finish";
    // model failover and LLM settings (§ 34.18). System: llm_model.out, llm_connector.out
    // ({model_id | connector_id, state, class, http_status, out_until, out_count}),
    // llm_model.back, llm_connector.back ({via: trial}), llm_assignment.auto_propose
    // ({proposal_id, better_groups}). Admin: the rest. Never keys, provider messages or output.
    pub const LLM_MODEL_OUT: &str = "llm_model.out";
    pub const LLM_CONNECTOR_OUT: &str = "llm_connector.out";
    pub const LLM_MODEL_BACK: &str = "llm_model.back";
    pub const LLM_CONNECTOR_BACK: &str = "llm_connector.back";
    pub const LLM_MODEL_PUT_BACK: &str = "llm_model.put_back";
    pub const LLM_CONNECTOR_PUT_BACK: &str = "llm_connector.put_back";
    pub const LLM_SETTINGS_UPDATE: &str = "llm_settings.update";
    pub const LLM_MODEL_EVALUATE: &str = "llm_model.evaluate";
    pub const LLM_MODEL_EVALUATE_MISSING: &str = "llm_model.evaluate_missing";
    pub const LLM_MODEL_EVALUATION_CANCEL: &str = "llm_model.evaluation_cancel";
    pub const LLM_ASSIGNMENT_PROPOSE: &str = "llm_assignment.propose";
    pub const LLM_ASSIGNMENT_APPLY: &str = "llm_assignment.apply";
    pub const LLM_ASSIGNMENT_DISCARD: &str = "llm_assignment.discard";
    pub const LLM_ASSIGNMENT_AUTO_PROPOSE: &str = "llm_assignment.auto_propose";
    pub const LLM_DECISION_MODEL_SET: &str = "llm_decision_model.set";
    // removals from the global assignment and the error reset (§ 34.29, ADR 0057).
    // `llm_assignment.remove` (admin for disable and delete, system for a hard refusal and the
    // start-up reconciliation): {reason, connector_id?, model_ids, places: [{agent_group, place,
    // model_id}], deleted_groups, superseded_proposals}. `llm_connector.clear_failure` (admin):
    // {error_class, http_status, failure_at, test_failed}; never the provider text.
    pub const LLM_ASSIGNMENT_REMOVE: &str = "llm_assignment.remove";
    pub const LLM_CONNECTOR_CLEAR_FAILURE: &str = "llm_connector.clear_failure";
    // project profile and automatic first scan (§ 31.11; system: profile_model_run, scan.auto_*)
    pub const PROJECT_PROFILE_REFRESH: &str = "project.profile_refresh";
    pub const PROJECT_PROFILE_CANCEL: &str = "project.profile_cancel";
    pub const PROJECT_PROFILE_MODEL_RUN: &str = "project.profile_model_run";
    pub const SCAN_AUTO_START: &str = "scan.auto_start";
    pub const SCAN_AUTO_SKIPPED: &str = "scan.auto_skipped";
    // archived projects (docs/design/stage2.md § 35.2; admin). `project.deleted` keeps the
    // project's slug, name and repository link and what was removed (the log is append-only).
    pub const PROJECT_RESTORED: &str = "project.restored";
    pub const PROJECT_DELETED: &str = "project.deleted";
    // repository access check (§ 35.1). `project.repo_access_check`: an admin or resolver asked
    // for a check; system: `project.repo_access_change` ({before, after, reason, http_status})
    // and `github_credential.check` ({before, after, http_status}). Never a token.
    pub const PROJECT_REPO_ACCESS_CHECK: &str = "project.repo_access_check";
    pub const PROJECT_REPO_ACCESS_CHANGE: &str = "project.repo_access_change";
    pub const GITHUB_CREDENTIAL_CHECK: &str = "github_credential.check";
}
