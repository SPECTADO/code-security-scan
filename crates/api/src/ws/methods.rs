//! The WebSocket method catalogue (`docs/api/ws-protocol.md` § 8): one table that drives the
//! dispatcher and the list of method names (for the TypeScript method map and the contract
//! test that keeps code and document in sync).
//!
//! Every operation in the table is a function of [`crate::ops`] that performs its own guard;
//! the dispatcher only decodes params and encodes results. The three connection methods
//! (`system.ping`, `events.subscribe`, `events.unsubscribe`) need the socket's own state and are
//! handled by the connection task ([`super::connection`]).

use std::future::Future;

use api_types::ErrorCode;
use app_core::{AppError, AppResult, RequestContext};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::extract::Authenticated;
use crate::ops;
use crate::state::AppState;

/// One catalogue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodInfo {
    pub name: &'static str,
    /// Access label as in the protocol document (informational; the guard is in the operation).
    pub access: &'static str,
    /// Stage that introduced the method (1 or 2; `docs/design/stage2.md` § 21).
    pub stage: u8,
}

/// Methods handled by the connection itself.
pub const CONNECTION_METHODS: [MethodInfo; 3] = [
    MethodInfo {
        name: "system.ping",
        access: "user (no activity refresh)",
        stage: 1,
    },
    MethodInfo {
        name: "events.subscribe",
        access: "per topic",
        stage: 1,
    },
    MethodInfo {
        name: "events.unsubscribe",
        access: "user",
        stage: 1,
    },
];

macro_rules! ws_methods {
    ($( stage $stage:literal { $( $name:literal => $op:path, $access:literal; )* } )*) => {
        /// Operations dispatched to [`crate::ops`], in catalogue order.
        pub const OPERATIONS: &[MethodInfo] = &[
            $( $( MethodInfo { name: $name, access: $access, stage: $stage }, )* )*
        ];

        /// Runs operation `method` with `params`; `None` for a name that is not an operation.
        pub async fn dispatch(
            state: &AppState,
            who: &Authenticated,
            ctx: &RequestContext,
            method: &str,
            params: Value,
        ) -> Option<AppResult<Value>> {
            Some(match method {
                $( $( $name => call(params, |p| $op(state, who, ctx, p)).await, )* )*
                _ => return None,
            })
        }
    };
}

ws_methods! {
    stage 1 {
        "me.get" => ops::me::get, "user";
        "me.update" => ops::me::update, "user";
        "me.recovery_codes.status" => ops::me::recovery_codes_status, "user";
        "me.recovery_codes.regenerate" => ops::me::recovery_codes_regenerate, "user+reauth";
        "me.totp.disable" => ops::me::totp_disable, "user+reauth";
        "me.sessions.list" => ops::me::sessions_list, "user";
        "me.sessions.revoke" => ops::me::sessions_revoke, "user";
        "me.passkeys.list" => ops::passkeys::list, "user";
        "me.passkeys.register_start" => ops::passkeys::register_start, "user+reauth";
        "me.passkeys.register_finish" => ops::passkeys::register_finish, "user";
        "me.passkeys.rename" => ops::passkeys::rename, "user+reauth";
        "me.passkeys.delete" => ops::passkeys::delete, "user+reauth";
        "users.list" => ops::users::list, "admin";
        "users.get" => ops::users::get, "admin";
        "users.create" => ops::users::create, "admin, +reauth if role = admin";
        "users.update" => ops::users::update, "admin, +reauth if role changes or an admin is disabled";
        "users.delete" => ops::users::delete, "admin, +reauth if the target is an admin";
        "users.reset_password" => ops::users::reset_password, "admin+reauth";
        "users.reset_mfa" => ops::users::reset_mfa, "admin+reauth";
        "users.unlock" => ops::users::unlock, "admin";
        "projects.list" => ops::projects::list, "user";
        "projects.get" => ops::projects::get, "member";
        "projects.create" => ops::projects::create, "admin";
        "projects.update" => ops::projects::update, "project-admin";
        "projects.archive" => ops::projects::archive, "project-admin";
        "projects.members.list" => ops::members::list, "member";
        "projects.members.put" => ops::members::put, "project-admin";
        "projects.members.remove" => ops::members::remove, "project-admin";
        "github_credentials.list" => ops::github::list, "admin";
        "github_credentials.get" => ops::github::get, "admin";
        "github_credentials.create" => ops::github::create, "admin+reauth";
        "github_credentials.update" => ops::github::update, "admin, +reauth if token is sent";
        "github_credentials.delete" => ops::github::delete, "admin+reauth";
        "audit_log.list" => ops::audit::list, "admin";
    }
    // docs/api/ws-protocol.md § 8.1
    stage 2 {
        "llm_connectors.list" => ops::llm::connectors_list, "admin";
        "llm_connectors.get" => ops::llm::connectors_get, "admin";
        "llm_connectors.create" => ops::llm::connectors_create, "admin+reauth";
        "llm_connectors.update" => ops::llm::connectors_update, "admin, +reauth if key is sent, allow_private_network is turned on, base_url/kind change, or enabled is set to false";
        "llm_connectors.delete" => ops::llm::connectors_delete, "admin+reauth";
        "llm_connectors.test" => ops::llm::connectors_test, "admin";
        "llm_models.list" => ops::llm::models_list, "admin";
        "llm_models.create" => ops::llm::models_create, "admin";
        "llm_models.update" => ops::llm::models_update, "admin";
        "llm_models.delete" => ops::llm::models_delete, "admin";
        "llm_models.import_prices" => ops::llm::models_import_prices, "admin";
        // Model failover and LLM settings (docs/design/stage2.md § 34.16)
        "llm_connectors.put_back" => ops::llm_health::connector_put_back, "admin";
        "llm_connectors.clear_failure" => ops::llm_removals::clear_failure, "admin";
        "llm_models.put_back" => ops::llm_health::model_put_back, "admin";
        "llm_models.evaluate" => ops::llm_setup::models_evaluate, "admin";
        "llm_models.evaluate_missing" => ops::llm_setup::models_evaluate_missing, "admin";
        "llm_models.evaluation_cancel" => ops::llm_setup::models_evaluation_cancel, "admin";
        // What the models do now (§ 37)
        "llm_activity.get" => ops::llm_activity::get, "user";
        "llm_settings.get" => ops::llm_setup::settings_get, "admin";
        "llm_settings.update" => ops::llm_setup::settings_update, "admin";
        "llm_assignment.propose" => ops::llm_setup::assignment_propose, "admin";
        "llm_assignment.get" => ops::llm_setup::assignment_get, "admin";
        "llm_assignment.apply" => ops::llm_setup::assignment_apply, "admin";
        "llm_assignment.discard" => ops::llm_setup::assignment_discard, "admin";
        "llm_assignment.removals" => ops::llm_removals::removals, "admin";
        "llm_decision_model.set" => ops::llm_setup::decision_model_set, "admin";
        "agent_configs.get" => ops::agent_configs::get, "admin";
        "agent_configs.put" => ops::agent_configs::put, "admin (project override: project-admin)";
        "agent_configs.delete_override" => ops::agent_configs::delete_override, "project-admin";
        "scan_settings.get" => ops::scan_settings::get, "admin";
        "scan_settings.put" => ops::scan_settings::put, "admin";
        "projects.scan_config.get" => ops::scan_settings::project_get, "member";
        "projects.scan_config.put" => ops::scan_settings::project_put, "project-admin, +reauth for custom install/build commands";
        "projects.registries.list" => ops::registries::list, "project-admin";
        "projects.registries.put" => ops::registries::put, "project-admin+reauth";
        "projects.registries.delete" => ops::registries::delete, "project-admin";
        "projects.schedules.list" => ops::schedules::list, "member";
        "projects.schedules.put" => ops::schedules::put, "project-admin";
        "projects.schedules.delete" => ops::schedules::delete, "project-admin";
        "scans.list" => ops::scans::list, "member";
        "scans.get" => ops::scans::get, "member";
        "scans.start" => ops::scans::start, "resolver";
        "scans.availability" => ops::scans::availability, "member";
        "scans.cancel" => ops::scans::cancel, "resolver";
        "scans.continue" => ops::scans::continue_scan, "resolver";
        "scans.coverage" => ops::scans::coverage, "member";
        "scans.candidates" => ops::scans::candidates, "member";
        "scans.analyser_hits" => ops::scans::analyser_hits, "member";
        "scans.usage" => ops::scans::usage, "member";
        "scans.llm_calls" => ops::scans::llm_calls, "admin";
        "scans.llm_payload.get" => ops::scans::llm_payload_get, "admin+reauth";
        // Targeted scan (§ 36.4)
        "scans.targeted_preview" => ops::targeted::targeted_preview, "resolver";
        "scans.checks" => ops::targeted::checks, "member";
        "findings.list" => ops::findings::list, "member";
        "findings.counts" => ops::findings::counts, "member";
        "findings.get" => ops::findings::get, "member";
        "findings.history" => ops::findings::history, "member";
        "findings.comments.list" => ops::findings::comments_list, "member";
        "findings.comments.create" => ops::findings::comments_create, "resolver";
        "findings.set_state" => ops::findings::set_state, "resolver";
        "findings.assign" => ops::findings::assign, "resolver";
        "findings.resolve_review" => ops::findings::resolve_review, "resolver";
        "findings.reverify" => ops::findings::reverify, "resolver";
        "findings.severity.propose" => ops::findings::severity_propose, "resolver";
        "findings.severity.decide" => ops::findings::severity_decide, "project-admin";
        "findings.severity.withdraw" => ops::findings::severity_withdraw, "resolver (own request)";
        "findings.test.get" => ops::findings::test_get, "member";
        "threat_models.get" => ops::threat_models::get, "member";
        "threat_models.versions" => ops::threat_models::versions, "member";
        "threat_models.diff" => ops::threat_models::diff, "member";
        "threat_models.approve" => ops::threat_models::approve, "project-admin";
        "threat_models.reject" => ops::threat_models::reject, "project-admin";
        "threat_models.edit" => ops::threat_models::edit, "project-admin";
        "threat_models.change_requests.list" => ops::threat_models::change_requests_list, "member";
        "threat_models.change_requests.create" => ops::threat_models::change_requests_create, "resolver";
        "threat_models.change_requests.decide" => ops::threat_models::change_requests_decide, "project-admin";
        "verdict_cache.invalidate" => ops::threat_models::verdict_cache_invalidate, "project-admin+reauth";
        // Provider model lists, import, evaluation runs (docs/design/stage2.md § 30.13, § 34.16)
        "llm_connectors.list_models" => ops::llm_setup::list_models, "admin";
        "llm_connectors.provider_models" => ops::llm_setup::provider_models, "admin";
        "llm_models.import" => ops::llm_setup::import, "admin";
        "llm_probe.get" => ops::llm_setup::probe_get, "admin";
        // Project profile (§ 31.11)
        "projects.profile.get" => ops::profile::get, "member";
        "projects.profile.versions" => ops::profile::versions, "member";
        "projects.profile.refresh" => ops::profile::refresh, "project-admin";
        "projects.profile.cancel" => ops::profile::cancel, "project-admin";
        // Archived projects and the repository access check (§ 35.5)
        "projects.archived.list" => ops::projects::archived_list, "admin";
        "projects.restore" => ops::projects::restore, "admin";
        "projects.delete" => ops::projects::delete, "admin+reauth";
        "projects.repo_access.check" => ops::repo_access::check, "resolver";
    }
}

/// Whether `method`'s guards are final but its body still answers `501 not_implemented`
/// (`docs/design/stage2.md` § 29.2, § 32.13, § 35.6, § 36.8). Each package keeps its own list in its
/// operation module ([`ops::llm_setup::PENDING`], [`ops::llm_health::PENDING`],
/// [`ops::profile::PENDING`], [`ops::scans::PENDING`], [`ops::projects::PENDING`],
/// [`ops::repo_access::PENDING`], [`ops::targeted::PENDING`], [`ops::llm_removals::PENDING`]) and
/// removes a name when the body lands; `tests/stage2_authz.rs` then requires the method to pass.
pub fn is_pending(method: &str) -> bool {
    ops::llm_setup::PENDING.contains(&method)
        || ops::llm_health::PENDING.contains(&method)
        || ops::profile::PENDING.contains(&method)
        || ops::scans::PENDING.contains(&method)
        || ops::projects::PENDING.contains(&method)
        || ops::repo_access::PENDING.contains(&method)
        || ops::targeted::PENDING.contains(&method)
        || ops::llm_removals::PENDING.contains(&method)
}

/// Every method of the catalogue: connection methods first, then [`OPERATIONS`].
pub fn all() -> impl Iterator<Item = MethodInfo> {
    CONNECTION_METHODS
        .into_iter()
        .chain(OPERATIONS.iter().copied())
}

/// `true` for a name in the catalogue.
pub fn is_known(method: &str) -> bool {
    all().any(|m| m.name == method)
}

/// Decodes `params`, runs the operation and encodes its result.
async fn call<P, R, F, Fut>(params: Value, op: F) -> AppResult<Value>
where
    P: DeserializeOwned,
    R: Serialize,
    F: FnOnce(P) -> Fut,
    Fut: Future<Output = AppResult<R>>,
{
    let p = decode_params(params)?;
    let r = op(p).await?;
    serde_json::to_value(r).map_err(|e| AppError::Internal(format!("encoding a result: {e}")))
}

/// Decodes method params with the rules of REST bodies: an object (absent = `{}`), unknown
/// fields ignored, NUL (U+0000) in any string or key and type mismatches -> `400 bad_request`.
/// The message never echoes a value (params may carry passwords and tokens).
pub fn decode_params<P: DeserializeOwned>(params: Value) -> AppResult<P> {
    let params = match params {
        Value::Null => Value::Object(serde_json::Map::new()),
        v @ Value::Object(_) => v,
        _ => return Err(AppError::bad_request("params must be an object")),
    };
    if crate::extract::json_has_nul(&params) {
        return Err(AppError::bad_request(
            "NUL characters are not allowed in text fields",
        ));
    }
    serde_json::from_value(params).map_err(|e| {
        let msg = e.to_string();
        if msg.starts_with("missing field") {
            AppError::client(ErrorCode::BadRequest, format!("invalid params: {msg}"))
        } else {
            AppError::bad_request("invalid params: a field has the wrong type or value")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Method names listed in the catalogue table of `docs/api/ws-protocol.md` § 8.
    fn documented_methods() -> BTreeSet<String> {
        let doc = include_str!("../../../../docs/api/ws-protocol.md");
        let section = doc
            .split("## 8. Method catalogue")
            .nth(1)
            .expect("§ 8 exists")
            .split("\n## ")
            .next()
            .unwrap();
        section
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|l| l.split('`').next())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn table_matches_the_protocol_document() {
        let code: BTreeSet<String> = all().map(|m| m.name.to_owned()).collect();
        assert_eq!(code.len(), all().count(), "duplicate method name");
        assert_eq!(code, documented_methods());
    }

    #[test]
    fn method_names_follow_the_naming_rule() {
        for m in all() {
            assert!(
                m.name.contains('.')
                    && m.name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_'),
                "{}",
                m.name
            );
        }
    }

    #[test]
    fn params_decoding_rules() {
        #[derive(serde::Deserialize, Debug)]
        struct P {
            #[allow(dead_code)]
            id: uuid::Uuid,
        }
        let id = uuid::Uuid::new_v4();
        assert!(decode_params::<P>(serde_json::json!({"id": id, "extra": 1})).is_ok());
        let code = |v: Value| decode_params::<P>(v).unwrap_err().code();
        assert_eq!(
            code(serde_json::json!({"id": "nope"})),
            ErrorCode::BadRequest
        );
        assert_eq!(code(serde_json::json!([])), ErrorCode::BadRequest);
        assert_eq!(code(Value::Null), ErrorCode::BadRequest); // missing id
        assert_eq!(
            code(serde_json::json!({"id": id, "x": "a\u{0}b"})),
            ErrorCode::BadRequest
        );
        assert!(decode_params::<api_types::NoParams>(Value::Null).is_ok());
        // A wrong value is never echoed.
        let msg = decode_params::<P>(serde_json::json!({"id": "secret-value"}))
            .unwrap_err()
            .public_message();
        assert!(!msg.contains("secret-value"), "{msg}");
    }
}
