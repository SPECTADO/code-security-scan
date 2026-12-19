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
}

/// Methods handled by the connection itself.
pub const CONNECTION_METHODS: [MethodInfo; 3] = [
    MethodInfo {
        name: "system.ping",
        access: "user (no activity refresh)",
    },
    MethodInfo {
        name: "events.subscribe",
        access: "per topic",
    },
    MethodInfo {
        name: "events.unsubscribe",
        access: "user",
    },
];

macro_rules! ws_methods {
    ($( $name:literal => $op:path, $access:literal; )*) => {
        /// Operations dispatched to [`crate::ops`], in catalogue order.
        pub const OPERATIONS: &[MethodInfo] = &[
            $( MethodInfo { name: $name, access: $access }, )*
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
                $( $name => call(params, |p| $op(state, who, ctx, p)).await, )*
                _ => return None,
            })
        }
    };
}

ws_methods! {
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
