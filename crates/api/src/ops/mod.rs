//! Operation layer: one transport-neutral function per operation (`docs/api/ws-protocol.md`
//! § 10). Signature: `(state, who, ctx, params) -> AppResult<result>`.
//!
//! Each operation performs its own guard on the [`Authenticated`](crate::extract::Authenticated)
//! it receives — session state ([`require_full`](crate::extract::Authenticated::require_full)),
//! global role ([`require_admin`](crate::extract::Authenticated::require_admin)), project access
//! ([`crate::rbac::require_project`], `404` for non-members) and step-up re-authentication
//! ([`require_recent_auth`](crate::extract::Authenticated::require_recent_auth)) — before it
//! validates input or writes anything. The order of checks is the REST order of `stage1.md`:
//! session -> role -> project access -> step-up -> validation -> write. The WebSocket dispatcher
//! ([`crate::ws::methods`]) and the remaining REST handlers call these functions; no permission
//! check lives only in a transport.

pub mod audit;
pub mod github;
pub mod me;
pub mod members;
pub mod passkeys;
pub mod projects;
pub mod users;

// Stage 2 (docs/design/stage2.md § 21): final guards from WP1, bodies from WP8.
pub mod agent_configs;
pub mod findings;
pub mod llm;
pub mod llm_activity;
pub mod registries;
pub mod scan_settings;
pub mod scans;
pub mod schedules;
pub mod threat_models;

// LLM setup wizard and project profile (docs/design/stage2.md § 30, § 31): final guards, bodies
// from packages B1 and B2 (§ 29.2).
pub mod llm_setup;
pub mod profile;

// Model failover (docs/design/stage2.md § 34): put back into rotation.
pub mod llm_health;

// Removals from the global assignment and the provider error reset (§ 34.29).
pub mod llm_removals;

// Repository access check (docs/design/stage2.md § 35.1): the manual check.
pub mod repo_access;

/// Helpers shared by the stage-2 operations.
pub(crate) mod common {
    use std::collections::HashMap;

    use api_types::UserRef;
    use app_core::AppResult;
    use serde_json::{Map, Value};
    use sqlx::PgPool;
    use uuid::Uuid;

    /// Display references of users by id (deleted users included: history keeps their name).
    pub async fn user_refs(
        pool: &PgPool,
        ids: impl IntoIterator<Item = Option<Uuid>>,
    ) -> AppResult<HashMap<Uuid, UserRef>> {
        let mut ids: Vec<Uuid> = ids.into_iter().flatten().collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows: Vec<(Uuid, String, String)> =
            sqlx::query_as("SELECT id, username, display_name FROM users WHERE id = ANY($1)")
                .bind(&ids)
                .fetch_all(pool)
                .await?;
        Ok(rows
            .into_iter()
            .map(|(id, username, display_name)| {
                (
                    id,
                    UserRef {
                        id,
                        username,
                        display_name,
                    },
                )
            })
            .collect())
    }

    /// Looks a user up in a [`user_refs`] map.
    pub fn user_ref(map: &HashMap<Uuid, UserRef>, id: Option<Uuid>) -> Option<UserRef> {
        id.and_then(|id| map.get(&id).cloned())
    }

    /// The fields whose values differ, as `(before, after)` objects for audit summaries.
    pub fn changed(
        before: &Map<String, Value>,
        after: &Map<String, Value>,
    ) -> (Map<String, Value>, Map<String, Value>) {
        let mut b = Map::new();
        let mut a = Map::new();
        for (k, av) in after {
            let bv = before.get(k).cloned().unwrap_or(Value::Null);
            if &bv != av {
                b.insert(k.clone(), bv);
                a.insert(k.clone(), av.clone());
            }
        }
        (b, a)
    }
}

// Targeted scan (docs/design/stage2.md § 36.4): preview and check states.
pub mod targeted;
