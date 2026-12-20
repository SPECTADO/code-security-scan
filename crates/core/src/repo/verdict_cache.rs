//! `verdict_cache` (WP7; `docs/design/stage2.md` § 14.3). The key holds everything a verdict
//! depends on (finding identity, code context over the frozen unit set, threat model content,
//! Critic prompt MAJOR version); the model is recorded, not keyed, so a fallback or a model change
//! does not re-verify everything.

use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::AppResult;

/// The cache key: a verdict is reused only when nothing it depended on changed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerdictKey {
    pub project_id: Uuid,
    pub finding_fingerprint: String,
    pub code_context_fingerprint: String,
    pub threat_model_hash: String,
    pub critic_prompt_major: i16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CachedVerdict {
    /// Outcome, facts, exploit path, controls (`critic_verdict.v1`).
    pub verdict: Value,
    pub model_name: String,
    pub created_scan_id: Uuid,
}

pub async fn get(pool: &PgPool, key: &VerdictKey) -> AppResult<Option<CachedVerdict>> {
    let row: Option<(Value, String, Uuid)> = sqlx::query_as(
        "SELECT verdict, model_name, created_scan_id FROM verdict_cache
         WHERE project_id = $1 AND finding_fingerprint = $2 AND code_context_fingerprint = $3
           AND threat_model_hash = $4 AND critic_prompt_major = $5",
    )
    .bind(key.project_id)
    .bind(&key.finding_fingerprint)
    .bind(&key.code_context_fingerprint)
    .bind(&key.threat_model_hash)
    .bind(key.critic_prompt_major)
    .fetch_optional(pool)
    .await?;
    Ok(
        row.map(|(verdict, model_name, created_scan_id)| CachedVerdict {
            verdict,
            model_name,
            created_scan_id,
        }),
    )
}

/// Writes the final verdict for `key`; a later final verdict for the same key replaces it (e.g. a
/// re-verification the resolver asked for).
pub async fn put(
    conn: &mut PgConnection,
    key: &VerdictKey,
    verdict: &CachedVerdict,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO verdict_cache (project_id, finding_fingerprint, code_context_fingerprint,
           threat_model_hash, critic_prompt_major, verdict, model_name, created_scan_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (project_id, finding_fingerprint, code_context_fingerprint, threat_model_hash,
                      critic_prompt_major)
         DO UPDATE SET verdict = EXCLUDED.verdict, model_name = EXCLUDED.model_name,
                       created_scan_id = EXCLUDED.created_scan_id, created_at = now()",
    )
    .bind(key.project_id)
    .bind(&key.finding_fingerprint)
    .bind(&key.code_context_fingerprint)
    .bind(&key.threat_model_hash)
    .bind(key.critic_prompt_major)
    .bind(&verdict.verdict)
    .bind(&verdict.model_name)
    .bind(verdict.created_scan_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Admin "invalidate" (`verdict_cache.invalidate`); returns the number of entries deleted.
pub async fn invalidate_project(conn: &mut PgConnection, project_id: Uuid) -> AppResult<u64> {
    Ok(
        sqlx::query("DELETE FROM verdict_cache WHERE project_id = $1")
            .bind(project_id)
            .execute(conn)
            .await?
            .rows_affected(),
    )
}
