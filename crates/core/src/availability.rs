//! Whether a scan type can run (ADR 0042, ADR 0043; `docs/design/stage2.md` § 6.9): the one
//! backend source of truth for "which agent groups does a scan type call" and "is a usable model
//! configured for them". The API's `scans.start` and `scans.availability`, `findings.reverify`
//! and the worker's scheduler all ask here, so the UI, the refusal and the schedule skip always
//! agree.
//!
//! A model is usable when it and its connector are enabled and both its input and output price
//! are known (§ 4.7: an unpriced model cannot be budgeted); a group is usable when its resolved
//! configuration (project override, else global, § 4.9) lists at least one usable fallback model.
//! A group whose every usable chain model is `out_hard` in the instance-wide model health
//! (§ 34.8; the model or its connector) blocks the start too, until an admin puts it back; soft
//! outs do not block (they come back by themselves).

use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{AgentGroup, ScanKind};
use crate::error::AppResult;
use crate::repo::settings::EffectiveSettings;
use crate::repo::{agent_configs, scans};

/// The agent groups a scan of `kind` calls (§ 4.9): a full scan all but `decision` (the test
/// writer only with isolated tests on); a re-verification hunters, the critic and the test
/// writer (§ 11.5); a quick scan the critic and the reporter (§ 6.8, ADR 0040); a targeted scan
/// those two and the hunters, who ask the pack questions (§ 36.1, ADR 0048); a tools-only scan
/// none (§ 6.9, ADR 0042).
pub fn required_groups(kind: ScanKind, isolated_tests: bool) -> Vec<AgentGroup> {
    let wanted = |g: AgentGroup| match kind {
        ScanKind::Full => g != AgentGroup::Decision,
        ScanKind::Reverify => matches!(
            g,
            AgentGroup::Hunters | AgentGroup::Critic | AgentGroup::TestWriter
        ),
        ScanKind::Quick => matches!(g, AgentGroup::Critic | AgentGroup::Reporter),
        ScanKind::Targeted => matches!(
            g,
            AgentGroup::Critic | AgentGroup::Reporter | AgentGroup::Hunters
        ),
        ScanKind::ToolsOnly => false,
    };
    AgentGroup::ALL
        .iter()
        .copied()
        .filter(|g| wanted(*g) && (*g != AgentGroup::TestWriter || isolated_tests))
        .collect()
}

/// Whether a scan of `kind` calls a model at all.
pub fn needs_model(kind: ScanKind) -> bool {
    !required_groups(kind, true).is_empty()
}

/// Why the models of a scan type are not available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelBlock {
    /// No enabled LLM connector exists at all (nothing was configured yet).
    NoConnector,
    /// The first group (in [`AgentGroup::ALL`] order) the scan type needs without a usable model.
    NoUsableModels(AgentGroup),
    /// The first needed group whose every usable chain model is out of rotation for a hard
    /// refusal (§ 34.8).
    ModelsOutOfRotation(AgentGroup),
}

impl ModelBlock {
    /// The field-error reason `scans.start` refuses with (`validation_failed`, field `models`).
    pub fn reason(&self) -> &'static str {
        match self {
            ModelBlock::NoConnector => "no_connector",
            ModelBlock::NoUsableModels(_) => "no_usable_models",
            ModelBlock::ModelsOutOfRotation(_) => "models_out_of_rotation",
        }
    }

    /// The group named by the block, if any.
    pub fn group(&self) -> Option<AgentGroup> {
        match self {
            ModelBlock::NoConnector => None,
            ModelBlock::NoUsableModels(g) | ModelBlock::ModelsOutOfRotation(g) => Some(*g),
        }
    }

    /// A short English message for the refusal and the audit summary of a skipped schedule.
    pub fn message(&self) -> String {
        match self {
            ModelBlock::NoConnector => "no LLM provider is configured".to_owned(),
            ModelBlock::NoUsableModels(g) => {
                format!("no usable model is configured for the {} group", g.as_str())
            }
            ModelBlock::ModelsOutOfRotation(g) => format!(
                "every model of the {} group is out of rotation; an instance admin must put one \
                 back",
                g.as_str()
            ),
        }
    }
}

/// The model block of a scan of `kind` in `project_id`, if any. A scan type that calls no model
/// (`tools_only`) is never blocked.
pub async fn model_block(
    pool: &PgPool,
    project_id: Uuid,
    kind: ScanKind,
    isolated_tests: bool,
) -> AppResult<Option<ModelBlock>> {
    let required = required_groups(kind, isolated_tests);
    if required.is_empty() {
        return Ok(None);
    }
    let any_connector: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM llm_connectors WHERE enabled)")
            .fetch_one(pool)
            .await?;
    if !any_connector {
        return Ok(Some(ModelBlock::NoConnector));
    }
    let (missing, out) = blocking_groups(pool, project_id, &required).await?;
    Ok(missing
        .map(ModelBlock::NoUsableModels)
        .or(out.map(ModelBlock::ModelsOutOfRotation)))
}

/// The first of `required` (in [`AgentGroup::ALL`] order) without a usable model for a scan of
/// `project_id`, if any. Only the groups the scan type runs are checked, so a group the scan
/// does not need never hides a missing one it does.
pub async fn blocking_group(
    pool: &PgPool,
    project_id: Uuid,
    required: &[AgentGroup],
) -> AppResult<Option<AgentGroup>> {
    Ok(blocking_groups(pool, project_id, required).await?.0)
}

/// [`blocking_group`] and the first of `required` whose every usable chain model is `out_hard`
/// (§ 34.8).
pub async fn blocking_groups(
    pool: &PgPool,
    project_id: Uuid,
    required: &[AgentGroup],
) -> AppResult<(Option<AgentGroup>, Option<AgentGroup>)> {
    let rows = agent_configs::resolve(pool, project_id).await?;
    let ids: Vec<Uuid> = rows.iter().flat_map(|r| r.chain()).collect();
    let usable: Vec<(Uuid, Uuid)> = if ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT m.id, m.connector_id FROM llm_models m \
               JOIN llm_connectors c ON c.id = m.connector_id \
             WHERE m.id = ANY($1) AND m.enabled AND c.enabled \
               AND m.price_input IS NOT NULL AND m.price_output IS NOT NULL",
        )
        .bind(&ids)
        .fetch_all(pool)
        .await?
    };
    let mut out_group = None;
    let mut health: Option<crate::repo::llm_health::Snapshot> = None;
    for g in AgentGroup::ALL {
        if !required.contains(g) {
            continue;
        }
        let chain: Vec<(Uuid, Uuid)> = rows
            .iter()
            .find(|r| r.agent_group == *g)
            .map(|r| {
                r.chain()
                    .iter()
                    .filter_map(|id| usable.iter().find(|(m, _)| m == id).copied())
                    .collect()
            })
            .unwrap_or_default();
        if chain.is_empty() {
            return Ok((Some(*g), None));
        }
        if out_group.is_none() {
            if health.is_none() {
                health = Some(crate::repo::llm_health::snapshot(pool).await?);
            }
            let h = health.as_ref().expect("read above");
            if chain.iter().all(|(m, c)| h.is_out_hard(*m, *c)) {
                out_group = Some(*g);
            }
        }
    }
    Ok((None, out_group))
}

/// Whether a full, quick or tools-only scan of the project and branch is queued or running
/// (they share `scans_one_active_uq`).
pub async fn scan_active(pool: &PgPool, project_id: Uuid, branch: &str) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scans WHERE project_id = $1 AND branch = $2 \
           AND status IN ('queued', 'running') \
           AND kind IN ('full', 'quick', 'tools_only', 'targeted'))",
    )
    .bind(project_id)
    .bind(branch)
    .fetch_one(pool)
    .await?)
}

/// The daily cap of user-started scans of `kind` (D10): full, quick and targeted scans (and
/// their continuations, § 32.8; D25) share `manual_scans_per_day`; tools-only scans have
/// `tools_only_scans_per_day` (ADR 0043); re-verifications `reverify_per_day`.
pub fn daily_cap(kind: ScanKind, s: &EffectiveSettings) -> i16 {
    match kind {
        ScanKind::ToolsOnly => s.tools_only_scans_per_day,
        ScanKind::Reverify => s.reverify_per_day,
        ScanKind::Full | ScanKind::Quick | ScanKind::Targeted => s.manual_scans_per_day,
    }
}

/// User-started scans counted toward `kind`'s cap today (UTC calendar day) and the seconds
/// until the next UTC midnight (`retry_after_seconds` of a `cap_reached` refusal).
pub async fn cap_usage(
    conn: &mut PgConnection,
    project_id: Uuid,
    kind: ScanKind,
) -> AppResult<(i64, u64)> {
    let now = OffsetDateTime::now_utc();
    let midnight = now.replace_time(time::Time::MIDNIGHT);
    let started = scans::count_user_started_since(conn, project_id, kind, midnight).await?;
    let next = midnight + time::Duration::days(1);
    Ok((started, (next - now).whole_seconds().max(1) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_only_needs_no_model_and_the_others_do() {
        assert!(required_groups(ScanKind::ToolsOnly, true).is_empty());
        assert!(!needs_model(ScanKind::ToolsOnly));
        for k in [ScanKind::Full, ScanKind::Quick, ScanKind::Reverify] {
            assert!(needs_model(k), "{k}");
        }
        assert_eq!(
            required_groups(ScanKind::Quick, true),
            vec![AgentGroup::Critic, AgentGroup::Reporter]
        );
        assert!(!required_groups(ScanKind::Full, false).contains(&AgentGroup::TestWriter));
        assert!(required_groups(ScanKind::Full, true).contains(&AgentGroup::TestWriter));
        assert!(!required_groups(ScanKind::Full, true).contains(&AgentGroup::Decision));
    }

    #[test]
    fn model_blocks_name_their_reason() {
        assert_eq!(ModelBlock::NoConnector.reason(), "no_connector");
        let b = ModelBlock::NoUsableModels(AgentGroup::Critic);
        assert_eq!(b.reason(), "no_usable_models");
        assert!(b.message().contains("critic"));
    }
}
