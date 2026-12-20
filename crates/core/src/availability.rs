//! Whether a scan type can run (ADR 0042, ADR 0043; `docs/design/stage2.md` § 6.9): the one
//! backend source of truth for "which agent groups does a scan type call" and "is a usable model
//! configured for them". The API's `scans.start` and `scans.availability`, `findings.reverify`
//! and the worker's scheduler all ask here, so the UI, the refusal and the schedule skip always
//! agree.
//!
//! A model is usable when it and its connector are enabled and both its input and output price
//! are known (§ 4.7: an unpriced model cannot be budgeted); a group is usable when its resolved
//! configuration (project override, else global, § 4.9) lists at least one usable fallback model.

use sqlx::PgPool;
use uuid::Uuid;

use crate::domain::{AgentGroup, ScanKind};
use crate::error::AppResult;
use crate::repo::agent_configs;

/// The agent groups a scan of `kind` calls (§ 4.9): a full scan all but `decision` (the test
/// writer only with isolated tests on); a re-verification hunters, the critic and the test
/// writer (§ 11.5); a quick scan the critic and the reporter (§ 6.8, ADR 0040); a tools-only
/// scan none (§ 6.9, ADR 0042).
pub fn required_groups(kind: ScanKind, isolated_tests: bool) -> Vec<AgentGroup> {
    let wanted = |g: AgentGroup| match kind {
        ScanKind::Full => g != AgentGroup::Decision,
        ScanKind::Reverify => matches!(
            g,
            AgentGroup::Hunters | AgentGroup::Critic | AgentGroup::TestWriter
        ),
        ScanKind::Quick => matches!(g, AgentGroup::Critic | AgentGroup::Reporter),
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
}

impl ModelBlock {
    /// The field-error reason `scans.start` refuses with (`validation_failed`, field `models`).
    pub fn reason(&self) -> &'static str {
        match self {
            ModelBlock::NoConnector => "no_connector",
            ModelBlock::NoUsableModels(_) => "no_usable_models",
        }
    }

    /// A short English message for the refusal and the audit summary of a skipped schedule.
    pub fn message(&self) -> String {
        match self {
            ModelBlock::NoConnector => "no LLM provider is configured".to_owned(),
            ModelBlock::NoUsableModels(g) => {
                format!("no usable model is configured for the {} group", g.as_str())
            }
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
    Ok(blocking_group(pool, project_id, &required)
        .await?
        .map(ModelBlock::NoUsableModels))
}

/// The first of `required` (in [`AgentGroup::ALL`] order) without a usable model for a scan of
/// `project_id`, if any. Only the groups the scan type runs are checked, so a group the scan
/// does not need never hides a missing one it does.
pub async fn blocking_group(
    pool: &PgPool,
    project_id: Uuid,
    required: &[AgentGroup],
) -> AppResult<Option<AgentGroup>> {
    let rows = agent_configs::resolve(pool, project_id).await?;
    let ids: Vec<Uuid> = rows
        .iter()
        .flat_map(|r| r.fallback_models.iter().copied())
        .collect();
    let usable: Vec<Uuid> = if ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_scalar(
            "SELECT m.id FROM llm_models m JOIN llm_connectors c ON c.id = m.connector_id \
             WHERE m.id = ANY($1) AND m.enabled AND c.enabled \
               AND m.price_input IS NOT NULL AND m.price_output IS NOT NULL",
        )
        .bind(&ids)
        .fetch_all(pool)
        .await?
    };
    for g in AgentGroup::ALL {
        if !required.contains(g) {
            continue;
        }
        let ok = rows
            .iter()
            .find(|r| r.agent_group == *g)
            .is_some_and(|r| r.fallback_models.iter().any(|id| usable.contains(id)));
        if !ok {
            return Ok(Some(*g));
        }
    }
    Ok(None)
}

/// Whether a full, quick or tools-only scan of the project and branch is queued or running
/// (they share `scans_one_active_uq`).
pub async fn scan_active(pool: &PgPool, project_id: Uuid, branch: &str) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scans WHERE project_id = $1 AND branch = $2 \
           AND status IN ('queued', 'running') AND kind IN ('full', 'quick', 'tools_only'))",
    )
    .bind(project_id)
    .bind(branch)
    .fetch_one(pool)
    .await?)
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
