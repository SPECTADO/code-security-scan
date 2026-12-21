//! Fixed descriptions of the agent groups (`docs/design/stage2.md` § 30.6): what each group does,
//! in English and Czech, and what it needs from a model. Product text from
//! `crates/core/data/agent_roles.toml`, compiled in. The English summary is also the judge's job
//! description (§ 30.9).

use std::sync::OnceLock;

use api_types::llm_setup::{AgentRole, LocalizedText, RoleNeeds};
use serde::Deserialize;

use crate::domain::{AgentGroup, ModelTier};

/// The compiled-in role file.
pub const ROLES_TOML: &str = include_str!("../../data/agent_roles.toml");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleFile {
    role: Vec<RoleEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleEntry {
    group: AgentGroup,
    title_en: String,
    title_cs: String,
    summary_en: String,
    summary_cs: String,
    tools: bool,
    min_context_tokens: i32,
    min_output_tokens: i32,
    preferred_tiers: Vec<ModelTier>,
    #[serde(default)]
    decision_engine_allowed: bool,
    #[serde(default)]
    optional: bool,
}

/// Parses a role file and checks it: exactly one entry per agent group in [`AgentGroup::ALL`]
/// order, non-empty texts in both languages, positive minimums, at least one preferred tier.
pub fn parse(text: &str) -> Result<Vec<AgentRole>, String> {
    let v = super::toml_subset::parse(text).map_err(|e| e.to_string())?;
    let file: RoleFile = serde_json::from_value(v).map_err(|e| e.to_string())?;
    let groups: Vec<AgentGroup> = file.role.iter().map(|r| r.group).collect();
    if groups != AgentGroup::ALL {
        return Err(format!(
            "roles must list every agent group once, in order: {:?}",
            AgentGroup::ALL
        ));
    }
    let mut out = Vec::new();
    for r in file.role {
        let texts = [&r.title_en, &r.title_cs, &r.summary_en, &r.summary_cs];
        if texts.iter().any(|t| t.trim().is_empty()) {
            return Err(format!("role {}: an empty text", r.group));
        }
        if r.min_context_tokens <= 0 || r.min_output_tokens <= 0 || r.preferred_tiers.is_empty() {
            return Err(format!("role {}: needs incomplete", r.group));
        }
        out.push(AgentRole {
            agent_group: r.group,
            title: LocalizedText {
                en: r.title_en,
                cs: r.title_cs,
            },
            summary: LocalizedText {
                en: r.summary_en,
                cs: r.summary_cs,
            },
            needs: RoleNeeds {
                tools: r.tools,
                min_context_tokens: r.min_context_tokens,
                min_output_tokens: r.min_output_tokens,
                preferred_tiers: r.preferred_tiers,
                decision_engine_allowed: r.decision_engine_allowed,
                optional: r.optional,
            },
        });
    }
    Ok(out)
}

/// Every role, in [`AgentGroup::ALL`] order. The file is checked by the tests; a malformed file
/// is a build defect.
pub fn roles() -> &'static [AgentRole] {
    static ROLES: OnceLock<Vec<AgentRole>> = OnceLock::new();
    ROLES.get_or_init(|| parse(ROLES_TOML).unwrap_or_else(|e| panic!("agent roles: {e}")))
}

/// The role of one group.
pub fn role(group: AgentGroup) -> &'static AgentRole {
    roles()
        .iter()
        .find(|r| r.agent_group == group)
        .expect("every group has a role")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_role_file_is_complete() {
        let roles = roles();
        assert_eq!(roles.len(), AgentGroup::ALL.len());
        for r in roles {
            assert!(!r.title.en.is_empty() && !r.title.cs.is_empty());
            assert!(!r.summary.en.is_empty() && !r.summary.cs.is_empty());
            assert_ne!(r.summary.en, r.summary.cs, "{}", r.agent_group);
        }
        let tools: Vec<AgentGroup> = roles
            .iter()
            .filter(|r| r.needs.tools)
            .map(|r| r.agent_group)
            .collect();
        assert_eq!(
            tools,
            [
                AgentGroup::Mapping,
                AgentGroup::Hunters,
                AgentGroup::Critic,
                AgentGroup::TestWriter
            ]
        );
        let d = role(AgentGroup::Decision);
        assert!(d.needs.decision_engine_allowed && d.needs.optional);
        assert_eq!(d.needs.preferred_tiers[0], ModelTier::Decision);
        assert!(role(AgentGroup::TestWriter).needs.optional);
        assert!(!role(AgentGroup::Hunters).needs.optional);
    }

    #[test]
    fn a_missing_group_is_refused() {
        let one = "[[role]]\ngroup = \"mapping\"\ntitle_en = \"a\"\ntitle_cs = \"b\"\n\
                   summary_en = \"c\"\nsummary_cs = \"d\"\ntools = true\n\
                   min_context_tokens = 1\nmin_output_tokens = 1\npreferred_tiers = [\"strong\"]\n";
        assert!(parse(one).is_err());
    }
}
