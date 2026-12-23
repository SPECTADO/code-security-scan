//! `llm_activity.get` (`docs/design/stage2.md` § 37, ADR 0059): which models work now, on what,
//! and what waits. Every signed-in user may read it; scans of projects the caller cannot read
//! appear without the scan and the project.

use std::collections::HashSet;

use api_types::NoParams;
use api_types::llm::AgentGroup;
use api_types::llm_activity::{
    LlmActivity, LlmActivityModel, LlmActivityQueued, LlmWaitsFor, LlmWork,
};
use api_types::scans::ScanKind;
use app_core::repo::{llm_schedule, members};
use app_core::{AppError, AppResult, RequestContext};
use uuid::Uuid;

use crate::extract::Authenticated;
use crate::state::AppState;

fn count(n: i64) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

fn work_of(purpose: &str) -> LlmWork {
    match purpose {
        "probe" => LlmWork::Evaluation,
        "judge" => LlmWork::Proposal,
        "profile" => LlmWork::Profile,
        _ => LlmWork::Scan,
    }
}

/// `llm_activity.get` — user.
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<LlmActivity> {
    who.require_full()?;
    let pool = &state.pool;
    // `None`: an admin reads every project.
    let mine: Option<HashSet<Uuid>> = if who.require_admin().is_ok() {
        None
    } else {
        Some(
            members::project_ids_of(pool, who.user.id)
                .await?
                .into_iter()
                .collect(),
        )
    };
    let may_read = |project: Option<Uuid>| match (&mine, project) {
        (None, _) => true,
        (Some(m), Some(p)) => m.contains(&p),
        (Some(_), None) => false,
    };
    let mut models = Vec::new();
    for r in llm_schedule::activity(pool).await? {
        let work = work_of(&r.purpose);
        let (done, total) = match (work, r.run_id) {
            (LlmWork::Evaluation, Some(run)) => {
                super::llm_setup::run_progress(pool, run, r.model_id).await?
            }
            _ => (r.done.map(count), r.total.map(count)),
        };
        let known = total.is_some_and(|t| t > 0);
        let readable = may_read(r.project_id);
        models.push(LlmActivityModel {
            model_id: r.model_id,
            model_name: r.model_name,
            provider_name: r.connector_name,
            provider_max_models: r.max_models,
            work,
            agent_group: AgentGroup::parse(&r.agent_group)
                .ok_or_else(|| AppError::Internal("unknown agent group in a lease".into()))?,
            scan_id: r.scan_id.filter(|_| readable),
            scan_kind: r
                .scan_kind
                .as_deref()
                .and_then(ScanKind::parse)
                .filter(|_| readable),
            project_id: r.project_id.filter(|_| readable),
            project_name: r.project_name.filter(|_| readable),
            since: r.since,
            active_calls: count(r.active_calls),
            waiting_calls: count(r.waiting_calls),
            done: done.filter(|_| known),
            total: total.filter(|_| known),
        });
    }
    let queue = llm_schedule::queue(pool)
        .await?
        .into_iter()
        .map(|r| {
            let readable = may_read(r.project_id);
            LlmActivityQueued {
                work: if r.model_name.is_some() {
                    LlmWork::Evaluation
                } else {
                    LlmWork::Scan
                },
                model_name: r.model_name,
                scan_id: r.scan_id.filter(|_| readable),
                scan_kind: r
                    .scan_kind
                    .as_deref()
                    .and_then(ScanKind::parse)
                    .filter(|_| readable),
                project_id: r.project_id.filter(|_| readable),
                project_name: r.project_name.filter(|_| readable),
                waits_for: if r.waits_for_scan {
                    LlmWaitsFor::Scan
                } else {
                    LlmWaitsFor::Evaluation
                },
                since: r.since,
            }
        })
        .collect();
    Ok(LlmActivity { models, queue })
}
