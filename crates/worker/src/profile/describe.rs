//! `profile.describe` (`docs/design/stage2.md` § 31.8): the model layer of one profile version
//! within the run's ceiling.
//!
//! - Every call reserves its worst case on `project_profile_runs` first ([`RunBudget`] over
//!   `llm_spend`) and is recorded in `llm_calls` (`purpose = profile`, `run_id`, `project_id`).
//! - A cancel request is polled and stops the run before the next call.
//! - Whatever was described is stored; the run ends `completed`, `partial` (with reasons),
//!   `failed` (nothing usable; the previous layer stays, stale) or `cancelled`.
//! - When a newer version waits behind this run (`queued`), it gets `deferred_daily_limit`: the
//!   daily window started with this run, and the scheduler tick picks it up afterwards.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use agents::profile::{ProfileModelInput, ProfileModelOutput};
use anyhow::Context as _;
use api_types::audit::actions;
use api_types::profile::{ArchitectureMap, ProfileModelLayer, ProfileStats, Technology};
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::domain::jobs::RunJob;
use app_core::domain::{AgentGroup, LlmCallPurpose, ProfileModelStatus, ProfileRunStatus};
use app_core::jobs::Job;
use app_core::profile::manifest::ManifestFacts;
use app_core::profile::map::{module_of, node_for_dir};
use app_core::repo::llm_spend::{self, Reserve, Settle, SpendRun};
use app_core::repo::profiles::{self, ProfileRow, RunRow};
use app_core::repo::{index as repo_index, settings};
use llm::{Budget, BudgetDenied, Cost, LlmClient, LlmError, Reservation, Usage};
use serde_json::{Value, json};
use sqlx::{Connection, PgPool};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::handlers::{JobContext, JobHandler};
use crate::scan::models::ModelProvider;

/// How often the cancel request is polled while a run is active.
const CANCEL_POLL: Duration = Duration::from_secs(2);

pub struct DescribeJob {
    pub pool: PgPool,
    pub models: Arc<dyn ModelProvider>,
}

#[async_trait::async_trait]
impl JobHandler for DescribeJob {
    async fn run(&self, _ctx: &JobContext, job: &Job) -> anyhow::Result<Option<Value>> {
        let p: RunJob =
            serde_json::from_value(job.payload.clone()).context("invalid job payload")?;
        Ok(Some(
            describe(&self.pool, self.models.as_ref(), p.run_id).await?,
        ))
    }
}

/// `llm::Budget` over the run's ledger row. A denial is final: one call at a time per run.
pub struct RunBudget {
    pub pool: PgPool,
    pub run_id: Uuid,
}

#[async_trait::async_trait]
impl Budget for RunBudget {
    async fn reserve(&self, micros: i64, tokens: i64) -> Result<Reservation, BudgetDenied> {
        let fin = BudgetDenied { final_denial: true };
        let mut conn = self.pool.acquire().await.map_err(|e| {
            tracing::warn!(error = %e, "profile budget: no database connection");
            fin
        })?;
        match llm_spend::reserve(&mut conn, SpendRun::Profile(self.run_id), micros.max(0)).await {
            Ok(Reserve::Granted) => Ok(Reservation {
                scan_id: Uuid::nil(),
                task_id: None,
                micros: micros.max(0),
                tokens,
            }),
            Ok(Reserve::Denied) => Err(fin),
            Err(e) => {
                tracing::warn!(error = %e, "profile budget reservation failed");
                Err(fin)
            }
        }
    }

    async fn settle(
        &self,
        r: Reservation,
        usage: Option<&Usage>,
        cost: Cost,
    ) -> Result<(), LlmError> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| LlmError::Transient(format!("budget settle: {e}")))?;
        let (tin, tout) = usage.map_or((0, 0), |u| {
            (
                i64::try_from(u.input_tokens + u.cache_read_tokens + u.cache_write_tokens)
                    .unwrap_or(i64::MAX),
                i64::try_from(u.output_tokens).unwrap_or(i64::MAX),
            )
        });
        llm_spend::settle(
            &mut conn,
            SpendRun::Profile(self.run_id),
            Settle {
                reserved: r.micros,
                actual: cost.micros,
                tokens_in: tin,
                tokens_out: tout,
                incomplete: usage.is_none() && cost.micros > 0,
            },
        )
        .await
        .map_err(|e| LlmError::Transient(format!("budget settle: {e}")))
    }
}

/// Unit names per map node, at most `per_node` each, from the version's snapshot.
async fn unit_names(
    pool: &PgPool,
    row: &ProfileRow,
    map: &ArchitectureMap,
    per_node: usize,
) -> anyhow::Result<BTreeMap<String, Vec<String>>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Some(snapshot) = row.index_snapshot_id else {
        return Ok(out);
    };
    let g = repo_index::graph(pool, snapshot).await?;
    let ids: BTreeSet<&str> = map.nodes.iter().map(|n| n.id.as_str()).collect();
    let mut file_node: BTreeMap<i64, String> = BTreeMap::new();
    for f in &g.files {
        if let Some(dir) = module_of(f.tier, &f.flags, &f.path)
            && let Some(n) = node_for_dir(&ids, &dir)
        {
            file_node.insert(f.id, n);
        }
    }
    let mut units: Vec<&app_core::repo::index::CodeUnitRow> = g.units.iter().collect();
    // Exported units first, then by name: a stable, useful sample.
    units.sort_by(|a, b| {
        (!a.exported, &a.qualified_name, a.id).cmp(&(!b.exported, &b.qualified_name, b.id))
    });
    for u in units {
        if let Some(n) = file_node.get(&u.file_id) {
            let list = out.entry(n.clone()).or_default();
            if list.len() < per_node && !list.contains(&u.qualified_name) {
                list.push(u.qualified_name.clone());
            }
        }
    }
    Ok(out)
}

/// Ends the run, stores the layer (or the status), audits and publishes; one transaction.
#[allow(clippy::too_many_arguments)]
async fn finish_audit_event(
    pool: &PgPool,
    run: &RunRow,
    profile: &ProfileRow,
    status: ProfileRunStatus,
    reasons: &[&str],
    error: Option<&str>,
    layer: Option<(&Value, ProfileModelStatus)>,
    fallback_status: ProfileModelStatus,
) -> anyhow::Result<()> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    if !profiles::finish_run(&mut tx, run.id, status, reasons, error).await? {
        // Another replica ended it.
        return Ok(());
    }
    match layer {
        Some((l, s)) => profiles::store_model_layer(&mut tx, profile.id, l, s).await?,
        None => profiles::set_model_status(&mut tx, profile.id, fallback_status).await?,
    }
    let spent: i64 =
        sqlx::query_scalar("SELECT cost_spent_micros FROM project_profile_runs WHERE id = $1")
            .bind(run.id)
            .fetch_one(&mut *tx)
            .await?;
    audit::record(
        &mut *tx,
        &RequestContext::default(),
        &AuditEvent::new(Actor::system(), actions::PROJECT_PROFILE_MODEL_RUN)
            .target("project", run.project_id)
            .summary(json!({
                "project_id": run.project_id,
                "run_id": run.id,
                "status": status.as_str(),
                "spent_micros": spent,
            })),
    )
    .await?;
    // A newer version waiting behind this run: the daily window started with this run.
    let deferred: Option<Uuid> = sqlx::query_scalar(
        "UPDATE project_profiles SET model_status = 'deferred_daily_limit' \
         WHERE project_id = $1 AND model_status = 'queued' AND id <> $2 \
           AND version_no = (SELECT max(version_no) FROM project_profiles WHERE project_id = $1) \
         RETURNING id",
    )
    .bind(run.project_id)
    .bind(profile.id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    super::build::publish_updated(pool, run.project_id, profile.id).await?;
    if let Some(id) = deferred {
        super::build::publish_updated(pool, run.project_id, id).await?;
    }
    Ok(())
}

/// The job body.
pub async fn describe(
    pool: &PgPool,
    models: &dyn ModelProvider,
    run_id: Uuid,
) -> anyhow::Result<Value> {
    let Some(run) = profiles::get_run(pool, run_id).await? else {
        return Ok(json!({"skipped": "run_not_found"}));
    };
    if !run.is_active() {
        return Ok(json!({"skipped": "run_ended", "status": run.status.as_str()}));
    }
    let profile = profiles::by_id(pool, run.profile_id)
        .await?
        .context("profile of the run vanished")?;
    if run.cancel_requested_at.is_some() {
        finish_audit_event(
            pool,
            &run,
            &profile,
            ProfileRunStatus::Cancelled,
            &[],
            None,
            None,
            ProfileModelStatus::Cancelled,
        )
        .await?;
        return Ok(json!({"status": "cancelled"}));
    }
    let snapshot = models.snapshot(pool, run.project_id).await?;
    let groups: Vec<llm::ResolvedGroup> = models
        .groups(pool, &snapshot)
        .await?
        .into_iter()
        .filter(|g| g.group == AgentGroup::FirstPass && !g.models.is_empty())
        .collect();
    let Some(primary) = groups.first().and_then(|g| g.models.first()) else {
        finish_audit_event(
            pool,
            &run,
            &profile,
            ProfileRunStatus::Failed,
            &[],
            Some("no usable first_pass model"),
            None,
            ProfileModelStatus::SkippedNoModel,
        )
        .await?;
        return Ok(json!({"status": "failed", "reason": "no_model"}));
    };
    let names: BTreeMap<Uuid, String> = groups
        .iter()
        .flat_map(|g| g.models.iter().chain(g.ensemble.iter()))
        .map(|m| (m.id, m.model_name.clone()))
        .collect();
    let (primary_id, primary_name) = (primary.id, primary.model_name.clone());
    let mut conn = pool.acquire().await?;
    let Some(run) =
        profiles::start_run(&mut conn, run.id, Some(primary_id), Some(&primary_name)).await?
    else {
        return Ok(json!({"skipped": "run_ended"}));
    };
    // A retried job resumes: reservations of the crashed attempt are void.
    llm_spend::release_all(&mut conn, SpendRun::Profile(run.id)).await?;
    profiles::set_model_status(&mut conn, profile.id, ProfileModelStatus::Running).await?;
    let eff = settings::effective(&mut conn, run.project_id).await?;
    drop(conn);
    super::build::publish_updated(pool, run.project_id, profile.id).await?;

    let technologies: Vec<Technology> = serde_json::from_value(profile.technologies.clone())?;
    let stats: ProfileStats = serde_json::from_value(profile.stats.clone())?;
    let map: ArchitectureMap = serde_json::from_value(profile.architecture_map.clone())?;
    let readme = match profile.index_snapshot_id {
        Some(s) => repo_index::manifests(pool, s)
            .await?
            .and_then(|v| serde_json::from_value::<ManifestFacts>(v).ok())
            .and_then(|f| f.readme),
        None => None,
    };
    let input = ProfileModelInput {
        unit_names: unit_names(pool, &profile, &map, agents::profile::UNIT_NAMES_PER_NODE).await?,
        technologies,
        stats,
        map,
        readme,
    };

    let cancel = CancellationToken::new();
    let watcher = {
        let (pool, cancel) = (pool.clone(), cancel.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(CANCEL_POLL).await;
                if profiles::cancel_requested(&pool, run_id)
                    .await
                    .unwrap_or(false)
                {
                    cancel.cancel();
                    break;
                }
            }
        })
    };
    // The preliminary threat model (ADR 0050): when a rule-made draft of this profile version
    // waits, one more cheap call of this run may add and re-rank threats.
    let draft = super::prelim::refinable(pool, run.project_id, profile.id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "preliminary threat model not read");
            None
        });
    let settings_ = agents::AgentSettings::from_groups(&groups);
    let client = LlmClient::new(
        groups,
        Arc::new(RunBudget {
            pool: pool.clone(),
            run_id: run.id,
        }),
        Arc::new(crate::scan::budget::SqlRecorder::new(
            pool.clone(),
            eff.llm_debug_log_days,
        )),
        cancel.clone(),
    )
    .with_run(LlmCallPurpose::Profile, run.id, Some(run.project_id))
    .with_limiter(Arc::new(crate::llm_limits::DbLimiter::new(
        pool.clone(),
        Default::default(),
    )));
    let result = agents::profile::describe(&client, &settings_, &input, &cancel).await;
    // The threat call needs a layer that ran without running out of budget or provider; any
    // failure of it keeps the rule-made draft and is not a failure of the run.
    let mut model_threats = None;
    if let (Some(d), Ok(o)) = (&draft, &result)
        && !o.cancelled
        && !o
            .partial_reasons
            .contains(agents::profile::BUDGET_EXHAUSTED)
        && !o.partial_reasons.contains(agents::profile::LLM_UNREACHABLE)
    {
        let ti = agents::profile_threats::ThreatsInput {
            technologies: input.technologies.clone(),
            stats: input.stats.clone(),
            summary: o.summary.clone(),
            threats: d.threat_list(),
        };
        match agents::profile_threats::propose(&client, &settings_, &ti).await {
            Ok(list) => model_threats = Some(list),
            Err(e) => tracing::info!(error = %e, "threat list not refined by the model"),
        }
    }
    watcher.abort();
    let out: ProfileModelOutput = match result {
        Ok(o) => o,
        Err(e) => {
            let msg = format!("model layer failed: {e}");
            finish_audit_event(
                pool,
                &run,
                &profile,
                ProfileRunStatus::Failed,
                &[],
                Some(&msg),
                None,
                ProfileModelStatus::Failed,
            )
            .await?;
            return Ok(json!({"status": "failed"}));
        }
    };
    // A cancel request that arrived after the last call still counts.
    let cancelled = out.cancelled || profiles::cancel_requested(pool, run.id).await?;
    let reasons: Vec<&str> = out.partial_reasons.iter().copied().collect();
    let model_name = out
        .model_ids
        .last()
        .and_then(|id| names.get(id).cloned())
        .unwrap_or(primary_name);
    let complete = !cancelled && reasons.is_empty() && out.summary.is_some();
    let layer = (!out.is_empty()).then(|| ProfileModelLayer {
        summary: out.summary.clone().unwrap_or_default(),
        modules: out.modules.clone(),
        focus_areas: out.focus_areas.clone(),
        model_name: model_name.chars().take(200).collect(),
        generated_at: OffsetDateTime::now_utc(),
        stale: false,
        partial: !complete,
    });
    let (run_status, model_status) = if cancelled {
        (ProfileRunStatus::Cancelled, ProfileModelStatus::Cancelled)
    } else if complete {
        (ProfileRunStatus::Completed, ProfileModelStatus::Complete)
    } else if layer.is_some() {
        (ProfileRunStatus::Partial, ProfileModelStatus::Partial)
    } else {
        (ProfileRunStatus::Failed, ProfileModelStatus::Failed)
    };
    let error = (run_status == ProfileRunStatus::Failed)
        .then_some("no part of the model layer could be produced");
    let layer_json = layer.as_ref().map(serde_json::to_value).transpose()?;
    finish_audit_event(
        pool,
        &run,
        &profile,
        run_status,
        &reasons,
        error,
        layer_json.as_ref().map(|l| (l, model_status)),
        model_status,
    )
    .await?;
    let mut threats_refined = false;
    if let (Some(d), Some(list)) = (&draft, &model_threats) {
        let known: BTreeSet<String> = input.technologies.iter().map(|t| t.id.clone()).collect();
        match super::prelim::store_model_fill(pool, d, list, &known).await {
            Ok(stored) => threats_refined = stored.is_some(),
            Err(e) => tracing::warn!(error = %e, "refined threat list not stored"),
        }
    }
    Ok(json!({
        "status": run_status.as_str(),
        "calls": out.calls,
        "partial_reasons": reasons,
        "modules": out.modules.len(),
        "threats_refined": threats_refined,
    }))
}
