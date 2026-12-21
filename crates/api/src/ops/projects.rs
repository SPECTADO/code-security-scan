//! Projects: admins write, members read. Non-members get `404` for every project
//! ([`rbac::require_project`]).

use api_types::audit::actions;
use api_types::projects::{CreateProjectRequest, Project, ProjectListQuery, UpdateProjectParams};
use api_types::{IdParams, OkResponse, Page, ProjectAccess};
use app_core::audit::{self, AuditEvent};
use app_core::domain::jobs::repo_visibility_job;
use app_core::repo::projects::{self, NewProject, ProjectPatch, ProjectRow, ProjectScope};
use app_core::{AppError, AppResult, RequestContext};
use uuid::Uuid;

use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::{AppState, Audience};
use crate::{dto, validate};

fn scope_for(who: &Authenticated) -> ProjectScope {
    if who.is_admin() {
        ProjectScope::All
    } else {
        ProjectScope::MemberOf(who.user.id)
    }
}

/// Loads the project as the caller sees it (after [`rbac::require_project`]).
async fn load_view(
    state: &AppState,
    who: &Authenticated,
    id: Uuid,
    access: ProjectAccess,
) -> AppResult<Project> {
    let view = projects::get(&state.pool, id, scope_for(who))
        .await?
        .ok_or_else(AppError::not_found)?;
    Ok(dto::project(&view, access))
}

/// `projects.list` — admins: all; users: projects they are a member of.
pub async fn list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    q: ProjectListQuery,
) -> AppResult<Page<Project>> {
    who.require_full()?;
    let (page, per_page) = app_core::repo::clamp_page(q.page, q.per_page);
    let (views, total) =
        projects::list(&state.pool, scope_for(who), q.q.as_deref(), page, per_page).await?;
    let items = views
        .iter()
        .map(|v| {
            let access = if who.is_admin() {
                ProjectAccess::Admin
            } else {
                match v.member_level {
                    Some(api_types::MemberLevel::Resolver) => ProjectAccess::Resolver,
                    _ => ProjectAccess::Reader,
                }
            };
            dto::project(v, access)
        })
        .collect();
    Ok(Page {
        items,
        page,
        per_page,
        total,
    })
}

/// `projects.get` — members and admins; others 404.
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: IdParams,
) -> AppResult<Project> {
    who.require_full()?;
    let access = rbac::require_project(state, who, p.id, Need::Read).await?;
    load_view(state, who, p.id, access).await
}

fn validate_create(req: &CreateProjectRequest) -> app_core::AppResult<()> {
    let mut v = validate::Validator::new();
    v.check(validate::label(&req.name, 128), "name", "invalid_format")
        .check(
            req.slug.as_deref().is_none_or(validate::slug),
            "slug",
            "invalid_format",
        )
        .check(
            validate::repo_url(&validate::normalise_repo_url(&req.repo_url)),
            "repo_url",
            "invalid_format",
        )
        .check(
            req.default_branch.as_deref().is_none_or(validate::branch),
            "default_branch",
            "invalid_format",
        )
        .check(
            req.stage_url.as_deref().is_none_or(validate::stage_url),
            "stage_url",
            "invalid_format",
        )
        .check(
            req.output_language
                .as_deref()
                .is_none_or(validate::output_language),
            "output_language",
            "invalid_format",
        )
        .check(
            req.description
                .as_deref()
                .is_none_or(|d| d.chars().count() <= 4000),
            "description",
            "too_long",
        )
        .check(
            req.description
                .as_deref()
                .is_none_or(|d| validate::free_text(d, usize::MAX)),
            "description",
            "invalid_format",
        );
    v.finish()
}

/// Audit/WS view of a project row (no secrets exist on projects).
fn project_fields(p: &ProjectRow) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    m.insert("name".into(), p.name.clone().into());
    m.insert("description".into(), p.description.clone().into());
    m.insert("repo_url".into(), p.repo_url.clone().into());
    m.insert("default_branch".into(), p.default_branch.clone().into());
    m.insert("stage_url".into(), p.stage_url.clone().into());
    m.insert("output_language".into(), p.output_language.clone().into());
    m.insert(
        "github_credential_id".into(),
        p.github_credential_id.map(|id| id.to_string()).into(),
    );
    m
}

/// `projects.create` (admin).
pub async fn create(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    req: CreateProjectRequest,
) -> AppResult<Project> {
    who.require_admin()?;
    validate_create(&req)?;
    let slug = match req.slug.clone() {
        Some(s) => s,
        None => {
            let s = validate::slugify(&req.name);
            if !validate::slug(&s) {
                return Err(AppError::invalid_field("slug", "invalid_format"));
            }
            s
        }
    };
    let new = NewProject {
        slug,
        name: req.name.trim().to_owned(),
        description: req.description.clone().unwrap_or_default(),
        repo_url: validate::normalise_repo_url(&req.repo_url),
        default_branch: req.default_branch.clone().unwrap_or_else(|| "main".into()),
        stage_url: req
            .stage_url
            .as_deref()
            .and_then(validate::normalise_stage_url),
        output_language: req.output_language.clone().unwrap_or_else(|| "en".into()),
        github_credential_id: req.github_credential_id,
        created_by: who.user.id,
    };
    let mut tx = state.pool.begin().await?;
    let row = projects::insert(&mut tx, &new).await?;
    // ADR 0039: the worker (which has GitHub egress) checks whether the repository is public.
    app_core::jobs::enqueue(&mut *tx, &repo_visibility_job(row.id)).await?;
    // § 31.10: created with a credential = ready now (automatic tools-only scan).
    projects::note_readiness(&mut tx, row.id, false).await?;
    let mut after = project_fields(&row);
    after.insert("slug".into(), row.slug.clone().into());
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::PROJECT_CREATED)
            .target("project", row.id)
            .summary(serde_json::json!({ "before": null, "after": after })),
    )
    .await?;
    tx.commit().await?;
    state.publish(
        Audience::Admins,
        "project.created",
        serde_json::json!({ "project_id": row.id }),
    );
    load_view(state, who, row.id, ProjectAccess::Admin).await
}

/// `projects.update` (admin; members get `403`, others `404`). Audit summary holds
/// before/after of the changed fields.
pub async fn update(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: UpdateProjectParams,
) -> AppResult<Project> {
    who.require_full()?;
    let (id, req) = (p.id, p.patch);
    let access = rbac::require_project(state, who, id, Need::Admin).await?;
    let mut v = validate::Validator::new();
    v.check(
        req.name.as_deref().is_none_or(|n| validate::label(n, 128)),
        "name",
        "invalid_format",
    )
    .check(
        req.repo_url
            .as_deref()
            .is_none_or(|u| validate::repo_url(&validate::normalise_repo_url(u))),
        "repo_url",
        "invalid_format",
    )
    .check(
        req.default_branch.as_deref().is_none_or(validate::branch),
        "default_branch",
        "invalid_format",
    )
    .check(
        req.stage_url
            .as_ref()
            .and_then(|s| s.as_deref())
            .is_none_or(validate::stage_url),
        "stage_url",
        "invalid_format",
    )
    .check(
        req.output_language
            .as_deref()
            .is_none_or(validate::output_language),
        "output_language",
        "invalid_format",
    )
    .check(
        req.description
            .as_deref()
            .is_none_or(|d| d.chars().count() <= 4000),
        "description",
        "too_long",
    )
    .check(
        req.description
            .as_deref()
            .is_none_or(|d| validate::free_text(d, usize::MAX)),
        "description",
        "invalid_format",
    );
    v.finish()?;

    let patch = ProjectPatch {
        name: req.name.map(|n| n.trim().to_owned()),
        description: req.description,
        repo_url: req.repo_url.as_deref().map(validate::normalise_repo_url),
        default_branch: req.default_branch,
        stage_url: req
            .stage_url
            .map(|s| s.as_deref().and_then(validate::normalise_stage_url)),
        output_language: req.output_language,
        github_credential_id: req.github_credential_id,
    };
    let mut tx = state.pool.begin().await?;
    let change = projects::update(&mut tx, id, &patch).await?;
    // ADR 0039: a new repository URL (its visibility is reset to `unknown`) or a changed
    // credential is checked again by the worker.
    if change.before.repo_url != change.after.repo_url
        || change.before.github_credential_id != change.after.github_credential_id
    {
        app_core::jobs::enqueue(&mut *tx, &repo_visibility_job(id)).await?;
    }
    // § 31.10: a credential assigned to a project that was not ready makes it ready.
    projects::note_readiness(&mut tx, id, change.before.scan_ready()).await?;
    let b = project_fields(&change.before);
    let a = project_fields(&change.after);
    let mut before = serde_json::Map::new();
    let mut after = serde_json::Map::new();
    for (k, av) in &a {
        let bv = b.get(k).cloned().unwrap_or(serde_json::Value::Null);
        if &bv != av {
            before.insert(k.clone(), bv);
            after.insert(k.clone(), av.clone());
        }
    }
    if !after.is_empty() {
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::PROJECT_UPDATED)
                .target("project", id)
                .summary(serde_json::json!({ "before": before, "after": after })),
        )
        .await?;
    }
    tx.commit().await?;
    if !after.is_empty() {
        let changed: Vec<&String> = after.keys().collect();
        state.publish(
            Audience::Project(id),
            "project.updated",
            serde_json::json!({ "project_id": id, "changed": changed }),
        );
    }
    load_view(state, who, id, access).await
}

/// `projects.archive` (admin) — archives (soft delete). Members learn about it through
/// `project.archived` (audience: the project), admins as well.
pub async fn archive(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_full()?;
    let id = p.id;
    rbac::require_project(state, who, id, Need::Admin).await?;
    let mut tx = state.pool.begin().await?;
    let row = projects::archive(&mut tx, id).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::PROJECT_ARCHIVED)
            .target("project", id)
            .summary(serde_json::json!({ "slug": row.slug, "name": row.name })),
    )
    .await?;
    tx.commit().await?;
    state.publish(
        Audience::Project(id),
        "project.archived",
        serde_json::json!({ "project_id": id }),
    );
    Ok(OkResponse::OK)
}
