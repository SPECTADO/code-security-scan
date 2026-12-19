//! `/admin/audit-log` — the append-only audit trail (admin only).
//!
//! Filters (actor id, action or action prefix ending in `.`, target type and id, from/to day)
//! are applied with the "Apply" button. The log uses keyset pagination: the first request
//! returns the newest entries and `next_before_id`; "Load older entries" appends the next
//! block (`before_id`). A row opens the full entry, including its JSON summary.

pub mod i18n;

use std::rc::Rc;

use api_types::audit::{AuditEntry, AuditListQuery, AuditOutcome};
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::api::{ApiError, endpoints};
use crate::app::AppCtx;
use crate::pages::admin::users::shared::{BadDate, non_blank, parse_date};
use crate::ui::dialog::modal;
use crate::ui::table::{column, data_table_view};
use crate::ui::{FormErrors, Variant, button_with, muted_text, page, section, text_field};
use crate::util::format_time;

/// Entries per request.
pub const BLOCK: u32 = 50;

/// Action groups offered as shortcuts for the action filter.
const GROUPS: &[&str] = &["auth.", "user.", "project.", "github_credential.", "setup."];

#[derive(Clone, Debug, PartialEq)]
enum Phase {
    Idle,
    Loading,
    Failed(ApiError),
}

pub fn outcome_label(outcome: AuditOutcome) -> String {
    match outcome {
        AuditOutcome::Success => t!("admin_audit_log.outcome_success"),
        AuditOutcome::Failure => t!("admin_audit_log.outcome_failure"),
        AuditOutcome::Denied => t!("admin_audit_log.outcome_denied"),
    }
}

/// "alice", "system", "cli" or "anonymous".
pub fn actor_text(e: &AuditEntry) -> String {
    use api_types::audit::ActorKind;
    match (&e.actor.kind, &e.actor.label) {
        (ActorKind::User, Some(label)) => label.clone(),
        (ActorKind::User, None) => t!("admin_audit_log.actor_user"),
        (ActorKind::System, _) => t!("admin_audit_log.actor_system"),
        (ActorKind::Cli, _) => t!("admin_audit_log.actor_cli"),
        (ActorKind::Anonymous, _) => t!("admin_audit_log.actor_anonymous"),
    }
}

fn target_text(e: &AuditEntry) -> String {
    match (&e.target_type, &e.target_id) {
        (Some(kind), Some(id)) => format!("{kind} {}", id.chars().take(8).collect::<String>()),
        (Some(kind), None) => kind.clone(),
        _ => t!("common.none"),
    }
}

/// The end of the day of `start` (23:59:59 UTC), so a "to" day is inclusive.
fn end_of_day(start: api_types::Timestamp) -> api_types::Timestamp {
    start + time::Duration::days(1) - time::Duration::seconds(1)
}

pub fn screen(ctx: AppCtx) -> impl IntoElement {
    let actor = signal(String::new());
    let action = signal(String::new());
    let target_type = signal(String::new());
    let target_id = signal(String::new());
    let from = signal(String::new());
    let to = signal(String::new());
    let errors = FormErrors::new();

    let applied = signal(AuditListQuery::default());
    let items = signal(Vec::<AuditEntry>::new());
    let next = signal(Option::<i64>::None);
    let phase = signal(Phase::Loading);
    let selected = signal(Option::<AuditEntry>::None);

    // Requests go through a signal and one effect owned by the page, not through tasks spawned
    // from the buttons: a button that disappears while its request runs (the "Load older" and
    // "Retry" buttons are hidden while loading) would cancel the task it owns. A newer request
    // replaces an older one (the effect re-runs and drops the older task).
    // `(counter, before_id)`; `before_id = None` starts again from the newest entry.
    let request = signal((1u64, Option::<i64>::None));
    let fetch = move |before: Option<i64>| {
        if before.is_some() && phase.get_untracked() == Phase::Loading {
            return;
        }
        request.update(|r| *r = (r.0 + 1, before));
    };
    effect(move || {
        let (_, before) = request.get();
        untracked(|| {
            let mut query = applied.get_untracked();
            query.before_id = before;
            query.limit = Some(BLOCK);
            phase.set(Phase::Loading);
            if before.is_none() {
                items.set(Vec::new());
                next.set(None);
            }
            spawn(async move {
                match endpoints::audit_log(ctx, &query).await {
                    Ok(r) => {
                        items.update(|v| v.extend(r.items));
                        next.set(r.next_before_id);
                        phase.set(Phase::Idle);
                    }
                    Err(e) => phase.set(Phase::Failed(e)),
                }
            });
        });
    });

    let apply = move || {
        errors.clear();
        let mut query = AuditListQuery::default();
        let actor_text = actor.get_untracked();
        if let Some(a) = non_blank(&actor_text) {
            match uuid::Uuid::parse_str(&a) {
                Ok(id) => query.actor_id = Some(id),
                Err(_) => {
                    errors.set_field("actor_id", "invalid_format");
                    return;
                }
            }
        }
        query.action = non_blank(&action.get_untracked());
        query.target_type = non_blank(&target_type.get_untracked());
        query.target_id = non_blank(&target_id.get_untracked());
        match parse_date(&from.get_untracked()) {
            Ok(v) => query.from = v,
            Err(BadDate) => {
                errors.set_field("from", "invalid_format");
                return;
            }
        }
        match parse_date(&to.get_untracked()) {
            Ok(v) => query.to = v.map(end_of_day),
            Err(BadDate) => {
                errors.set_field("to", "invalid_format");
                return;
            }
        }
        applied.set(query);
        fetch(None);
    };
    let reset = move || {
        for s in [actor, action, target_type, target_id, from, to] {
            s.set(String::new());
        }
        errors.clear();
        applied.set(AuditListQuery::default());
        fetch(None);
    };

    let columns = vec![
        column(
            "time",
            || t!("admin_audit_log.col_time"),
            |e: &AuditEntry| format_time(&e.occurred_at),
        )
        .width(170.0),
        column(
            "actor",
            || t!("admin_audit_log.col_actor"),
            |e: &AuditEntry| actor_text(e),
        )
        .width(140.0),
        column(
            "action",
            || t!("admin_audit_log.col_action"),
            |e: &AuditEntry| e.action.clone(),
        )
        .grow(1.0),
        column(
            "target",
            || t!("admin_audit_log.col_target"),
            |e: &AuditEntry| target_text(e),
        )
        .width(230.0),
        column(
            "outcome",
            || t!("admin_audit_log.col_outcome"),
            |e: &AuditEntry| outcome_label(e.outcome),
        )
        .width(100.0),
        column(
            "ip",
            || t!("admin_audit_log.col_ip"),
            |e: &AuditEntry| e.ip.clone().unwrap_or_else(|| t!("common.none")),
        )
        .width(130.0),
    ];
    let on_press: Rc<dyn Fn(AuditEntry)> = Rc::new(move |e: AuditEntry| selected.set(Some(e)));

    let mut groups = view().flex_row().gap_1().items_center();
    groups = groups.child(muted_text(|| t!("admin_audit_log.groups")));
    for g in GROUPS {
        groups = groups.child(button_with(
            Variant::Ghost,
            move || format!("{g}*"),
            None,
            move || {
                action.set((*g).to_owned());
                apply();
            },
        ));
    }

    let filters = section(
        || t!("admin_audit_log.filters"),
        view()
            .gap_3()
            .child(
                view()
                    .flex_row()
                    .gap_4()
                    .child(
                        text_field(|| t!("admin_audit_log.action"), action)
                            .errors(errors, "action")
                            .on_submit(apply)
                            .placeholder(|| "auth.login.password / auth.".to_owned()),
                    )
                    .child(
                        text_field(|| t!("admin_audit_log.actor_id"), actor)
                            .errors(errors, "actor_id")
                            .on_submit(apply)
                            .width(330.0),
                    ),
            )
            .child(
                view()
                    .flex_row()
                    .gap_4()
                    .child(
                        text_field(|| t!("admin_audit_log.target_type"), target_type)
                            .on_submit(apply)
                            .width(200.0),
                    )
                    .child(
                        text_field(|| t!("admin_audit_log.target_id"), target_id)
                            .on_submit(apply)
                            .width(330.0),
                    )
                    .child(
                        text_field(|| t!("admin_audit_log.from"), from)
                            .placeholder(|| "YYYY-MM-DD".to_owned())
                            .errors(errors, "from")
                            .on_submit(apply)
                            .width(150.0),
                    )
                    .child(
                        text_field(|| t!("admin_audit_log.to"), to)
                            .placeholder(|| "YYYY-MM-DD".to_owned())
                            .errors(errors, "to")
                            .on_submit(apply)
                            .width(150.0),
                    ),
            )
            .child(groups)
            .child(
                view()
                    .flex_row()
                    .gap_2()
                    .child(button_with(
                        Variant::Primary,
                        || t!("admin_audit_log.apply"),
                        None,
                        apply,
                    ))
                    .child(button_with(
                        Variant::Secondary,
                        || t!("admin_audit_log.reset"),
                        None,
                        reset,
                    )),
            ),
    );

    let rows = move || items.get();
    page(
        || t!("admin_audit_log.title"),
        view()
            .gap_4()
            .child(filters)
            .child(dynamic(move || match phase.get() {
                Phase::Failed(e) => Some(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .child(text(e.message()).text_color(move || theme().destructive))
                        .child(button_with(
                            Variant::Secondary,
                            || t!("common.retry"),
                            None,
                            move || fetch(next.get_untracked()),
                        )),
                ),
                _ => None,
            }))
            .child(when(
                move || phase.get() == Phase::Loading,
                crate::ui::loading,
            ))
            .child(data_table_view(columns, rows, Some(on_press)))
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(when(
                        move || next.get().is_some() && phase.get() != Phase::Loading,
                        move || {
                            button_with(
                                Variant::Secondary,
                                || t!("admin_audit_log.load_older"),
                                None,
                                move || fetch(next.get_untracked()),
                            )
                        },
                    ))
                    .child(muted_text(move || {
                        t!("admin_audit_log.shown", count = items.get().len())
                    })),
            )
            .child(modal(
                move || selected.get().is_some(),
                || t!("admin_audit_log.detail_title"),
                move || selected.set(None),
                move || detail(selected),
            )),
    )
}

fn detail(selected: Signal<Option<AuditEntry>>) -> View {
    let Some(e) = selected.get_untracked() else {
        return view();
    };
    let line = |label: &'static str, value: String| {
        view()
            .flex_row()
            .gap_2()
            .child(muted_text(move || t!(label)).w(px(110.0)))
            .child(text(value).text_size(px(14.0)).flex_1())
    };
    let summary = serde_json::to_string_pretty(&e.summary).unwrap_or_default();
    view()
        .gap_2()
        .child(text(e.action.clone()).text_size(px(18.0)))
        .child(line(
            "admin_audit_log.col_time",
            format_time(&e.occurred_at),
        ))
        .child(line("admin_audit_log.col_actor", actor_text(&e)))
        .child(line(
            "admin_audit_log.col_target",
            match (&e.target_type, &e.target_id) {
                (Some(k), Some(i)) => format!("{k} {i}"),
                (Some(k), None) => k.clone(),
                _ => t!("common.none"),
            },
        ))
        .child(line(
            "admin_audit_log.col_outcome",
            outcome_label(e.outcome),
        ))
        .child(line(
            "admin_audit_log.col_ip",
            e.ip.clone().unwrap_or_else(|| t!("common.none")),
        ))
        .child(line(
            "admin_audit_log.user_agent",
            e.user_agent.clone().unwrap_or_else(|| t!("common.none")),
        ))
        .child(line(
            "admin_audit_log.request_id",
            e.request_id.clone().unwrap_or_else(|| t!("common.none")),
        ))
        .child(line("admin_audit_log.entry_id", e.id.to_string()))
        .child(muted_text(|| t!("admin_audit_log.summary")))
        .child(text(summary).text_size(px(13.0)))
        .child(button_with(
            Variant::Secondary,
            || t!("common.close"),
            None,
            move || selected.set(None),
        ))
}
