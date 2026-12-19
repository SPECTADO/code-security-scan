//! Own sessions: list (`GET /me/sessions`) and revoke (`DELETE /me/sessions/{id}`). The current
//! session is marked and not offered for revocation (use "Sign out" in the user menu).

use api_types::auth::SessionState;
use api_types::me::SessionSummary;
use nsh_base::theme;
use nsh_core::prelude::*;

use super::{Shared, method_label};
use crate::api::endpoints;
use crate::app::AppCtx;
use crate::ui::dialog::confirm;
use crate::ui::load::{Loadable, load, show};
use crate::ui::{Variant, badge, button_with, muted_text, section};
use crate::util::format_time;

/// The current session first, then the most recently active.
pub fn sort_sessions(list: &mut [SessionSummary]) {
    list.sort_by(|a, b| {
        b.current
            .cmp(&a.current)
            .then(b.last_seen_at.cmp(&a.last_seen_at))
    });
}

pub(super) fn section_view(ctx: AppCtx, shared: Shared) -> View {
    let list = signal(Loadable::<Vec<SessionSummary>>::Loading);
    let busy = signal(false);

    effect(move || {
        shared.sessions_reload.get();
        untracked(|| {
            load(list, async move {
                let mut sessions = endpoints::my_sessions(ctx).await?;
                sort_sessions(&mut sessions);
                Ok(sessions)
            })
        });
    });

    let revoke = move |s: SessionSummary| {
        if busy.get_untracked() {
            return;
        }
        shared.spawn(async move {
            let yes = confirm(
                t!("account_security.sessions.revoke_title"),
                t!("account_security.sessions.revoke_text"),
                t!("account_security.sessions.revoke"),
                true,
            )
            .await;
            if !yes {
                return;
            }
            busy.set(true);
            let result = endpoints::revoke_my_session(ctx, s.id).await;
            busy.set(false);
            match result {
                Ok(_) => {
                    ctx.toast_success(t!("account_security.sessions.revoked"));
                    shared.sessions_reload.update(|n| *n += 1);
                }
                Err(e) => ctx.toast_error(&e),
            }
        });
    };

    let rows = show(list, move |items: Vec<SessionSummary>| {
        let mut column = view().gap_2();
        for s in items {
            column = column.child(row(s, busy, revoke));
        }
        column
    });

    section(
        || t!("account_security.sessions.title"),
        view()
            .gap_3()
            .child(muted_text(|| t!("account_security.sessions.intro")))
            .child(rows),
    )
}

fn row(
    s: SessionSummary,
    busy: Signal<bool>,
    revoke: impl Fn(SessionSummary) + Copy + 'static,
) -> View {
    let agent = s.user_agent.clone();
    let created = format_time(&s.created_at);
    let seen = format_time(&s.last_seen_at);
    let expires = format_time(&s.expires_at);
    let ip = s.ip.clone();
    let methods = s.auth_methods.clone();
    let current = s.current;
    let pending = s.state != SessionState::Full;

    let mut title = view().flex_row().items_center().gap_2().child(
        text(move || {
            agent
                .clone()
                .unwrap_or_else(|| t!("account_security.sessions.unknown_agent"))
        })
        .text_size(px(14.0))
        .font_weight(FontWeight::SEMIBOLD),
    );
    if current {
        title = title.child(badge(|| t!("account_security.sessions.current")));
    }
    if pending {
        title = title.child(badge(|| t!("account_security.sessions.pending")));
    }

    let mut facts = view()
        .gap_1()
        .flex_1()
        .child(title)
        .child(muted_text(move || {
            t!(
                "account_security.sessions.details",
                created = created,
                seen = seen,
                expires = expires
            )
        }));
    if let Some(ip) = ip {
        facts = facts.child(muted_text(move || {
            t!("account_security.sessions.ip", ip = ip)
        }));
    }
    if !methods.is_empty() {
        facts = facts.child(muted_text(move || {
            let names: Vec<String> = methods.iter().copied().map(method_label).collect();
            t!(
                "account_security.sessions.methods",
                methods = names.join(", ")
            )
        }));
    }

    let mut line = view().flex_row().items_center().gap_3().child(facts);
    if !current {
        line = line.child(button_with(
            Variant::Secondary,
            || t!("account_security.sessions.revoke"),
            Some(busy),
            move || revoke(s.clone()),
        ));
    }
    view()
        .p_3()
        .rounded(px(8.0))
        .border_1()
        .border_color(move || theme().border)
        .child(line)
}

#[cfg(test)]
mod tests {
    use api_types::auth::AuthMethod;
    use time::{Duration, OffsetDateTime};

    use super::*;

    fn session(n: u128, current: bool, seen_offset: i64) -> SessionSummary {
        let t = OffsetDateTime::UNIX_EPOCH;
        SessionSummary {
            id: uuid::Uuid::from_u128(n),
            current,
            state: SessionState::Full,
            auth_methods: vec![AuthMethod::Password],
            created_at: t,
            last_seen_at: t + Duration::seconds(seen_offset),
            expires_at: t,
            ip: None,
            user_agent: None,
        }
    }

    #[test]
    fn current_session_first_then_most_recent() {
        let mut list = vec![
            session(1, false, 10),
            session(2, true, 0),
            session(3, false, 20),
        ];
        sort_sessions(&mut list);
        let order: Vec<u128> = list.iter().map(|s| s.id.as_u128()).collect();
        assert_eq!(order, vec![2, 3, 1]);
    }
}
