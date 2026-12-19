//! Loading data into a signal and rendering the three states.
//!
//! ```ignore
//! let users = signal(Loadable::Loading);
//! load(users, endpoints::list_users(ctx, &query));
//! view().child(show(users, |page: Page<User>| user_table(page)))
//! ```

use std::future::Future;

use nsh_core::prelude::*;

use crate::api::ApiError;

/// The state of data loaded from the API.
#[derive(Clone, Debug, PartialEq)]
pub enum Loadable<T> {
    Loading,
    Loaded(T),
    Failed(ApiError),
}

impl<T> Loadable<T> {
    pub fn loaded(&self) -> Option<&T> {
        match self {
            Loadable::Loaded(v) => Some(v),
            _ => None,
        }
    }
}

/// Runs `request` in a task owned by the current component and stores the result in `target`.
/// The task is cancelled when the component goes away.
pub fn load<T: PartialEq + 'static>(
    target: Signal<Loadable<T>>,
    request: impl Future<Output = Result<T, ApiError>> + 'static,
) {
    target.set(Loadable::Loading);
    spawn(async move {
        target.set(match request.await {
            Ok(v) => Loadable::Loaded(v),
            Err(e) => Loadable::Failed(e),
        });
    });
}

/// Renders `Loading…`, the error message, or `loaded(value)`.
pub fn show<T, E>(source: Signal<Loadable<T>>, loaded: impl Fn(T) -> E + 'static) -> AnyElement
where
    T: Clone + PartialEq + 'static,
    E: IntoElement,
{
    dynamic(move || match source.get() {
        Loadable::Loading => super::page::loading().into_element(),
        Loadable::Failed(e) => text(e.message())
            .text_color(move || nsh_base::theme().destructive)
            .into_element(),
        Loadable::Loaded(v) => loaded(v).into_element(),
    })
}
