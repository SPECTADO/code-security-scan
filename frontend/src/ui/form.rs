//! Form fields and server-side validation errors.
//!
//! ```ignore
//! let username = signal(String::new());
//! let errors = FormErrors::new();
//! view()
//!     .child(text_field(|| t!("admin_users.username"), username).errors(errors, "username"))
//!     .child(password_field(|| t!("auth.password"), password).on_submit(submit))
//!     .child(errors.general())
//! // in the submit task:
//! match endpoints::create_user(ctx, &body).await {
//!     Ok(_) => errors.clear(),
//!     Err(e) => errors.set(&e),   // fills per-field messages and the general message
//! }
//! ```

use std::rc::Rc;

use api_types::FieldError;
use nsh_base::theme;
use nsh_core::AutoFill;
use nsh_core::element::input;
use nsh_core::prelude::*;

use crate::api::{ApiError, reason_message};

/// Server-side errors of one form: per-field reasons and a general message.
#[derive(Clone, Copy)]
pub struct FormErrors {
    fields: Signal<Vec<FieldError>>,
    general: Signal<Option<String>>,
}

impl FormErrors {
    pub fn new() -> Self {
        FormErrors {
            fields: signal(Vec::new()),
            general: signal(None),
        }
    }

    /// Shows an API error: field reasons under their fields, the translated message on top.
    pub fn set(&self, error: &ApiError) {
        self.fields.set(error.fields().to_vec());
        self.general.set(Some(error.message()));
    }

    /// Shows a message that did not come from the API (client-side checks); field marks stay.
    pub fn set_message(&self, message: impl Into<String>) {
        self.general.set(Some(message.into()));
    }

    /// Marks one field locally (e.g. "required" before sending).
    pub fn set_field(&self, field: &str, reason: &str) {
        self.fields.update(|f| {
            f.retain(|e| e.field != field);
            f.push(FieldError {
                field: field.to_owned(),
                reason: reason.to_owned(),
            });
        });
    }

    pub fn clear(&self) {
        self.fields.set(Vec::new());
        self.general.set(None);
    }

    /// Reactive: the translated message for `field`, if any.
    pub fn field(&self, field: &str) -> Option<String> {
        self.fields
            .get()
            .iter()
            .find(|f| f.field == field)
            .map(|f| reason_message(&f.reason))
    }

    /// Reactive: whether any error is shown.
    pub fn any(&self) -> bool {
        self.general.get().is_some() || !self.fields.get().is_empty()
    }

    /// Untracked variant of [`Self::any`], for submit handlers.
    pub fn any_untracked(&self) -> bool {
        self.general.get_untracked().is_some() || !self.fields.get_untracked().is_empty()
    }

    /// The general message line (render it near the submit button).
    pub fn general(&self) -> AnyElement {
        super::page::error_text(self.general)
    }
}

impl Default for FormErrors {
    fn default() -> Self {
        Self::new()
    }
}

/// A labelled text input bound to a `Signal<String>`. Build with [`text_field`] or
/// [`password_field`], adjust with the methods, and pass it to `.child(..)`.
pub struct Field {
    label: Rc<dyn Fn() -> String>,
    value: Signal<String>,
    masked: bool,
    keyboard: KeyboardType,
    auto_fill: Option<AutoFill>,
    max_length: Option<u32>,
    placeholder: Option<Rc<dyn Fn() -> String>>,
    on_submit: Option<Rc<dyn Fn()>>,
    errors: Option<(FormErrors, &'static str)>,
    readonly: bool,
    width: f32,
}

/// A text field.
pub fn text_field(label: impl Fn() -> String + 'static, value: Signal<String>) -> Field {
    Field {
        label: Rc::new(label),
        value,
        masked: false,
        keyboard: KeyboardType::Default,
        auto_fill: None,
        max_length: None,
        placeholder: None,
        on_submit: None,
        errors: None,
        readonly: false,
        width: 360.0,
    }
}

/// A masked field for passwords and other secrets.
pub fn password_field(label: impl Fn() -> String + 'static, value: Signal<String>) -> Field {
    let mut f = text_field(label, value);
    f.masked = true;
    f.auto_fill = Some(AutoFill::Password);
    f
}

impl Field {
    /// Shows `errors`' message for the API field name `name` under the input.
    pub fn errors(mut self, errors: FormErrors, name: &'static str) -> Self {
        self.errors = Some((errors, name));
        self
    }

    /// Runs `f` on Return.
    pub fn on_submit(mut self, f: impl Fn() + 'static) -> Self {
        self.on_submit = Some(Rc::new(f));
        self
    }

    /// Digits keyboard and one-time-code autofill (TOTP codes).
    pub fn one_time_code(mut self) -> Self {
        self.keyboard = KeyboardType::Number;
        self.auto_fill = Some(AutoFill::OneTimeCode);
        self
    }

    pub fn new_password(mut self) -> Self {
        self.auto_fill = Some(AutoFill::NewPassword);
        self
    }

    pub fn username(mut self) -> Self {
        self.auto_fill = Some(AutoFill::Username);
        self
    }

    pub fn email(mut self) -> Self {
        self.keyboard = KeyboardType::Email;
        self.auto_fill = Some(AutoFill::Email);
        self
    }

    pub fn max_length(mut self, n: u32) -> Self {
        self.max_length = Some(n);
        self
    }

    pub fn placeholder(mut self, f: impl Fn() -> String + 'static) -> Self {
        self.placeholder = Some(Rc::new(f));
        self
    }

    pub fn readonly(mut self) -> Self {
        self.readonly = true;
        self
    }

    pub fn width(mut self, points: f32) -> Self {
        self.width = points;
        self
    }
}

impl IntoElement for Field {
    fn into_element(self) -> AnyElement {
        let value = self.value;
        let label = self.label.clone();
        let mut field = input()
            .value(move || value.get())
            .on_change(move |t: &str| value.set(t.to_owned()))
            .masked(self.masked)
            .keyboard_type(self.keyboard)
            .readonly(self.readonly)
            .px_3()
            .py_2()
            .rounded(px(6.0))
            .border_1()
            .border_color(move || theme().input)
            .w(px(self.width))
            .label(move || SharedString::from(label()));
        if let Some(fill) = self.auto_fill {
            field = field.auto_fill(fill);
        }
        if let Some(n) = self.max_length {
            field = field.max_length(n);
        }
        if let Some(p) = self.placeholder.clone() {
            field = field.placeholder(move || p());
        }
        if let Some(submit) = self.on_submit.clone() {
            field = field.on_submit(move |_: &str| submit());
        }
        let label = self.label.clone();
        let mut column = view()
            .gap_1()
            .child(text(move || label()).text_size(px(14.0)))
            .child(field);
        if let Some((errors, name)) = self.errors {
            column = column.child(dynamic(move || {
                errors.field(name).map(|msg| {
                    text(msg)
                        .text_size(px(13.0))
                        .text_color(move || theme().destructive)
                })
            }));
        }
        column.into_element()
    }
}

/// A row of toggle buttons choosing one value (roles, locales, levels). `options` are
/// `(value, label)` pairs; the label closure is reactive.
pub fn choice_field<T: Clone + PartialEq + 'static>(
    label: impl Fn() -> String + 'static,
    value: Signal<T>,
    options: Vec<(T, Rc<dyn Fn() -> String>)>,
) -> View {
    let mut row = view().flex_row().gap_2();
    for (option, caption) in options {
        let selected = {
            let option = option.clone();
            move || value.get() == option
        };
        let selected2 = selected.clone();
        row = row.child(
            view()
                .px_3()
                .py_1()
                .rounded(px(6.0))
                .border_1()
                .border_color(move || theme().border)
                .bg(move || {
                    if selected() {
                        theme().accent
                    } else {
                        theme().background
                    }
                })
                .role(AccessibilityRole::Radio)
                .on_press({
                    let option = option.clone();
                    move || value.set(option.clone())
                })
                .child(
                    text(move || {
                        let mark = if selected2() { "● " } else { "○ " };
                        format!("{mark}{}", caption())
                    })
                    .text_size(px(14.0)),
                ),
        );
    }
    view()
        .gap_1()
        .child(text(label).text_size(px(14.0)))
        .child(row)
}
