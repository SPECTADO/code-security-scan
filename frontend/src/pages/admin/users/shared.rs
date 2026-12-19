//! Small helpers shared by the pages of this work package (users, user detail, new project,
//! GitHub credentials, audit log, project detail).

use std::rc::Rc;

use api_types::{GlobalRole, Locale, Timestamp};
use nsh_core::prelude::*;

/// One option of a `choice_field`: the value and its (reactive) caption.
pub fn opt<T>(value: T, caption: impl Fn() -> String + 'static) -> (T, Rc<dyn Fn() -> String>) {
    (value, Rc::new(caption))
}

pub fn role_label(role: GlobalRole) -> String {
    match role {
        GlobalRole::Admin => t!("common.role.admin"),
        GlobalRole::User => t!("common.role.user"),
    }
}

pub fn locale_label(locale: Locale) -> String {
    match locale {
        Locale::En => t!("common.lang.en"),
        Locale::Cs => t!("common.lang.cs"),
    }
}

/// Why a date field could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadDate;

/// Reads an optional `YYYY-MM-DD` date as midnight UTC. Empty input is `Ok(None)`.
pub fn parse_date(text: &str) -> Result<Option<Timestamp>, BadDate> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let mut parts = text.split('-');
    let (Some(y), Some(m), Some(d), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(BadDate);
    };
    if y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return Err(BadDate);
    }
    let year: i32 = y.parse().map_err(|_| BadDate)?;
    let month: u8 = m.parse().map_err(|_| BadDate)?;
    let day: u8 = d.parse().map_err(|_| BadDate)?;
    let month = time::Month::try_from(month).map_err(|_| BadDate)?;
    let date = time::Date::from_calendar_date(year, month, day).map_err(|_| BadDate)?;
    Ok(Some(date.midnight().assume_utc()))
}

/// `YYYY-MM-DD` of a timestamp (UTC), the format [`parse_date`] reads.
pub fn date_text(t: &Timestamp) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day())
}

/// A non-empty trimmed value, `None` for blank input.
pub fn non_blank(text: &str) -> Option<String> {
    let t = text.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dates() {
        assert_eq!(parse_date(""), Ok(None));
        assert_eq!(parse_date("  "), Ok(None));
        let t = parse_date("2027-06-01").unwrap().unwrap();
        assert_eq!(date_text(&t), "2027-06-01");
        assert_eq!(t.hour(), 0);
        assert_eq!(parse_date("2027-13-01"), Err(BadDate));
        assert_eq!(parse_date("2027-02-30"), Err(BadDate));
        assert_eq!(parse_date("27-06-01"), Err(BadDate));
        assert_eq!(parse_date("2027-6-1"), Err(BadDate));
        assert_eq!(parse_date("2027-06-01-02"), Err(BadDate));
        assert_eq!(parse_date("tomorrow"), Err(BadDate));
    }

    #[test]
    fn blank_is_none() {
        assert_eq!(non_blank("  "), None);
        assert_eq!(non_blank(" a "), Some("a".to_owned()));
    }
}
