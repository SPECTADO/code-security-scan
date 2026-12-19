//! Input validation shared by handlers. Mirrors (and must stay at least as strict as) the CHECK
//! constraints in `/migrations`. Collect all problems into one `validation_failed` error.

use api_types::FieldError;
use app_core::{AppError, AppResult};

/// Accumulates field errors.
#[derive(Default)]
pub struct Validator {
    errors: Vec<FieldError>,
}

impl Validator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check(&mut self, ok: bool, field: &str, reason: &str) -> &mut Self {
        if !ok {
            self.errors.push(FieldError {
                field: field.into(),
                reason: reason.into(),
            });
        }
        self
    }

    pub fn finish(self) -> AppResult<()> {
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(AppError::validation(self.errors))
        }
    }
}

/// `^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`
pub fn username(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && s.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c))
}

pub fn display_name(s: &str) -> bool {
    let n = s.trim().chars().count();
    (1..=128).contains(&n) && !s.chars().any(char::is_control)
}

/// Deliberately loose: something@something, max 254, no whitespace or control characters.
pub fn email(s: &str) -> bool {
    s.len() <= 254
        && !s.contains(|c: char| c.is_whitespace() || c.is_control())
        && s.split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && !d.is_empty())
}

/// Free text (descriptions): at most `max` characters, no NUL (PostgreSQL rejects it in `text`).
pub fn free_text(s: &str, max: usize) -> bool {
    s.chars().count() <= max && !s.contains('\0')
}

/// `^[a-z0-9][a-z0-9-]{0,62}$`
pub fn slug(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.len() <= 63
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Derives a slug from a project name (`"My API v2"` -> `"my-api-v2"`).
pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_end_matches('-').chars().take(63).collect()
}

/// `https://github.com/<owner>/<repo>` following GitHub's naming rules; a trailing `.git` or `/`
/// is stripped by [`normalise_repo_url`]. Owner: 1–39 ASCII letters, digits or hyphens, not
/// starting with a hyphen. Repo: 1–100 of `[A-Za-z0-9_.-]`, not only dots (`.`/`..` would turn
/// into path traversal once stage 2 builds API paths or checkout directories from it). Mirrors
/// the `projects_repo_url_segments` CHECK.
pub fn repo_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://github.com/") else {
        return false;
    };
    let Some((owner, repo)) = rest.split_once('/') else {
        return false;
    };
    let owner_ok = (1..=39).contains(&owner.len())
        && !owner.starts_with('-')
        && owner.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    let repo_ok = (1..=100).contains(&repo.len())
        && repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
        && !repo.chars().all(|c| c == '.');
    owner_ok && repo_ok
}

pub fn normalise_repo_url(s: &str) -> String {
    s.trim()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_owned()
}

/// Longest accepted `stage_url` (also a CHECK constraint).
pub const STAGE_URL_MAX: usize = 2048;

/// Absolute http(s) URL without credentials: see [`normalise_stage_url`].
pub fn stage_url(s: &str) -> bool {
    normalise_stage_url(s).is_some()
}

/// Validates a stage URL and returns the form to store: the parser's serialization (so what is
/// stored is exactly what was validated), without the trailing `/` of an empty path. Rejected:
/// any control character, whitespace or backslash anywhere in the input (the URL parser would
/// silently drop or reinterpret them, e.g. CR/LF), more than [`STAGE_URL_MAX`] characters, other
/// schemes, no host, credentials. Which hosts a scan may target is decided by the stage-2 scan
/// policy, not here.
pub fn normalise_stage_url(s: &str) -> Option<String> {
    if s.len() > STAGE_URL_MAX
        || s.contains(|c: char| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return None;
    }
    let u = url::Url::parse(s).ok()?;
    let ok = matches!(u.scheme(), "http" | "https")
        && u.host().is_some()
        && u.username().is_empty()
        && u.password().is_none();
    if !ok {
        return None;
    }
    let mut out = u.as_str().to_owned();
    if u.path() == "/" && u.query().is_none() && u.fragment().is_none() {
        out.pop();
    }
    (out.len() <= STAGE_URL_MAX).then_some(out)
}

/// `^[a-z]{2}(-[A-Z]{2})?$`
pub fn output_language(s: &str) -> bool {
    let b = s.as_bytes();
    match b.len() {
        2 => b.iter().all(u8::is_ascii_lowercase),
        5 => {
            b[..2].iter().all(u8::is_ascii_lowercase)
                && b[2] == b'-'
                && b[3..].iter().all(u8::is_ascii_uppercase)
        }
        _ => false,
    }
}

pub fn branch(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && !s.contains("..")
        && !s.starts_with('-')
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "~^:?*[\\".contains(c))
}

pub fn label(s: &str, max: usize) -> bool {
    let n = s.trim().chars().count();
    n >= 1 && n <= max && !s.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators() {
        assert!(username("admin") && username("j.doe@corp") && !username(".x") && !username(""));
        assert!(slug("my-api") && !slug("-x") && !slug("My"));
        assert_eq!(slugify("My API  v2!"), "my-api-v2");
        assert!(
            repo_url("https://github.com/acme/api")
                && !repo_url("https://github.com/acme")
                && !repo_url("http://github.com/a/b")
        );
        assert_eq!(
            normalise_repo_url("https://github.com/acme/api.git/"),
            "https://github.com/acme/api"
        );
        assert!(
            stage_url("https://stage.example.com")
                && !stage_url("https://u:p@x.com")
                && !stage_url("ftp://x")
        );
        assert!(
            output_language("cs")
                && output_language("pt-BR")
                && !output_language("CZ")
                && !output_language("eng")
        );
        assert!(branch("main") && branch("release/1.2") && !branch("a..b") && !branch("-x"));
    }

    #[test]
    fn repo_url_rejects_dot_segments_and_bad_owners() {
        for ok in [
            "https://github.com/acme/api",
            "https://github.com/acme/.github",
            "https://github.com/a-b/x.y_z",
        ] {
            assert!(repo_url(ok), "{ok}");
        }
        for bad in [
            "https://github.com/../..",
            "https://github.com/./x",
            "https://github.com/acme/..",
            "https://github.com/acme/.",
            "https://github.com/acme/...",
            "https://github.com/-acme/x",
            "https://github.com/ac_me/x",
            "https://github.com/acme/a/b",
        ] {
            assert!(!repo_url(bad), "{bad}");
        }
        assert!(!repo_url(&format!(
            "https://github.com/{}/x",
            "a".repeat(40)
        )));
    }

    #[test]
    fn stage_url_is_strict_and_normalised() {
        for bad in [
            "https://stage.example.com/\r\nX-Injected: 1",
            "https://stage.example.com/\tx",
            " https://stage.example.com",
            "https://stage.example.com/a b",
            "https://stage.example.com\\@evil.test/",
            "https://stage.example.com/\u{0}",
        ] {
            assert!(!stage_url(bad), "{bad:?}");
        }
        let long = format!("https://stage.example.com/{}", "a".repeat(STAGE_URL_MAX));
        assert!(!stage_url(&long));
        assert_eq!(
            normalise_stage_url("https://stage.example.com").as_deref(),
            Some("https://stage.example.com")
        );
        assert_eq!(
            normalise_stage_url("HTTPS://Stage.Example.com/App?x=1").as_deref(),
            Some("https://stage.example.com/App?x=1")
        );
    }

    #[test]
    fn email_and_free_text_reject_control_characters() {
        assert!(email("a@b.c"));
        assert!(!email("b\u{0}@x") && !email("a@b\u{7}") && !email("a b@c"));
        assert!(free_text("line 1\nline 2", 100));
        assert!(!free_text("x\u{0}y", 100));
        assert!(!free_text("abc", 2));
    }
}
