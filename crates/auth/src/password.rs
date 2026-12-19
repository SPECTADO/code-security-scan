//! Password hashing (argon2id) and policy.
//!
//! Parameters follow the OWASP baseline for argon2id (m = 19 MiB, t = 2, p = 1). Hashes are PHC
//! strings, so parameters can be raised later; [`needs_rehash`] tells the login flow when to
//! re-hash after a successful verification.
//!
//! Hashing is CPU-heavy: call these from `tokio::task::spawn_blocking` in async code.

use api_types::{ErrorCode, FieldError};
use app_core::{AppError, AppResult};
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};

const M_COST_KIB: u32 = 19 * 1024;
const T_COST: u32 = 2;
const P_COST: u32 = 1;

pub const MIN_LEN: usize = 12;
pub const MAX_LEN: usize = 256;

fn hasher() -> Argon2<'static> {
    let params =
        Params::new(M_COST_KIB, T_COST, P_COST, None).expect("static argon2 params are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hashes a password into a PHC string (`$argon2id$v=19$m=19456,t=2,p=1$...`).
pub fn hash(password: &str) -> AppResult<String> {
    let h = hasher()
        .hash_password(password.as_bytes())
        .map_err(|e| AppError::Internal(format!("password hashing failed: {e}")))?;
    Ok(h.to_string())
}

/// Verifies a password against a stored PHC hash. Returns `false` on mismatch or a malformed
/// hash (never errors to the caller, to keep the login path uniform).
pub fn verify(password: &str, phc: &str) -> bool {
    hasher().verify_password(password.as_bytes(), phc).is_ok()
}

/// Run a dummy verification so unknown usernames take as long as known ones.
pub fn verify_dummy(password: &str) {
    // A valid hash of a random value, computed once per process.
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let phc = DUMMY.get_or_init(|| hash("dummy-password-for-timing").unwrap_or_default());
    let _ = verify(password, phc);
}

/// `true` when the stored hash uses weaker parameters than the current ones.
pub fn needs_rehash(phc: &str) -> bool {
    !phc.starts_with(&format!(
        "$argon2id$v=19$m={M_COST_KIB},t={T_COST},p={P_COST}$"
    ))
}

/// Password policy: length 12..=256 characters, not equal to the username, not all one
/// character. (A breached-password check can be added here later.)
pub fn validate_policy(password: &str, username: &str) -> AppResult<()> {
    let len = password.chars().count();
    let reason = if len < MIN_LEN {
        Some("too_short")
    } else if len > MAX_LEN {
        Some("too_long")
    } else if password.eq_ignore_ascii_case(username) {
        Some("same_as_username")
    } else if password.chars().all(|c| password.starts_with(c)) {
        Some("too_simple")
    } else {
        None
    };
    match reason {
        None => Ok(()),
        Some(reason) => Err(AppError::Client {
            code: ErrorCode::PasswordPolicy,
            message: format!("password does not meet the policy ({reason})"),
            fields: vec![FieldError {
                field: "password".into(),
                reason: reason.into(),
            }],
            retry_after_seconds: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = hash("correct horse battery staple").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(!needs_rehash(&h));
        assert!(verify("correct horse battery staple", &h));
        assert!(!verify("wrong", &h));
        assert!(!verify("x", "not-a-hash"));
    }

    #[test]
    fn policy() {
        assert!(validate_policy("short", "bob").is_err());
        assert!(validate_policy("aaaaaaaaaaaaaaa", "bob").is_err());
        assert!(validate_policy("administrator1", "Administrator1").is_err());
        assert!(validate_policy("a long enough passphrase", "bob").is_ok());
    }
}
