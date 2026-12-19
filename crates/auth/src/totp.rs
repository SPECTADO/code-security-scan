//! TOTP (RFC 6238): SHA1, 6 digits, 30 s period, ±1 step skew.
//!
//! The seed is stored encrypted via `app_core::secrets` (purpose `totp_seed`). Replay
//! protection: [`verify`] returns the matched time step; the caller stores it in
//! `totp_credentials.last_used_step` and passes it back so the same (or an older) step is never
//! accepted twice.

use app_core::{AppError, AppResult};
use totp_rs::{Algorithm, Builder, Secret, Totp};

pub const DIGITS: u8 = 6;
pub const PERIOD_SECONDS: u64 = 30;
pub const SKEW_STEPS: u16 = 1;
/// Seed length in bytes (160 bits, as recommended by RFC 4226).
pub const SEED_LEN: usize = 20;

/// A freshly generated seed (raw bytes, to be encrypted before storage).
pub fn generate_seed() -> AppResult<Vec<u8>> {
    Ok(app_core::token::random_bytes::<SEED_LEN>()?.to_vec())
}

fn build(seed: &[u8], issuer: &str, account_name: &str) -> AppResult<Totp> {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(DIGITS)
        .with_step_duration(PERIOD_SECONDS)
        .with_skew(SKEW_STEPS)
        .with_secret(Secret::from(seed.to_vec()))
        .with_issuer(Some(issuer))
        .with_account_name(account_name)
        .build()
        .map_err(|e| AppError::Internal(format!("invalid TOTP configuration: {e}")))
}

/// Base32 form of the seed for manual entry.
pub fn seed_base32(seed: &[u8]) -> String {
    Secret::from(seed.to_vec()).to_base32()
}

/// `otpauth://totp/<issuer>:<account>?secret=...&issuer=...` for QR codes.
pub fn otpauth_uri(seed: &[u8], issuer: &str, account_name: &str) -> AppResult<String> {
    build(seed, issuer, account_name)?
        .to_url()
        .map_err(|e| AppError::Internal(format!("cannot build otpauth URI: {e}")))
}

/// Normalises user input: strips spaces and dashes.
pub fn normalise_code(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

/// Checks `code` at unix time `now_unix`. Returns the matched step if valid **and** newer than
/// `last_used_step`; otherwise `None`.
pub fn verify(
    seed: &[u8],
    code: &str,
    now_unix: u64,
    last_used_step: Option<u64>,
) -> AppResult<Option<u64>> {
    let code = normalise_code(code);
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    // Issuer/account do not influence the code.
    let totp = build(seed, "x", "x")?;
    Ok(totp
        .check(&code, now_unix)
        .filter(|step| last_used_step.is_none_or(|last| *step > last)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_accepts_current_code_once() {
        let seed = generate_seed().unwrap();
        let totp = build(&seed, "x", "x").unwrap();
        let now = 1_800_000_000u64;
        let code = totp.generate(now).to_string();
        let step = verify(&seed, &code, now, None).unwrap().expect("valid");
        assert_eq!(
            verify(&seed, &code, now, Some(step)).unwrap(),
            None,
            "replay rejected"
        );
        assert_eq!(verify(&seed, "000000x", now, None).unwrap(), None);
    }

    #[test]
    fn uri_contains_issuer() {
        let seed = generate_seed().unwrap();
        let uri = otpauth_uri(&seed, "Code Security Scan", "admin").unwrap();
        assert!(uri.starts_with("otpauth://totp/"));
        assert!(uri.contains(&seed_base32(&seed)));
    }
}
