//! Opaque random tokens (session cookies, setup tokens) and their storage hashes.
//!
//! Tokens carry 256 bits of randomness, so a plain SHA-256 is an adequate storage hash: the
//! database never holds a usable token, and lookups stay O(1) by unique index.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};

/// Random bytes from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> AppResult<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| AppError::Internal(format!("OS RNG failure: {e}")))?;
    Ok(buf)
}

/// A freshly generated token: `value` goes to the client exactly once, `hash` to the database.
pub struct NewToken {
    pub value: String,
    pub hash: [u8; 32],
}

impl std::fmt::Debug for NewToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NewToken(<redacted>)")
    }
}

/// Generates a 256-bit token encoded as base64url without padding (43 characters).
pub fn generate() -> AppResult<NewToken> {
    let raw = random_bytes::<32>()?;
    let value = URL_SAFE_NO_PAD.encode(raw);
    let hash = hash(&value);
    Ok(NewToken { value, hash })
}

/// SHA-256 of the token string as presented by the client.
pub fn hash(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_token_hashes_to_stored_hash() {
        let t = generate().unwrap();
        assert_eq!(t.value.len(), 43);
        assert_eq!(hash(&t.value), t.hash);
        assert_ne!(generate().unwrap().value, t.value);
    }
}
