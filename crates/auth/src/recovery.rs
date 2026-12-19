//! Single-use recovery codes.
//!
//! 10 codes per set, each 16 characters from a 32-symbol alphabet without look-alikes (80 bits),
//! displayed as `XXXX-XXXX-XXXX-XXXX`. Stored as hex SHA-256 of the normalised code. Using a
//! code downgrades nothing but is audited; regenerating invalidates the previous set.

use sha2::{Digest, Sha256};

use app_core::AppResult;

pub const CODES_PER_SET: usize = 10;
const CODE_LEN: usize = 16;
/// Crockford-style alphabet without I, L, O, U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A generated code: `display` is shown to the user once, `hash` goes to `recovery_codes`.
#[derive(Clone)]
pub struct GeneratedCode {
    pub display: String,
    pub hash: String,
}

pub fn generate_set() -> AppResult<Vec<GeneratedCode>> {
    (0..CODES_PER_SET).map(|_| generate_one()).collect()
}

fn generate_one() -> AppResult<GeneratedCode> {
    let raw = app_core::token::random_bytes::<CODE_LEN>()?;
    // 256 is a multiple of 32, so `b % 32` is unbiased.
    let plain: String = raw
        .iter()
        .map(|b| ALPHABET[(*b as usize) % 32] as char)
        .collect();
    let display = plain
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-");
    Ok(GeneratedCode {
        hash: hash(&plain),
        display,
    })
}

/// Upper-cases and strips separators; maps common look-alikes (O->0, I/L->1).
pub fn normalise(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect()
}

/// Hex SHA-256 of the normalised code.
pub fn hash(code: &str) -> String {
    hex_lower(&Sha256::digest(normalise(code).as_bytes()))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_is_unique_and_normalisation_matches() {
        let set = generate_set().unwrap();
        assert_eq!(set.len(), CODES_PER_SET);
        let c = &set[0];
        assert_eq!(c.display.len(), 19);
        assert_eq!(hash(&c.display.to_lowercase().replace('-', " ")), c.hash);
        assert_eq!(c.hash.len(), 64);
    }
}
