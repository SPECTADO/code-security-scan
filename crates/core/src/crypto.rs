//! Master keyring and authenticated encryption for secrets at rest.
//!
//! Algorithm: XChaCha20-Poly1305 (192-bit random nonce, so random nonces are safe at any
//! realistic volume). Sealed format: `nonce (24 bytes) || ciphertext || tag (16 bytes)`, stored
//! together with the id of the key that produced it.
//!
//! Keys come from the environment (see ADR 0011 and `.env.example`):
//! - `MASTER_KEY` (base64, 32 bytes) or `MASTER_KEY_FILE` (file containing the base64 key),
//! - `MASTER_KEY_ID` (default `k1`) — the id of the active key,
//! - `MASTER_KEYS_RETIRED` / `MASTER_KEYS_RETIRED_FILE` — optional `id:base64,id:base64` list of
//!   decrypt-only keys kept during rotation (`scanctl secrets reencrypt` moves data to the active
//!   key, after which retired keys can be removed).

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("no master key configured (set MASTER_KEY or MASTER_KEY_FILE)")]
    MissingKey,
    #[error("invalid master key material: {0}")]
    InvalidKey(String),
    #[error("unknown key id {0:?}; is a retired key missing from MASTER_KEYS_RETIRED?")]
    UnknownKeyId(String),
    #[error("ciphertext is malformed or was tampered with")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
    #[error("random number generator failure")]
    Rng,
}

/// A 256-bit key. Not `Debug`/`Clone` on purpose.
struct MasterKey {
    cipher: XChaCha20Poly1305,
    /// Raw key bytes, used only as the HMAC key for [`Keyring::derive_subkey`].
    raw: [u8; KEY_LEN],
}

impl MasterKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidKey(format!(
                "expected {KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let cipher = XChaCha20Poly1305::new_from_slice(bytes)
            .map_err(|_| CryptoError::InvalidKey("bad key length".into()))?;
        let mut raw = [0u8; KEY_LEN];
        raw.copy_from_slice(bytes);
        Ok(Self { cipher, raw })
    }

    fn from_base64(b64: &str) -> Result<Self, CryptoError> {
        let bytes = STANDARD
            .decode(b64.trim())
            .map_err(|_| CryptoError::InvalidKey("not valid base64".into()))?;
        Self::from_bytes(&bytes)
    }
}

/// Encrypted value plus the id of the key that sealed it.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    pub key_id: String,
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealed")
            .field("key_id", &self.key_id)
            .field("len", &self.ciphertext.len())
            .finish()
    }
}

/// The active key plus decrypt-only retired keys.
pub struct Keyring {
    active_id: String,
    keys: HashMap<String, MasterKey>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut ids: Vec<_> = self.keys.keys().collect();
        ids.sort();
        f.debug_struct("Keyring")
            .field("active_id", &self.active_id)
            .field("key_ids", &ids)
            .finish()
    }
}

fn valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

fn read_env_or_file(var: &str) -> Result<Option<String>, CryptoError> {
    if let Some(v) = std::env::var(var).ok().filter(|v| !v.trim().is_empty()) {
        return Ok(Some(v));
    }
    let file_var = format!("{var}_FILE");
    match std::env::var(&file_var)
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        None => Ok(None),
        Some(path) => std::fs::read_to_string(&path)
            .map(|s| Some(s.trim().to_owned()))
            .map_err(|e| CryptoError::InvalidKey(format!("cannot read {file_var}: {e}"))),
    }
}

impl Keyring {
    /// Builds a keyring from an active key and optional retired keys (`(id, base64)` pairs).
    pub fn new(
        active_id: &str,
        active_b64: &str,
        retired: &[(&str, &str)],
    ) -> Result<Self, CryptoError> {
        if !valid_key_id(active_id) {
            return Err(CryptoError::InvalidKey(format!(
                "invalid key id {active_id:?}"
            )));
        }
        let mut keys = HashMap::new();
        keys.insert(active_id.to_owned(), MasterKey::from_base64(active_b64)?);
        for (id, b64) in retired {
            if !valid_key_id(id) || keys.contains_key(*id) {
                return Err(CryptoError::InvalidKey(format!(
                    "invalid or duplicate retired key id {id:?}"
                )));
            }
            keys.insert((*id).to_owned(), MasterKey::from_base64(b64)?);
        }
        Ok(Self {
            active_id: active_id.to_owned(),
            keys,
        })
    }

    /// Loads the keyring from `MASTER_KEY[_FILE]`, `MASTER_KEY_ID`, `MASTER_KEYS_RETIRED[_FILE]`.
    pub fn from_env() -> Result<Self, CryptoError> {
        let active = read_env_or_file("MASTER_KEY")?.ok_or(CryptoError::MissingKey)?;
        let active_id = std::env::var("MASTER_KEY_ID")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "k1".into());
        let retired_raw = read_env_or_file("MASTER_KEYS_RETIRED")?.unwrap_or_default();
        let mut retired = Vec::new();
        for item in retired_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (id, b64) = item.split_once(':').ok_or_else(|| {
                CryptoError::InvalidKey("MASTER_KEYS_RETIRED entries must be id:base64".into())
            })?;
            retired.push((id.trim(), b64.trim()));
        }
        Self::new(&active_id, &active, &retired)
    }

    /// Generates a new random key, base64-encoded (for `scanctl keys generate`).
    pub fn generate_key_base64() -> Result<String, CryptoError> {
        let mut k = [0u8; KEY_LEN];
        getrandom::fill(&mut k).map_err(|_| CryptoError::Rng)?;
        Ok(STANDARD.encode(k))
    }

    pub fn active_key_id(&self) -> &str {
        &self.active_id
    }

    /// Ids of every key in the ring (active and retired), sorted.
    pub fn key_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self.keys.keys().map(String::as_str).collect();
        ids.sort_unstable();
        ids
    }

    /// `true` when the ring holds a key with this id.
    pub fn has_key(&self, key_id: &str) -> bool {
        self.keys.contains_key(key_id)
    }

    /// A 256-bit key derived from the **active** master key for a non-encryption purpose
    /// (HMAC-SHA256 of `label`), e.g. keyed hashes of login names. It changes when the active
    /// key is rotated.
    pub fn derive_subkey(&self, label: &str) -> Result<[u8; KEY_LEN], CryptoError> {
        use hmac::{KeyInit as _, Mac as _};
        let key = self
            .keys
            .get(&self.active_id)
            .ok_or(CryptoError::MissingKey)?;
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key.raw)
            .map_err(|_| CryptoError::InvalidKey("bad key length".into()))?;
        mac.update(b"code-security-scan/subkey/");
        mac.update(label.as_bytes());
        Ok(mac.finalize().into_bytes().into())
    }

    /// HMAC-SHA256 of `data` under the subkey for `label` ([`Keyring::derive_subkey`]).
    pub fn keyed_hash(&self, label: &str, data: &[u8]) -> Result<[u8; 32], CryptoError> {
        use hmac::{KeyInit as _, Mac as _};
        let subkey = self.derive_subkey(label)?;
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&subkey)
            .map_err(|_| CryptoError::InvalidKey("bad key length".into()))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().into())
    }

    /// Encrypts with the active key. `aad` binds the ciphertext to its context (purpose + row
    /// id); the same `aad` must be passed to [`Keyring::open`].
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, CryptoError> {
        self.seal_with(&self.active_id, plaintext, aad)
    }

    /// Encrypts with the key `key_id` (active or retired). Used for the per-key check values;
    /// data is always sealed with [`Keyring::seal`].
    pub fn seal_with(
        &self,
        key_id: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Sealed, CryptoError> {
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| CryptoError::UnknownKeyId(key_id.to_owned()))?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|_| CryptoError::Rng)?;
        let nonce = XNonce::from(nonce_bytes);
        let ct = key
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(Sealed {
            key_id: key_id.to_owned(),
            ciphertext: out,
        })
    }

    /// Decrypts with whichever key sealed the value.
    pub fn open(&self, sealed: &Sealed, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let key = self
            .keys
            .get(&sealed.key_id)
            .ok_or_else(|| CryptoError::UnknownKeyId(sealed.key_id.clone()))?;
        if sealed.ciphertext.len() < NONCE_LEN + TAG_LEN {
            return Err(CryptoError::Decrypt);
        }
        let (nonce_bytes, ct) = sealed.ciphertext.split_at(NONCE_LEN);
        let nonce_arr: [u8; NONCE_LEN] =
            nonce_bytes.try_into().map_err(|_| CryptoError::Decrypt)?;
        let nonce = XNonce::from(nonce_arr);
        key.cipher
            .decrypt(&nonce, Payload { msg: ct, aad })
            .map_err(|_| CryptoError::Decrypt)
    }

    /// `true` when `sealed` was produced by a retired key and should be re-encrypted.
    pub fn needs_reencryption(&self, sealed: &Sealed) -> bool {
        sealed.key_id != self.active_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> String {
        Keyring::generate_key_base64().unwrap()
    }

    #[test]
    fn roundtrip_and_aad_binding() {
        let ring = Keyring::new("k1", &key(), &[]).unwrap();
        let sealed = ring.seal(b"ghp_secret", b"github_token:1").unwrap();
        assert_eq!(sealed.key_id, "k1");
        assert_eq!(sealed.ciphertext.len(), NONCE_LEN + 10 + TAG_LEN);
        assert_eq!(
            ring.open(&sealed, b"github_token:1").unwrap(),
            b"ghp_secret"
        );
        assert!(matches!(
            ring.open(&sealed, b"github_token:2"),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn tampering_is_detected() {
        let ring = Keyring::new("k1", &key(), &[]).unwrap();
        let mut sealed = ring.seal(b"x", b"a").unwrap();
        let last = sealed.ciphertext.len() - 1;
        sealed.ciphertext[last] ^= 1;
        assert!(ring.open(&sealed, b"a").is_err());
    }

    #[test]
    fn rotation_reads_retired_keys() {
        let old = key();
        let old_ring = Keyring::new("k1", &old, &[]).unwrap();
        let sealed = old_ring.seal(b"v", b"a").unwrap();
        let new_ring = Keyring::new("k2", &key(), &[("k1", &old)]).unwrap();
        assert!(new_ring.needs_reencryption(&sealed));
        assert_eq!(new_ring.open(&sealed, b"a").unwrap(), b"v");
        assert_eq!(new_ring.seal(b"v", b"a").unwrap().key_id, "k2");
    }

    #[test]
    fn subkeys_depend_on_key_and_label() {
        let k = key();
        let a = Keyring::new("k1", &k, &[]).unwrap();
        let same = Keyring::new("k9", &k, &[]).unwrap();
        let other = Keyring::new("k1", &key(), &[]).unwrap();
        assert_eq!(
            a.derive_subkey("x").unwrap(),
            same.derive_subkey("x").unwrap()
        );
        assert_ne!(a.derive_subkey("x").unwrap(), a.derive_subkey("y").unwrap());
        assert_ne!(
            a.derive_subkey("x").unwrap(),
            other.derive_subkey("x").unwrap()
        );
    }

    #[test]
    fn seal_with_a_retired_key() {
        let old = key();
        let ring = Keyring::new("k2", &key(), &[("k1", &old)]).unwrap();
        let sealed = ring.seal_with("k1", b"v", b"a").unwrap();
        assert_eq!(sealed.key_id, "k1");
        let old_ring = Keyring::new("k1", &old, &[]).unwrap();
        assert_eq!(old_ring.open(&sealed, b"a").unwrap(), b"v");
        assert!(ring.seal_with("nope", b"v", b"a").is_err());
        assert_eq!(ring.key_ids(), vec!["k1", "k2"]);
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(Keyring::new("k1", "c2hvcnQ=", &[]).is_err());
        assert!(Keyring::new("bad id", &key(), &[]).is_err());
    }
}
