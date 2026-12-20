//! Canonical JSON and SHA-256 helpers. Hashes must not depend on the order in which a model or a
//! serialiser wrote object keys, nor on whether `serde_json` was built with `preserve_order`, so
//! objects are written with their keys sorted explicitly.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Lower-case hex SHA-256 of `bytes` (64 characters).
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// A hasher over length-prefixed fields: `field("a|b")` and `field("a"), field("b")` differ, so
/// no separator inside a field can forge another field sequence.
pub(crate) struct FieldHasher(Sha256);

impl FieldHasher {
    pub(crate) fn new(domain: &str) -> Self {
        let mut h = Self(Sha256::new());
        h.field(domain);
        h
    }

    pub(crate) fn field(&mut self, value: &str) -> &mut Self {
        self.0.update((value.len() as u64).to_be_bytes());
        self.0.update(value.as_bytes());
        self
    }

    pub(crate) fn finish(self) -> String {
        hex::encode(self.0.finalize())
    }
}

/// Canonical serialisation: objects with keys sorted by their UTF-8 bytes, no whitespace,
/// strings and numbers as `serde_json` writes them.
pub fn to_canonical_string(value: &Value) -> String {
    let mut out = String::new();
    write(value, &mut out);
    out
}

fn write(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                write(&map[k.as_str()], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(v, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// SHA-256 of the canonical serialisation (64 hex characters).
pub fn json_hash(value: &Value) -> String {
    sha256_hex(to_canonical_string(value).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn key_order_does_not_matter() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":{"y":[1,2],"x":"s"}}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":{"x":"s","y":[1,2]},"b":1}"#).unwrap();
        assert_eq!(
            to_canonical_string(&a),
            r#"{"a":{"x":"s","y":[1,2]},"b":1}"#
        );
        assert_eq!(json_hash(&a), json_hash(&b));
        assert_ne!(json_hash(&json!([1, 2])), json_hash(&json!([2, 1])));
    }

    #[test]
    fn fields_are_length_prefixed() {
        let mut a = FieldHasher::new("d");
        a.field("a|b");
        let mut b = FieldHasher::new("d");
        b.field("a").field("b");
        assert_ne!(a.finish(), b.finish());
        assert_eq!(sha256_hex(b"").len(), 64);
    }
}
