//! Scan sandbox broker (`docs/design/stage2.md` § 7; ADR 0033).
//!
//! | module | responsibility |
//! |---|---|
//! | [`config`] | environment configuration of both binaries |
//! | [`client`] | the worker's [`client::SandboxClient`] interface and its HTTP implementation |
//! | [`validate`] | every request field that reaches a container, a registration or a path |
//! | [`images`] | the image allow-list (`deploy/scan/images.toml`) |
//! | [`templates`] | fixed container templates and their invariants |
//! | [`registry`] | private registry configuration of the install step, output masking |
//! | [`tarball`] | normalisation and limits of the uploaded source tar |
//! | [`docker`] | the minimal Docker Engine API client (through the socket proxy) |
//! | [`server`] | the `scan-broker` HTTP API, step runner and sweeper |
//! | [`egress`] | `css-egress`: CONNECT-only allow-list proxy and its control API |
//! | [`http`] | plain-HTTP client plumbing shared by the above |

pub mod client;
pub mod config;
pub mod docker;
pub mod egress;
pub mod http;
pub mod images;
pub mod registry;
pub mod server;
pub mod tarball;
pub mod templates;
pub mod validate;

/// Reads a secret token file (Docker secret), trimming the trailing newline.
pub fn read_token_file(path: &std::path::Path) -> anyhow::Result<String> {
    use anyhow::Context as _;
    let t = std::fs::read_to_string(path)
        .with_context(|| format!("reading token file {}", path.display()))?;
    let t = t.trim().to_string();
    if t.len() < 32 {
        anyhow::bail!(
            "token file {} must hold at least 32 characters",
            path.display()
        );
    }
    Ok(t)
}

/// Constant-time comparison of a presented bearer token with the expected one.
pub fn token_matches(presented: &str, expected: &str) -> bool {
    use sha2::Digest as _;
    use subtle::ConstantTimeEq as _;
    // Hash both so the comparison does not leak the length either.
    let a = sha2::Sha256::digest(presented.as_bytes());
    let b = sha2::Sha256::digest(expected.as_bytes());
    a.as_slice().ct_eq(b.as_slice()).into()
}

/// 32 random bytes as hex (ids, credentials, nonces).
pub fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    getrandom::fill(&mut b).expect("operating system RNG");
    hex::encode(b)
}
