//! Private registry handling of the install step (ADR 0038 D9, `docs/design/stage2.md` § 7.8)
//! and output masking.
//!
//! The token reaches exactly one container, the install step, as `CSS_REGISTRY_TOKEN_<n>`. The
//! package-manager configuration is written by the step's fixed start script into its `/tmp`
//! tmpfs, never onto the scan volume:
//! - npm, pnpm, yarn 1: `/tmp/home/.npmrc` with `//<host>/<path>/:_authToken=${CSS_REGISTRY_TOKEN_<n>}`
//!   (npm expands the variable itself; the file never contains the token) and
//!   `[@scope:]registry=<url>`;
//! - yarn 2+: `/tmp/home/.yarnrc.yml` with `npmRegistryServer` / `npmScopes` and
//!   `npmAuthToken: "${CSS_REGISTRY_TOKEN_<n>}"` (yarn expands it too);
//! - Go: `GOPROXY=<url>,...,https://proxy.golang.org`, `GONOSUMDB=<patterns>` and a `NETRC` file
//!   in the tmpfs that the start script assembles from `CSS_REGISTRY_TOKEN_GO_<n>` (netrc has no
//!   variable expansion), login `token`. Go tokens have their own variable names, so a custom
//!   install step with npm and Go registries never mixes them up.
//!
//! The broker masks every token of a sandbox, raw and in the base64 forms a `Basic`
//! `Authorization` value would carry, in all step output it returns ([`Masker`]).

use app_core::domain::RegistryKind;
use base64::Engine as _;

use crate::client::RegistryAuth;
use crate::validate;

/// Replacement for a masked token.
pub const REDACTED: &str = "«redacted»";
/// Username of the Go netrc entries (and the Basic form that is masked).
pub const NETRC_LOGIN: &str = "token";

/// Environment and file contents of an install step with private registries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryEnv {
    /// `NAME=value` pairs for the container (tokens included).
    pub env: Vec<String>,
    /// Hosts to add to the install step's egress registration.
    pub hosts: Vec<String>,
}

fn token_var(n: usize) -> String {
    format!("CSS_REGISTRY_TOKEN_{n}")
}

/// Go tokens have their own names: a custom install step carries npm and Go registries at once,
/// and shared names would let the npm configuration expand to a Go token (sent to the npm host).
fn go_token_var(n: usize) -> String {
    format!("CSS_REGISTRY_TOKEN_GO_{n}")
}

/// `https://host/path` -> `//host/path/` (npm's auth key prefix).
fn npm_auth_prefix(url: &str) -> String {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let mut s = format!("//{rest}");
    if !s.ends_with('/') {
        s.push('/');
    }
    s
}

fn with_slash(url: &str) -> String {
    if url.ends_with('/') {
        url.to_owned()
    } else {
        format!("{url}/")
    }
}

/// Builds the environment of a Node install step. `registries` passed [`validate::registry`].
pub fn node_env(registries: &[RegistryAuth]) -> RegistryEnv {
    let mut out = RegistryEnv::default();
    let mut npmrc = String::new();
    let mut yarn_default = String::new();
    let mut yarn_scopes = String::new();
    let mut n = 0usize;
    for r in registries.iter().filter(|r| r.kind == RegistryKind::Npm) {
        let url = with_slash(&r.url);
        if let Some(h) = validate::registry_host(&r.url) {
            out.hosts.push(h);
        }
        let token_ref = r.token.as_ref().map(|t| {
            let var = token_var(n);
            out.env.push(format!("{var}={}", t.0));
            n += 1;
            format!("${{{var}}}")
        });
        match &r.scope {
            Some(scope) => {
                npmrc.push_str(&format!("{scope}:registry={url}\n"));
                yarn_scopes.push_str(&format!(
                    "  {}:\n    npmRegistryServer: \"{url}\"\n",
                    scope.trim_start_matches('@')
                ));
                if let Some(t) = &token_ref {
                    yarn_scopes.push_str(&format!("    npmAuthToken: \"{t}\"\n"));
                }
            }
            None => {
                npmrc.push_str(&format!("registry={url}\n"));
                yarn_default.push_str(&format!("npmRegistryServer: \"{url}\"\n"));
                if let Some(t) = &token_ref {
                    yarn_default.push_str(&format!("npmAuthToken: \"{t}\"\n"));
                }
            }
        }
        if let Some(t) = &token_ref {
            npmrc.push_str(&format!("{}:_authToken={t}\n", npm_auth_prefix(&url)));
        }
    }
    if !npmrc.is_empty() {
        out.env.push(format!("CSS_NPMRC={npmrc}"));
        let mut yarnrc = yarn_default;
        if !yarn_scopes.is_empty() {
            yarnrc.push_str("npmScopes:\n");
            yarnrc.push_str(&yarn_scopes);
        }
        out.env.push(format!("CSS_YARNRC={yarnrc}"));
    }
    out
}

/// Builds the environment of a Go install step.
pub fn go_env(registries: &[RegistryAuth]) -> RegistryEnv {
    let mut out = RegistryEnv::default();
    let mut proxies = Vec::new();
    let mut nosumdb = Vec::new();
    let mut netrc_hosts = Vec::new();
    for r in registries
        .iter()
        .filter(|r| r.kind == RegistryKind::GoProxy)
    {
        let Some(host) = validate::registry_host(&r.url) else {
            continue;
        };
        out.hosts.push(host.clone());
        proxies.push(r.url.trim_end_matches('/').to_owned());
        if let Some(s) = &r.scope {
            nosumdb.push(s.clone());
        }
        if let Some(t) = &r.token {
            let n = netrc_hosts.len();
            out.env.push(format!("{}={}", go_token_var(n), t.0));
            netrc_hosts.push(host);
        }
    }
    if !proxies.is_empty() {
        proxies.push("https://proxy.golang.org".into());
        out.env.push(format!("CSS_GOPROXY={}", proxies.join(",")));
        out.env.push(format!("CSS_GONOSUMDB={}", nosumdb.join(",")));
    }
    if !netrc_hosts.is_empty() {
        out.env
            .push(format!("CSS_NETRC_HOSTS={}", netrc_hosts.join(" ")));
    }
    out
}

/// The strings to mask for one token: the token, its base64 form, and the base64 form of the
/// `Basic` credential `token:<token>` the Go netrc produces.
pub fn mask_patterns(token: &str) -> Vec<Vec<u8>> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut p = vec![
        token.as_bytes().to_vec(),
        b64.encode(token).trim_end_matches('=').as_bytes().to_vec(),
        b64.encode(format!("{NETRC_LOGIN}:{token}"))
            .trim_end_matches('=')
            .as_bytes()
            .to_vec(),
    ];
    p.retain(|x| x.len() >= 4);
    p.sort();
    p.dedup();
    p
}

/// Streaming replacement of secrets in step output. Matches are found across chunk boundaries:
/// the masker keeps the last `longest - 1` bytes until the next chunk or [`Masker::finish`].
#[derive(Debug, Clone, Default)]
pub struct Masker {
    patterns: Vec<Vec<u8>>,
    carry: Vec<u8>,
}

impl Masker {
    pub fn new(tokens: &[String]) -> Self {
        let mut patterns: Vec<Vec<u8>> = tokens.iter().flat_map(|t| mask_patterns(t)).collect();
        // Longest first, so a pattern that contains another one is replaced as a whole.
        patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
        patterns.dedup();
        Self {
            patterns,
            carry: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    fn keep(&self) -> usize {
        self.patterns.first().map_or(0, |p| p.len() - 1)
    }

    fn replace_all(&self, data: &[u8], upto: usize) -> (Vec<u8>, usize) {
        // Replaces matches that start before `upto`; returns the output and the index of the
        // first byte not consumed.
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0;
        'outer: while i < upto {
            for p in &self.patterns {
                if data[i..].starts_with(p) {
                    out.extend_from_slice(REDACTED.as_bytes());
                    i += p.len();
                    continue 'outer;
                }
            }
            out.push(data[i]);
            i += 1;
        }
        (out, i)
    }

    /// Masks a chunk; may hold back up to `longest - 1` bytes.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.patterns.is_empty() {
            return chunk.to_vec();
        }
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(chunk);
        let upto = data.len().saturating_sub(self.keep());
        let (out, consumed) = self.replace_all(&data, upto);
        self.carry = data[consumed.min(data.len())..].to_vec();
        out
    }

    /// Flushes what was held back.
    pub fn finish(&mut self) -> Vec<u8> {
        let data = std::mem::take(&mut self.carry);
        let (out, _) = self.replace_all(&data, data.len());
        out
    }

    /// Masks a complete text.
    pub fn mask_all(&self, data: &[u8]) -> Vec<u8> {
        let mut m = Masker {
            patterns: self.patterns.clone(),
            carry: Vec::new(),
        };
        let mut out = m.push(data);
        out.extend(m.finish());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::SecretToken;

    fn reg(
        kind: RegistryKind,
        url: &str,
        scope: Option<&str>,
        token: Option<&str>,
    ) -> RegistryAuth {
        RegistryAuth {
            kind,
            url: url.into(),
            scope: scope.map(Into::into),
            token: token.map(|t| SecretToken(t.into())),
        }
    }

    #[test]
    fn node_configuration_references_the_variable_never_the_token() {
        let e = node_env(&[
            reg(
                RegistryKind::Npm,
                "https://npm.pkg.example.com/acme",
                Some("@acme"),
                Some("npm_SECRET1"),
            ),
            reg(RegistryKind::Npm, "https://mirror.example.com/", None, None),
            reg(
                RegistryKind::GoProxy,
                "https://go.example.com",
                Some("x/*"),
                Some("ignored"),
            ),
        ]);
        assert_eq!(e.hosts, ["npm.pkg.example.com", "mirror.example.com"]);
        let npmrc = e
            .env
            .iter()
            .find_map(|v| v.strip_prefix("CSS_NPMRC="))
            .unwrap();
        assert_eq!(
            npmrc,
            "@acme:registry=https://npm.pkg.example.com/acme/\n\
             //npm.pkg.example.com/acme/:_authToken=${CSS_REGISTRY_TOKEN_0}\n\
             registry=https://mirror.example.com/\n"
        );
        let yarnrc = e
            .env
            .iter()
            .find_map(|v| v.strip_prefix("CSS_YARNRC="))
            .unwrap();
        assert_eq!(
            yarnrc,
            "npmRegistryServer: \"https://mirror.example.com/\"\nnpmScopes:\n  acme:\n    \
             npmRegistryServer: \"https://npm.pkg.example.com/acme/\"\n    \
             npmAuthToken: \"${CSS_REGISTRY_TOKEN_0}\"\n"
        );
        assert!(!npmrc.contains("SECRET") && !yarnrc.contains("SECRET"));
        assert!(
            e.env
                .contains(&"CSS_REGISTRY_TOKEN_0=npm_SECRET1".to_string())
        );
        assert_eq!(e.env.iter().filter(|v| v.contains("SECRET")).count(), 1);
        assert_eq!(node_env(&[]), RegistryEnv::default());
    }

    #[test]
    fn go_configuration_lists_proxies_patterns_and_netrc_hosts() {
        let e = go_env(&[
            reg(
                RegistryKind::GoProxy,
                "https://go.acme.example/",
                Some("git.acme.example/*"),
                Some("goSECRET"),
            ),
            reg(
                RegistryKind::GoProxy,
                "https://open.example.com",
                Some("open.example/*"),
                None,
            ),
        ]);
        assert_eq!(e.hosts, ["go.acme.example", "open.example.com"]);
        assert!(e.env.contains(&"CSS_GOPROXY=https://go.acme.example,https://open.example.com,https://proxy.golang.org".to_string()));
        assert!(
            e.env
                .contains(&"CSS_GONOSUMDB=git.acme.example/*,open.example/*".to_string())
        );
        assert!(
            e.env
                .contains(&"CSS_NETRC_HOSTS=go.acme.example".to_string())
        );
        assert!(
            e.env
                .contains(&"CSS_REGISTRY_TOKEN_GO_0=goSECRET".to_string())
        );
    }

    #[test]
    fn masking_covers_raw_base64_and_basic_forms_across_chunks() {
        let token = "s3cr3t-T0KEN-value";
        let b64 = base64::engine::general_purpose::STANDARD;
        let basic = b64.encode(format!("token:{token}"));
        let text = format!("a {token} b {} c Basic {basic} d", b64.encode(token));
        let m = Masker::new(&[token.to_string()]);
        let all = String::from_utf8(m.mask_all(text.as_bytes())).unwrap();
        assert!(!all.contains(token) && !all.contains(&basic), "{all}");
        assert_eq!(all.matches(REDACTED).count(), 3, "{all}");
        // Byte by byte: the result is identical.
        let mut s = Masker::new(&[token.to_string()]);
        let mut out = Vec::new();
        for b in text.as_bytes() {
            out.extend(s.push(std::slice::from_ref(b)));
        }
        out.extend(s.finish());
        assert_eq!(String::from_utf8(out).unwrap(), all);
        // Without tokens nothing is held back.
        let mut none = Masker::new(&[]);
        assert!(none.is_empty());
        assert_eq!(none.push(b"abc"), b"abc");
        assert!(none.finish().is_empty());
    }
}
