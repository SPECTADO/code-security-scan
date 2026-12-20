//! Validation of every request field that ends up in a container, an egress registration or a
//! file path (`docs/design/stage2.md` § 7.2, § 7.5, § 7.8, § 13). The broker refuses a request
//! that fails any of these checks before it talks to Docker; templates additionally pass every
//! value through environment variables only, never through a shell command line.

use app_core::domain::{RegistryKind, TestFramework};

use crate::client::{RegistryAuth, Step};

/// Longest custom install/build command.
pub const MAX_COMMAND_LEN: usize = 4096;
/// Most egress hosts per step.
pub const MAX_EGRESS_HOSTS: usize = 64;
/// Most private registries per step (`project_registries` allows 10 per project).
pub const MAX_REGISTRIES: usize = 10;
/// Longest relative directory.
pub const MAX_RELATIVE_DIR_LEN: usize = 1024;
/// Longest registry token.
pub const MAX_TOKEN_LEN: usize = 4096;

/// A refused field: `field` names it, `reason` is a stable machine-readable word.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {reason}")]
pub struct Invalid {
    pub field: &'static str,
    pub reason: &'static str,
}

fn bad(field: &'static str, reason: &'static str) -> Invalid {
    Invalid { field, reason }
}

/// A DNS host name as used in egress allow-lists and CONNECT requests: lowercase ASCII letters,
/// digits and hyphens in dot-separated labels of 1-63 characters, at least two labels, at most
/// 253 characters, and a last label that starts with a letter. IP literals in any notation
/// (`127.0.0.1`, `[::1]`, `2130706433`, `0x7f.1`) therefore never pass: the resolver would
/// accept some of them as addresses.
pub fn is_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 {
            return false;
        }
        if !l
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        if l.starts_with('-') || l.ends_with('-') {
            return false;
        }
    }
    labels
        .last()
        .and_then(|l| l.bytes().next())
        .is_some_and(|b| b.is_ascii_lowercase())
}

/// An allow-list entry: a host name, or `*.` followed by a host name (every subdomain, not the
/// name itself).
pub fn is_host_pattern(pattern: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(rest) => is_hostname(rest),
        None => is_hostname(pattern),
    }
}

/// Normalises a host from a request (lowercase, one trailing dot removed).
pub fn normalise_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// Whether `host` (already normalised) matches an allow-list entry.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => {
            host.len() > suffix.len() + 1
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        }
        None => pattern == host,
    }
}

/// Validates an egress allow-list.
pub fn egress_hosts(hosts: &[String]) -> Result<(), Invalid> {
    if hosts.len() > MAX_EGRESS_HOSTS {
        return Err(bad("egress_hosts", "too_many"));
    }
    for h in hosts {
        if !is_host_pattern(h) {
            return Err(bad("egress_hosts", "invalid_host"));
        }
    }
    Ok(())
}

/// The host of a registry URL that passed [`registry`].
pub fn registry_host(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
}

/// A private registry (§ 7.8): `https` only, port 443, no credentials, query or fragment, a
/// valid host name; npm scope `@name`, Go module pattern without separators the Go environment
/// variables would split; a token of printable ASCII without spaces (it goes into a netrc file
/// and an environment variable).
pub fn registry(r: &RegistryAuth) -> Result<(), Invalid> {
    if r.url.len() > 2048 {
        return Err(bad("registries.url", "too_long"));
    }
    let u = url::Url::parse(&r.url).map_err(|_| bad("registries.url", "invalid"))?;
    if u.scheme() != "https" {
        return Err(bad("registries.url", "https_required"));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(bad("registries.url", "credentials_in_url"));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(bad("registries.url", "query_or_fragment"));
    }
    if u.port().is_some_and(|p| p != 443) {
        return Err(bad("registries.url", "port_not_allowed"));
    }
    let host = u.host_str().unwrap_or_default();
    if !is_hostname(host) {
        return Err(bad("registries.url", "invalid_host"));
    }
    if u.path().bytes().any(|b| {
        b.is_ascii_control() || b == b' ' || b == b'"' || b == b'\'' || b == b'\\' || b == b'$'
    }) {
        return Err(bad("registries.url", "invalid_path"));
    }
    match (r.kind, r.scope.as_deref()) {
        (RegistryKind::Npm, None) => {}
        (RegistryKind::Npm, Some(s)) => {
            let name = s
                .strip_prefix('@')
                .ok_or(bad("registries.scope", "invalid"))?;
            let ok = !name.is_empty()
                && name.len() <= 214
                && name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
                })
                && !name.starts_with('.')
                && !name.starts_with('_');
            if !ok {
                return Err(bad("registries.scope", "invalid"));
            }
        }
        (RegistryKind::GoProxy, None) => return Err(bad("registries.scope", "required")),
        (RegistryKind::GoProxy, Some(s)) => {
            let ok = !s.is_empty()
                && s.len() <= 512
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'-' | b'_' | b'~' | b'/' | b'*')
                });
            if !ok {
                return Err(bad("registries.scope", "invalid"));
            }
        }
    }
    if let Some(t) = &r.token {
        let t = &t.0;
        if t.is_empty() || t.len() > MAX_TOKEN_LEN {
            return Err(bad("registries.token", "invalid_length"));
        }
        if !t.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(bad("registries.token", "invalid_characters"));
        }
    }
    Ok(())
}

/// A custom install/build command (admin-entered, re-auth protected). It runs through `sh -c`
/// inside the sandbox, which is the documented purpose; the broker only bounds its size and
/// refuses NUL and other control characters except tab and newline.
pub fn command(c: &str) -> Result<(), Invalid> {
    if c.trim().is_empty() {
        return Err(bad("command", "empty"));
    }
    if c.len() > MAX_COMMAND_LEN {
        return Err(bad("command", "too_long"));
    }
    if c.bytes()
        .any(|b| b.is_ascii_control() && b != b'\n' && b != b'\t')
    {
        return Err(bad("command", "control_characters"));
    }
    Ok(())
}

/// A normalised relative directory inside `/work/build`: `.` for the root, otherwise
/// `/`-separated components that are neither empty, `.` nor `..`, without a leading `/`,
/// backslashes or control characters.
pub fn relative_dir(field: &'static str, dir: &str) -> Result<(), Invalid> {
    if dir == "." {
        return Ok(());
    }
    if dir.is_empty() || dir.len() > MAX_RELATIVE_DIR_LEN {
        return Err(bad(field, "invalid_length"));
    }
    if dir.starts_with('/') {
        return Err(bad(field, "absolute"));
    }
    if dir.bytes().any(|b| b.is_ascii_control() || b == b'\\') {
        return Err(bad(field, "invalid_characters"));
    }
    for c in dir.split('/') {
        if c.is_empty() || c == "." {
            return Err(bad(field, "not_normalised"));
        }
        if c == ".." {
            return Err(bad(field, "parent_reference"));
        }
    }
    Ok(())
}

/// Which runner a proof file name belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofKind {
    Go,
    Node,
}

/// `^css_proof_[a-z0-9]{8}(_test\.go|\.test\.(ts|mts|js|mjs))$` (§ 7.2).
pub fn proof_file_name(name: &str) -> Result<ProofKind, Invalid> {
    let err = bad("file_name", "invalid");
    let rest = name.strip_prefix("css_proof_").ok_or(err.clone())?;
    if rest.len() < 8 {
        return Err(err);
    }
    let (id, suffix) = rest.split_at(8);
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(err);
    }
    match suffix {
        "_test.go" => Ok(ProofKind::Go),
        ".test.ts" | ".test.mts" | ".test.js" | ".test.mjs" => Ok(ProofKind::Node),
        _ => Err(err),
    }
}

/// Validates every parameter of a step.
pub fn step(s: &Step) -> Result<(), Invalid> {
    fn registries(rs: &[RegistryAuth]) -> Result<(), Invalid> {
        if rs.len() > MAX_REGISTRIES {
            return Err(bad("registries", "too_many"));
        }
        rs.iter().try_for_each(registry)
    }
    match s {
        Step::PrepareNode {
            egress_hosts: h,
            registries: r,
            ..
        }
        | Step::PrepareGo {
            egress_hosts: h,
            registries: r,
        } => {
            egress_hosts(h)?;
            registries(r)
        }
        Step::PrepareCustom {
            command: c,
            egress_hosts: h,
            registries: r,
        } => {
            command(c)?;
            egress_hosts(h)?;
            registries(r)
        }
        Step::BuildNode {
            egress_hosts: h, ..
        }
        | Step::BuildGo { egress_hosts: h } => egress_hosts(h),
        Step::BuildCustom {
            command: c,
            egress_hosts: h,
        } => {
            command(c)?;
            egress_hosts(h)
        }
        Step::TestRunNode {
            relative_dir: d,
            file_name,
            framework,
        } => {
            relative_dir("relative_dir", d)?;
            if proof_file_name(file_name)? != ProofKind::Node {
                return Err(bad("file_name", "invalid"));
            }
            if *framework == TestFramework::GoTest {
                return Err(bad("framework", "not_a_node_framework"));
            }
            Ok(())
        }
        Step::TestRunGo { package_dir } => relative_dir("package_dir", package_dir),
        Step::Index
        | Step::Semgrep
        | Step::Gitleaks
        | Step::Trivy
        | Step::Gosec
        | Step::OsvScanner
        | Step::TrivyDbUpdate
        | Step::OsvDbUpdate => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::SecretToken;

    #[test]
    fn host_names_refuse_ip_literals_in_every_notation() {
        for ok in [
            "registry.npmjs.org",
            "proxy.golang.org",
            "a-b.c0.example",
            "x.io",
        ] {
            assert!(is_hostname(ok), "{ok}");
        }
        for no in [
            "",
            "localhost",
            "127.0.0.1",
            "10.0.0.1",
            "[::1]",
            "::1",
            "2130706433",
            "0x7f.1",
            "0x7f000001",
            "1.1",
            "example.123",
            "Registry.npmjs.org",
            "-a.example.com",
            "a-.example.com",
            "a..example.com",
            ".example.com",
            "example.com.",
            "exa mple.com",
            "exa_mple.com",
            "example.com:443",
            "user@example.com",
            "ex\u{0}ample.com",
            "bücher.example",
        ] {
            assert!(!is_hostname(no), "{no:?}");
        }
        assert!(
            is_hostname("xn--bcher-kva.example"),
            "punycode is a plain host name"
        );
        assert!(!is_hostname(&format!("{}.com", "a".repeat(64))));
        assert!(!is_hostname(&format!("{}com", "a.".repeat(130))));
    }

    #[test]
    fn patterns_match_exact_hosts_and_subdomains_only() {
        assert!(is_host_pattern("*.npmjs.org"));
        assert!(!is_host_pattern("*"));
        assert!(!is_host_pattern("*.org") && !is_host_pattern("**.org.example"));
        assert!(!is_host_pattern("a.*.example.com"));
        assert!(host_matches("registry.npmjs.org", "registry.npmjs.org"));
        assert!(!host_matches(
            "registry.npmjs.org",
            "evil-registry.npmjs.org"
        ));
        assert!(!host_matches(
            "registry.npmjs.org",
            "registry.npmjs.org.evil.com"
        ));
        assert!(host_matches("*.npmjs.org", "registry.npmjs.org"));
        assert!(host_matches("*.npmjs.org", "a.b.npmjs.org"));
        assert!(!host_matches("*.npmjs.org", "npmjs.org"));
        assert!(!host_matches("*.npmjs.org", "evilnpmjs.org"));
        assert!(!host_matches("*.npmjs.org", ".npmjs.org"));
        assert_eq!(normalise_host("Registry.NPMJS.org."), "registry.npmjs.org");
    }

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
    fn registries_are_validated() {
        let npm = RegistryKind::Npm;
        let go = RegistryKind::GoProxy;
        assert!(
            registry(&reg(
                npm,
                "https://npm.pkg.example.com/acme/",
                Some("@acme"),
                Some("tok_123")
            ))
            .is_ok()
        );
        assert!(registry(&reg(npm, "https://npm.example.com", None, None)).is_ok());
        assert!(
            registry(&reg(
                go,
                "https://goproxy.example.com",
                Some("git.acme.example/*"),
                Some("t")
            ))
            .is_ok()
        );
        for (r, field, reason) in [
            (
                reg(npm, "http://npm.example.com", None, None),
                "registries.url",
                "https_required",
            ),
            (
                reg(npm, "https://u:p@npm.example.com", None, None),
                "registries.url",
                "credentials_in_url",
            ),
            (
                reg(npm, "https://npm.example.com/?a=1", None, None),
                "registries.url",
                "query_or_fragment",
            ),
            (
                reg(npm, "https://npm.example.com:8443", None, None),
                "registries.url",
                "port_not_allowed",
            ),
            (
                reg(npm, "https://10.0.0.1/", None, None),
                "registries.url",
                "invalid_host",
            ),
            (
                reg(npm, "https://[::1]/", None, None),
                "registries.url",
                "invalid_host",
            ),
            (
                reg(npm, "https://npm.example.com/$x", None, None),
                "registries.url",
                "invalid_path",
            ),
            (
                reg(npm, "https://npm.example.com", Some("acme"), None),
                "registries.scope",
                "invalid",
            ),
            (
                reg(npm, "https://npm.example.com", Some("@Acme"), None),
                "registries.scope",
                "invalid",
            ),
            (
                reg(go, "https://g.example.com", None, None),
                "registries.scope",
                "required",
            ),
            (
                reg(go, "https://g.example.com", Some("a,b"), None),
                "registries.scope",
                "invalid",
            ),
            (
                reg(go, "https://g.example.com", Some("a b"), None),
                "registries.scope",
                "invalid",
            ),
            (
                reg(npm, "https://npm.example.com", None, Some("")),
                "registries.token",
                "invalid_length",
            ),
            (
                reg(npm, "https://npm.example.com", None, Some("a b")),
                "registries.token",
                "invalid_characters",
            ),
            (
                reg(npm, "https://npm.example.com", None, Some("a\nb")),
                "registries.token",
                "invalid_characters",
            ),
        ] {
            assert_eq!(registry(&r), Err(Invalid { field, reason }), "{:?}", r.url);
        }
    }

    #[test]
    fn relative_dirs_and_proof_names() {
        for ok in [".", "src", "src/routes", "pkg/a-b_c.d", "a/.hidden"] {
            assert!(relative_dir("d", ok).is_ok(), "{ok}");
        }
        for (no, reason) in [
            ("", "invalid_length"),
            ("/etc", "absolute"),
            ("..", "parent_reference"),
            ("src/../..", "parent_reference"),
            ("src/..", "parent_reference"),
            ("./src", "not_normalised"),
            ("src//a", "not_normalised"),
            ("src/", "not_normalised"),
            ("src\\..", "invalid_characters"),
            ("src\n", "invalid_characters"),
        ] {
            assert_eq!(
                relative_dir("d", no),
                Err(Invalid { field: "d", reason }),
                "{no:?}"
            );
        }
        assert_eq!(
            proof_file_name("css_proof_0a1b2c3d_test.go"),
            Ok(ProofKind::Go)
        );
        for ok in ["ts", "mts", "js", "mjs"] {
            assert_eq!(
                proof_file_name(&format!("css_proof_0a1b2c3d.test.{ok}")),
                Ok(ProofKind::Node)
            );
        }
        for no in [
            "css_proof_0a1b2c3d.test.tsx",
            "css_proof_0A1B2C3D.test.ts",
            "css_proof_0a1b2c3.test.ts",
            "css_proof_0a1b2c3de.test.ts",
            "../css_proof_0a1b2c3d.test.ts",
            "css_proof_0a1b2c3d.test.ts/x",
            "css_proof_0a1b2c3d_test.go ",
            "x_proof_0a1b2c3d_test.go",
            "css_proof_é0a1b2c3_test.go",
        ] {
            assert!(proof_file_name(no).is_err(), "{no:?}");
        }
    }

    #[test]
    fn steps_check_their_typed_parameters() {
        assert!(
            step(&Step::TestRunNode {
                relative_dir: "src".into(),
                file_name: "css_proof_0a1b2c3d_test.go".into(),
                framework: TestFramework::Vitest,
            })
            .is_err()
        );
        assert!(
            step(&Step::TestRunNode {
                relative_dir: "src".into(),
                file_name: "css_proof_0a1b2c3d.test.ts".into(),
                framework: TestFramework::GoTest,
            })
            .is_err()
        );
        assert!(
            step(&Step::TestRunGo {
                package_dir: "../x".into()
            })
            .is_err()
        );
        assert!(
            step(&Step::BuildCustom {
                command: "make\0".into(),
                egress_hosts: vec![]
            })
            .is_err()
        );
        assert!(
            step(&Step::BuildCustom {
                command: "x".repeat(MAX_COMMAND_LEN + 1),
                egress_hosts: vec![]
            })
            .is_err()
        );
        assert!(
            step(&Step::BuildGo {
                egress_hosts: vec!["10.0.0.1".into()]
            })
            .is_err()
        );
        assert!(
            step(&Step::BuildGo {
                egress_hosts: vec!["a.example".into(); MAX_EGRESS_HOSTS + 1]
            })
            .is_err()
        );
        assert!(
            step(&Step::PrepareGo {
                egress_hosts: vec![],
                registries: vec![
                    reg(RegistryKind::Npm, "https://a.example", None, None);
                    MAX_REGISTRIES + 1
                ],
            })
            .is_err()
        );
        assert!(
            step(&Step::BuildCustom {
                command: "make build\n\tmake test".into(),
                egress_hosts: vec![]
            })
            .is_ok()
        );
    }
}
