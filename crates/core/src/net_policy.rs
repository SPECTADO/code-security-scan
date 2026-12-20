//! Outbound network policy for admin-entered endpoints (`docs/design/stage2.md` § 4.8; the open
//! part of ADR 0021 for outbound LLM traffic, reusable for the stage URL in stage 4).
//!
//! Two checks:
//! - [`validate_base_url`] at input (API): scheme, credentials, fragment, control characters,
//!   length; returns the canonical serialisation that is stored.
//! - [`check_address`] at connection time (worker's resolver and `css-egress`): every resolved
//!   address is classified; anything but a public unicast address is refused unless the
//!   connector allows private networks, and the deployment's own service addresses are always
//!   refused. The caller connects to the checked address (no second lookup, no DNS rebinding).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

/// Longest accepted base URL.
pub const MAX_URL_LEN: usize = 2048;

/// Class of an IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    Public,
    Loopback,
    /// RFC 1918 and IPv6 unique-local (`fc00::/7`).
    Private,
    /// `100.64.0.0/10`.
    SharedCgnat,
    /// `169.254.0.0/16`, `fe80::/10`.
    LinkLocal,
    /// Cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`).
    Metadata,
    Multicast,
    Unspecified,
    /// Broadcast, documentation, benchmarking, reserved and other non-routable ranges.
    Reserved,
}

/// Classifies `ip` (IPv4-mapped and NAT64-free IPv6 addresses are classified as their IPv4).
pub fn classify(ip: IpAddr) -> AddressClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify_v4(v4);
            }
            classify_v6(v6)
        }
    }
}

fn classify_v4(ip: Ipv4Addr) -> AddressClass {
    let o = ip.octets();
    if ip == Ipv4Addr::new(169, 254, 169, 254) || ip == Ipv4Addr::new(169, 254, 170, 2) {
        AddressClass::Metadata
    } else if ip.is_unspecified() || o[0] == 0 {
        AddressClass::Unspecified
    } else if ip.is_loopback() {
        AddressClass::Loopback
    } else if ip.is_private() {
        AddressClass::Private
    } else if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        AddressClass::SharedCgnat
    } else if ip.is_link_local() {
        AddressClass::LinkLocal
    } else if ip.is_multicast() {
        AddressClass::Multicast
    } else if ip.is_broadcast()
        || ip.is_documentation()
        || o[0] >= 240
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
    {
        AddressClass::Reserved
    } else {
        AddressClass::Public
    }
}

fn classify_v6(ip: Ipv6Addr) -> AddressClass {
    let s = ip.segments();
    if ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
        AddressClass::Metadata
    } else if ip.is_unspecified() {
        AddressClass::Unspecified
    } else if ip.is_loopback() {
        AddressClass::Loopback
    } else if (s[0] & 0xfe00) == 0xfc00 {
        AddressClass::Private
    } else if (s[0] & 0xffc0) == 0xfe80 {
        AddressClass::LinkLocal
    } else if ip.is_multicast() {
        AddressClass::Multicast
    } else if (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x0064 && s[1] == 0xff9b)
        || s[0] == 0x0100
        || (s[0] & 0xe000) != 0x2000
    {
        // documentation, NAT64 (would reach IPv4 behind a translator), discard, non-global-unicast
        AddressClass::Reserved
    } else {
        AddressClass::Public
    }
}

/// Why an address was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddressRefused {
    #[error("address class {0:?} is not allowed")]
    Class(AddressClass),
    #[error("the address belongs to this deployment's own services")]
    OwnService,
}

/// Decides whether an outbound connection to `ip` is allowed.
///
/// `allow_private` (the connector's `allow_private_network`) admits loopback, private, CGNAT and
/// link-local addresses; metadata, multicast, unspecified and reserved addresses are never
/// allowed. `own_services` (postgres, scan-broker, css-egress, api, resolved by the worker) are
/// always refused.
pub fn check_address(
    ip: IpAddr,
    allow_private: bool,
    own_services: &[IpAddr],
) -> Result<(), AddressRefused> {
    let canonical = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    if own_services.contains(&canonical) || own_services.contains(&ip) {
        return Err(AddressRefused::OwnService);
    }
    match classify(ip) {
        AddressClass::Public => Ok(()),
        c @ (AddressClass::Loopback
        | AddressClass::Private
        | AddressClass::SharedCgnat
        | AddressClass::LinkLocal)
            if allow_private =>
        {
            let _ = c;
            Ok(())
        }
        c => Err(AddressRefused::Class(c)),
    }
}

/// Why a base URL was refused (the reason is the `FieldError.reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UrlRefused {
    #[error("too_long")]
    TooLong,
    #[error("control_characters")]
    ControlCharacters,
    #[error("invalid_url")]
    Invalid,
    #[error("scheme_not_allowed")]
    Scheme,
    #[error("http_needs_private_network")]
    HttpNeedsPrivateNetwork,
    #[error("credentials_not_allowed")]
    Credentials,
    #[error("fragment_not_allowed")]
    Fragment,
    #[error("query_not_allowed")]
    Query,
    #[error("host_required")]
    Host,
}

/// Validates an admin-entered connector base URL and returns its canonical serialisation
/// (without a trailing slash, so adapters append `/chat/completions` etc.).
pub fn validate_base_url(input: &str, allow_private_network: bool) -> Result<String, UrlRefused> {
    if input.len() > MAX_URL_LEN {
        return Err(UrlRefused::TooLong);
    }
    if input
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(UrlRefused::ControlCharacters);
    }
    let url = Url::parse(input).map_err(|_| UrlRefused::Invalid)?;
    match url.scheme() {
        "https" => {}
        "http" if allow_private_network => {}
        "http" => return Err(UrlRefused::HttpNeedsPrivateNetwork),
        _ => return Err(UrlRefused::Scheme),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlRefused::Credentials);
    }
    if url.fragment().is_some() {
        return Err(UrlRefused::Fragment);
    }
    if url.query().is_some() {
        return Err(UrlRefused::Query);
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(UrlRefused::Host);
    }
    let mut s = url.to_string();
    while s.ends_with('/') {
        s.pop();
    }
    if s.len() > MAX_URL_LEN {
        return Err(UrlRefused::TooLong);
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classification() {
        let cases = [
            ("8.8.8.8", AddressClass::Public),
            ("2606:4700::1111", AddressClass::Public),
            ("127.0.0.1", AddressClass::Loopback),
            ("::1", AddressClass::Loopback),
            ("10.1.2.3", AddressClass::Private),
            ("172.16.0.1", AddressClass::Private),
            ("192.168.1.1", AddressClass::Private),
            ("fd12::1", AddressClass::Private),
            ("100.64.0.1", AddressClass::SharedCgnat),
            ("169.254.1.1", AddressClass::LinkLocal),
            ("fe80::1", AddressClass::LinkLocal),
            ("169.254.169.254", AddressClass::Metadata),
            ("fd00:ec2::254", AddressClass::Metadata),
            ("224.0.0.1", AddressClass::Multicast),
            ("0.0.0.0", AddressClass::Unspecified),
            ("::", AddressClass::Unspecified),
            ("255.255.255.255", AddressClass::Reserved),
            ("192.0.2.1", AddressClass::Reserved),
            ("64:ff9b::a00:1", AddressClass::Reserved),
            ("::ffff:10.0.0.1", AddressClass::Private),
            ("::ffff:169.254.169.254", AddressClass::Metadata),
        ];
        for (a, want) in cases {
            assert_eq!(classify(ip(a)), want, "{a}");
        }
    }

    #[test]
    fn private_opt_in_never_admits_metadata_or_own_services() {
        assert!(check_address(ip("10.0.0.5"), false, &[]).is_err());
        assert!(check_address(ip("10.0.0.5"), true, &[]).is_ok());
        assert_eq!(
            check_address(ip("169.254.169.254"), true, &[]),
            Err(AddressRefused::Class(AddressClass::Metadata))
        );
        let own = [ip("172.20.0.4")];
        assert_eq!(
            check_address(ip("172.20.0.4"), true, &own),
            Err(AddressRefused::OwnService)
        );
        assert_eq!(
            check_address(ip("::ffff:172.20.0.4"), true, &own),
            Err(AddressRefused::OwnService)
        );
        assert!(check_address(ip("1.1.1.1"), false, &own).is_ok());
    }

    #[test]
    fn base_url_rules() {
        assert_eq!(
            validate_base_url("https://api.example.com/v1/", false).unwrap(),
            "https://api.example.com/v1"
        );
        assert_eq!(
            validate_base_url("HTTPS://API.example.com", false).unwrap(),
            "https://api.example.com"
        );
        assert_eq!(
            validate_base_url("http://ollama:11434", false),
            Err(UrlRefused::HttpNeedsPrivateNetwork)
        );
        assert!(validate_base_url("http://ollama:11434", true).is_ok());
        assert_eq!(
            validate_base_url("https://u:p@x.example", false),
            Err(UrlRefused::Credentials)
        );
        assert_eq!(
            validate_base_url("https://x.example/#f", false),
            Err(UrlRefused::Fragment)
        );
        assert_eq!(
            validate_base_url("https://x.example/?a=1", false),
            Err(UrlRefused::Query)
        );
        assert_eq!(
            validate_base_url("ftp://x.example", false),
            Err(UrlRefused::Scheme)
        );
        assert_eq!(
            validate_base_url("https://x.example/\n", false),
            Err(UrlRefused::ControlCharacters)
        );
        assert_eq!(
            validate_base_url(&format!("https://x.example/{}", "a".repeat(2100)), false),
            Err(UrlRefused::TooLong)
        );
        assert_eq!(
            validate_base_url("not a url", false),
            Err(UrlRefused::ControlCharacters)
        );
        assert_eq!(validate_base_url("nope", false), Err(UrlRefused::Invalid));
    }
}
