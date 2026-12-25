//! Plain proxy endpoints (OS-agnostic parsing/validation).
//!
//! These are NOT VPN tunnels: a proxy forwards app traffic at the
//! session layer without a virtual interface or encryption of its own
//! (except HTTPS CONNECT, which is TLS to the proxy). They live under
//! one umbrella in the protocol list ("Proxy") with a sub-dropdown for
//! the kind: SOCKS4 / SOCKS5 / HTTP / HTTPS.
//!
//! This module only parses and validates — the platform layer owns the
//! data plane (system proxy settings / per-app routing).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// The four proxy kinds under the "Proxy" umbrella.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyKind {
    Socks4,
    #[default]
    Socks5,
    Http,
    Https,
}

impl ProxyKind {
    pub const ALL: [ProxyKind; 4] = [
        ProxyKind::Socks4,
        ProxyKind::Socks5,
        ProxyKind::Http,
        ProxyKind::Https,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Socks4 => "SOCKS4",
            Self::Socks5 => "SOCKS5",
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
        }
    }

    pub fn as_pref(self) -> &'static str {
        match self {
            Self::Socks4 => "socks4",
            Self::Socks5 => "socks5",
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub fn from_pref(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "socks4" | "socks4a" => Self::Socks4,
            "http" => Self::Http,
            "https" => Self::Https,
            _ => Self::Socks5,
        }
    }

    /// Default port when the user omits `:port`.
    pub fn default_port(self) -> u16 {
        match self {
            Self::Socks4 | Self::Socks5 => 1080,
            Self::Http | Self::Https => 8080,
        }
    }

    /// URL scheme used for env vars / system settings.
    pub fn url_scheme(self) -> &'static str {
        match self {
            Self::Socks4 => "socks4h",
            Self::Socks5 => "socks5h",
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// One parsed proxy endpoint.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyEndpoint {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Optional human label.
    pub name: Option<String>,
}

impl ProxyEndpoint {
    pub fn endpoint_label(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn url(&self) -> String {
        let auth = match (&self.username, &self.password) {
            (Some(u), Some(p)) => format!("{u}:{p}@"),
            (Some(u), None) => format!("{u}@"),
            _ => String::new(),
        };
        format!(
            "{}://{auth}{}:{}",
            self.kind.url_scheme(),
            self.host,
            self.port
        )
    }

    pub fn needs_auth(&self) -> bool {
        self.username.as_ref().is_some_and(|u| !u.is_empty())
    }
}

/// Parse user input into a [`ProxyEndpoint`].
///
/// Accepted forms (kind comes from the UI sub-dropdown, so the scheme is
/// optional):
/// - `host:port`
/// - `host` (default port per kind)
/// - `user:pass@host:port`
/// - `scheme://[user[:pass]@]host[:port]` (`socks4://`, `socks5://`,
///   `http://`, `https://` — overrides `kind`)
/// - IPv6: `[::1]:1080`
pub fn parse_proxy_input(raw: &str, kind: ProxyKind) -> Result<ProxyEndpoint> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("proxy address is empty");
    }

    // Split an optional scheme:// prefix.
    let (mut kind, rest) = match rest_after_scheme(raw) {
        Some((scheme, rest)) => (kind_from_scheme(scheme).unwrap_or(kind), rest),
        None => (kind, raw),
    };
    // Silence unused-mut when the scheme branch never fires on some inputs.
    let _ = &mut kind;

    // Split optional userinfo.
    let (userinfo, hostport) = match rest.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, rest),
    };
    let (username, password) = match userinfo {
        Some(u) => {
            let u = u.trim();
            if u.is_empty() {
                (None, None)
            } else {
                match u.split_once(':') {
                    Some((name, pass)) => (
                        Some(name.trim().to_string()),
                        Some(pass.trim().to_string()),
                    ),
                    None => (Some(u.to_string()), None),
                }
            }
        }
        None => (None, None),
    };

    let (host, port) = parse_host_port(hostport.trim(), kind)?;
    Ok(ProxyEndpoint {
        kind,
        host,
        port,
        username,
        password,
        name: None,
    })
}

fn rest_after_scheme(s: &str) -> Option<(&str, &str)> {
    // Only treat `xxx://` as a scheme (avoids clashing with user:pass).
    let (scheme, rest) = s.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    Some((scheme, rest))
}

fn kind_from_scheme(scheme: &str) -> Option<ProxyKind> {
    match scheme.trim().to_ascii_lowercase().as_str() {
        "socks4" | "socks4a" => Some(ProxyKind::Socks4),
        "socks" | "socks5" | "socks5h" => Some(ProxyKind::Socks5),
        "http" => Some(ProxyKind::Http),
        "https" => Some(ProxyKind::Https),
        _ => None,
    }
}

fn parse_host_port(s: &str, kind: ProxyKind) -> Result<(String, u16)> {
    if s.is_empty() {
        bail!("proxy host is empty");
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (addr, after) = rest
            .split_once(']')
            .context("invalid IPv6 host (expected [addr]:port)")?;
        let port = match after.strip_prefix(':') {
            Some(p) if !p.trim().is_empty() => p
                .trim()
                .parse::<u16>()
                .with_context(|| format!("invalid port in `{s}`"))?,
            _ => kind.default_port(),
        };
        if addr.trim().is_empty() {
            bail!("proxy host is empty");
        }
        return Ok((addr.trim().to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !p.trim().is_empty() && p.trim().chars().all(|c| c.is_ascii_digit()) => {
            let port = p
                .trim()
                .parse::<u16>()
                .with_context(|| format!("invalid port in `{s}`"))?;
            if h.trim().is_empty() {
                bail!("proxy host is empty");
            }
            Ok((h.trim().to_string(), port))
        }
        _ => Ok((s.to_string(), kind.default_port())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_port() {
        let ep = parse_proxy_input("1.2.3.4:1080", ProxyKind::Socks5).unwrap();
        assert_eq!(ep.host, "1.2.3.4");
        assert_eq!(ep.port, 1080);
        assert_eq!(ep.kind, ProxyKind::Socks5);
    }

    #[test]
    fn default_port_per_kind() {
        let ep = parse_proxy_input("proxy.example", ProxyKind::Http).unwrap();
        assert_eq!(ep.port, 8080);
        let ep = parse_proxy_input("proxy.example", ProxyKind::Socks4).unwrap();
        assert_eq!(ep.port, 1080);
    }

    #[test]
    fn parses_auth_and_scheme_override() {
        let ep = parse_proxy_input("http://u:p@h.example:3128", ProxyKind::Socks5).unwrap();
        assert_eq!(ep.kind, ProxyKind::Http);
        assert_eq!(ep.username.as_deref(), Some("u"));
        assert_eq!(ep.password.as_deref(), Some("p"));
        assert_eq!(ep.port, 3128);
    }

    #[test]
    fn parses_ipv6() {
        let ep = parse_proxy_input("[::1]:1080", ProxyKind::Socks5).unwrap();
        assert_eq!(ep.host, "::1");
        assert_eq!(ep.port, 1080);
    }

    #[test]
    fn rejects_empty() {
        assert!(parse_proxy_input("   ", ProxyKind::Socks5).is_err());
    }

    #[test]
    fn pref_round_trip() {
        for k in ProxyKind::ALL {
            assert_eq!(ProxyKind::from_pref(k.as_pref()), k);
        }
    }
}
