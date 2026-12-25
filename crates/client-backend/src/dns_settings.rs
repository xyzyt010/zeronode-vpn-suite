//! DNS provider registry + resolution plan (Portmaster-style, our own).
//!
//! The user picks a resolver; we own the query path so every answer is
//! observed (that is what makes exact-domain attribution possible) and so
//! the provider can be switched at any time without touching the network
//! layout of anything else.
//!
//! Transport support:
//! * **Plain** — UDP/53 to the provider's anycast IPs (what the system
//!   resolver would do, just redirected through us).
//! * **Encrypted (DoH)** — RFC 8484 wire format over HTTPS POST to the
//!   provider's `/dns-query` endpoint (Cloudflare, Google, Quad9, AdGuard,
//!   NextDNS and any custom `https://…` entry).
//!
//! DoT is NOT implemented (it would need a TLS client in the resolver path);
//! the UI says so honestly instead of pretending.

use std::net::{IpAddr, SocketAddr};

/// A resolver the user can pick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsProvider {
    /// Use the host's own resolvers (`/etc/resolv.conf`). We still observe
    /// the answers (we sit in front of them), but we do not change where
    /// the queries go.
    System,
    Cloudflare,
    Google,
    Quad9,
    OpenDns,
    AdGuard,
    NextDns,
    /// User-typed servers (one per line: `1.1.1.1` or `https://…/dns-query`).
    Custom,
}

impl DnsProvider {
    pub const ALL: [DnsProvider; 8] = [
        DnsProvider::System,
        DnsProvider::Cloudflare,
        DnsProvider::Google,
        DnsProvider::Quad9,
        DnsProvider::OpenDns,
        DnsProvider::AdGuard,
        DnsProvider::NextDns,
        DnsProvider::Custom,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Cloudflare => "cloudflare",
            Self::Google => "google",
            Self::Quad9 => "quad9",
            Self::OpenDns => "opendns",
            Self::AdGuard => "adguard",
            Self::NextDns => "nextdns",
            Self::Custom => "custom",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "System (host resolver)",
            Self::Cloudflare => "Cloudflare",
            Self::Google => "Google",
            Self::Quad9 => "Quad9",
            Self::OpenDns => "OpenDNS",
            Self::AdGuard => "AdGuard",
            Self::NextDns => "NextDNS",
            Self::Custom => "Custom…",
        }
    }

    pub fn from_pref(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "cloudflare" | "cf" => Self::Cloudflare,
            "google" => Self::Google,
            "quad9" => Self::Quad9,
            "opendns" => Self::OpenDns,
            "adguard" => Self::AdGuard,
            "nextdns" => Self::NextDns,
            "custom" => Self::Custom,
            _ => Self::System,
        }
    }

    /// Provider default: Cloudflare (the user's default choice) with
    /// encrypted (DoH) transport on — privacy-preserving by default.
    pub fn default_provider() -> Self {
        Self::Cloudflare
    }

    /// Plain-DNS anycast endpoints.
    pub fn plain_servers(self) -> &'static [&'static str] {
        match self {
            Self::System => &[],
            Self::Cloudflare => &["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"],
            Self::Google => &["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888"],
            Self::Quad9 => &["9.9.9.9", "149.112.112.112", "2620:fe::fe"],
            Self::OpenDns => &["208.67.222.222", "208.67.220.220"],
            Self::AdGuard => &["94.140.14.14", "94.140.15.15"],
            Self::NextDns => &["45.90.28.0", "45.90.30.0"],
            Self::Custom => &[],
        }
    }

    /// DoH endpoint (RFC 8484) when the provider offers one.
    pub fn doh_endpoint(self) -> Option<&'static str> {
        match self {
            Self::System | Self::Custom => None,
            Self::Cloudflare => Some("https://cloudflare-dns.com/dns-query"),
            Self::Google => Some("https://dns.google/dns-query"),
            Self::Quad9 => Some("https://dns.quad9.net/dns-query"),
            Self::OpenDns => None,
            Self::AdGuard => Some("https://dns.adguard-dns.com/dns-query"),
            Self::NextDns => Some("https://dns.nextdns.io/dns-query"),
        }
    }

    /// True when the provider can serve encrypted (DoH) queries.
    pub fn supports_doh(self) -> bool {
        self.doh_endpoint().is_some()
    }

    /// Who runs the resolver (shown in the details card).
    pub fn operator(self) -> &'static str {
        match self {
            Self::System => "Host system",
            Self::Cloudflare => "Cloudflare, Inc.",
            Self::Google => "Google LLC",
            Self::Quad9 => "Quad9 Foundation",
            Self::OpenDns => "Cisco Umbrella",
            Self::AdGuard => "AdGuard Software Ltd.",
            Self::NextDns => "NextDNS Inc.",
            Self::Custom => "User-defined",
        }
    }

    /// Where the resolver network is based (details card).
    pub fn base(self) -> &'static str {
        match self {
            Self::System => "From /etc/resolv.conf",
            Self::Cloudflare => "Global anycast · HQ San Francisco, United States",
            Self::Google => "Global anycast · HQ Mountain View, California, United States",
            Self::Quad9 => "Global anycast · Zurich, Switzerland",
            Self::OpenDns => "Anycast · HQ San Francisco, United States",
            Self::AdGuard => "Global anycast · Nicosia, Cyprus",
            Self::NextDns => "Anycast · HQ San Francisco, United States",
            Self::Custom => "As configured in Settings",
        }
    }

    /// One-line transport/policy note (details card).
    pub fn note(self) -> &'static str {
        match self {
            Self::System => "Pass-through: queries go to the host's configured resolvers.",
            Self::Cloudflare => "Fast public resolver; encrypted DoH supported.",
            Self::Google => "Google Public DNS; DoH via dns.google.",
            Self::Quad9 => "Blocks known malicious domains; DoH via dns.quad9.net.",
            Self::OpenDns => "Plain DNS only (no DoH endpoint).",
            Self::AdGuard => "Ad/tracker-blocking DNS; DoH supported.",
            Self::NextDns => "DoH without a profile ID uses the default configuration.",
            Self::Custom => "One entry per line: an IP or an https:// DoH URL.",
        }
    }
}

/// One upstream we can send a query to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    /// Plain-DNS endpoint (UDP/53). `None` for DoH-only upstreams.
    pub addr: Option<SocketAddr>,
    /// RFC 8484 endpoint. `Some` means encrypted transport.
    pub doh: Option<String>,
    /// Human label for the status line.
    pub label: String,
}

impl Upstream {
    pub fn is_doh(&self) -> bool {
        self.doh.is_some()
    }
}

/// The user's DNS configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsPlan {
    pub provider: DnsProvider,
    /// Encrypted transport (DoH) where the provider supports it.
    pub encrypted: bool,
    /// Custom server list (one entry per line) — only for
    /// [`DnsProvider::Custom`].
    pub custom: Vec<String>,
    /// Keep browsers from resolving names with their own secure resolver
    /// (Chromium "Secure DNS", Firefox TRR, DNS-over-TLS).
    ///
    /// When set, the helper blocks the well-known DoH/DoT endpoints and
    /// the resolver answers the `use-application-dns.net` canary with
    /// NXDOMAIN — so the browser falls back to the system resolver, which
    /// is us, and every browser connection gets its real hostname. This
    /// is Portmaster's "prevent bypassing" behaviour.
    pub block_secure_dns: bool,
}

impl Default for DnsPlan {
    fn default() -> Self {
        Self {
            provider: DnsProvider::default_provider(),
            encrypted: true,
            custom: Vec::new(),
            block_secure_dns: false,
        }
    }
}

impl DnsPlan {
    /// Build the upstream list for this plan.
    ///
    /// * `System` → the host resolvers from `/etc/resolv.conf` (plain).
    /// * known provider + `encrypted` → DoH endpoint first, then the
    ///   provider's plain anycast IPs as fallback (a DoH outage must not
    ///   mean no DNS at all).
    /// * known provider without `encrypted` → plain anycast IPs.
    /// * `Custom` → parsed user entries (plain IP / DoH URL), invalid
    ///   entries dropped.
    pub fn upstreams(&self) -> Vec<Upstream> {
        let mut out: Vec<Upstream> = Vec::new();
        match self.provider {
            DnsProvider::System => {
                for addr in host_resolvers() {
                    out.push(Upstream {
                        addr: Some(addr),
                        doh: None,
                        label: format!("{addr} (system)"),
                    });
                }
            }
            DnsProvider::Custom => {
                for entry in &self.custom {
                    if let Some(u) = parse_custom_entry(entry) {
                        if !out.contains(&u) {
                            out.push(u);
                        }
                    }
                }
            }
            provider => {
                if self.encrypted {
                    if let Some(url) = provider.doh_endpoint() {
                        out.push(Upstream {
                            addr: None,
                            doh: Some(url.to_string()),
                            label: format!("{} (DoH)", provider.label()),
                        });
                    }
                }
                for ip in provider.plain_servers() {
                    if let Ok(addr) = ip.parse::<IpAddr>() {
                        let u = Upstream {
                            addr: Some(SocketAddr::new(addr, 53)),
                            doh: None,
                            label: format!("{} ({ip})", provider.label()),
                        };
                        if !out.contains(&u) {
                            out.push(u);
                        }
                    }
                }
            }
        }
        // Custom servers are additional upstreams for every provider (and
        // the entire list for `Custom`): the resolver walks all of them in
        // failover order, so a mixed plan works end to end.
        if self.provider != DnsProvider::Custom {
            for entry in &self.custom {
                if let Some(u) = parse_custom_entry(entry) {
                    if !out.contains(&u) {
                        out.push(u);
                    }
                }
            }
        }
        out
    }

    /// One-line summary for the UI.
    pub fn summary(&self) -> String {
        let mut text = if self.provider == DnsProvider::Custom {
            if self.custom.is_empty() {
                String::from("no custom servers set")
            } else {
                self.custom.join(", ")
            }
        } else {
            let ups = self.upstreams();
            if ups.is_empty() {
                String::from("no upstream available")
            } else {
                ups.iter()
                    .map(|u| u.label.clone())
                    .collect::<Vec<_>>()
                    .join(" → ")
            }
        };
        if self.block_secure_dns {
            text.push_str(" · browser secure DNS blocked");
        }
        text
    }
}

/// Parse one custom server entry: `1.1.1.1`, `1.1.1.1:53`, `[2606:…]:53`
/// (plain) or an `https://…` URL (DoH).
pub fn parse_custom_entry(entry: &str) -> Option<Upstream> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    if entry.starts_with("https://") || entry.starts_with("http://") {
        if entry.len() < 12 {
            return None;
        }
        return Some(Upstream {
            addr: None,
            doh: Some(entry.to_string()),
            label: format!("{entry} (DoH)"),
        });
    }
    // Plain IP (with optional port). A bare IPv6 needs brackets + port.
    let with_port = if let Ok(ip) = entry.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(_) => format!("{entry}:53"),
            IpAddr::V6(_) => format!("[{entry}]:53"),
        }
    } else if entry.contains(':') && !entry.starts_with('[') {
        // "host:port" form.
        entry.to_string()
    } else {
        format!("{entry}:53")
    };
    let addr: SocketAddr = with_port.parse().ok()?;
    Some(Upstream {
        addr: Some(addr),
        doh: None,
        label: format!("{addr}"),
    })
}

/// Host resolvers from `/etc/resolv.conf` (stub first, as configured).
pub fn host_resolvers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix("nameserver") else {
                continue;
            };
            let Some(tok) = rest.split_whitespace().next() else {
                continue;
            };
            if let Ok(ip) = tok.parse::<IpAddr>() {
                let addr = SocketAddr::new(ip, 53);
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
            if out.len() >= 3 {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_cloudflare_encrypted() {
        let plan = DnsPlan::default();
        assert_eq!(plan.provider, DnsProvider::Cloudflare);
        assert!(plan.encrypted);
        let ups = plan.upstreams();
        assert!(ups.iter().any(|u| u.is_doh()), "DoH upstream missing");
        assert!(
            ups.iter().any(|u| u.addr == Some("1.1.1.1:53".parse().unwrap())),
            "plain fallback missing"
        );
    }

    #[test]
    fn provider_round_trips_through_pref() {
        for p in DnsProvider::ALL {
            assert_eq!(DnsProvider::from_pref(p.as_str()), p);
        }
        assert_eq!(DnsProvider::from_pref("CF"), DnsProvider::Cloudflare);
        assert_eq!(DnsProvider::from_pref("nonsense"), DnsProvider::System);
    }

    #[test]
    fn plain_only_when_encryption_off() {
        let plan = DnsPlan {
            provider: DnsProvider::Cloudflare,
            encrypted: false,
            block_secure_dns: false,
            custom: Vec::new(),
        };
        let ups = plan.upstreams();
        assert!(!ups.iter().any(|u| u.is_doh()));
        assert_eq!(ups.len(), 3);
    }

    #[test]
    fn custom_entries_parse_both_forms() {
        let plain = parse_custom_entry("1.1.1.1").unwrap();
        assert_eq!(plain.addr, Some("1.1.1.1:53".parse().unwrap()));
        assert!(plain.doh.is_none());
        let doh = parse_custom_entry("https://dns.example/dns-query").unwrap();
        assert!(doh.is_doh());
        assert!(doh.addr.is_none());
        let v6 = parse_custom_entry("2606:4700:4700::1111").unwrap();
        assert!(v6.addr.is_some());
        assert!(parse_custom_entry("   ").is_none());
        assert!(parse_custom_entry("not-an-ip").is_none());
    }

    #[test]
    fn custom_plan_uses_only_user_entries() {
        let plan = DnsPlan {
            provider: DnsProvider::Custom,
            encrypted: true,
            block_secure_dns: false,
            custom: vec!["1.1.1.1".into(), "https://dns.example/dns-query".into()],
        };
        let ups = plan.upstreams();
        assert_eq!(ups.len(), 2);
        assert!(ups.iter().any(|u| u.is_doh()));
        assert!(plan.summary().contains("1.1.1.1"));
    }

    #[test]
    fn system_plan_uses_host_resolvers() {
        let plan = DnsPlan {
            provider: DnsProvider::System,
            encrypted: false,
            block_secure_dns: false,
            custom: Vec::new(),
        };
        // Either the host has resolvers (we list them) or none (empty plan)
        // — both are valid; the important part is that nothing is invented.
        let ups = plan.upstreams();
        for u in &ups {
            assert!(u.addr.is_some());
            assert!(u.doh.is_none());
        }
    }
}
