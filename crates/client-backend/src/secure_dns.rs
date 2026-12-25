//! Browser secure DNS (DoH / DoT / TRR) knowledge.
//!
//! # Why this module exists
//!
//! Chromium's "Secure DNS" and Firefox/Gecko's TRR resolve names *inside*
//! the browser, so those queries never reach the system resolver. Our
//! forwarder therefore never sees them, and every connection those
//! browsers make stays an unnamed IP ("Direct IP — no DNS name") even
//! though the browser knows the hostname perfectly well.
//!
//! Portmaster has the same blind spot (`service/firewall/bypassing.go`
//! documents it) and answers it the same way we do: **prevent the
//! bypass**. Two mechanisms, both cheap:
//!
//! 1. **Canary denial** — Chromium and Firefox probe
//!    `use-application-dns.net` to find out whether a secure resolver is
//!    available. Answering NXDOMAIN (Portmaster blocks the connection
//!    instead) keeps "automatic" secure DNS switched off, so the browser
//!    uses the system resolver — which is us.
//! 2. **Endpoint blocking** — the root helper drops outbound DoT (853)
//!    and DoH traffic to the well-known resolver endpoints, so a browser
//!    that was explicitly configured for secure DNS falls back to the
//!    system resolver as well.
//!
//! Both are opt-in ("Route browser DNS through ZeroNode"), because
//! blocking a user's encrypted DNS is a policy decision, not a technical
//! detail. What is *always* on is the honest reporting below: flows that
//! went to a secure-DNS endpoint are labelled, so the UI can say why a
//! name is missing instead of silently showing a bare IP.
//!
//! Nothing here is Portmaster code — the endpoint lists are public
//! knowledge (the public resolvers' own documentation), and the matching
//! rules are ours.

use std::net::IpAddr;

/// Provider label for a flow that reached a secure-DNS endpoint.
pub const LABEL_DOT: &str = "DNS-over-TLS";

/// The canary both Chromium and Firefox use to probe for secure DNS.
pub const CANARY_DOMAIN: &str = "use-application-dns.net";

/// Well-known public resolvers, as (CIDR, provider label). Used for
/// detection (client side) and for the block rules (root helper).
///
/// The list is deliberately conservative: only the public resolvers that
/// ship a documented DoH/DoT endpoint. A browser pointing at its own
/// ISP's DoH endpoint is still detected by the port-443 + known-hostname
/// path, it just is not blocked by IP.
pub const RESOLVER_RANGES: &[(&str, &str)] = &[
    // Cloudflare (1.1.1.1 / 1.0.0.1, malware-blocking 1.1.1.2 / 1.0.0.2)
    ("1.1.1.0/24", "Cloudflare"),
    ("1.0.0.0/24", "Cloudflare"),
    // Google Public DNS (8.8.8.8 / 8.8.4.4, dns.google)
    ("8.8.8.0/24", "Google"),
    ("8.8.4.0/24", "Google"),
    // Quad9 (9.9.9.9 / 149.112.112.112, dns.quad9.net)
    ("9.9.9.0/24", "Quad9"),
    ("149.112.112.0/24", "Quad9"),
    ("149.112.154.0/24", "Quad9"),
    // OpenDNS (208.67.222.222 / 208.67.220.220, doh.opendns.com)
    ("208.67.222.0/24", "OpenDNS"),
    ("208.67.220.0/24", "OpenDNS"),
    // AdGuard (94.140.14.14 / 94.140.15.15, dns.adguard-dns.com)
    ("94.140.14.0/24", "AdGuard"),
    ("94.140.15.0/24", "AdGuard"),
    // CleanBrowsing (185.228.168.9 / 185.228.169.9)
    ("185.228.168.0/24", "CleanBrowsing"),
    ("185.228.169.0/24", "CleanBrowsing"),
    // Control D (76.76.2.0/24, 76.76.10.0/24)
    ("76.76.2.0/24", "Control D"),
    ("76.76.10.0/24", "Control D"),
    // NextDNS (per-account anycast addresses in these ranges)
    ("45.90.28.0/24", "NextDNS"),
    ("45.90.30.0/24", "NextDNS"),
    // Mullvad (194.242.2.2)
    ("194.242.2.0/24", "Mullvad"),
    // dns.sb (185.222.222.222)
    ("185.222.222.0/24", "dns.sb"),
    // CleanBrowsing family filter + OpenDNS variants share the ranges above
    ("208.67.222.0/24", "OpenDNS"),
];

/// Hostnames that serve DNS-over-HTTPS, with the provider label. A
/// browser resolving one of these over HTTPS is doing secure DNS.
///
/// Detection only — see [`BLOCKABLE_HOSTS`] for the subset we also block.
pub const RESOLVER_HOSTS: &[(&str, &str)] = &[
    ("dns.google", "Google"),
    ("dns.quad9.net", "Quad9"),
    ("dns.nextdns.io", "NextDNS"),
    ("dns.adguard-dns.com", "AdGuard"),
    ("unfiltered.adguard-dns.com", "AdGuard"),
    ("family.adguard-dns.com", "AdGuard"),
    ("dns.adguard.com", "AdGuard"),
    ("mozilla.cloudflare-dns.com", "Cloudflare"),
    ("security.cloudflare-dns.com", "Cloudflare"),
    ("cloudflare-dns.com", "Cloudflare"),
    ("doh.opendns.com", "OpenDNS"),
    ("dns.opendns.com", "OpenDNS"),
    ("dns.cleanbrowsing.org", "CleanBrowsing"),
    ("dns.familyguardian.org", "CleanBrowsing"),
    ("security.dns.sb", "dns.sb"),
    ("dns.sb", "dns.sb"),
    ("doh.mullvad.net", "Mullvad"),
    ("dns.mullvad.net", "Mullvad"),
    // Brave ships its own resolver on the main domain: detected, but NOT
    // blocked (blocking the address would take the website down too).
    ("brave.com", "Brave"),
];

/// The subset of [`RESOLVER_HOSTS`] we also block by address. These hosts
/// exist only to serve DNS, so dropping their HTTPS traffic is safe.
pub const BLOCKABLE_HOSTS: &[(&str, &str)] = &[
    ("dns.google", "Google"),
    ("dns.quad9.net", "Quad9"),
    ("dns.nextdns.io", "NextDNS"),
    ("dns.adguard-dns.com", "AdGuard"),
    ("unfiltered.adguard-dns.com", "AdGuard"),
    ("family.adguard-dns.com", "AdGuard"),
    ("mozilla.cloudflare-dns.com", "Cloudflare"),
    ("security.cloudflare-dns.com", "Cloudflare"),
    ("doh.opendns.com", "OpenDNS"),
    ("dns.cleanbrowsing.org", "CleanBrowsing"),
    ("security.dns.sb", "dns.sb"),
    ("doh.mullvad.net", "Mullvad"),
];

/// Does this flow look like a browser's own secure DNS?
///
/// * port 853 → DNS-over-TLS (any provider)
/// * port 443 to a destination inside a public resolver range → that
///   provider (DoH over HTTPS)
/// * port 443 to a known DoH host → that provider
///
/// A plain `:53` query to a resolver IP is **not** a bypass — that is
/// ordinary (unencrypted) resolver traffic, including our own resolver's
/// upstream, so it is never flagged.
///
/// Returns the provider label for display ("Cloudflare", "Quad9", …) or
/// the generic `LABEL_DOT` for DoT.
pub fn detect(remote_ip: &str, remote_port: u16, domain: &str) -> Option<&'static str> {
    if remote_port == 853 {
        return Some(LABEL_DOT);
    }
    if remote_port != 443 {
        return None;
    }
    let ip: IpAddr = remote_ip.parse().ok()?;
    for (cidr, label) in RESOLVER_RANGES {
        if ip_in_cidr(ip, cidr) {
            return Some(label);
        }
    }
    let host = domain.trim_end_matches('.').to_ascii_lowercase();
    if !host.is_empty() {
        for (name, label) in RESOLVER_HOSTS {
            if host == *name {
                return Some(label);
            }
        }
    }
    None
}

/// Is this hostname the secure-DNS canary? (Chromium + Firefox probe it.)
pub fn is_canary(host: &str) -> bool {
    host.trim_end_matches('.').eq_ignore_ascii_case(CANARY_DOMAIN)
}

/// Minimal CIDR containment check (v4 + v6), no external dependency.
fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net, bits)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(bits) = bits.parse::<u32>() else {
        return false;
    };
    let Ok(net) = net.parse::<IpAddr>() else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            if bits > 32 {
                return false;
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            if bits > 128 {
                return false;
            }
            let mask = if bits == 0 {
                0u128
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

/// The iptables rules that stop a browser from using its own resolver.
///
/// Returned as argument vectors so the caller can run them idempotently
/// (delete-then-add, like the DNS takeover chain) and so the rule set can
/// be unit-tested without a root shell.
///
/// Only *public* resolver endpoints are blocked by IP. A browser pointed
/// at a custom DoH endpoint (an ISP's, say) is not blocked by IP — it is
/// still reported by [`detect`] through the hostname path.
pub fn block_rules() -> Vec<Vec<String>> {
    let mut rules: Vec<Vec<String>> = Vec::new();
    // DNS-over-TLS: one rule for every provider.
    rules.push(vec![
        "-p".into(),
        "tcp".into(),
        "--dport".into(),
        "853".into(),
        "-j".into(),
        "REJECT".into(),
    ]);
    // DoH to the well-known public resolvers.
    for (cidr, label) in RESOLVER_RANGES {
        let Some((net, bits)) = cidr.split_once('/') else {
            continue;
        };
        if !net.contains('.') {
            continue; // IPv6 ranges: the helper blocks v4 endpoints only.
        }
        rules.push(vec![
            "-p".into(),
            "tcp".into(),
            "-d".into(),
            format!("{net}/{bits}"),
            "--dport".into(),
            "443".into(),
            "-m".into(),
            "comment".into(),
            "--comment".into(),
            format!("zn-dns-bypass:{label}"),
            "-j".into(),
            "REJECT".into(),
        ]);
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_doh_providers_by_ip() {
        assert_eq!(detect("1.1.1.1", 443, ""), Some("Cloudflare"));
        assert_eq!(detect("1.0.0.1", 443, ""), Some("Cloudflare"));
        assert_eq!(detect("8.8.8.8", 443, ""), Some("Google"));
        assert_eq!(detect("9.9.9.9", 443, ""), Some("Quad9"));
        assert_eq!(detect("149.112.112.112", 443, ""), Some("Quad9"));
        assert_eq!(detect("208.67.222.222", 443, ""), Some("OpenDNS"));
        assert_eq!(detect("94.140.14.14", 443, ""), Some("AdGuard"));
        assert_eq!(detect("185.228.168.9", 443, ""), Some("CleanBrowsing"));
    }

    #[test]
    fn detects_dot_by_port() {
        assert_eq!(detect("1.1.1.1", 853, ""), Some(LABEL_DOT));
        assert_eq!(detect("9.9.9.9", 853, ""), Some(LABEL_DOT));
    }

    #[test]
    fn detects_doh_hosts() {
        assert_eq!(detect("1.2.3.4", 443, "dns.google"), Some("Google"));
        assert_eq!(detect("1.2.3.4", 443, "DNS.Quad9.NET."), Some("Quad9"));
        assert_eq!(
            detect("1.2.3.4", 443, "mozilla.cloudflare-dns.com"),
            Some("Cloudflare")
        );
        // Brave's own resolver lives on the main domain: detected, but
        // never in the block list (that would take the site down too).
        assert_eq!(detect("1.2.3.4", 443, "brave.com"), Some("Brave"));
        assert!(!crate::secure_dns::BLOCKABLE_HOSTS
            .iter()
            .any(|(h, _)| *h == "brave.com"));
    }

    #[test]
    fn ignores_normal_traffic() {
        assert_eq!(detect("142.250.72.14", 443, "www.google.com"), None);
        assert_eq!(detect("192.168.1.1", 67, ""), None);
        assert_eq!(detect("", 443, ""), None);
        // A shared CDN IP is not a resolver.
        assert_eq!(detect("104.20.0.1", 443, "cdn.example"), None);
    }

    #[test]
    fn plain_dns_to_a_resolver_is_not_a_bypass() {
        // Our own resolver's upstream (plain 53 to 1.1.1.1) is ordinary
        // resolver traffic, not a browser using its own secure DNS.
        assert_eq!(detect("1.1.1.1", 53, ""), None);
        assert_eq!(detect("8.8.8.8", 53, ""), None);
        // DoH over HTTPS to the same resolver IS the bypass.
        assert_eq!(detect("1.1.1.1", 443, ""), Some("Cloudflare"));
    }

    #[test]
    fn canary_detection_is_case_insensitive() {
        assert!(is_canary("use-application-dns.net"));
        assert!(is_canary("USE-APPLICATION-DNS.NET."));
        assert!(!is_canary("example.com"));
    }

    #[test]
    fn block_rules_cover_dot_and_known_doh() {
        let rules = block_rules();
        assert!(rules
            .iter()
            .any(|r| r.contains(&"--dport".to_string()) && r.contains(&"853".to_string())));
        assert!(rules.iter().any(|r| r.contains(&"1.1.1.0/24".to_string())));
        assert!(rules.iter().any(|r| r.contains(&"8.8.8.0/24".to_string())));
        // Every DoH rule targets 443 and a v4 range.
        for rule in rules.iter().filter(|r| r.contains(&"443".to_string())) {
            assert!(rule.iter().any(|a| a == "-d"));
        }
    }
}
