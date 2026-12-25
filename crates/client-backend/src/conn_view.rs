use std::collections::{BTreeMap, BTreeSet, HashMap};
use vpn_suite_core::{model::ClientSnapshot, unix_now};

#[derive(Clone, PartialEq)]
pub struct ConnViewKey {
    pub generation: u64,
    pub search: String,
    pub app_filter: String,
    pub proto: usize,
    pub kind: usize,
    pub bit: bool,
    pub view: usize,
}

impl Default for ConnViewKey {
    fn default() -> Self {
        Self {
            generation: u64::MAX,
            search: String::new(),
            app_filter: String::new(),
            proto: 0,
            kind: 0,
            bit: false,
            view: 0,
        }
    }
}

pub struct ConnCountryGroup {
    pub code: String,
    pub country: String,
    /// Indices into the cached `internet` list.
    pub idxs: Vec<usize>,
    pub live: usize,
}

pub struct ConnAppGroup {
    pub process: String,
    pub display: String,
    pub icon_path: String,
    /// Indices into the cached `internet` list, pre-sorted for display.
    pub idxs: Vec<usize>,
    pub live: usize,
    pub ended: usize,
    pub codes: Vec<String>,
    pub has_anycast: bool,
}

#[derive(Default)]
pub struct ConnViewCache {
    pub valid: bool,
    pub key: ConnViewKey,
    /// Filtered + sorted indices into `snapshot.conn_geo_session`.
    pub internet: Vec<usize>,
    pub lan: Vec<usize>,
    pub live_count: usize,
    pub ended_count: usize,
    pub lan_live: usize,
    pub app_count: usize,
    pub secure_hits: usize,
    /// (process, label) sorted by cached lowercase label — the comparator
    /// no longer allocates two lowercase Strings per comparison.
    pub app_options: Vec<(String, String)>,
    pub by_country: Vec<ConnCountryGroup>,
    pub by_app: Vec<ConnAppGroup>,
}

impl ConnViewCache {
    /// One filter → count → group → sort pass over the ledger. Runs only
    /// when the generation or a filter changes (≈ once per scan), never
    /// per frame.
    pub fn rebuild(&mut self, snap: &ClientSnapshot, key: ConnViewKey) {
        self.key = key.clone();
        self.valid = true;
        let session: &[vpn_suite_core::model::ConnGeoConn] = &snap.conn_geo_session;
        // Lowercase haystacks built once per generation while searching
        // (the old code formatted + lowercased 14 fields per row per frame,
        // twice).
        let tokens: Vec<&str> = key.search.split_whitespace().collect();
        let hay: Vec<String> = if tokens.is_empty() {
            Vec::new()
        } else {
            session
                .iter()
                .map(|c| {
                    format!(
                        "{} {} {} {} {} {} {} {} {} {} {} {} {} {}",
                        c.process,
                        c.app_name,
                        c.pid,
                        c.proto,
                        c.remote_ip,
                        c.remote_port,
                        c.local_ip,
                        c.local_port,
                        c.domain,
                        c.service,
                        c.isp,
                        c.as_org,
                        c.country,
                        c.city,
                    )
                    .to_lowercase()
                })
                .collect()
        };
        let pass = |i: usize| -> bool {
            let c = &session[i];
            if !key.app_filter.is_empty() && c.process != key.app_filter {
                return false;
            }
            if key.proto == 1 && c.proto != "TCP" {
                return false;
            }
            if key.proto == 2 && c.proto != "UDP" {
                return false;
            }
            if key.kind == 1 && !c.is_domain {
                return false;
            }
            if key.kind == 2 && c.is_domain {
                return false;
            }
            if !tokens.is_empty() && !tokens.iter().all(|tok| hay[i].contains(tok)) {
                return false;
            }
            true
        };
        self.internet.clear();
        self.lan.clear();
        for i in 0..session.len() {
            if !pass(i) {
                continue;
            }
            if is_lan_conn(&session[i]) {
                self.lan.push(i);
            } else {
                self.internet.push(i);
            }
        }
        // Deterministic base order: live first, then freshest first.
        self.internet.sort_by(|&a, &b| {
            let ca = &session[a];
            let cb = &session[b];
            cb.active
                .cmp(&ca.active)
                .then_with(|| cb.last_seen_unix.cmp(&ca.last_seen_unix))
        });
        self.lan.sort_by(|&a, &b| {
            let ca = &session[a];
            let cb = &session[b];
            cb.active
                .cmp(&ca.active)
                .then_with(|| ca.process.cmp(&cb.process))
                .then_with(|| ca.remote_ip.cmp(&cb.remote_ip))
        });
        self.live_count = session.iter().filter(|c| c.active).count();
        self.ended_count = session.len().saturating_sub(self.live_count);
        self.lan_live = self.lan.iter().filter(|&&i| session[i].active).count();
        self.app_count = self
            .internet
            .iter()
            .map(|&i| session[i].process.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        self.secure_hits = self.internet.iter().filter(|&&i| session[i].secure_dns).count();
        // App dropdown options: every app this session saw (unfiltered, as
        // before), sorted by a cached lowercase label.
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut opts: Vec<(String, String, String)> = Vec::new();
        for c in session.iter() {
            if seen.insert(c.process.as_str()) {
                let label = if c.app_name.is_empty() {
                    c.process.to_string()
                } else {
                    c.app_name.to_string()
                };
                let lower = label.to_lowercase();
                opts.push((c.process.to_string(), label, lower));
            }
        }
        opts.sort_by(|a, b| a.2.cmp(&b.2));
        self.app_options = opts.into_iter().map(|(k, l, _)| (k, l)).collect();
        // Grouping for the active view only (the other views cost nothing).
        self.by_country.clear();
        self.by_app.clear();
        if key.view == 1 {
            let mut groups: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
            for &i in &self.internet {
                let c = &session[i];
                let k = if c.anycast {
                    (String::from("__"), String::from("Anycast"))
                } else if c.country_code.is_empty() {
                    (String::new(), String::from("Unplaced"))
                } else {
                    (c.country_code.to_string(), c.country.to_string())
                };
                groups.entry(k).or_default().push(i);
            }
            let mut order: Vec<ConnCountryGroup> = groups
                .into_iter()
                .map(|((code, country), idxs)| {
                    let live = idxs.iter().filter(|&&i| session[i].active).count();
                    ConnCountryGroup { code, country, idxs, live }
                })
                .collect();
            order.sort_by(|a, b| {
                b.live
                    .cmp(&a.live)
                    .then_with(|| b.idxs.len().cmp(&a.idxs.len()))
                    .then_with(|| a.country.cmp(&b.country))
            });
            self.by_country = order;
        } else if key.view == 2 {
            let mut apps: HashMap<&str, Vec<usize>> = HashMap::new();
            for &i in &self.internet {
                apps.entry(session[i].process.as_str()).or_default().push(i);
            }
            let mut order: Vec<ConnAppGroup> = apps
                .into_iter()
                .map(|(proc, idxs)| {
                    let live = idxs.iter().filter(|&&i| session[i].active).count();
                    let ended = idxs.len().saturating_sub(live);
                    let first = &session[idxs[0]];
                    let display = if first.app_name.is_empty() {
                        proc.to_string()
                    } else {
                        first.app_name.to_string()
                    };
                    let icon_path = first.icon_path.to_string();
                    // Country codes at a glance: HashSet dedupe (was O(C²)).
                    let mut codes: Vec<String> = Vec::new();
                    let mut code_seen: std::collections::HashSet<&str> =
                        std::collections::HashSet::new();
                    for &i in idxs.iter().take(128) {
                        let code = session[i].country_code.as_str();
                        if !code.is_empty() && code_seen.insert(code) {
                            codes.push(code.to_string());
                        }
                    }
                    let has_anycast = codes.iter().any(|c| c == "__");
                    let mut rows = idxs;
                    rows.sort_by(|&a, &b| {
                        let ca = &session[a];
                        let cb = &session[b];
                        cb.active
                            .cmp(&ca.active)
                            .then_with(|| ca.ip_version.cmp(&cb.ip_version))
                            .then_with(|| ca.remote_ip.cmp(&cb.remote_ip))
                            .then_with(|| ca.remote_port.cmp(&cb.remote_port))
                    });
                    ConnAppGroup {
                        process: proc.to_string(),
                        display,
                        icon_path,
                        idxs: rows,
                        live,
                        ended,
                        codes,
                        has_anycast,
                    }
                })
                .collect();
            // Apps with live traffic float to the top; inside a tier,
            // volume decides (same rule as before, counts precomputed).
            order.sort_by(|a, b| {
                b.live
                    .cmp(&a.live)
                    .then_with(|| b.idxs.len().cmp(&a.idxs.len()))
                    .then_with(|| a.process.cmp(&b.process))
            });
            self.by_app = order;
        }
    }
}

pub fn format_elapsed(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    format!("{hours:02}:{minutes:02}:{secs:02}")
}

/// Full transfer line for the details cards (`↓ 12.4 MB · ↑ 860 KB`).
/// Falls back to an honest "why unknown" instead of a bare dash.
pub fn transfer_text(c: &vpn_suite_core::model::ConnGeoConn) -> String {
    match (c.rx_bytes, c.tx_bytes) {
        (None, None) => String::from(
            "Not disclosed (UDP has no counters, or another user's socket)",
        ),
        (rx, tx) => format!(
            "↓ {} · ↑ {}",
            crate::conn_geo::format_bytes(rx),
            crate::conn_geo::format_bytes(tx)
        ),
    }
}

/// Compact transfer text for the two-line rows: unknown counters collapse
/// to an em dash (the explanation lives in the row hover card) so the
/// string can never shove the proto tag across the IPv4/IPv6 chip.
pub fn transfer_compact(c: &vpn_suite_core::model::ConnGeoConn) -> String {
    match (c.rx_bytes, c.tx_bytes) {
        (None, None) => String::from("—"),
        (rx, tx) => format!(
            "↓ {} · ↑ {}",
            crate::conn_geo::format_bytes(rx),
            crate::conn_geo::format_bytes(tx)
        ),
    }
}

pub fn name_source_text(c: &vpn_suite_core::model::ConnGeoConn) -> String {
    // Cloudflare's ECH outer name: the client encrypted the real hostname,
    // so the only thing on the wire is this fixed public name.
    if c.domain == "cloudflare-ech.com" {
        return String::from(
            "Encrypted ClientHello (ECH) — Cloudflare hid the real hostname; \
             cloudflare-ech.com is the public outer name, NOT the site",
        );
    }
    match (c.domain_source.as_str(), c.name_proto.as_str()) {
        ("sni", "quic") => String::from(
            "TLS ClientHello inside the HTTP/3 (QUIC) handshake — the hostname this \\
             connection actually used, read from bytes the browser sent",
        ),
        ("sni", _) => String::from(
            "TLS ClientHello (SNI) — the hostname this connection actually used, read \
             from bytes the browser sent",
        ),
        ("dns", _) => String::from(
            "OS DNS answer — the name the resolver returned to this app when it asked",
        ),
        ("dns-mem", _) => String::from(
            "DNS answer seen earlier in this session (long-term memory)",
        ),
        ("ptr", _) => String::from(
            "Reverse DNS — a statement about who owns the IP, NOT about the site",
        ),
        _ => String::from("no hostname for this connection"),
    }
}

pub fn domain_text(c: &vpn_suite_core::model::ConnGeoConn) -> String {
    if c.domain.is_empty() {
        String::from("No hostname (bare IP)")
    } else if c.domain_source == "dns" {
        format!("{} (DNS-seen)", c.domain)
    } else if c.domain_source == "dns-mem" {
        format!("{} (DNS mem)", c.domain)
    } else if c.domain == "cloudflare-ech.com" {
        format!("{} (ECH — real site name encrypted)", c.domain)
    } else if c.domain_source == "sni" {
        if c.name_proto == "quic" {
            format!("{} (QUIC SNI)", c.domain)
        } else {
            format!("{} (TLS SNI)", c.domain)
        }
    } else if c.domain_source == "ptr" {
        format!("{} (reverse DNS — names the IP owner, not the site)", c.domain)
    } else {
        c.domain.to_string()
    }
}

pub fn conn_type_label(
    c: &vpn_suite_core::model::ConnGeoConn,
    bit_torrent: bool,
) -> String {
    let base = if c.anycast {
        "Anycast"
    } else if bit_torrent && looks_like_bittorrent(c) {
        "BitTorrent"
    } else {
        match c.scope.as_str() {
            "global" => "Internet Peer-to-Peer",
            "global-multicast" => "Internet Multicast",
            "host-local" => "Device-Local",
            "link-local" | "site-local" => "LAN Peer-to-Peer",
            "local-multicast" => "LAN Multicast",
            _ => "Unknown",
        }
    };
    match c.direction.as_str() {
        "inbound" => format!("{base} · Incoming"),
        "outbound" => format!("{base} · Outgoing"),
        _ => base.to_string(),
    }
}

pub fn is_lan_conn(c: &vpn_suite_core::model::ConnGeoConn) -> bool {
    matches!(c.scope.as_str(), "site-local" | "link-local" | "local-multicast")
}

/// Optional BitTorrent heuristic (off by default): known client names, or a
/// torrent-range remote port on a global P2P connection. Deliberately
/// conservative — the Portmaster scope labels remain the default truth.
pub fn looks_like_bittorrent(c: &vpn_suite_core::model::ConnGeoConn) -> bool {
    const CLIENT_HINTS: &[&str] = &[
        "qbittorrent",
        "transmission",
        "deluge",
        "rtorrent",
        "ktorrent",
        "tixati",
        "frostwire",
        "vuze",
        "bittorrent",
        "webtorrent",
        "utorrent",
        "torrent",
    ];
    let app = format!("{} {}", c.process, c.app_name).to_lowercase();
    if CLIENT_HINTS.iter().any(|h| app.contains(h)) {
        return true;
    }
    c.scope == "global"
        && matches!(
            c.remote_port,
            6881..=6889 | 1337 | 6969 | 16881 | 51413
        )
}

pub fn short_ago(unix: u64) -> String {
    if unix == 0 {
        return String::from("unknown");
    }
    let secs = unix_now().saturating_sub(unix);
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h {}m ago", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

/// Clip long owner/app names for the compact rows (full text lives in the
/// hover card).
pub fn ellipsize(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

pub fn clock_hms(unix: u64) -> String {
    if unix == 0 {
        return String::from("--:--:--");
    }
    use chrono::TimeZone as _;
    match chrono::Local.timestamp_opt(unix as i64, 0).single() {
        Some(t) => t.format("%H:%M:%S").to_string(),
        None => String::from("--:--:--"),
    }
}

pub struct EndpointGroup<'a> {
    /// Unique sockets, newest first (duplicates already collapsed).
    pub conns: Vec<&'a vpn_suite_core::model::ConnGeoConn>,
    /// Row identity, cached at build time (one String, not one per frame).
    pub key: String,
    pub sockets: usize,
    pub live: usize,
    pub rx: u64,
    pub tx: u64,
    pub newest_last_seen: u64,
    pub oldest_first_seen: u64,
    /// Compact transfer line, cached at build time.
    pub transfer: String,
}

impl<'a> EndpointGroup<'a> {
    /// Group by (app, address, transport) — no port — then collapse
    /// byte-identical sockets keeping the newest observation.
    pub fn build(idxs: &[usize], all: &'a [vpn_suite_core::model::ConnGeoConn]) -> Vec<Self> {
        let mut map: BTreeMap<(&str, &str, &str), Vec<&'a vpn_suite_core::model::ConnGeoConn>> =
            BTreeMap::new();
        for i in idxs {
            let c = &all[*i];
            map.entry((c.process.as_str(), c.remote_ip.as_str(), c.proto.as_str()))
                .or_default()
                .push(c);
        }
        map.into_values()
            .map(|group| {
                // Socket identity: (local_ip, local_port, remote_ip,
                // remote_port). Scanner addresses are canonical IpAddr
                // strings, so string equality is exact socket equality.
                let mut uniq: HashMap<(&str, u16, &str, u16), &'a vpn_suite_core::model::ConnGeoConn> =
                    HashMap::new();
                for c in group {
                    let sk = (
                        c.local_ip.as_str(),
                        c.local_port,
                        c.remote_ip.as_str(),
                        c.remote_port,
                    );
                    uniq.entry(sk)
                        .and_modify(|old| {
                            // Newest wins; ties: newest first_seen, then id.
                            if (c.last_seen_unix, c.first_seen_unix, &c.id)
                                >= (old.last_seen_unix, old.first_seen_unix, &old.id)
                            {
                                *old = c;
                            }
                        })
                        .or_insert(c);
                }
                let mut conns: Vec<&'a vpn_suite_core::model::ConnGeoConn> =
                    uniq.into_values().collect();
                conns.sort_by(|a, b| {
                    b.last_seen_unix
                        .cmp(&a.last_seen_unix)
                        .then_with(|| b.first_seen_unix.cmp(&a.first_seen_unix))
                });
                let rep = conns[0];
                let live = conns.iter().filter(|c| c.active).count();
                let (rx, tx) = conns.iter().fold((0u64, 0u64), |(rx, tx), c| {
                    (rx + c.rx_bytes.unwrap_or(0), tx + c.tx_bytes.unwrap_or(0))
                });
                let newest_last_seen = conns.iter().map(|c| c.last_seen_unix).max().unwrap_or(0);
                let oldest_first_seen = conns.iter().map(|c| c.first_seen_unix).min().unwrap_or(0);
                let key = format!("{}|{}|{}", rep.process, rep.remote_ip, rep.proto);
                let transfer = format!(
                    "↓ {} · ↑ {}",
                    crate::conn_geo::format_bytes(Some(rx)),
                    crate::conn_geo::format_bytes(Some(tx))
                );
                Self {
                    sockets: conns.len(),
                    conns,
                    key,
                    live,
                    rx,
                    tx,
                    newest_last_seen,
                    oldest_first_seen,
                    transfer,
                }
            })
            .collect()
    }

    /// The representative connection: the NEWEST socket (same endpoint ⇒
    /// same scope/geo; its port is the one shown on the row).
    pub fn rep(&self) -> &vpn_suite_core::model::ConnGeoConn {
        self.conns[0]
    }

    /// Stable key for the "show every socket" toggle — row identity
    /// (app, IP, proto), cached at build time.
    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn sockets(&self) -> usize {
        self.sockets
    }

    pub fn live(&self) -> usize {
        self.live
    }

    pub fn bytes(&self) -> (u64, u64) {
        (self.rx, self.tx)
    }

    /// When the newest socket was last seen (for the ended/latest marker).
    pub fn last_seen(&self) -> u64 {
        self.newest_last_seen
    }

    /// Total downloaded/uploaded across every unique socket, compact form.
    pub fn transfer_compact(&self) -> &str {
        &self.transfer
    }

    /// Hover card: the picture for one endpoint, every unique socket
    /// underneath with both timestamps (absolute local clock + relative).
    pub fn hover_detail(&self, c: &vpn_suite_core::model::ConnGeoConn, bit: bool) -> String {
        crate::performance::bump(&crate::performance::PERF.hover_builds);
        let mut out = format!(
            "{} socket{} to {}\nApp: {} (pid {})\nProto: {} · {}\n",
            self.sockets(),
            if self.sockets() == 1 { "" } else { "s" },
            c.remote_ip,
            if c.app_name.is_empty() {
                c.process.as_str()
            } else {
                c.app_name.as_str()
            },
            c.pid,
            c.proto,
            match self.live() {
                0 => "all ended (session)".to_string(),
                n if n == self.sockets() => "all live".to_string(),
                n => format!("{n} live · {} ended", self.sockets() - n),
            },
        );
        if !c.domain.is_empty() {
            out.push_str(&format!("Domain: {}\n", domain_text(c)));
            out.push_str(&format!("Name from: {}\n", name_source_text(c)));
        }
        out.push_str(&format!(
            "Scope / type: {}\n{}\nASN: {}\n",
            conn_type_label(c, bit),
            if c.anycast {
                String::from("Anycast (no location)")
            } else {
                match (c.city.as_str(), c.region.as_str()) {
                    ("", "") => {
                        if c.country.is_empty() {
                            String::from("Location: unknown")
                        } else {
                            format!("Location: {}", c.country)
                        }
                    }
                    (city, "") => {
                        let country = if c.country.is_empty() {
                            "unknown"
                        } else {
                            c.country.as_str()
                        };
                        format!("Location: {city}, {country}")
                    }
                    ("", region) => {
                        let country = if c.country.is_empty() {
                            "unknown"
                        } else {
                            c.country.as_str()
                        };
                        format!("Location: {region}, {country}")
                    }
                    (city, region) => {
                        let country = if c.country.is_empty() {
                            "unknown"
                        } else {
                            c.country.as_str()
                        };
                        format!("Location: {city}, {region}, {country}")
                    }
                }
            },
            if c.asn == 0 {
                String::from("unknown")
            } else {
                format!("AS{} {}", c.asn, c.as_org)
            },
        ));
        out.push_str(&format!(
            "Transfer: {}\nFirst seen: {} ({})\nLast seen: {} ({}){}\n\nPer socket:\n",
            self.hover_transfer_text(),
            clock_hms(self.oldest_first_seen),
            short_ago(self.oldest_first_seen),
            clock_hms(self.newest_last_seen),
            short_ago(self.newest_last_seen),
            if c.system { "\nsystem process" } else { "" },
        ));
        for c in &self.conns {
            out.push_str(&format!(
                "  · {}:{} → {}:{} · {}\n",
                c.local_ip,
                c.local_port,
                c.remote_ip,
                c.remote_port,
                if c.active {
                    String::from("live")
                } else {
                    format!("ended · {}", short_ago(c.last_seen_unix))
                },
            ));
            out.push_str(&format!(
                "      first {} ({}) · last {} ({}) · {}\n",
                clock_hms(c.first_seen_unix),
                short_ago(c.first_seen_unix),
                clock_hms(c.last_seen_unix),
                short_ago(c.last_seen_unix),
                match (c.rx_bytes, c.tx_bytes) {
                    (None, None) => String::from("no byte counters"),
                    (rx, tx) => format!(
                        "↓ {} · ↑ {}",
                        crate::conn_geo::format_bytes(rx),
                        crate::conn_geo::format_bytes(tx)
                    ),
                },
            ));
        }
        out
    }

    /// Honest transfer line: only the per-socket counters we actually have.
    pub fn hover_transfer_text(&self) -> String {
        let known = self
            .conns
            .iter()
            .any(|c| c.rx_bytes.is_some() || c.tx_bytes.is_some());
        if !known {
            return String::from("Not disclosed (UDP has no counters, or another user's socket)");
        }
        let (rx, tx) = self.bytes();
        format!(
            "↓ {} · ↑ {} across {} socket{}",
            crate::conn_geo::format_bytes(Some(rx)),
            crate::conn_geo::format_bytes(Some(tx)),
            self.sockets,
            if self.sockets == 1 { "" } else { "s" }
        )
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;
    use vpn_suite_core::model::{
        ConnDirection, ConnGeoConn, ConnProto, ConnScope, SharedStr,
    };

    fn conn(
        app: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
        proto: ConnProto,
        last_seen: u64,
        active: bool,
    ) -> ConnGeoConn {
        ConnGeoConn {
            id: format!(
                "{}-192.168.1.23-{}-{}-{}",
                proto.as_str().to_lowercase(),
                local_port,
                remote_ip,
                remote_port
            ),
            process: SharedStr::new(app),
            proto,
            local_ip: SharedStr::new("192.168.1.23"),
            local_port,
            remote_ip: SharedStr::new(remote_ip),
            remote_port,
            ip_version: if remote_ip.contains(':') { 6 } else { 4 },
            scope: ConnScope::Global,
            direction: ConnDirection::Outbound,
            first_seen_unix: last_seen.saturating_sub(600),
            last_seen_unix: last_seen,
            active,
            ..Default::default()
        }
    }

    #[test]
    fn same_ipv6_app_proto_merges_across_ports_and_collapses_duplicates() {
        let ip = "2606:4700:3034::6815:4161";
        let all = vec![
            conn("firefox", 40001, ip, 443, ConnProto::Tcp, 2000, true),
            conn("firefox", 40002, ip, 8443, ConnProto::Tcp, 2100, true),
            conn("firefox", 40003, ip, 9443, ConnProto::Tcp, 2200, true),
            // Byte-identical socket, older observation: must collapse into
            // the newest one and never inflate the count.
            conn("firefox", 40002, ip, 8443, ConnProto::Tcp, 1500, false),
        ];
        let idxs: Vec<usize> = (0..all.len()).collect();
        let groups = EndpointGroup::build(&idxs, &all);
        assert_eq!(groups.len(), 1, "same IPv6 + app + proto = ONE row");
        let g = &groups[0];
        assert_eq!(g.sockets(), 3, "3 unique sockets, duplicate collapsed");
        assert_eq!(g.live(), 3);
        // Newest socket is the representative (its port shows on the row).
        assert_eq!(g.rep().remote_port, 9443);
        assert_eq!(g.last_seen(), 2200);
        assert_eq!(g.key(), "firefox|2606:4700:3034::6815:4161|TCP");
        // Row key carries no port.
        assert!(!g.key().contains(":443"));
    }

    #[test]
    fn different_protocols_stay_separate_rows() {
        let ip = "104.21.65.97";
        let all = vec![
            conn("brave", 40001, ip, 443, ConnProto::Tcp, 2000, true),
            conn("brave", 40002, ip, 443, ConnProto::Udp, 2000, true),
        ];
        let idxs: Vec<usize> = (0..all.len()).collect();
        let groups = EndpointGroup::build(&idxs, &all);
        assert_eq!(groups.len(), 2, "TCP and UDP to one IP = two rows");
        assert!(groups.iter().any(|g| g.key().ends_with("|TCP")));
        assert!(groups.iter().any(|g| g.key().ends_with("|UDP")));
    }

    #[test]
    fn same_ip_under_two_apps_stays_two_rows() {
        let ip = "172.67.161.152";
        let all = vec![
            conn("firefox", 40001, ip, 443, ConnProto::Tcp, 2000, true),
            conn("chrome", 40002, ip, 443, ConnProto::Tcp, 2000, true),
        ];
        let idxs: Vec<usize> = (0..all.len()).collect();
        let groups = EndpointGroup::build(&idxs, &all);
        assert_eq!(groups.len(), 2, "per-app attribution is preserved");
        assert!(groups.iter().any(|g| g.key() == "firefox|172.67.161.152|TCP"));
        assert!(groups.iter().any(|g| g.key() == "chrome|172.67.161.152|TCP"));
    }

    #[test]
    fn hover_lists_every_unique_socket_once_with_both_timestamps() {
        let ip = "2606:4700:3034::ac43:a198";
        let all = vec![
            conn("firefox", 40001, ip, 443, ConnProto::Tcp, 5000, true),
            conn("firefox", 40002, ip, 8443, ConnProto::Tcp, 4000, false),
            conn("firefox", 40001, ip, 443, ConnProto::Tcp, 3000, false), // dup
        ];
        let idxs: Vec<usize> = (0..all.len()).collect();
        let groups = EndpointGroup::build(&idxs, &all);
        assert_eq!(groups.len(), 1);
        let g = &groups[0];
        let detail = g.hover_detail(g.rep(), false);
        // Each unique local port appears exactly once (the duplicate's
        // older line must not exist).
        assert_eq!(detail.matches("192.168.1.23:40001 →").count(), 1);
        assert_eq!(detail.matches("192.168.1.23:40002 →").count(), 1);
        // Remote ports are visible in details (not as extra rows).
        assert!(detail.contains(&format!("{ip}:443")));
        assert!(detail.contains(&format!("{ip}:8443")));
        // Both timestamps present (absolute + relative) per socket.
        assert!(detail.contains("first ") && detail.contains("last "));
        // All-ended vs partially live summaries.
        assert_eq!(g.live(), 1);
        let all_ended = vec![conn("firefox", 40001, ip, 443, ConnProto::Tcp, 1000, false)];
        let groups2 = EndpointGroup::build(&[0], &all_ended);
        assert_eq!(groups2[0].live(), 0);
        assert!(groups2[0].hover_detail(groups2[0].rep(), false).contains("all ended"));
    }
}
