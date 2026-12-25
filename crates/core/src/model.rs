use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

// ---------------------------------------------------------------------------
// Compact connection-record building blocks (efficiency plan B6)
// ---------------------------------------------------------------------------

/// Interned, cheaply-cloned string. Thousands of connection rows repeat the
/// same process names, IPs, countries and owners; one heap allocation per
/// distinct value is shared by every row (and every snapshot/pin copy) via
/// `Arc`. Behaves like `str` for reads (`Deref`, `as_str`, `Display`) and
/// compares directly against `&str` / `String` so call sites stay natural.
#[derive(Clone, Eq)]
pub struct SharedStr(Arc<str>);

/// Process-wide interner. Bounded (cleared on overflow) so a pathological
/// hostname churn can't grow it without limit; cleared values simply get a
/// fresh allocation next time they are seen.
static STR_INTERN: OnceLock<Mutex<std::collections::HashSet<Arc<str>>>> = OnceLock::new();
const STR_INTERN_CAP: usize = 8192;

impl SharedStr {
    /// Intern `s` (one allocation per distinct value, shared afterwards).
    pub fn new(s: &str) -> Self {
        let pool = STR_INTERN.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
        if let Ok(mut g) = pool.lock() {
            if let Some(hit) = g.get(s) {
                return Self(hit.clone());
            }
            if g.len() >= STR_INTERN_CAP {
                g.clear();
            }
            let a: Arc<str> = Arc::from(s);
            g.insert(a.clone());
            return Self(a);
        }
        Self(Arc::from(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for SharedStr {
    fn default() -> Self {
        Self(Arc::from(""))
    }
}

impl std::ops::Deref for SharedStr {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for SharedStr {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SharedStr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Debug for SharedStr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0, f)
    }
}

impl std::hash::Hash for SharedStr {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialEq for SharedStr {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl PartialEq<&str> for SharedStr {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}
impl PartialEq<str> for SharedStr {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}
impl PartialEq<String> for SharedStr {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}
impl PartialEq<SharedStr> for &str {
    fn eq(&self, other: &SharedStr) -> bool {
        *self == other.as_str()
    }
}
impl PartialEq<SharedStr> for String {
    fn eq(&self, other: &SharedStr) -> bool {
        self.as_str() == other.as_str()
    }
}
impl PartialOrd for SharedStr {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for SharedStr {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl From<&str> for SharedStr {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}
impl From<String> for SharedStr {
    fn from(s: String) -> Self {
        Self::new(&s)
    }
}
impl From<&String> for SharedStr {
    fn from(s: &String) -> Self {
        Self::new(s)
    }
}
impl From<SharedStr> for String {
    fn from(s: SharedStr) -> Self {
        s.as_str().to_string()
    }
}

impl Serialize for SharedStr {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for SharedStr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::new(&s))
    }
}

/// Fixed-vocabulary connection labels stored as one byte instead of a heap
/// `String`. Wire/serde form stays the exact historical string; `as_str()`,
/// `Display` and direct `== "…"` comparisons keep every call site natural.
macro_rules! conn_label_enum {
    ($name:ident, default = $def:ident, { $($variant:ident => $label:expr),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }
        impl Default for $name {
            fn default() -> Self { Self::$def }
        }
        impl $name {
            pub const fn as_str(&self) -> &'static str {
                match self { $(Self::$variant => $label),+ }
            }
            pub fn from_label(s: &str) -> Self {
                match s { $($label => Self::$variant),+, _ => Self::$def }
            }
        }
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool { self.as_str() == *other }
        }
        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool { self.as_str() == other }
        }
        impl PartialEq<String> for $name {
            fn eq(&self, other: &String) -> bool { self.as_str() == other.as_str() }
        }
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                Ok(Self::from_label(&s))
            }
        }
    };
}

conn_label_enum!(ConnProto, default = Tcp, { Tcp => "TCP", Udp => "UDP" });
conn_label_enum!(ConnDirection, default = Unknown, {
    Outbound => "outbound", Inbound => "inbound", Unknown => "",
});
conn_label_enum!(ConnScope, default = Undefined, {
    Global => "global",
    SiteLocal => "site-local",
    LinkLocal => "link-local",
    LocalMulticast => "local-multicast",
    HostLocal => "host-local",
    GlobalMulticast => "global-multicast",
    Invalid => "invalid",
    Undefined => "undefined",
});
conn_label_enum!(ConnDomainSource, default = None, {
    None => "", Ptr => "ptr", Dns => "dns", DnsMem => "dns-mem", Sni => "sni",
});
conn_label_enum!(ConnNameProto, default = None, {
    None => "", Tls => "tls", Quic => "quic",
});

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlSessionLease {
    pub session_id: String,
    pub server_id: String,
    pub client_id: String,
    pub client_name: String,
    #[serde(default)]
    pub client_public_key: String,
    pub reserved_client_ip: String,
    pub server_internal_ip: String,
    #[serde(default)]
    pub reserved_client_ipv6: Option<String>,
    #[serde(default)]
    pub server_internal_ipv6: Option<String>,
    pub authenticated_at_unix: u64,
    pub last_seen_unix: u64,
    pub expires_at_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerSummary {
    pub server_id: String,
    pub name: String,
    pub country_code: String,
    pub country_name: String,
    pub endpoint: String,
    #[serde(default)]
    pub wireguard_endpoint: String,
    #[serde(default)]
    pub openvpn_endpoint: Option<String>,
    pub masked_endpoint: String,
    pub listen_port: u16,
    pub has_password: bool,
    pub last_seen_unix: u64,
    pub public_key: String,
    pub online: bool,
    pub cooldown_until_unix: Option<u64>,
    pub last_message: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionPhase {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Cooldown,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VpnProtocol {
    WireGuard,
    OpenVPN,
    /// Legacy PPTP (MS-CHAPv2). Weak crypto — compatibility only.
    Pptp,
    /// Outline access keys (Shadowsocks-based).
    Outline,
    /// Plain proxy endpoint (SOCKS4 / SOCKS5 / HTTP / HTTPS). Not a VPN
    /// tunnel: forwards app traffic without a virtual interface.
    Proxy,
}

impl VpnProtocol {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::WireGuard => "WireGuard",
            Self::OpenVPN => "OpenVPN",
            Self::Pptp => "PPTP",
            Self::Outline => "Outline",
            Self::Proxy => "Proxy",
        }
    }

    /// Prefix used in `ActiveConnection.server_id` for imported profiles.
    pub fn profile_id_prefix(self) -> &'static str {
        match self {
            Self::WireGuard => "wg_",
            Self::OpenVPN => "ovpn_",
            Self::Pptp => "pptp_",
            Self::Outline => "outline_",
            Self::Proxy => "proxy_",
        }
    }
}

/// Right-pane protocol selector. Tor lives here as a first-class option
/// alongside the imported-profile protocols. "Proxy" is one umbrella entry
/// (not a VPN tunnel); the SOCKS4 / SOCKS5 / HTTP / HTTPS kind is picked in
/// a sub-dropdown inside the Proxy panel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VpnUiProtocol {
    #[default]
    Tor,
    OpenVPN,
    WireGuard,
    Pptp,
    Outline,
    Proxy,
}

impl VpnUiProtocol {
    pub const ALL: [VpnUiProtocol; 6] = [
        VpnUiProtocol::Tor,
        VpnUiProtocol::WireGuard,
        VpnUiProtocol::OpenVPN,
        VpnUiProtocol::Proxy,
        VpnUiProtocol::Outline,
        VpnUiProtocol::Pptp,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Tor => "Tor",
            Self::OpenVPN => "OpenVPN",
            Self::WireGuard => "WireGuard",
            Self::Pptp => "PPTP",
            Self::Outline => "Outline",
            Self::Proxy => "Proxy",
        }
    }

    pub fn as_pref(self) -> &'static str {
        match self {
            Self::Tor => "tor",
            Self::OpenVPN => "openvpn",
            Self::WireGuard => "wireguard",
            Self::Pptp => "pptp",
            Self::Outline => "outline",
            Self::Proxy => "proxy",
        }
    }

    pub fn from_pref(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "tor" => Self::Tor,
            "wireguard" | "wg" => Self::WireGuard,
            "pptp" => Self::Pptp,
            "outline" | "ss" => Self::Outline,
            "proxy" | "socks" | "socks4" | "socks5" | "http-proxy" => Self::Proxy,
            _ => Self::OpenVPN,
        }
    }

}

#[cfg(test)]
mod ui_protocol_tests {
    use super::*;

    /// The protocol dropdown renders `VpnUiProtocol::ALL` verbatim — this
    /// locks the Proxy umbrella entry (and its position after Outline) so
    /// a refactor can't silently drop it from the UI.
    #[test]
    fn dropdown_lists_proxy_umbrella() {
        let names: Vec<&str> = VpnUiProtocol::ALL.iter().map(|p| p.display_name()).collect();
        assert_eq!(names, ["Tor", "WireGuard", "OpenVPN", "Proxy", "Outline", "PPTP"]);
        assert_eq!(VpnUiProtocol::from_pref("proxy"), VpnUiProtocol::Proxy);
        assert_eq!(VpnUiProtocol::from_pref("socks5"), VpnUiProtocol::Proxy);
        assert_eq!(VpnUiProtocol::Proxy.as_pref(), "proxy");
        assert_eq!(VpnProtocol::Proxy.display_name(), "Proxy");
        assert_eq!(VpnProtocol::Proxy.profile_id_prefix(), "proxy_");
    }
}

/// Full GeoIP resolution of a Tor exit node, parsed from the ip-api.com
/// `/json/` response. All fields are optional because the upstream API may
/// omit some (e.g. city for some exit relays) or return an error status.
///
/// This is stored separately from `ActiveConnection.country_code` (which only
/// carries the ISO-2 code used by the globe renderer / flag lookup) so the
/// right-pane Tor card can render the full human-readable location details
/// without touching the globe animation logic.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TorExitInfo {
    /// The exit node's public IP address (ip-api "query" field). Usually IPv4.
    pub ip: String,
    /// Public IPv6 address when dual-stack is available (empty if none / unreachable).
    #[serde(default)]
    pub ipv6: String,
    /// ISO-3166 alpha-2 country code, e.g. "DE" (ip-api "countryCode").
    pub country_code: String,
    /// Human-readable country name, e.g. "Germany" (ip-api "country").
    pub country: String,
    /// ISO 3166-2 region code, e.g. "BY" (ip-api "region").
    pub region_code: String,
    /// Human-readable region/state name, e.g. "Bavaria" (ip-api "regionName").
    pub region: String,
    /// City name, e.g. "Munich" (ip-api "city").
    pub city: String,
    /// Postal/ZIP code (ip-api "zip"). Often empty outside the US.
    pub zip: String,
    /// Latitude (ip-api "lat").
    pub lat: f64,
    /// Longitude (ip-api "lon").
    pub lon: f64,
    /// IANA timezone, e.g. "Europe/Berlin" (ip-api "timezone").
    pub timezone: String,
    /// ISP / ASN organization name (ip-api "isp").
    pub isp: String,
    /// Organization (ip-api "org"). Often overlaps with isp.
    pub org: String,
    /// AS number and name, e.g. "AS3320 Deutsche Telekom AG" (ip-api "as").
    pub as_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActiveConnection {
    pub server_id: String,
    pub server_name: String,
    pub endpoint: String,
    pub protocol: VpnProtocol,
    pub phase: ConnectionPhase,
    pub connected_at_unix: Option<u64>,
    pub attempt_count: u32,
    pub session_id: Option<String>,
    pub reserved_client_ip: Option<String>,
    pub server_internal_ip: Option<String>,
    #[serde(default)]
    pub tunnel_profile_path: Option<String>,
    /// ISO-3166 country code for the active connection's exit location.
    /// Populated for normal servers from the discovery list, and for the Tor
    /// transport from the GeoIP lookup of the exit node (e.g. "DE", "US").
    /// Stored separately from server_name so the globe renderer and UI flag
    /// lookups can read it directly instead of parsing a display string.
    #[serde(default)]
    pub country_code: Option<String>,
    /// Full GeoIP details for the Tor exit node (city, region, ISP, lat/lon,
    /// etc.). Only populated for the Tor transport. The globe animation does
    /// NOT use this — it still reads `country_code` → centroid — this is
    /// purely for the right-pane Tor card detail display.
    #[serde(default)]
    pub tor_exit_info: Option<TorExitInfo>,
    pub cooldown_until_unix: Option<u64>,
    pub last_status_unix: Option<u64>,
}

/// One live OS-level connection attributed to a remote endpoint, as shown
/// on the connection-geolocation globe layer and in the app-centric
/// "Live connections" hierarchy (App → Domain → IPv4/IPv6).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConnGeoConn {
    /// Stable 5-tuple flow id (`tcp-10.0.0.2-51234-93.184.216.34-443`).
    #[serde(default)]
    pub id: String,
    /// Owning process image name, e.g. `"chrome.exe"`.
    pub process: SharedStr,
    /// Friendly app name when an installed desktop entry was matched
    /// (e.g. `"Brave"`), else empty and the UI falls back to `process`.
    #[serde(default)]
    pub app_name: SharedStr,
    /// Canonical executable path when known (Linux `/proc/<pid>/exe`).
    #[serde(default)]
    pub exe_path: SharedStr,
    /// Resolved absolute app icon path (`.png`/`.svg`), empty when no
    /// exact icon could be found. Resolution is XDG + `.desktop` + Flatpak.
    #[serde(default)]
    pub icon_path: SharedStr,
    pub pid: u32,
    /// `"TCP"` or `"UDP"`.
    pub proto: ConnProto,
    /// Local socket address (useful for the app hierarchy detail rows).
    #[serde(default)]
    pub local_ip: SharedStr,
    #[serde(default)]
    pub local_port: u16,
    pub remote_ip: SharedStr,
    pub remote_port: u16,
    /// 4 or 6 — explicit so IPv4 and IPv6 render side by side under the
    /// same domain without parsing the address string.
    #[serde(default)]
    pub ip_version: u8,
    /// Portmaster-style IP scope name: `global`, `site-local`,
    /// `link-local`, `local-multicast`, `host-local`, `global-multicast`.
    #[serde(default)]
    pub scope: ConnScope,
    /// `"outbound"` or `"inbound"`. Socket snapshots are outbound by
    /// construction (remote peer); kept explicit for Portmaster parity.
    #[serde(default)]
    pub direction: ConnDirection,
    /// Reverse-DNS hostname when one resolves (domain-based connection).
    /// Empty for bare-IP connections.
    #[serde(default)]
    pub domain: SharedStr,
    /// Where `domain` came from: `""` (none), `"ptr"` (reverse DNS),
    /// `"dns"` (local DNS-answer correlation — the site actually queried),
    /// `"sni"` (the ClientHello this socket actually sent).
    #[serde(default)]
    pub domain_source: ConnDomainSource,
    /// Transport the ClientHello arrived on when `domain_source == "sni"`:
    /// `"tls"` (TCP) or `"quic"` (HTTP/3 Initial, decrypted).
    #[serde(default)]
    pub name_proto: ConnNameProto,
    /// Suspected service/CDN owner, e.g. `"Cloudflare"`. Empty if unknown.
    #[serde(default)]
    pub service: SharedStr,
    /// Owner org from the ASN/geo lookup. Empty if unknown.
    #[serde(default)]
    pub isp: SharedStr,
    /// ASN number from the offline ASN database (0 when unknown).
    #[serde(default)]
    pub asn: u32,
    /// ASN organization (e.g. `"CLOUDFLARENET"`), empty when unknown.
    #[serde(default)]
    pub as_org: SharedStr,
    /// True when the GeoIP backend (or the bundled anycast table) marks
    /// this address as anycast. Mirrors Portmaster: country becomes `"__"`
    /// and the UI displays `Anycast` instead of a flag.
    #[serde(default)]
    pub anycast: bool,
    /// True when this flow went to a browser's own secure resolver
    /// (Chromium "Secure DNS" / Firefox TRR / DoT). Such lookups never
    /// reach the system resolver, so the hostname stays unknown unless
    /// browser DNS is routed through ZeroNode.
    #[serde(default)]
    pub secure_dns: bool,
    /// Provider label of the secure resolver ("Cloudflare", "Quad9",
    /// "DNS-over-TLS", …). Empty when [`Self::secure_dns`] is false.
    #[serde(default)]
    pub secure_dns_provider: String,
    /// Geo fields carried per-connection (not only per-pin) so the
    /// app/domain/IP hierarchy and the session history stay self-contained
    /// after a pin disappears. `country_code` is `"__"` for anycast.
    #[serde(default)]
    pub country_code: SharedStr,
    #[serde(default)]
    pub country: SharedStr,
    #[serde(default)]
    pub city: SharedStr,
    #[serde(default)]
    pub region: SharedStr,
    #[serde(default)]
    pub lat: f64,
    #[serde(default)]
    pub lon: f64,
    /// True when grouped by resolved domain, false when bare IP.
    #[serde(default)]
    pub is_domain: bool,
    /// Best-effort OS attribution: true when the owning process runs as
    /// the system (Linux: uid 0; Windows: pid 0/4 or well-known system
    /// image). User apps — browsers included — are false. Heuristic,
    /// documented per OS; shown as a "system" tag, never used for policy.
    #[serde(default)]
    pub system: bool,
    /// Bytes received on this socket (download), from TCP_INFO via
    /// netlink sock_diag (Linux, same-uid sockets). `None` for UDP or
    /// when the kernel wouldn't disclose it.
    #[serde(default)]
    pub rx_bytes: Option<u64>,
    /// Bytes acknowledged on this socket (upload). Same source/limits.
    #[serde(default)]
    pub tx_bytes: Option<u64>,
    /// First time this flow was observed during the current app session.
    #[serde(default)]
    pub first_seen_unix: u64,
    /// Most recent scan that observed this flow.
    #[serde(default)]
    pub last_seen_unix: u64,
    /// True while the flow is present in the latest scan; false once the
    /// socket closed (the session ledger keeps the record).
    #[serde(default)]
    pub active: bool,
    /// True when no usable geolocation exists (LAN, anycast, or a global
    /// geo miss). Such rows never become globe pins and render without a
    /// country flag.
    #[serde(default)]
    pub unplaced: bool,
}

/// One connection-map pin: all live connections sharing a geolocation.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConnGeoDot {
    pub lat: f64,
    pub lon: f64,
    /// ISO-3166 alpha-2 country code, e.g. `"DE"`.
    pub country_code: String,
    pub country: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub region: String,
    /// Total live connections at this pin (drives the count badge).
    pub count: u32,
    /// Capped detail list for the hover tooltip (up to 8, hottest first).
    #[serde(default)]
    pub conns: Vec<ConnGeoConn>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ClientSnapshot {
    pub servers: Arc<Vec<ServerSummary>>,
    pub active_connection: Option<ActiveConnection>,
    pub notice: Option<String>,
    pub last_refresh_unix: u64,
    #[serde(default)]
    pub local_server_active: bool,
    #[serde(default)]
    pub local_server_peers: u32,
    #[serde(default)]
    pub local_server_port: u16,
    #[serde(default)]
    pub local_server_public_key: String,
    #[serde(default)]
    pub local_server_selected_ipv4: Vec<String>,
    #[serde(default)]
    pub local_server_selected_ipv6: Vec<String>,
    /// The user's real (non-Tor) public IP and full GeoIP details, refreshed
    /// on startup and every 5 minutes by the backend. Always populated via a
    /// direct ip-api.com lookup (NOT through Tor) so the right-pane "IP
    /// Details" card has something to display the moment the UI opens, even
    /// before the user has clicked any "Connect" button.
    ///
    /// `None` until the first lookup succeeds — typically <2s after startup.
    #[serde(default)]
    pub local_ip_info: Option<TorExitInfo>,
    /// Unix timestamp of the most recent local-IP refresh, surfaced in the
    /// UI as an "updated 12s ago" hint next to the IP Details card.
    #[serde(default)]
    pub local_ip_refresh_unix: u64,
    /// True once we've scheduled the connection attempt to add the system
    /// route (`0.0.0.0/0`) via the tun2proxy/Wintun adapter. This requires
    /// Administrator; we let the user opt in separately instead of forcing
    /// elevation at connect time (which used to silently kill the process
    /// when UAC was declined).
    #[serde(default)]
    pub tor_system_route_active: bool,
    /// True once transparent Tor (TransPort/DNSPort + iptables, no TUN) is
    /// enforced for the selected apps. Unlike the system route, NOTHING
    /// system-wide changes in this mode — non-selected apps stay direct.
    #[serde(default)]
    pub tor_trans_active: bool,
    /// True once hard isolation via network namespace (`zn-iso`, no TUN) is
    /// enforced. Strongest mode: isolated apps live in a netns with no
    /// physical interface and no default route (kill switch built in).
    #[serde(default)]
    pub tor_netns_active: bool,
    /// Local Tor SOCKS5 listener port while a Tor session is active.
    /// Surfaced so the UI can show `127.0.0.1:<port>` even after `endpoint`
    /// is rewritten to the exit node's public IP for the GeoIP card.
    #[serde(default)]
    pub tor_socks_port: Option<u16>,
    /// Real tunnel operation progress in `[0.0, 1.0]`. Updated by the backend
    /// as connect/disconnect stages complete (not a time-based fake bar).
    #[serde(default)]
    pub op_progress: f32,
    /// Human label for the current progress stage (e.g. "Starting SOCKS…").
    #[serde(default)]
    pub op_progress_label: Option<String>,
    /// `"connect"`, `"disconnect"`, or empty when idle.
    #[serde(default)]
    pub op_progress_kind: Option<String>,
    /// Display percentage (0..100) as a SINGLE source of truth for every
    /// `%` readout. `None` = derive from `op_progress` fill. Set when the
    /// fill reserves headroom (Tor bootstrap maps 0..100% onto 5..80% of
    /// the bar) so the sidebar label and the globe `%` can never disagree.
    #[serde(default)]
    pub op_progress_pct: Option<f32>,
    /// Bumped on every successful public-IP refresh so the UI can force a
    /// globe pan/tilt to the current location even when the IP is unchanged.
    #[serde(default)]
    pub globe_pan_token: u64,
    /// Installed size (bytes) of the offline IP-database addon (DB-IP City
    /// Lite). `None` = not installed. Set by the backend after in-app
    /// install/uninstall; the UI renders + toggles from this.
    #[serde(default)]
    pub ipdb_installed_bytes: Option<u64>,
    /// Live connection-geolocation pins for the globe layer. Populated by
    /// the backend scanner while the feature is enabled; empty otherwise.
    #[serde(default)]
    pub conn_geo_dots: Arc<Vec<ConnGeoDot>>,
    /// Connection-map feature switch (mirrors the persisted pref).
    #[serde(default)]
    pub conn_geo_enabled: bool,
    /// Local DNS-answer correlator up (domain attribution beyond PTR).
    #[serde(default)]
    pub conn_dns_active: bool,
    /// Names currently correlated (IP → queried domain).
    #[serde(default)]
    pub conn_dns_names: usize,
    /// Forwarder state detail (`"listening, via …"`, `"needs admin …"`).
    #[serde(default)]
    pub conn_dns_note: String,
    /// Live connections with no usable geolocation (geo miss, offline DB
    /// absent, online budget spent). Shown in the Live window without pins
    /// so browsing/uploads are never silently dropped from the ledger.
    #[serde(default)]
    pub conn_geo_unresolved: Arc<Vec<ConnGeoConn>>,
    /// Full-session connection ledger: every connection observed since the
    /// app launched, live entries first, then recently closed entries.
    /// Includes LAN, anycast, and unplaced rows so the app-centric view can
    /// show a separate LAN section and never drop an application.
    #[serde(default)]
    pub conn_geo_session: Arc<Vec<ConnGeoConn>>,
    /// Bumped whenever the session ledger / pins change. The UI view-model
    /// cache keys on this so filtering/grouping runs once per scan, not per
    /// frame (efficiency plan F3).
    #[serde(default)]
    pub conn_geo_generation: u64,
    /// Rescan interval in minutes (mirrors the persisted pref).
    #[serde(default)]
    pub conn_geo_interval_min: u64,
    /// True while live mode scans whenever the connection set changes.
    #[serde(default = "live_default")]
    pub conn_geo_live: bool,
    /// Unix timestamp of the most recent connection scan.
    #[serde(default)]
    pub conn_geo_updated_unix: u64,
    /// Auto-IP-lookup master switch (mirrors the persisted pref).
    #[serde(default)]
    pub auto_ip_enabled: bool,
    /// Auto-IP-lookup interval in minutes (mirrors the persisted pref).
    #[serde(default)]
    pub auto_ip_interval_min: u64,
    /// Lookup once at startup (mirrors the persisted pref).
    #[serde(default)]
    pub auto_ip_on_startup: bool,
    /// Direct DNS: selected resolver provider id (`cloudflare`, `google`,
    /// `system`, `custom`, …). Mirrors the persisted pref.
    #[serde(default)]
    pub dns_provider: String,
    /// Direct DNS: encrypted transport (DoH) in use.
    #[serde(default)]
    pub dns_encrypted: bool,
    /// Direct DNS: custom server list (newline separated).
    #[serde(default)]
    pub dns_custom: String,
    /// Direct DNS: true while our resolver owns port 53 for the system.
    #[serde(default)]
    pub dns_takeover: bool,
    /// Direct DNS: honest failure detail (e.g. the watchdog restored the
    /// system resolver because ours stopped answering).
    #[serde(default)]
    pub dns_takeover_error: String,
    /// Direct DNS: queries seen by our resolver.
    #[serde(default)]
    pub dns_queries: u64,
    /// Direct DNS: queries answered successfully.
    #[serde(default)]
    pub dns_answered: u64,
    /// Direct DNS: queries that failed (no upstream answered).
    #[serde(default)]
    pub dns_failed: u64,
    /// Direct DNS: per-app scoped names learned (exact-domain matching).
    #[serde(default)]
    pub dns_scoped_names: usize,
    /// Direct DNS: browser secure DNS (Chromium Secure DNS / Firefox TRR)
    /// is kept from resolving behind our back, so browser flows reach the
    /// resolver we observe and get their real hostname.
    #[serde(default)]
    pub dns_block_secure_dns: bool,
    /// Direct DNS: the helper's bypass rules are actually installed.
    #[serde(default)]
    pub dns_bypass_blocked: bool,
    /// Direct DNS: honest failure detail from the bypass-rule install.
    #[serde(default)]
    pub dns_bypass_error: String,
    /// Connection map: the helper captures ClientHello names (the exact
    /// hostname each socket used).
    #[serde(default)]
    pub conn_sni_active: bool,
    /// Connection map: how many socket names are known.
    #[serde(default)]
    pub conn_sni_count: usize,
    /// systemd-resolved varlink tap (Portmaster-style OS-level resolver
    /// view): true while the tap is subscribed. Linux + systemd-resolved
    /// only.
    #[serde(default)]
    pub dns_resolver_tap: bool,
    /// DNS answers the tap stored since the helper started.
    #[serde(default)]
    pub dns_resolver_events: u64,
    /// Browser engine policy lock (managed policy files): Firefox/Chrome/
    /// Brave are forced onto the system resolver. True when every present
    /// engine is locked by our files.
    #[serde(default)]
    pub browser_policy: bool,
    /// Honest per-engine state line (locked / not installed / skipped /
    /// error), shown under the toggle.
    #[serde(default)]
    pub browser_policy_note: String,
}

fn live_default() -> bool {
    true
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ClientState {
    pub cooldowns: BTreeMap<String, CooldownEntry>,
    pub last_connected_server_id: Option<String>,
    #[serde(default)]
    pub last_tunnel_profile_path: Option<String>,
    #[serde(default)]
    pub last_active_connection: Option<ActiveConnection>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CooldownEntry {
    pub server_id: String,
    pub endpoint: String,
    pub until_unix: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ServerRuntimeSnapshot {
    pub started_at_unix: u64,
    pub connected_peers: u32,
    pub locked_down: bool,
    pub last_banner: Option<String>,
    pub sessions: Vec<RuntimeSessionSnapshot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeSessionSnapshot {
    pub session_id: String,
    pub client_id: String,
    pub client_name: String,
    pub client_public_key: String,
    pub remote_endpoint: String,
    pub reserved_client_ip: String,
    pub server_internal_ip: String,
    #[serde(default)]
    pub server_peer_config_path: Option<String>,
    pub authenticated_at_unix: u64,
    pub last_seen_unix: u64,
    pub expires_at_unix: u64,
}
