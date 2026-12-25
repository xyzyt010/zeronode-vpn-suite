//! Live connection-geolocation layer: OS socket snapshot → process
//! attribution → reverse-DNS domain classification → GeoIP resolution →
//! globe pins.
//!
//! Collection strategy (snapshot + budgeted enrichment, every N minutes):
//!
//! * **Socket table** — Linux reads `/proc/net/{tcp,tcp6,udp,udp6}` (TCP
//!   `ESTABLISHED` only; UDP with a real remote peer) and attributes inodes
//!   to PIDs via a single `/proc/<pid>/fd` sweep. Windows calls
//!   `GetExtendedTcpTable` / `GetExtendedUdpTable` with the `OWNER_PID`
//!   table classes (IPv4 + IPv6). No polling of short-lived flows is
//!   attempted — this is a snapshot collector by design.
//! * **Domain vs IP split** — each unique remote IP gets one cached reverse-
//!   DNS (PTR) lookup through a minimal UDP DNS client against the system
//!   resolvers. A hostname means *domain-based*; no hostname means *IP-based*.
//! * **Geo backend** — the same offline DB-IP stack the rest of the app uses
//!   (`try_open_geoip_stack`, City edition when installed) first; per-IP
//!   online lookup (`lookup_ip_geo`: ip-api → ipwho.is) only for misses,
//!   with a per-tick online budget so a cold cache can never flood the
//!   rate-limited endpoints. Results are cached by IP across scans.
//! * **Suspected service** — ASN-org + hostname heuristics (Cloudflare, AWS,
//!   Google, …) so a bare IP still reads as something meaningful.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use vpn_suite_core::model::{ConnGeoConn, ConnGeoDot};

/// One live socket before enrichment.
#[derive(Clone, Debug)]
struct RawConn {
    proto: &'static str,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    pid: u32,
    process: String,
    /// Full executable path (Linux `/proc/<pid>/exe`); empty when unknown.
    exe_path: String,
    /// `inbound` when the local port is a listening socket (accepted
    /// connection), `outbound` for client sockets, empty when unknown.
    direction: String,
    /// Runs-as-system heuristic (see model docs).
    system: bool,
    /// /proc socket inode (Linux): join key for netlink byte counters.
    inode: u64,
    /// TCP_INFO download bytes (Linux same-uid). None for UDP/unknown.
    rx_bytes: Option<u64>,
    /// TCP_INFO upload bytes (acknowledged). Same limits.
    tx_bytes: Option<u64>,
}

impl RawConn {
    /// Stable 5-tuple id (flow-first dedup key — userspace enriches each
    /// flow ONCE; repeats only bump byte counters). The kernel 5-tuple is
    /// direction-agnostic, so accepted sockets share their client's key
    /// and the two observations of one TCP connection collapse.
    fn flow_key(&self) -> String {
        crate::flow_inspect::flow_id(
            self.proto,
            &self.local_ip.to_string(),
            self.local_port,
            &self.remote_ip.to_string(),
            self.remote_port,
            false,
        )
    }
}

/// What one scan produces: placeable pins plus the live connections no
/// backend could geolocate (kept so the ledger never silently drops
/// browsing/uploads when geo misses).
#[derive(Clone, Debug, Default)]
pub struct ScanResult {
    pub dots: Vec<ConnGeoDot>,
    pub unresolved: Vec<ConnGeoConn>,
    /// Every live connection from this scan, fully enriched (app, icon,
    /// domain, scope, geo, ASN, anycast). This is the app-centric view's
    /// source of truth; `dots` remains the globe's grouped projection.
    pub all: Vec<ConnGeoConn>,
    /// Flow-first ledger for this scan (no behaviour change — counters for
    /// the `conn scan:` line proving userspace touches each flow once).
    pub flows_new: usize,
    pub flows_repeat: usize,
}

/// Geo detail cached per remote IP across scans (one lookup per IP ever —
/// online re-resolution only happens for previously-unresolved IPs).
#[derive(Clone, Debug, Default)]
struct CachedGeo {
    country_code: String,
    country: String,
    city: String,
    region: String,
    lat: f64,
    lon: f64,
    isp: String,
    asn: u32,
    as_org: String,
    /// MaxMind `traits.is_anycast` (or bundled fallback).
    anycast: bool,
    /// Last time this entry was hit (LRU eviction when the cap is reached).
    last_used: u64,
}

/// Max cached geo IPs (efficiency plan B5): bounds long-session RAM. On
/// overflow the least-recently-used HALF is dropped (amortized O(1) per
/// insert, no thrash); dropped IPs simply re-resolve when seen again.
const MAX_GEO_IPS: usize = 4096;
/// Max cached PTR results; same batch-LRU policy (was a full clear).
const MAX_PTR_ENTRIES: usize = 2048;

/// Cross-scan caches. Shared behind a Mutex (B7): the scan task locks per
/// lookup — the whole map is never cloned in/out of a scan again.
#[derive(Clone, Default)]
pub struct GeoCache {
    ip_geo: HashMap<IpAddr, CachedGeo>,
    /// PTR result + last-hit unix (LRU eviction keeps recent names).
    ptr: HashMap<IpAddr, (Option<String>, u64)>,
    /// Online-geo token bucket: refills to `ONLINE_PER_MINUTE` every 60 s
    /// window. Per-minute (not per-tick) so 15 s live mode can never trip
    /// the 45/min ip-api limit no matter how fast scans run.
    online_left: usize,
    online_window_start_unix: u64,
    /// Flow-first ledger (Phase 0.3 measurement rig — no behaviour change):
    /// `flowID → first-seen unix`. New 5-tuples are the only ones that hit
    /// attribution/enrichment; repeats only bump byte counters. Bounded
    /// (5k, oldest-first eviction) so a busy host can't grow it.
    flow_seen: HashMap<String, u64>,
    /// Cumulative counters for the `conn scan:` ledger: new vs repeat flows,
    /// domain-source split, and PID-hint hits (expected ~0 until the eBPF /
    /// capture path feeds hints — the baseline the later phases improve).
    pub flows_new_total: u64,
    pub flows_repeat_total: u64,
    pub domain_ptr_total: u64,
    pub domain_sni_total: u64,
    pub domain_dns_total: u64,
    pub domain_none_total: u64,
    pub hint_hit_total: u64,
}

impl GeoCache {
    /// Cached geo IP count (perf readout).
    pub fn ip_geo_len(&self) -> usize {
        self.ip_geo.len()
    }

    /// Insert with the batch-LRU cap (evict the oldest half on overflow).
    fn insert_geo(&mut self, ip: IpAddr, geo: CachedGeo) {
        self.ip_geo.insert(ip, geo);
        if self.ip_geo.len() > MAX_GEO_IPS {
            let mut ages: Vec<(IpAddr, u64)> = self
                .ip_geo
                .iter()
                .map(|(ip, g)| (*ip, g.last_used))
                .collect();
            ages.sort_by_key(|(_, t)| *t);
            let drop_n = ages.len().saturating_sub(MAX_GEO_IPS / 2);
            for (ip, _) in ages.into_iter().take(drop_n) {
                self.ip_geo.remove(&ip);
            }
        }
    }

    /// PTR insert with the same batch-LRU cap.
    fn insert_ptr(&mut self, ip: IpAddr, name: Option<String>) {
        self.ptr.insert(ip, (name, unix_secs()));
        if self.ptr.len() > MAX_PTR_ENTRIES {
            let mut ages: Vec<(IpAddr, u64)> =
                self.ptr.iter().map(|(ip, (_, t))| (*ip, *t)).collect();
            ages.sort_by_key(|(_, t)| *t);
            let drop_n = ages.len().saturating_sub(MAX_PTR_ENTRIES / 2);
            for (ip, _) in ages.into_iter().take(drop_n) {
                self.ptr.remove(&ip);
            }
        }
    }
}


/// Socket owners the root helper reported (local port → process name).
/// The unprivileged GUI sweep cannot read `/proc/<pid>/fd` of root-owned
/// processes (sshd, the DHCP client, …), so those sockets fall back to this
/// map — which is why helper-daemon setups name *every* process, not just
/// the current user's.
static HELPER_OWNERS: std::sync::OnceLock<
    std::sync::Mutex<HashMap<u16, String>>,
> = std::sync::OnceLock::new();

/// Install the helper-reported owners (replaces the previous map).
pub fn set_helper_owners(map: HashMap<u16, String>) {
    let slot = HELPER_OWNERS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    if let Ok(mut guard) = slot.lock() {
        *guard = map;
    }
}

/// Look up a local port in the helper-reported owners.
fn helper_owner(port: u16) -> Option<String> {
    let guard = HELPER_OWNERS.get()?.lock().ok();
    guard.and_then(|g| g.get(&port).cloned())
}

/// How many helper-reported owners are known (status line).
pub fn helper_owner_count() -> usize {
    HELPER_OWNERS
        .get()
        .and_then(|g| g.lock().ok().map(|m| m.len()))
        .unwrap_or(0)
}

/// Max online geo lookups per rolling 60 s window (stays under ip-api's
/// 45/min even with live 15 s scans + cold cache).
const ONLINE_PER_MINUTE: usize = 40;
/// Refill + spend one online-geo token. False when the current 60 s window
/// is spent (caller treats the IP as unresolvable this tick — it lands in
/// the unresolved ledger, never dropped).
fn take_online_token(left: &mut usize, window_start_unix: &mut u64) -> bool {
    let now = unix_secs();
    if *window_start_unix == 0 || now.saturating_sub(*window_start_unix) >= 60 {
        *window_start_unix = now;
        *left = ONLINE_PER_MINUTE;
    }
    if *left == 0 {
        return false;
    }
    *left -= 1;
    true
}

/// Lock the shared geo cache, recovering from poisoning (a panicking scan
/// must never wedge every later scan).
fn lock_geo_cache(cache: &std::sync::Mutex<GeoCache>) -> std::sync::MutexGuard<'_, GeoCache> {
    cache.lock().unwrap_or_else(|e| e.into_inner())
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Human transfer counter (`12.4 MB`, `860 KB`, `—` when unknown).
pub fn format_bytes(bytes: Option<u64>) -> String {
    let Some(n) = bytes else {
        return String::from("—");
    };
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Max sockets processed per scan (pathological guard; normal hosts see <300).
const MAX_CONNS: usize = 3000;
/// Cap on the unresolved ledger per scan (bounds snapshot/IPC size).
const MAX_UNRESOLVED: usize = 200;
/// Stored connections per pin. The hover card previews 8; the Live
/// Connections window pages through all stored here.
const CONNS_PER_DOT: usize = 40;

// ---------------------------------------------------------------------------
// Entry point (backend tick)
// ---------------------------------------------------------------------------

/// Snapshot the OS socket table and resolve it into globe pins plus the
/// unresolved ledger. Cheap by construction: one procfs sweep (or two
/// syscalls on Windows) + one netlink dump for byte counters, cached PTR +
/// geo per unique IP, per-minute-budgeted online lookups.
///
/// `scoped_names` is the per-app DNS table (`app → ip → domain`) learned by
/// our resolver: the domain an app actually queried wins over a global
/// guess, which is what makes the attribution exact (Portmaster's
/// app-scoped `ip_info`).
pub async fn scan_and_resolve(
    geoip: Option<&Arc<vpn_suite_core::geoip::GeoIpStack>>,
    cache: &std::sync::Mutex<GeoCache>,
    dns_names: &HashMap<IpAddr, (String, &'static str)>,
    scoped_names: &HashMap<String, HashMap<IpAddr, String>>,
    sni: Option<&crate::sni::SniMap>,
) -> ScanResult {
    use vpn_suite_core::model::{
        ConnDomainSource, ConnGeoConn, ConnGeoDot, ConnNameProto, ConnProto, ConnScope, SharedStr,
    };
    let lock = lock_geo_cache;
    let raw = tokio::task::spawn_blocking(snapshot_connections)
        .await
        .unwrap_or_default();
    if raw.is_empty() {
        return ScanResult::default();
    }
    // Unique global remote IPs needing PTR classification (LAN addresses
    // never get reverse DNS or GeoIP — they belong in their own section).
    let mut uniq: Vec<IpAddr> = raw
        .iter()
        .filter(|c| crate::flow_inspect::classify_ip(&c.remote_ip).is_global())
        .map(|c| c.remote_ip)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    uniq.truncate(512);
    resolve_ptrs(cache, &uniq).await;

    // Group key → pin. Numeric cluster key (0.1° cells) — no per-conn
    // format! allocation (B6).
    let mut groups: HashMap<(i32, i32, SharedStr), ConnGeoDot> = HashMap::new();
    let mut unresolved: Vec<ConnGeoConn> = Vec::new();
    let mut all: Vec<ConnGeoConn> = Vec::new();
    let mut flows_new: usize = 0;
    let mut flows_repeat: usize = 0;
    // Domain-source counters accumulated locally, flushed once (the cache
    // lock is never held across the per-conn attribution work).
    let mut d_ptr: u64 = 0;
    let mut d_sni: u64 = 0;
    let mut d_dns: u64 = 0;
    let mut d_none: u64 = 0;
    for rc in raw.into_iter().take(MAX_CONNS) {
        // Flow-first ledger: first time we see a 5-tuple it is NEW (the
        // only one that hits attribution/enrichment); repeats only bump
        // byte counters. Bounded 5k, batch oldest-first eviction.
        let fkey = rc.flow_key();
        let now = unix_secs();
        {
            let mut g = lock(cache);
            if g.flow_seen.contains_key(&fkey) {
                flows_repeat += 1;
                g.flows_repeat_total += 1;
                g.flow_seen.insert(fkey.clone(), now);
            } else {
                flows_new += 1;
                g.flows_new_total += 1;
                g.flow_seen.insert(fkey.clone(), now);
                if g.flow_seen.len() > 5000 {
                    // Drop the oldest 1000 in one pass (amortized O(1) per
                    // insert instead of a linear scan per overflow).
                    let mut ages: Vec<(String, u64)> =
                        g.flow_seen.iter().map(|(k, t)| (k.clone(), *t)).collect();
                    ages.sort_by_key(|(_, t)| *t);
                    for (k, _) in ages.into_iter().take(1000) {
                        g.flow_seen.remove(&k);
                    }
                }
            }
        }
        let ptr_name = {
            let mut g = lock(cache);
            match g.ptr.get_mut(&rc.remote_ip) {
                Some((name, t)) => {
                    *t = now;
                    name.clone().unwrap_or_default()
                }
                None => String::new(),
            }
        };
        // Domain priority (Portmaster order, and the reason their list is
        // never "amazon.com for every AWS box"):
        // 1. the ClientHello the socket actually sent (SNI) — exact, and
        //    resolver-independent (a browser using its own DoH still says
        //    the hostname),
        // 2. the app's OWN observed query (scoped table) — exact intent,
        // 3. the same SNI for any socket to that address:port,
        // 4. any globally observed answer (CDN-shared IP fallback),
        // 5. reverse DNS — LAST, because it describes whoever *owns* the
        //    IP, not the site the user is on.
        let app_scope = rc.process.to_lowercase();
        let scoped_hit = scoped_names
            .get(&app_scope)
            .and_then(|m| m.get(&rc.remote_ip))
            .cloned();
        let sni_exact = sni.and_then(|m| {
            m.lookup(rc.local_ip, rc.local_port, rc.remote_ip, rc.remote_port)
        });
        let sni_endpoint = sni.and_then(|m| m.lookup_endpoint(rc.remote_ip, rc.remote_port));
        let mut name_proto = ConnNameProto::None;
        let (domain, domain_source) = if let Some(hit) = sni_exact.as_ref() {
            name_proto = ConnNameProto::from_label(hit.proto);
            (hit.host.clone(), ConnDomainSource::Sni)
        } else if let Some(name) = scoped_hit {
            (name, ConnDomainSource::Dns)
        } else if let Some(hit) = sni_endpoint.as_ref() {
            name_proto = ConnNameProto::from_label(hit.proto);
            (hit.host.clone(), ConnDomainSource::Sni)
        } else if let Some(name) = scoped_names
            .get(crate::flow_inspect::ScopedIpTable::GLOBAL)
            .and_then(|m| m.get(&rc.remote_ip))
        {
            (name.clone(), ConnDomainSource::Dns)
        } else if let Some((seen, src)) = dns_names.get(&rc.remote_ip) {
            (seen.clone(), ConnDomainSource::from_label(src))
        } else if !ptr_name.is_empty() {
            // Reverse DNS is a statement about the IP owner, never about
            // the site — it is the last resort, and it is labelled as such.
            (ptr_name, ConnDomainSource::Ptr)
        } else {
            (String::new(), ConnDomainSource::None)
        };
        // Domain-source + scope counters (flushed once after the loop).
        match domain_source {
            ConnDomainSource::Ptr => d_ptr += 1,
            ConnDomainSource::Sni => d_sni += 1,
            ConnDomainSource::Dns | ConnDomainSource::DnsMem => d_dns += 1,
            _ => d_none += 1,
        };
        // Portmaster scope split: LAN/device scopes are listed in their own
        // section and never touch GeoIP; only global addresses are resolved.
        let scope = crate::flow_inspect::classify_ip(&rc.remote_ip);
        let is_domain = !domain.is_empty();
        let ip_version = match rc.remote_ip {
            IpAddr::V4(_) => 4u8,
            IpAddr::V6(_) => 6u8,
        };
        // Process attribution: the local sweep first, then the root
        // helper's owner map for the sockets it can see (root-owned
        // services), and "unknown" only when neither can name it.
        let process = if !rc.process.is_empty() {
            SharedStr::new(&rc.process)
        } else {
            match helper_owner(rc.local_port) {
                Some(name) => SharedStr::new(&name),
                None => SharedStr::new("unknown"),
            }
        };
        // Exact app icon + friendly name (XDG/.desktop/Flatpak), cached per
        // executable inside the resolver.
        let app = crate::app_icons::app_info(&process, &rc.exe_path);
        let icon_path = app
            .icon_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        // Browser secure DNS (Chromium "Secure DNS", Firefox TRR, DoT):
        // such lookups never reach the system resolver, so the hostname
        // stays unknown — say so honestly instead of showing a bare IP.
        // Our own resolver's encrypted upstream is not a bypass (that is
        // us talking to the provider), so our own process never counts.
        let secure = if matches!(
            rc.process.to_ascii_lowercase().as_str(),
            "vpn-client" | "vpn-client-slint"
        ) {
            None
        } else {
            crate::secure_dns::detect(&rc.remote_ip.to_string(), rc.remote_port, &domain)
        };
        let base = ConnGeoConn {
            id: fkey,
            process,
            app_name: SharedStr::new(&app.display_name),
            exe_path: SharedStr::new(&rc.exe_path),
            icon_path: SharedStr::new(&icon_path),
            pid: rc.pid,
            proto: ConnProto::from_label(rc.proto),
            local_ip: SharedStr::new(&rc.local_ip.to_string()),
            local_port: rc.local_port,
            remote_ip: SharedStr::new(&rc.remote_ip.to_string()),
            remote_port: rc.remote_port,
            ip_version,
            scope: ConnScope::from_label(scope.as_str()),
            direction: vpn_suite_core::model::ConnDirection::from_label(&rc.direction),
            domain: SharedStr::new(&domain),
            domain_source,
            name_proto,
            secure_dns: secure.is_some(),
            secure_dns_provider: secure.unwrap_or_default().to_string(),
            service: SharedStr::new(&suspect_service(&domain, "")),
            isp: SharedStr::default(),
            is_domain,
            system: rc.system,
            rx_bytes: rc.rx_bytes,
            tx_bytes: rc.tx_bytes,
            last_seen_unix: now,
            active: true,
            unplaced: true,
            ..Default::default()
        };
        if !scope.is_global() {
            // LAN / device-local: list-only, no flag, no pin, no GeoIP.
            all.push(base);
            continue;
        }
        let geo = resolve_geo(geoip, cache, rc.remote_ip).await;
        let Some(geo) = geo else {
            // No backend could place this IP — ledger it anyway (with any
            // domain/owner crumbs) instead of silently dropping live traffic.
            all.push(base.clone());
            if unresolved.len() < MAX_UNRESOLVED {
                unresolved.push(base);
            }
            continue;
        };
        let service = suspect_service(&base.domain, &geo.isp);
        let mut conn = ConnGeoConn {
            service: SharedStr::new(&service),
            isp: SharedStr::new(&geo.isp),
            asn: geo.asn,
            as_org: SharedStr::new(&geo.as_org),
            anycast: geo.anycast,
            country_code: SharedStr::new(&geo.country_code),
            country: SharedStr::new(&geo.country),
            city: SharedStr::new(&geo.city),
            region: SharedStr::new(&geo.region),
            unplaced: false,
            ..base
        };
        if conn.anycast {
            // Portmaster behaviour: anycast resets the country to `__` and
            // displays "Anycast" — no flag, no geographic pin.
            conn.country_code = SharedStr::new("__");
            conn.country = SharedStr::new("Anycast");
            conn.city = SharedStr::default();
            conn.region = SharedStr::default();
            conn.lat = 0.0;
            conn.lon = 0.0;
            conn.unplaced = true;
            all.push(conn);
            continue;
        }
        let (pin_lat, pin_lon) = pin_coords(&geo);
        let (Some(pin_lat), Some(pin_lon)) = (pin_lat, pin_lon) else {
            conn.unplaced = true;
            all.push(conn.clone());
            if unresolved.len() < MAX_UNRESOLVED {
                unresolved.push(conn);
            }
            continue;
        };
        conn.lat = pin_lat;
        conn.lon = pin_lon;
        // Cluster key: rounded position + country. 0.1° ≈ 11 km — same
        // metro collapses to one pin, distinct cities never merge.
        let key = (
            (pin_lat * 10.0).round() as i32,
            (pin_lon * 10.0).round() as i32,
            conn.country_code.clone(),
        );
        let dot = groups.entry(key).or_insert_with(|| ConnGeoDot {
            lat: pin_lat,
            lon: pin_lon,
            country_code: geo.country_code.clone(),
            country: geo.country.clone(),
            city: geo.city.clone(),
            region: geo.region.clone(),
            count: 0,
            conns: Vec::new(),
        });
        dot.count += 1;
        if dot.conns.len() < CONNS_PER_DOT {
            // Cheap clone now: repeated strings are Arc-shared (B6).
            dot.conns.push(conn.clone());
        }
        all.push(conn);
    }
    // Flush the per-scan domain counters in one lock.
    {
        let mut g = lock(cache);
        g.domain_ptr_total += d_ptr;
        g.domain_sni_total += d_sni;
        g.domain_dns_total += d_dns;
        g.domain_none_total += d_none;
    }
    let mut dots: Vec<ConnGeoDot> = groups.into_values().collect();
    // Hottest pins first — stable order for the renderer.
    dots.sort_by(|a, b| b.count.cmp(&a.count));
    dots.truncate(256);
    unresolved.sort_by(|a, b| {
        b.rx_bytes
            .unwrap_or(0)
            .cmp(&a.rx_bytes.unwrap_or(0))
            .then_with(|| a.process.cmp(&b.process))
    });
    // App-centric order: live first, then app → domain → IP. The UI groups
    // again, this just keeps the ledger deterministic and bounded.
    all.sort_by(|a, b| {
        b.active
            .cmp(&a.active)
            .then_with(|| a.process.cmp(&b.process))
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.remote_ip.cmp(&b.remote_ip))
    });
    all.truncate(MAX_CONNS);
    ScanResult {
        dots,
        unresolved,
        all,
        flows_new,
        flows_repeat,
    }
}

/// Pin position: lookup coords when real, else the country centroid.
/// `None` when neither exists (unplaceable — skipped).
fn pin_coords(geo: &CachedGeo) -> (Option<f64>, Option<f64>) {
    if geo.lat != 0.0 || geo.lon != 0.0 {
        return (Some(geo.lat), Some(geo.lon));
    }
    crate::tor_geo::centroid_coords_pub(&geo.country_code)
        .map(|(la, lo)| (Some(la), Some(lo)))
        .unwrap_or((None, None))
}

// ---------------------------------------------------------------------------
// Geo resolution (offline first, budgeted online fallback)
// ---------------------------------------------------------------------------

async fn resolve_geo(
    geoip: Option<&Arc<vpn_suite_core::geoip::GeoIpStack>>,
    cache: &std::sync::Mutex<GeoCache>,
    ip: IpAddr,
) -> Option<CachedGeo> {
    let lock = lock_geo_cache;
    {
        let mut g = lock(cache);
        if let Some(hit) = g.ip_geo.get_mut(&ip) {
            hit.last_used = unix_secs();
            return Some(hit.clone());
        }
    }
    // 1) Offline DB-IP stack (country + city + ASN, zero network).
    if let Some(stack) = geoip {
        if let Some(country) = stack.lookup_country(ip) {
            let city = stack.lookup_city(ip).unwrap_or_default();
            let asn = stack.lookup_asn(ip);
            let (lat, lon) = if city.lat != 0.0 || city.lon != 0.0 {
                (city.lat, city.lon)
            } else {
                (0.0, 0.0)
            };
            let geo = CachedGeo {
                country_code: country.iso_code,
                country: country.name,
                city: city.city,
                region: city.region,
                lat,
                lon,
                isp: asn.as_ref().map(|a| a.org.clone()).unwrap_or_default(),
                asn: asn.as_ref().map(|a| a.number).unwrap_or(0),
                as_org: asn.map(|a| a.org).unwrap_or_default(),
                // MaxMind `traits.is_anycast` when the DB has it, else the
                // bundled public-anycast fallback (Portmaster parity path).
                anycast: stack.lookup_anycast(ip),
                last_used: unix_secs(),
            };
            lock(cache).insert_geo(ip, geo.clone());
            return Some(geo);
        }
    }
    // 2) Online per-IP lookup, spent from the per-minute token bucket.
    // The token is taken under the lock; the network await runs unlocked.
    {
        let mut g = lock(cache);
        let GeoCache { online_left, online_window_start_unix, .. } = &mut *g;
        if !take_online_token(online_left, online_window_start_unix) {
            return None;
        }
    }
    let info = crate::tor_geo::lookup_ip_geo(&ip.to_string()).await?;
    if info.country_code.is_empty() {
        return None;
    }
    let geo = CachedGeo {
        country_code: info.country_code,
        country: info.country,
        city: info.city,
        region: info.region,
        lat: info.lat,
        lon: info.lon,
        isp: if info.isp.is_empty() {
            info.org.clone()
        } else {
            info.isp
        },
        asn: 0,
        as_org: info.org,
        anycast: geoip.map(|stack| stack.lookup_anycast(ip)).unwrap_or(false),
        last_used: unix_secs(),
    };
    lock(cache).insert_geo(ip, geo.clone());
    Some(geo)
}

// ---------------------------------------------------------------------------
// Reverse-DNS classification (minimal UDP PTR client, cached)
// ---------------------------------------------------------------------------

/// Fill the PTR cache for IPs missing it. Bounded concurrency (16
/// in-flight), each query ~LAN-fast with a 1.2s ceiling. System-PTR misses
/// get a second chance via DNS-over-HTTPS (Cloudflare `dns-query`, PTR
/// type) — budgeted, cached the same way. Only ever queried for remote IPs
/// with live sockets; results are hostnames, never content.
async fn resolve_ptrs(cache: &std::sync::Mutex<GeoCache>, ips: &[IpAddr]) {
    let lock = lock_geo_cache;
    let missing: Vec<IpAddr> = {
        let g = lock(cache);
        ips.iter()
            .copied()
            .filter(|ip| !g.ptr.contains_key(ip))
            .collect()
    };
    if missing.is_empty() {
        return;
    }
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
    let mut tasks = Vec::with_capacity(missing.len());
    for ip in missing {
        let permit = sem.clone().acquire_owned().await;
        tasks.push(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            (ip, ptr_lookup(ip))
        }));
    }
    for task in tasks {
        if let Ok((ip, name)) = task.await {
            lock(cache).insert_ptr(ip, name);
        }
    }
    // DoH second chance for the still-unknown (bounded: 40/tick, 8 lanes).
    let doh_missing: Vec<IpAddr> = {
        let g = lock(cache);
        g.ptr
            .iter()
            .filter_map(|(ip, (name, _))| name.is_none().then_some(*ip))
            .take(40)
            .collect()
    };
    if !doh_missing.is_empty() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
        let mut tasks = Vec::with_capacity(doh_missing.len());
        for ip in doh_missing {
            let permit = sem.clone().acquire_owned().await;
            tasks.push(tokio::spawn(async move {
                let _permit = permit;
                (ip, doh_ptr_lookup(ip).await)
            }));
        }
        for task in tasks {
            if let Ok((ip, name)) = task.await {
                if name.is_some() {
                    lock(cache).insert_ptr(ip, name);
                }
            }
        }
    }
    // Cap handled inside insert_ptr (batch LRU — recent names survive churn,
    // unlike the old full clear).
}

/// Reverse-DNS over HTTPS (JSON API). Fallback only — the LAN/system
/// path above stays primary so normal lookups never leave the machine.
async fn doh_ptr_lookup(ip: IpAddr) -> Option<String> {
    let qname = ptr_name(ip)?;
    let client = ptr_http_client()?;
    let url = format!(
        "https://cloudflare-dns.com/dns-query?name={qname}&type=PTR"
    );
    let json: serde_json::Value = client
        .get(&url)
        .header("accept", "application/dns-json")
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    let data = json
        .get("Answer")?
        .as_array()?
        .iter()
        .filter_map(|a| a.get("data")?.as_str())
        .next()?;
    let host = data.trim_end_matches('.');
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(host.to_string())
}

/// One shared HTTP client for PTR lookups, with the DoH hostname pinned to
/// Cloudflare's anycast IP. Letting libc resolve `cloudflare-dns.com` here
/// sends the lookup through the system stub → our own resolver → which is
/// the component this request is meant to help: under DNS takeover the
/// whole scan deadlocks resolving the endpoint it is calling.
fn ptr_http_client() -> Option<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<Option<reqwest::Client>> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(4))
                .resolve(
                    "cloudflare-dns.com",
                    SocketAddr::from(([1, 1, 1, 1], 443)),
                )
                .build()
                .ok()
        })
        .as_ref()
}

/// System DNS servers: `/etc/resolv.conf` on Linux, well-known public
/// resolvers elsewhere (Windows reads them via IpHlpApi in the full agent;
/// public fallback keeps this layer dependency-free and honest).
fn system_resolvers() -> Vec<SocketAddr> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
            let servers: Vec<SocketAddr> = text
                .lines()
                .filter_map(|line| {
                    let line = line.trim();
                    let rest = line.strip_prefix("nameserver")?.trim();
                    let ip: IpAddr = rest.split_whitespace().next()?.parse().ok()?;
                    Some(SocketAddr::new(ip, 53))
                })
                .take(3)
                .collect();
            if !servers.is_empty() {
                return servers;
            }
        }
    }
    vec![
        SocketAddr::new("1.1.1.1".parse().unwrap(), 53),
        SocketAddr::new("8.8.8.8".parse().unwrap(), 53),
    ]
}

/// One PTR exchange. `None` on any failure (NXDOMAIN, timeout, parse) —
/// a missing hostname simply classifies the connection as IP-based.
fn ptr_lookup(ip: IpAddr) -> Option<String> {
    let qname = ptr_name(ip)?;
    let mut packet = Vec::with_capacity(64);
    // Transaction ID: nanos jitter (no rand dep needed for a cacheable query).
    let txid = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0x5eed) as u16)
        .to_be_bytes();
    packet.extend_from_slice(&txid);
    packet.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    for label in qname.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]); // PTR IN
    let servers = system_resolvers();
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(1200)))
        .ok()?;
    for server in servers.iter().take(2) {
        if socket.send_to(&packet, server).is_err() {
            continue;
        }
        let mut buf = [0u8; 512];
        let Ok((len, _)) = socket.recv_from(&mut buf) else {
            continue;
        };
        if len > 12 && buf[0] == txid[0] && buf[1] == txid[1] {
            if let Some(name) = parse_ptr_answer(&buf[..len], &packet) {
                return Some(name);
            }
        }
    }
    None
}

fn ptr_name(ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Some(format!(
                "{}.{}.{}.{}.in-addr.arpa",
                o[3], o[2], o[1], o[0]
            ))
        }
        IpAddr::V6(v6) => {
            let mut nibbles = String::with_capacity(64);
            for byte in v6.octets().iter().rev() {
                nibbles.push(char::from_digit((byte & 0x0F) as u32, 16)?);
                nibbles.push('.');
                nibbles.push(char::from_digit((byte >> 4) as u32, 16)?);
                nibbles.push('.');
            }
            nibbles.push_str("ip6.arpa");
            Some(nibbles)
        }
    }
}

/// Minimal DNS response parser: skips the echoed question, walks answers,
/// returns the first PTR rdata (follows compression pointers, ignores CNAME
/// hops by continuing the walk).
fn parse_ptr_answer(resp: &[u8], query: &[u8]) -> Option<String> {
    if resp.len() < 12 || query.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    // Skip over the question section(s) — identical to what we sent.
    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_name(resp, off)?;
        off = off.checked_add(4)?; // QTYPE + QCLASS
        if off > resp.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        off = skip_name(resp, off)?;
        if off + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        off += 10;
        if off + rdlen > resp.len() {
            return None;
        }
        if rtype == 12 {
            // PTR
            let name = decode_name(resp, off)?;
            let name = name.trim_end_matches('.').to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
        off += rdlen;
    }
    None
}

fn skip_name(msg: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let len = *msg.get(off)?;
        if len & 0xC0 == 0xC0 {
            return Some(off + 2);
        }
        if len == 0 {
            return Some(off + 1);
        }
        off = off.checked_add(1 + len as usize)?;
        if off >= msg.len() {
            return None;
        }
    }
}

fn decode_name(msg: &[u8], mut off: usize) -> Option<String> {
    let mut out = String::new();
    let mut jumps = 0u8;
    loop {
        if jumps > 8 {
            return None;
        }
        let len = *msg.get(off)?;
        if len & 0xC0 == 0xC0 {
            let ptr = u16::from_be_bytes([len & 0x3F, *msg.get(off + 1)?]) as usize;
            if ptr >= msg.len() {
                return None;
            }
            off = ptr;
            jumps += 1;
            continue;
        }
        if len == 0 {
            break;
        }
        off += 1;
        let end = off.checked_add(len as usize)?;
        if end > msg.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(std::str::from_utf8(&msg[off..end]).ok()?);
        if out.len() > 253 {
            return None;
        }
        off = end;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Suspected-service heuristics (hostname labels + ASN org)
// ---------------------------------------------------------------------------

/// Well-known port → service tag for the details card
/// (`443 (HTTPS)`). Empty when the port says nothing useful.
pub fn port_service(port: u16) -> &'static str {
    match port {
        80 | 8080 | 8000 | 8888 => "HTTP",
        443 | 8443 => "HTTPS",
        53 => "DNS",
        22 => "SSH",
        123 => "NTP",
        25 | 587 | 465 => "SMTP",
        993 | 995 | 143 | 110 => "Mail",
        3478 | 3479 | 19302 | 19303 => "STUN",
        5222 | 5223 => "Messaging",
        1935 => "Streaming",
        1194 | 51820 => "VPN",
        _ => "",
    }
}
/// `(match token, display name)`. Hostname matches on whole DNS labels
/// (never substrings — `pineapple.com` is not Apple); org matches on
/// substring (ASN orgs read like `CLOUDFLARENET`).
const SERVICE_RULES: &[(&str, &str)] = &[
    ("cloudflare", "Cloudflare"),
    ("google", "Google"),
    ("googlevideo", "Google"),
    ("gstatic", "Google"),
    ("youtube", "YouTube"),
    ("amazonaws", "AWS"),
    ("cloudfront", "AWS"),
    ("amazon", "Amazon"),
    ("microsoft", "Microsoft"),
    ("azure", "Azure"),
    ("office", "Microsoft"),
    ("akamai", "Akamai"),
    ("akamaized", "Akamai"),
    ("fastly", "Fastly"),
    ("digitalocean", "DigitalOcean"),
    ("hetzner", "Hetzner"),
    ("ovh", "OVHcloud"),
    ("vultr", "Vultr"),
    ("linode", "Akamai"),
    ("oraclecloud", "Oracle Cloud"),
    ("alibaba", "Alibaba Cloud"),
    ("tencent", "Tencent Cloud"),
    ("github", "GitHub"),
    ("discord", "Discord"),
    ("telegram", "Telegram"),
    ("whatsapp", "WhatsApp"),
    ("facebook", "Meta"),
    ("fbcdn", "Meta"),
    ("instagram", "Meta"),
    ("netflix", "Netflix"),
    ("nflx", "Netflix"),
    ("apple", "Apple"),
    ("icloud", "Apple"),
    ("mozilla", "Mozilla"),
    ("opera", "Opera"),
    ("spotify", "Spotify"),
    ("steam", "Valve"),
    ("epicgames", "Epic Games"),
    ("roblox", "Roblox"),
    ("twitter", "X"),
    ("twimg", "X"),
    ("tiktok", "TikTok"),
    ("zoom", "Zoom"),
    ("slack", "Slack"),
    ("dropbox", "Dropbox"),
    ("contabo", "Contabo"),
    ("ionos", "IONOS"),
    // Backbone / update / OS-vendor tokens (whole-label match only —
    // same pineapple-guard as above). These make OS phone-home
    // (Google/Microsoft/Apple/distro infra) transparent by owner.
    ("1e100", "Google"),
    ("ggpht", "Google"),
    ("ytimg", "YouTube"),
    ("googleapis", "Google"),
    ("gvt1", "Google"),
    ("windowsupdate", "Microsoft"),
    ("msn", "Microsoft"),
    ("bing", "Microsoft"),
    ("hotmail", "Microsoft"),
    ("outlook", "Microsoft"),
    ("skype", "Microsoft"),
    ("xbox", "Microsoft"),
    ("azureedge", "Azure"),
    ("msecnd", "Microsoft"),
    ("mzstatic", "Apple"),
    ("cdn-apple", "Apple"),
    ("canonical", "Ubuntu"),
    ("ubuntu", "Ubuntu"),
    ("snapcraft", "Snap"),
    ("firefox", "Firefox"),
    ("brave", "Brave"),
    ("ntp", "NTP"),
    ("debian", "Debian"),
    ("archlinux", "Arch Linux"),
    ("fedoraproject", "Fedora"),
];

fn suspect_service(domain: &str, org: &str) -> String {
    let domain_lc = domain.to_lowercase();
    let labels: Vec<&str> = domain_lc.split('.').collect();
    let org_lc = org.to_lowercase();
    for (token, name) in SERVICE_RULES {
        if labels.iter().any(|label| *label == *token) {
            return name.to_string();
        }
        if !org_lc.is_empty() && org_lc.contains(token) {
            return name.to_string();
        }
    }
    String::new()
}

// ---------------------------------------------------------------------------
// Routability filter (only public remotes can be geolocated)
// ---------------------------------------------------------------------------

/// Global-only routability predicate (kept for the classifier tests and the
/// discovery docs). The snapshot itself uses [`keep_remote`], which also
/// admits LAN scopes for the separate LAN section.
#[allow(dead_code)]
fn is_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() || v4.is_link_local() {
                return false;
            }
            // RFC 1918 + carrier-grade NAT + benchmarking — no public geo.
            if o[0] == 10
                || (o[0] == 172 && (16..32).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && (18..20).contains(&o[1]))
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg = v6.segments();
            // Unique-local (fc00::/7), link-local (fe80::/10).
            if (seg[0] & 0xFE00) == 0xFC00 || (seg[0] & 0xFFC0) == 0xFE80 {
                return false;
            }
            true
        }
    }
}

/// Keep-filter for the socket snapshot: global addresses feed GeoIP/pins,
/// LAN/device scopes feed the separate LAN section. Loopback stays out
/// (local IPC noise, not a "connection" the user can reason about).
fn keep_remote(ip: IpAddr) -> bool {
    let scope = crate::flow_inspect::classify_ip(&ip);
    scope.is_global() || scope.is_lan()
}

// ---------------------------------------------------------------------------
// OS socket snapshots
// ---------------------------------------------------------------------------

/// One blocking snapshot of every live public connection. Never fails —
/// any unreadable table simply contributes nothing.
/// Debug dump: what the scanner would see right now (proto, remote
/// address, owning process). Used by `--sockets-dump` for verification.
pub fn debug_snapshot() -> Vec<(String, String, u16, String)> {
    snapshot_connections()
        .into_iter()
        .map(|c| {
            (
                c.proto.to_string(),
                c.remote_ip.to_string(),
                c.remote_port,
                c.process,
            )
        })
        .collect()
}

fn snapshot_connections() -> Vec<RawConn> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    {
        linux_snapshot(&mut out);
        // Same blocking context: one netlink dump joins TCP_INFO byte
        // counters to the rows by inode (uploads/downloads per app).
        attach_byte_counters(&mut out);
    }
    #[cfg(target_os = "windows")]
    windows_snapshot(&mut out);
    out.into_iter()
        .filter_map(|mut c| {
            // Normalize IPv4-mapped IPv6 (`::ffff:1.2.3.4`) to plain IPv4 so
            // geo + display treat them as the IPv4 connections they are.
            if let IpAddr::V6(v6) = c.remote_ip {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    c.remote_ip = IpAddr::V4(v4);
                }
            }
            keep_remote(c.remote_ip).then_some(c)
        })
        .collect()
}

// --- Linux: /proc/net tables + fd→inode attribution ------------------------

/// Process attribution joined to a socket inode (name + full exe path).
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Default)]
struct ProcInfo {
    pid: u32,
    name: String,
    exe_path: String,
}

#[cfg(target_os = "linux")]
fn linux_snapshot(out: &mut Vec<RawConn>) {
    // Inode → process info, built in ONE sweep over /proc/<pid>/fd.
    let mut owners: HashMap<u64, ProcInfo> = HashMap::new();
    let mut procs: HashMap<u32, ProcInfo> = HashMap::new();
    // uid-0 verdicts, cached per pid (one stat per process per scan).
    let mut sys: HashMap<u32, bool> = HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            for (n, fd) in fds.flatten().enumerate() {
                if n > 4096 {
                    break;
                }
                let Ok(target) = std::fs::read_link(fd.path()) else {
                    continue;
                };
                let target = target.to_string_lossy();
                if let Some(ino) = target
                    .strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    let proc = procs
                        .entry(pid)
                        .or_insert_with(|| ProcInfo {
                            pid,
                            name: exe_of(pid).unwrap_or_default(),
                            exe_path: exe_path_of(pid),
                        })
                        .clone();
                    owners.insert(ino, proc);
                }
            }
        }
    }
    // Listening TCP ports: an accepted socket keeps the listener's local
    // port, so local-port membership is a solid inbound signal. (Client
    // sockets use an ephemeral port and stay outbound.)
    let mut listen_ports: std::collections::HashSet<u16> = std::collections::HashSet::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        let v6 = path.ends_with('6');
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 || f[3] != "0A" {
                continue;
            }
            if let Some((_ip, port)) = parse_net_addr(f[1], v6) {
                listen_ports.insert(port);
            }
        }
    }
    for (path, proto, want_estab) in [
        ("/proc/net/tcp", "TCP", true),
        ("/proc/net/tcp6", "TCP", true),
        ("/proc/net/udp", "UDP", false),
        ("/proc/net/udp6", "UDP", false),
    ] {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        let v6 = path.ends_with('6');
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            // Data tokens (headers print queue pairs split, data joins
            // them): sl local rem st tx:rx tr:when retrnsmt uid timeout
            // inode … — so the inode is token 9, NOT the header's 11.
            if f.len() < 10 {
                continue;
            }
            // TCP enum: 01 = ESTABLISHED (0A is LISTEN — must NOT match).
            if want_estab && f[3] != "01" {
                continue;
            }
            let (Some((local_ip, local_port)), Some((remote_ip, remote_port)), Some(inode)) =
                (parse_net_addr(f[1], v6), parse_net_addr(f[2], v6), f[9].parse::<u64>().ok())
            else {
                continue;
            };
            // UDP: skip unconnected listeners (zero remote).
            if !want_estab && remote_port == 0 {
                continue;
            }
            if !keep_remote(remote_ip) {
                continue;
            }
            let info = owners.get(&inode).cloned().unwrap_or_default();
            let pid = info.pid;
            let process = info.name;
            let exe_path = info.exe_path;
            let system = *sys.entry(pid).or_insert_with(|| uid_is_system(pid));
            out.push(RawConn {
                proto,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                pid,
                process,
                exe_path,
                direction: String::from(guess_direction(
                    proto,
                    local_port,
                    remote_port,
                    &listen_ports,
                )),
                system,
                inode,
                rx_bytes: None,
                tx_bytes: None,
            });
            if out.len() >= MAX_CONNS {
                return;
            }
        }
    }
}

/// Direction guess for one socket row.
///
/// * **TCP**: an accepted socket keeps the listener's local port, so a
///   local port that is currently in `LISTEN` means the peer connected to
///   us (inbound). Client sockets use an ephemeral port → outbound.
/// * **UDP**: there is no accept state, so we use the port shape: a
///   privileged local port (a service, e.g. 53) with an ephemeral remote
///   port is a server socket → inbound; everything else is outbound.
///
/// The verdict only drives the cosmetic "· Incoming" / "· Outgoing"
/// suffix on the Portmaster-style scope label, so a wrong guess is never
/// fatal — it is dropped entirely on platforms without the signal
/// (Windows leaves the direction unknown).
fn guess_direction(
    proto: &str,
    local_port: u16,
    remote_port: u16,
    listen_ports: &std::collections::HashSet<u16>,
) -> &'static str {
    if proto == "TCP" {
        return if listen_ports.contains(&local_port) {
            "inbound"
        } else {
            "outbound"
        };
    }
    // UDP and anything else: our service port, the peer's ephemeral port.
    if local_port < 1024 && remote_port >= 32768 {
        "inbound"
    } else {
        "outbound"
    }
}

/// `0100007F:0035` → 127.0.0.1:53. Kernel prints each 32-bit word of the
/// address in host byte order, so every 8-hex-digit group is read
/// little-endian (matches the long-standing ss/netstat recipe).
#[cfg(target_os = "linux")]
fn parse_net_addr(field: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !v6 {
        let word = u32::from_str_radix(addr_hex, 16).ok()?;
        return Some((IpAddr::from(word.to_le_bytes()), port));
    }
    if addr_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, chunk) in bytes.chunks_mut(4).enumerate() {
        let word = u32::from_str_radix(&addr_hex[i * 8..i * 8 + 8], 16).ok()?;
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    Some((IpAddr::from(bytes), port))
}

/// Owner uid of a pid via /proc metadata. True = runs as root/system.
/// User-session daemons (pipewire, dbus, …) run as the user and correctly
/// read as non-system: the flag means privilege level, not vendor.
#[cfg(target_os = "linux")]
fn uid_is_system(pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(format!("/proc/{pid}"))
        .map(|m| m.uid() == 0)
        .unwrap_or(false)
}

/// Cheap connection-set signature for the live early-trigger poll: parses
/// the four socket tables (no fd sweep, no DNS, no netlink — milliseconds)
/// and hashes (proto, local ip/port, remote ip/port, inode). Callers run a
/// full scan when it changes. Same token/state rules as the snapshot so the
/// signature tracks exactly what a scan would pick up.
#[cfg(target_os = "linux")]
pub fn connection_signature() -> Option<u64> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    let mut any = false;
    for (path, proto, want_estab) in [
        ("/proc/net/tcp", "TCP", true),
        ("/proc/net/tcp6", "TCP", true),
        ("/proc/net/udp", "UDP", false),
        ("/proc/net/udp6", "UDP", false),
    ] {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        any = true;
        let v6 = path.ends_with('6');
        for line in text.lines().skip(1) {
            // Walk the columns in place — no per-line Vec<&str> (B6).
            let mut f = line.split_whitespace();
            let _sl = f.next();
            let (Some(local), Some(remote), Some(state)) = (f.next(), f.next(), f.next())
            else {
                continue;
            };
            // Columns 4..8 are unused; column 9 is the inode.
            let Some(inode) = f.nth(5) else {
                continue;
            };
            if want_estab && state != "01" {
                continue;
            }
            let (Some((local_ip, local_port)), Some((remote_ip, remote_port)), Ok(inode)) =
                (parse_net_addr(local, v6), parse_net_addr(remote, v6), inode.parse::<u64>())
            else {
                continue;
            };
            if !want_estab && remote_port == 0 {
                continue;
            }
            if !keep_remote(remote_ip) {
                continue;
            }
            proto.hash(&mut h);
            local_ip.hash(&mut h);
            local_port.hash(&mut h);
            remote_ip.hash(&mut h);
            remote_port.hash(&mut h);
            inode.hash(&mut h);
        }
    }
    any.then(|| h.finish())
}

/// Non-Linux: no cheap poll (IP Helper dumps cost a full scan anyway) —
/// callers fall back to plain cadence.
#[cfg(not(target_os = "linux"))]
pub fn connection_signature() -> Option<u64> {
    None
}

/// Exe basename for a pid: `/proc/<pid>/exe` link, else argv[0] basename.
#[cfg(target_os = "linux")]
fn exe_of(pid: u32) -> Option<String> {    if let Ok(link) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        if let Some(n) = link.file_name().and_then(|s| s.to_str()) {
            if !n.is_empty() {
                return Some(n.to_string());
            }
        }
    }
    let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let first = cmd.split(|b| *b == 0).next()?.to_vec();
    let s = String::from_utf8_lossy(&first).into_owned();
    let base = s.rsplit('/').next()?.trim().to_string();
    if base.is_empty() {
        return None;
    }
    Some(base)
}

/// Full executable path for a pid (Linux `/proc/<pid>/exe`). Empty when the
/// link is unreadable and argv[0] is not an absolute path.
#[cfg(target_os = "linux")]
fn exe_path_of(pid: u32) -> String {
    if let Ok(link) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        let path = link.to_string_lossy().into_owned();
        if !path.is_empty() {
            return path;
        }
    }
    let Ok(cmd) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return String::new();
    };
    let first = cmd.split(|b| *b == 0).next().unwrap_or_default();
    let s = String::from_utf8_lossy(first).into_owned();
    if s.starts_with('/') {
        s
    } else {
        String::new()
    }
}

/// Attach netlink byte counters to the snapshot (Linux TCP only). Never
/// fails — an empty map simply leaves every connection's counters unknown.
#[cfg(target_os = "linux")]
fn attach_byte_counters(out: &mut [RawConn]) {
    if out.iter().all(|c| c.proto != "TCP") {
        return;
    }
    let counters = tcp_byte_counters();
    if counters.is_empty() {
        return;
    }
    for c in out.iter_mut() {
        if c.proto == "TCP" {
            if let Some((rx, tx)) = counters.get(&c.inode) {
                c.rx_bytes = Some(*rx);
                c.tx_bytes = Some(*tx);
            }
        }
    }
}

// --- Linux: per-socket transfer counters via NETLINK_SOCK_DIAG --------------
//
// One `inet_diag_req_v2` dump per address family (TCP only — UDP has no
// kernel byte counters), joined back to our /proc rows by socket inode.
// Same-uid sockets disclose full TCP_INFO; other users' sockets may come
// back without the INFO attribute (counters stay unknown, never fatal).
//
// `tcpi_bytes_received` / `tcpi_bytes_acked` sit at fixed offsets 120/128
// of the INFO payload: struct tcp_info only ever grows by appending, so
// these early u64 fields never shift. Guarded by a length check for
// ancient kernels.
#[cfg(target_os = "linux")]
fn tcp_byte_counters() -> HashMap<u64, (u64, u64)> {
    const NETLINK_SOCK_DIAG: i32 = 4;
    const SOCK_DGRAM: i32 = 2;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const TCP_ESTABLISHED: u8 = 1;
    const INET_DIAG_INFO: u16 = 2;
    const TCP_INFO_RX_OFF: usize = 120;
    const TCP_INFO_TX_OFF: usize = 128;

    /// Fixed 72-byte `inet_diag_msg` header (family/state/timer/retrans +
    /// 48-byte sockid + expires/rqueue/wqueue/uid/inode).
    fn msg_inode(msg: &[u8]) -> Option<u64> {
        if msg.len() < 72 {
            return None;
        }
        // inode = last u32 of the header (bytes 68..72).
        Some(u32::from_ne_bytes([msg[68], msg[69], msg[70], msg[71]]) as u64)
    }

    /// Walk the RTAs after the 72-byte header; return (rx, tx) from the
    /// first INET_DIAG_INFO attribute with ≥136 payload bytes.
    fn msg_bytes(msg: &[u8]) -> Option<(u64, u64)> {
        let mut off = 72usize;
        while off + 4 <= msg.len() {
            let len = u16::from_ne_bytes([msg[off], msg[off + 1]]) as usize;
            let kind = u16::from_ne_bytes([msg[off + 2], msg[off + 3]]);
            if len < 4 || off + len > msg.len() {
                break;
            }
            if kind == INET_DIAG_INFO {
                let payload = &msg[off + 4..off + len];
                if payload.len() >= TCP_INFO_TX_OFF + 8 {
                    let rx = u64::from_ne_bytes(
                        payload[TCP_INFO_RX_OFF..TCP_INFO_RX_OFF + 8].try_into().ok()?,
                    );
                    let tx = u64::from_ne_bytes(
                        payload[TCP_INFO_TX_OFF..TCP_INFO_TX_OFF + 8].try_into().ok()?,
                    );
                    return Some((rx, tx));
                }
                return None;
            }
            // RTA payloads are 4-byte aligned.
            off += (len + 3) & !3;
        }
        None
    }

    /// One dump: family = AF_INET or AF_INET6. Returns raw netlink bytes.
    fn dump(family: u8) -> Vec<u8> {
        use std::os::unix::io::AsRawFd;
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                SOCK_DGRAM | libc::SOCK_CLOEXEC,
                NETLINK_SOCK_DIAG,
            )
        };
        if fd < 0 {
            return Vec::new();
        }
        // Best-effort 2 s ceiling so a wedged netlink can never stall a scan.
        let tv = libc::timeval { tv_sec: 2, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        // inet_diag_req_v2: family, IPPROTO_TCP, ext=INFO bit, pad, states,
        // zeroed sockid (dump everything), 8 bytes header + 48 sockid.
        const INET_DIAG_INFO_BIT: u8 = 1 << (INET_DIAG_INFO as u8 - 1);
        let mut req = vec![0u8; 16 + 56];
        let len = (16 + 56) as u32;
        req[0..4].copy_from_slice(&len.to_ne_bytes());
        req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        // pid/seq (bytes 8..16) stay zero.
        req[16] = family;
        req[17] = libc::IPPROTO_TCP as u8;
        req[18] = INET_DIAG_INFO_BIT;
        let states = 1u32 << TCP_ESTABLISHED;
        req[20..24].copy_from_slice(&states.to_ne_bytes());
        let wrote = unsafe {
            let mut nl: libc::sockaddr_nl = std::mem::zeroed();
            nl.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            // nl_pid 0 = the kernel.
            libc::sendto(
                fd,
                req.as_ptr() as *const libc::c_void,
                req.len(),
                0,
                &nl as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        let mut out = Vec::new();
        if wrote == req.len() as isize {
            let mut buf = vec![0u8; 65536];
            loop {
                let n = unsafe {
                    libc::recv(
                        fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                    )
                };
                if n <= 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n as usize]);
                // Last datagram of a dump is short; keep reading until the
                // DONE/ERROR marker or a short read ends it.
                if n < buf.len() as isize {
                    break;
                }
                if out.len() > 8 * 1024 * 1024 {
                    break;
                }
            }
        }
        unsafe {
            libc::close(fd);
        }
        out
    }

    let mut map = HashMap::new();
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let buf = dump(family);
        let mut off = 0usize;
        while off + 16 <= buf.len() {
            let len = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            let kind = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            if len < 16 || off + len > buf.len() {
                break;
            }
            if kind == NLMSG_DONE || kind == NLMSG_ERROR {
                break;
            }
            let msg = &buf[off + 16..off + len];
            if let (Some(ino), Some((rx, tx))) = (msg_inode(msg), msg_bytes(msg)) {
                if ino != 0 {
                    map.insert(ino, (rx, tx));
                }
            }
            // Netlink messages are 4-byte aligned.
            off += (len + 3) & !3;
        }
    }
    map
}

// --- Windows: IP Helper owner-PID tables ------------------------------------

/// `#[repr(C)]` mirrors of the `MIB_*ROW_OWNER_PID` structs. Typed rows
/// (instead of magic byte offsets) keep IPv6 scope-id fields from silently
/// shifting every field after them — the classic way these parsers break.
#[cfg(target_os = "windows")]
#[repr(C)]
struct Tcp4Row {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    pid: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct Tcp6Row {
    state: u32,
    local_addr: [u8; 16],
    _local_scope: u32,
    local_port: u32,
    remote_addr: [u8; 16],
    _remote_scope: u32,
    remote_port: u32,
    pid: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct Udp4Row {
    local_addr: u32,
    local_port: u32,
    pid: u32,
    remote_addr: u32,
    remote_port: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct Udp6Row {
    local_addr: [u8; 16],
    _local_scope: u32,
    local_port: u32,
    pid: u32,
    remote_addr: [u8; 16],
    _remote_scope: u32,
    remote_port: u32,
}

/// Well-known Windows system images (basename, lowercase). Heuristic —
/// the ToolHelp snapshot only yields basenames — so anything unusual still
/// shows with its real name and can be judged on its connections.
#[cfg(target_os = "windows")]
const WINDOWS_SYSTEM_IMAGES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "searchindexer.exe",
    "wuauclt.exe",
    "usoclient.exe",
    "tiworker.exe",
    "dasHost.exe",
];

#[cfg(target_os = "windows")]
fn windows_is_system(pid: u32, name: &str) -> bool {
    if pid == 0 || pid == 4 {
        return true;
    }
    let lower = name.to_lowercase();
    let bare = lower.trim_end_matches(".exe");
    WINDOWS_SYSTEM_IMAGES
        .iter()
        .any(|s| s.trim_end_matches(".exe") == bare)
}

#[cfg(target_os = "windows")]
fn windows_snapshot(out: &mut Vec<RawConn>) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_ESTAB,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    /// Raw table bytes via the two-pass sizing dance (NULL → size → alloc).
    unsafe fn table_bytes(is_tcp: bool, family: u32, class: i32) -> Vec<u8> {
        use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, GetExtendedUdpTable,
        };
        let mut size: u32 = 0;
        let rc = if is_tcp {
            GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, family, class, 0)
        } else {
            GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, family, class, 0)
        };
        // 122 = ERROR_INSUFFICIENT_BUFFER is the expected first-call result.
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 || size > 64 * 1024 * 1024 {
            return Vec::new();
        }
        let mut buf = vec![0u8; size as usize];
        let rc = if is_tcp {
            GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut size, 0, family, class, 0)
        } else {
            GetExtendedUdpTable(buf.as_mut_ptr() as *mut _, &mut size, 0, family, class, 0)
        };
        if rc != NO_ERROR {
            return Vec::new();
        }
        buf.truncate(size as usize);
        buf
    }

    /// Ports arrive in network byte order: mask the low word, swap to host.
    fn host_port(raw: u32) -> u16 {
        u16::from_be((raw & 0xFFFF) as u16)
    }
    /// IPv4 DWORDs hold the octets in memory order: low byte = first octet.
    fn v4_addr(raw: u32) -> IpAddr {
        IpAddr::from(raw.to_le_bytes())
    }

    let names = windows_process_names();
    let mut push = |proto: &'static str,
                    local_ip: IpAddr,
                    local_port: u16,
                    remote_ip: IpAddr,
                    remote_port: u16,
                    pid: u32,
                    out: &mut Vec<RawConn>| {
        if remote_port == 0 || !keep_remote(remote_ip) {
            return;
        }
        let process = names.get(&pid).cloned().unwrap_or_default();
        let system = windows_is_system(pid, &process);
        out.push(RawConn {
            proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            pid,
            process,
            exe_path: String::new(),
            // The Windows owner tables don't expose the initiating side;
            // leave direction unknown rather than guessing.
            direction: String::new(),
            system,
            inode: 0,
            rx_bytes: None,
            tx_bytes: None,
        });
    };

    // TCPv4
    {
        let buf = unsafe { table_bytes(true, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL) };
        if buf.len() >= 4 {
            let count =
                u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let need = 4 + count * std::mem::size_of::<Tcp4Row>();
            if buf.len() >= need {
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().add(4) as *const Tcp4Row,
                        count,
                    )
                };
                for row in rows {
                    if row.state != MIB_TCP_STATE_ESTAB as u32 {
                        continue;
                    }
                    push(
                        "TCP",
                        v4_addr(row.local_addr),
                        host_port(row.local_port),
                        v4_addr(row.remote_addr),
                        host_port(row.remote_port),
                        row.pid,
                        out,
                    );
                    if out.len() >= MAX_CONNS {
                        return;
                    }
                }
            }
        }
    }
    // TCPv6
    {
        let buf = unsafe { table_bytes(true, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL) };
        if buf.len() >= 4 {
            let count =
                u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let need = 4 + count * std::mem::size_of::<Tcp6Row>();
            if buf.len() >= need {
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().add(4) as *const Tcp6Row,
                        count,
                    )
                };
                for row in rows {
                    if row.state != MIB_TCP_STATE_ESTAB as u32 {
                        continue;
                    }
                    push(
                        "TCP",
                        IpAddr::from(row.local_addr),
                        host_port(row.local_port),
                        IpAddr::from(row.remote_addr),
                        host_port(row.remote_port),
                        row.pid,
                        out,
                    );
                    if out.len() >= MAX_CONNS {
                        return;
                    }
                }
            }
        }
    }
    // UDPv4 (connected UDP only — zero remote = listener, skipped in push)
    {
        let buf = unsafe { table_bytes(false, AF_INET as u32, UDP_TABLE_OWNER_PID) };
        if buf.len() >= 4 {
            let count =
                u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let need = 4 + count * std::mem::size_of::<Udp4Row>();
            if buf.len() >= need {
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().add(4) as *const Udp4Row,
                        count,
                    )
                };
                for row in rows {
                    push(
                        "UDP",
                        v4_addr(row.local_addr),
                        host_port(row.local_port),
                        v4_addr(row.remote_addr),
                        host_port(row.remote_port),
                        row.pid,
                        out,
                    );
                    if out.len() >= MAX_CONNS {
                        return;
                    }
                }
            }
        }
    }
    // UDPv6
    {
        let buf = unsafe { table_bytes(false, AF_INET6 as u32, UDP_TABLE_OWNER_PID) };
        if buf.len() >= 4 {
            let count =
                u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let need = 4 + count * std::mem::size_of::<Udp6Row>();
            if buf.len() >= need {
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().add(4) as *const Udp6Row,
                        count,
                    )
                };
                for row in rows {
                    push(
                        "UDP",
                        IpAddr::from(row.local_addr),
                        host_port(row.local_port),
                        IpAddr::from(row.remote_addr),
                        host_port(row.remote_port),
                        row.pid,
                        out,
                    );
                    if out.len() >= MAX_CONNS {
                        return;
                    }
                }
            }
        }
    }
}

/// PID → exe basename via a ToolHelp process snapshot (one syscall total).
#[cfg(target_os = "windows")]
fn windows_process_names() -> HashMap<u32, String> {    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let mut map = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return map;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|c| *c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                map.insert(entry.th32ProcessID, name);
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direction_guess_separates_servers_from_clients() {
        let mut listen = std::collections::HashSet::new();
        listen.insert(443u16);
        // Accepted TCP socket: the local port is the listener's port.
        assert_eq!(guess_direction("TCP", 443, 51234, &listen), "inbound");
        // Outgoing TCP socket: ephemeral local port.
        assert_eq!(guess_direction("TCP", 51234, 443, &listen), "outbound");
        // UDP service port, ephemeral peer → inbound.
        assert_eq!(guess_direction("UDP", 53, 40000, &listen), "inbound");
        // DHCP client (68 → 67) is outbound.
        assert_eq!(guess_direction("UDP", 68, 67, &listen), "outbound");
        // Peer-to-peer UDP (5353 → 5353) stays outbound.
        assert_eq!(guess_direction("UDP", 5353, 5353, &listen), "outbound");
    }

    #[test]
    fn ptr_names() {
        assert_eq!(
            ptr_name("142.250.72.14".parse().unwrap()).as_deref(),
            Some("14.72.250.142.in-addr.arpa")
        );
        assert_eq!(
            ptr_name("::1".parse().unwrap()).as_deref(),
            Some("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa")
        );
    }

    #[test]
    fn dns_response_parses_ptr_with_compression() {
        // Crafted response: question example.com-style PTR + one PTR answer
        // using a compression pointer back to the question name.
        let mut resp = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        // Question: 2.2.2.2.in-addr.arpa PTR IN
        let qname = [1u8, b'2', 1, b'2', 1, b'2', 1, b'2', 7, b'i', b'n', b'-', b'a', b'd', b'd', b'r', 4, b'a', b'r', b'p', b'a', 0];
        resp.extend_from_slice(&qname);
        resp.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]);
        // Answer: NAME=ptr to offset 12, TYPE=PTR, CLASS=IN, TTL, RDLEN, RDATA=dns.google.
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        let rdata = [3u8, b'd', b'n', b's', 6, b'g', b'o', b'o', b'g', b'l', b'e', 0];
        resp.extend_from_slice(&(((rdata.len()) as u16).to_be_bytes()));
        resp.extend_from_slice(&rdata);
        // Rebuild a matching query prefix for the skip logic (12 + qname + 4).
        let mut query = vec![0u8; 12];
        query.extend_from_slice(&qname);
        query.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]);
        assert_eq!(
            parse_ptr_answer(&resp, &query).as_deref(),
            Some("dns.google")
        );
    }

    #[test]
    fn service_heuristics() {
        assert_eq!(suspect_service("lhr25s34-in-f14.1e100.net", "Google LLC"), "Google");
        assert_eq!(suspect_service("example.com", "CLOUDFLARENET"), "Cloudflare");
        assert_eq!(suspect_service("pineapple.com", "Some ISP"), "");
        assert_eq!(suspect_service("", "Hetzner Online GmbH"), "Hetzner");
        assert_eq!(suspect_service("api.discord.com", ""), "Discord");
        assert_eq!(suspect_service("", ""), "");
        // OS-vendor / phone-home backbone tokens.
        assert_eq!(suspect_service("lhr25s34-in-f4.1e100.net", ""), "Google");
        assert_eq!(suspect_service("rr1---sn-abc123.googlevideo.com", ""), "Google");
        assert_eq!(suspect_service("i.ytimg.com", ""), "YouTube");
        assert_eq!(suspect_service("update.googleapis.com", ""), "Google");
        assert_eq!(suspect_service("fe3cr.delivery.mp.microsoft.com", ""), "Microsoft");
        assert_eq!(suspect_service("archive.ubuntu.com", ""), "Ubuntu");
        assert_eq!(suspect_service("time.cloudflare.com", ""), "Cloudflare");
        assert_eq!(suspect_service("pool.ntp.org", ""), "NTP");
    }

    #[test]
    fn v4_mapped_normalizes_for_geo() {
        // `::ffff:104.20.32.17` must collapse to plain IPv4 before the
        // routability filter, or mapped connections mis-geolocate.
        let mapped: IpAddr = "::ffff:104.20.32.17".parse().unwrap();
        let norm = match mapped {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(mapped),
            v4 => v4,
        };
        assert_eq!(norm, "104.20.32.17".parse::<IpAddr>().unwrap());
        assert!(is_routable(norm));
    }

    #[test]
    fn port_tags() {
        assert_eq!(port_service(443), "HTTPS");
        assert_eq!(port_service(53), "DNS");
        assert_eq!(port_service(22), "SSH");
        assert_eq!(port_service(12345), "");
    }

    #[test]
    fn transfer_counters_format() {
        assert_eq!(format_bytes(None), "—");
        assert_eq!(format_bytes(Some(0)), "0 B");
        assert_eq!(format_bytes(Some(860)), "860 B");
        assert_eq!(format_bytes(Some(2048)), "2.0 KB");
        assert_eq!(format_bytes(Some(12_582_912)), "12.0 MB");
    }

    #[test]
    fn online_token_bucket_refills_per_minute() {
        let mut left = 0usize;
        let mut win = 0u64;
        // First take opens a window with a full bucket.
        assert!(take_online_token(&mut left, &mut win));
        assert_eq!(left, ONLINE_PER_MINUTE - 1);
        // Exhaust it.
        for _ in 0..ONLINE_PER_MINUTE {
            take_online_token(&mut left, &mut win);
        }
        assert!(!take_online_token(&mut left, &mut win));
        // A 61 s-old window refills on next take.
        win -= 61;
        assert!(take_online_token(&mut left, &mut win));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_netlink_dump_shape() {
        // Shape-only: must never panic, every entry keyed by nonzero inode
        // with byte counts present. (Counters may be empty for other users'
        // sockets — that is an honest unknown, not a failure.)
        let map = tcp_byte_counters();
        for (ino, (rx, tx)) in &map {
            assert!(*ino != 0, "zero inode key");
            let _ = (rx, tx);
        }
    }

    #[test]
    fn routability_filter() {
        assert!(is_routable("142.250.72.14".parse().unwrap()));
        assert!(is_routable("1.1.1.1".parse().unwrap()));
        assert!(!is_routable("127.0.0.1".parse().unwrap()));
        assert!(!is_routable("192.168.1.20".parse().unwrap()));
        assert!(!is_routable("10.0.0.5".parse().unwrap()));
        assert!(!is_routable("100.64.0.1".parse().unwrap()));
        assert!(!is_routable("224.0.0.1".parse().unwrap()));
        assert!(!is_routable("::1".parse().unwrap()));
        assert!(!is_routable("fe80::1".parse().unwrap()));
        assert!(!is_routable("fc00::1".parse().unwrap()));
        assert!(is_routable("2606:4700:4700::1111".parse().unwrap()));
        // The snapshot keeps LAN scopes for the separate LAN section, while
        // loopback stays out.
        assert!(keep_remote("192.168.1.20".parse().unwrap()));
        assert!(keep_remote("10.0.0.5".parse().unwrap()));
        assert!(keep_remote("fe80::1".parse().unwrap()));
        assert!(keep_remote("fc00::1".parse().unwrap()));
        assert!(!keep_remote("127.0.0.1".parse().unwrap()));
        assert!(!keep_remote("::1".parse().unwrap()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_proc_snapshot_is_sane() {
        let conns = snapshot_connections();
        // Must never panic; every entry keeps a global or LAN remote + port.
        for c in &conns {
            assert!(keep_remote(c.remote_ip), "filtered remote {c:?}");
            assert!(c.remote_port != 0, "zero port {c:?}");
            assert!(c.proto == "TCP" || c.proto == "UDP");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_net_addrs() {
        assert_eq!(
            parse_net_addr("0100007F:0035", false),
            Some(("127.0.0.1".parse().unwrap(), 53))
        );
        // Real ESTABLISHED fixture (Cloudflare 2606:4700:10::6814:2011:443):
        // state must be 01, never 0A (LISTEN).
        let fixture = "   6: 000A0224856A02046404779E4B7BE94B:E6DC 00470626000010000000000011201468:01BB 01 00000000:00000000 02:00001167 00000000  1000        0 4463663 2 0000000000000000 21 4 21 10 -1";
        let f: Vec<&str> = fixture.split_whitespace().collect();
        assert_eq!(f[3], "01");
        assert_ne!(f[3], "0A");
        let (ip, port) = parse_net_addr(f[2], true).unwrap();
        assert_eq!(ip, "2606:4700:10::6814:2011".parse::<IpAddr>().unwrap());
        assert_eq!(port, 443);
        assert!(is_routable(ip));
        // Token 9 is the inode (data joins the queue pairs the header
        // prints split — counting header words lands on 11, wrongly).
        assert_eq!(f[9].parse::<u64>().ok(), Some(4463663));
        assert_eq!(
            parse_net_addr("00000000000000000000000001000000:0000", true),
            Some(("::1".parse().unwrap(), 0))
        );
        // 2001:db8::1 in kernel word order.
        let (ip, port) = parse_net_addr("B80D0120000000000000000001000000:01BB", true).unwrap();
        assert_eq!(ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(port, 443);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn table_signature_is_available() {
        // Fast poll must always answer (Some) on a live kernel — the
        // backend calls it every 5 s in live mode.
        assert!(connection_signature().is_some());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_system_images() {
        assert!(windows_is_system(4, "System"));
        assert!(windows_is_system(1234, "svchost.exe"));
        assert!(windows_is_system(1234, "MsMpEng"));
        assert!(!windows_is_system(1234, "brave.exe"));
        assert!(!windows_is_system(1234, "chrome.exe"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_row_layouts() {
        // Byte-exact against the MS MIB_*ROW_OWNER_PID layouts (the IPv6
        // scope-id fields are what naive 24/32-byte strides get wrong).
        assert_eq!(std::mem::size_of::<Tcp4Row>(), 24);
        assert_eq!(std::mem::size_of::<Tcp6Row>(), 52);
        assert_eq!(std::mem::size_of::<Udp4Row>(), 20);
        assert_eq!(std::mem::size_of::<Udp6Row>(), 52);
    }
}
