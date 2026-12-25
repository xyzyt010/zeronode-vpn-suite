//! Efficiency instrumentation (performance-optimization plan, Phase 0).
//!
//! Cheap atomic counters on the hot paths plus a QA-only synthetic ledger
//! fixture. Nothing here changes behaviour: counters are always collected
//! (a few relaxed atomic adds), but the only *visible* surface is the
//! `ZN_PERF=1` debug line in Settings → Connection map. `ZN_QA_ROWS=N`
//! injects N synthetic session rows once (isolated-display QA only) so
//! worst-case frame cost is reproducible without real traffic.

use std::sync::atomic::{AtomicU64, Ordering};

pub struct PerfCounters {
    /// Snapshot publishes (backend → UI).
    pub snapshots: AtomicU64,
    /// Helper `dns_export` round-trips (was 5 per scan before B1).
    pub exports: AtomicU64,
    /// Bytes received across all helper replies (export churn indicator).
    pub export_bytes: AtomicU64,
    /// Live-connections view-model rebuilds (filter/group/sort passes).
    pub view_rebuilds: AtomicU64,
    /// Connection rows actually constructed by the renderer.
    pub rows_rendered: AtomicU64,
    /// Rows skipped by scroll culling (F5) — work NOT done.
    pub rows_culled: AtomicU64,
    /// Hover cards built (lazy since F1 — should track real hovers only).
    pub hover_builds: AtomicU64,
    /// egui frames run.
    pub frames: AtomicU64,
}

pub static PERF: PerfCounters = PerfCounters {
    snapshots: AtomicU64::new(0),
    exports: AtomicU64::new(0),
    export_bytes: AtomicU64::new(0),
    view_rebuilds: AtomicU64::new(0),
    rows_rendered: AtomicU64::new(0),
    rows_culled: AtomicU64::new(0),
    hover_builds: AtomicU64::new(0),
    frames: AtomicU64::new(0),
};

#[inline]
pub fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

/// True when the `ZN_PERF=1` debug readout should render.
pub fn perf_visible() -> bool {
    use std::sync::OnceLock;
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("ZN_PERF").map(|v| v == "1").unwrap_or(false))
}

/// One-line counter readout for the Settings → Connection map debug row.
pub fn perf_line(session_len: usize, geo_ips: usize, sni_len: usize) -> String {
    let p = &PERF;
    format!(
        "perf: snap {} · export {} ({:.1} MB) · view rebuilds {} · rows {} (culled {}) · hovers {} · frames {} · ledger {} · geo {} · sni {}",
        p.snapshots.load(Ordering::Relaxed),
        p.exports.load(Ordering::Relaxed),
        p.export_bytes.load(Ordering::Relaxed) as f64 / 1_048_576.0,
        p.view_rebuilds.load(Ordering::Relaxed),
        p.rows_rendered.load(Ordering::Relaxed),
        p.rows_culled.load(Ordering::Relaxed),
        p.hover_builds.load(Ordering::Relaxed),
        p.frames.load(Ordering::Relaxed),
        session_len,
        geo_ips,
        sni_len,
    )
}

// ---------------------------------------------------------------------------
// QA fixture (ZN_QA_ROWS=N): synthetic worst-case ledger, injected once.
// ---------------------------------------------------------------------------

/// Row count requested via `ZN_QA_ROWS` (0 = off). QA only — never set in a
/// normal desktop session.
pub fn qa_rows_requested() -> usize {
    use std::sync::OnceLock;
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("ZN_QA_ROWS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0)
            .min(4000)
    })
}

/// Deterministic synthetic ledger: varied apps / IPv4 / IPv6 / protocols /
/// ports, including byte-identical duplicate sockets (older timestamps) and
/// multi-port groups so the §2 merge behaviour is exercised exactly.
pub fn qa_fixture_rows(n: usize) -> Vec<vpn_suite_core::model::ConnGeoConn> {
    use vpn_suite_core::model::{
        ConnDomainSource, ConnGeoConn, ConnNameProto, ConnProto, ConnScope, SharedStr,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Simple LCG — reproducible across runs (A/B comparisons stay honest).
    let mut seed: u64 = 0x5eed_1234_abcd;
    let mut rnd = move || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as u32
    };
    const APPS: &[(&str, &str)] = &[
        ("firefox", "Firefox"),
        ("chrome", "Google Chrome"),
        ("brave", "Brave"),
        ("qbittorrent", "qBittorrent"),
        ("ssh", ""),
        ("systemd-resolved", ""),
        ("spotify", "Spotify"),
        ("steam", "Steam"),
    ];
    const COUNTRIES: &[(&str, &str, &str, f64, f64)] = &[
        ("DE", "Germany", "Frankfurt", 50.11, 8.68),
        ("US", "United States", "Ashburn", 39.04, -77.49),
        ("NL", "Netherlands", "Amsterdam", 52.37, 4.90),
        ("GB", "United Kingdom", "London", 51.51, -0.13),
        ("JP", "Japan", "Tokyo", 35.68, 139.69),
        ("FR", "France", "Paris", 48.86, 2.35),
    ];
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    while out.len() < n {
        let (process, app_name) = APPS[(rnd() as usize) % APPS.len()];
        let v6 = rnd() % 3 == 0;
        let proto = if rnd() % 4 == 0 { ConnProto::Udp } else { ConnProto::Tcp };
        let o1 = rnd() % 250 + 1;
        let o2 = rnd() % 250 + 1;
        let remote_ip = if v6 {
            format!("2606:4700:{:x}:{:x}::{:x}", o1, o2, rnd() % 0xffff + 1)
        } else {
            format!("104.{}.{}.{}", o1, o2, rnd() % 250 + 1)
        };
        // A few well-known ports plus ephemeral ones; the same (app, ip,
        // proto) deliberately recurs with different ports (merge groups).
        let remote_port = [443u16, 8443, 9443, 53, 80, 5228][(rnd() as usize) % 6];
        let local_port = 40000 + (rnd() % 20000) as u16;
        let local_ip = if v6 {
            String::from("2a02:168:6426::1")
        } else {
            String::from("192.168.1.23")
        };
        let (cc, country, city, lat, lon) = COUNTRIES[(rnd() as usize) % COUNTRIES.len()];
        let ended = rnd() % 5 == 0;
        let anycast = rnd() % 17 == 0;
        let lan = rnd() % 19 == 0;
        let domain = if rnd() % 4 == 0 {
            String::new()
        } else {
            format!("site{}.example-{}.net", rnd() % 40, cc.to_lowercase())
        };
        let (scope, rip) = if lan {
            (ConnScope::SiteLocal, format!("192.168.1.{}", rnd() % 250 + 1))
        } else {
            (ConnScope::Global, remote_ip.clone())
        };
        let id = format!(
            "{}-{}-{}-{}-{}",
            proto.as_str().to_lowercase(),
            local_ip,
            local_port,
            rip,
            remote_port
        );
        let last_seen = now.saturating_sub((rnd() % 900) as u64);
        let mut c = ConnGeoConn {
            id: id.clone(),
            process: SharedStr::new(process),
            app_name: SharedStr::new(app_name),
            exe_path: SharedStr::new(&format!("/usr/bin/{process}")),
            icon_path: SharedStr::default(),
            pid: 1000 + rnd() % 9000,
            proto,
            local_ip: SharedStr::new(&local_ip),
            local_port,
            remote_ip: SharedStr::new(&rip),
            remote_port,
            ip_version: if lan { 4 } else if v6 { 6 } else { 4 },
            scope,
            direction: vpn_suite_core::model::ConnDirection::Outbound,
            domain: SharedStr::new(&domain),
            domain_source: if domain.is_empty() {
                ConnDomainSource::None
            } else if rnd() % 2 == 0 {
                ConnDomainSource::Sni
            } else {
                ConnDomainSource::Dns
            },
            name_proto: if proto == ConnProto::Udp {
                ConnNameProto::Quic
            } else {
                ConnNameProto::Tls
            },
            service: SharedStr::new(if rnd() % 3 == 0 { "Cloudflare" } else { "" }),
            isp: SharedStr::new("Example ISP"),
            asn: 13335,
            as_org: SharedStr::new("CLOUDFLARENET"),
            anycast: !lan && anycast,
            secure_dns: false,
            secure_dns_provider: String::new(),
            country_code: SharedStr::new(if lan { "" } else if anycast { "__" } else { cc }),
            country: SharedStr::new(if lan { "" } else if anycast { "Anycast" } else { country }),
            city: SharedStr::new(if lan || anycast { "" } else { city }),
            region: SharedStr::new(if lan || anycast { "" } else { "Region" }),
            lat: if lan || anycast { 0.0 } else { lat },
            lon: if lan || anycast { 0.0 } else { lon },
            is_domain: !domain.is_empty(),
            system: process == "systemd-resolved" || process == "ssh",
            rx_bytes: if proto == ConnProto::Tcp {
                Some((rnd() % 50_000_000) as u64)
            } else {
                None
            },
            tx_bytes: if proto == ConnProto::Tcp {
                Some((rnd() % 5_000_000) as u64)
            } else {
                None
            },
            first_seen_unix: last_seen.saturating_sub(60 + (rnd() % 3600) as u64),
            last_seen_unix: last_seen,
            active: !ended,
            unplaced: lan || anycast,
        };
        if anycast && !lan {
            c.country_code = SharedStr::new("__");
            c.country = SharedStr::new("Anycast");
        }
        out.push(c);
        // Every 7th row: a byte-identical socket with an OLDER timestamp —
        // the §2 dedup must collapse it into the newer one, never show it.
        if i % 7 == 0 && out.len() < n {
            let mut dup = out.last().unwrap().clone();
            dup.last_seen_unix = last_seen.saturating_sub(120);
            dup.first_seen_unix = dup.first_seen_unix.saturating_sub(30);
            dup.active = false;
            dup.rx_bytes = dup.rx_bytes.map(|v| v / 2);
            out.push(dup);
        }
        i += 1;
    }
    out.truncate(n);
    out
}
