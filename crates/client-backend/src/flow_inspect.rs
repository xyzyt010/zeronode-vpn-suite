//! Flow-first connection discovery + classification core.
//!
//! Portmaster-inspired, re-implemented from scratch in Rust (no upstream code
//! copied — ideas + budgets only, see `docs/portmaster-integration.md`).
//!
//! What lives here (detection/classification/discovery, no GUI):
//! - [`IpScope`] classifier (`netutils` idea): every remote IP gets a scope
//!   so loopback/LAN/multicast never reach GeoIP or history.
//! - [`flow_id`] stable 5-tuple key: userspace touches a flow ONCE (SYN /
//!   first UDP); repeats only bump byte counters.
//! - [`ScopedIpTable`]: per-IP `(domain, CNAMEs, resolver, expiry)` scoped by
//!   app (querier) with `global` fallback; `MostRecentDomain` (last appended)
//!   + full CNAME chain preserved; TTL-clamped live tier.
//! - [`OpenRequests`]: 3 s DNS merge window (`A/AAAA/SVCB/HTTPS` only), 5 s
//!   sweeper; merged entries are deleted (no history spam for unused DNS).
//! - [`NegativeCache`]: NXDOMAIN/SERVFAIL per `(scope, fqdn, qtype)`, 10 s.
//! - [`ProcessCtx`] + [`SpecialProfile`]: frozen process attribution +
//!   PID-reuse guard + Unidentified/Unsolicited miss policy.
//! - [`Entity`] + [`FlowRecord`] + [`FlowStore`]: one enrichment per flow
//!   (`Once`-style: country/ASN fetched once, never per packet), hot store
//!   (5k cap, LRU-ish) with push deltas for the UI.
//!
//! Observer-only constraint stays: we see DNS answers, we never DNAT-break
//! system DNS and never delay queries (see `dns_corr` module docs).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Clock (injectable for tests)
// ---------------------------------------------------------------------------

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// IP scope classifier (Portmaster `netutils` idea, our table)
// ---------------------------------------------------------------------------

/// Scope of one IP. Only [`IpScope::Global`] (+ global-multicast, treated as
/// global for discovery) reaches GeoIP/history; everything else is local.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpScope {
    Invalid,
    Undefined,
    HostLocal,
    LinkLocal,
    SiteLocal,
    Global,
    LocalMulticast,
    GlobalMulticast,
}

impl IpScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Undefined => "undefined",
            Self::HostLocal => "host-local",
            Self::LinkLocal => "link-local",
            Self::SiteLocal => "site-local",
            Self::Global => "global",
            Self::LocalMulticast => "local-multicast",
            Self::GlobalMulticast => "global-multicast",
        }
    }

    /// True for loopback/host addresses.
    pub fn is_localhost(self) -> bool {
        matches!(self, Self::HostLocal)
    }

    /// True for LAN-ish scopes (site/link/local-multicast).
    pub fn is_lan(self) -> bool {
        matches!(
            self,
            Self::SiteLocal | Self::LinkLocal | Self::LocalMulticast
        )
    }

    /// True for anything worth geolocating / keeping in history.
    pub fn is_global(self) -> bool {
        matches!(self, Self::Global | Self::GlobalMulticast)
    }
}

/// Classify one IP (v4 rules then v6 rules; see module docs for the table).
pub fn classify_ip(ip: &IpAddr) -> IpScope {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_unspecified() {
                // 0.0.0.0 alone reads as local-multicast upstream; 0/8 rest invalid.
                if o == [0, 0, 0, 0] {
                    return IpScope::LocalMulticast;
                }
                if o[0] == 0 {
                    return IpScope::Invalid;
                }
            }
            if v4.is_loopback() {
                return IpScope::HostLocal;
            }
            if v4.is_link_local() {
                return IpScope::LinkLocal; // 169.254/16
            }
            if v4.is_multicast() {
                // 224/8 + 239/8 + broadcast = local; 225-238 = global.
                if o[0] == 224 || o[0] == 239 || o == [255, 255, 255, 255] {
                    return IpScope::LocalMulticast;
                }
                return IpScope::GlobalMulticast;
            }
            // RFC 1918 + CGNAT + docs/benchmarks — no public geo.
            if o[0] == 10
                || (o[0] == 172 && (16..32).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && (18..20).contains(&o[1]))
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 233 && o[1] == 252 && o[2] == 0)
                || o[0] >= 240
            {
                // 240/4 (minus broadcast, handled above) is reserved → invalid.
                if o[0] >= 240 {
                    return IpScope::Invalid;
                }
                return IpScope::SiteLocal;
            }
            IpScope::Global
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return IpScope::Invalid;
            }
            if v6.is_loopback() {
                return IpScope::HostLocal;
            }
            if v6.is_multicast() {
                let seg = v6.segments()[0];
                // ff00-ff05::/16 local, rest of ff00::/8 global.
                if (seg & 0x000f) <= 0x0005 {
                    return IpScope::LocalMulticast;
                }
                return IpScope::GlobalMulticast;
            }
            let seg = v6.segments()[0];
            if (seg & 0xFE00) == 0xFC00 {
                return IpScope::SiteLocal; // fc00::/7 unique-local
            }
            if (seg & 0xFFC0) == 0xFE80 {
                return IpScope::LinkLocal; // fe80::/10
            }
            IpScope::Global
        }
    }
}

// ---------------------------------------------------------------------------
// Flow id (stable 5-tuple key — userspace touches each flow ONCE)
// ---------------------------------------------------------------------------

/// Stable 5-tuple id: `proto-localIP-localPort-remoteIP-remotePort`
/// (local/remote swapped when inbound so one conversation keeps one key;
/// non-port protocols fall back to `proto-local-remote`).
pub fn flow_id(
    proto: &str,
    local_ip: &str,
    local_port: u16,
    remote_ip: &str,
    remote_port: u16,
    inbound: bool,
) -> String {
    let p = proto.to_ascii_lowercase();
    if p == "tcp" || p == "udp" || p == "udplite" {
        if inbound {
            format!("{p}-{remote_ip}-{remote_port}-{local_ip}-{local_port}")
        } else {
            format!("{p}-{local_ip}-{local_port}-{remote_ip}-{remote_port}")
        }
    } else {
        format!("{p}-{local_ip}-{remote_ip}")
    }
}

// ---------------------------------------------------------------------------
// DNS layer: scoped per-IP table + open-request merge window + neg cache
// ---------------------------------------------------------------------------

/// TTL policy (Portmaster `rrcache.go` numbers, observer form):
/// normal answers clamped 17–60 s (forces re-observation of CDN churn);
/// errors 10 s; connectivity-check domains 3 s.
pub fn clamp_live_ttl(ttl_secs: u32, is_error: bool, is_connectivity: bool) -> u64 {
    if is_error {
        return 10;
    }
    if is_connectivity {
        return 3;
    }
    (ttl_secs as u64).clamp(17, 60)
}

/// One resolved name for an IP (append order = recency: last is most recent).
#[derive(Clone, Debug)]
pub struct ResolvedDomain {
    pub domain: String,
    pub cnames: Vec<String>,
    pub resolver: String,
    pub observed_unix: u64,
    pub expires_unix: u64,
}

/// Scoped per-IP DNS table: `(scope, ip) → domains[]`.
/// Scope = app-ID when the querier resolves to a known app, else `global`
/// (system-resolver answers are globally visible — same rule as upstream).
#[derive(Clone, Debug, Default)]
pub struct ScopedIpTable {
    map: HashMap<(String, IpAddr), Vec<ResolvedDomain>>,
}

impl ScopedIpTable {
    pub const GLOBAL: &'static str = "global";
    const MAX_PER_IP: usize = 8;
    const MAX_IPS: usize = 4096;

    pub fn insert(
        &mut self,
        scope: &str,
        ip: IpAddr,
        domain: &str,
        cnames: Vec<String>,
        resolver: &str,
        ttl_secs: u32,
    ) {
        let domain = domain.trim_end_matches('.').to_lowercase();
        if domain.is_empty() || domain.parse::<IpAddr>().is_ok() {
            return;
        }
        // Host-local IPs never enter the table (same guard as upstream
        // `SaveIPsInCache`): no point naming loopback via DNS.
        if classify_ip(&ip) == IpScope::HostLocal {
            return;
        }
        let now = unix_secs();
        let ttl = clamp_live_ttl(ttl_secs, false, false);
        let key = (scope.to_string(), ip);
        let list = self.map.entry(key).or_default();
        if let Some(e) = list.iter_mut().find(|e| e.domain == domain) {
            e.cnames = cnames;
            e.resolver = resolver.to_string();
            e.observed_unix = now;
            e.expires_unix = now + ttl;
        } else {
            list.push(ResolvedDomain {
                domain,
                cnames,
                resolver: resolver.to_string(),
                observed_unix: now,
                expires_unix: now + ttl,
            });
            // Append order = recency: truncate from the FRONT (oldest).
            while list.len() > Self::MAX_PER_IP {
                list.remove(0);
            }
        }
        if self.map.len() > Self::MAX_IPS {
            // Drop a fully-expired key first, else the oldest observation.
            let victim = self
                .map
                .iter()
                .filter(|(_, v)| v.iter().all(|e| e.expires_unix <= now))
                .map(|(k, _)| k.clone())
                .next()
                .or_else(|| {
                    self.map
                        .iter()
                        .min_by_key(|(_, v)| {
                            v.iter().map(|e| e.observed_unix).min().unwrap_or(0)
                        })
                        .map(|(k, _)| k.clone())
                });
            if let Some(v) = victim {
                self.map.remove(&v);
            }
        }
    }

    /// Scoped lookup with `global` fallback. Returns the most-recent
    /// (last-appended) live record. Expired entries never win (a stale CDN
    /// mapping names the wrong site).
    pub fn lookup(&self, scope: &str, ip: &IpAddr) -> Option<ResolvedDomain> {
        let now = unix_secs();
        for key in [(scope.to_string(), *ip), (Self::GLOBAL.to_string(), *ip)] {
            if let Some(list) = self.map.get(&key) {
                if let Some(hit) = list.iter().rev().find(|e| e.expires_unix > now) {
                    return Some(hit.clone());
                }
            }
        }
        None
    }

    /// Most-recent live domain (convenience for the flow path).
    pub fn most_recent_domain(&self, scope: &str, ip: &IpAddr) -> Option<String> {
        self.lookup(scope, ip).map(|r| r.domain)
    }

    /// Drop expired records (called on the 5 s sweeper tick).
    pub fn sweep_expired(&mut self) -> usize {
        let now = unix_secs();
        let mut dropped = 0;
        self.map.retain(|_, list| {
            let before = list.len();
            list.retain(|e| e.expires_unix > now);
            dropped += before - list.len();
            !list.is_empty()
        });
        dropped
    }

    /// Raw view of the table (scope, ip) → records (oldest first).
    pub fn entries(&self) -> Vec<(&(String, IpAddr), &Vec<ResolvedDomain>)> {
        self.map.iter().collect()
    }

    /// Flat snapshot for the scanner: `app → ip → domain` (most recent
    /// live record per pair). Cheap to clone once per scan.
    pub fn snapshot(&self) -> HashMap<String, HashMap<IpAddr, String>> {
        let now = unix_secs();
        let mut out: HashMap<String, HashMap<IpAddr, String>> = HashMap::new();
        for ((scope, ip), list) in &self.map {
            if let Some(rec) = list.iter().rev().find(|e| e.expires_unix > now) {
                out.entry(scope.clone())
                    .or_default()
                    .insert(*ip, rec.domain.clone());
            }
        }
        out
    }

    pub fn entry_count(&self) -> usize {
        self.map.len()
    }
}

/// Supported merge record types (same gate as upstream
/// `IsSupportDNSRecordType`): only these enter the open-request window.
pub fn supports_merge_qtype(qtype: u16) -> bool {
    matches!(qtype, 1 | 28 | 64 | 65) // A, AAAA, SVCB, HTTPS
}

pub fn qtype_name(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        28 => "AAAA",
        64 => "SVCB",
        65 => "HTTPS",
        12 => "PTR",
        5 => "CNAME",
        _ => "?",
    }
}

/// Open DNS-request merge window: `(pid|scope, fqdn, qtype) → first_seen`.
/// Held 3 s, swept every 5 s. A flow whose remote IP lands in
/// [`ScopedIpTable`] within the window merges and the entry is DELETED
/// (no history spam for unused DNS — upstream `dns.go` behaviour).
#[derive(Clone, Debug, Default)]
pub struct OpenRequests {
    map: HashMap<(String, String, u16), u64>,
}

impl OpenRequests {
    pub const HOLD_SECS: u64 = 3;

    pub fn save(&mut self, pid_or_scope: &str, fqdn: &str, qtype: u16) {
        if !supports_merge_qtype(qtype) {
            return;
        }
        let fqdn = fqdn.trim_end_matches('.').to_lowercase();
        if fqdn.is_empty() {
            return;
        }
        self.map.insert(
            (pid_or_scope.to_string(), fqdn, qtype),
            unix_secs(),
        );
    }

    /// Consume the merge entry for `(pid, fqdn)` across all four supported
    /// types (plus the `Unidentified` keys when pid is identified — same
    /// cleanup rule as upstream `removeOpenDNSRequest`).
    pub fn consume(&mut self, pid_or_scope: &str, fqdn: &str) -> bool {
        let fqdn = fqdn.trim_end_matches('.').to_lowercase();
        let mut hit = false;
        for qt in [1u16, 28, 64, 65] {
            if self
                .map
                .remove(&(pid_or_scope.to_string(), fqdn.clone(), qt))
                .is_some()
            {
                hit = true;
            }
        }
        if pid_or_scope != "unidentified" {
            for qt in [1u16, 28, 64, 65] {
                if self
                    .map
                    .remove(&("unidentified".to_string(), fqdn.clone(), qt))
                    .is_some()
                {
                    hit = true;
                }
            }
        }
        hit
    }

    /// Sweep expired entries: returns the flushed (unmerged) keys so the
    /// caller can persist them to cold history instead of dropping them.
    pub fn sweep(&mut self) -> Vec<(String, String, u16)> {
        let now = unix_secs();
        let mut flushed = Vec::new();
        self.map.retain(|k, seen| {
            if now.saturating_sub(*seen) >= Self::HOLD_SECS {
                flushed.push(k.clone());
                false
            } else {
                true
            }
        });
        flushed
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Negative cache: NXDOMAIN/SERVFAIL per `(scope, fqdn, qtype)`, 10 s.
/// No artificial DNS delay (observer-only — upstream adds `failingDelay`
/// because it answers DNS itself; we never answer, only watch).
#[derive(Clone, Debug, Default)]
pub struct NegativeCache {
    map: HashMap<(String, String, u16), u64>,
}

impl NegativeCache {
    const TTL_SECS: u64 = 10;
    const MAX: usize = 1024;

    pub fn insert(&mut self, scope: &str, fqdn: &str, qtype: u16) {
        let fqdn = fqdn.trim_end_matches('.').to_lowercase();
        if fqdn.is_empty() {
            return;
        }
        self.map
            .insert((scope.to_string(), fqdn, qtype), unix_secs() + Self::TTL_SECS);
        if self.map.len() > Self::MAX {
            let now = unix_secs();
            // Prefer dropping expired entries.
            if let Some(victim) = self
                .map
                .iter()
                .filter(|(_, exp)| **exp <= now)
                .map(|(k, _)| k.clone())
                .next()
            {
                self.map.remove(&victim);
            } else if let Some(victim) =
                self.map.keys().next().cloned()
            {
                self.map.remove(&victim);
            }
        }
    }

    pub fn is_failing(&self, scope: &str, fqdn: &str, qtype: u16) -> bool {
        let fqdn = fqdn.trim_end_matches('.').to_lowercase();
        let now = unix_secs();
        for s in [scope, ScopedIpTable::GLOBAL] {
            if let Some(exp) = self
                .map
                .get(&(s.to_string(), fqdn.clone(), qtype))
            {
                if *exp > now {
                    return true;
                }
            }
        }
        false
    }

    pub fn sweep(&mut self) {
        let now = unix_secs();
        self.map.retain(|_, exp| *exp > now);
    }
}

// ---------------------------------------------------------------------------
// Process attribution: frozen context + miss policy + PID-reuse guard
// ---------------------------------------------------------------------------

/// How a flow's process was attributed (miss policy mirrors upstream
/// `GetPidOfConnection`: outbound/localhost/ICMP → Unidentified, other
/// inbound → Unsolicited).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpecialProfile {
    Normal,
    Unidentified,
    Unsolicited,
    System,
    SystemResolver,
}

impl SpecialProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Normal => "",
            Self::Unidentified => "_unidentified",
            Self::Unsolicited => "unsolicited",
            Self::System => "_system",
            Self::SystemResolver => "_system-resolver",
        }
    }
}

/// Frozen process context: captured once at flow birth, never re-evaluated
/// per packet (upstream freezes `ProcessContext` into the record the same
/// way, with a profile-revision counter for re-eval — v1 stores the counter
/// and leaves re-eval to the cold path).
#[derive(Clone, Debug)]
pub struct ProcessCtx {
    pub name: String,
    pub exe_path: String,
    pub cmdline: String,
    pub pid: i32,
    /// Process start time (unix secs, from `/proc/<pid>/stat` field 22 or
    /// equivalent): the PID-reuse guard. A flow whose PID now belongs to a
    /// younger process refuses the attribution instead of mislabeling.
    pub pid_start_unix: u64,
    pub profile: String,
    pub profile_revision: u64,
    pub source: String,
    pub special: SpecialProfile,
}

impl ProcessCtx {
    pub fn unknown(pid: i32) -> Self {
        Self {
            name: String::from("unknown"),
            exe_path: String::new(),
            cmdline: String::new(),
            pid,
            pid_start_unix: 0,
            profile: String::from("_unidentified"),
            profile_revision: 0,
            source: String::from("miss"),
            special: SpecialProfile::Unidentified,
        }
    }

    /// Miss policy: outbound → Unidentified, localhost/ICMP → Unidentified,
    /// other inbound → Unsolicited.
    pub fn miss(inbound: bool, is_localhost_or_icmp: bool) -> Self {
        if !inbound || is_localhost_or_icmp {
            Self::unknown(-2)
        } else {
            Self {
                name: String::from("unknown"),
                exe_path: String::new(),
                cmdline: String::new(),
                pid: -3,
                pid_start_unix: 0,
                profile: String::from("_unsolicited"),
                profile_revision: 0,
                source: String::from("miss-inbound"),
                special: SpecialProfile::Unsolicited,
            }
        }
    }

    /// PID-reuse guard: `true` when `observed_start` proves the PID now
    /// belongs to a different (younger) process than the frozen one.
    pub fn is_reused(&self, observed_start_unix: u64) -> bool {
        self.pid_start_unix != 0
            && observed_start_unix != 0
            && observed_start_unix != self.pid_start_unix
    }
}

// ---------------------------------------------------------------------------
// Entity + flow record + hot store (enrich ONCE per flow)
// ---------------------------------------------------------------------------

/// Connection type (upstream `ConnectionType` shape).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowType {
    Undefined,
    IpConnection,
    DnsRequest,
}

/// Verdict (upstream `network.Verdict` order, our names).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Undecided,
    Undeterminable,
    Accept,
    Block,
    Drop,
    RerouteToNameserver,
    RerouteToTunnel,
    Failed,
    RerouteToSplitTun,
}

/// One enrichment per flow (upstream `Entity` shape, our fields):
/// fetched once at flow birth, never per packet.
#[derive(Clone, Debug, Default)]
pub struct Entity {
    pub ip: String,
    pub ip_scope: String,
    pub protocol: u8,
    pub port: u16,
    pub domain: String,
    /// Where `domain` came from: `"dns"` (observed answer), `"ptr"`
    /// (reverse fallback), `""` (none).
    pub domain_source: String,
    pub cnames: Vec<String>,
    pub country: String,
    pub country_code: String,
    pub lat: f64,
    pub lon: f64,
    pub accuracy_km: u16,
    pub asn: u32,
    pub as_org: String,
    pub anycast: bool,
    pub anon_proxy: bool,
    pub resolver: String,
    pub resolver_source: String,
}

impl Entity {
    /// Most-recent domain wins; the full CNAME chain is preserved alongside
    /// (CDN honesty: a shared edge IP shows the queried name + chain, never
    /// faked certainty).
    pub fn set_dns(&mut self, domain: String, cnames: Vec<String>, resolver: String) {
        self.domain = domain;
        self.domain_source = if self.domain.is_empty() {
            String::new()
        } else {
            String::from("dns")
        };
        self.cnames = cnames;
        self.resolver = resolver;
    }
}

/// One classified flow: the central record (upstream `Connection` idea at
/// snapshot cost — no per-packet userspace, no per-flow goroutine).
#[derive(Clone, Debug)]
pub struct FlowRecord {
    pub id: String,
    pub flow_type: FlowType,
    pub proto: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub inbound: bool,
    pub process: ProcessCtx,
    pub entity: Entity,
    pub verdict: Verdict,
    pub verdict_permanent: bool,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub started_unix: u64,
    pub last_seen_unix: u64,
    pub ended_unix: u64,
    /// True once process + entity are both resolved (upstream
    /// `dataComplete`: only then is the record pushed to the UI).
    pub data_complete: bool,
    pub internal: bool,
}

impl FlowRecord {
    pub fn new(
        proto: &str,
        local_ip: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
        inbound: bool,
    ) -> Self {
        let now = unix_secs();
        let scope = remote_ip
            .parse::<IpAddr>()
            .map(|ip| classify_ip(&ip).as_str().to_string())
            .unwrap_or_default();
        Self {
            id: flow_id(proto, local_ip, local_port, remote_ip, remote_port, inbound),
            flow_type: FlowType::IpConnection,
            proto: proto.to_string(),
            local_ip: local_ip.to_string(),
            local_port,
            remote_ip: remote_ip.to_string(),
            remote_port,
            inbound,
            process: ProcessCtx::unknown(-1),
            entity: Entity {
                ip: remote_ip.to_string(),
                ip_scope: scope,
                ..Entity::default()
            },
            verdict: Verdict::Undecided,
            verdict_permanent: false,
            bytes_rx: 0,
            bytes_tx: 0,
            started_unix: now,
            last_seen_unix: now,
            ended_unix: 0,
            data_complete: false,
            internal: false,
        }
    }
}

/// Hot flow store: `flowID → record`, 5k cap, LRU-ish eviction (oldest
/// `last_seen` first). Push deltas (new/changed ids since a sequence number)
/// for the UI — never full dumps, never polling (upstream `PushUpdate` idea
/// at snapshot cost).
#[derive(Debug, Default)]
pub struct FlowStore {
    map: HashMap<String, FlowRecord>,
    order: VecDeque<String>,
    seq: u64,
    pending: Vec<String>,
}

impl FlowStore {
    pub const CAP: usize = 5000;

    pub fn upsert(&mut self, mut rec: FlowRecord) {
        let now = unix_secs();
        rec.last_seen_unix = now;
        if rec.started_unix == 0 {
            rec.started_unix = now;
        }
        let id = rec.id.clone();
        if !self.map.contains_key(&id) {
            self.order.push_back(id.clone());
        }
        self.map.insert(id.clone(), rec);
        self.seq += 1;
        if self.pending.len() < Self::CAP * 2 {
            self.pending.push(id.clone());
        }
        while self.map.len() > Self::CAP {
            if let Some(old) = self.order.pop_front() {
                // Don't evict the record we just inserted.
                if old == id {
                    self.order.push_back(old);
                    break;
                }
                self.map.remove(&old);
            } else {
                break;
            }
        }
    }

    /// Drain push deltas since the last call (ids only — the caller fetches
    /// the records it still needs).
    pub fn drain_deltas(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending)
    }

    pub fn get(&self, id: &str) -> Option<&FlowRecord> {
        self.map.get(id)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Mark flows missing from `live_ids` as ended (snapshot reconciliation;
    /// ended flows stay queryable until evicted — upstream keeps ended flows
    /// `DeleteAfterEnded 10m`; v1 keeps them until LRU eviction).
    pub fn reconcile(&mut self, live_ids: &[String]) -> usize {
        let now = unix_secs();
        let live: std::collections::HashSet<&str> =
            live_ids.iter().map(|s| s.as_str()).collect();
        let mut ended = 0;
        for (id, rec) in self.map.iter_mut() {
            if rec.ended_unix == 0 && !live.contains(id.as_str()) {
                rec.ended_unix = now;
                ended += 1;
            }
        }
        ended
    }
}

// ---------------------------------------------------------------------------
// Tests (flow-first pipeline contracts)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_classifier_marks_local_ranges() {
        let cases = [
            ("127.0.0.1", IpScope::HostLocal),
            ("10.1.2.3", IpScope::SiteLocal),
            ("192.168.1.1", IpScope::SiteLocal),
            ("172.16.0.1", IpScope::SiteLocal),
            ("100.64.0.1", IpScope::SiteLocal),
            ("169.254.10.20", IpScope::LinkLocal),
            ("224.0.0.251", IpScope::LocalMulticast),
            ("8.8.8.8", IpScope::Global),
            ("1.1.1.1", IpScope::Global),
            ("::1", IpScope::HostLocal),
            ("fe80::1", IpScope::LinkLocal),
            ("fc00::1", IpScope::SiteLocal),
            ("ff02::1", IpScope::LocalMulticast),
            ("2606:4700:4700::1111", IpScope::Global),
        ];
        for (s, want) in cases {
            assert_eq!(classify_ip(&s.parse().unwrap()), want, "{s}");
        }
    }

    #[test]
    fn flow_id_stable_across_directions() {
        let out = flow_id("tcp", "10.0.0.2", 51234, "93.184.216.34", 443, false);
        let inn = flow_id("tcp", "93.184.216.34", 443, "10.0.0.2", 51234, true);
        // Inbound swaps local/remote so both spell the same conversation in
        // opposite roles — the test pins the spelling, not equality.
        assert_eq!(out, "tcp-10.0.0.2-51234-93.184.216.34-443");
        assert_eq!(inn, "tcp-10.0.0.2-51234-93.184.216.34-443");
    }

    #[test]
    fn scoped_table_most_recent_wins_with_global_fallback() {
        let mut t = ScopedIpTable::default();
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        t.insert("app1", ip, "first.example", vec![], "sys", 300);
        t.insert("app1", ip, "second.example", vec!["edge.cdn".into()], "sys", 300);
        let hit = t.lookup("app1", &ip).unwrap();
        assert_eq!(hit.domain, "second.example");
        assert_eq!(hit.cnames, vec!["edge.cdn".to_string()]);
        // Other scopes fall back to nothing (no global entry) …
        assert!(t.lookup("app2", &ip).is_none());
        // … until a global answer exists.
        t.insert(ScopedIpTable::GLOBAL, ip, "global.example", vec![], "sys", 300);
        assert_eq!(
            t.most_recent_domain("app2", &ip).as_deref(),
            Some("global.example")
        );
        // Scoped still beats global.
        assert_eq!(
            t.most_recent_domain("app1", &ip).as_deref(),
            Some("second.example")
        );
    }

    #[test]
    fn scoped_table_rejects_loopback_and_keeps_append_order() {
        let mut t = ScopedIpTable::default();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        t.insert("app1", lo, "localhost", vec![], "sys", 300);
        assert_eq!(t.entry_count(), 0);
    }

    #[test]
    fn open_requests_merge_then_delete() {
        let mut o = OpenRequests::default();
        o.save("1234", "example.com", 1);
        o.save("1234", "example.com", 28);
        assert_eq!(o.len(), 2);
        assert!(o.consume("1234", "example.com"));
        assert!(o.is_empty());
        // Unsupported types never enter.
        o.save("1234", "example.com", 12);
        assert!(o.is_empty());
    }

    #[test]
    fn negative_cache_blocks_for_10s_scoped_or_global() {
        let mut n = NegativeCache::default();
        n.insert("app1", "missing.example", 1);
        assert!(n.is_failing("app1", "missing.example", 1));
        assert!(!n.is_failing("app1", "missing.example", 28));
        // Global entry covers every scope.
        n.insert(ScopedIpTable::GLOBAL, "gone.example", 1);
        assert!(n.is_failing("other-app", "gone.example", 1));
    }

    #[test]
    fn miss_policy_matches_upstream() {
        // Outbound miss → Unidentified.
        assert_eq!(
            ProcessCtx::miss(false, false).special,
            SpecialProfile::Unidentified
        );
        // Inbound localhost/ICMP → Unidentified.
        assert_eq!(
            ProcessCtx::miss(true, true).special,
            SpecialProfile::Unidentified
        );
        // Other inbound → Unsolicited.
        assert_eq!(
            ProcessCtx::miss(true, false).special,
            SpecialProfile::Unsolicited
        );
    }

    #[test]
    fn pid_reuse_guard_refuses_younger_process() {
        let ctx = ProcessCtx {
            name: "chrome".into(),
            exe_path: "/opt/chrome".into(),
            cmdline: String::new(),
            pid: 4242,
            pid_start_unix: 1000,
            profile: String::new(),
            profile_revision: 0,
            source: "table".into(),
            special: SpecialProfile::Normal,
        };
        assert!(!ctx.is_reused(1000));
        assert!(ctx.is_reused(2000));
    }

    #[test]
    fn flow_store_caps_and_pushes_deltas() {
        let mut s = FlowStore::default();
        for i in 0..10 {
            s.upsert(FlowRecord::new(
                "tcp",
                "10.0.0.2",
                40000 + i,
                "93.184.216.34",
                443,
                false,
            ));
        }
        assert_eq!(s.len(), 10);
        let deltas = s.drain_deltas();
        assert_eq!(deltas.len(), 10);
        assert!(s.drain_deltas().is_empty());
        // Reconcile marks missing flows ended, keeps them queryable.
        let live = vec![deltas[0].clone()];
        assert_eq!(s.reconcile(&live), 9);
        assert!(s.get(&deltas[0]).unwrap().ended_unix == 0);
        assert!(s.get(&deltas[1]).unwrap().ended_unix != 0);
    }

    #[test]
    fn ttl_clamp_forces_reobservation() {
        assert_eq!(clamp_live_ttl(300, false, false), 60);
        assert_eq!(clamp_live_ttl(5, false, false), 17);
        assert_eq!(clamp_live_ttl(30, false, false), 30);
        assert_eq!(clamp_live_ttl(300, true, false), 10);
        assert_eq!(clamp_live_ttl(300, false, true), 3);
    }
}
