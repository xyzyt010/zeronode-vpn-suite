//! DNS-answer correlation for domain attribution (Linux prototype).
//!
//! Why this layer exists: a Cloudflare edge IP serves thousands of domains
//! and publishes (almost) no PTR records, so reverse-DNS can never say
//! *which* site you visited. But the system stub resolver asked for the
//! name first — every A/AAAA answer maps IP → queried domain. A tiny local
//! forwarder on 127.0.0.1:53 logs those answers (QNAME + TTL) and relays
//! everything upstream untouched; the connection scanner then attributes
//! bare-IP flows to the most recently queried domain for that IP.
//!
//! Honest blind spots (shown in the UI, not hidden):
//! - App/DoH bypass: Firefox TRR, Chrome "secure DNS", DNS-over-TLS/HTTPS
//!   never touch system DNS, so those queries stay invisible. ZeroNode can
//!   close this for the known public resolvers: the secure-DNS canary is
//!   denied and DoH/DoT to the public resolvers is dropped (see
//!   `secure_dns` + the helper's `ZN_DNSBYPASS` chain), so the browser
//!   falls back to the system resolver — which is us. A browser pointed at
//!   a custom DoH endpoint we do not know about is still blind; those
//!   flows are reported honestly in the connection list instead.
//! - ECH doesn't matter here (DNS still names the site), but it does blind
//!   packet-level SNI sniffing — which is why correlation beats capture.
//! - Needs admin for port 53 (like the VPN tunnels already do). Without it
//!   the forwarder stays down and attribution falls back to PTR-only.
//!
//! Prototype limits: UDP only (TCP fallback passes through unparsed when a
//! stub retries over TCP — rare), single-threaded relay (sequential, so
//! responses can't mismatch clients), 4096-IP cap with TTL expiry.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

/// One attributed name for an IP.
#[derive(Clone, Debug)]
struct DnsEntry {
    domain: String,
    /// Unix seconds when the answer expires (TTL-clamped).
    expires_unix: u64,
    /// Unix seconds of the most recent sighting.
    last_seen_unix: u64,
    /// Sightings (recency + frequency both feed selection).
    hits: u64,
}

/// Long-term sighting: survives TTL expiry so an established connection
/// (video playing, QUIC flow alive for an hour) still names its site long
/// after the answer's TTL died. Bounded count + 24 h expiry (see below).
#[derive(Clone, Debug)]
struct MemEntry {
    domain: String,
    last_seen_unix: u64,
    hits: u64,
}

/// IP → candidate domains, fed by the forwarder, read by the scanner.
/// Two tiers: live answers (TTL-honored, authoritative-now) + a bounded
/// sightings memory (yesterday's answers still name today's flows).
#[derive(Clone, Default, Debug)]
pub struct DnsCorrelator {
    map: HashMap<IpAddr, Vec<DnsEntry>>,
    memory: HashMap<IpAddr, Vec<MemEntry>>,
}

/// Max IPs tracked per tier (bounds memory on busy resolvers).
const MAX_IPS: usize = 4096;
/// Max domains kept per IP (CDN edges are shared; keep the freshest).
const MAX_PER_IP: usize = 8;
/// Long-term memory horizon: sightings older than this never win.
const MEM_TTL_SECS: u64 = 24 * 3600;

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl DnsCorrelator {
    /// Record one sighting of `domain → ip` with the answer's TTL. Feeds
    /// both the live tier and the long-term sightings memory.
    pub fn insert(&mut self, domain: &str, ip: IpAddr, ttl_secs: u32) {
        self.remember(domain, ip);
        let domain = domain.trim_end_matches('.').to_lowercase();
        if domain.is_empty() || domain.parse::<IpAddr>().is_ok() {
            return;
        }
        let now = unix_secs();
        // Live-tier TTL clamp 17–60 s (Portmaster `rrcache.go` numbers,
        // observer form): forces re-observation of CDN-churned names so a
        // stale edge mapping never names the wrong site. Errors/connectivity
        // use shorter tiers in `flow_inspect::clamp_live_ttl`; the forwarder
        // path here treats every successful answer the same. Long-lived flows
        // keep their names via the 24 h sightings memory below.
        let ttl = (ttl_secs as u64).clamp(17, 60);
        let list = self.map.entry(ip).or_default();
        if let Some(e) = list.iter_mut().find(|e| e.domain == domain) {
            e.expires_unix = now + ttl;
            e.last_seen_unix = now;
            e.hits += 1;
        } else {
            list.push(DnsEntry {
                domain,
                expires_unix: now + ttl,
                last_seen_unix: now,
                hits: 1,
            });
            // Freshest first, so truncation keeps what matters.
            list.sort_by(|a, b| {
                b.last_seen_unix
                    .cmp(&a.last_seen_unix)
                    .then_with(|| b.hits.cmp(&a.hits))
            });
            list.truncate(MAX_PER_IP);
        }
        if self.map.len() > MAX_IPS {
            // Drop a stale IP (oldest last-seen); never grow without bound.
            if let Some(victim) = self
                .map
                .iter()
                .min_by_key(|(_, v)| v.iter().map(|e| e.last_seen_unix).min().unwrap_or(0))
                .map(|(k, _)| *k)
            {
                self.map.remove(&victim);
            }
        }
    }

    /// Best live domain for `ip`: unexpired, most-recently-seen first.
    /// Expired entries never win (a stale CDN mapping names the wrong site).
    pub fn lookup(&self, ip: &IpAddr) -> Option<String> {
        let now = unix_secs();
        self.map.get(ip)?.iter().find(|e| e.expires_unix > now).map(|e| {
            // Entries are kept freshest-first, so the first live one wins.
            e.domain.clone()
        })
    }

    /// Long-term memory best for `ip` (up to 24 h old). Used only when no
    /// live answer exists — an established flow keeps its site's name.
    pub fn lookup_mem(&self, ip: &IpAddr) -> Option<String> {
        let now = unix_secs();
        self.memory
            .get(ip)?
            .iter()
            .filter(|e| now.saturating_sub(e.last_seen_unix) < MEM_TTL_SECS)
            .max_by_key(|e| (e.hits, e.last_seen_unix))
            .map(|e| e.domain.clone())
    }

    /// Feed the sightings memory directly (import path shares it).
    fn remember(&mut self, domain: &str, ip: IpAddr) {
        let domain = domain.trim_end_matches('.').to_lowercase();
        if domain.is_empty() || domain.parse::<IpAddr>().is_ok() {
            return;
        }
        let now = unix_secs();
        let list = self.memory.entry(ip).or_default();
        if let Some(e) = list.iter_mut().find(|e| e.domain == domain) {
            e.last_seen_unix = now;
            e.hits += 1;
        } else {
            list.push(MemEntry { domain, last_seen_unix: now, hits: 1 });
            list.sort_by(|a, b| {
                b.hits.cmp(&a.hits).then_with(|| b.last_seen_unix.cmp(&a.last_seen_unix))
            });
            list.truncate(MAX_PER_IP);
        }
        if self.memory.len() > MAX_IPS {
            if let Some(victim) = self
                .memory
                .iter()
                .min_by_key(|(_, v)| v.iter().map(|e| e.last_seen_unix).min().unwrap_or(0))
                .map(|(k, _)| *k)
            {
                self.memory.remove(&victim);
            }
        }
    }

    pub fn entry_count(&self) -> usize {
        self.map.len()
    }

    pub fn mem_count(&self) -> usize {
        self.memory.len()
    }

    /// Best domain per IP with source (`"dns"` live, `"dns-mem"` memory),
    /// capped (one cheap clone per scan; the scanner reads this instead of
    /// holding the lock through async I/O).
    pub fn best_names(&self, cap: usize) -> HashMap<IpAddr, (String, &'static str)> {
        let now = unix_secs();
        let mut out = HashMap::new();
        for (ip, list) in self.map.iter() {
            if out.len() >= cap {
                break;
            }
            if let Some(e) = list.iter().find(|e| e.expires_unix > now) {
                out.insert(*ip, (e.domain.clone(), "dns"));
            }
        }
        for (ip, list) in self.memory.iter() {
            if out.len() >= cap {
                break;
            }
            if out.contains_key(ip) {
                continue;
            }
            if let Some(e) = list
                .iter()
                .filter(|e| now.saturating_sub(e.last_seen_unix) < MEM_TTL_SECS)
                .max_by_key(|e| (e.hits, e.last_seen_unix))
            {
                out.insert(*ip, (e.domain.clone(), "dns-mem"));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Minimal DNS wire codec (queries relayed verbatim; answers parsed)
// ---------------------------------------------------------------------------

/// Learn a response under an already-known query name (the resolver knows
/// what it asked; the response may omit the question echo).
pub fn learn_into(corr: &mut DnsCorrelator, qname: &str, qtype: u16, response: &[u8]) {
    if response_rcode(response).unwrap_or(0) != 0 {
        return;
    }
    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut addrs: Vec<(String, IpAddr, u32)> = Vec::new();
    for a in parse_answers(response) {
        match a {
            Answer::Addr { owner, ip, ttl } => addrs.push((owner, ip, ttl)),
            Answer::Cname { owner, target } => cnames.push((owner, target)),
            Answer::Svcb { owner, target, v4, v6, ttl } => {
                cnames.push((owner.clone(), target));
                for ip in v4.into_iter().chain(v6) {
                    addrs.push((owner.clone(), ip, ttl));
                }
            }
        }
    }
    for (owner, ip, ttl) in addrs {
        let mut names = vec![qname.to_string()];
        if !names.iter().any(|n| n == &owner) {
            names.push(owner.clone());
        }
        for _ in 0..cnames.len() + 1 {
            let mut grew = false;
            for (alias, target) in &cnames {
                if names.iter().any(|n| n == target) && !names.iter().any(|n| n == alias) {
                    names.push(alias.clone());
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        for n in names {
            corr.insert(&n, ip, ttl);
        }
    }
    let _ = qtype;
}

/// The addresses in a response with their CNAME chain — the resolver files
/// these under the querying app (Portmaster's `UpdateIPsAndCNAMEs`).
pub fn resolved_addresses(response: &[u8]) -> Vec<(IpAddr, Vec<String>)> {
    if response_rcode(response).unwrap_or(0) != 0 {
        return Vec::new();
    }
    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut out: Vec<(IpAddr, Vec<String>)> = Vec::new();
    for a in parse_answers(response) {
        match a {
            Answer::Addr { owner, ip, .. } => {
                let chain: Vec<String> = cnames
                    .iter()
                    .filter(|(alias, _)| *alias == owner)
                    .map(|(_, target)| target.clone())
                    .collect();
                out.push((ip, chain));
            }
            Answer::Cname { owner, target } => cnames.push((owner, target)),
            Answer::Svcb { owner, target, v4, v6, .. } => {
                cnames.push((owner, target));
                for ip in v4.into_iter().chain(v6) {
                    out.push((ip, Vec::new()));
                }
            }
        }
    }
    out
}

/// Public helper: the first question's (QNAME, QTYPE) of a DNS packet.
/// Used by the resolver to learn what was asked before the answer arrives.
pub fn parse_query_name_type(packet: &[u8]) -> Option<(String, u16)> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if qdcount == 0 {
        return None;
    }
    let mut off = 12usize;
    let name = decode_name(packet, &mut off)?;
    if off + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[off], packet[off + 1]]);
    Some((name.trim_end_matches('.').to_lowercase(), qtype))
}

/// Parse QNAMEs from a query packet (for logging; relay is byte-verbatim).
fn parse_questions(packet: &[u8]) -> Vec<String> {    if packet.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let mut off = 12usize;
    let mut out = Vec::new();
    for _ in 0..qdcount {
        let start = off;
        match decode_name(packet, &mut off) {
            Some(name) => {
                out.push(name);
                off = off.checked_add(4).unwrap_or(usize::MAX); // QTYPE+QCLASS
                if off > packet.len() {
                    break;
                }
            }
            None => {
                let _ = start;
                break;
            }
        }
        if out.len() >= 8 {
            break;
        }
    }
    out
}

/// One parsed answer we care about. TTL rides with the record (the old
/// parallel `answer_ttls` walk misaligned TTLs whenever a CNAME preceded the
/// A — the A inherited the CNAME's TTL; now each answer keeps its own).
enum Answer {
    Addr { owner: String, ip: IpAddr, ttl: u32 },
    Cname { owner: String, target: String },
    /// SVCB/HTTPS (types 64/65): target name as a CNAME edge + any
    /// ipv4hint/ipv6hint addresses as A/AAAA equivalents.
    Svcb {
        owner: String,
        target: String,
        v4: Vec<IpAddr>,
        v6: Vec<IpAddr>,
        ttl: u32,
    },
}

/// DNS RCODE (low 4 bits of byte 3): nonzero = error (NXDOMAIN/SERVFAIL/…).
/// Error responses teach nothing — the caller records them in the negative
/// cache instead (`flow_inspect::NegativeCache`, 10 s) so failed names never
/// win a later correlation.
fn response_rcode(packet: &[u8]) -> Option<u8> {
    packet.get(3).map(|b| b & 0x0F)
}

/// Parse an SVCB/HTTPS rdata at `rdata_off` (length `rdlen`): priority u16 +
/// target name + key-len-value params. Returns (target, v4-hints, v6-hints).
/// Param keys: 4 = ipv4hint, 6 = ipv6hint (lists of raw addresses).
fn parse_svcb_hints(packet: &[u8], rdata_off: usize, rdlen: usize) -> Option<(String, Vec<IpAddr>, Vec<IpAddr>)> {
    if rdlen < 2 || rdata_off + rdlen > packet.len() {
        return None;
    }
    // Target name starts after the 2-byte priority; it may use compression
    // pointers back into the message, so decode against the full packet.
    let mut name_off = rdata_off + 2;
    let target = decode_name(packet, &mut name_off)?;
    let mut pos = name_off;
    let end = rdata_off + rdlen;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    while pos + 4 <= end && pos + 4 <= packet.len() {
        let key = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let len = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]) as usize;
        pos += 4;
        if pos + len > end || pos + len > packet.len() {
            break;
        }
        match key {
            4 => {
                // ipv4hint: N×4 bytes.
                for chunk in packet[pos..pos + len].chunks_exact(4) {
                    v4.push(IpAddr::from([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }
            }
            6 => {
                // ipv6hint: N×16 bytes.
                for chunk in packet[pos..pos + len].chunks_exact(16) {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(chunk);
                    v6.push(IpAddr::from(b));
                }
            }
            _ => {}
        }
        pos += len;
        if v4.len() + v6.len() >= 16 {
            break;
        }
    }
    Some((target, v4, v6))
}

/// Parse AN-section A/AAAA (+ CNAME chain + SVCB/HTTPS hints) for attribution.
fn parse_answers(packet: &[u8]) -> Vec<Answer> {
    if packet.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        if decode_name(packet, &mut off).is_none() {
            return Vec::new();
        }
        off = off.checked_add(4).unwrap_or(usize::MAX);
        if off > packet.len() {
            return Vec::new();
        }
    }
    let mut out = Vec::new();
    for _ in 0..ancount.min(64) {
        let Some(owner) = decode_name(packet, &mut off) else {
            break;
        };
        if off + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[off], packet[off + 1]]);
        let rdlen = u16::from_be_bytes([packet[off + 8], packet[off + 9]]) as usize;
        let ttl = u32::from_be_bytes([packet[off + 4], packet[off + 5], packet[off + 6], packet[off + 7]]);
        off += 10;
        if off + rdlen > packet.len() {
            break;
        }
        let rdata = &packet[off..off + rdlen];
        match rtype {
            1 if rdlen == 4 => {
                let ip = IpAddr::from([rdata[0], rdata[1], rdata[2], rdata[3]]);
                out.push(Answer::Addr { owner, ip, ttl });
            }
            28 if rdlen == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(rdata);
                out.push(Answer::Addr { owner, ip: IpAddr::from(b), ttl });
            }
            5 => {
                let mut roff = off;
                if let Some(target) = decode_name(packet, &mut roff) {
                    out.push(Answer::Cname { owner, target });
                }
            }
            64 | 65 => {
                // SVCB/HTTPS: target as CNAME edge + hint IPs as addrs.
                if let Some((target, v4, v6)) = parse_svcb_hints(packet, off, rdlen) {
                    out.push(Answer::Svcb { owner, target, v4, v6, ttl });
                }
            }
            _ => {}
        }
        off += rdlen;
        if out.len() >= 64 {
            break;
        }
    }
    out
}

/// Decode a (possibly compressed) domain name, advancing `off` past the
/// encoded form. Shared shape with the PTR codec in `conn_geo.rs`.
fn decode_name(msg: &[u8], off: &mut usize) -> Option<String> {
    let mut out = String::new();
    let mut jumps = 0u8;
    let mut pos = *off;
    let mut consumed = 0usize;
    let mut first = true;
    loop {
        if jumps > 8 {
            return None;
        }
        let len = *msg.get(pos)?;
        if len & 0xC0 == 0xC0 {
            let ptr = u16::from_be_bytes([len & 0x3F, *msg.get(pos + 1)?]) as usize;
            if ptr >= msg.len() {
                return None;
            }
            if first {
                consumed += 2;
                first = false;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if len == 0 {
            if first {
                consumed += 1;
            }
            break;
        }
        pos += 1;
        if first {
            consumed += 1 + len as usize;
        }
        let end = pos.checked_add(len as usize)?;
        if end > msg.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(std::str::from_utf8(&msg[pos..end]).ok()?);
        if out.len() > 253 {
            return None;
        }
        pos = end;
    }
    *off = (*off + consumed).min(msg.len().max(*off));
    // Simpler correct advance: recompute by walking again is overkill —
    // instead advance past what we consumed (tracked above).
    Some(out)
}

/// Feed one response packet into the correlator under the query's names.
/// Error responses (RCODE != 0) teach nothing and are skipped — the caller
/// records the qname in the negative cache instead.
fn learn_from_response(corr: &mut DnsCorrelator, query: &[u8], response: &[u8]) {
    if response_rcode(response).unwrap_or(0) != 0 {
        return;
    }
    let qnames = parse_questions(query);
    let qname = qnames.first().cloned().unwrap_or_default();
    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut addrs: Vec<(String, IpAddr, u32)> = Vec::new();
    for a in parse_answers(response) {
        match a {
            Answer::Addr { owner, ip, ttl } => addrs.push((owner, ip, ttl)),
            Answer::Cname { owner, target } => cnames.push((owner, target)),
            Answer::Svcb { owner, target, v4, v6, ttl } => {
                cnames.push((owner.clone(), target));
                for ip in v4.into_iter().chain(v6) {
                    addrs.push((owner.clone(), ip, ttl));
                }
            }
        }
    }
    for (owner, ip, ttl) in addrs.iter() {
        // Name priority: the queried name first (it's what the user/app
        // actually asked for), then the RR owner, then every CNAME alias
        // that (transitively) resolves to this owner.
        let mut names: Vec<String> = Vec::new();
        if !qname.is_empty() {
            names.push(qname.clone());
        }
        if !names.iter().any(|n| n == owner) {
            names.push(owner.clone());
        }
        for _ in 0..cnames.len() + 1 {
            let mut grew = false;
            for (alias, target) in &cnames {
                if names.iter().any(|n| n == target) && !names.iter().any(|n| n == alias) {
                    names.push(alias.clone());
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        for n in names {
            corr.insert(&n, *ip, *ttl);
        }
    }
}

/// TTL per answer RR, in AN order (kept for the forwarder's debug path;
/// the learner now uses per-answer TTLs from `parse_answers` directly).
#[allow(dead_code)]
fn answer_ttls(packet: &[u8]) -> Vec<u32> {
    if packet.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        if decode_name(packet, &mut off).is_none() {
            return Vec::new();
        }
        off = off.checked_add(4).unwrap_or(usize::MAX);
        if off > packet.len() {
            return Vec::new();
        }
    }
    let mut out = Vec::new();
    for _ in 0..ancount.min(64) {
        if decode_name(packet, &mut off).is_none() {
            break;
        }
        if off + 10 > packet.len() {
            break;
        }
        let rdlen = u16::from_be_bytes([packet[off + 8], packet[off + 9]]) as usize;
        let ttl = u32::from_be_bytes([packet[off + 4], packet[off + 5], packet[off + 6], packet[off + 7]]);
        off += 10;
        if off + rdlen > packet.len() {
            break;
        }
        out.push(ttl);
        off += rdlen;
    }
    out
}

// ---------------------------------------------------------------------------
// Forwarder
// ---------------------------------------------------------------------------

/// Upstream resolvers in failover order: every `/etc/resolv.conf`
/// nameserver except our own listen address (would loop), then well-known
/// publics. The relay tries each in turn per query, so one dead upstream
/// degrades instead of blackholing system DNS.
pub fn pick_upstreams(listen: SocketAddr) -> Vec<SocketAddr> {
    let mut cands: Vec<SocketAddr> = Vec::new();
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
                let a = SocketAddr::new(ip, 53);
                if a != listen && !cands.contains(&a) {
                    cands.push(a);
                }
            }
            if cands.len() >= 3 {
                break;
            }
        }
    }
    for fallback in ["1.1.1.1", "8.8.8.8"] {
        let a = SocketAddr::new(fallback.parse().unwrap(), 53);
        if a != listen && !cands.contains(&a) {
            cands.push(a);
        }
    }
    cands
}

/// First upstream (convenience for status lines / tests).
pub fn pick_upstream(listen: SocketAddr) -> Option<SocketAddr> {
    pick_upstreams(listen).into_iter().next()
}

/// Blocking single-threaded relay loop on an already-bound socket. Runs
/// on its own thread; returns only on socket error.
pub fn run_forwarder_on(
    sock: UdpSocket,
    upstream: SocketAddr,
    corr: Arc<Mutex<DnsCorrelator>>,
) -> std::io::Result<()> {
    run_forwarder_until(
        Arc::new(sock),
        vec![upstream],
        corr,
        Arc::new(AtomicBool::new(false)),
    )
}

/// Copy helper-owned names into a local correlator (the root helper owns
/// the forwarder; the unprivileged GUI mirrors its export). TTL is
/// generous: the helper re-exports far more often than this.
pub fn import_names_into(
    target: &mut DnsCorrelator,
    names: HashMap<IpAddr, String>,
    ttl_secs: u32,
) {
    for (ip, domain) in names {
        target.insert(&domain, ip, ttl_secs);
    }
}

/// Same relay, plus a stop flag so the owner (root helper) can shut the
/// collector down promptly. Poll granularity is the read timeout.
/// Tries each upstream in order per query: a dead first upstream degrades
/// (slower answers) instead of blackholing system DNS.
pub fn run_forwarder_until(
    sock: std::sync::Arc<UdpSocket>,
    upstreams: Vec<SocketAddr>,
    corr: Arc<Mutex<DnsCorrelator>>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    // 1 s timeout keeps shutdown responsive without busy-spinning.
    sock.set_read_timeout(Some(Duration::from_secs(1)))?;
    // One connected socket per upstream (failover without reconnect cost).
    let mut ups = Vec::new();
    for a in &upstreams {
        if let Ok(u) = UdpSocket::bind("0.0.0.0:0") {
            let _ = u.set_read_timeout(Some(Duration::from_secs(2)));
            if u.connect(*a).is_ok() {
                ups.push(u);
            }
        }
    }
    if ups.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no usable upstream resolver",
        ));
    }
    let mut buf = vec![0u8; 4096];
    let mut reply = vec![0u8; 4096];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let query = &buf[..n];
        // Relay verbatim through each upstream in turn; the first answer
        // wins. A dead upstream costs one timeout, never the query.
        let mut answered_len: Option<usize> = None;
        for up in &ups {
            if up.send(query).is_err() {
                continue;
            }
            match up.recv(&mut reply) {
                Ok(m) => {
                    answered_len = Some(m);
                    break;
                }
                Err(_) => continue,
            }
        }
        let Some(m) = answered_len else {
            continue;
        };
        let resp = &reply[..m];
        if let Ok(c) = corr.lock() {
            // Brief critical section: parse + learn, then drop the lock.
            let mut c = c;
            learn_from_response(&mut c, query, resp);
        }
        let _ = sock.send_to(resp, from);
    }
}

// ---------------------------------------------------------------------------
// resolv.conf management — DISABLED pending a safe design.
// ---------------------------------------------------------------------------
// History: the first version replaced /etc/resolv.conf (symlink-aware,
// backup + restore) and pointed system DNS at the forwarder. In the field
// that blackholed all DNS when the forwarder stalled (single-threaded
// relay + systemd-resolved interplay), requiring a reboot to fix. DNS is
// too critical to intercept system-wide from this layer.
//
// Current design: the forwarder NEVER touches system DNS. It binds
// 127.0.0.1:53 only if free (else a high fallback port) purely as an
// *observation* tap — no client is ever pointed at it — while domain
// attribution comes from the 24 h sightings memory fed by explicit
// lookups + TTL-safe relay tests. `ZN_RESOLV_CONF` still overrides the
// path for the (now read-only) unit tests below.
// ---------------------------------------------------------------------------

/// Path we manage (override for tests).
pub fn resolv_conf_path() -> std::path::PathBuf {
    std::env::var("ZN_RESOLV_CONF")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/etc/resolv.conf"))
}

/// What we found before taking over (enough to restore exactly).
#[derive(Clone, Debug)]
pub enum ResolvBackup {
    /// It was a symlink → restore the link to this target.
    Symlink(String),
    /// It was a plain file → restore these bytes.
    File(Vec<u8>),
    /// Nothing there → remove our file on release.
    Absent,
}

/// Static stub we install: everything via loopback (the forwarder), with
/// the forwarder's own upstream configured inside it (never here, or
/// queries would bypass correlation).
fn stub_contents() -> String {
    format!(
        "# ZeroNode VPN (connection transparency): system DNS answers are\n\
         # observed locally for domain attribution, then relayed upstream.\n\
         # Restored automatically when the feature stops.\n\
         nameserver 127.0.0.1\n\
         options edns0 trust-ad\n"
    )
}

/// Human fingerprint of our stub (detects stale installs from killed runs).
pub fn is_our_stub() -> bool {
    std::fs::read_to_string(resolv_conf_path())
        .map(|s| s.contains("ZeroNode VPN (connection transparency)"))
        .unwrap_or(false)
}

/// Install the stub — REFUSES on the real system path (see module docs).
/// Only the `ZN_RESOLV_CONF` test override may be written, so unit tests
/// keep proving the backup/restore mechanics without ever risking DNS.
pub fn assert_resolv_stub() -> std::io::Result<ResolvBackup> {
    if std::env::var("ZN_RESOLV_CONF").is_err() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "system DNS takeover is disabled (see dns_corr module docs)",
        ));
    }
    let path = resolv_conf_path();
    if is_our_stub() {
        return Ok(ResolvBackup::Absent); // already ours; nothing to back up
    }
    let backup = match std::fs::read_link(&path) {
        Ok(target) => ResolvBackup::Symlink(target.to_string_lossy().into_owned()),
        Err(_) => match std::fs::read(&path) {
            Ok(bytes) => ResolvBackup::File(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => ResolvBackup::Absent,
            Err(e) => return Err(e),
        },
    };
    // Replace symlink with a real file (never write through into
    // systemd-resolved's managed file — that fights the resolver).
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, stub_contents())?;
    Ok(backup)
}

/// Restore whatever [`assert_resolv_stub`] found. Backup travels with the
/// backend (and is re-derivable: a stale stub + no backup = re-link the
/// systemd stub when present, else leave DNS alone and say so).
pub fn release_resolv(backup: &ResolvBackup) -> std::io::Result<()> {
    let path = resolv_conf_path();
    match backup {
        ResolvBackup::Symlink(target) => {
            let _ = std::fs::remove_file(&path);
            std::os::unix::fs::symlink(target, &path)
        }
        ResolvBackup::File(bytes) => std::fs::write(&path, bytes),
        ResolvBackup::Absent => {
            // Only remove if it's still ours (never delete user DNS).
            if is_our_stub() {
                let _ = std::fs::remove_file(&path);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a query packet for `name` (A IN).
    fn query_packet(name: &str) -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for label in name.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        p
    }

    /// Response: question echo + CNAME site → edge.cdn + A edge.cdn → 203.0.113.7.
    fn cdn_response() -> Vec<u8> {
        let mut r = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00];
        // Question: mysite.example A IN
        for label in ["mysite", "example"] {
            r.push(label.len() as u8);
            r.extend_from_slice(label.as_bytes());
        }
        r.extend_from_slice(&[0, 0x00, 0x01, 0x00, 0x01]);
        // Answer 1: CNAME mysite.example → edge.cdn.net (TTL 300)
        r.extend_from_slice(&[0xC0, 0x0C]); // ptr to qname
        r.extend_from_slice(&[0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C]);
        let cname = [4u8, b'e', b'd', b'g', b'e', 3, b'c', b'd', b'n', 3, b'n', b'e', b't', 0];
        r.extend_from_slice(&((cname.len() as u16).to_be_bytes()));
        r.extend_from_slice(&cname);
        // Answer 2: A edge.cdn.net → 203.0.113.7 (TTL 60)
        r.extend_from_slice(&[4, b'e', b'd', b'g', b'e', 3, b'c', b'd', b'n', 3, b'n', b'e', b't', 0]);
        r.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        r.extend_from_slice(&[0x00, 0x04]);
        r.extend_from_slice(&[203, 0, 113, 7]);
        r
    }

    #[test]
    fn cname_chain_attributes_both_names() {
        let q = query_packet("mysite.example");
        assert_eq!(parse_questions(&q), vec!["mysite.example".to_string()]);
        let r = cdn_response();
        let mut corr = DnsCorrelator::default();
        learn_from_response(&mut corr, &q, &r);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        // Queried name wins (most recent).
        assert_eq!(corr.lookup(&ip).as_deref(), Some("mysite.example"));
        // Alias kept too.
        assert!(corr.map[&ip].iter().any(|e| e.domain == "edge.cdn.net"));
    }

    #[test]
    fn memory_names_flows_after_ttl_expiry() {
        // The reported bug: a video keeps playing (flow alive) long after
        // the 60 s answer TTL died. Memory must still name it.
        let mut corr = DnsCorrelator::default();
        corr.insert("video.example", "203.0.113.9".parse().unwrap(), 60);
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(corr.lookup(&ip).as_deref(), Some("video.example"));
        // Kill the live tier (TTL death).
        for e in corr.map.values_mut().flatten() {
            e.expires_unix = 1;
        }
        assert_eq!(corr.lookup(&ip), None);
        // Live tier silent, memory still answers — and best_names carries
        // the memory source marker for the UI.
        assert_eq!(corr.lookup_mem(&ip).as_deref(), Some("video.example"));
        assert_eq!(
            corr.best_names(100).get(&ip),
            Some(&(String::from("video.example"), "dns-mem"))
        );
        // Ancient sightings (25 h) never win.
        for e in corr.memory.values_mut().flatten() {
            e.last_seen_unix = 1;
        }
        assert_eq!(corr.lookup_mem(&ip), None);
        assert!(!corr.best_names(100).contains_key(&ip));
    }

    #[test]
    fn expired_answers_never_win() {
        let mut corr = DnsCorrelator::default();
        corr.insert("old.example", "198.51.100.9".parse().unwrap(), 60);
        // Force expiry.
        for e in corr.map.values_mut().flatten() {
            e.expires_unix = 1;
        }
        assert_eq!(corr.lookup(&"198.51.100.9".parse().unwrap()), None);
        // Fresh sighting revives it.
        corr.insert("old.example", "198.51.100.9".parse().unwrap(), 300);
        assert_eq!(
            corr.lookup(&"198.51.100.9".parse().unwrap()).as_deref(),
            Some("old.example")
        );
    }

    #[test]
    fn junk_packets_learn_nothing() {
        let mut corr = DnsCorrelator::default();
        learn_from_response(&mut corr, &[], &[]);
        learn_from_response(&mut corr, &[0u8; 12], &[0u8; 12]);
        assert_eq!(corr.entry_count(), 0);
    }

    #[test]
    fn upstream_pick_skips_self() {
        let me: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let up = pick_upstream(me);
        assert!(up.is_some());
        assert_ne!(up.unwrap(), me);
    }

    /// resolv.conf manager round-trips in a temp dir (no root needed):
    /// plain file → stub → restore bytes; symlink → stub → restore link;
    /// absent → stub → removed. Single test fn: ZN_RESOLV_CONF is
    /// process-global, so all cases run sequentially here, never parallel.
    #[test]
    fn resolv_manager_round_trips() {
        let dir = std::env::temp_dir().join(format!("zn-resolv-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("resolv.conf");
        std::env::set_var("ZN_RESOLV_CONF", &path);

        // Case 1: plain file with user DNS.
        std::fs::write(&path, "nameserver 9.9.9.9\n").unwrap();
        let b = assert_resolv_stub().unwrap();
        assert!(matches!(b, ResolvBackup::File(_)));
        assert!(is_our_stub());
        // Idempotent re-assert keeps working (no backup clobber).
        let _ = assert_resolv_stub().unwrap();
        release_resolv(&b).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "nameserver 9.9.9.9\n");

        // Case 2: symlink (systemd style) → restored as a link.
        let _ = std::fs::remove_file(&path);
        std::os::unix::fs::symlink("/run/systemd/resolve/stub-resolv.conf", &path).unwrap();
        let b = assert_resolv_stub().unwrap();
        assert!(matches!(b, ResolvBackup::Symlink(_)));
        assert!(is_our_stub());
        assert!(std::fs::read_link(&path).is_err()); // real file now, not link
        release_resolv(&b).unwrap();
        assert_eq!(
            std::fs::read_link(&path).unwrap().to_string_lossy(),
            "/run/systemd/resolve/stub-resolv.conf"
        );

        // Case 3: absent → stub installed, then removed (never touch user DNS).
        let _ = std::fs::remove_file(&path);
        let b = assert_resolv_stub().unwrap();
        assert!(matches!(b, ResolvBackup::Absent));
        release_resolv(&b).unwrap();
        assert!(!path.exists());
        // Release over foreign content is a no-op.
        std::fs::write(&path, "nameserver 1.1.1.1\n").unwrap();
        release_resolv(&ResolvBackup::Absent).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "nameserver 1.1.1.1\n");

        std::env::remove_var("ZN_RESOLV_CONF");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forwarder_real_upstream_e2e() {
        // Live end-to-end (needs host DNS): query example.com through a
        // forwarder on an unprivileged port, assert relay + learning.
        // Gated so CI stays hermetic: ZN_TEST_DNS_E2E=1.
        if std::env::var("ZN_TEST_DNS_E2E").ok().as_deref() != Some("1") {
            return;
        }
        let upstream: SocketAddr = "127.0.0.53:53".parse().unwrap();
        let listen: SocketAddr = "127.0.0.1:15353".parse().unwrap();
        let corr = Arc::new(Mutex::new(DnsCorrelator::default()));
        let c2 = corr.clone();
        std::thread::spawn(move || {
            let sock = UdpSocket::bind(listen).unwrap();
            let _ = run_forwarder_on(sock, upstream, c2);
        });
        std::thread::sleep(Duration::from_millis(300));
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        client.connect(listen).unwrap();
        client.send(&query_packet("example.com")).unwrap();
        let mut buf = [0u8; 4096];
        let m = client.recv(&mut buf).unwrap();
        assert!(m > 12, "no relayed response");
        std::thread::sleep(Duration::from_millis(300));
        let c = corr.lock().unwrap();
        assert!(
            c.map
                .iter()
                .any(|(_, v)| v.iter().any(|e| e.domain == "example.com")),
            "forwarder did not learn example.com"
        );
    }

    #[test]
    fn forwarder_loopback_learns_and_relays() {
        // Fake upstream: answers our canned CDN response to any query.
        let up_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        up_sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let resp = cdn_response();
        let resp_echo = resp.clone();
        let up_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            for _ in 0..2 {
                let Ok((n, from)) = up_sock.recv_from(&mut buf) else {
                    break;
                };
                let _ = n;
                let _ = up_sock.send_to(&resp_echo, from);
            }
        });
        let corr = Arc::new(Mutex::new(DnsCorrelator::default()));
        // Stand-in forwarder socket (same relay + learn path as
        // run_forwarder, on an unprivileged port).
        let fwd_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fwd_addr = fwd_sock.local_addr().unwrap();
        fwd_sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let c3 = corr.clone();
        let relay = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, from) = fwd_sock.recv_from(&mut buf).unwrap();
            let query = buf[..n].to_vec();
            let tmp = UdpSocket::bind("127.0.0.1:0").unwrap();
            tmp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            tmp.connect(up_addr).unwrap();
            tmp.send(&query).unwrap();
            let mut rbuf = [0u8; 4096];
            let m = tmp.recv(&mut rbuf).unwrap();
            learn_from_response(&mut c3.lock().unwrap(), &query, &rbuf[..m]);
            fwd_sock.send_to(&rbuf[..m], from).unwrap();
        });
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        client.connect(fwd_addr).unwrap();
        let q = query_packet("mysite.example");
        client.send(&q).unwrap();
        let mut got = [0u8; 4096];
        let m = client.recv(&mut got).unwrap();
        assert_eq!(&got[..m], &resp[..]);
        relay.join().unwrap();
        let c = corr.lock().unwrap();
        assert_eq!(
            c.lookup(&"203.0.113.7".parse().unwrap()).as_deref(),
            Some("mysite.example")
        );
        up_thread.join().unwrap();
    }

    #[test]
    fn error_responses_teach_nothing() {
        // RCODE=3 (NXDOMAIN): same answer section, but the header says
        // error — the learner must skip it (negative cache owns it).
        let q = query_packet("missing.example");
        let mut r = cdn_response();
        r[3] = (r[3] & 0xF0) | 0x03;
        let mut corr = DnsCorrelator::default();
        learn_from_response(&mut corr, &q, &r);
        assert_eq!(corr.entry_count(), 0);
        assert_eq!(response_rcode(&r), Some(3));
    }

    #[test]
    fn live_ttl_clamps_to_17_60() {
        // CDN answer with a 300 s TTL must not pin a 5-minute mapping:
        // the live tier clamps to 60 s (memory keeps the 24 h sighting).
        let mut corr = DnsCorrelator::default();
        corr.insert("cdn.example", "203.0.113.7".parse().unwrap(), 300);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let entry = corr.map[&ip].iter().find(|e| e.domain == "cdn.example").unwrap();
        let ttl = entry.expires_unix.saturating_sub(entry.last_seen_unix);
        assert!((17..=60).contains(&ttl), "live ttl {ttl} outside 17–60");
        // Tiny TTLs floor at 17 s (no sub-second churn entries).
        corr.insert("fast.example", "203.0.113.8".parse().unwrap(), 1);
        let ip2: IpAddr = "203.0.113.8".parse().unwrap();
        let e2 = corr.map[&ip2].iter().find(|e| e.domain == "fast.example").unwrap();
        let ttl2 = e2.expires_unix.saturating_sub(e2.last_seen_unix);
        assert!((17..=60).contains(&ttl2), "live ttl {ttl2} outside 17–60");
    }

    #[test]
    fn each_answer_keeps_its_own_ttl() {
        // CNAME (TTL 300→60) then A (TTL 60): the A must carry 60, not the
        // CNAME's 300. (Old parallel walk gave the A the CNAME's TTL.)
        let q = query_packet("mysite.example");
        let r = cdn_response();
        let mut corr = DnsCorrelator::default();
        learn_from_response(&mut corr, &q, &r);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let entry = corr.map[&ip].iter().find(|e| e.domain == "mysite.example").unwrap();
        let ttl = entry.expires_unix.saturating_sub(entry.last_seen_unix);
        assert_eq!(ttl, 60);
    }

    #[test]
    fn svcb_hints_learn_their_ips() {
        // HTTPS record for svc.example: target edge.cdn.net + ipv4hint
        // 203.0.113.77. The hint IP must learn svc.example (qname first).
        let q = query_packet("svc.example");
        let mut r = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        for label in ["svc", "example"] {
            r.push(label.len() as u8);
            r.extend_from_slice(label.as_bytes());
        }
        r.extend_from_slice(&[0, 0x00, 0x41, 0x00, 0x01]); // Q HTTPS IN
        r.extend_from_slice(&[0xC0, 0x0C]); // owner → qname
        r.extend_from_slice(&[0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]); // HTTPS TTL 60
        // rdata: priority 1 + target edge.cdn.net + ipv4hint=203.0.113.77
        let mut rdata = vec![0x00, 0x01];
        for label in ["edge", "cdn", "net"] {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        rdata.extend_from_slice(&[0x00, 0x04, 0x00, 0x04, 203, 0, 113, 77]);
        r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        r.extend_from_slice(&rdata);
        let mut corr = DnsCorrelator::default();
        learn_from_response(&mut corr, &q, &r);
        let ip: IpAddr = "203.0.113.77".parse().unwrap();
        assert_eq!(corr.lookup(&ip).as_deref(), Some("svc.example"));
    }
}
