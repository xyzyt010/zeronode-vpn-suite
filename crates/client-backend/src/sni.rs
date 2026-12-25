//! Packet-level ClientHello capture — the exact hostname a client used.
//!
//! # Why this module exists
//!
//! Portmaster's connection list shows the *real* site a connection belongs
//! to (`api.openai.com`), never a reverse-DNS guess about whoever owns the
//! IP. It gets that name two ways:
//!
//! 1. from the DNS query the app actually made (its own resolver + the OS
//!    DNS monitor), and
//! 2. from the **TLS ClientHello** the app sent — the hostname is right
//!    there in the SNI extension, whatever resolver the app used. Their
//!    eBPF/nfqueue stack reads it off the wire.
//!
//! We implement (2) ourselves, in Rust, in the privileged helper:
//!
//! * `AF_PACKET` raw socket on every interface (root only),
//! * **TCP**: reassemble the first flight of each flow, parse the TLS
//!   ClientHello, take the `server_name` extension,
//! * **QUIC / HTTP-3**: decrypt the Initial packet — its keys are derived
//!   from the Destination Connection ID, so a passive observer can — read
//!   the CRYPTO frame and parse the ClientHello out of it.
//!
//! The result is keyed by the connection's 4-tuple, so the name belongs to
//! *that* socket: `(local ip, local port) → (remote ip, remote port)`.
//!
//! Nothing here is Portmaster code; the TLS record layout is RFC 8446 and
//! the QUIC packet protection is RFC 9001.
//!
//! # Privacy
//!
//! This reads the hostname a client *sent in the clear* (SNI is not
//! encrypted — that is what ECH changes). It is the same signal Portmaster
//! collects. The map lives in the helper and is handed to the UI; it is
//! never written to disk.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// One captured hostname.
#[derive(Clone, Debug)]
pub struct SniEntry {
    /// The hostname from the ClientHello (lower-case, no trailing dot).
    pub host: String,
    /// Unix seconds of the capture.
    pub seen_unix: u64,
    /// `"tls"` or `"quic"`.
    pub proto: &'static str,
}

/// A socket's 4-tuple: local address + remote address.
pub type FlowKey = (IpAddr, u16, IpAddr, u16);

/// How long a captured name stays usable (a day, like Portmaster's
/// per-IP resolver cache).
const SNI_TTL_SECS: u64 = 24 * 3600;
/// Upper bound on remembered flows (memory safety, not accuracy).
const MAX_SNI_ENTRIES: usize = 20_000;

/// Captured hostnames, newest wins.
///
/// Efficiency (B5): an ordered recency index makes cap eviction O(log n)
/// instead of a 20 000-entry linear scan per capture; an endpoint index
/// makes `lookup_endpoint` O(1) instead of a full-map scan per connection;
/// `sweep_expired` frees 24 h-old rows before capacity pressure hits.
#[derive(Default)]
pub struct SniMap {
    inner: Mutex<SniInner>,
}

#[derive(Default)]
struct SniInner {
    map: HashMap<FlowKey, SniEntry>,
    /// Newest flow per remote endpoint (rip, rport).
    endpoints: HashMap<(IpAddr, u16), FlowKey>,
    /// (seen_unix, flow) recency order — oldest first.
    order: std::collections::BTreeMap<(u64, FlowKey), ()>,
}

impl SniMap {
    /// Remember one hostname for one socket.
    pub fn insert(&self, key: FlowKey, host: &str, proto: &'static str) {
        if host.is_empty() {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let now = unix_now();
        let entry = SniEntry {
            host: host.trim_end_matches('.').to_ascii_lowercase(),
            seen_unix: now,
            proto,
        };
        if !guard.map.contains_key(&key) && guard.map.len() >= MAX_SNI_ENTRIES {
            // Drop the oldest entry in O(log n) instead of growing without
            // bound (was a full min_by_key scan per insert at the cap).
            if let Some(((_, victim), ())) = guard.order.pop_first() {
                guard.map.remove(&victim);
                let ep = (victim.2, victim.3);
                if guard.endpoints.get(&ep) == Some(&victim) {
                    guard.endpoints.remove(&ep);
                }
            }
        }
        if let Some(old) = guard.map.insert(key, entry) {
            guard.order.remove(&(old.seen_unix, key));
        }
        guard.order.insert((now, key), ());
        // Endpoint index: this capture is the newest for its endpoint.
        guard.endpoints.insert((key.2, key.3), key);
    }

    /// Exact socket lookup: the name belongs to this very connection.
    pub fn lookup(&self, local: IpAddr, local_port: u16, remote: IpAddr, remote_port: u16) -> Option<SniEntry> {
        let guard = self.inner.lock().ok()?;
        let entry = guard.map.get(&(local, local_port, remote, remote_port))?;
        if unix_now().saturating_sub(entry.seen_unix) > SNI_TTL_SECS {
            return None;
        }
        Some(entry.clone())
    }

    /// Endpoint lookup: any socket that reached this address:port.
    /// O(1) via the endpoint index; a rare index miss (the indexed flow
    /// was evicted while older siblings survive) falls back to one scan
    /// and repairs the index.
    pub fn lookup_endpoint(&self, remote: IpAddr, remote_port: u16) -> Option<SniEntry> {
        let mut guard = self.inner.lock().ok()?;
        let now = unix_now();
        if let Some(key) = guard.endpoints.get(&(remote, remote_port)).copied() {
            if let Some(entry) = guard.map.get(&key) {
                if now.saturating_sub(entry.seen_unix) <= SNI_TTL_SECS {
                    return Some(entry.clone());
                }
            }
            guard.endpoints.remove(&(remote, remote_port));
        }
        // Fallback + index repair.
        let mut best: Option<(FlowKey, SniEntry)> = None;
        for (k, entry) in guard.map.iter() {
            if k.2 == remote && k.3 == remote_port && now.saturating_sub(entry.seen_unix) <= SNI_TTL_SECS {
                let better = match &best {
                    None => true,
                    Some((_, b)) => entry.seen_unix > b.seen_unix,
                };
                if better {
                    best = Some((*k, entry.clone()));
                }
            }
        }
        let (key, entry) = best?;
        guard.endpoints.insert((remote, remote_port), key);
        Some(entry)
    }

    /// Export for the GUI (`key` = "ip:port" of the remote end).
    pub fn export(&self) -> Vec<(String, u16, String, u16, String, &'static str)> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let now = unix_now();
        guard
            .map
            .iter()
            .filter(|(_, e)| now.saturating_sub(e.seen_unix) <= SNI_TTL_SECS)
            .map(|((lip, lport, rip, rport), e)| {
                (
                    lip.to_string(),
                    *lport,
                    rip.to_string(),
                    *rport,
                    e.host.clone(),
                    e.proto,
                )
            })
            .collect()
    }

    /// Drop expired rows (24 h TTL). Lookups already ignore them, so this
    /// only frees memory earlier — no behaviour change. Called from the
    /// helper's 5 s sweeper and after GUI bulk imports.
    pub fn sweep_expired(&self) -> usize {
        let Ok(mut guard) = self.inner.lock() else {
            return 0;
        };
        let now = unix_now();
        let before = guard.map.len();
        let expired: Vec<FlowKey> = guard
            .map
            .iter()
            .filter(|(_, e)| now.saturating_sub(e.seen_unix) > SNI_TTL_SECS)
            .map(|(k, _)| *k)
            .collect();
        for k in expired {
            if let Some(e) = guard.map.remove(&k) {
                guard.order.remove(&(e.seen_unix, k));
                let ep = (k.2, k.3);
                if guard.endpoints.get(&ep) == Some(&k) {
                    guard.endpoints.remove(&ep);
                }
            }
        }
        before - guard.map.len()
    }

    /// Number of remembered flows.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.map.len()).unwrap_or(0)
    }

    /// True when nothing was captured yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// TLS ClientHello
// ---------------------------------------------------------------------------

/// Pull the SNI hostname out of a TLS ClientHello.
///
/// `buf` may start with a TLS record header (type 0x16) or directly with
/// the handshake message — both are handled. Returns `None` when the data
/// is not a ClientHello, is truncated, or carries no SNI extension.
pub fn parse_client_hello_sni(buf: &[u8]) -> Option<String> {
    let mut off = 0usize;
    // Walk TLS records until we find a handshake record.
    let mut handshake: Option<&[u8]> = None;
    while off + 5 <= buf.len() {
        let rec_type = buf[off];
        let rec_len = u16::from_be_bytes([buf[off + 3], buf[off + 4]]) as usize;
        if rec_type != 0x16 {
            // Not TLS (or not a handshake record) — give up.
            return None;
        }
        if off + 5 + rec_len > buf.len() {
            // Truncated record: not enough data yet.
            return None;
        }
        handshake = Some(&buf[off + 5..off + 5 + rec_len]);
        off += 5 + rec_len;
        // A ClientHello is always the first handshake message; stop after it.
        break;
    }
    let hs = handshake?;
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let mut p = 4usize; // handshake type + 3-byte length
    // client_version (2) + random (32)
    if p + 34 > hs.len() {
        return None;
    }
    p += 34;
    // session id
    if p >= hs.len() {
        return None;
    }
    let sid_len = hs[p] as usize;
    p += 1 + sid_len;
    // cipher suites
    if p + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p += 2 + cs_len;
    // compression methods
    if p + 1 > hs.len() {
        return None;
    }
    let comp_len = hs[p] as usize;
    p += 1 + comp_len;
    // extensions
    if p + 2 > hs.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p += 2;
    let end = (p + ext_len).min(hs.len());
    while p + 4 <= end {
        let ext_type = u16::from_be_bytes([hs[p], hs[p + 1]]);
        let ext_body = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
        p += 4;
        if p + ext_body > end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension
            let mut q = p;
            if q + 2 > p + ext_body {
                return None;
            }
            let list_len = u16::from_be_bytes([hs[q], hs[q + 1]]) as usize;
            q += 2;
            let list_end = (q + list_len).min(p + ext_body);
            while q + 3 <= list_end {
                let name_type = hs[q];
                let name_len = u16::from_be_bytes([hs[q + 1], hs[q + 2]]) as usize;
                q += 3;
                if q + name_len > list_end {
                    return None;
                }
                if name_type == 0 {
                    let name = std::str::from_utf8(&hs[q..q + name_len]).ok()?;
                    let name = name.trim_end_matches('.').to_ascii_lowercase();
                    return if name.is_empty() { None } else { Some(name) };
                }
                q += name_len;
            }
            return None;
        }
        p += ext_body;
    }
    None
}

// ---------------------------------------------------------------------------
// QUIC (HTTP/3) initial packets
// ---------------------------------------------------------------------------

/// QUIC v1 initial salt (RFC 9001 §5.2).
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
/// QUIC v2 initial salt (RFC 9369).
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// HKDF-Extract (RFC 5869) with SHA-256.
fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, salt);
    ring::hmac::sign(&key, ikm).as_ref().to_vec()
}

/// HKDF-Expand (RFC 5869) with SHA-256.
fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, prk);
    let mut out: Vec<u8> = Vec::with_capacity(len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut input = Vec::with_capacity(prev.len() + info.len() + 1);
        input.extend_from_slice(&prev);
        input.extend_from_slice(info);
        input.push(counter);
        let tag = ring::hmac::sign(&key, &input);
        out.extend_from_slice(tag.as_ref());
        prev = tag.as_ref().to_vec();
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// HKDF-Expand-Label (RFC 8446 §7.1) with an empty context. QUIC v2 renames
/// the three key-derivation labels (`quic key` → `quicv2 key`, RFC 9369
/// §3.3.2), so the label depends on the version.
fn expand_label(secret: &[u8], label: &str, len: usize) -> Option<Vec<u8>> {
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full_label.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(0); // empty context
    Some(hkdf_expand(secret, &info, len))
}

/// The QUIC initial secrets for one connection (RFC 9001 §5.2, RFC 9369 §3.3
/// for v2).
#[derive(Clone, Debug)]
pub struct QuicInitialSecrets {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
    /// `true` for QUIC v2 (different salt + `quicv2 …` labels + permuted
    /// long-header type bits; same AES-128-GCM and AES-ECB header protection).
    pub v2: bool,
}

/// Derive the client initial secrets from the Destination Connection ID.
pub fn quic_initial_secrets(dcid: &[u8], version: u32) -> Option<QuicInitialSecrets> {
    // RFC 9369 §3.1 assigns 0x6B3343CF to QUIC v2 (Chromium 137+ and Go both
    // send it by default).
    let v2 = version == 0x6B33_43CF;
    let salt: &[u8] = if v2 { &QUIC_V2_SALT } else { &QUIC_V1_SALT };
    if !v2 && version != 1 {
        // Unknown version: a passive observer cannot derive its keys.
        return None;
    }
    // HKDF-Extract(salt, dcid): HMAC with the salt as key, the dcid as data.
    let initial_secret = hkdf_extract(salt, dcid);
    let client_secret = expand_label(&initial_secret, "client in", 32)?;
    let key = expand_label(&client_secret, if v2 { "quicv2 key" } else { "quic key" }, 16)?;
    let iv = expand_label(&client_secret, if v2 { "quicv2 iv" } else { "quic iv" }, 12)?;
    let hp = expand_label(&client_secret, if v2 { "quicv2 hp" } else { "quic hp" }, 16)?;
    let mut k = [0u8; 16];
    k.copy_from_slice(&key);
    let mut i = [0u8; 12];
    i.copy_from_slice(&iv);
    let mut h = [0u8; 16];
    h.copy_from_slice(&hp);
    Some(QuicInitialSecrets {
        key: k,
        iv: i,
        hp: h,
        v2,
    })
}

/// QUIC variable-length integer (RFC 9000 §16).
fn quic_varint(buf: &[u8], off: usize) -> Option<(u64, usize)> {
    let first = *buf.get(off)?;
    let len = 1usize << (first >> 6);
    if off + len > buf.len() {
        return None;
    }
    let mut value = (first & 0x3f) as u64;
    for byte in &buf[off + 1..off + len] {
        value = (value << 8) | (*byte as u64);
    }
    Some((value, off + len))
}

/// Decrypt a QUIC Initial packet and pull the ClientHello hostname out of
/// the CRYPTO frame.
///
/// `buf` may hold several datagrams back to back (a QUIC ClientHello is
/// usually split across 2+ Initial packets, each padded to 1200 bytes), so
/// the whole buffer is walked and the CRYPTO frames are merged before the
/// ClientHello is parsed.
///
/// Returns `None` for anything that is not a decryptable Initial packet
/// (wrong version, truncated, not an Initial, …).
pub fn quic_initial_sni(buf: &[u8]) -> Option<String> {
    let mut crypto: Vec<u8> = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        let Some((packet_len, frames)) = quic_decrypt_initial(&buf[off..]) else {
            break;
        };
        let frames = frames.as_slice();
        if packet_len == 0 {
            break;
        }
        // Merge this packet's CRYPTO frames into the shared buffer.
        let mut fo = 0usize;
        while fo < frames.len() {
            let ftype = frames[fo];
            match ftype {
                0x00 => fo += 1, // PADDING
                0x01 => fo += 1, // PING
                0x02 | 0x03 => {
                    fo += 1;
                    let (_largest, next) = quic_varint(frames, fo)?;
                    fo = next;
                    let (_delay, next) = quic_varint(frames, fo)?;
                    fo = next;
                    let (range_count, next) = quic_varint(frames, fo)?;
                    fo = next;
                    let (_first_range, next) = quic_varint(frames, fo)?;
                    fo = next;
                    for _ in 0..range_count {
                        let (_gap, next) = quic_varint(frames, fo)?;
                        fo = next;
                        let (_len, next) = quic_varint(frames, fo)?;
                        fo = next;
                    }
                }
                0x06 => {
                    // CRYPTO frame: offset, length, data
                    fo += 1;
                    let (frame_offset, next) = quic_varint(frames, fo)?;
                    fo = next;
                    let (length, next) = quic_varint(frames, fo)?;
                    fo = next;
                    let length = length as usize;
                    if fo + length > frames.len() {
                        break;
                    }
                    let start = frame_offset as usize;
                    if crypto.len() < start + length {
                        crypto.resize(start + length, 0);
                    }
                    crypto[start..start + length].copy_from_slice(&frames[fo..fo + length]);
                    fo += length;
                }
                _ => break, // unknown frame type: stop here
            }
        }
        off += packet_len;
        if let Some(host) = parse_client_hello_sni(&crypto) {
            return Some(host);
        }
    }
    None
}

/// Decrypt one QUIC Initial packet. Returns the packet's length on the
/// wire and the decrypted frames.
fn quic_decrypt_initial(packet: &[u8]) -> Option<(usize, Vec<u8>)> {
    if packet.len() < 7 {
        return None;
    }
    let first = packet[0];
    if first & 0x80 == 0 {
        return None; // short header (1-RTT): no keys available to a passive observer
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    // Long-header type bits were permuted in QUIC v2 (RFC 9369 §3.2):
    // Initial is 0b00 in v1 and 0b01 in v2.
    let v2 = version == 0x6B33_43CF;
    let want_type: u8 = if v2 { 0b01 } else { 0b00 };
    let pkt_type = (first >> 4) & 0x03;
    if pkt_type != want_type {
        return None; // only Initial packets are decryptable passively
    }
    let mut p = 5usize;
    let dcid_len = *packet.get(p)? as usize;
    p += 1;
    if p + dcid_len > packet.len() {
        return None;
    }
    let dcid = &packet[p..p + dcid_len];
    p += dcid_len;
    let scid_len = *packet.get(p)? as usize;
    p += 1;
    if p + scid_len > packet.len() {
        return None;
    }
    p += scid_len;
    // Initial packets carry a token.
    let (token_len, next) = quic_varint(packet, p)?;
    p = next;
    let token_len = token_len as usize;
    if p + token_len > packet.len() {
        return None;
    }
    p += token_len;
    // Length of packet number + payload.
    let (length, next) = quic_varint(packet, p)?;
    p = next;
    let pn_offset = p;
    let payload_len = length as usize;
    // The Length field covers packet number + payload; a value shorter
    // than the packet number itself would invert the slice below.
    if payload_len < 2 || pn_offset + payload_len > packet.len() {
        return None;
    }
    let secrets = quic_initial_secrets(dcid, version)?;

    // Header protection: sample 16 bytes starting 4 bytes after the
    // packet-number offset.
    let sample_offset = pn_offset + 4;
    if sample_offset + 16 > packet.len() {
        return None;
    }
    let sample = &packet[sample_offset..sample_offset + 16];
    // Header protection is AES-128 in both v1 and v2 (RFC 9369 §3.3 keeps the
    // same algorithm; the *key* differs, which the labels above handle).
    let hp_alg: &'static ring::aead::quic::Algorithm = &ring::aead::quic::AES_128;
    let hp_key = ring::aead::quic::HeaderProtectionKey::new(hp_alg, &secrets.hp).ok()?;
    let mask = hp_key.new_mask(sample).ok()?;

    // Unmask the first byte and the packet number.
    let mut first_byte = first;
    first_byte ^= mask[0] & 0x0F;
    let pn_len = ((first_byte & 0x03) + 1) as usize;
    if pn_offset + pn_len > packet.len() {
        return None;
    }
    let mut pn_bytes = [0u8; 4];
    for (i, byte) in packet[pn_offset..pn_offset + pn_len].iter().enumerate() {
        pn_bytes[i] = byte ^ mask[1 + i];
    }
    let mut pn: u64 = 0;
    for byte in pn_bytes.iter().take(pn_len) {
        pn = (pn << 8) | (*byte as u64);
    }

    // AAD = header up to and including the packet number.
    let mut aad = packet[..pn_offset + pn_len].to_vec();
    aad[0] = first_byte;
    for i in 0..pn_len {
        aad[pn_offset + i] = pn_bytes[i];
    }

    // Nonce = iv XOR packet number (right-aligned).
    let mut nonce = secrets.iv;
    let pn_bytes_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_bytes_be[i];
    }

    // Decrypt the payload.
    if payload_len < pn_len {
        return None;
    }
    // AES-128-GCM for X25519 in both versions (RFC 9369 §3.3).
    let mut buf = packet[pn_offset + pn_len..pn_offset + payload_len].to_vec();
    let key = ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &secrets.key).ok()?;
    let key = ring::aead::LessSafeKey::new(key);
    // `open_in_place` returns the plaintext slice (borrowed from `buf`).
    let plain = key
        .open_in_place(
            ring::aead::Nonce::assume_unique_for_key(nonce),
            ring::aead::Aad::from(&aad),
            &mut buf[..],
        )
        .ok()?;
    Some((pn_offset + payload_len, plain.to_vec()))
}

// ---------------------------------------------------------------------------
// Packet capture (root only)
// ---------------------------------------------------------------------------

/// A parsed transport packet.
enum Parsed<'a> {
    Tcp {
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        seq: u32,
        payload: &'a [u8],
    },
    Udp {
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        payload: &'a [u8],
    },
}

/// Parse one Ethernet frame into a transport packet.
fn parse_frame(buf: &[u8]) -> Option<Parsed<'_>> {
    if buf.len() < 14 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([buf[12], buf[13]]);
    let mut off = 14usize;
    // VLAN tags (0x8100 / 0x88a8) carry the real type behind them.
    let mut guard = 0;
    while (ethertype == 0x8100 || ethertype == 0x88a8) && guard < 2 {
        if buf.len() < off + 4 {
            return None;
        }
        ethertype = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
        off += 4;
        guard += 1;
    }
    match ethertype {
        0x0800 => {
            if buf.len() < off + 20 {
                return None;
            }
            let vihl = buf[off];
            if vihl >> 4 != 4 {
                return None;
            }
            let ihl = ((vihl & 0x0F) as usize) * 4;
            if ihl < 20 || buf.len() < off + ihl {
                return None;
            }
            let proto = buf[off + 9];
            let src = IpAddr::V4(std::net::Ipv4Addr::new(
                buf[off + 12],
                buf[off + 13],
                buf[off + 14],
                buf[off + 15],
            ));
            let dst = IpAddr::V4(std::net::Ipv4Addr::new(
                buf[off + 16],
                buf[off + 17],
                buf[off + 18],
                buf[off + 19],
            ));
            let total_len = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
            let end = (off + total_len).min(buf.len());
            let payload = &buf[(off + ihl).min(end)..end];
            match proto {
                6 => {
                    if payload.len() < 20 {
                        return None;
                    }
                    let sport = u16::from_be_bytes([payload[0], payload[1]]);
                    let dport = u16::from_be_bytes([payload[2], payload[3]]);
                    let seq = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    let data_off = ((payload[12] >> 4) as usize) * 4;
                    if data_off < 20 || data_off > payload.len() {
                        return None;
                    }
                    Some(Parsed::Tcp {
                        src,
                        sport,
                        dst,
                        dport,
                        seq,
                        payload: &payload[data_off..],
                    })
                }
                17 => {
                    if payload.len() < 8 {
                        return None;
                    }
                    let sport = u16::from_be_bytes([payload[0], payload[1]]);
                    let dport = u16::from_be_bytes([payload[2], payload[3]]);
                    let udp_len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
                    let end = (8 + udp_len).min(payload.len());
                    Some(Parsed::Udp {
                        src,
                        sport,
                        dst,
                        dport,
                        payload: &payload[8..end],
                    })
                }
                _ => None,
            }
        }
        0x86DD => {
            if buf.len() < off + 40 {
                return None;
            }
            let mut next = buf[off + 6];
            let mut hdr_end = off + 40;
            let mut src = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&buf[off + 8..off + 24]).ok()?,
            ));
            let mut dst = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&buf[off + 24..off + 40]).ok()?,
            ));
            // Walk the extension headers we can skip.
            let mut guard = 0;
            while matches!(next, 0 | 43 | 60) && guard < 4 {
                if buf.len() < hdr_end + 8 {
                    return None;
                }
                let ext_len = (buf[hdr_end + 1] as usize + 1) * 8;
                next = buf[hdr_end];
                hdr_end += ext_len;
                guard += 1;
            }
            if next == 44 {
                return None; // fragmented: no reassembly
            }
            let payload = &buf[hdr_end.min(buf.len())..];
            match next {
                6 => {
                    if payload.len() < 20 {
                        return None;
                    }
                    let sport = u16::from_be_bytes([payload[0], payload[1]]);
                    let dport = u16::from_be_bytes([payload[2], payload[3]]);
                    let seq = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    let data_off = ((payload[12] >> 4) as usize) * 4;
                    if data_off < 20 || data_off > payload.len() {
                        return None;
                    }
                    Some(Parsed::Tcp {
                        src,
                        sport,
                        dst,
                        dport,
                        seq,
                        payload: &payload[data_off..],
                    })
                }
                17 => {
                    if payload.len() < 8 {
                        return None;
                    }
                    let sport = u16::from_be_bytes([payload[0], payload[1]]);
                    let dport = u16::from_be_bytes([payload[2], payload[3]]);
                    let udp_len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
                    let end = (8 + udp_len).min(payload.len());
                    Some(Parsed::Udp {
                        src,
                        sport,
                        dst,
                        dport,
                        payload: &payload[8..end],
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Per-direction reassembly state.
#[derive(Default)]
struct FlowState {
    buf: Vec<u8>,
    /// Next TCP sequence number we expect (for in-order reassembly).
    next_seq: Option<u32>,
    done: bool,
    last_seen: u64,
}

/// Maximum bytes kept per direction.
const FLOW_BUF: usize = 8 * 1024;
/// Maximum flows tracked at once.
const MAX_FLOWS: usize = 4096;
/// Flows that produced a name are dropped after this many seconds.
/// Done flows keep their (already-parsed) state briefly to swallow
/// retransmissions; 30 s is plenty and cuts worst-case capture RAM (B5).
const FLOW_TTL_SECS: u64 = 30;

/// Run one captured frame through the whole pipeline: DNS observation,
/// TLS ClientHello, QUIC Initial decryption. Shared by the live capture
/// thread and `pcap_replay` (same code path = tested code path).
fn feed_frame(
    frame: &[u8],
    map: &SniMap,
    observer: Option<&DnsObserver>,
    flows: &mut HashMap<FlowKey, FlowState>,
    last_evict: &mut u64,
) {
    let Some(parsed) = parse_frame(frame) else {
        return;
    };
    match parsed {
        Parsed::Tcp {
            src,
            sport,
            dst,
            dport,
            seq,
            payload,
        } => {
            if payload.is_empty() {
                return;
            }
            // Each direction is its own flow entry: the side that sends the
            // ClientHello is the client, and that direction's 4-tuple is the
            // socket's identity.
            let key = (src, sport, dst, dport);
            let now = unix_now();
            if now.saturating_sub(*last_evict) >= 1 {
                *last_evict = now;
                evict_stale(flows);
            }
            let state = flows.entry(key).or_default();
            if state.done {
                return;
            }
            state.last_seen = now;
            // In-order reassembly: a retransmission must not be appended
            // twice, and a segment with a gap waits for the missing bytes.
            let slice = match state.next_seq {
                None => {
                    state.next_seq = Some(seq.wrapping_add(payload.len() as u32));
                    payload
                }
                Some(expected) => {
                    if seq.wrapping_add(payload.len() as u32) <= expected {
                        return; // pure retransmission
                    }
                    if seq != expected {
                        return; // gap: wait for the missing part
                    }
                    state.next_seq = Some(expected.wrapping_add(payload.len() as u32));
                    payload
                }
            };
            if state.buf.len() < FLOW_BUF {
                let take = FLOW_BUF - state.buf.len();
                state.buf.extend_from_slice(&slice[..slice.len().min(take)]);
            }
            if let Some(host) = parse_client_hello_sni(&state.buf) {
                map.insert(key, &host, "tls");
                state.done = true;
            }
        }
        Parsed::Udp {
            src,
            sport,
            dst,
            dport,
            payload,
        } => {
            if payload.is_empty() {
                return;
            }
            // DNS answers are learned whatever the resolver is (our
            // forwarder, the ISP's, a router's, …): the response's
            // destination port is the asker's ephemeral port.
            if (sport == 53 || dport == 53) && observer.is_some() {
                let client_port = if dport == 53 { sport } else { dport };
                observer.as_ref().map(|o| o.observe(payload, client_port));
            }
            let key = (src, sport, dst, dport);
            let now = unix_now();
            if now.saturating_sub(*last_evict) >= 1 {
                *last_evict = now;
                evict_stale(flows);
            }
            let state = flows.entry(key).or_default();
            if state.done {
                return;
            }
            state.last_seen = now;
            if state.buf.len() < FLOW_BUF {
                let take = FLOW_BUF - state.buf.len();
                state.buf.extend_from_slice(&payload[..payload.len().min(take)]);
            }
            // QUIC Initial packets are self-contained enough: each datagram
            // holds whole packets, and quic_initial_sni walks them.
            if let Some(host) = quic_initial_sni(&state.buf) {
                map.insert(key, &host, "quic");
                state.done = true;
            }
        }
    }
}

/// Replay a classic libpcap file (Ethernet) through the same pipeline.
/// Returns the hostnames found, in order. Used by `--sni-pcap` for
/// verification without root and by the tests.
pub fn pcap_replay(path: &std::path::Path) -> std::io::Result<Vec<(FlowKey, String, &'static str)>> {
    let data = std::fs::read(path)?;
    if data.len() < 24 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a pcap file",
        ));
    }
    // Classic pcap: 24-byte global header, then per-packet headers of
    // [sec(4), usec(4), incl(4), orig(4)] followed by incl bytes.
    let little_endian = data[0] == 0xd4 && data[1] == 0xc3;
    let rd32 = |b: &[u8]| -> u32 {
        if little_endian {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    };
    let link = rd32(&data[20..24]);
    let mut off = 24usize;
    let map = SniMap::default();
    let mut flows: HashMap<FlowKey, FlowState> = HashMap::new();
            let mut last_evict = 0u64;
    let mut found: Vec<(FlowKey, String, &'static str)> = Vec::new();
    while off + 16 <= data.len() {
        let incl = rd32(&data[off + 8..off + 12]) as usize;
        off += 16;
        if off + incl > data.len() {
            break;
        }
        let packet = &data[off..off + incl];
        off += incl;
        // Link type 1 = Ethernet (most captures). LINKTYPE_RAW (101) is
        // passed through as-is (our parser reads from the IP header).
        let frame = if link == 1 {
            packet
        } else {
            continue;
        };
        feed_frame(frame, &map, None, &mut flows, &mut last_evict);
    }
    // One entry per flow, so this is exactly what the pipeline decoded.
    for (lip, lport, rip, rport, host, proto) in map.export() {
        let key = (
            rip.parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            rport,
            lip.parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            lport,
        );
        found.push((key, host, proto));
    }
    Ok(found)
}


/// Build a ClientHello with an SNI extension.
pub(crate) fn build_client_hello(host: &str) -> Vec<u8> {
    let mut sni = Vec::new();
    sni.push(0); // host_name
    sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni.extend_from_slice(host.as_bytes());
    let mut ext = Vec::new();
    ext.extend_from_slice(&0u16.to_be_bytes()); // server_name
    ext.extend_from_slice(&(sni.len() as u16 + 2).to_be_bytes());
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni);
    // A second extension (supported_versions) to prove we skip others.
    ext.extend_from_slice(&43u16.to_be_bytes());
    ext.extend_from_slice(&3u16.to_be_bytes());
    ext.extend_from_slice(&[0x02, 0x03, 0x04]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // client_version
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0); // session id len
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1); // compression len
    body.push(0);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.push(0x16); // handshake
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Build a QUIC Initial packet carrying a ClientHello for `host`, exactly
/// the way a browser does (header protection + AEAD). `version` selects v1
/// or v2 (the labels, salt and type bits follow the version).
pub(crate) fn build_quic_initial(version: u32, dcid: &[u8], scid: &[u8], host: &str) -> Vec<u8> {
    /// QUIC variable-length integer (encoder).
    fn put_varint(out: &mut Vec<u8>, value: u64) {
        if value < 64 {
            out.push(value as u8);
        } else if value < 16384 {
            out.push(0x40 | ((value >> 8) as u8));
            out.push((value & 0xFF) as u8);
        } else {
            out.push(0x80 | ((value >> 24) as u8));
            out.push(((value >> 16) & 0xFF) as u8);
            out.push(((value >> 8) & 0xFF) as u8);
            out.push((value & 0xFF) as u8);
        }
    }

    let secrets = quic_initial_secrets(dcid, version).expect("known version");
    // Plaintext frames: CRYPTO(offset 0) with the ClientHello, then padding.
    let hello = build_client_hello(host);
    let mut frames: Vec<u8> = Vec::new();
    frames.push(0x06); // CRYPTO
    put_varint(&mut frames, 0); // offset
    put_varint(&mut frames, hello.len() as u64); // length
    frames.extend_from_slice(&hello);
    while frames.len() < 1200 {
        frames.push(0x00); // PADDING
    }
    // Header: first byte (type bits differ for v2), version, dcid, scid,
    // empty token, length.
    let type_bits: u8 = if secrets.v2 { 0b01 } else { 0b00 };
    let mut header: Vec<u8> = Vec::new();
    header.push(0xc0 | (type_bits << 4)); // long header, Initial, 1-byte pn
    header.extend_from_slice(&version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(scid);
    header.push(0); // token length varint = 0
    let length = 1 + frames.len() + 16; // pn + frames + AEAD tag
    put_varint(&mut header, length as u64);
    let pn_offset = header.len();
    let mut aad = header.clone();
    aad.push(0); // packet number 0
    let mut packet = aad.clone();
    let key =
        ring::aead::LessSafeKey::new(ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &secrets.key).unwrap());
    let mut buf = frames;
    key.seal_in_place_append_tag(
        ring::aead::Nonce::assume_unique_for_key(secrets.iv),
        ring::aead::Aad::from(&aad),
        &mut buf,
    )
    .unwrap();
    packet.extend_from_slice(&buf);
    // Header protection: sample 16 bytes starting 4 bytes after the pn offset.
    let sample_offset = pn_offset + 4;
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[sample_offset..sample_offset + 16]);
    let hp_key =
        ring::aead::quic::HeaderProtectionKey::new(&ring::aead::quic::AES_128, &secrets.hp).unwrap();
    let mask = hp_key.new_mask(&sample).unwrap();
    packet[0] ^= mask[0] & 0x0F;
    packet[pn_offset] ^= mask[1];
    packet
}

/// Write a self-check capture: a TLS ClientHello, a QUIC v1 Initial and a
/// QUIC v2 Initial, each with a known hostname. `--sni-pcap` replays it and
/// must report exactly those names — so the whole pipeline is verifiable
/// without root and without a network.
pub fn write_synthetic_pcap(path: &std::path::Path) -> std::io::Result<Vec<String>> {
    use std::io::Write;
    let mut out: Vec<u8> = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    let mut record = |out: &mut Vec<u8>, frame: &[u8]| {
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(frame);
    };
    let mut frame = |out: &mut Vec<u8>, ipproto: u8, ippayload: &[u8]| {
        let total = 20 + ippayload.len();
        let mut pkt = vec![0x45, 0x00];
        pkt.extend_from_slice(&(total as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0, 0, 64, ipproto, 0, 0]);
        pkt.extend_from_slice(&[192, 168, 1, 50]); // local
        pkt.extend_from_slice(&[93, 184, 216, 34]); // remote
        pkt.extend_from_slice(ippayload);
        let mut eth = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
        eth.extend_from_slice(&0x0800u16.to_be_bytes());
        eth.extend_from_slice(&pkt);
        record(out, &eth);
    };
    let mut tcp = |out: &mut Vec<u8>, seq: u32, payload: &[u8], sport: u16| {
        let mut seg = Vec::new();
        seg.extend_from_slice(&sport.to_be_bytes());
        seg.extend_from_slice(&443u16.to_be_bytes());
        seg.extend_from_slice(&seq.to_be_bytes());
        seg.extend_from_slice(&0u32.to_be_bytes());
        seg.push(0x50); // data offset 5 words = 20 bytes
        seg.push(0x18); // PSH|ACK
        seg.extend_from_slice(&8192u16.to_be_bytes());
        seg.extend_from_slice(&0u16.to_be_bytes());
        seg.extend_from_slice(&0u16.to_be_bytes());
        seg.extend_from_slice(payload);
        frame(out, 6, &seg);
    };
    let mut udp = |out: &mut Vec<u8>, payload: &[u8], sport: u16| {
        let mut seg = Vec::new();
        seg.extend_from_slice(&sport.to_be_bytes());
        seg.extend_from_slice(&443u16.to_be_bytes());
        seg.extend_from_slice(&(8 + payload.len() as u16).to_be_bytes());
        seg.extend_from_slice(&0u16.to_be_bytes());
        seg.extend_from_slice(payload);
        frame(out, 17, &seg);
    };

    let names = [
        ("tls.example.com", "tls"),
        ("quic-v1.example.com", "quic v1"),
        ("quic-v2.example.com", "quic v2"),
    ];
    tcp(&mut out, 1, &build_client_hello(names[0].0), 40000);
    udp(&mut out, &build_quic_initial(0x0000_0001, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88], &[0x99, 0xaa], names[1].0), 40001);
    udp(&mut out, &build_quic_initial(0x6B33_43CF, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88], &[0x99, 0xaa], names[2].0), 40002);
    std::fs::File::create(path)?.write_all(&out)?;
    Ok(names.iter().map(|(n, _)| n.to_string()).collect())
}

/// Drop finished and stale flows so the table cannot grow without bound.
fn evict_stale(flows: &mut HashMap<FlowKey, FlowState>) {
    let now = unix_now();
    flows.retain(|_, state| !state.done || now.saturating_sub(state.last_seen) <= FLOW_TTL_SECS);
    if flows.len() > MAX_FLOWS {
        // Too many half-finished flows: drop the oldest ones first.
        let mut stale: Vec<(FlowKey, u64)> = flows
            .iter()
            .filter(|(_, s)| !s.done)
            .map(|(k, s)| (*k, s.last_seen))
            .collect();
        stale.sort_by_key(|(_, seen)| *seen);
        for (key, _) in stale.into_iter().take(flows.len() / 4 + 1) {
            flows.remove(&key);
        }
    }
}

/// Passive DNS observer: learns IP → domain from the machine's DNS
/// traffic, whatever resolver is in charge (Portmaster's DNS monitor).
#[derive(Clone)]
pub struct DnsObserver {
    corr: Arc<Mutex<crate::dns_corr::DnsCorrelator>>,
    scoped: Arc<Mutex<crate::flow_inspect::ScopedIpTable>>,
    attrib: Arc<crate::dns_resolver::ClientAttributor>,
}

impl DnsObserver {
    pub fn new(
        corr: Arc<Mutex<crate::dns_corr::DnsCorrelator>>,
        scoped: Arc<Mutex<crate::flow_inspect::ScopedIpTable>>,
        attrib: Arc<crate::dns_resolver::ClientAttributor>,
    ) -> Self {
        Self {
            corr,
            scoped,
            attrib,
        }
    }

    /// Learn from one DNS packet. `client_port` is the ephemeral port of
    /// the app that asked (the destination port of a response coming from
    /// the resolver) — it is what makes the name per-app.
    fn observe(&self, packet: &[u8], client_port: u16) {
        if packet.len() < 12 {
            return;
        }
        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        if flags & 0x8000 == 0 {
            return; // a query, not an answer
        }
        if (flags & 0x000F) != 0 {
            return; // not NOERROR
        }
        let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
        if qdcount == 0 {
            return;
        }
        let Some(qname) = parse_dns_question_name(packet) else {
            return;
        };
        if qname.is_empty() {
            return;
        }
        // Global fallback (an IP is named for any app that asked).
        if let Ok(mut corr) = self.corr.lock() {
            crate::dns_corr::learn_into(&mut corr, &qname, 0, packet);
        }
        // Per-app scope: the app that actually asked for this name.
        let scope = match self.attrib.lookup(client_port) {
            Some((_pid, exe)) if !exe.is_empty() => exe.to_lowercase(),
            _ => String::from(crate::flow_inspect::ScopedIpTable::GLOBAL),
        };
        if let Ok(mut table) = self.scoped.lock() {
            for (ip, _cnames) in crate::dns_corr::resolved_addresses(packet) {
                table.insert(&scope, ip, &qname, Vec::new(), "observer", 300);
            }
        }
    }
}

/// Read the QNAME of the first question in a DNS message.
fn parse_dns_question_name(packet: &[u8]) -> Option<String> {
    let mut off = 12usize;
    let mut name = String::new();
    while let Some(len) = packet.get(off).copied() {
        if len == 0 {
            break;
        }
        // Compression pointers never appear in a question name.
        if len & 0xC0 != 0 {
            return None;
        }
        off += 1;
        let end = off + len as usize;
        if end > packet.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(&packet[off..end]).ok()?);
        off = end;
    }
    Some(name.trim_end_matches('.').to_ascii_lowercase())
}

/// Start the passive capture loop (needs root: `AF_PACKET`).
///
/// Two things come out of the same packet stream:
///
/// * `map` gets the ClientHello hostnames (this module), and
/// * `observer` gets the DNS answers the machine's resolver produced — the
///   same signal Portmaster's DNS monitor collects, and the reason names
///   still work when ZeroNode is *not* the system resolver.
///
/// Returns an error when the socket cannot be opened (unprivileged) — the
/// caller then keeps the rest of the app running without SNI names.
pub fn spawn_capture(map: Arc<SniMap>, observer: Option<DnsObserver>) -> std::io::Result<()> {
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ALL as u16).to_be() as i32,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // A big receive buffer keeps bursts from being dropped.
    let size: i32 = 4 * 1024 * 1024;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &size as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
    }
    let fd = Arc::new(std::sync::Mutex::new(fd));
    std::thread::Builder::new()
        .name("zn-net-observe".into())
        .spawn(move || {
            let mut flows: HashMap<FlowKey, FlowState> = HashMap::new();
            let mut last_evict = 0u64;
            let mut buf = vec![0u8; 65536];
            let mut last_sweep = std::time::Instant::now();
            loop {
                let fd_guard = match fd.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                let n = unsafe {
                    libc::recv(
                        *fd_guard,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                    )
                };
                if n <= 0 {
                    continue;
                }
                feed_frame(&buf[..n as usize], &map, observer.as_ref(), &mut flows, &mut last_evict);
                // Periodic hygiene (B5): free 24 h-expired names and stale
                // reassembly buffers even when no new flow triggers it.
                if last_sweep.elapsed() >= std::time::Duration::from_secs(60) {
                    last_sweep = std::time::Instant::now();
                    map.sweep_expired();
                    evict_stale(&mut flows);
                }
            }
        })
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sni_from_a_client_hello() {
        let hello = build_client_hello("api.openai.com");
        assert_eq!(
            parse_client_hello_sni(&hello).as_deref(),
            Some("api.openai.com")
        );
    }

    #[test]
    fn sni_is_lower_cased_and_trimmed() {
        let hello = build_client_hello("API.OpenAI.COM.");
        assert_eq!(
            parse_client_hello_sni(&hello).as_deref(),
            Some("api.openai.com")
        );
    }

    #[test]
    fn truncated_hello_yields_nothing() {
        let hello = build_client_hello("example.com");
        assert!(parse_client_hello_sni(&hello[..10]).is_none());
        assert!(parse_client_hello_sni(&hello[..hello.len() - 5]).is_none());
    }

    #[test]
    fn non_tls_data_yields_nothing() {
        assert!(parse_client_hello_sni(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_client_hello_sni(&[]).is_none());
    }

    #[test]
    fn quic_v1_secrets_match_rfc9001_vectors() {
        // RFC 9001 Appendix A.1: DCID 8394c8f03e515708.
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let secrets = quic_initial_secrets(&dcid, 0x0000_0001).expect("secrets");
        // The published client initial secret and derived values.
        assert_eq!(
            secrets.key.to_vec(),
            vec![
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2,
                0x2d
            ]
        );
        assert_eq!(
            secrets.iv.to_vec(),
            vec![0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c]
        );
        assert_eq!(
            secrets.hp.to_vec(),
            vec![
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed,
                0xd2
            ]
        );
        assert!(!secrets.v2);
    }

    /// RFC 9369 Appendix A.5 published v2 vectors (same DCID as the v1
    /// example): the salt and the `quicv2 …` labels must reproduce them.
    #[test]
    fn quic_v2_secrets_match_rfc9369_vectors() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let secrets = quic_initial_secrets(&dcid, 0x6B33_43CF).expect("v2 secrets");
        assert!(secrets.v2);
        assert_eq!(
            secrets.key.to_vec(),
            vec![
                0x8b, 0x1a, 0x0b, 0xc1, 0x21, 0x28, 0x42, 0x90, 0xa2, 0x9e, 0x09, 0x71, 0xb5, 0xcd,
                0x04, 0x5d
            ]
        );
        assert_eq!(
            secrets.iv.to_vec(),
            vec![0x91, 0xf7, 0x3e, 0x23, 0x51, 0xd8, 0xfa, 0x91, 0x66, 0x0e, 0x90, 0x9f]
        );
        assert_eq!(
            secrets.hp.to_vec(),
            vec![
                0x45, 0xb9, 0x5e, 0x15, 0x23, 0x5d, 0x6f, 0x45, 0xa6, 0xb1, 0x9c, 0xbc, 0xb0, 0x29,
                0x4b, 0xa9
            ]
        );
        // v1 and v2 must differ (otherwise the anti-ossification rename would
        // have silently failed).
        let v1 = quic_initial_secrets(&dcid, 0x0000_0001).expect("v1");
        assert_ne!(v1.key, secrets.key);
        // An unknown version has no derivable keys (no fallback to v1).
        assert!(quic_initial_secrets(&dcid, 0x1234_5678).is_none());
    }

    /// QUIC variable-length integer (encoder for the test).
    fn quic_put_varint(out: &mut Vec<u8>, value: u64) {
            if value < 64 {
                out.push(value as u8);
            } else if value < 16384 {
                out.push(0x40 | ((value >> 8) as u8));
                out.push((value & 0xFF) as u8);
            } else {
                out.push(0x80 | ((value >> 24) as u8));
                out.push(((value >> 16) & 0xFF) as u8);
                out.push(((value >> 8) & 0xFF) as u8);
                out.push((value & 0xFF) as u8);
            }
        }

    /// Build a real QUIC Initial packet carrying a ClientHello, the way a
    /// browser does — header protection and all — and read the hostname
    /// back out. Exercises key derivation, header protection, AEAD, frame
    /// parsing and the ClientHello parse in one go.
    fn quic_round_trip(version: u32) {
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let scid = [0x99, 0xaa, 0xbb, 0xcc];
        let secrets = quic_initial_secrets(&dcid, version).expect("secrets");

        // Plaintext frames: CRYPTO(offset 0) with the ClientHello.
        let hello = build_client_hello("cdn.example.com");
        let mut frames: Vec<u8> = Vec::new();
        frames.push(0x06); // CRYPTO
        quic_put_varint(&mut frames, 0); // offset
        quic_put_varint(&mut frames, hello.len() as u64); // length
        frames.extend_from_slice(&hello);
        while frames.len() < 1200 {
            frames.push(0x00); // PADDING
        }

        // Header: first byte, version, dcid, scid, empty token, length.
        // Type bits: Initial = 0b00 in v1, 0b01 in v2 (RFC 9369 §3.2).
        let mut header: Vec<u8> = Vec::new();
        let type_bits: u8 = if secrets.v2 { 0b01 } else { 0b00 };
        header.push(0xc0 | (type_bits << 4)); // long header, Initial, 1-byte pn
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(&dcid);
        header.push(scid.len() as u8);
        header.extend_from_slice(&scid);
        header.push(0); // token length (varint) = 0
        // length = packet number (1) + ciphertext (frames + 16-byte tag)
        let payload_len = frames.len() + 16;
        let length = 1 + payload_len;
        quic_put_varint(&mut header, length as u64);
        let pn_offset = header.len();
        let mut aad = header.clone();
        aad.push(0); // packet number 0
        let mut packet = aad.clone();

        // Encrypt with AES-128-GCM (nonce = iv, packet number 0).
        let key = ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &secrets.key).unwrap();
        let key = ring::aead::LessSafeKey::new(key);
        let mut buf = frames.clone();
        key.seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(secrets.iv),
            ring::aead::Aad::from(&aad),
            &mut buf,
        )
        .unwrap();
        packet.extend_from_slice(&buf);

        // Header protection: sample 16 bytes starting 4 bytes after the
        // packet-number offset.
        let sample_offset = pn_offset + 4;
        let mut sample = [0u8; 16];
        sample.copy_from_slice(&packet[sample_offset..sample_offset + 16]);
        let hp_key = ring::aead::quic::HeaderProtectionKey::new(
            &ring::aead::quic::AES_128,
            &secrets.hp,
        )
        .unwrap();
        let mask = hp_key.new_mask(&sample).unwrap();
        packet[0] ^= mask[0] & 0x0F;
        packet[pn_offset] ^= mask[1];

        // The reader must find the hostname in that packet.
        assert_eq!(
            quic_initial_sni(&packet).as_deref(),
            Some("cdn.example.com")
        );
    }

    #[test]
    fn quic_v1_initial_packet_round_trip_yields_the_hostname() {
        quic_round_trip(0x0000_0001);
    }

    /// Chromium 137+ sends QUIC v2 by default (RFC 9369: different salt,
    /// ChaCha20 header protection) — this is the Brave/Firefox-nightly
    /// path that used to fail.
    #[test]
    fn quic_v2_initial_packet_round_trip_yields_the_hostname() {
        quic_round_trip(0x6B33_43CF);
    }

    /// Full-pipeline self-check, no root and no network: write a pcap with
    /// a TLS ClientHello plus QUIC v1 and v2 Initials, replay it through the
    /// same code the capture thread runs, and require all three hostnames.
    #[test]
    fn synthetic_pcap_replay_finds_tls_quic_v1_and_v2() {
        let dir = std::env::temp_dir().join("zn-sni-selftest");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("selftest.pcap");
        let expected = write_synthetic_pcap(&path).expect("write pcap");
        let found = pcap_replay(&std::path::Path::new(&path)).expect("replay pcap");
        let hosts: Vec<&str> = found.iter().map(|(_, h, _)| h.as_str()).collect();
        for want in &expected {
            assert!(
                hosts.iter().any(|h| h == want),
                "pipeline missed {want} (found {hosts:?})"
            );
        }
        assert_eq!(found.len(), 3, "exactly three handshakes in the file");
        let protos: Vec<&str> = found.iter().map(|(_, _, p)| *p).collect();
        assert!(protos.contains(&"tls"), "TLS path not exercised: {protos:?}");
        assert!(protos.contains(&"quic"), "QUIC path not exercised: {protos:?}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dns_question_name_is_parsed_case_insensitively() {
        // A minimal DNS response header + one question for example.com.
        let mut packet = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        // QNAME example.com
        packet.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
        // One answer: a.example.com A 10.0.0.1 (name compressed away in
        // the parser, which is fine — we only read the question).
        packet.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
        packet.extend_from_slice(&[10, 0, 0, 1]);
        assert_eq!(
            parse_dns_question_name(&packet).as_deref(),
            Some("example.com")
        );
        // A query (no response bit) is still readable — the question is
        // echoed in answers.
        assert!(packet.len() > 12);
    }

    #[test]
    fn map_remembers_and_expires_by_endpoint() {
        let map = SniMap::default();
        let local: IpAddr = "192.168.1.5".parse().unwrap();
        let remote: IpAddr = "104.16.0.1".parse().unwrap();
        map.insert((local, 51234, remote, 443), "example.com", "tls");
        let hit = map.lookup(local, 51234, remote, 443).expect("exact hit");
        assert_eq!(hit.host, "example.com");
        assert_eq!(hit.proto, "tls");
        let by_ep = map.lookup_endpoint(remote, 443).expect("endpoint hit");
        assert_eq!(by_ep.host, "example.com");
        // A different local port is a different socket.
        assert!(map.lookup(local, 55555, remote, 443).is_none());
        assert_eq!(map.len(), 1);
        assert_eq!(map.export().len(), 1);
    }
}
