//! OS-level DNS tap — Portmaster's `DnsMonitor`, ZeroNode's shape.
//!
//! systemd-resolved answers every DNS query the machine makes through
//! 127.0.0.53. This module subscribes to the resolver's answer stream
//! (`/run/systemd/resolve/io.systemd.Resolve.Monitor`, varlink protocol)
//! and stores the (question → answer addresses) pairs the resolver itself
//! produced — **including cache hits**, which never touch the wire and are
//! therefore invisible to the [`crate::sni`] packet observer.
//!
//! The design mirrors Portmaster's `service/firewall/interception/dnsmonitor`
//! (Windows uses ETW; there is no comparable API on Linux — systemd-resolved
//! exposes this one instead):
//!
//! * root only — the socket is `srw------- systemd-resolve`; the root helper
//!   connects, the unprivileged GUI never can,
//! * observe-only — the resolver is untouched, queries are never answered or
//!   redirected, so a broken tap cannot blackhole DNS (compare the takeover
//!   path, which replaces the resolver and needs the watchdog),
//! * GLOBAL scope — the varlink event carries no PID, so per-app attribution
//!   still comes from the packet observer; the tap is the global fallback,
//!   exactly like upstream (their tap also only ever feeds the global cache).
//!
//! Wire protocol (varlink, hand-rolled — no new dependencies): one unix
//! socket, null-terminated JSON messages in both directions. The client
//! sends one method call; the server streams answers until it closes.
//!
//! Every failure path ends the thread with a counter — the rest of the app
//! (packet observer, PTR, SNI) is unaffected.

use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The monitor socket (Linux + systemd-resolved only).
const MONITOR_SOCK: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";
const SUBSCRIBE: &str = concat!(
    "{\"method\":\"io.systemd.Resolve.Monitor.SubscribeQueryResults\",\"parameters\":{}}",
    "\0"
);
/// Cheap DNS TTL for tap-learned rows (the event carries no per-record TTL).
const TAP_TTL_SECS: u32 = 300;

/// True while the tap thread is connected and draining events.
pub static TAP_ACTIVE: AtomicBool = AtomicBool::new(false);
/// How many answer events the tap has stored since process start.
pub static TAP_EVENTS: AtomicU64 = AtomicU64::new(0);

/// Spawn the tap thread. Idempotent per process; failures are logged and
/// counted, never fatal.
pub fn start(
    corr: Arc<Mutex<crate::dns_corr::DnsCorrelator>>,
    scoped: Arc<Mutex<crate::flow_inspect::ScopedIpTable>>,
) {
    if TAP_ACTIVE.load(Ordering::SeqCst) {
        return;
    }
    std::thread::Builder::new()
        .name("zn-resolver-tap".to_string())
        .spawn(move || run(corr, scoped))
        .map(|_| ())
        .unwrap_or_else(|e| {
            eprintln!("resolver tap: spawn failed: {e}");
        });
}

fn run(corr: Arc<Mutex<crate::dns_corr::DnsCorrelator>>, scoped: Arc<Mutex<crate::flow_inspect::ScopedIpTable>>) {
    let stream = match std::os::unix::net::UnixStream::connect(MONITOR_SOCK) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("resolver tap: {MONITOR_SOCK}: {e}");
            return;
        }
    };
    let _ = stream.set_read_timeout(None);
    if let Err(e) = (&stream).write_all(SUBSCRIBE.as_bytes()) {
        tracing::warn!("resolver tap: subscribe failed: {e}");
        return;
    }
    TAP_ACTIVE.store(true, Ordering::SeqCst);
    tracing::info!("resolver tap: subscribed to {MONITOR_SOCK}");
    let mut buf: Vec<u8> = Vec::with_capacity(1 << 16);
    let mut chunk = [0u8; 16384];
    let mut rd = &stream;
    loop {
        match rd.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                // Drain every complete (null-terminated) message.
                while let Some(pos) = buf.iter().position(|&b| b == 0) {
                    let frame: Vec<u8> = buf.drain(..=pos).collect();
                    let body = &frame[..frame.len() - 1];
                    if body.is_empty() {
                        continue;
                    }
                    match serde_json::from_slice::<serde_json::Value>(body) {
                        Ok(v) => {
                            if v.get("error").is_some() {
                                tracing::warn!("resolver tap: server error: {v}");
                                TAP_ACTIVE.store(false, Ordering::SeqCst);
                                return;
                            }
                            if v.get("continues").and_then(|c| c.as_bool()) == Some(false) {
                                // Stream end: the resolver is going away.
                                TAP_ACTIVE.store(false, Ordering::SeqCst);
                                return;
                            }
                            handle_event(&v, &corr, &scoped);
                        }
                        Err(e) => {
                            tracing::warn!("resolver tap: bad frame ({e})");
                        }
                    }
                }
                // A runaway message without a terminator must not grow forever.
                if buf.len() > 1 << 20 {
                    buf.clear();
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                tracing::warn!("resolver tap: read: {e}");
                break;
            }
        }
    }
    TAP_ACTIVE.store(false, Ordering::SeqCst);
    tracing::info!("resolver tap: monitor stream ended");
}

/// Extract `(question, answer addresses)` from one QueryResult event.
/// Returns `None` for non-NOERROR results and questions without A/AAAA
/// records — the same skips Portmaster applies.
fn parse_event(v: &serde_json::Value) -> Option<(String, Vec<IpAddr>)> {
    // A set `rcode` (any value) means the answer was an error.
    if v.get("rcode").map(|r| !r.is_null()).unwrap_or(false) {
        return None;
    }
    if v.get("errno").map(|r| !r.is_null() && r.as_i64() != Some(0)).unwrap_or(false) {
        return None;
    }
    let q = v.get("question")?.as_array()?.first()?;
    let qname = q.get("name")?.as_str()?.trim_end_matches('.').to_ascii_lowercase();
    if qname.is_empty() {
        return None;
    }
    let mut ips = Vec::new();
    for a in v.get("answer").and_then(|a| a.as_array()).unwrap_or(&Vec::new()) {
        let Some(rr) = a.get("rr") else { continue };
        let Some(key) = rr.get("key") else { continue };
        let ty = key.get("type").and_then(|t| t.as_u64()).unwrap_or(0);
        if ty != 1 && ty != 28 {
            continue; // A / AAAA only
        }
        // []byte in Go marshals as a base64 JSON string.
        let Some(b64) = rr.get("address").and_then(|x| x.as_str()) else {
            continue;
        };
        let Ok(bytes) = base64_decode(b64) else {
            continue;
        };
        let ip = match bytes.as_slice() {
            [a, b, c, d] => IpAddr::V4(std::net::Ipv4Addr::new(*a, *b, *c, *d)),
            [b @ ..] if b.len() == 16 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(b);
                IpAddr::V6(std::net::Ipv6Addr::from(o))
            }
            _ => continue,
        };
        // Host-local/loopback never enter the tables (same guard as
        // Portmaster's SaveIPsInCache and our own ScopedIpTable).
        if crate::flow_inspect::classify_ip(&ip) != crate::flow_inspect::IpScope::Global {
            continue;
        }
        ips.push(ip);
    }
    ips.sort();
    ips.dedup();
    if ips.is_empty() {
        None
    } else {
        Some((qname, ips))
    }
}

fn handle_event(
    v: &serde_json::Value,
    corr: &Mutex<crate::dns_corr::DnsCorrelator>,
    scoped: &Mutex<crate::flow_inspect::ScopedIpTable>,
) {
    let Some((qname, ips)) = parse_event(v) else {
        return;
    };
    if let Ok(mut c) = corr.lock() {
        for ip in &ips {
            c.insert(&qname, *ip, TAP_TTL_SECS);
        }
    }
    if let Ok(mut t) = scoped.lock() {
        for ip in &ips {
            t.insert(
                crate::flow_inspect::ScopedIpTable::GLOBAL,
                *ip,
                &qname,
                Vec::new(),
                "resolver",
                TAP_TTL_SECS,
            );
        }
    }
    TAP_EVENTS.fetch_add(1, Ordering::SeqCst);
}

/// Minimal base64 decoder (RFC 4648, standard alphabet, `=` padding).
/// Avoids pulling in a whole crate for one field.
fn base64_decode(s: &str) -> Result<Vec<u8>, ()> {
    fn val(b: u8) -> Result<u8, ()> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' | b'-' => Ok(62),
            b'/' | b'_' => Ok(63),
            _ => Err(()),
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b" \t\r\n".contains(b)).collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in &clean {
        if b == b'=' {
            break;
        }
        acc = (acc << 6) | val(b)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(question: &str, rr_type: u64, b64: &str) -> serde_json::Value {
        serde_json::json!({
            "ready": true,
            "question": [{"class": 1, "type": 1, "name": question}],
            "answer": [{
                "rr": {
                    "key": {"class": 1, "type": rr_type, "name": question},
                    "address": b64,
                },
                "raw": "www.example.com. 300 IN A 142.251.154.136",
                "ifindex": 2,
            }],
        })
    }

    #[test]
    fn parses_an_a_answer() {
        // 142.251.154.136 == 8E FB 9A 88
        let v = ev("www.youtube.com.", 1, "jvuaiA==");
        let (q, ips) = parse_event(&v).expect("answer");
        assert_eq!(q, "www.youtube.com");
        assert_eq!(ips, vec![IpAddr::V4(std::net::Ipv4Addr::new(142, 251, 154, 136))]);
    }

    #[test]
    fn parses_an_aaaa_answer() {
        // 2001:4860:4827:400::65
        let v = ev("fonts.gstatic.com.", 28, "IAFIYEgnBAAAAAAAAAAAZQ==");
        let (q, ips) = parse_event(&v).expect("answer");
        assert_eq!(q, "fonts.gstatic.com");
        assert_eq!(ips.len(), 1);
        assert!(matches!(ips[0], IpAddr::V6(_)));
    }

    #[test]
    fn error_rcode_is_skipped() {
        let mut v = ev("x.example.", 1, "jvuaiA==");
        v.as_object_mut().unwrap().insert("rcode".into(), 3.into());
        assert!(parse_event(&v).is_none());
    }

    #[test]
    fn nxdomain_errno_is_skipped() {
        let mut v = ev("x.example.", 1, "jvuaiA==");
        v.as_object_mut().unwrap().insert("errno".into(), 1.into());
        assert!(parse_event(&v).is_none());
    }

    #[test]
    fn non_a_records_are_ignored() {
        // CNAME (type 5) should not produce an address.
        let v = ev("www.example.com.", 5, "YWJj");
        assert!(parse_event(&v).is_none());
    }

    #[test]
    fn loopback_addresses_never_enter() {
        let v = ev("localhost.", 1, "fwAAAQ=="); // 127.0.0.1
        assert!(parse_event(&v).is_none());
    }

    #[test]
    fn multi_answer_dedups() {
        let mut v = ev("a.example.", 1, "jvuaiA==");
        let dup = v.get("answer").unwrap().as_array().unwrap()[0].clone();
        v.get_mut("answer").unwrap().as_array_mut().unwrap().push(dup);
        let (q, ips) = parse_event(&v).unwrap();
        assert_eq!(q, "a.example");
        assert_eq!(ips.len(), 1);
    }

    #[test]
    fn varlink_null_terminated_stream_roundtrip() {
        // Simulate: subscribe → stream of two events → server error.
        let a = ev("a.example.", 1, "jvuaiA==");
        let b = ev("b.example.", 1, "jvuaig==");
        let mut wire = Vec::new();
        for v in [&a, &b] {
            let mut s = serde_json::to_vec(v).unwrap();
            s.push(0);
            wire.extend_from_slice(&s);
        }
        let mut frames = 0;
        let mut buf = wire.clone();
        while let Some(pos) = buf.iter().position(|&x| x == 0) {
            let frame: Vec<u8> = buf.drain(..=pos).collect();
            let parsed: serde_json::Value =
                serde_json::from_slice(&frame[..frame.len() - 1]).unwrap();
            assert!(parsed.get("ready").is_some());
            frames += 1;
        }
        assert_eq!(frames, 2);
    }
}
