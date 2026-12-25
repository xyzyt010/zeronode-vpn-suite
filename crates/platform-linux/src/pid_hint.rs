//! PID-at-capture hint cache (Portmaster `pidhint.go` idea, our Rust).
//!
//! Why: the packet path should not re-walk `/proc/net/*` + every
//! `/proc/<pid>/fd` for every flow. An authoritative PID observed at capture
//! (eBPF `InfoOnly`-style event, DNS-request socket map, or the previous
//! snapshot's attribution) is cached under the flow's 5-tuple id for a short
//! window so the first real packet skips the table scan.
//!
//! Budgets copied as starting points (justified in comments, tuned later):
//! two generations, 1 s rotation, 20k entries per current generation.
//! Direction is deliberately NOT stored: the same 5-tuple id is used for
//! both directions (matches upstream rationale — the hint only answers
//! "which PID owns this conversation").
//!
//! No Portmaster code is copied here — only the numbers/idea (GPL hygiene).

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// connID → PID hint with 2 generations, 1 s rotation, 20k cap.
#[derive(Debug)]
pub struct PidHint {
    cur: HashMap<String, i32>,
    prev: HashMap<String, i32>,
    last_rotate: Instant,
    /// Set once any info-only style event has been seen (mirrors upstream
    /// `infoOnlyPacketsActive`: lets the first-packet path opportunistically
    /// pull a hint forward).
    info_only_active: bool,
}

const GENERATION_INTERVAL: Duration = Duration::from_secs(1);
const MAX_ENTRIES: usize = 20_000;
/// Upstream uses -1 for "no PID". We use `i32` so -1/-2/-3 special profiles
/// (unidentified/unsolicited) can also be cached if ever needed.
pub const PID_UNDEFINED: i32 = -1;

impl Default for PidHint {
    fn default() -> Self {
        Self::new()
    }
}

impl PidHint {
    pub fn new() -> Self {
        Self {
            cur: HashMap::new(),
            prev: HashMap::new(),
            last_rotate: Instant::now(),
            info_only_active: false,
        }
    }

    /// Flow id: `proto-localIP-localPort-remoteIP-remotePort`, local/remote
    /// swapped by direction so both sides of one conversation share one key.
    /// Mirrors upstream `CreateConnectionID` shape (TCP/UDP 5-tuple; other
    /// protocols fall back to `proto-local-remote`).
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

    fn maybe_rotate(&mut self) {
        if self.last_rotate.elapsed() >= GENERATION_INTERVAL {
            self.rotate();
        }
    }

    fn rotate(&mut self) {
        // Old previous generation is dropped; current becomes previous.
        self.prev = std::mem::take(&mut self.cur);
        self.last_rotate = Instant::now();
    }

    /// Record an authoritative PID for `conn_id` (info-only/capture path).
    /// Ignores undefined PIDs. Rotates early when the current generation is
    /// full so the map never grows without bound.
    pub fn save(&mut self, conn_id: &str, pid: i32) {
        if pid == PID_UNDEFINED {
            return;
        }
        self.info_only_active = true;
        self.maybe_rotate();
        if self.cur.len() >= MAX_ENTRIES {
            self.rotate();
        }
        self.cur.insert(conn_id.to_string(), pid);
    }

    /// Take (consume) a hint for `conn_id`: current generation first, then
    /// previous. Consumed entries are deleted from both generations so a
    /// reused 5-tuple (new flow on a recycled endpoint) always gets a fresh
    /// verdict — the stale-entry lesson from upstream `connection_map.rs`.
    pub fn take(&mut self, conn_id: &str) -> Option<i32> {
        self.maybe_rotate();
        if let Some(pid) = self.cur.remove(conn_id) {
            self.prev.remove(conn_id);
            return Some(pid);
        }
        if let Some(pid) = self.prev.remove(conn_id) {
            return Some(pid);
        }
        None
    }

    /// Non-consuming peek (for ledger counters / tests).
    pub fn peek(&mut self, conn_id: &str) -> Option<i32> {
        self.maybe_rotate();
        self.cur
            .get(conn_id)
            .or_else(|| self.prev.get(conn_id))
            .copied()
    }

    pub fn info_only_active(&self) -> bool {
        self.info_only_active
    }

    pub fn len(&self) -> usize {
        self.cur.len() + self.prev.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cur.is_empty() && self.prev.is_empty()
    }

    /// Force rotation (tests + snapshot path that drives its own clock).
    pub fn force_rotate(&mut self) {
        self.rotate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_id_shape_matches_upstream() {
        assert_eq!(
            PidHint::flow_id("TCP", "10.0.0.2", 51234, "93.184.216.34", 443, false),
            "tcp-10.0.0.2-51234-93.184.216.34-443"
        );
        // Inbound swaps so the same conversation shares one key.
        assert_eq!(
            PidHint::flow_id("TCP", "10.0.0.2", 443, "10.0.0.5", 51234, true),
            "tcp-10.0.0.5-51234-10.0.0.2-443"
        );
        assert_eq!(
            PidHint::flow_id("ICMP", "10.0.0.2", 0, "8.8.8.8", 0, false),
            "icmp-10.0.0.2-8.8.8.8"
        );
    }

    #[test]
    fn save_take_hit_and_consume() {
        let mut h = PidHint::new();
        h.save("tcp-a-b", 1234);
        assert_eq!(h.take("tcp-a-b"), Some(1234));
        // Consumed: second take misses (fresh verdict on reuse).
        assert_eq!(h.take("tcp-a-b"), None);
    }

    #[test]
    fn undefined_pid_never_cached() {
        let mut h = PidHint::new();
        h.save("tcp-a-b", PID_UNDEFINED);
        assert!(h.is_empty());
        assert!(!h.info_only_active());
    }

    #[test]
    fn previous_generation_survives_one_rotation() {
        let mut h = PidHint::new();
        h.save("tcp-old", 111);
        h.force_rotate();
        // Now in prev: still hittable.
        assert_eq!(h.peek("tcp-old"), Some(111));
        h.force_rotate();
        // Two rotations: gone.
        assert_eq!(h.peek("tcp-old"), None);
    }

    #[test]
    fn cap_rotates_early_instead_of_growing() {
        let mut h = PidHint::new();
        for i in 0..(MAX_ENTRIES + 10) {
            h.save(&format!("tcp-{i}"), 1000 + i as i32);
        }
        // Early rotation keeps the map bounded: cur holds the overflow tail,
        // prev holds the capped generation.
        assert!(h.len() <= MAX_ENTRIES * 2);
        assert!(h.cur.len() <= MAX_ENTRIES);
    }
}
