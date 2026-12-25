//! Transparent Tor for selected apps (Linux per-app isolation without a TUN).
//!
//! Instead of a system-wide TUN (tun2proxy + route surgery + resolv.conf
//! takeover — which by construction disturbs every app on the machine),
//! this drives Tor's built-in transparent proxy:
//!
//! - tor runs with `TransPort` (transparent TCP) + `DNSPort` (transparent
//!   DNS) on loopback;
//! - selected apps are placed in a cgroup2 group; dedicated chains steer
//!   them with NO fwmark intermediary (rules match `-m cgroup --path`
//!   directly — `--set-mark` would clobber marks owned by WireGuard /
//!   Tailscale / Docker / our own tables 77-78):
//!   - filter `ZN_G` (head of OUTPUT): member + `-o lo` → RETURN (legit
//!     local traffic), member + conntrack-DNAT → RETURN (our own
//!     REDIRECTs — the lo reroute lands in POSTROUTING, after filter, so
//!     the guard must exempt the NAT state, not the interface), member +
//!     anything else → REJECT. Filter sees EVERY packet (nat sees only
//!     first-of-flow, never ICMP/SCTP), so fail-closed lives here; REJECT
//!     (not DROP) fails fast so QUIC/v6 fall back immediately;
//!   - nat `ZN_T` (head of OUTPUT): UDP/53 → DNSPort, TCP/53 → DNSPort
//!     (DNS BEFORE the loopback exemption — the 127.0.0.53 stub must stay
//!     redirected), loopback → RETURN (local services/devtools/Tor's own
//!     SOCKS stay local), TCP → TransPort;
//! - IPv6 from members is REJECTed non-lo (TransPort here is IPv4-only;
//!   fails closed to v4 instead of leaking);
//! - EVERYTHING ELSE on the machine is byte-for-byte untouched: no TUN
//!   device, no route/table/rule changes, no resolv.conf rewrite, no
//!   global IPv6 change, no proxy settings. Non-selected apps cannot tell
//!   Tor is running.
//!
//! Honest limits (see review, Oct 2026): sockets opened BEFORE a PID joins
//! keep the direct path until reconnect (counted + reported, never silent);
//! a 4s monitor re-syncs late launches AND verifies the plane (third-party
//! flush → rebuild; unrecoverable → members FROZEN via cgroup.freeze, never
//! direct); a pre-exec launcher + proc-connector is the follow-up that
//! closes the 4s window; SOCK_DESTROY of stale sockets needs explicit user
//! consent and is not done here.
//!
//! Requires root (iptables + cgroup2) — runs inside the helper daemon.
//! A monitor thread re-syncs membership every 4s for late launches.

use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};

const CGROUP_ROOT: &str = "/sys/fs/cgroup/zeronode-vpn";
const CGROUP_TRANS: &str = "trans-vpn";
/// Dedicated filter chain: fail-closed guard for cgroup members.
const CHAIN_F: &str = "ZN_G";
/// Dedicated nat chain: steering for cgroup members.
const CHAIN_N: &str = "ZN_T";

static TRANS_STATE: Mutex<Option<TransState>> = Mutex::new(None);
static TRANS_MON_STOP: Mutex<Option<std::sync::Arc<AtomicBool>>> = Mutex::new(None);

struct TransState {
    apps: Vec<String>,
    trans_port: u16,
    dns_port: u16,
}

fn cgroup_dir() -> String {
    format!("{CGROUP_ROOT}/{CGROUP_TRANS}")
}

fn cgroup_rel() -> String {
    format!("zeronode-vpn/{CGROUP_TRANS}")
}

fn run(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_out(prog: &str, args: &[&str]) -> String {
    Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn iptables(args: &[&str]) -> bool {
    run("iptables", args)
}

fn ip6tables(args: &[&str]) -> bool {
    run("ip6tables", args)
}

fn run_ip(prog_is_v6: bool, args: &[&str]) -> bool {
    if prog_is_v6 {
        ip6tables(args)
    } else {
        iptables(args)
    }
}

/// Idempotent ensure: delete ours first, then add. Returns true when the
/// rule is confirmed present afterwards (`-C` check). `table`/`chain` are
/// separate args because `-t` MUST precede the action (`iptables -A -t
/// filter ...` dies with "Bad argument `filter'" — verified live).
fn ensure_rule(prog_is_v6: bool, table: &str, chain: &str, rest: &[&str]) -> bool {
    let mut del = vec!["-t", table, "-D", chain];
    del.extend(rest.iter().copied());
    // Best-effort delete of a previous identical rule.
    if prog_is_v6 {
        let _ = ip6tables(&del);
    } else {
        let _ = iptables(&del);
    }
    let mut add = vec!["-t", table, "-A", chain];
    add.extend(rest.iter().copied());
    let ok = if prog_is_v6 {
        ip6tables(&add)
    } else {
        iptables(&add)
    };
    if !ok {
        return false;
    }
    let mut check = vec!["-t", table, "-C", chain];
    check.extend(rest.iter().copied());
    if prog_is_v6 {
        ip6tables(&check)
    } else {
        iptables(&check)
    }
}

fn delete_rule(prog_is_v6: bool, table: &str, chain: &str, rest: &[&str]) {
    let mut del = vec!["-t", table, "-D", chain];
    del.extend(rest.iter().copied());
    if prog_is_v6 {
        let _ = ip6tables(&del);
    } else {
        let _ = iptables(&del);
    }
}

/// Create `chain` in `table` if missing, then (re)pin the jump at the head
/// of OUTPUT. Head position matters: a third party (ufw/docker) inserting
/// above us could ACCEPT member packets before our guard sees them.
fn ensure_jump(prog_is_v6: bool, table: &str, chain: &str) -> bool {
    let _ = run_ip(prog_is_v6, &["-t", table, "-N", chain]);
    let _ = run_ip(prog_is_v6, &["-t", table, "-D", "OUTPUT", "-j", chain]);
    run_ip(prog_is_v6, &["-t", table, "-I", "OUTPUT", "1", "-j", chain])
}

fn delete_jump(prog_is_v6: bool, table: &str, chain: &str) {
    let _ = run_ip(prog_is_v6, &["-t", table, "-D", "OUTPUT", "-j", chain]);
}

fn flush_delete_chain(prog_is_v6: bool, table: &str, chain: &str) {
    let _ = run_ip(prog_is_v6, &["-t", table, "-F", chain]);
    let _ = run_ip(prog_is_v6, &["-t", table, "-X", chain]);
}

/// True when our jump is the FIRST rule of OUTPUT in `table` (head pin
/// intact — nobody inserted above us).
fn jump_is_first(prog_is_v6: bool, table: &str, chain: &str) -> bool {
    let out = if prog_is_v6 {
        run_out("ip6tables", &["-t", table, "-L", "OUTPUT", "--line-numbers", "-n"])
    } else {
        run_out("iptables", &["-t", table, "-L", "OUTPUT", "--line-numbers", "-n"])
    };
    let mut first_target: Option<String> = None;
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("Chain") || t.starts_with("num") {
            continue;
        }
        first_target = t.split_whitespace().nth(1).map(str::to_string);
        break;
    }
    first_target.as_deref() == Some(chain)
}

/// Count pre-existing sockets held by `pids` (socket: fds in /proc).
/// Sockets created BEFORE a PID joins the cgroup keep the old conntrack
/// path — this count is reported, never silently ignored.
fn count_open_sockets(pids: &[i32]) -> usize {
    let mut n = 0;
    for pid in pids {
        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(entries) = std::fs::read_dir(&fd_dir) else {
            continue;
        };
        for e in entries.flatten() {
            if let Ok(link) = std::fs::read_link(e.path()) {
                if link.to_string_lossy().starts_with("socket:[") {
                    n += 1;
                }
            }
        }
    }
    n
}

fn member_pids(dir: &str) -> Vec<i32> {
    std::fs::read_to_string(format!("{dir}/cgroup.procs"))
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|p| p.parse::<i32>().ok())
        .collect()
}

fn ensure_cgroup() -> Option<String> {
    let dir = cgroup_dir();
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

fn move_variant_pids(variant: &str, dir: &str) -> usize {
    let mut moved = 0;
    for pid in crate::procfs::find_pids_by_name(variant) {
        if std::fs::write(format!("{dir}/cgroup.procs"), pid.to_string()).is_ok() {
            moved += 1;
        }
    }
    moved
}

fn sync_membership(apps: &[String], dir: &str) -> usize {
    let mut total = 0;
    for app in apps {
        for variant in crate::procfs::expand_app_aliases(app) {
            total += move_variant_pids(&variant, dir);
        }
    }
    total
}

fn migrate_all_out(dir: &str) {
    // Hand members back to the toplevel cgroup, then drop our groups so
    // clear leaves zero residue (cgroup2 refuses rmdir with members).
    if let Ok(members) = std::fs::read_to_string(format!("{dir}/cgroup.procs")) {
        for pid in members.split_whitespace() {
            let _ = std::fs::write(format!("{CGROUP_ROOT}/cgroup.procs"), pid);
        }
    }
    let _ = std::fs::remove_dir(dir);
    if let Ok(members) = std::fs::read_to_string(format!("{CGROUP_ROOT}/cgroup.procs")) {
        for pid in members.split_whitespace() {
            let _ = std::fs::write("/sys/fs/cgroup/cgroup.procs", pid);
        }
    }
    let _ = std::fs::remove_dir(CGROUP_ROOT);
}

/// (active, app count, trans port, dns port).
pub fn trans_status() -> (bool, usize, u16, u16) {
    match TRANS_STATE.lock().ok().as_ref().and_then(|s| s.as_ref()) {
        Some(st) => (true, st.apps.len(), st.trans_port, st.dns_port),
        None => (false, 0, 0, 0),
    }
}

/// Read-only diagnostics for connection logging.
pub fn trans_diag() -> serde_json::Value {
    let filter_chain: Vec<String> = run_out("iptables", &["-t", "filter", "-L", CHAIN_F, "-n", "-v", "--line-numbers"])
        .lines()
        .take(10)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let nat_chain: Vec<String> = run_out("iptables", &["-t", "nat", "-L", CHAIN_N, "-n", "-v", "--line-numbers"])
        .lines()
        .take(10)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    // Jump head pins (must both be rule #1 of their OUTPUT chain).
    let filt_head: Vec<String> = run_out("iptables", &["-t", "filter", "-L", "OUTPUT", "-n", "--line-numbers"])
        .lines()
        .take(6)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let nat_head: Vec<String> = run_out("iptables", &["-t", "nat", "-L", "OUTPUT", "-n", "--line-numbers"])
        .lines()
        .take(6)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let mut members: Vec<String> = Vec::new();
    let dir = cgroup_dir();
    if let Ok(content) = std::fs::read_to_string(format!("{dir}/cgroup.procs")) {
        for pid in content.split_whitespace().take(40) {
            let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                .unwrap_or_else(|| String::from("?"));
            members.push(format!("{pid}:{exe}"));
        }
    }
    let frozen = std::fs::read_to_string(format!("{dir}/cgroup.freeze"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let (active, n, tp, dp) = trans_status();
    serde_json::json!({
        "trans_active": active,
        "trans_apps": n,
        "trans_port": tp,
        "dns_port": dp,
        "filter_chain_ZN_G": filter_chain,
        "nat_chain_ZN_T": nat_chain,
        "filter_output_head": filt_head,
        "nat_output_head": nat_head,
        "cgroup_members": members,
        "cgroup_frozen": frozen,
    })
}

/// (Re)build every chain + rule of the transparent plane. Additive and
/// idempotent (delete-then-add each item) — safe for monitor repair while
/// members are live. Does NOT pre-clean (apply does that once, up front).
fn install_trans_plane(trans_port: u16, dns_port: u16, rel: &str) -> Result<(), String> {
    let tp = trans_port.to_string();
    let dp = dns_port.to_string();
    let cg: &str = rel;
    // NOTE: rules match `-m cgroup --path` DIRECTLY — no fwmark
    // intermediary. `--set-mark` would clobber the whole mark (WireGuard /
    // Tailscale / Docker / our own tables 77-78 all use fwmark) and
    // re-trigger routing; REDIRECT never reads the mark anyway.
    if !ensure_jump(false, "filter", CHAIN_F) {
        return Err("cannot create filter guard chain ZN_G".to_string());
    }
    if !ensure_jump(false, "nat", CHAIN_N) {
        let _ = clear_trans_tor();
        return Err("cannot create nat steering chain ZN_T".to_string());
    }
    // Guard (filter sees EVERY packet — nat only sees first-of-flow and
    // never sees ICMP/SCTP/other protocols, so fail-closed MUST live
    // here): post-REDIRECT legitimate traffic exits via lo; anything else
    // from a member is a leak → fast REJECT (not silent DROP, so QUIC/v6
    // fall back immediately instead of hanging on timeouts).
    // (Rule shapes are table-agnostic match+target; `ensure_rule` builds
    // the table-first command — embedding `-t`/`-A` in the shape breaks
    // parsing, verified live.)
    let f_lo: &[&str] = &["-m", "cgroup", "--path", cg, "-o", "lo", "-j", "RETURN"];
    // Post-NAT exemption (SUBTLE, verified live): the reroute to `lo` for
    // REDIRECTed packets happens in POSTROUTING — AFTER filter OUTPUT. So
    // the guard sees the STALE out-interface (wlan0) for steered SYNs and
    // would REJECT its own redirect (tcp-reset → curl RC=7). conntrack
    // already knows the packet was DSTNAT'd, so exempt that state. This
    // keeps fail-closed (only packets OUR nat chain redirected) with no
    // fwmark intermediary.
    let f_dnat: &[&str] = &["-m", "cgroup", "--path", cg, "-m", "conntrack", "--ctstate", "DNAT", "-j", "RETURN"];
    let f_reject: &[&str] = &["-m", "cgroup", "--path", cg, "-j", "REJECT"];
    // Steering. ORDER IS LOAD-BEARING: DNS REDIRECTs (UDP *and* TCP/53 —
    // Tor DNSPort serves both) come BEFORE the loopback RETURN, because
    // this box resolves via the 127.0.0.53 stub: a blanket lo-exemption
    // first would hand stub DNS to systemd-resolved (outside the cgroup)
    // and leak it upstream unmarked. The lo RETURN then exempts local
    // services/devtools/Tor's own SOCKS from TransPort (without it they
    // get pushed into TransPort → "Possible loop in your NAT rules?").
    let n_dns_u: &[&str] = &["-m", "cgroup", "--path", cg, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", &dp];
    let n_dns_t: &[&str] = &["-m", "cgroup", "--path", cg, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", &dp];
    let n_lo: &[&str] = &["-m", "cgroup", "--path", cg, "-d", "127.0.0.0/8", "-j", "RETURN"];
    let n_tcp: &[&str] = &["-m", "cgroup", "--path", cg, "-p", "tcp", "-j", "REDIRECT", "--to-ports", &tp];
    for (table, chain, name, rule) in [
        ("filter", CHAIN_F, "ZN_G lo RETURN", f_lo),
        ("filter", CHAIN_F, "ZN_G DNAT RETURN", f_dnat),
        ("filter", CHAIN_F, "ZN_G REJECT", f_reject),
        ("nat", CHAIN_N, "ZN_T DNS/udp", n_dns_u),
        ("nat", CHAIN_N, "ZN_T DNS/tcp", n_dns_t),
        ("nat", CHAIN_N, "ZN_T loopback RETURN", n_lo),
        ("nat", CHAIN_N, "ZN_T TCP REDIRECT", n_tcp),
    ] {
        if !ensure_rule(false, table, chain, rule) {
            let _ = clear_trans_tor();
            return Err(format!("cannot install transparent-proxy rule {name} (-t {table} {chain} {})", rule.join(" ")));
        }
    }
    // IPv6 from members: TransPort here is IPv4-only — REJECT non-lo so
    // v6 fails closed fast to v4 instead of leaking. Best effort (no
    // ip6tables on some minimal systems): never fatal.
    let v6_rest: &[&str] = &["-m", "cgroup", "--path", cg, "!", "-o", "lo", "-j", "REJECT"];
    {
        let mut ins = vec!["-t", "filter", "-I", "OUTPUT"];
        ins.extend(v6_rest.iter().copied());
        let mut del = vec!["-t", "filter", "-D", "OUTPUT"];
        del.extend(v6_rest.iter().copied());
        let _ = ip6tables(&del);
        let _ = ip6tables(&ins);
    }
    // Jumps must sit at OUTPUT head: a third party inserting above us
    // could ACCEPT member packets before our guard sees them.
    for (table, chain) in [("filter", CHAIN_F), ("nat", CHAIN_N)] {
        if !jump_is_first(false, table, chain) {
            delete_jump(false, table, chain);
            let _ = run_ip(false, &["-t", table, "-I", "OUTPUT", "1", "-j", chain]);
            if !jump_is_first(false, table, chain) {
                let _ = clear_trans_tor();
                return Err(format!("cannot pin {chain} at head of {table} OUTPUT"));
            }
        }
    }
    Ok(())
}

/// True when every jump + rule of the plane is present and head-pinned.
fn verify_trans_plane(trans_port: u16, dns_port: u16, rel: &str) -> bool {
    if !jump_is_first(false, "filter", CHAIN_F) || !jump_is_first(false, "nat", CHAIN_N) {
        return false;
    }
    let tp = trans_port.to_string();
    let dp = dns_port.to_string();
    let cg: &str = rel;
    let rules: &[&[&str]] = &[
        &["-t", "filter", "-C", CHAIN_F, "-m", "cgroup", "--path", cg, "-o", "lo", "-j", "RETURN"],
        &["-t", "filter", "-C", CHAIN_F, "-m", "cgroup", "--path", cg, "-m", "conntrack", "--ctstate", "DNAT", "-j", "RETURN"],
        &["-t", "filter", "-C", CHAIN_F, "-m", "cgroup", "--path", cg, "-j", "REJECT"],
        &["-t", "nat", "-C", CHAIN_N, "-m", "cgroup", "--path", cg, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", &dp],
        &["-t", "nat", "-C", CHAIN_N, "-m", "cgroup", "--path", cg, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", &dp],
        &["-t", "nat", "-C", CHAIN_N, "-m", "cgroup", "--path", cg, "-d", "127.0.0.0/8", "-j", "RETURN"],
        &["-t", "nat", "-C", CHAIN_N, "-m", "cgroup", "--path", cg, "-p", "tcp", "-j", "REDIRECT", "--to-ports", &tp],
    ];
    rules.iter().all(|r| iptables(r))
}

fn set_frozen(dir: &str, on: bool) {
    let _ = std::fs::write(format!("{dir}/cgroup.freeze"), if on { "1" } else { "0" });
}

/// Apply transparent Tor for `apps`. No TUN, no routes, no DNS takeover:
/// only cgroup membership + iptables rules for the selected apps.
/// Idempotent; re-applying with the same ports re-syncs membership.
pub fn apply_trans_tor(trans_port: u16, dns_port: u16, apps: Vec<String>) -> Result<String, String> {
    if trans_port == 0 || dns_port == 0 {
        return Err("transparent Tor needs TransPort + DNSPort".to_string());
    }
    let apps: Vec<String> = apps
        .into_iter()
        .map(|a| a.trim().to_string())
        .filter(|a| !a.is_empty())
        .collect();
    if apps.is_empty() {
        return Err("no apps selected for transparent Tor".to_string());
    }

    // Fast path: same ports already live → verify plane, re-sync
    // membership, restart the monitor with the new app list. A degraded
    // plane (third-party flush) falls through to a full rebuild below.
    if let Ok(state) = TRANS_STATE.lock() {
        if let Some(cur) = state.as_ref() {
            if cur.trans_port == trans_port && cur.dns_port == dns_port {
                let rel = cgroup_rel();
                let dir = cgroup_dir();
                let plane_ok = verify_trans_plane(trans_port, dns_port, &rel);
                let n = sync_membership(&apps, &dir);
                let stale_sockets = count_open_sockets(&member_pids(&dir));
                drop(state);
                if let Ok(mut s) = TRANS_STATE.lock() {
                    if let Some(cur) = s.as_mut() {
                        cur.apps = apps.clone();
                    }
                }
                if plane_ok {
                    start_monitor(apps.clone(), dir, trans_port, dns_port, rel);
                    return Ok(format!(
                        "transparent Tor re-synced ({} app{}, {} process{} moved, {} pre-existing socket{} keep direct path until reconnect)",
                        apps.len(),
                        if apps.len() == 1 { "" } else { "s" },
                        n,
                        if n == 1 { "" } else { "es" },
                        stale_sockets,
                        if stale_sockets == 1 { "" } else { "s" },
                    ));
                }
                // else: fall through to full rebuild (pre-clean below).
            }
        }
    }

    // Crash reconcile: a dead helper may have left our chains behind.
    // Pre-clean so every apply converges from a known slate.
    delete_jump(false, "filter", CHAIN_F);
    delete_jump(false, "nat", CHAIN_N);
    flush_delete_chain(false, "filter", CHAIN_F);
    flush_delete_chain(false, "nat", CHAIN_N);

    // Sanity: Tor's listeners must actually be up before we redirect
    // anyone at them (else selected apps hit refused connections).
    // Listen-checks via `ss` (no connections): a TCP connect TO TransPort
    // reads as a NAT loop to Tor ("Possible loop in your NAT rules?"), and
    // DNSPort is UDP-only here, so TCP probes fail closed-wrong.
    let tcp_out = run_out("ss", &["-ltn"]);
    let udp_out = run_out("ss", &["-lun"]);
    let tp_s = trans_port.to_string();
    let dp_s = dns_port.to_string();
    if !tcp_out.contains(tp_s.as_str()) {
        return Err(format!("Tor TransPort {trans_port} not listening yet — retry once bootstrap finishes"));
    }
    if !udp_out.contains(dp_s.as_str()) && !tcp_out.contains(dp_s.as_str()) {
        return Err(format!("Tor DNSPort {dns_port} not listening yet — retry once bootstrap finishes"));
    }

    // Guard FIRST, steering second, PID moves LAST (A7): a failure before
    // any move leaves members untouched, and teardown + next-mode fallback
    // run on a clean slate. The cgroup itself is created before any rule
    // (`--path` binds to the cgroup object at insert time — rules inserted
    // against a missing path silently match nothing, even after recreation).
    let dir = ensure_cgroup()
        .ok_or_else(|| "cannot create transparent-proxy cgroup (need cgroup2 + root)".to_string())?;
    // Thawed by construction: a crash while frozen must never leave apps
    // frozen across the restart.
    set_frozen(&dir, false);
    let rel = cgroup_rel();
    install_trans_plane(trans_port, dns_port, &rel)?;

    // Resolver-bypass check (A4): with nss-resolve/nscd, glibc talks to
    // systemd-resolved over varlink/D-Bus, and the daemon (outside the
    // cgroup) queries upstream unmarked. Warn loudly when present.
    let nss = std::fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default();
    let resolve_bypass = nss
        .lines()
        .any(|l| l.trim_start().starts_with("hosts:") && l.contains("resolve"));
    if resolve_bypass {
        tracing::warn!("transparent Tor: nsswitch uses nss-resolve — member DNS via systemd-resolved bypasses cgroup steering and may leak; prefer DNS through the stub (127.0.0.53) which is REDIRECTed");
    }


    // PID moves happen LAST, only after guard + steering verified live.
    let n = sync_membership(&apps, &dir);
    // Pre-existing sockets keep the old (direct) path — counted and
    // REPORTED, never silently ignored. Re-open them for Tor. (Active
    // destruction via SOCK_DESTROY is a follow-up behind explicit user
    // consent — killing a browser's live sockets is visible breakage.)
    let stale_sockets = count_open_sockets(&member_pids(&dir));
    {
        let mut state = TRANS_STATE.lock().map_err(|e| format!("trans lock: {e}"))?;
        *state = Some(TransState { apps: apps.clone(), trans_port, dns_port });
    }
    start_monitor(apps.clone(), dir, trans_port, dns_port, rel);
    let mut msg = format!(
        "transparent Tor on (only {} selected app{} via Tor, system untouched): {} app{}, {} running process{} placed; {} pre-existing socket{} keep the direct path until reconnect (reload tabs / restart streams)",
        apps.len(),
        if apps.len() == 1 { "'s traffic" } else { "s' traffic" },
        apps.len(),
        if apps.len() == 1 { "" } else { "s" },
        n,
        if n == 1 { "" } else { "es" },
        stale_sockets,
        if stale_sockets == 1 { "" } else { "s" },
    );
    if resolve_bypass {
        msg.push_str("; WARNING: nss-resolve active — member DNS via systemd-resolved may bypass Tor");
    }
    let diag = trans_diag();
    tracing::info!("{msg}; diag={diag}");
    Ok(msg)
}

/// Remove every transparent-proxy rule + cgroup. Leaves zero residue and
/// touches nothing else (no routes/DNS/IPv6 were ever changed).
pub fn clear_trans_tor() -> Result<String, String> {
    stop_monitor();
    let prev = TRANS_STATE.lock().map_err(|e| format!("trans lock: {e}"))?.take();
    // Thaw FIRST: a crash while frozen must never leave apps frozen.
    set_frozen(&cgroup_dir(), false);
    // Jumps out, then chains flushed + deleted. Chain encapsulation means
    // no port-specific deletes are needed — everything we own dies here.
    delete_jump(false, "filter", CHAIN_F);
    delete_jump(false, "nat", CHAIN_N);
    flush_delete_chain(false, "filter", CHAIN_F);
    flush_delete_chain(false, "nat", CHAIN_N);
    // v6 direct rule (best effort, mirrors install).
    let rel = cgroup_rel();
    delete_rule(true, "filter", "OUTPUT", &["-m", "cgroup", "--path", &rel, "!", "-o", "lo", "-j", "REJECT"]);
    migrate_all_out(&cgroup_dir());
    if prev.is_some() {
        tracing::info!("transparent Tor off; chains + cgroup removed");
        Ok("transparent Tor off".to_string())
    } else {
        Ok("transparent Tor already off".to_string())
    }
}

fn start_monitor(apps: Vec<String>, dir: String, trans_port: u16, dns_port: u16, rel: String) {
    stop_monitor();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    *TRANS_MON_STOP.lock().unwrap() = Some(stop.clone());
    let _ = std::thread::Builder::new()
        .name("zn-trans-monitor".into())
        .spawn(move || {
            // Plane verification runs EVERY SECOND (not every 4th tick):
            // a third-party flush opens a leak window until the next
            // verify, so the window must be as small as cheap polling
            // allows (~10ms of `iptables -L` per tick). Membership sync
            // stays on every 4th tick. NOTE the residual: even 1s leaves a
            // sub-second leak window for short-lived processes — the
            // flush-proof answer is an eBPF cgroup-egress guard (attached
            // to the cgroup, not netfilter, so no flush can remove it);
            // that is the follow-up. Until then this window is the known
            // worst case (E7 documents it).
            let mut tick: u32 = 0;
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_secs(1));
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if !TRANS_STATE.lock().ok().map(|s| s.is_some()).unwrap_or(false) {
                    break;
                }
                tick += 1;
                if tick % 4 == 0 {
                    // Late launches: children inherit, but user-started apps
                    // need moving (a launcher writing cgroup.procs pre-exec
                    // plus proc-connector exec events is the follow-up that
                    // closes this 4s membership window entirely).
                    let _ = sync_membership(&apps, &dir);
                }
                    if verify_trans_plane(trans_port, dns_port, &rel) {
                        // Healthy — make sure we are not stuck frozen.
                        set_frozen(&dir, false);
                    } else {
                        // Degraded (third-party flush/reorder): FREEZE
                        // members FIRST (before repair completes — otherwise
                        // packets flow direct in the repair window), then
                        // rebuild. Thaw follows automatically once the plane
                        // verifies (or clear() on teardown). A frozen app
                        // hangs briefly; a leaked one exposes the real IP.
                        set_frozen(&dir, true);
                        tracing::warn!("transparent plane degraded — members frozen, rebuilding chains");
                        let _ = install_trans_plane(trans_port, dns_port, &rel);
                        if verify_trans_plane(trans_port, dns_port, &rel) {
                            set_frozen(&dir, false);
                            tracing::warn!("transparent plane rebuilt + thawed");
                        } else {
                            tracing::error!("transparent plane rebuild FAILED — members stay frozen, reconnect to recover");
                        }
                    }
            }
        });
}

fn stop_monitor() {
    if let Ok(mut slot) = TRANS_MON_STOP.lock() {
        if let Some(stop) = slot.take() {
            stop.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trans_status_idle_by_default() {
        // No global state touched by other tests: fresh process → idle.
        // (If a previous test applied, this still holds after clear.)
        let _ = clear_trans_tor();
        let (active, n, tp, dp) = trans_status();
        assert!(!active);
        assert_eq!((n, tp, dp), (0, 0, 0));
    }

    #[test]
    fn trans_rejects_empty_and_zero_ports() {
        assert!(apply_trans_tor(9040, 5353, vec![]).is_err());
        assert!(apply_trans_tor(0, 5353, vec![String::from("brave")]).is_err());
    }
}
