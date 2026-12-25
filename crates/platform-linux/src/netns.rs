//! Per-app Tor via network namespace (Linux hard isolation, no TUN).
//!
//! This is the Linux answer to Android's per-app `VpnService` enforcement,
//! following the `vpn-ns` design (namespace = hard kernel boundary):
//!
//! - `zn-iso` netns contains ONLY `lo` + `veth-iso` (10.200.1.2/30). No
//!   physical interface (wlan0/eth0) is visible inside. A default route via
//!   the host veth exists (routing must resolve *before* steering —
//!   without it packets die with ENETUNREACH inside the ns), but it cannot
//!   leak: the ns itself holds NO redirect rules at all (see below), and
//!   host forwarding stays off.
//! - The redirect lives on the HOST side, in PREROUTING on `veth-zn`
//!   (chain `ZN_NS`): UDP/53 → REDIRECT DNSPort, explicit-Tor address →
//!   RETURN (keeps SOCKS working), TCP → REDIRECT TransPort. Conntrack here
//!   records the original destination, so Tor CAN read it — this is the
//!   fix for the old in-ns-DNAT design, where DNAT in the client ns left
//!   Tor's host-ns conntrack blind ("Rejecting ... private address /
//!   Possible loop in your NAT rules?", HTTPS RC=35). REDIRECT in
//!   PREROUTING targets the incoming interface's primary address
//!   (10.200.1.1), where Tor listens.
//! - Inside the ns: only the default route, resolv.conf → 10.200.1.1,
//!   IPv6 disabled by sysctl, and a filter allowing output solely on
//!   `veth-iso` + `lo` (anything else REJECTed). No NAT inside.
//! - The host side of the veth is locked down: INPUT from `veth-zn`
//!   accepts only Tor's ports (chain `ZN_IN`, rest REJECTed) and FORWARD
//!   from `veth-zn` is DROPped — the ns can talk to Tor and nothing else.
//! - Tor death = refused connections (built-in kill switch).
//! - Tor runs on the HOST (user-owned, like today) and binds
//!   `SocksPort`/`TransPort`/`DNSPort` on the host veth address 10.200.1.1,
//!   reachable from inside the ns.
//! - The HOST is otherwise byte-for-byte untouched: no default-route
//!   change, no `/etc/resolv.conf` rewrite (the ns has its own under
//!   `/etc/netns/zn-iso/`), no proxy settings. Non-isolated apps cannot
//!   tell anything happened.
//! - Membership is by LAUNCH (`ip netns exec` + `setpriv` drop to the
//!   invoking user, with X11/Wayland env passed through). Namespaces are
//!   inherited, so Brave + all its renderers stay inside with zero
//!   per-PID bookkeeping and no 4s monitor thread.
//!
//! Requires root (netns + veth + iptables) — runs inside the helper.
//! GUI stays unprivileged and only passes uid/gid/env for the launch.

use std::process::{Command, Stdio};
use std::sync::Mutex;

pub const NETNS_NAME: &str = "zn-iso";
pub const VETH_HOST: &str = "veth-zn";
pub const VETH_NS: &str = "veth-iso";
pub const HOST_ADDR: &str = "10.200.1.1";
pub const NS_ADDR: &str = "10.200.1.2";
const NS_CIDR_HOST: &str = "10.200.1.1/30";
const NS_CIDR_NS: &str = "10.200.1.2/30";
/// Host-side nat chain: PREROUTING steering for packets from the ns.
const CHAIN_NS: &str = "ZN_NS";
/// Host-side filter chain: INPUT lockdown for the veth.
const CHAIN_IN: &str = "ZN_IN";

static NETNS_STATE: Mutex<Option<NetnsState>> = Mutex::new(None);

struct NetnsState {
    trans_port: u16,
    dns_port: u16,
    socks_port: u16,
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

fn ip(args: &[&str]) -> bool {
    run("ip", args)
}

/// iptables INSIDE the namespace.
fn ns_iptables(args: &[&str]) -> bool {
    let mut full = vec!["netns", "exec", NETNS_NAME, "iptables"];
    full.extend(args.iter().copied());
    run("ip", &full)
}

fn ns_exists() -> bool {
    std::path::Path::new(&format!("/var/run/netns/{NETNS_NAME}")).exists()
}

fn host_iptables(args: &[&str]) -> bool {
    run("iptables", args)
}

/// Remove every host-side rule/chain we own (idempotent, best-effort).
/// Called on teardown AND before every build (crash reconcile).
fn clear_host_chains() {
    let _ = run("iptables", &["-t", "nat", "-D", "PREROUTING", "-i", VETH_HOST, "-j", CHAIN_NS]);
    let _ = run("iptables", &["-t", "nat", "-F", CHAIN_NS]);
    let _ = run("iptables", &["-t", "nat", "-X", CHAIN_NS]);
    let _ = run("iptables", &["-D", "INPUT", "-i", VETH_HOST, "-j", CHAIN_IN]);
    let _ = run("iptables", &["-F", CHAIN_IN]);
    let _ = run("iptables", &["-X", CHAIN_IN]);
    let _ = run("iptables", &["-D", "FORWARD", "-i", VETH_HOST, "-j", "DROP"]);
}

/// Build the host-side steering + lockdown. Returns Err naming the failed
/// rule (caller tears everything down).
fn install_host_chains(trans_port: u16, dns_port: u16, socks_port: u16) -> Result<(), String> {
    clear_host_chains();
    let tp = trans_port.to_string();
    let dp = dns_port.to_string();
    let sp = socks_port.to_string();
    // Chains.
    if !host_iptables(&["-t", "nat", "-N", CHAIN_NS]) {
        // -N fails when the chain exists — that is fine (we flushed above).
        let check = run_out("iptables", &["-t", "nat", "-L", CHAIN_NS, "-n"]);
        if !check.contains("Chain") {
            return Err("cannot create host nat chain ZN_NS".to_string());
        }
    }
    if !host_iptables(&["-N", CHAIN_IN]) {
        let check = run_out("iptables", &["-L", CHAIN_IN, "-n"]);
        if !check.contains("Chain") {
            return Err("cannot create host filter chain ZN_IN".to_string());
        }
    }
    // Steering in PREROUTING on the veth: host conntrack records the
    // original destination, so Tor recovers it (the in-ns DNAT could not).
    // DNS first, then explicit-Tor RETURN (keeps SOCKS working), then TCP.
    let steer: &[&[&str]] = &[
        &["-t", "nat", "-A", CHAIN_NS, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", &dp],
        &["-t", "nat", "-A", CHAIN_NS, "-d", HOST_ADDR, "-j", "RETURN"],
        &["-t", "nat", "-A", CHAIN_NS, "-p", "tcp", "-j", "REDIRECT", "--to-ports", &tp],
    ];
    for (i, r) in steer.iter().enumerate() {
        if !host_iptables(r) {
            clear_host_chains();
            return Err(format!("cannot install host steering rule {} ({})", i + 1, r.join(" ")));
        }
    }
    // Lock the host side of the veth: only Tor's ports answer.
    let multi = format!("{tp},{sp}");
    let lock: &[&[&str]] = &[
        &["-A", CHAIN_IN, "-p", "tcp", "-m", "multiport", "--dports", &multi, "-j", "ACCEPT"],
        &["-A", CHAIN_IN, "-p", "udp", "--dport", &dp, "-j", "ACCEPT"],
        &["-A", CHAIN_IN, "-j", "REJECT"],
    ];
    for (i, r) in lock.iter().enumerate() {
        if !host_iptables(r) {
            clear_host_chains();
            return Err(format!("cannot install veth lockdown rule {} ({})", i + 1, r.join(" ")));
        }
    }
    // Jumps (head-pinned so third-party rules cannot precede us).
    let _ = run("iptables", &["-t", "nat", "-D", "PREROUTING", "-i", VETH_HOST, "-j", CHAIN_NS]);
    if !host_iptables(&["-t", "nat", "-I", "PREROUTING", "1", "-i", VETH_HOST, "-j", CHAIN_NS]) {
        clear_host_chains();
        return Err("cannot pin ZN_NS at head of nat PREROUTING".to_string());
    }
    let _ = run("iptables", &["-D", "INPUT", "-i", VETH_HOST, "-j", CHAIN_IN]);
    if !host_iptables(&["-I", "INPUT", "1", "-i", VETH_HOST, "-j", CHAIN_IN]) {
        clear_host_chains();
        return Err("cannot pin ZN_IN at head of filter INPUT".to_string());
    }
    let _ = run("iptables", &["-D", "FORWARD", "-i", VETH_HOST, "-j", "DROP"]);
    if !host_iptables(&["-I", "FORWARD", "1", "-i", VETH_HOST, "-j", "DROP"]) {
        clear_host_chains();
        return Err("cannot install veth FORWARD drop".to_string());
    }
    Ok(())
}

/// (active, trans port, dns port, socks port).
pub fn netns_status() -> (bool, u16, u16, u16) {
    match NETNS_STATE.lock().ok().as_ref().and_then(|s| s.as_ref()) {
        Some(st) if ns_exists() => (true, st.trans_port, st.dns_port, st.socks_port),
        _ => (false, 0, 0, 0),
    }
}

/// Read-only diagnostics for connection logging.
pub fn netns_diag() -> serde_json::Value {
    let links = run_out("ip", &["-n", NETNS_NAME, "-br", "link"]);
    let addrs = run_out("ip", &["-n", NETNS_NAME, "-br", "addr"]);
    let routes = run_out("ip", &["-n", NETNS_NAME, "route"]);
    let nat: Vec<String> = run_out("ip", &["netns", "exec", NETNS_NAME, "iptables", "-t", "nat", "-L", "OUTPUT", "-n", "--line-numbers"])
        .lines()
        .take(10)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let filter: Vec<String> = run_out("ip", &["netns", "exec", NETNS_NAME, "iptables", "-L", "OUTPUT", "-n", "--line-numbers"])
        .lines()
        .take(10)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let resolv = std::fs::read_to_string(format!("/etc/netns/{NETNS_NAME}/resolv.conf"))
        .unwrap_or_default();
    let pids = run_out("ip", &["netns", "pids", NETNS_NAME]);
    let pid_count = pids.split_whitespace().count();
    let host_nat: Vec<String> = run_out("iptables", &["-t", "nat", "-L", CHAIN_NS, "-n", "-v", "--line-numbers"])
        .lines()
        .take(8)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let host_in: Vec<String> = run_out("iptables", &["-L", CHAIN_IN, "-n", "-v", "--line-numbers"])
        .lines()
        .take(8)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let (active, tp, dp, sp) = netns_status();
    serde_json::json!({
        "netns_active": active,
        "netns_trans_port": tp,
        "netns_dns_port": dp,
        "netns_socks_port": sp,
        "netns_links": links.lines().take(6).collect::<Vec<_>>(),
        "netns_addrs": addrs.lines().take(6).collect::<Vec<_>>(),
        "netns_routes": routes.lines().take(6).collect::<Vec<_>>(),
        "netns_nat_output": nat,
        "netns_filter_output": filter,
        "host_chain_ZN_NS": host_nat,
        "host_chain_ZN_IN": host_in,
        "netns_resolv": resolv.lines().take(4).collect::<Vec<_>>(),
        "netns_pids": pid_count,
    })
}

/// Create the isolation namespace + veth pair + in-ns DNAT to Tor.
/// Idempotent (re-run re-syncs iptables + resolv.conf). Does NOT touch host
/// routes, host DNS, firewall, or sysctls — only adds the veth pair and ns.
pub fn netns_create(trans_port: u16, dns_port: u16, socks_port: u16) -> Result<String, String> {
    if trans_port == 0 || dns_port == 0 || socks_port == 0 {
        return Err("netns isolation needs TransPort + DNSPort + SocksPort".to_string());
    }
    if run("ip", &["netns", "exec", NETNS_NAME, "true"]) == false && ns_exists() {
        // Stale mount without working exec — tear down fully first.
        let _ = netns_clear();
    }
    if !ns_exists() {
        if !ip(&["netns", "add", NETNS_NAME]) {
            return Err("cannot create network namespace (need root + iproute2)".to_string());
        }
        if !ip(&["-n", NETNS_NAME, "link", "set", "lo", "up"]) {
            let _ = netns_clear();
            return Err("cannot bring up netns loopback".to_string());
        }
        // veth pair, host side first.
        let _ = ip(&["link", "del", VETH_HOST]);
        if !ip(&["link", "add", VETH_HOST, "type", "veth", "peer", "name", VETH_NS]) {
            let _ = netns_clear();
            return Err("cannot create veth pair".to_string());
        }
        if !ip(&["link", "set", VETH_NS, "netns", NETNS_NAME]) {
            let _ = ip(&["link", "del", VETH_HOST]);
            let _ = netns_clear();
            return Err("cannot move veth into namespace".to_string());
        }
        if !ip(&["addr", "add", NS_CIDR_HOST, "dev", VETH_HOST])
            || !ip(&["link", "set", VETH_HOST, "up"])
        {
            let _ = netns_clear();
            return Err("cannot address host veth side".to_string());
        }
        if !ip(&["-n", NETNS_NAME, "addr", "add", NS_CIDR_NS, "dev", VETH_NS])
            || !ip(&["-n", NETNS_NAME, "link", "set", VETH_NS, "up"])
        {
            let _ = netns_clear();
            return Err("cannot address namespace veth side".to_string());
        }
        // NOTE: deliberately NO direct-internet path, but DO install a
        // default route via the host veth. This is REQUIRED and NOT a leak:
        // kernel routing precedes nat OUTPUT, so without any default every
        // non-/30 packet dies with ENETUNREACH *before* DNAT can steer it to
        // Tor (this exact omission once broke all isolated TCP while DNS —
        // which *is* covered by the connected /30 — worked fine). No leak:
        // ALL TCP is DNAT'd to TransPort, DNS to DNSPort, other UDP dropped,
        // v6 has no route at all, and host forwarding stays off. Tor death =
        // refused connections (fail-closed kill switch, still hard).
        let _ = ip(&[
            "-n", NETNS_NAME, "route", "replace", "default", "via", HOST_ADDR, "dev", VETH_NS,
        ]);
    }
    // Per-ns resolv.conf (bind-mounted over /etc/resolv.conf for ns
    // processes only — host resolver untouched): Tor DNSPort on host veth.
    let nsdns = format!("/etc/netns/{NETNS_NAME}");
    std::fs::create_dir_all(&nsdns)
        .map_err(|e| format!("cannot create {nsdns}: {e}"))?;
    std::fs::write(format!("{nsdns}/resolv.conf"), format!("nameserver {HOST_ADDR}\n"))
        .map_err(|e| format!("cannot write ns resolv.conf: {e}"))?;

    // In-ns packet policy: NO NAT inside anymore (the host-side PREROUTING
    // redirect replaced the old in-ns DNAT — conntrack namespacing made
    // in-ns DNAT unreadable to host-ns Tor). Inside we keep only a lock:
    // output solely on veth-iso + lo, everything else REJECTed. Rebuilt
    // idempotently (flush + rebuild; a momentary fail-closed gap at worst).
    let _ = run("ip", &["netns", "exec", NETNS_NAME, "iptables", "-F", "OUTPUT"]);
    let _ = run("ip", &["netns", "exec", NETNS_NAME, "iptables", "-t", "nat", "-F", "OUTPUT"]);
    let lock: &[&[&str]] = &[
        &["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"],
        &["-A", "OUTPUT", "-o", VETH_NS, "-j", "ACCEPT"],
        &["-A", "OUTPUT", "-j", "REJECT"],
    ];
    for r in lock {
        if !ns_iptables(r) {
            let _ = netns_clear();
            return Err("cannot install namespace output lock (need iptables)".to_string());
        }
    }
    // IPv6: no route exists, and now the stack is disabled too (defence in
    // depth; best effort, never fatal).
    let _ = run("ip", &["netns", "exec", NETNS_NAME, "sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=1"]);
    let _ = run("ip", &["netns", "exec", NETNS_NAME, "sysctl", "-w", &format!("net.ipv6.conf.{VETH_NS}.disable_ipv6=1")]);
    // Host-side steering + lockdown (PREROUTING redirect + INPUT/FORWARD
    // locks). Any failure tears EVERYTHING down (fail-closed, no half-ns).
    if let Err(e) = install_host_chains(trans_port, dns_port, socks_port) {
        let _ = netns_clear();
        return Err(e);
    }
    {
        let mut state = NETNS_STATE.lock().map_err(|e| format!("netns lock: {e}"))?;
        *state = Some(NetnsState { trans_port, dns_port, socks_port });
    }
    // Verify Tor is actually reachable on the veth address (fail-closed:
    // launching Brave into a ns with no Tor would look "connected" but load
    // nothing — refuse instead). Listen-checks via `ss`, never connects: a
    // TCP connect TO TransPort reads as a NAT loop to Tor, and DNSPort is
    // UDP-only, so TCP probes fail closed-wrong. At create time Tor is often
    // not up yet — record readiness without failing (enforce re-verifies).
    let tcp_out = run_out("ss", &["-ltn"]);
    let udp_out = run_out("ss", &["-lun"]);
    let tp_s = trans_port.to_string();
    let dp_s = dns_port.to_string();
    let tor_ready = tcp_out.contains(tp_s.as_str())
        && (udp_out.contains(dp_s.as_str()) || tcp_out.contains(dp_s.as_str()));
    let msg = if tor_ready {
        format!("isolation network ready (Tor reachable on {HOST_ADDR}); host untouched")
    } else {
        format!("isolation network created (Tor not yet listening on {HOST_ADDR} — start Tor, then launch apps inside)")
    };
    tracing::info!("{msg}; diag={}", netns_diag());
    Ok(msg)
}

/// Remove the namespace + veth + ns resolv.conf + host-side chains. Host
/// routes/DNS were never changed, so there is nothing else to restore.
pub fn netns_clear() -> Result<String, String> {
    // Host chains FIRST: stop steering new packets before touching the ns.
    clear_host_chains();
    // Stop anything still running inside first (kind: SIGTERM via kill).
    let pids = run_out("ip", &["netns", "pids", NETNS_NAME]);
    for pid in pids.split_whitespace() {
        if let Ok(p) = pid.parse::<i32>() {
            unsafe {
                libc::kill(p, libc::SIGTERM);
            }
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    let _ = ip(&["-n", NETNS_NAME, "link", "del", VETH_NS]);
    let _ = ip(&["link", "del", VETH_HOST]);
    let _ = ip(&["netns", "del", NETNS_NAME]);
    let _ = std::fs::remove_dir_all(format!("/etc/netns/{NETNS_NAME}"));
    if let Ok(mut s) = NETNS_STATE.lock() {
        *s = None;
    }
    if ns_exists() {
        return Err("namespace still present after teardown".to_string());
    }
    Ok("isolation network removed".to_string())
}

fn resolve_browser(exe: &str) -> Option<String> {
    for cand in [
        format!("/opt/brave.com/brave/{exe}"),
        format!("/usr/bin/{exe}"),
        exe.to_string(),
    ] {
        if cand.starts_with('/') {
            if std::path::Path::new(&cand).is_file() {
                return Some(cand);
            }
        } else if run("sh", &["-c", &format!("command -v {exe}")]) {
            return Some(exe.to_string());
        }
    }
    None
}

/// Launch an app INSIDE the namespace as the invoking (non-root) user.
/// `env_passthru` carries DISPLAY/WAYLAND/XDG/DBUS from the GUI session.
/// Detached (returns immediately with the child pid). Uses a SEPARATE
/// browser profile dir so the new instance cannot attach to an existing
/// outside instance (Chromium single-instance hands off to the running
/// process otherwise — the classic "VPN window shows direct IP" trap).
pub fn netns_launch(
    uid: u32,
    gid: u32,
    user: &str,
    home: &str,
    app: &str,
    profile_dir: &str,
    extra_args: Vec<String>,
    env_passthru: Vec<String>,
) -> Result<String, String> {
    if !ns_exists() {
        return Err("isolation network is not up — create it first".to_string());
    }
    if uid == 0 || user.is_empty() || user == "root" {
        return Err("refusing to launch isolated app as root".to_string());
    }
    let exe = match app {
        "brave" => resolve_browser("brave")
            .or_else(|| resolve_browser("brave-browser"))
            .or_else(|| resolve_browser("brave-browser-stable"))
            .ok_or_else(|| "Brave binary not found".to_string())?,
        other => other.to_string(),
    };
    std::fs::create_dir_all(profile_dir)
        .map_err(|e| format!("cannot create isolated profile dir: {e}"))?;
    // setpriv needs numeric ids; init-groups keeps audio/video groups.
    let mut cmd = Command::new("ip");
    cmd.args(["netns", "exec", NETNS_NAME, "setpriv",
        &format!("--reuid={uid}"), &format!("--regid={gid}"), "--init-groups",
        "env", &format!("HOME={home}"), &format!("USER={user}"), &format!("LOGNAME={user}")]);
    for e in &env_passthru {
        // Pass through only allow-listed VAR=value pairs (no secrets).
        if let Some((k, _)) = e.split_once('=') {
            match k {
                "DISPLAY" | "XAUTHORITY" | "WAYLAND_DISPLAY" | "XDG_RUNTIME_DIR"
                | "DBUS_SESSION_BUS_ADDRESS" | "XDG_SESSION_TYPE" | "PULSE_SERVER" => {
                    cmd.arg(e);
                }
                _ => {}
            }
        }
    }
    cmd.arg(&exe);
    if app == "brave" {
        cmd.arg(format!("--user-data-dir={profile_dir}"));
        // No proxy flags needed: ns DNAT already forces TCP/DNS via Tor.
        // Keep WebRTC from leaking direct UDP (Tor drops UDP anyway, but
        // fail-closed at the flag level too).
        cmd.arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
    }
    for a in &extra_args {
        cmd.arg(a);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    // Detach: double-fork via setsid so helper replies immediately.
    let child = cmd.spawn().map_err(|e| format!("launch failed: {e}"))?;
    let pid = child.id();
    tracing::info!("launched {app} (pid {pid}) inside {NETNS_NAME} as {user}");
    Ok(format!("launched {app} inside isolation network (pid {pid})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netns_status_idle_by_default() {
        let _ = netns_clear();
        let (active, tp, dp, sp) = netns_status();
        assert!(!active);
        assert_eq!((tp, dp, sp), (0, 0, 0));
    }

    #[test]
    fn netns_rejects_zero_ports() {
        assert!(netns_create(0, 5353, 9050).is_err());
        assert!(netns_create(9040, 0, 9050).is_err());
        assert!(netns_create(9040, 5353, 0).is_err());
    }

    #[test]
    fn netns_launch_refuses_root_and_down_ns() {
        let _ = netns_clear();
        let r = netns_launch(0, 0, "root", "/root", "brave", "/tmp/x", vec![], vec![]);
        assert!(r.is_err());
    }
}
