//! Privileged helper daemon — ProtonVPN/Mullvad-style split architecture.
//!
//! How real VPNs do it on Linux (ProtonVPN `protonvpn-agent`, Mullvad
//! `mullvad-daemon`, OpenVPN via NetworkManager): a **root systemd service**
//! owns every privileged operation (TUN, routes, firewall). The desktop GUI
//! runs as the normal user and talks to it over a local Unix socket. The GUI
//! therefore *never* relaunches itself, *never* shows a polkit/pkexec dialog,
//! and only one app window ever exists.
//!
//! This module implements both ends:
//!
//! * Server: `vpn-client --daemon` (root, started by `zeronode-vpn-helper.service`).
//!   Listens on `/run/zeronode-vpn.sock`, newline-delimited JSON requests.
//! * Client: [`send`] used by the GUI. Returns `None` when the helper is not
//!   installed/running so callers can fall back to legacy behaviour.
//!
//! Commands (all VPN-scoped, no shell):
//! `ping` · `tor_start{socks_port}` · `tor_stop` · `wg_start{config_path}` ·
//! `wg_stop` · `ovpn_start{profile_path}` · `ovpn_stop` ·
//! `pptp_start{server,username,password}` · `pptp_stop` ·
//! `ss_start{method,password,host,port,system_wide}` → `{port}` · `ss_stop` ·
//! `status`

#[cfg(target_os = "linux")]
mod imp {
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::SocketAddr;
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// Well-known socket path (matches the systemd unit's RuntimeDirectory).
    pub const HELPER_SOCK: &str = "/run/zeronode-vpn.sock";

    // ---------------------------------------------------------------------------
    // Client side (GUI, unprivileged)
    // ---------------------------------------------------------------------------

    /// Send one command to the helper. `Ok(None)` ⇒ helper not running (GUI falls
    /// back to direct/pkexec behaviour); `Some(v)` is the JSON reply.
    pub fn send(method: &str, params: Value) -> Option<Value> {
        send_with_timeout(method, params, Duration::from_secs(90))
    }

    /// Like [`send`] with an explicit read ceiling. Scan-path callers use a
    /// short timeout (8 s) so a hung helper can never stall the backend tick
    /// loop for the legacy 90 s (efficiency plan B1/B9).
    pub fn send_with_timeout(method: &str, params: Value, read_timeout: Duration) -> Option<Value> {
        let mut stream = UnixStream::connect(HELPER_SOCK).ok()?;
        let _ = stream.set_read_timeout(Some(read_timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let req = json!({ "cmd": method, "params": params });
        let mut line = req.to_string();
        line.push('\n');
        stream.write_all(line.as_bytes()).ok()?;

        let mut reader = BufReader::new(stream);
        let mut reply = String::new();
        reader.read_line(&mut reply).ok()?;
        if reply.trim().is_empty() {
            return None;
        }
        if method == "dns_export" {
            crate::performance::bump(&crate::performance::PERF.exports);
            crate::performance::add(&crate::performance::PERF.export_bytes, reply.len() as u64);
        }
        serde_json::from_str(reply.trim()).ok()
    }

    /// Convenience: `true` when the helper answers `ping`.
    pub fn available() -> bool {
        matches!(send("ping", json!({})), Some(reply) if reply.get("ok").and_then(Value::as_bool) == Some(true))
    }

    // ---------------------------------------------------------------------------
    // Server side (--daemon, root)
    // ---------------------------------------------------------------------------

    static TOR_OWNER_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    static TOR_WATCHDOG_STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    // ---------------------------------------------------------------------------
    // DNS collector state (connection transparency)
    // ---------------------------------------------------------------------------

    /// Shared correlator + relay stop flag for the root-owned collector.
    static DNS_CORR: std::sync::OnceLock<
        Arc<Mutex<crate::dns_corr::DnsCorrelator>>,
    > = std::sync::OnceLock::new();
    static DNS_STOP: std::sync::OnceLock<Arc<std::sync::atomic::AtomicBool>> =
        std::sync::OnceLock::new();
    /// (upstream label, note) while the collector is live. No resolv backup:
    /// system DNS is never touched by the legacy collector (see dns_corr
    /// docs); the direct-DNS resolver may take over, but only on explicit
    /// user request and with a fail-open watchdog.
    static DNS_STATE: Mutex<Option<(String, String)>> = Mutex::new(None);
    /// The legacy observer's socket (kept so the direct-DNS resolver can
    /// take port 53 cleanly — only one listener may hold it).
    static LEGACY_SOCK: Mutex<Option<Arc<std::net::UdpSocket>>> = Mutex::new(None);

    /// True when `peer_pid` is one of our own client binaries (`vpn-client` or
    /// `vpn-client-slint`), avoiding foreign local processes from hijacking
    /// helper-owned DNS or tunnel ownership.
    fn is_client_exe(peer_pid: Option<u32>) -> bool {
        peer_pid
            .and_then(|pid| {
                std::fs::read_link(format!("/proc/{pid}/exe")).ok().and_then(|p| {
                    p.file_name().map(|s| s.to_string_lossy().to_lowercase())
                })
            })
            .as_deref()
            .is_some_and(|name| matches!(name, "vpn-client" | "vpn-client-slint"))
    }

    /// Only our own client binary may drive the collector (same rule the
    /// Tor ownership check already uses): any local user could otherwise
    /// point system DNS at a forwarder they control.
    fn dns_wanted_by(peer_pid: Option<u32>) -> bool {
        is_client_exe(peer_pid)
    }

    /// Start (idempotently) the root-owned DNS forwarder + resolv takeover.
    fn dns_start() -> std::result::Result<Value, String> {
        let corr = DNS_CORR
            .get_or_init(|| Arc::new(Mutex::new(crate::dns_corr::DnsCorrelator::default())))
            .clone();
        if let Ok(state) = DNS_STATE.lock() {
            if let Some((up, note)) = state.as_ref() {
                return Ok(json!({
                    "already": true,
                    "upstream": up.to_string(),
                    "note": note,
                }));
            }
        }
        let port: u16 = std::env::var("ZN_DNS_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(53);
        let listen: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let Some(upstream) = crate::dns_corr::pick_upstream(listen) else {
            return Err(String::from("no upstream resolver found"));
        };
        let sock = match std::net::UdpSocket::bind(listen) {
            Ok(s) => s,
            Err(e) => return Err(format!("bind {listen}: {e}")),
        };
        // Keep the socket so the direct-DNS resolver can take the port
        // cleanly (both want 127.0.0.1:53 — only one may hold it).
        let sock = Arc::new(sock);
        if let Ok(mut slot) = LEGACY_SOCK.lock() {
            *slot = Some(sock.clone());
        }
        // No system-DNS takeover (disabled by design — see dns_corr
        // docs). The forwarder only answers traffic sent to it.
        let stop = DNS_STOP
            .get_or_init(|| Arc::new(std::sync::atomic::AtomicBool::new(false)))
            .clone();
        stop.store(false, std::sync::atomic::Ordering::SeqCst);
        let c2 = corr.clone();
        let s2 = stop.clone();
        std::thread::Builder::new()
            .name("zn-helper-dns".into())
            .spawn(move || {
                let ups = crate::dns_corr::pick_upstreams(
                    format!("127.0.0.1:{}", sock.local_addr().map(|a| a.port()).unwrap_or(53))
                        .parse()
                        .unwrap(),
                );
                let ups = if ups.is_empty() { vec![upstream] } else { ups };
                let _ = crate::dns_corr::run_forwarder_until(
                    sock.clone(),
                    ups,
                    c2,
                    s2,
                );
            })
            .ok();
        let note = format!("observer on 127.0.0.1:{port} (upstream {upstream}; system DNS untouched)");
        if let Ok(mut state) = DNS_STATE.lock() {
            *state = Some((upstream.to_string(), note.clone()));
        }
        tracing::info!("helper: DNS collector started ({note})");
        Ok(json!({ "upstream": upstream.to_string(), "note": note }))
    }

    /// Stop the collector. System DNS is never touched (takeover is
    /// disabled — see dns_corr docs), so there is nothing to restore.
    fn dns_stop() -> std::result::Result<Value, String> {
        // Always remove the takeover first: leaving a redirect behind
        // without a resolver behind it would blackhole DNS.
        dns_remove_takeover();
        if let Some(r) = current_resolver() {
            r.stop();
        }
        let stop = DNS_STOP
            .get_or_init(|| Arc::new(std::sync::atomic::AtomicBool::new(false)))
            .clone();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let had = {
            let mut state = DNS_STATE
                .lock()
                .map_err(|_| String::from("dns lock poisoned"))?;
            state.take().is_some()
        };
        tracing::info!("helper: DNS collector stopped (was live={had})");
        Ok(json!({ "stopped": had }))
    }

    /// Export the correlated names so the unprivileged GUI can attribute
    /// connections (its own process is the only reader).
    ///
    /// `fields` (efficiency plan B2): optional array of section names
    /// (`names`, `scoped`, `observed`, `observed_scoped`, `owners`, `sni`,
    /// `stats`, `tap`). When present, ONLY those sections are built — a
    /// names-only import never pays for the 20 000-row SNI list. Absent ⇒
    /// the full historical export (old callers keep working unchanged).
    fn dns_export(fields: Option<&Value>) -> std::result::Result<Value, String> {
        let want = |key: &str| -> bool {
            match fields.and_then(|f| f.as_array()) {
                Some(arr) => arr.iter().any(|v| v.as_str() == Some(key)),
                None => true,
            }
        };
        let mut out = serde_json::Map::new();
        // Flat map (IP → name): the live resolver's correlator wins; the
        // legacy collector is the fallback.
        if want("names") {
            let names = current_resolver()
                .map(|r| {
                    r.corr
                        .lock()
                        .map(|c| c.best_names(2048))
                        .unwrap_or_default()
                })
                .or_else(|| {
                    DNS_CORR.get().map(|c| {
                        c.lock()
                            .map(|c| c.best_names(2048))
                            .unwrap_or_default()
                    })
                })
                .unwrap_or_default();
            out.insert("count".into(), json!(names.len()));
            out.insert("names".into(), json!(names));
        }
        // Scoped map (app → IP → domain) from our own resolver — the
        // per-app exact-domain matching the scanner uses.
        if want("scoped") {
            let scoped: serde_json::Map<String, serde_json::Value> = current_resolver()
                .and_then(|r| {
                    r.table.lock().ok().map(|t| {
                        let mut acc: std::collections::HashMap<String, std::collections::HashMap<String, String>> =
                            std::collections::HashMap::new();
                        for ((scope, ip), list) in t.entries() {
                            if let Some(d) = list.last() {
                                acc.entry(scope.clone())
                                    .or_default()
                                    .insert(ip.to_string(), d.domain.clone());
                            }
                        }
                        acc
                    })
                })
                .unwrap_or_default()
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        serde_json::Value::Object(
                            v.into_iter()
                                .map(|(ip, d)| (ip, serde_json::Value::String(d)))
                                .collect(),
                        ),
                    )
                })
                .collect();
            out.insert("scoped".into(), Value::Object(scoped));
        }
        if want("stats") {
            let stats = current_resolver().map(|r| r.stats.snapshot());
            out.insert("queries".into(), json!(stats.as_ref().map(|s| s.queries).unwrap_or(0)));
            out.insert("answered".into(), json!(stats.as_ref().map(|s| s.answered).unwrap_or(0)));
            out.insert("failed".into(), json!(stats.as_ref().map(|s| s.failed).unwrap_or(0)));
            out.insert("learned".into(), json!(stats.map(|s| s.learned).unwrap_or(0)));
        }
        // Passively observed DNS answers (any system resolver, not just
        // ours): IP → name, plus the per-app scope.
        if want("observed") {
            let observed: HashMap<String, String> = DNS_OBSERVED
                .get()
                .and_then(|c| {
                    c.lock()
                        .ok()
                        .map(|c| {
                            c.best_names(2048)
                                .into_iter()
                                .map(|(ip, (name, _src))| (ip.to_string(), name))
                                .collect::<HashMap<String, String>>()
                        })
                })
                .unwrap_or_default();
            out.insert("observed".into(), json!(observed));
        }
        if want("observed_scoped") {
            let observed_scoped: serde_json::Map<String, serde_json::Value> = DNS_OBSERVED_SCOPED
                .get()
                .and_then(|t| {
                    t.lock().ok().map(|t| {
                        let mut acc: HashMap<String, HashMap<String, String>> = HashMap::new();
                        for ((scope, ip), list) in t.entries() {
                            if let Some(d) = list.last() {
                                acc.entry(scope.clone())
                                    .or_default()
                                    .insert(ip.to_string(), d.domain.clone());
                            }
                        }
                        acc
                    })
                })
                .unwrap_or_default()
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        serde_json::Value::Object(
                            v.into_iter()
                                .map(|(ip, d)| (ip, serde_json::Value::String(d)))
                                .collect(),
                        ),
                    )
                })
                .collect();
            out.insert("observed_scoped".into(), Value::Object(observed_scoped));
        }
        // Captured ClientHello names (the exact hostname each socket used).
        // Keyed by the socket's 4-tuple so the name belongs to that
        // connection, not to "whoever owns the IP".
        if want("sni") {
            let sni: Vec<Value> = SNI_MAP
                .get()
                .map(|m| {
                    m.export()
                        .into_iter()
                        .map(|(lip, lport, rip, rport, host, proto)| {
                            json!({
                                "lip": lip,
                                "lport": lport,
                                "rip": rip,
                                "rport": rport,
                                "host": host,
                                "proto": proto,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            out.insert("sni_count".into(), json!(sni.len()));
            out.insert("sni".into(), Value::Array(sni));
        }
        if want("owners") {
            // Re-key under the lock — no intermediate full-map clone.
            let owners: HashMap<String, String> = SOCKET_OWNERS
                .get()
                .and_then(|slot| {
                    slot.lock().ok().map(|m| {
                        m.iter()
                            .map(|(port, name)| (port.to_string(), name.clone()))
                            .collect()
                    })
                })
                .unwrap_or_default();
            out.insert("owners".into(), json!(owners));
        }
        if want("tap") {
            out.insert(
                "resolver_tap".into(),
                json!(crate::resolver_tap::TAP_ACTIVE.load(std::sync::atomic::Ordering::SeqCst)),
            );
            out.insert(
                "resolver_events".into(),
                json!(crate::resolver_tap::TAP_EVENTS.load(std::sync::atomic::Ordering::SeqCst)),
            );
        }
        Ok(Value::Object(out))
    }

    // ---------------------------------------------------------------------------
    // ClientHello capture (the exact hostname each socket used)
    // ---------------------------------------------------------------------------

    /// The captured-hostname map (root helper only — it needs the raw
    /// socket). `None` when the capture could not start (no CAP_NET_RAW).
    static SNI_MAP: std::sync::OnceLock<Arc<crate::sni::SniMap>> =
        std::sync::OnceLock::new();
    /// Set when the capture thread is running.
    static SNI_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    /// Passive DNS observation (Portmaster's DNS monitor): names learned
    /// from the machine's DNS traffic, so attribution works even when
    /// ZeroNode is *not* the system resolver.
    static DNS_OBSERVED: std::sync::OnceLock<Arc<std::sync::Mutex<crate::dns_corr::DnsCorrelator>>> =
        std::sync::OnceLock::new();
    static DNS_OBSERVED_SCOPED: std::sync::OnceLock<
        Arc<std::sync::Mutex<crate::flow_inspect::ScopedIpTable>>,
    > = std::sync::OnceLock::new();

    /// Start the passive capture (root only). Idempotent.
    fn sni_start() {
        if SNI_ACTIVE.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let map = Arc::new(crate::sni::SniMap::default());
        // The observer needs a port→process map (same trick our resolver
        // uses to scope a name to the app that asked).
        let attrib = Arc::new(crate::dns_resolver::ClientAttributor::new());
        attrib.refresh();
        attrib.spawn_refresher();
        let observer = crate::sni::DnsObserver::new(
            DNS_OBSERVED.get_or_init(|| {
                Arc::new(std::sync::Mutex::new(
                    crate::dns_corr::DnsCorrelator::default(),
                ))
            })
            .clone(),
            DNS_OBSERVED_SCOPED
                .get_or_init(|| {
                    Arc::new(std::sync::Mutex::new(
                        crate::flow_inspect::ScopedIpTable::default(),
                    ))
                })
                .clone(),
            attrib,
        );
        match crate::sni::spawn_capture(map.clone(), Some(observer)) {
            Ok(()) => {
                let _ = SNI_MAP.set(map);
                SNI_ACTIVE.store(true, std::sync::atomic::Ordering::SeqCst);
                tracing::info!("sni capture: started (ClientHello names + DNS observation)");
            }
            Err(e) => {
                tracing::warn!("sni capture: not available ({e}) — names come from DNS only");
            }
        }
        // OS-level tap — Portmaster's DNSMonitor for systemd-resolved: the
        // resolver's own answer stream (cache hits included). Uses the
        // exact same tables as the packet observer, and works even when
        // AF_PACKET is unavailable.
        if let (Some(corr), Some(scoped)) = (DNS_OBSERVED.get(), DNS_OBSERVED_SCOPED.get()) {
            crate::resolver_tap::start(corr.clone(), scoped.clone());
        }
    }

    /// Collector status for the settings row.
    fn dns_status() -> std::result::Result<Value, String> {        let (active, note) = match DNS_STATE.lock() {
            Ok(state) => match state.as_ref() {
                Some((_, note)) => (true, note.clone()),
                None => (false, String::from("stopped")),
            },
            Err(_) => (false, String::from("lock poisoned")),
        };
        Ok(json!({ "active": active, "note": note }))
    }

    // ---------------------------------------------------------------------------
    // Direct DNS: our own resolver + the system-DNS takeover
    // ---------------------------------------------------------------------------

    /// The live resolver (ours) — owns the query path. Replaceable: a
    /// provider change stops the old resolver and starts a new one.
    static RESOLVER: Mutex<Option<Arc<crate::dns_resolver::Resolver>>> = Mutex::new(None);

    /// Current resolver (cloned handle) — `None` when nothing is running.
    fn current_resolver() -> Option<Arc<crate::dns_resolver::Resolver>> {
        RESOLVER.lock().ok().and_then(|g| g.clone())
    }
    /// Set while the redirect rules are installed.
    static TAKEOVER: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// Last takeover error (surfaced honestly in the UI).
    static TAKEOVER_ERROR: Mutex<Option<String>> = Mutex::new(None);
    /// Watchdog thread started once.
    static DNS_WATCHDOG_STARTED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// Chain that carries the port-53 redirect. Dedicated chain = we can
    /// remove exactly our rules and nothing else.
    const DNS_CHAIN: &str = "ZN_DNS";
    /// Chain that keeps browsers from using their own secure resolver.
    const DNS_BYPASS_CHAIN: &str = "ZN_DNSBYPASS";
    /// Port our resolver listens on (loopback only).
    const DNS_LISTEN_PORT: u16 = 53;

    /// Install the port-53 redirect so the system resolver's traffic comes
    /// to OUR resolver (that is what makes exact-domain attribution work).
    ///
    /// Loop safety: our own upstream sockets carry `SO_MARK`, and the first
    /// rule in the chain returns marked traffic untouched — so the resolver
    /// can never redirect to itself.
    ///
    /// Fail-open: the watchdog removes these rules if the resolver stops
    /// answering, so DNS is never blackholed by a stuck helper.
    fn dns_install_takeover() -> std::result::Result<String, String> {
        let mark = crate::dns_resolver::UPSTREAM_MARK;
        let ipt = |args: &[&str]| -> std::result::Result<String, String> {
            let out = std::process::Command::new("iptables")
                .args(args)
                .output()
                .map_err(|e| format!("iptables: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "iptables {} → {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        };
        // Clean slate (idempotent).
        let _ = ipt(&["-t", "nat", "-D", "OUTPUT", "-p", "udp", "--dport", "53", "-j", DNS_CHAIN]);
        let _ = ipt(&["-t", "nat", "-D", "OUTPUT", "-p", "tcp", "--dport", "53", "-j", DNS_CHAIN]);
        let _ = ipt(&["-t", "nat", "-F", DNS_CHAIN]);
        let _ = ipt(&["-t", "nat", "-X", DNS_CHAIN]);
        // Chain: our marked traffic passes, everything else on :53 is
        // redirected to our loopback resolver.
        ipt(&["-t", "nat", "-N", DNS_CHAIN])?;
        ipt(&[
            "-t", "nat", "-A", DNS_CHAIN, "-m", "mark", "--mark", &format!("0x{mark:x}"), "-j",
            "RETURN",
        ])?;
        ipt(&[
            "-t", "nat", "-A", DNS_CHAIN, "-p", "udp", "--dport", "53", "-j", "REDIRECT",
            "--to-ports", &DNS_LISTEN_PORT.to_string(),
        ])?;
        ipt(&[
            "-t", "nat", "-A", DNS_CHAIN, "-p", "tcp", "--dport", "53", "-j", "REDIRECT",
            "--to-ports", &DNS_LISTEN_PORT.to_string(),
        ])?;
        // Hook into OUTPUT (position 1 so it wins over other NAT rules).
        ipt(&[
            "-t", "nat", "-I", "OUTPUT", "1", "-p", "udp", "--dport", "53", "-j", DNS_CHAIN,
        ])?;
        ipt(&[
            "-t", "nat", "-I", "OUTPUT", "1", "-p", "tcp", "--dport", "53", "-j", DNS_CHAIN,
        ])?;
        TAKEOVER.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut err) = TAKEOVER_ERROR.lock() {
            *err = None;
        }
        ensure_dns_watchdog();
        Ok(format!(
            "port 53 → 127.0.0.1:{DNS_LISTEN_PORT} (chain {DNS_CHAIN})"
        ))
    }

    /// Remove the redirect (restores the system resolver path exactly).
    fn dns_remove_takeover() {
        let ipt = |args: &[&str]| {
            let _ = std::process::Command::new("iptables").args(args).output();
        };
        ipt(&["-t", "nat", "-D", "OUTPUT", "-p", "udp", "--dport", "53", "-j", DNS_CHAIN]);
        ipt(&["-t", "nat", "-D", "OUTPUT", "-p", "tcp", "--dport", "53", "-j", DNS_CHAIN]);
        ipt(&["-t", "nat", "-F", DNS_CHAIN]);
        ipt(&["-t", "nat", "-X", DNS_CHAIN]);
        TAKEOVER.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    // -------------------------------------------------------------------
    // Browser secure DNS (DoH / DoT) prevention
    // -------------------------------------------------------------------


    /// Local port → process name, built by the ROOT sweep (the GUI cannot
    /// read root-owned `/proc/<pid>/fd`, so its own sweep leaves the
    /// system's sockets — sshd, DHCP, … — unnamed). Refreshed on a thread
    /// and exported so the GUI can name every socket.
    static SOCKET_OWNERS: std::sync::OnceLock<Arc<std::sync::Mutex<HashMap<u16, String>>>> =
        std::sync::OnceLock::new();
    static SOCKET_OWNERS_REFRESHED: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);

    /// One root sweep: `/proc/<pid>/fd` inode → exe, then the socket tables
    /// for local port. Same shape as the client's sweep, but privileged.
    fn refresh_socket_owners() {
        use std::io::Read;
        // inode → process name
        let mut inode_owner: HashMap<u64, String> = HashMap::new();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let Some(pid) = entry
                    .file_name()
                    .to_string_lossy()
                    .parse::<u32>()
                    .ok()
                else {
                    continue;
                };
                let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
                    .ok()
                    .and_then(|p| {
                        p.file_name()
                            .map(|n| n.to_string_lossy().to_lowercase())
                    })
                    .unwrap_or_default();
                if exe.is_empty() {
                    continue;
                }
                let mut fds = match std::fs::read_dir(format!("/proc/{pid}/fd")) {
                    Ok(d) => d.flatten(),
                    Err(_) => continue,
                };
                for fd in &mut fds {
                    let Ok(link) = std::fs::read_link(fd.path()) else {
                        continue;
                    };
                    let text = link.to_string_lossy();
                    if let Some(ino) = text
                        .strip_prefix("socket:[")
                        .and_then(|s| s.strip_suffix(']'))
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        inode_owner.insert(ino, exe.clone());
                    }
                }
            }
        }
        // socket tables → local port (inode is the 11th whitespace field)
        let mut owners: HashMap<u16, String> = HashMap::new();
        for path in [
            "/proc/net/tcp",
            "/proc/net/tcp6",
            "/proc/net/udp",
            "/proc/net/udp6",
        ] {
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            let v6 = text.lines().count() > 1 && path.ends_with('6');
            for line in text.lines().skip(1) {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 10 {
                    continue;
                }
                let Some((_ip, port)) = parse_hex_addr(f[1], v6) else {
                    continue;
                };
                let Ok(ino) = f[9].parse::<u64>() else {
                    continue;
                };
                if let Some(name) = inode_owner.get(&ino) {
                    owners.insert(port, name.clone());
                }
            }
        }
        if let Some(slot) = SOCKET_OWNERS.get() {
            if let Ok(mut guard) = slot.lock() {
                *guard = owners;
                SOCKET_OWNERS_REFRESHED.store(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                    std::sync::atomic::Ordering::SeqCst,
                );
            }
        }
    }

    /// Start the periodic owner sweep (root: sees every process).
    fn socket_owners_start() {
        let owners = SOCKET_OWNERS
            .get_or_init(|| Arc::new(std::sync::Mutex::new(HashMap::new())))
            .clone();
        refresh_socket_owners();
        std::thread::Builder::new()
            .name("zn-socket-owners".into())
            .spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(15));
                SOCKET_OWNERS
                    .get()
                    .and_then(|slot| slot.lock().ok().map(|_| ()))
                    .map(|_| refresh_socket_owners());
            })
            .ok();
    }

    /// `0100007F:0035` → (127.0.0.1, 53).
    fn parse_hex_addr(raw: &str, v6: bool) -> Option<(String, u16)> {
        let (ip_hex, port_hex) = raw.split_once(':')?;
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        if v6 {
            Some((String::from("v6"), port))
        } else if ip_hex.len() == 8 {
            let bytes = [
                u8::from_str_radix(&ip_hex[6..8], 16).ok()?,
                u8::from_str_radix(&ip_hex[4..6], 16).ok()?,
                u8::from_str_radix(&ip_hex[2..4], 16).ok()?,
                u8::from_str_radix(&ip_hex[0..2], 16).ok()?,
            ];
            Some((std::net::Ipv4Addr::from(bytes).to_string(), port))
        } else {
            None
        }
    }

    /// Set while the browser-bypass rules are installed.
    static BYPASS_BLOCKED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// Last bypass-rule error (surfaced honestly in the UI).
    static BYPASS_ERROR: Mutex<Option<String>> = Mutex::new(None);
    /// How many rules are installed (for the status line).
    static BYPASS_RULES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    /// Drop the browser's own secure-DNS traffic so the browser falls back
    /// to the system resolver (us) and every browser connection gets its
    /// real hostname. Portmaster's "prevent bypassing" behaviour.
    ///
    /// Two layers, both reversible:
    /// * the resolver answers the secure-DNS canary with NXDOMAIN
    ///   (`use-application-dns.net`) — keeps Chromium/Firefox "automatic"
    ///   mode switched off;
    /// * these rules drop DoT (853) and DoH (443) to the well-known public
    ///   resolver endpoints, for browsers that were configured explicitly.
    ///
    /// Fail-open by design: a rule that cannot be installed is reported,
    /// never left half-applied, and DNS keeps working either way.
    fn dns_install_bypass_block() -> std::result::Result<String, String> {
        let ipt = |args: &[&str]| -> std::result::Result<String, String> {
            let out = std::process::Command::new("iptables")
                .args(args)
                .output()
                .map_err(|e| format!("iptables: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "iptables {} → {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        };
        // Clean slate (idempotent).
        dns_remove_bypass_block();
        let mut rules = crate::secure_dns::block_rules();
        // Resolve the known DoH hostnames and block those addresses too:
        // Firefox's default TRR endpoint is mozilla.cloudflare-dns.com,
        // Chromium's "automatic" mode uses dns.google (or the ISP's), and
        // neither is in the static IP list. Only hosts that exist purely
        // to serve DNS are blocked (see `BLOCKABLE_HOSTS`).
        for (host, label) in crate::secure_dns::BLOCKABLE_HOSTS {
            let addrs: Vec<std::net::IpAddr> =
                match std::net::ToSocketAddrs::to_socket_addrs(&format!("{host}:443")) {
                    Ok(iter) => iter.map(|sa| sa.ip()).collect(),
                    Err(_) => Vec::new(),
                };
            for ip in addrs {
                if !ip.is_ipv4() {
                    continue;
                }
                rules.push(vec![
                    "-p".into(),
                    "tcp".into(),
                    "-d".into(),
                    format!("{ip}/32"),
                    "--dport".into(),
                    "443".into(),
                    "-m".into(),
                    "comment".into(),
                    "--comment".into(),
                    format!("zn-dns-bypass:{label}"),
                    "-j".into(),
                    "REJECT".into(),
                ]);
            }
        }
        ipt(&["-t", "filter", "-N", DNS_BYPASS_CHAIN])?;
        let mut installed = 0u32;
        for rule in &rules {
            let mut args: Vec<&str> = vec!["-t", "filter", "-A", DNS_BYPASS_CHAIN];
            for part in rule {
                args.push(part);
            }
            match ipt(&args) {
                Ok(_) => installed += 1,
                Err(e) => {
                    // Roll back what we added: half a block is worse than none.
                    dns_remove_bypass_block();
                    if let Ok(mut err) = BYPASS_ERROR.lock() {
                        *err = Some(e.clone());
                    }
                    return Err(e);
                }
            }
        }
        ipt(&["-t", "filter", "-I", "OUTPUT", "1", "-j", DNS_BYPASS_CHAIN])?;
        BYPASS_BLOCKED.store(true, std::sync::atomic::Ordering::SeqCst);
        BYPASS_RULES.store(installed, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut err) = BYPASS_ERROR.lock() {
            *err = None;
        }
        Ok(format!(
            "{installed} rule(s) in chain {DNS_BYPASS_CHAIN} (DoT/DoH to public resolvers blocked)"
        ))
    }

    /// Remove the browser-bypass rules (restores the browser's own
    /// resolver path exactly).
    fn dns_remove_bypass_block() {
        let ipt = |args: &[&str]| {
            let _ = std::process::Command::new("iptables").args(args).output();
        };
        ipt(&["-t", "filter", "-D", "OUTPUT", "-j", DNS_BYPASS_CHAIN]);
        ipt(&["-t", "filter", "-F", DNS_BYPASS_CHAIN]);
        ipt(&["-t", "filter", "-X", DNS_BYPASS_CHAIN]);
        BYPASS_BLOCKED.store(false, std::sync::atomic::Ordering::SeqCst);
        BYPASS_RULES.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    /// Health probe for our resolver: ask it for a name and see if it
    /// answers. Uses a marked socket so the probe never loops.
    fn dns_probe_ok() -> bool {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").ok();
        let Some(sock) = sock else {
            return false;
        };
        crate::dns_resolver::set_mark_public(&sock);
        sock.set_read_timeout(Some(std::time::Duration::from_millis(4000)))
            .ok();
        let mut q = vec![0x2A, 0x2B, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for label in ["localhost"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let target: std::net::SocketAddr = format!("127.0.0.1:{DNS_LISTEN_PORT}").parse().unwrap();
        if sock.send_to(&q, target).is_err() {
            return false;
        }
        let mut buf = [0u8; 512];
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => n >= 12 && buf[0] == 0x2A && buf[1] == 0x2B,
            Err(_) => false,
        }
    }

    /// Watchdog: if our resolver stops answering twice in a row, the
    /// redirect is removed so DNS falls back to the system resolver.
    /// This is the fail-open guarantee (the old DNS takeover blackholed the
    /// machine; it must never happen again).
    fn ensure_dns_watchdog() {
        if DNS_WATCHDOG_STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        std::thread::Builder::new()
            .name("zn-dns-watchdog".into())
            .spawn(|| {
                let mut fails = 0;
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    if !TAKEOVER.load(std::sync::atomic::Ordering::SeqCst) {
                        continue;
                    }
                    if dns_probe_ok() {
                        fails = 0;
                        continue;
                    }
                    fails += 1;
                    if fails >= 3 {
                        tracing::error!(
                            "dns: resolver not answering — removing the port-53 redirect (fail-open back to the system resolver)"
                        );
                        dns_remove_takeover();
                        if let Ok(mut err) = TAKEOVER_ERROR.lock() {
                            *err = Some(String::from(
                                "resolver stopped answering — system DNS restored automatically",
                            ));
                        }
                        fails = 0;
                    }
                }
            })
            .ok();
    }

    /// Configure the DNS path: provider, transport, and whether we take
    /// over the system resolver.
    fn dns_configure(params: &Value) -> std::result::Result<Value, String> {
        let provider = crate::dns_settings::DnsProvider::from_pref(
            params.get("provider").and_then(Value::as_str).unwrap_or("cloudflare"),
        );
        let encrypted = params
            .get("encrypted")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let custom: Vec<String> = params
            .get("custom")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let takeover = params
            .get("takeover")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let plan = crate::dns_settings::DnsPlan {
            provider,
            encrypted,
            custom,
            block_secure_dns: params
                .get("block_secure_dns")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        let upstreams = plan.upstreams();
        if upstreams.is_empty() {
            return Err(String::from(
                "no usable DNS upstream for this configuration",
            ));
        }
        // Free port 53: the legacy observer may still hold it.
        if let Some(r) = current_resolver() {
            r.stop();
        }
        if let Some(stop) = DNS_STOP.get() {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if let Ok(mut slot) = LEGACY_SOCK.lock() {
            *slot = None;
        }
        // Wait (briefly) for the old listener to release the port.
        for _ in 0..20 {
            if std::net::UdpSocket::bind(format!("127.0.0.1:{DNS_LISTEN_PORT}")).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let resolver = Arc::new(crate::dns_resolver::Resolver::new(plan.clone()));
        if let Ok(mut slot) = RESOLVER.lock() {
            *slot = Some(resolver.clone());
        }
        let listen: std::net::SocketAddr =
            format!("127.0.0.1:{DNS_LISTEN_PORT}").parse().unwrap();
        let r2 = resolver.clone();
        std::thread::Builder::new()
            .name("zn-dns-resolver".into())
            .spawn(move || {
                if let Err(e) = r2.run_blocking(listen) {
                    tracing::error!("dns: resolver stopped: {e}");
                }
            })
            .map_err(|e| format!("spawn resolver: {e}"))?;
        // Give the listener a moment to bind before we point traffic at it.
        std::thread::sleep(std::time::Duration::from_millis(250));
        let takeover_note = if takeover {
            match dns_install_takeover() {
                Ok(note) => note,
                Err(e) => {
                    if let Ok(mut err) = TAKEOVER_ERROR.lock() {
                        *err = Some(e.clone());
                    }
                    format!("takeover failed: {e}")
                }
            }
        } else {
            dns_remove_takeover();
            String::from("system resolver untouched")
        };
        // Browser secure DNS: keep Chromium/Firefox from resolving names
        // behind our back, so their lookups reach the resolver we observe.
        let bypass_note = if plan.block_secure_dns {
            match dns_install_bypass_block() {
                Ok(note) => note,
                Err(e) => {
                    if let Ok(mut err) = BYPASS_ERROR.lock() {
                        *err = Some(e.clone());
                    }
                    format!("bypass block failed: {e}")
                }
            }
        } else {
            dns_remove_bypass_block();
            String::from("browser secure DNS allowed")
        };
        let note = format!("{} · {takeover_note} · {bypass_note}", plan.summary());
        if let Ok(mut state) = DNS_STATE.lock() {
            *state = Some((upstreams[0].label.clone(), note.clone()));
        }
        tracing::info!("dns configured: {note}");
        Ok(json!({
            "provider": plan.provider.as_str(),
            "encrypted": plan.encrypted,
            "takeover": TAKEOVER.load(std::sync::atomic::Ordering::SeqCst),
            "block_secure_dns": plan.block_secure_dns,
            "bypass_blocked": BYPASS_BLOCKED.load(std::sync::atomic::Ordering::SeqCst),
            "note": note,
            "upstreams": plan.upstreams().iter().map(|u| u.label.clone()).collect::<Vec<_>>(),
        }))
    }

    /// Full DNS status (provider, takeover, counters, health).
    fn dns_status_full() -> std::result::Result<Value, String> {
        let (active, note) = match DNS_STATE.lock() {
            Ok(state) => match state.as_ref() {
                Some((_, note)) => (true, note.clone()),
                None => (false, String::from("stopped")),
            },
            Err(_) => (false, String::from("lock poisoned")),
        };
        let stats = current_resolver().map(|r| r.stats.snapshot());
        let names = current_resolver()
            .map(|r| r.corr.lock().map(|c| c.entry_count()).unwrap_or(0))
            .unwrap_or(0);
        let scoped = current_resolver()
            .map(|r| r.table.lock().map(|t| t.entry_count()).unwrap_or(0))
            .unwrap_or(0);
        let err = TAKEOVER_ERROR
            .lock()
            .ok()
            .and_then(|e| e.clone())
            .unwrap_or_default();
        let bypass_err = BYPASS_ERROR
            .lock()
            .ok()
            .and_then(|e| e.clone())
            .unwrap_or_default();
        Ok(json!({
            "ok": true,
            "active": active,
            "note": note,
            "takeover": TAKEOVER.load(std::sync::atomic::Ordering::SeqCst),
            "takeover_error": err,
            "bypass_blocked": BYPASS_BLOCKED.load(std::sync::atomic::Ordering::SeqCst),
            "sni_active": SNI_ACTIVE.load(std::sync::atomic::Ordering::SeqCst),
            "sni_count": SNI_MAP.get().map(|m| m.len()).unwrap_or(0),
            "bypass_rules": BYPASS_RULES.load(std::sync::atomic::Ordering::SeqCst),
            "bypass_error": bypass_err,
            "names": names,
            "scoped": scoped,
            "queries": stats.map(|s| s.queries).unwrap_or(0),
            "answered": stats.map(|s| s.answered).unwrap_or(0),
            "servfail": stats.map(|s| s.servfail).unwrap_or(0),
            "failed": stats.map(|s| s.failed).unwrap_or(0),
            "learned": stats.map(|s| s.learned).unwrap_or(0),
            "unattributed": stats.map(|s| s.unattributed).unwrap_or(0),
            // OS-level resolver tap (Portmaster-style): live if systemd-
            // resolved's monitor socket was subscribable by root.
            "resolver_tap": crate::resolver_tap::TAP_ACTIVE.load(std::sync::atomic::Ordering::SeqCst),
            "resolver_events": crate::resolver_tap::TAP_EVENTS.load(std::sync::atomic::Ordering::SeqCst),
            // Browser engine policy lock state (managed policy files).
            "browser_policy": browser_policy_status().0,
            "browser_policy_note": browser_policy_status().1,
        }))
    }

    // -----------------------------------------------------------------------
    // Browser engine policy lock — managed policy files (root), so Firefox
    // and Chromium-family browsers resolve through the system resolver
    // instead of their own DoH. Portmaster parity is canary + block; this is
    // the belt-and-braces version that works even in passive mode. Never
    // touches files that are not ours.
    // -----------------------------------------------------------------------

    /// Firefox's one global policies file carries a marker key of ours,
    /// so we recognise (and can safely remove) exactly our own file.
    const FIREFOX_POLICY: &str = r#"{
  "policies": {
    "DNSOverHTTPS": { "Enabled": false, "Locked": true },
    "ZeroNodeDnsLock": true
  }
}
"#;
    /// Managed policy for Chromium-family (Chrome / Chromium / Brave).
    const CHROMIUM_POLICY: &str = r#"{ "DnsOverHttpsMode": "off" }
"#;
    const FIREFOX_POLICY_PATH: &str = "/etc/firefox/policies/policies.json";

    fn policy_targets() -> Vec<(&'static str, &'static str, &'static str, &'static [&'static str])> {
        vec![
            (
                "Firefox",
                FIREFOX_POLICY_PATH,
                FIREFOX_POLICY,
                &["/usr/bin/firefox", "/usr/lib/firefox/firefox", "/snap/bin/firefox"],
            ),
            (
                "Chromium",
                "/etc/chromium/policies/managed/zeronode.json",
                CHROMIUM_POLICY,
                &["/usr/bin/chromium", "/usr/bin/chromium-browser"],
            ),
            (
                "Chrome",
                "/etc/opt/chrome/policies/managed/zeronode.json",
                CHROMIUM_POLICY,
                &["/usr/bin/google-chrome", "/opt/google/chrome/chrome"],
            ),
            (
                "Brave",
                "/etc/brave/policies/managed/zeronode.json",
                CHROMIUM_POLICY,
                &["/usr/bin/brave-browser", "/opt/brave.com/brave/brave"],
            ),
        ]
    }

    fn engine_present(paths: &[&str]) -> bool {
        paths.iter().any(|p| std::path::Path::new(p).exists())
    }

    /// True when the Firefox policies file is ours (marker key).
    fn firefox_is_ours(content: &str) -> bool {
        serde_json::from_str::<serde_json::Value>(content)
            .ok()
            .and_then(|v| {
                v.get("policies")?
                    .get("ZeroNodeDnsLock")?
                    .as_bool()
            })
            .unwrap_or(false)
    }

    /// (locked, note) — current state, per present engine.
    fn browser_policy_status() -> (bool, String) {
        let mut locked: Vec<String> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        let mut problems: Vec<String> = Vec::new();
        for (engine, path, _, presence) in policy_targets() {
            if !engine_present(presence) {
                skipped.push(engine.to_string());
                continue;
            }
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    let ours = if engine == "Firefox" {
                        firefox_is_ours(&text)
                    } else {
                        true
                    };
                    if ours {
                        locked.push(engine.to_string());
                    } else {
                        problems.push(format!(
                            "{engine}: a policies.json exists that is not ours — untouched"
                        ));
                    }
                }
                Err(_) => problems.push(format!("{engine}: policy not installed")),
            }
        }
        policy_note(&locked, &skipped, &problems, "locked")
    }

    fn policy_note(
        locked: &[String],
        skipped: &[String],
        problems: &[String],
        verb: &str,
    ) -> (bool, String) {
        let mut parts: Vec<String> = Vec::new();
        if !locked.is_empty() {
            parts.push(format!("{verb}: {}", locked.join(", ")));
        }
        if !skipped.is_empty() {
            parts.push(format!("not installed: {}", skipped.join(", ")));
        }
        if !problems.is_empty() {
            parts.push(problems.join(" · "));
        }
        let ok = !locked.is_empty() && problems.is_empty();
        (ok, parts.join(" · "))
    }

    /// Install (or remove) the managed policy files. Idempotent; deletes
    /// only files it wrote. Firefox's shared policies file is never
    /// overwritten unless it carries our marker.
    fn browser_policy_set(install: bool) -> Value {
        let mut done: Vec<String> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        let mut problems: Vec<String> = Vec::new();
        for (engine, path, content, presence) in policy_targets() {
            if !engine_present(presence) {
                skipped.push(engine.to_string());
                continue;
            }
            let p = std::path::Path::new(path);
            if install {
                if engine == "Firefox" && p.exists() {
                    match std::fs::read_to_string(p) {
                        Ok(text) if firefox_is_ours(&text) => {
                            match std::fs::write(p, FIREFOX_POLICY) {
                                Ok(_) => done.push(engine.to_string()),
                                Err(e) => problems.push(format!("Firefox: write {path}: {e}")),
                            }
                        }
                        _ => problems.push(format!(
                            "Firefox: {path} exists and is not ours — not overwritten"
                        )),
                    }
                    continue;
                }
                if let Some(dir) = p.parent() {
                    if let Err(e) = std::fs::create_dir_all(dir) {
                        problems.push(format!("{engine}: create {}: {e}", dir.display()));
                        continue;
                    }
                }
                match std::fs::write(p, content) {
                    Ok(_) => done.push(engine.to_string()),
                    Err(e) => problems.push(format!("{engine}: write {path}: {e}")),
                }
            } else if engine == "Firefox" {
                match std::fs::read_to_string(p) {
                    Ok(text) if firefox_is_ours(&text) => match std::fs::remove_file(p) {
                        Ok(_) => done.push(format!("Firefox removed")),
                        Err(e) => problems.push(format!("Firefox: remove: {e}")),
                    },
                    _ => skipped.push(format!("Firefox (nothing of ours installed)")),
                }
            } else if p.exists() {
                match std::fs::remove_file(p) {
                    Ok(_) => done.push(format!("{engine} removed")),
                    Err(e) => problems.push(format!("{engine}: remove: {e}")),
                }
            } else {
                skipped.push(format!("{engine} (nothing installed)"));
            }
        }
        let (ok, note) = policy_note(&done, &skipped, &problems, if install { "locked" } else { "removed" });
        json!({ "ok": ok, "note": note, "engines": done })
    }

    fn get_peer_pid(stream: &UnixStream) -> Option<u32> {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if ret == 0 {
            Some(cred.pid as u32)
        } else {
            None
        }
    }

    /// Adopt tunnel ownership ONLY from our own GUI/CLI binary.
    /// Short-lived foreign clients (scripts, probes) must not become the
    /// owner: they exit immediately and the watchdog would otherwise
    /// "conclude the GUI died" and tear the fresh tunnel down 2s after
    /// installing it.
    fn adopt_gui_owner(peer_pid: Option<u32>, port: u16, what: &str, outbound_ip: Option<&str>) {
        if let Some(pid) = peer_pid {
            let peer_is_gui = is_client_exe(Some(pid));
            if peer_is_gui {
                TOR_OWNER_PID.store(pid, std::sync::atomic::Ordering::SeqCst);
            }
            tracing::info!("helper {what} from pid {pid} port {port} outbound {outbound_ip:?} (owner={peer_is_gui})");
        }
    }

    fn ensure_tor_watchdog() {
        if TOR_WATCHDOG_STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        std::thread::Builder::new()
            .name("zn-tor-watchdog".into())
            .spawn(|| loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let pid = TOR_OWNER_PID.load(std::sync::atomic::Ordering::SeqCst);
                if pid != 0 {
                    // process_exists via kill 0 or /proc
                    let still_alive = std::path::Path::new(&format!("/proc/{pid}")).exists();
                    if !still_alive {
                        tracing::warn!("helper watchdog: owner pid {pid} died (SIGKILL/force-quit), auto-cleaning Tor VPN");
                        let _ = vpn_platform_linux::stop_tor_system_tunnel();
                        let _ = vpn_platform_linux::clear_trans_tor();
                        let _ = vpn_platform_linux::netns_clear();
                        let _ = vpn_platform_linux::clear_split_tunnel();
                        vpn_platform_linux::proxy_disable_all();
                        let _ = vpn_platform_linux::kill_process_by_name("tor");
                        TOR_OWNER_PID.store(0, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            })
            .ok();
    }

    pub fn run_daemon() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        use std::path::Path;

        let sock_path = Path::new(HELPER_SOCK);
        if sock_path.exists() {
            let _ = std::fs::remove_file(sock_path);
        }
        if let Some(parent) = sock_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        let listener = UnixListener::bind(sock_path)
            .map_err(|e| anyhow::anyhow!("cannot bind {HELPER_SOCK}: {e}"))?;
        // 0666 — any local user may ask for VPN operations (same trust level as
        // NetworkManager's default `allow_active=yes`). No shells are executed;
        // each command maps to a fixed function.
        let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o666));

        tracing::info!("ZeroNode helper daemon listening on {HELPER_SOCK}");
        eprintln!("ZeroNode helper daemon listening on {HELPER_SOCK}");

        ensure_tor_watchdog();

        // Passive ClientHello capture: the exact hostname each socket used
        // (Portmaster's SNI depth). Needs root — the helper IS root.
        sni_start();
        // Port→process owners, so the GUI can name root-owned sockets too.
        socket_owners_start();

        // Clean socket on SIGTERM/SIGINT (systemd stop / Ctrl-C).
        unsafe {
            libc::signal(libc::SIGTERM, handle_signal as usize);
            libc::signal(libc::SIGINT, handle_signal as usize);
        }

        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    std::thread::Builder::new()
                        .name("zn-helper-conn".into())
                        .spawn(move || {
                            let _ = handle_connection(stream);
                        })
                        .ok();
                }
                Err(error) => tracing::warn!("helper accept failed: {error}"),
            }
        }
        Ok(())
    }

    extern "C" fn handle_signal(_sig: libc::c_int) {
        tracing::warn!("helper SIGTERM/SIGINT: emergency cleanup");
        if let Some(stop) = DNS_STOP.get() {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if let Ok(mut state) = DNS_STATE.lock() {
            let _ = state.take();
        }
        let _ = vpn_platform_linux::clear_split_tunnel();
        let _ = vpn_platform_linux::stop_tor_system_tunnel();
        let _ = vpn_platform_linux::stop_wireguard_global();
        let _ = vpn_platform_linux::stop_openvpn();
        let _ = vpn_platform_linux::stop_pptp();
        let _ = vpn_platform_linux::stop_outline();
        vpn_platform_linux::proxy_disable_all();
        let _ = std::fs::remove_file(HELPER_SOCK);
        std::process::exit(0);
    }

    fn handle_connection(stream: UnixStream) -> anyhow::Result<()> {
        let peer_pid = get_peer_pid(&stream);
        let mut writer = stream.try_clone()?;
        let reader = BufReader::new(stream);
        // Threaded reply pipe: the DNS export command can block on the
        // collector lock, and a synchronous dispatch would stall every
        // other client of this socket meanwhile.
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::Builder::new()
            .name("zn-helper-reply".into())
            .spawn(move || {
                for out in rx {
                    if writer.write_all(out.as_bytes()).is_err() {
                        break;
                    }
                }
            })
            .ok();
        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            if line.trim().is_empty() {
                continue;
            }
            let reply = dispatch_with_peer(&line, peer_pid);
            let mut out = reply.to_string();
            out.push('\n');
            if tx.send(out).is_err() {
                break;
            }
        }
        Ok(())
    }

    fn dispatch(line: &str) -> Value {
        dispatch_with_peer(line, None)
    }

    fn dispatch_with_peer(line: &str, peer_pid: Option<u32>) -> Value {
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => return json!({ "ok": false, "error": format!("bad request: {e}") }),
        };
        let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        let result: std::result::Result<Value, String> = match cmd {
            "ping" => Ok(json!({ "pong": true, "uid": unsafe { libc::geteuid() } })),

            "tor_start" => {
                let port = params.get("socks_port").and_then(Value::as_u64).unwrap_or(9050) as u16;
                // Tor's LAN source IP (its torrc OutboundBindAddress, detected
                // by the GUI pre-TUN). The helper installs an `ip rule from`
                // policy route so ALL of Tor's egress bypasses the TUN —
                // guard-IP chasing alone collapses ~1min after connect.
                let outbound_ip = params
                    .get("outbound_ip")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                if let Some(pid) = peer_pid {
                    // Adopt ownership ONLY from our own GUI/CLI binary (see
                    // adopt_gui_owner): foreign short-lived clients must not
                    // become the owner.
                    adopt_gui_owner(Some(pid), port, "tor_start", outbound_ip.as_deref());
                }
                vpn_platform_linux::start_tor_system_tunnel(port, outbound_ip)
                    .map(|_| json!({ "started": true }))
                    .map_err(|e| format!("{e:#}"))
            }
            "tor_stop" => {
                TOR_OWNER_PID.store(0, std::sync::atomic::Ordering::SeqCst);
                vpn_platform_linux::stop_tor_system_tunnel()
                    .map(|_| {
                        vpn_platform_linux::proxy_disable_all();
                        json!({ "stopped": true })
                    })
                    .map_err(|e| format!("{e:#}"))
            }

            "wg_start" => {
                let path = params.get("config_path").and_then(Value::as_str).unwrap_or("");
                if path.is_empty() {
                    Err("config_path required".into())
                } else {
                    match std::fs::read_to_string(path) {
                        Ok(text) => match vpn_platform_linux::parse_wireguard_config(&text) {
                            Ok(cfg) => vpn_platform_linux::start_wireguard_global(cfg)
                                .map(|_| json!({ "started": true }))
                                .map_err(|e| format!("{e:#}")),
                            Err(e) => Err(format!("parse: {e:#}")),
                        },
                        Err(e) => Err(format!("read {path}: {e}")),
                    }
                }
            }
            "wg_stop" => vpn_platform_linux::stop_wireguard_global()
                .map(|_| json!({ "stopped": true }))
                .map_err(|e| format!("{e:#}")),

            "ovpn_start" => {
                let profile = params.get("profile_path").and_then(Value::as_str).unwrap_or("");
                if profile.is_empty() {
                    Err("profile_path required".into())
                } else {
                    vpn_platform_linux::start_openvpn(profile, None)
                        .map(|_| json!({ "started": true }))
                        .map_err(|e| format!("{e:#}"))
                }
            }
            "ovpn_stop" => vpn_platform_linux::stop_openvpn()
                .map(|_| json!({ "stopped": true }))
                .map_err(|e| format!("{e:#}")),

            "pptp_start" => {
                let server = params.get("server").and_then(Value::as_str).unwrap_or("");
                let user = params.get("username").and_then(Value::as_str).unwrap_or("");
                let pass = params.get("password").and_then(Value::as_str).unwrap_or("");
                if server.is_empty() || user.is_empty() {
                    Err("server/username required".into())
                } else {
                    vpn_platform_linux::start_pptp(server, user, pass)
                        .map(|_| json!({ "started": true }))
                        .map_err(|e| format!("{e:#}"))
                }
            }
            "pptp_stop" => vpn_platform_linux::stop_pptp()
                .map(|_| json!({ "stopped": true }))
                .map_err(|e| format!("{e:#}")),

            "ss_start" => {
                let method = params.get("method").and_then(Value::as_str).unwrap_or("");
                let password = params.get("password").and_then(Value::as_str).unwrap_or("");
                let host = params.get("host").and_then(Value::as_str).unwrap_or("");
                let port = params.get("port").and_then(Value::as_u64).unwrap_or(443) as u16;
                let syswide = params.get("system_wide").and_then(Value::as_bool).unwrap_or(true);
                if host.is_empty() {
                    Err("host required".into())
                } else {
                    vpn_platform_linux::start_outline(method, password, host, port, syswide)
                        .map(|p| json!({ "port": p }))
                        .map_err(|e| format!("{e:#}"))
                }
            }
            "ss_stop" => vpn_platform_linux::stop_outline()
                .map(|_| json!({ "stopped": true }))
                .map_err(|e| format!("{e:#}")),

            // Plain proxy system tunnel (TUN → remote proxy, all 4 kinds).
            // Password is session-only: used for this TUN bring-up, never
            // logged, never persisted.
            "proxy_start" => {
                let host = params.get("host").and_then(Value::as_str).unwrap_or("");
                let port = params.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
                let kind = params.get("kind").and_then(Value::as_str).unwrap_or("socks5");
                let username = params
                    .get("username")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let password = params
                    .get("password")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                if host.is_empty() || port == 0 {
                    Err("host/port required".into())
                } else {
                    let proxy_type = match kind {
                        "socks4" => vpn_platform_linux::ProxyTunnelType::Socks4,
                        "http" => vpn_platform_linux::ProxyTunnelType::Http,
                        "https" => vpn_platform_linux::ProxyTunnelType::Http,
                        _ => vpn_platform_linux::ProxyTunnelType::Socks5,
                    };
                    // HTTPS proxy over TUN: tun2proxy speaks plain HTTP
                    // CONNECT to the upstream; TLS to the proxy itself is
                    // not supported by the TUN engine, so an `https://`
                    // proxy is driven as HTTP CONNECT (documented in-app).
                    vpn_platform_linux::start_proxy_system_tunnel(
                        host, port, proxy_type, username, password, &[],
                    )
                    .map(|_| json!({ "started": true }))
                    .map_err(|e| format!("{e:#}"))
                }
            }
            "proxy_stop" => vpn_platform_linux::stop_socks_system_tunnel()
                .map(|_| {
                    vpn_platform_linux::proxy_disable_all();
                    json!({ "stopped": true })
                })
                .map_err(|e| format!("{e:#}")),

            "split_apply" => {
                let mode = params.get("mode").and_then(Value::as_str).unwrap_or("only");
                let apps: Vec<String> = params
                    .get("apps")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter().filter_map(Value::as_str).map(str::to_owned).collect()
                    })
                    .unwrap_or_default();
                vpn_platform_linux::apply_split_tunnel(mode, apps)
                    .map(|msg| json!({ "applied": true, "message": msg }))
                    .map_err(|e| e.to_string())
            }
            "split_clear" => vpn_platform_linux::clear_split_tunnel()
                .map(|msg| json!({ "cleared": true, "message": msg }))
                .map_err(|e| e.to_string()),

            // Read-only connection diagnostics: routes, rules, cgroup
            // members, resolver state. The GUI logs the reply verbatim
            // after every split apply so "other apps offline" is answered
            // by data, never reconstructed from memory.
            "split_diag" => Ok(json!({ "diag": vpn_platform_linux::split_diag() })),

            // Transparent Tor for selected apps (no TUN): cgroup +
            // dedicated chains (filter ZN_G guard + nat ZN_T steering) to
            // Tor's TransPort/DNSPort. Touches nothing system-wide, so
            // non-selected apps stay fully direct.
            "tor_trans_apply" => {
                let trans_port = params.get("trans_port").and_then(Value::as_u64).unwrap_or(0) as u16;
                let dns_port = params.get("dns_port").and_then(Value::as_u64).unwrap_or(0) as u16;
                let apps: Vec<String> = params
                    .get("apps")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter().filter_map(Value::as_str).map(str::to_owned).collect()
                    })
                    .unwrap_or_default();
                adopt_gui_owner(peer_pid, trans_port, "tor_trans_apply", None);
                vpn_platform_linux::apply_trans_tor(trans_port, dns_port, apps)
                    .map(|msg| json!({ "applied": true, "message": msg }))
                    .map_err(|e| e.to_string())
            }
            "tor_trans_clear" => {
                TOR_OWNER_PID.store(0, std::sync::atomic::Ordering::SeqCst);
                vpn_platform_linux::clear_trans_tor()
                    .map(|msg| json!({ "cleared": true, "message": msg }))
                    .map_err(|e| e.to_string())
            }
            "tor_trans_diag" => Ok(json!({ "diag": vpn_platform_linux::trans_diag() })),

            // Hard isolation via network namespace (no TUN, no host route/DNS
            // changes): `zn-iso` holds only lo+veth, redirect on the HOST
            // side (PREROUTING on veth-zn) steers TCP to Tor TransPort and
            // UDP/53 to DNSPort on the host veth address. Host networking
            // is untouched by construction.
            "netns_create" => {
                let trans_port = params.get("trans_port").and_then(Value::as_u64).unwrap_or(0) as u16;
                let dns_port = params.get("dns_port").and_then(Value::as_u64).unwrap_or(0) as u16;
                let socks_port = params.get("socks_port").and_then(Value::as_u64).unwrap_or(0) as u16;
                adopt_gui_owner(peer_pid, socks_port, "netns_create", None);
                vpn_platform_linux::netns_create(trans_port, dns_port, socks_port)
                    .map(|msg| json!({ "created": true, "message": msg, "host_addr": vpn_platform_linux::NETNS_HOST_ADDR }))
                    .map_err(|e| e.to_string())
            }
            "netns_clear" => {
                TOR_OWNER_PID.store(0, std::sync::atomic::Ordering::SeqCst);
                vpn_platform_linux::netns_clear()
                    .map(|msg| json!({ "cleared": true, "message": msg }))
                    .map_err(|e| e.to_string())
            }
            "netns_diag" => Ok(json!({ "diag": vpn_platform_linux::netns_diag() })),
            "netns_launch" => {
                let uid = params.get("uid").and_then(Value::as_u64).unwrap_or(0) as u32;
                let gid = params.get("gid").and_then(Value::as_u64).unwrap_or(0) as u32;
                let user = params.get("user").and_then(Value::as_str).unwrap_or("").to_string();
                let home = params.get("home").and_then(Value::as_str).unwrap_or("").to_string();
                let app = params.get("app").and_then(Value::as_str).unwrap_or("brave").to_string();
                let profile = params.get("profile").and_then(Value::as_str).unwrap_or("").to_string();
                let extra: Vec<String> = params
                    .get("extra_args")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                    .unwrap_or_default();
                let envs: Vec<String> = params
                    .get("env")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                    .unwrap_or_default();
                vpn_platform_linux::netns_launch(uid, gid, &user, &home, &app, &profile, extra, envs)
                    .map(|msg| json!({ "launched": true, "message": msg }))
                    .map_err(|e| e.to_string())
            }

            // Connection-transparency DNS collector: the helper (root)
            // owns it so the GUI never needs elevation. The correlator
            // lives here; the GUI pulls names through `dns_export` on the
            // same socket.
            "dns_start" => {
                let wanted = dns_wanted_by(peer_pid);
                if !wanted {
                    return json!({
                        "ok": false,
                        "error": "only the ZeroNode client may control the DNS collector",
                    });
                }
                dns_start()
            }
            "dns_stop" => {
                if !dns_wanted_by(peer_pid) {
                    return json!({
                        "ok": false,
                        "error": "only the ZeroNode client may control the DNS collector",
                    });
                }
                dns_stop()
            }
            "dns_export" => dns_export(params.get("fields")),
            "dns_status" => dns_status_full(),
            "browser_policy_set" => {
                let wanted = dns_wanted_by(peer_pid);
                if !wanted {
                    Ok(json!({
                        "ok": false,
                        "error": "only the ZeroNode client may manage browser policies",
                    }))
                } else {
                    let install = params
                        .get("install")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    Ok(browser_policy_set(install))
                }
            }
            // Direct DNS: our own resolver + optional system-DNS takeover.
            "dns_configure" => {
                let wanted = dns_wanted_by(peer_pid);
                if !wanted {
                    return json!({
                        "ok": false,
                        "error": "only the ZeroNode client may configure DNS",
                    });
                }
                dns_configure(&params)
            }
            "dns_takeover_off" => {
                let wanted = dns_wanted_by(peer_pid);
                if !wanted {
                    return json!({
                        "ok": false,
                        "error": "only the ZeroNode client may change DNS",
                    });
                }
                dns_remove_takeover();
                Ok(json!({ "takeover": false }))
            }

            "status" => {
                let (split_active, split_mode, split_apps) =
                    vpn_platform_linux::split_status();
                let (trans_active, trans_apps, trans_port, trans_dns) =
                    vpn_platform_linux::trans_status();
                let (netns_active, netns_trans, netns_dns, netns_socks) =
                    vpn_platform_linux::netns_status();
                // DNS collector state rides along so the GUI never needs a
                // second round-trip to render the settings row.
                let (dns_active, dns_note) = match DNS_STATE.lock() {
                    Ok(state) => match state.as_ref() {
                        Some((_, note)) => (true, note.clone()),
                        None => (false, String::from("stopped")),
                    },
                    Err(_) => (false, String::from("lock poisoned")),
                };
                Ok(json!({
                    "tor_tunnel": vpn_platform_linux::is_tor_tunnel_running(),
                    "wireguard": vpn_platform_linux::is_wireguard_running(),
                    "openvpn": vpn_platform_linux::is_openvpn_running(),
                    "pptp": vpn_platform_linux::is_pptp_running(),
                    "outline": vpn_platform_linux::is_outline_running(),
                    "split_active": split_active,
                    "split_mode": split_mode,
                    "split_apps": split_apps,
                    "trans_active": trans_active,
                    "trans_apps": trans_apps,
                    "trans_port": trans_port,
                    "trans_dns": trans_dns,
                    "netns_active": netns_active,
                    "netns_trans": netns_trans,
                    "netns_dns": netns_dns,
                    "netns_socks": netns_socks,
                    "dns_active": dns_active,
                    "dns_note": dns_note,
                }))
            }

            other => Err(format!("unknown command '{other}'")),
        };

        match result {
            Ok(mut v) => {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("ok".into(), Value::Bool(true));
                }
                v
            }
            Err(error) => json!({ "ok": false, "error": error }),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn dispatch_rejects_unknown_and_bad_json() {
            assert_eq!(dispatch("not json")["ok"], Value::Bool(false));
            assert_eq!(dispatch(r#"{"cmd":"nope"}"#)["ok"], Value::Bool(false));
            assert_eq!(dispatch(r#"{"cmd":"ping"}"#)["ok"], Value::Bool(true));
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::{available, run_daemon, send, send_with_timeout, HELPER_SOCK};

/// Non-Linux: helper is unavailable; callers fall back to platform-native paths.
#[cfg(not(target_os = "linux"))]
pub mod fallback_stub {
    use serde_json::{json, Value};

    pub const HELPER_SOCK: &str = "/run/zeronode-vpn.sock";

    pub fn send(_method: &str, _params: Value) -> Option<Value> {
        None
    }

    pub fn send_with_timeout(_method: &str, _params: Value, _read_timeout: std::time::Duration) -> Option<Value> {
        None
    }

    pub fn available() -> bool {
        false
    }
}

#[cfg(not(target_os = "linux"))]
pub use fallback_stub::{available, send, send_with_timeout, HELPER_SOCK};
