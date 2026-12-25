use anyhow::{Context, Result};
use std::{
    collections::{BTreeMap, HashMap},
    env,
    path::PathBuf,
    sync::{
        mpsc::{Receiver, Sender},
        Arc, Mutex, OnceLock,
    },
    thread,
    time::Duration,
};
use tokio::{runtime::Builder, sync::mpsc as tokio_mpsc, time};
#[cfg(target_os = "linux")]
use vpn_platform_linux;
#[cfg(target_os = "windows")]
use vpn_platform_windows;
#[cfg(target_os = "macos")]
use vpn_platform_macos;
#[cfg(target_os = "windows")]
use vpn_platform_windows as platform;
#[cfg(target_os = "linux")]
use vpn_platform_linux as platform;
#[cfg(target_os = "macos")]
use vpn_platform_macos as platform;
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
use vpn_platform_linux as platform;
use vpn_suite_core::{
    app_paths::{server_paths, AppPaths},
    config::{
        load_or_create_client_state, load_or_create_server_config,
        save_client_config, save_client_state, save_server_config, ClientConfig,
        ServerBootstrapOptions,
    },
    control_plane::{
        attempt_auth, discover_servers, query_server_status, send_disconnect_notice,
    },
    geoip::GeoIpStack,
    model::{
        ActiveConnection, ClientSnapshot, ClientState, ConnectionPhase, ControlSessionLease,
        CooldownEntry, ServerSummary, VpnProtocol,
    },
    net_info::HostNetInfo,
    protocol::StatusResponse,
    unix_now,
};

pub type UiCallback = Arc<dyn Fn() + Send + Sync>;

/// Auto-connect flags used after elevated UAC relaunch.
#[derive(Clone, Debug, Default)]
pub struct DesktopAutoConnect {
    pub tor: bool,
    pub ovpn: Option<i64>,
    pub wg: Option<i64>,
    pub outline: Option<i64>,
    pub proxy: Option<i64>,
}

/// Handle of the backend tokio runtime (built once in start_backend).
/// Tor-connect workers spawn their async half here instead of building a
/// throwaway single-thread runtime per click (each build allocated its own
/// I/O driver + timer wheel and leaked them until the worker exited).
pub static BACKEND_RT: std::sync::OnceLock<tokio::runtime::Handle> = std::sync::OnceLock::new();

/// Accurate IPDB download progress shared from the async download task to
/// the UI thread. `TOTAL=0` means length unknown (indeterminate).
pub static IPDB_DL_DONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static IPDB_DL_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Clone)]
pub enum ClientCommand {
    RefreshNow,
    AddHost(String),
    ApplyTunnel,
    RemoveTunnel,
    Connect {
        server_id: String,
        endpoint: String,
        server_name: String,
        password: Option<String>,
        protocol: vpn_suite_core::model::VpnProtocol,
    },
    /// Install (or remove) the browser engine policy lock: managed policy
    /// files forcing Firefox/Chromium-family browsers onto the system
    /// resolver (enterprise policy mechanisms, root helper).
    SetBrowserPolicy(bool),
    /// Bring up the local Tor SOCKS5 proxy only — does NOT require
    /// Administrator. The connection succeeds with the SOCKS5 port up, the
    /// GeoIP right-pane card populated, and the right pane updated. The
    /// system-wide route (Wintun + tun2proxy) is a separate explicit step
    /// triggered by `ApplyTorSystemRoute`.
    ConnectTor,
    /// Bring up the system-wide route on top of an already-running Tor
    /// SOCKS5 connection. On Windows this needs Administrator; we ask
    /// politely via the relaunch helper but NEVER kill this process on UAC
    /// failure (the old behaviour silently exited when UAC was declined).
    ApplyTorSystemRoute,
    /// Tear down the system-wide route (if any) while leaving the Tor
    /// SOCKS5 proxy itself running. Useful for letting the user switch back
    /// to direct connections without dropping the Tor session.
    RemoveTorSystemRoute,
    /// Push the UI-owned split-tunnel config down to the helper (which owns
    /// cgroups/routes). Sent on every change while connected and once per
    /// new connection; the helper re-syncs idempotently.
    ApplySplitTunnel { mode: String, apps: Vec<String> },
    /// Drop all split-tunnel state in the helper. Sent on disconnect and
    /// when the master switch turns off.
    ClearSplitTunnel,
    /// Launch an app inside the `zn-iso` network namespace (Tor-only network,
    /// host untouched). Sent by the "Launch Brave via Tor" button; the
    /// backend gathers uid/gid/session env and asks the root helper to
    /// `ip netns exec` + drop privileges. No-op unless netns isolation is live.
    LaunchIsolatedApp { app: String },
    /// Close ALL running Brave windows (SIGTERM, gentle — never SIGKILL) and
    /// reopen Brave with your MAIN profile inside the `zn-iso` netns, fully
    /// via Tor. Explicit user action only (button). Refuses when the netns
    /// is not live or stragglers survive 6s (close manually instead).
    /// Disconnect later closes the isolated window (fail-closed: no ns, no
    /// network for it).
    RestartIsolatedApp,
    /// Fired by the Tor bootstrap thread once the GeoIP lookup resolves.
    /// Replaces the legacy message that always attempted to start the
    /// system tunnel (and therefore required elevation). System tunnel is
    /// now opt-in via `ApplyTorSystemRoute`.
    TorConnected { ip: String, country: String, socks_port: u16, exit_info: Option<vpn_suite_core::model::TorExitInfo> },
    /// Tor's REAL bootstrap percent, parsed from notice.log by the worker
    /// (~every 2s). Stale-safe via socks_port (ignored after Disconnect or
    /// a newer session). Drives the connect progress bar so it tracks
    /// reality instead of parking at a fake 18%.
    TorBootstrapPct { socks_port: u16, pct: u8, phase: String },
    /// Fired once when the worker first sees bootstrap 100% (circuit
    /// built, SOCKS usable) — BEFORE the exit GeoIP resolves. Lets the UI
    /// mark Connected + install the system route immediately (phone-fast),
    /// while the exit details refine async via TorConnected.
    TorSocksReady { socks_port: u16 },
    /// The bootstrap worker's tor process died unexpectedly (or never
    /// spawned). Stale-safe: only tears down when socks_port still matches
    /// the live session — a superseded worker must NEVER kill a newer
    /// session (that was the "connected, then suddenly broken" bug when
    /// Connect was clicked twice).
    TorFailed { socks_port: u16 },
    GeoIpReady(Arc<GeoIpStack>),
    /// Offline IP-DB addon finished downloading (bytes installed).
    IpDbInstalled { bytes: u64 },
    /// Offline IP-DB addon download failed (message for the notice line).
    IpDbFailed(String),
    /// Remove the offline IP-DB addon files and fall back to online lookups.
    IpDbRemoved,
    /// Hit ip-api.com directly (NOT through Tor) to populate the right-pane
    /// "Your IP Details" card with the user's real public IP. The backend
    /// runs this on startup, on demand, and every 5 minutes thereafter.
    RefreshLocalIp,
    /// Connect a specific OpenVPN profile (optional user/pass for auth-user-pass).
    ConnectOvpnFile {
        id: i64,
        username: Option<String>,
        password: Option<String>,
    },
    /// Connect the currently selected OpenVPN profile (same idea as Tor Connect).
    ConnectSelectedOvpn {
        username: Option<String>,
        password: Option<String>,
    },
    /// Parse + GeoIP-enrich a newly imported profile in the background.
    EnrichOvpnProfile(i64),
    /// Ensure OpenVPN binary exists (system or managed strip-down).
    #[allow(dead_code)]
    EnsureOpenVpnBinary,
    /// Connect imported WireGuard profile (embedded boringtun + Wintun on Windows).
    ConnectWireGuard { id: i64 },
    EnrichWgProfile(i64),
    /// Connect PPTP profile via OS RAS.
    ConnectPptp { id: i64 },
    /// Connect Outline access key (sslocal + optional system TUN).
    ConnectOutline { id: i64, system_wide: bool },
    EnrichOutlineProfile(i64),
    /// Connect a plain proxy profile (system proxy settings, no TUN).
    /// `password` is session-only (never persisted) for auth proxies.
    ConnectProxy {
        id: i64,
        system_wide: bool,
        password: Option<String>,
    },
    EnrichProxyProfile(i64),
    Disconnect,
    /// Tray "Disconnect & Quit": full disconnect (restores internet) then
    /// teardown + exit. Sent from the main-thread tray pump (which cannot
    /// sleep between two separate commands).
    DisconnectThenQuit,
    SaveLocalServerSelection {
        ipv4: Vec<String>,
        ipv6: Vec<String>,
    },
    StartLocalServer,
    StopLocalServer,
    /// Persist Tor isolation mode: "system" (Wintun 0.0.0.0/0) or "apps" (SOCKS5 only).
    SetTorIsolationMode(String),
    /// Launch an app with SOCKS5 env pointed at the local Tor listener.
    LaunchTorIsolatedApp(i64),
    /// Connection-map layer: master switch for the globe pins.
    SetConnGeoEnabled(bool),
    /// Connection-map rescan interval, minutes (1–120, default 5).
    SetConnGeoIntervalMin(u64),
    /// DNS-answer attribution switch (takes effect on next launch: the
    /// forwarder binds its port at backend startup).
    SetConnDns(bool),
    /// Direct DNS: reconfigure our resolver (provider, transport, custom
    /// servers) and optionally take over port 53 for the whole system.
    SetDnsPlan {
        provider: String,
        encrypted: bool,
        custom: String,
        takeover: bool,
        /// Keep browsers from resolving names with their own secure DNS.
        block_secure_dns: bool,
    },
    /// Direct DNS: hand port 53 back to the system resolver.
    DnsRestoreSystem,
    /// pkexec/UAC relaunch for admin-only features (DNS takeover on Linux).
    RelaunchElevated,
    /// Scan the OS socket table + re-resolve geo now (Settings button).
    RefreshConnGeo,
    /// Auto-IP-lookup master switch (Settings → Auto IP lookup).
    SetAutoIpEnabled(bool),
    /// Auto-IP-lookup interval, minutes (1–120, default 5).
    SetAutoIpIntervalMin(u64),
    /// Lookup once at startup (Settings → Auto IP lookup).
    SetAutoIpOnStartup(bool),
    /// A connection-geo scan finished. Stale-safe: the handler drops the
    /// dots when the feature was disabled mid-scan (cache still kept).
    ConnGeoDone {
        dots: Vec<vpn_suite_core::model::ConnGeoDot>,
        unresolved: Vec<vpn_suite_core::model::ConnGeoConn>,
        /// Every live connection from this scan (app-centric view source).
        all: Vec<vpn_suite_core::model::ConnGeoConn>,
    },
    /// Tray menu / re-launch: un-hide the main window.
    ShowMainWindow,
    /// Quit for real: tear down every tunnel (helper + direct), kill Tor,
    /// then exit the process.
    QuitApp,
    /// SIGTERM/SIGINT received — same as QuitApp but triggered externally
    /// (task manager "End Task" sends SIGTERM first).
    SignalQuit,
}

#[derive(Clone)]
pub enum ClientEvent {
    Snapshot(ClientSnapshot),
    ReloadOvpnConfigs,
    /// Reload WireGuard / PPTP / Outline profile lists from SQLite.
    ReloadProtocolProfiles,
    ReloadTorApps,
    #[allow(dead_code)]
    Notice(String),
}

pub fn ipdb_download_progress() -> (u64, u64) {
    (
        IPDB_DL_DONE.load(std::sync::atomic::Ordering::Relaxed),
        IPDB_DL_TOTAL.load(std::sync::atomic::Ordering::Relaxed),
    )
}

pub fn spawn_ipdb_download(command_tx: Sender<ClientCommand>, geo_dir: PathBuf) -> bool {
    let Some(handle) = BACKEND_RT.get().cloned() else {
        return false;
    };
    IPDB_DL_DONE.store(0, std::sync::atomic::Ordering::Relaxed);
    IPDB_DL_TOTAL.store(0, std::sync::atomic::Ordering::Relaxed);
    handle.spawn(async move {
        let res = vpn_suite_core::geoip::download_ipdb_addon_with_progress(&geo_dir, |done, total| {
            IPDB_DL_DONE.store(done, std::sync::atomic::Ordering::Relaxed);
            IPDB_DL_TOTAL.store(total.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
        })
        .await;
        match res {
            Ok(bytes) => {
                let _ = command_tx.send(ClientCommand::IpDbInstalled { bytes });
            }
            Err(e) => {
                let _ = command_tx.send(ClientCommand::IpDbFailed(format!("{e:#}")));
            }
        }
    });
    true
}


/// runtime, so results are cached process-wide after the first lookup.
pub fn resolve_flag_path(country_code: &str) -> Option<PathBuf> {
    if country_code.is_empty() {
        return None;
    }
    let cc = country_code.to_lowercase();
    static PATH_CACHE: OnceLock<Mutex<HashMap<String, Option<PathBuf>>>> = OnceLock::new();
    let cache = PATH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(hit) = guard.get(&cc) {
            return hit.clone();
        }
    }
    let found = resolve_flag_path_uncached(&cc);
    if let Ok(mut guard) = cache.lock() {
        // Finite country set; cap defensively anyway.
        if guard.len() >= 512 {
            guard.clear();
        }
        guard.insert(cc, found.clone());
    }
    found
}

fn resolve_flag_path_uncached(cc: &str) -> Option<PathBuf> {
    // Also accept common aliases (e.g. UK → GB).
    let aliases: &[&str] = match cc {
        "uk" => &["uk", "gb"],
        "gb" => &["gb", "uk"],
        _ => &[],
    };
    let mut codes: Vec<&str> = vec![cc];
    for a in aliases {
        if !codes.contains(a) {
            codes.push(a);
        }
    }

    let mut dirs: Vec<PathBuf> = Vec::new();
    // User-supplied high-res set (primary source you asked for).
    dirs.push(PathBuf::from(r"C:\Users\hemsh_sfya5gq\Downloads\w2560"));
    // Bundled next to the binary (build.rs stages these).
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            dirs.push(exe_dir.join("assets").join("flags"));
            dirs.push(exe_dir.join("flags"));
            dirs.push(exe_dir.join("../../apps/client/assets/flags"));
            dirs.push(exe_dir.join("../../../apps/client/assets/flags"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("apps/client/assets/flags"));
        dirs.push(cwd.join("assets/flags"));
        dirs.push(cwd.join("flags"));
    }
    dirs.push(PathBuf::from(
        r"C:\Users\hemsh_sfya5gq\Documents\New project\vpn-suite\apps\client\assets\flags",
    ));
    // Linux deb install locations
    dirs.push(PathBuf::from("/usr/share/vpn-client/flags"));
    dirs.push(PathBuf::from("/usr/share/zeronode-vpn-client/flags"));
    dirs.push(PathBuf::from("/usr/share/vpn-suite/flags"));
    dirs.push(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../apps/client/assets/flags")));

    for dir in &dirs {
        for code in &codes {
            for ext in ["png", "svg"] {
                let path = dir.join(format!("{code}.{ext}"));
                if path.is_file() {
                    return Some(path);
                }
                if let Ok(canonical) = path.canonicalize() {
                    if canonical.is_file() {
                        return Some(canonical);
                    }
                }
            }
        }
    }
    None
}

/// Single source of truth (DB prefs — the UI mirrors the same values, the
/// backend reads them here). When true, THIS process rides direct by design:
/// "Your IP" must show the direct address, exit IPs live on the protocol
/// panels only, and no system-wide proxy setting may leak Tor/proxy into
/// non-selected apps.
fn split_isolation_wanted() -> bool {
    crate::db::get_split_enabled() && !crate::db::get_split_apps().is_empty()
}

/// Mode preselect for Tor isolation (Linux): transparent (cgroup +
/// REDIRECT) is viable when the kernel exposes cgroup2 AND iptables can
/// match it. Both probes are unprivileged (`/proc/mounts` read + match
/// help text) — the privileged install can still fail later (read-only
/// subtree, missing xt_cgroup), in which case the chain falls back to
/// netns at runtime. Choosing up front decides the torrc (loopback-only
/// vs +veth binds) and whether the veth pre-create runs at all.
#[cfg(target_os = "linux")]
fn trans_candidate() -> bool {
    let cgroup2 = std::fs::read_to_string("/proc/mounts")
        .map(|m| {
            m.lines().any(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                f.len() > 2 && f[1] == "/sys/fs/cgroup" && f[2] == "cgroup2"
            })
        })
        .unwrap_or(false);
    if !cgroup2 {
        return false;
    }
    std::process::Command::new("iptables")
        .arg("-m")
        .arg("cgroup")
        .arg("--help")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("--path"))
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn trans_candidate() -> bool {
    false
}

/// Isolation-aware routing state for connect notices: "all apps" is only
/// true without isolation. With isolation the tunnel carries selected apps.
fn routing_suffix() -> String {
    let n = crate::db::get_split_apps().len();
    if split_isolation_wanted() {
        format!("only {n} selected app(s) via Tor — the rest goes direct")
    } else {
        String::from("all apps use Tor")
    }
}

/// Best-effort exit-IP probe spoken THROUGH the proxy itself (not via
/// routing). Under app isolation the backend rides direct by design, so a
/// route-based fetch can never show the proxy exit — this is the only
/// honest proof available. Returns "" on any failure; callers must NOT
/// treat "" as bypass (the TCP dial + split_apply are the enforcement).
async fn probe_exit_via_proxy(
    host: &str,
    port: u16,
    kind_pref: &str,
    username: Option<String>,
    password: Option<String>,
) -> String {
    fn enc(s: &str) -> String {
        let mut o = String::with_capacity(s.len());
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || b"-. _~".contains(&b) {
                o.push(b as char);
            } else {
                o.push_str(&format!("%{b:02X}"));
            }
        }
        o
    }
    let creds = match (username, password) {
        (Some(u), Some(p)) if !u.is_empty() => format!("{}:{}@", enc(&u), enc(&p)),
        (Some(u), None) if !u.is_empty() => format!("{}:@", enc(&u)),
        _ => String::new(),
    };
    // TUN drives HTTPS as HTTP CONNECT, so http scheme probes every kind.
    // SOCKS4 has no reqwest scheme: try a SOCKS5 handshake (works against
    // SOCKS5 servers; SOCKS4-only yields "" → honest "unverified" path).
    let scheme = match kind_pref {
        "http" | "https" => "http",
        _ => "socks5h",
    };
    let url = format!("{scheme}://{creds}{host}:{port}");
    let Ok(proxy) = reqwest::Proxy::all(&url) else {
        return String::new();
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(std::time::Duration::from_secs(12))
        .connect_timeout(std::time::Duration::from_secs(8))
        .no_proxy()
        .build()
    else {
        return String::new();
    };
    match client.get("https://api.ipify.org").send().await {
        Ok(resp) => resp
            .text()
            .await
            .map(|t| t.trim().to_string())
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

fn looks_like_wireguard_public_key(value: &str) -> bool {
    let trimmed = value.trim();
    let base = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    let candidate = base.split(':').next().unwrap_or(base);
    let len_ok = (42..=60).contains(&candidate.len());
    let charset_ok = candidate
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '/' || ch == '+' || ch == '=');
    len_ok
        && charset_ok
        && (candidate.contains('/') || candidate.contains('+') || candidate.ends_with('='))
}

pub fn format_remaining(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3600;
    let minutes = (seconds % 3600) / 60;

    if days > 0 {
        format!("{days}d {hours:02}h")
    } else if hours > 0 {
        format!("{hours}h {minutes:02}m")
    } else {
        format!("{minutes}m")
    }
}

pub fn start_backend(
    paths: AppPaths,
    config: ClientConfig,
    command_rx: Receiver<ClientCommand>,
    event_tx: Sender<ClientEvent>,
) {
    start_backend_with_callbacks(paths, config, command_rx, event_tx, None, None);
}

pub fn start_backend_with_callbacks(
    paths: AppPaths,
    config: ClientConfig,
    command_rx: Receiver<ClientCommand>,
    event_tx: Sender<ClientEvent>,
    on_show_window: Option<UiCallback>,
    on_wake_ui: Option<UiCallback>,
) {
    thread::spawn(move || {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime should build");
        // Publish the handle once: Tor workers + other per-event tasks
        // spawn here instead of building throwaway runtimes.
        let _ = BACKEND_RT.set(runtime.handle().clone());

        runtime.block_on(async move {
            let state = load_or_create_client_state(&paths).unwrap_or_default();
            let (async_tx, mut async_rx) = tokio_mpsc::unbounded_channel();
            let async_tx_clone = async_tx.clone();
            thread::spawn(move || {
                while let Ok(command) = command_rx.recv() {
                    if async_tx_clone.send(command).is_err() {
                        break;
                    }
                }
            });

            let mut backend = BackendState::new(paths.clone(), config, state, event_tx, async_tx.clone(), on_show_window, on_wake_ui);
            // Stale-cleanup for previous SIGKILL / task-manager kill: the GUI
            // was hard-killed before it could run teardown_and_quit, so its
            // `tor` child and helper-owned TUN may still be up and will block
            // the next Tor bootstrap at 18% and leave internet broken until reboot.
            // Use comprehensive emergency_cleanup (helper + direct, all protocols, proxy).
            #[cfg(target_os = "linux")]
            {
                let _ = crate::helper::send("tor_stop", serde_json::json!({}));
                let _ = crate::helper::send("wg_stop", serde_json::json!({}));
                let _ = crate::helper::send("ovpn_stop", serde_json::json!({}));
                let _ = crate::helper::send("pptp_stop", serde_json::json!({}));
                let _ = crate::helper::send("ss_stop", serde_json::json!({}));
                let _ = tokio::task::spawn_blocking(|| {
                    vpn_platform_linux::emergency_cleanup();
                })
                .await;
            }
            let geo_dir = backend.paths.base_dir.join("geoip");
            backend.geoip = crate::tor_geo::try_open_geoip_stack(&geo_dir);
            backend.ipdb_size = vpn_suite_core::geoip::ipdb_addon_size(&geo_dir);
            let geo_refresh_tx = async_tx;
            tokio::spawn(async move {
                if let Some(stack) = crate::tor_geo::open_geoip_stack(&geo_dir).await {
                    let _ = geo_refresh_tx.send(ClientCommand::GeoIpReady(stack));
                }
            });
            let _ = backend.publish_snapshot();

            // Kick the local IP + GeoIP lookups immediately so the right-pane
            // "Your IP Details" card has data to display the moment the GUI
            // makes its first paint — but only when the user left lookup on
            // startup enabled (Settings → Auto IP lookup). The VpnClientApp
            // also fires RefreshLocalIp; the backend gate below no-ops when
            // the feature is off, so manual Refresh always still works.
            if crate::db::get_auto_ip_enabled() && crate::db::get_auto_ip_on_startup() {
                let _ = backend.refresh_local_ip().await;
            }

            let mut discovery_interval = time::interval(Duration::from_secs(30));
            let mut status_interval = time::interval(Duration::from_secs(5));
            // Auto-IP cadence gate: fires every 30s, the lookup itself only
            // runs when the feature is on and the user interval elapsed.
            let mut auto_ip_interval = time::interval(Duration::from_secs(30));
            // Connection-map cadence gate: fires every 5s. Minute mode scans
            // on the user interval; live mode rescans at most every 15s and
            // ALSO fires early (≥10s after the last scan) when the socket
            // table changes — short browser flows trigger their own scan.
            let mut conn_geo_interval = time::interval(Duration::from_secs(5));

            loop {
                tokio::select! {
                    _ = discovery_interval.tick() => {
                        if let Err(error) = backend.refresh().await {
                            backend.notice = Some(format!("Refresh failed: {error:#}"));
                            let _ = backend.publish_snapshot();
                        }
                    }
                    _ = conn_geo_interval.tick() => {
                        // Self-heal the helper collector (restart/upgrade
                        // orphans the forwarder while our state still says
                        // active — the exact outage class seen in the field).
                        // Cheap (one status round-trip) and at most 1/min.
                        if backend.dns_corr_active && backend.dns_via_helper {
                            let minute = unix_now() / 60;
                            if backend.dns_heal_minute != minute {
                                backend.dns_heal_minute = minute;
                                let alive = tokio::task::spawn_blocking(|| {
                                    crate::helper::send("dns_status", serde_json::json!({}))
                                        .and_then(|r| {
                                            (r.get("ok").and_then(|v| v.as_bool()) == Some(true))
                                                .then(|| {
                                                    r.get("active")
                                                        .and_then(|v| v.as_bool())
                                                        .unwrap_or(false)
                                                })
                                        })
                                        .unwrap_or(false)
                                })
                                .await
                                .unwrap_or(false);
                                if !alive {
                                    tracing::warn!(
                                        "helper DNS collector gone — re-asserting the resolver"
                                    );
                                    let (corr, active, note, backup, via_helper) =
                                        BackendState::start_dns_corr();
                                    backend.dns_corr = corr;
                                    backend.dns_corr_active = active;
                                    backend.dns_via_helper = via_helper;
                                    backend.dns_corr_note = note;
                                    backend.resolv_backup = backup;
                                }
                            }
                            // Live DNS status (counters, takeover state,
                            // honest error text) — every 5 s, one round-trip.
                            backend.refresh_dns_status().await;
                        }
                        if crate::db::get_conn_geo_enabled() && !backend.conn_geo_scanning {
                            if crate::db::get_conn_geo_live() {
                                // Live: fire when the connection set changes
                                // (10 s floor so a burst is one scan), and at
                                // least every 15 s regardless.
                                let sig = tokio::task::spawn_blocking(
                                    crate::conn_geo::connection_signature,
                                )
                                .await
                                .unwrap_or(None);
                                let elapsed = unix_now()
                                    .saturating_sub(backend.conn_geo_last_scan_unix);
                                let changed = sig != backend.conn_geo_last_sig;
                                backend.conn_geo_last_sig = sig;
                                if (changed && elapsed >= 10) || elapsed >= 15 {
                                    backend.kick_conn_geo_scan();
                                }
                            } else {
                                let period =
                                    crate::db::get_conn_geo_interval_min().max(1) * 60;
                                if unix_now().saturating_sub(backend.conn_geo_last_scan_unix)
                                    >= period
                                {
                                    backend.kick_conn_geo_scan();
                                }
                            }
                        }
                    }
                    _ = status_interval.tick() => {
                        if let Err(error) = backend.poll_active_connection().await {
                            backend.notice = Some(format!("Status check failed: {error:#}"));
                            let _ = backend.publish_snapshot();
                        }
                    }
                    _ = auto_ip_interval.tick() => {
                        // Settings-driven Your-IP refresh (replaces the old
                        // hardcoded 5-minute loop). Manual Refresh bypasses
                        // this gate via ClientCommand::RefreshLocalIp.
                        if crate::db::get_auto_ip_enabled() {
                            let period =
                                crate::db::get_auto_ip_interval_min().max(1) * 60;
                            if unix_now().saturating_sub(backend.auto_ip_last_unix)
                                >= period
                            {
                                if let Err(error) = backend.refresh_local_ip().await {
                                    tracing::warn!("local IP refresh failed: {error:#}");
                                } else {
                                    backend.auto_ip_last_unix = unix_now();
                                }
                            }
                        }
                    }
                    Some(command) = async_rx.recv() => {
                        if let Err(error) = backend.handle_command(command).await {
                            backend.notice = Some(format!("Action failed: {error:#}"));
                            let _ = backend.publish_snapshot();
                        }
                    }
                }
            }
        });
    });
}

struct BackendState {
    paths: AppPaths,
    config: ClientConfig,
    client_state: ClientState,
    servers: BTreeMap<String, ServerSummary>,
    active_connection: Option<ActiveConnection>,
    notice: Option<String>,
    event_tx: Sender<ClientEvent>,
    local_server_active: bool,
    local_server_peers: u32,
    local_server_port: u16,
    local_server_public_key: String,
    command_tx: tokio_mpsc::UnboundedSender<ClientCommand>,
    geoip: Option<Arc<GeoIpStack>>,
    /// The user's real (non-Tor) public IP + GeoIP details. Populated by
    /// `refresh_local_ip()` and shipped to the UI via `ClientSnapshot`. The
    /// right-pane "Your IP Details" card renders this with no conditions.
    local_ip_info: Option<vpn_suite_core::model::TorExitInfo>,
    /// Unix timestamp of the most recent `refresh_local_ip()` success; UI
    /// shows it as "Updated 12s ago".
    local_ip_refresh_unix: u64,
    /// Set once `apply_tor_system_route()` has actually brought the Wintun
    /// tunnel up. Toggled back to false by `remove_tor_system_route()` or by
    /// `disconnect()`.
    tor_system_route_active: bool,
    /// Transparent Tor (TransPort/DNSPort) enforced for selected apps, no
    /// TUN. Set by the trans enforce path, cleared by `disconnect()`.
    tor_trans_active: bool,
    /// Hard isolation via network namespace (`zn-iso`). Set by the netns
    /// enforce path once verified, cleared by `disconnect()`.
    tor_netns_active: bool,
    /// Netns pre-created (veth exists) before Tor spawned, so torrc can bind
    /// listeners on the host veth address. Set in `connect_to_tor`.
    tor_netns_ready: bool,
    /// Forced netns path for this connect (set when the transparent plane
    /// failed at runtime and the fallback needs veth binds — requires a
    /// Tor restart with the veth torrc). Consumed + cleared at the top of
    /// `connect_to_tor`.
    tor_force_netns: bool,
    /// SOCKS5 port the most recent `connect_to_tor()` allocated. The backend
    /// stashes this so a later `apply_tor_system_route()` can attach tun2proxy
    /// to the right listener without re-discovering it.
    tor_socks_port: Option<u16>,
    /// Transparent-proxy ports reserved at connect time for the isolation
    /// path (`TransPort`/`DNSPort` in torrc). Sent to the helper with
    /// `tor_trans_apply`; never a TUN, never system-wide.
    tor_trans_port: Option<u16>,
    tor_dns_port: Option<u16>,
    /// Tor's LAN source IP (its torrc `OutboundBindAddress`), detected
    /// pre-TUN in `connect_to_tor()` via `ip route get`. Sent to the helper
    /// with `tor_start` so it can install the `from <ip> lookup 100`
    /// policy route that keeps ALL of Tor's egress off the TUN.
    tor_outbound_ip: Option<String>,
    /// Auto-retry counter for enabling the Tor system route while Tor is
    /// still bootstrapping (helper reports no established guards yet).
    tor_route_attempts: u32,
    /// Real connect/disconnect progress (0..1) driven by completed stages.
    op_progress: f32,
    op_progress_label: Option<String>,
    /// `"connect"` | `"disconnect"` | None
    op_progress_kind: Option<String>,
    /// Display % override (single source for all `%` readouts; None =
    /// derive from fill). See `ClientSnapshot::op_progress_pct`.
    op_progress_pct: Option<f32>,
    /// Session generation: bumped on every connect start AND every
    /// Disconnect. Background workers (Tor bootstrap, proxy bring-up,
    /// retry timers) capture the generation at spawn and abort when it no
    /// longer matches — this is what makes Cancel actually cancel instead
    /// of "stuck at 18% forever".
    connect_generation: u64,
    /// Tor session's generation (captured at connect_to_tor). Command
    /// handlers (TorConnected/TorBootstrapPct/TorFailed/ApplyTorSystemRoute)
    /// only act when this still matches connect_generation.
    tor_session_gen: u64,
    /// Last bootstrap % seen + when it last CHANGED (unix secs). A bridge
    /// handshake stalled low for 90s+ gets an honest "bridge may be down"
    /// notice instead of a frozen bar.
    tor_last_pct: u8,
    tor_pct_stall_since: u64,
    /// A Disconnect teardown is currently running. A second Cancel while
    /// this is set re-publishes immediately instead of queueing a second
    /// full teardown behind the first (which read as "Cancel does nothing").
    disconnect_in_flight: bool,
    /// Incremented on each public-IP refresh so the globe re-pans every time.
    globe_pan_token: u64,
    /// Short Tor session descriptor for honest progress labels, e.g.
    /// "via Snowflake · exit DE". Set at Connect from prefs, read by the bar.
    tor_via_label: String,
    /// Installed size of the offline IP-database addon (None = absent).
    /// Refreshed on install/uninstall; published via the snapshot.
    ipdb_size: Option<u64>,
    /// Connection-map globe pins (published via the snapshot, Arc-shared).
    conn_geo_dots: Arc<Vec<vpn_suite_core::model::ConnGeoDot>>,
    /// Live-but-unplaced connections (published via the snapshot, Arc-shared).
    conn_geo_unresolved: Arc<Vec<vpn_suite_core::model::ConnGeoConn>>,
    /// Full-session ledger: flow id → latest enriched connection record.
    /// Live entries update in place (first_seen preserved); missing entries
    /// are marked ended and stay for the session ("Live + full session").
    conn_geo_session: std::collections::HashMap<String, vpn_suite_core::model::ConnGeoConn>,
    /// Sorted publish view of the ledger, Arc-shared with the UI. Rebuilt
    /// only when a scan changes the session — never per publish (B3).
    conn_geo_session_sorted: Option<Arc<Vec<vpn_suite_core::model::ConnGeoConn>>>,
    /// Bumped on every ledger/pins change; keys the UI view-model cache (F3).
    conn_geo_generation: u64,
    /// Sorted server list, rebuilt only when discovery/cooldowns change (B3).
    servers_sorted: Option<Arc<Vec<ServerSummary>>>,
    /// Cached local-server address selection (the TOML read + interface
    /// query used to run on every publish) with a 60 s refresh ceiling (B4).
    local_selection_cache: Option<(u64, Vec<String>, Vec<String>)>,
    /// Cross-scan geo + PTR caches, shared with the scan task (B7): locked
    /// per lookup, never cloned wholesale or shipped through the channel.
    conn_geo_cache: Arc<Mutex<crate::conn_geo::GeoCache>>,
    /// Unix time of the last completed connection scan (0 = never).
    conn_geo_last_scan_unix: u64,
    /// Last connection-set signature (live mode: a change triggers a scan).
    conn_geo_last_sig: Option<u64>,
    /// A scan task is in flight (prevents overlap on the 30s tick).
    conn_geo_scanning: bool,
    /// Last minute the helper collector was verified alive (heals helper
    /// restarts/upgrades that would otherwise orphan DNS Stuff silently).
    dns_heal_minute: u64,
    /// Shared DNS-answer correlator (local forwarder feeds it; scans read it).
    dns_corr: Arc<Mutex<crate::dns_corr::DnsCorrelator>>,
    /// Forwarder state for the UI: up/down + one-line reason.
    dns_corr_active: bool,
    /// True when the active path is the root helper (status polling and
    /// name import talk to it regardless of our own elevation).
    dns_via_helper: bool,
    dns_corr_note: String,
    /// resolv.conf backup while elevated DNS takeover is live (None when
    /// system DNS untouched). Released on toggle-off and on quit.
    resolv_backup: Option<crate::dns_corr::ResolvBackup>,
    /// Direct DNS: true while our resolver owns port 53 for the system.
    dns_takeover: bool,
    /// Direct DNS: honest failure detail from the helper (e.g. the
    /// watchdog restored the system resolver because ours went silent).
    dns_takeover_error: String,
    /// Direct DNS: live counters from our resolver.
    dns_queries: u64,
    dns_answered: u64,
    dns_failed: u64,
    /// Direct DNS: per-app scoped names learned (exact-domain matching).
    dns_scoped_names: usize,
    /// Direct DNS: browser secure DNS prevention is armed.
    dns_block_secure_dns: bool,
    /// Direct DNS: the helper's bypass rules are installed.
    dns_bypass_blocked: bool,
    /// Direct DNS: honest failure detail from the bypass-rule install.
    dns_bypass_error: String,
    /// ClientHello capture: running in the helper?
    sni_active: bool,
    /// ClientHello capture: how many socket names are known.
    sni_count: usize,
    /// Per-app scoped DNS table mirrored from the helper (app → IP → name).
    /// The scanner consults it first, so a connection is named with the
    /// site ITS app actually asked for (Portmaster-style).
    dns_scoped: Arc<Mutex<crate::flow_inspect::ScopedIpTable>>,
    /// ClientHello names captured by the root helper (the exact hostname
    /// each socket used — Portmaster's SNI depth). Keyed by the socket's
    /// 4-tuple, so the name belongs to that connection.
    sni: Arc<crate::sni::SniMap>,
    /// Unix time of the last automatic Your-IP refresh (0 = never).
    auto_ip_last_unix: u64,
    /// Browser engine policy lock (managed policy files): are all present
    /// engines locked by our files?
    browser_policy: bool,
    /// Honest per-engine state line for the settings row.
    browser_policy_note: String,
    /// systemd-resolved varlink tap (Portmaster-style): live + answers seen.
    dns_resolver_tap: bool,
    dns_resolver_events: u64,
    on_show_window: Option<UiCallback>,
    on_wake_ui: Option<UiCallback>,
}

impl BackendState {
    fn new(
        paths: AppPaths,
        config: ClientConfig,
        client_state: ClientState,
        event_tx: Sender<ClientEvent>,
        command_tx: tokio_mpsc::UnboundedSender<ClientCommand>,
        on_show_window: Option<UiCallback>,
        on_wake_ui: Option<UiCallback>,
    ) -> Self {
        // DNS-answer forwarder first (needs the port before anything else
        // claims it; fails gracefully without admin).
        let dns_corr_state = Self::start_dns_corr();
        let mut app = Self {
            paths,
            config,
            client_state,
            servers: BTreeMap::new(),
            active_connection: None,
            notice: Some(String::from(
                "Ready. Discovery runs every 30 seconds and connected sessions are checked every 5 seconds.",
            )),
            event_tx,
            local_server_active: false,
            local_server_peers: 0,
            local_server_port: 0,
            local_server_public_key: String::new(),
            command_tx,
            geoip: None,
            // `None` until the first `refresh_local_ip()` succeeds. The
            // right-pane IP Details card shows a pulsing "Looking up..."
            // placeholder in this state.
            local_ip_info: None,
            // 0 until the first refresh; UI hides the "Updated Xs ago"
            // label when this is 0 so we don't display "Updated 47 years ago".
            local_ip_refresh_unix: 0,
            // Set true by `apply_tor_system_route()` after the Wintun
            // adapter + 0.0.0.0/0 route are actually applied (or false
            // again after `remove_tor_system_route()` / disconnect). The
            // Tor card gates the "Disable" / "Enable" button on this.
            tor_system_route_active: false,
            tor_trans_active: false,
            tor_netns_active: false,
            tor_netns_ready: false,
            tor_force_netns: false,
            // Set by `connect_to_tor()` once it's reserved a free
            // 127.0.0.1 port for the local SOCKS5 listener. The
            // `ApplyTorSystemRoute` handler reads it so it knows which
            // port to attach tun2proxy to.
            tor_socks_port: None,
            // Transparent-proxy listeners (TransPort/DNSPort) for the
            // isolation path. Reserved alongside the SOCKS port.
            tor_trans_port: None,
            tor_dns_port: None,
            tor_outbound_ip: None,
            tor_route_attempts: 0,
            op_progress: 0.0,
            op_progress_label: None,
            op_progress_kind: None,
            op_progress_pct: None,
            connect_generation: 0,
            tor_session_gen: 0,
            tor_last_pct: 0,
            tor_pct_stall_since: 0,
            disconnect_in_flight: false,
            globe_pan_token: 0,
            tor_via_label: String::new(),
            ipdb_size: None,
            conn_geo_dots: Arc::new(Vec::new()),
            conn_geo_unresolved: Arc::new(Vec::new()),
            conn_geo_session: std::collections::HashMap::new(),
            conn_geo_session_sorted: None,
            conn_geo_generation: 0,
            servers_sorted: None,
            local_selection_cache: None,
            conn_geo_cache: Arc::new(Mutex::new(crate::conn_geo::GeoCache::default())),
            conn_geo_last_scan_unix: 0,
            conn_geo_last_sig: None,
            conn_geo_scanning: false,
            dns_heal_minute: 0,
            auto_ip_last_unix: 0,
            dns_corr: dns_corr_state.0,
            dns_corr_active: dns_corr_state.1,
            dns_via_helper: dns_corr_state.4,
            dns_corr_note: dns_corr_state.2,
            resolv_backup: dns_corr_state.3,
            dns_takeover: crate::db::get_dns_takeover(),
            dns_takeover_error: String::new(),
            dns_block_secure_dns: crate::db::get_dns_block_secure_dns(),
            dns_bypass_blocked: false,
            dns_bypass_error: String::new(),
            sni_active: false,
            sni_count: 0,
            dns_queries: 0,
            dns_answered: 0,
            dns_failed: 0,
            dns_scoped_names: 0,
            dns_scoped: Arc::new(Mutex::new(crate::flow_inspect::ScopedIpTable::default())),
            sni: Arc::new(crate::sni::SniMap::default()),
            browser_policy: false,
            browser_policy_note: String::new(),
            dns_resolver_tap: false,
            dns_resolver_events: 0,
            on_show_window,
            on_wake_ui,
        };
        // Persisted opt-in: re-apply the browser policy lock once per app
        // start (the policies are idempotent — this also heals after the
        // helper is redeployed).
        if crate::db::get_browser_policy() {
            app.apply_browser_policy(true);
        }
        app
    }

    /// Install (or remove) the browser engine policy lock via the root
    /// helper and record the honest per-engine state. Called on backend
    /// construction (re-assert) and whenever the settings toggle flips.
    fn apply_browser_policy(&mut self, install: bool) {
        let (ok, note) = match crate::helper::send(
            "browser_policy_set",
            serde_json::json!({ "install": install }),
        ) {
            Some(reply) => {
                let reply_ok = reply.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                let note = reply
                    .get("note")
                    .and_then(|v| v.as_str())
                    .or_else(|| reply.get("error").and_then(|v| v.as_str()))
                    .map(str::to_string)
                    .unwrap_or_else(|| String::from("helper answered without a note"));
                if reply_ok {
                    (true, note)
                } else if note.contains("unknown command") {
                    (false, String::from("helper out of date — redeploy to use the browser policy lock"))
                } else {
                    (false, format!("policy lock: {note}"))
                }
            }
            None => (
                false,
                String::from("helper unreachable — browser policies unchanged"),
            ),
        };
        self.browser_policy = ok;
        self.browser_policy_note = note;
    }

    /// Refresh the direct-DNS status from the helper (provider state,
    /// takeover, live counters). Bounded + off the select loop.
    async fn refresh_dns_status(&mut self) {
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            tokio::task::spawn_blocking(|| {
                crate::helper::send("dns_status", serde_json::json!({}))
            }),
        )
        .await
        .unwrap_or(Ok(None))
        .unwrap_or(None);
        let Some(v) = reply else {
            return;
        };
        if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
            return;
        }
        self.dns_takeover = v
            .get("takeover")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        self.dns_takeover_error = v
            .get("takeover_error")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        self.dns_queries = v.get("queries").and_then(|x| x.as_u64()).unwrap_or(0);
        self.dns_answered = v.get("answered").and_then(|x| x.as_u64()).unwrap_or(0);
        self.dns_failed = v.get("failed").and_then(|x| x.as_u64()).unwrap_or(0);
        self.dns_scoped_names = v.get("scoped").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
        let helper_knows_bypass = v.get("bypass_blocked").is_some();
        self.dns_bypass_blocked = v
            .get("bypass_blocked")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        self.dns_bypass_error = v
            .get("bypass_error")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        self.sni_active = v.get("sni_active").and_then(|x| x.as_bool()).unwrap_or(false);
        self.sni_count = v.get("sni_count").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
        if let Some(t) = v.get("resolver_tap").and_then(|x| x.as_bool()) {
            self.dns_resolver_tap = t;
            self.dns_resolver_events = v.get("resolver_events").and_then(|x| x.as_u64()).unwrap_or(0);
        }
        if let Some(b) = v.get("browser_policy").and_then(|x| x.as_bool()) {
            self.browser_policy = b;
            self.browser_policy_note = v
                .get("browser_policy_note")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
        }
        if !helper_knows_bypass && crate::db::get_dns_block_secure_dns() {
            // The installed helper predates the browser-DNS rules: it
            // ignores the flag, so nothing is blocked. Say so instead of
            // pretending the switch works.
            self.dns_bypass_error = String::from(
                "the privileged helper is an older build — it cannot block browser DoH yet                  (deploy the new helper: sudo install -m755 target/debug/vpn-client                  /usr/bin/vpn-client && sudo systemctl restart zeronode-vpn-helper.service)",
            );
        }
    }

    /// Import the ClientHello names the root helper captured (the exact
    /// hostname each socket used). This is what makes a connection show
    /// the real site instead of a reverse-DNS guess about the IP owner.
    fn import_helper_sni(target: Arc<crate::sni::SniMap>, reply: &serde_json::Value) {
        if reply.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return;
        }
        let Some(list) = reply.get("sni").and_then(|v| v.as_array()) else {
            return;
        };
        for item in list {
            let get = |key: &str| item.get(key).and_then(|v| v.as_str()).unwrap_or("");
            let lip = get("lip").parse::<std::net::IpAddr>().ok();
            let rip = get("rip").parse::<std::net::IpAddr>().ok();
            let (Some(lip), Some(rip)) = (lip, rip) else {
                continue;
            };
            let lport = item.get("lport").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            let rport = item.get("rport").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            let host = get("host");
            if host.is_empty() {
                continue;
            }
            let proto = match item.get("proto").and_then(|v| v.as_str()) {
                Some("quic") => "quic",
                _ => "tls",
            };
            target.insert((lip, lport, rip, rport), host, proto);
        }
    }

    /// Pull the helper-owned names into our local correlator (no-op when the
    /// helper isn't running). Cheap: one socket round-trip + parse.
    fn import_helper_dns_names(target: Arc<Mutex<crate::dns_corr::DnsCorrelator>>, reply: &serde_json::Value) {
        if reply.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return;
        }
        let Some(map) = reply.get("names").and_then(|v| v.as_object()) else {
            return;
        };
        let mut parsed: HashMap<std::net::IpAddr, String> = HashMap::with_capacity(map.len());
        for (ip, name) in map {
            if let (Ok(addr), Some(name)) = (ip.parse::<std::net::IpAddr>(), name.as_str()) {
                parsed.insert(addr, name.to_string());
            }
        }
        if let Ok(mut c) = target.lock() {
            crate::dns_corr::import_names_into(&mut c, parsed, 900);
        }
    }

    /// Import the per-app scoped names (app → IP → domain) the resolver
    /// learned. This is what makes domain matching exact: the name comes
    /// from the query THAT APP made, not from a global guess.
    fn import_helper_dns_scoped(target: Arc<Mutex<crate::flow_inspect::ScopedIpTable>>, reply: &serde_json::Value) {
        if reply.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return;
        }
        let Some(scoped) = reply.get("scoped").and_then(|v| v.as_object()) else {
            return;
        };
        let Ok(mut table) = target.lock() else {
            return;
        };
        for (app, ips) in scoped {
            let Some(ips) = ips.as_object() else {
                continue;
            };
            for (ip, name) in ips {
                let (Ok(addr), Some(name)) =
                    (ip.parse::<std::net::IpAddr>(), name.as_str())
                else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                table.insert(app, addr, name, Vec::new(), "zeronode", 300);
            }
        }
    }

    /// Import the root helper's port → process owners (the unprivileged
    /// GUI sweep cannot read root-owned `/proc/<pid>/fd`, so system services
    /// like sshd or the DHCP client stay unnamed without this).
    fn import_helper_owners(reply: &serde_json::Value) {
        if reply.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return;
        }
        let Some(map) = reply.get("owners").and_then(|v| v.as_object()) else {
            return;
        };
        let mut parsed: HashMap<u16, String> = HashMap::new();
        for (port, name) in map {
            let (Ok(port), Some(name)) = (port.parse::<u16>(), name.as_str()) else {
                continue;
            };
            if !name.is_empty() {
                parsed.insert(port, name.to_string());
            }
        }
        if !parsed.is_empty() {
            crate::conn_geo::set_helper_owners(parsed);
        }
    }

    /// Import the passively observed DNS names (whatever the system
    /// resolver is — Portmaster's DNS monitor). Without this, names only
    /// exist while ZeroNode's own resolver is configured.
    fn import_helper_observed(
        corr: Arc<Mutex<crate::dns_corr::DnsCorrelator>>,
        scoped: Arc<Mutex<crate::flow_inspect::ScopedIpTable>>,
        reply: &serde_json::Value,
    ) {
        if reply.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return;
        }
        if let Some(map) = reply.get("observed").and_then(|v| v.as_object()) {
            let mut parsed: HashMap<std::net::IpAddr, String> = HashMap::new();
            for (ip, name) in map {
                if let (Ok(addr), Some(name)) =
                    (ip.parse::<std::net::IpAddr>(), name.as_str())
                {
                    if !name.is_empty() {
                        parsed.insert(addr, name.to_string());
                    }
                }
            }
            if !parsed.is_empty() {
                if let Ok(mut c) = corr.lock() {
                    crate::dns_corr::import_names_into(&mut c, parsed, 300);
                }
            }
        }
        if let (Some(map), Ok(mut table)) = (
            reply.get("observed_scoped").and_then(|v| v.as_object()),
            scoped.lock(),
        ) {
            for (app, ips) in map {
                let Some(ips) = ips.as_object() else {
                    continue;
                };
                for (ip, name) in ips {
                    let (Ok(addr), Some(name)) = (ip.parse::<std::net::IpAddr>(), name.as_str())
                    else {
                        continue;
                    };
                    if name.is_empty() {
                        continue;
                    }
                    table.insert(app, addr, name, Vec::new(), "observer", 300);
                }
            }
        }
    }

/// Start DNS-answer collection. Preferred path: the root helper owns
    /// the forwarder + resolv takeover, so an unprivileged GUI still gets
    /// system-wide domain attribution (ProtonVPN/Mullvad architecture —
    /// no stored password, no always-root window). Fallback: run the
    /// collector inside this process when we are already elevated.
    fn start_dns_corr() -> (
        Arc<Mutex<crate::dns_corr::DnsCorrelator>>,
        bool,
        String,
        Option<crate::dns_corr::ResolvBackup>,
        bool,
    ) {
        let local = Arc::new(Mutex::new(crate::dns_corr::DnsCorrelator::default()));
        let down = |note: String| (local.clone(), false, note, None, false);
        if !crate::db::get_conn_dns_enabled() {
            return down(String::from("off in Settings"));
        }
        if crate::helper::available() {
            // Our OWN resolver (root helper): configured from the saved
            // plan. It supersedes the legacy observer — only one listener
            // may hold 127.0.0.1:53. Preferred even for an elevated GUI:
            // the helper owns the redirect + watchdog, so the saved plan
            // is re-applied on every start.
            let plan = serde_json::json!({
                "provider": crate::db::get_dns_provider(),
                "encrypted": crate::db::get_dns_encrypted(),
                "custom": crate::db::get_dns_custom()
                    .lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect::<Vec<_>>(),
                "takeover": crate::db::get_dns_takeover(),
                "block_secure_dns": crate::db::get_dns_block_secure_dns(),
            });
            match crate::helper::send("dns_configure", plan) {
                Some(reply) if reply.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                    let note = reply
                        .get("note")
                        .and_then(|v| v.as_str())
                        .unwrap_or("via helper")
                        .to_string();
                    if let Some(reply) = crate::helper::send_with_timeout(
                        "dns_export",
                        serde_json::json!({ "fields": ["names"] }),
                        std::time::Duration::from_secs(8),
                    ) {
                        Self::import_helper_dns_names(local.clone(), &reply);
                    }
                    return (local, true, note, None, true);
                }
                Some(reply) => {
                    let err = reply
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("helper refused");
                    return down(format!("helper: {err}"));
                }
                None => return down(String::from("helper unreachable")),
            }
        }
        if !platform::is_elevated() {
            return down(String::from(
                "needs admin — install the helper service (or relaunch elevated)",
            ));
        }
        // Already elevated: own the collector here. System DNS is NEVER
        // touched (takeover disabled after it blackholed DNS in the field);
        // the forwarder only answers traffic explicitly sent to it.
        // Browser secure-DNS prevention is helper-only (it needs the root
        // firewall rules), so say so plainly instead of pretending.
        let port: u16 = std::env::var("ZN_DNS_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(53);
        let listen: std::net::SocketAddr =
            format!("127.0.0.1:{port}").parse().unwrap();
        let upstreams = crate::dns_corr::pick_upstreams(listen);
        let Some(upstream) = upstreams.first().copied() else {
            return down(String::from("no upstream resolver found"));
        };
        let sock = match std::net::UdpSocket::bind(listen) {
            Ok(s) => s,
            Err(e) => return down(format!("bind {listen}: {e}")),
        };
        let c2 = local.clone();
        let _ = std::thread::Builder::new()
            .name("zn-dns-corr".into())
            .spawn(move || {
                let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let _ = crate::dns_corr::run_forwarder_until(
                    std::sync::Arc::new(sock),
                    upstreams,
                    c2,
                    stop,
                );
            });
        (
            local,
            true,
            format!("observer on 127.0.0.1:{port} (upstream {upstream}; system DNS untouched)"),
            None,
            false,
        )
    }

    /// Publish a real progress stage (0..1) so the UI bar tracks backend work.
    fn set_op_progress(&mut self, kind: &str, pct: f32, label: &str) {
        self.op_progress = pct.clamp(0.0, 1.0);
        self.op_progress_label = Some(label.to_string());
        self.op_progress_kind = Some(kind.to_string());
        // A plain stage carries no override: `%` derives from the fill.
        // Callers with reserved headroom (Tor bootstrap) set
        // `op_progress_pct` explicitly right after.
        self.op_progress_pct = None;
        let _ = self.publish_snapshot();
    }

    fn clear_op_progress(&mut self) {
        self.op_progress = 0.0;
        self.op_progress_label = None;
        self.op_progress_kind = None;
        self.op_progress_pct = None;
    }

    /// One install-proof fetch through the TUN (direct client, `no_proxy`
    /// so stale proxy env can't fake a pass). `Ok(())` = traffic flowed.
    async fn fetch_carries_traffic_once() -> Result<(), String> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(12))
            .connect_timeout(std::time::Duration::from_secs(8))
            .no_proxy()
            .build()
            .map_err(|e| format!("client build: {e:#}"))?;
        let resp = client
            .get("https://api.ipify.org")
            .send()
            .await
            .map_err(|e| format!("fetch: {e:#}"))?;
        let body = resp.text().await.map_err(|e| format!("body: {e:#}"))?;
        if body.trim().is_empty() {
            return Err(String::from("empty reply body"));
        }
        Ok(())
    }

    /// Post-install proof that the system TUN actually carries traffic.
    /// Up to 3 fetches ~15s apart (~50s total): a fresh Tor circuit +
    /// tun2proxy need warm-up, and ONE 12s fetch (the old behavior) failed
    /// on slow-but-healthy tunnels — rolling straight back to SOCKS-only,
    /// which is exactly the "selected app shows the real IP" regression
    /// (no TUN left for the split to ride). Only 3 consecutive failures
    /// roll back, and the last error is reported so the cause is visible.
    async fn prove_tunnel_traffic() -> Result<(), String> {
        // Disconnect preemption: a click during the 2×15s proof sleeps must
        // free the command loop fast — poll the UI sequence between attempts.
        let seq0 = crate::disconnect_seq::current();
        let mut last_err = String::from("no attempt ran");
        for attempt in 1..=3u8 {
            if crate::disconnect_seq::changed_since(seq0) {
                return Err(String::from("cancelled — disconnect requested"));
            }
            match Self::fetch_carries_traffic_once().await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = e;
                    if attempt < 3 {
                        // Abortable 15s: 150×100ms polls so a Disconnect click
                        // breaks the sleep within ~0.1s instead of 15s.
                        for _ in 0..150 {
                            if crate::disconnect_seq::changed_since(seq0) {
                                return Err(String::from(
                                    "cancelled — disconnect requested",
                                ));
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Roll back a just-installed Tor TUN (helper + direct + user proxy),
    /// best-effort and bounded. Used when post-install verification proves
    /// the tunnel carries nothing — SOCKS stays up, only system-wide drops.
    async fn rollback_tor_tunnel(&mut self) {
        self.tor_system_route_active = false;
        self.tor_trans_active = false;
        self.tor_netns_active = false;
        #[cfg(target_os = "linux")]
        {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(8),
                tokio::task::spawn_blocking(|| {
                    crate::helper::send("tor_stop", serde_json::json!({}))
                }),
            )
            .await;
            let _ = tokio::task::spawn_blocking(|| {
                let _ = platform::stop_tor_system_tunnel();
                platform::proxy_disable_all();
            })
            .await;
        }
        #[cfg(target_os = "windows")]
        {
            let _ = platform::stop_tor_system_tunnel();
        }
    }

    /// Isolation gate (Android parity): the split allow-list is enforced
    /// AT tunnel build time, never as an async afterthought. Call right
    /// after a Tor TUN install, BEFORE any traffic proof. When no
    /// isolation is wanted returns `Ok("")` (caller runs the normal
    /// backend-fetch proof). When isolation is wanted, synchronously
    /// applies the cgroup split and verifies it is live; on ANY failure
    /// rolls the TUN straight back so a tunnel can NEVER stay up without
    /// the split. `Ok(detail)` = split live, `Err(reason)` = rolled back.
    async fn enforce_split_after_tor(&mut self) -> Result<String, String> {
        if !split_isolation_wanted() {
            return Ok(String::new());
        }
        // Disconnect preemption point: snapshot the UI sequence so a click
        // during the long settle+DNS below aborts fast (no rollback here —
        // Disconnect itself owns teardown; rolling back inline would burn
        // another 8s+ behind the queued Disconnect).
        let seq0 = crate::disconnect_seq::current();
        let apps = crate::db::get_split_apps();
        let mode = crate::db::get_split_mode();
        if apps.is_empty() {
            self.rollback_tor_tunnel().await;
            return Err(String::from(
                "isolation is on but no apps are selected — tunnel rolled back",
            ));
        }
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            tokio::task::spawn_blocking(move || {
                crate::helper::send(
                    "split_apply",
                    serde_json::json!({ "mode": mode, "apps": apps }),
                )
            }),
        )
        .await
        .unwrap_or(Ok(None))
        .unwrap_or(None);
        match reply {
            Some(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {
                let msg = v
                    .get("message")
                    .and_then(|x| x.as_str())
                    .unwrap_or("split tunneling on")
                    .to_string();
                // Verify the split is actually live (not just "replied ok").
                let live = crate::helper::send("status", serde_json::json!({}))
                    .and_then(|s| {
                        s.get("split_active").and_then(|x| x.as_bool())
                    })
                    .unwrap_or(false);
                if live {
                    tracing::info!("tor split enforced: {msg}");
                    // Isolation just went live: make sure no system-wide
                    // user-session proxy leaks Tor past the cgroup split.
                    platform::proxy_disable_all();
                    // DIRECT-PATH VERIFICATION (no silent blackholes): while
                    // the Tor TUN is up, tun2proxy takes over system DNS
                    // (resolv.conf → TUN Virtual DNS, resolved through Tor),
                    // so a full HTTPS fetch here can time out on a fresh
                    // circuit even when the split is PERFECT — the old
                    // fetch-based check rolled back good tunnels for that.
                    // Two precise gates instead:
                    // (1) instant + local: main table must still hold a
                    // physical default (route surgery verified, no waiting);
                    // (2) DNS resolves through the live stack (generous
                    // budget: first answers via fresh-circuit Tor DNS are
                    // slow; only total failure rolls back).
                    let main_routes = std::process::Command::new("ip")
                        .args(["-4", "route", "show", "table", "main"])
                        .output()
                        .ok()
                        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                        .unwrap_or_default();
                    let main_has_direct = main_routes.lines().any(|l| {
                        let t: Vec<&str> = l.split_whitespace().collect();
                        if t.first() != Some(&"default") {
                            return false;
                        }
                        // A default via a tunnel dev is NOT a direct path.
                        let mut dev = "";
                        let mut i = 0;
                        while i + 1 < t.len() {
                            if t[i] == "dev" {
                                dev = t[i + 1];
                            }
                            i += 1;
                        }
                        !(dev.is_empty()
                            || dev == "ZeroNodeTor"
                            || dev.starts_with("tun")
                            || dev.starts_with("ppp")
                            || dev.starts_with("outline")
                            || dev.starts_with("wg")
                            || dev.starts_with("znclient"))
                    });
                    if !main_has_direct {
                        tracing::warn!(
                            "split live but main table has no physical default (routes: {main_routes}) — rolling Tor+split back"
                        );
                        let _ = crate::helper::send("split_clear", serde_json::json!({}));
                        self.rollback_tor_tunnel().await;
                        return Err(String::from(
                            "split left no direct route (other apps would lose internet) — everything rolled back",
                        ));
                    }
                    // Settle for route/DNS convergence, then probe naming.
                    // Abortable (30×100ms): a Disconnect click during this
                    // settle must free the loop in ~0.1s, not 3s.
                    for _ in 0..30 {
                        if crate::disconnect_seq::changed_since(seq0) {
                            return Err(String::from("cancelled — disconnect requested"));
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                    // Abortable DNS probe: race the 20s lookup against the
                    // disconnect sequence so a click wins immediately.
                    let dns_ok = {
                        let lookup = tokio::net::lookup_host("api.ipify.org:443");
                        tokio::pin!(lookup);
                        let mut ok = false;
                        for _ in 0..200 {
                            if crate::disconnect_seq::changed_since(seq0) {
                                return Err(String::from(
                                    "cancelled — disconnect requested",
                                ));
                            }
                            match tokio::time::timeout(
                                std::time::Duration::from_millis(100),
                                &mut lookup,
                            )
                            .await
                            {
                                Ok(r) => {
                                    ok = r.map(|mut i| i.next().is_some()).unwrap_or(false);
                                    break;
                                }
                                Err(_) => continue, // 100ms slice elapsed; poll again
                            }
                        }
                        // Final drain: if slices exhausted without an answer,
                        // wait at most 1s more before calling it failed.
                        if !ok && !crate::disconnect_seq::changed_since(seq0) {
                            ok = tokio::time::timeout(
                                std::time::Duration::from_secs(1),
                                lookup,
                            )
                            .await
                            .map(|r| r.map(|mut i| i.next().is_some()).unwrap_or(false))
                            .unwrap_or(false);
                        }
                        ok
                    };
                    if dns_ok {
                        Ok(msg)
                    } else {
                        tracing::warn!(
                            "split live with direct route, but no DNS answer within 20s (main routes: {main_routes}) — rolling Tor+split back"
                        );
                        let _ = crate::helper::send("split_clear", serde_json::json!({}));
                        self.rollback_tor_tunnel().await;
                        Err(String::from(
                            "no DNS answer after split (neither direct nor tunnel DNS responds) — everything rolled back; retry once the circuit is warm",
                        ))
                    }
                } else {
                    tracing::warn!("split_apply ok but status shows inactive — rolling Tor back");
                    self.rollback_tor_tunnel().await;
                    Err(String::from(
                        "split applied but verified inactive — tunnel rolled back",
                    ))
                }
            }
            Some(v) => {
                let err = v
                    .get("error")
                    .and_then(|x| x.as_str())
                    .unwrap_or("helper error")
                    .to_string();
                tracing::warn!("tor split enforce failed ({err}) — rolling Tor back");
                self.rollback_tor_tunnel().await;
                Err(err)
            }
            None => {
                tracing::warn!("tor split enforce: helper not running — rolling Tor back");
                self.rollback_tor_tunnel().await;
                Err(String::from(
                    "helper not running — isolation cannot be enforced, tunnel rolled back",
                ))
            }
        }
    }

    /// Transparent-Tor isolation gate (Linux): redirect ONLY the selected
    /// apps into Tor's TransPort/DNSPort via cgroup + iptables. No TUN is
    /// ever started here, so there is nothing to roll back and — critically —
    /// nothing system-wide ever changes: non-selected apps keep the exact
    /// path they had at idle (same routes, same DNS, same IPv6).
    ///
    /// Returns `Ok("")` when no isolation is wanted (caller runs its normal
    /// full-tunnel path), `Ok(detail)` when transparent Tor is live,
    /// `Err(reason)` otherwise. On a helper that predates `tor_trans_apply`
    /// ("unknown command"), falls back to the legacy TUN-split gate so an
    /// unrefreshed helper keeps working instead of failing.
    async fn enforce_trans_after_tor(&mut self) -> Result<String, String> {
        if !split_isolation_wanted() {
            return Ok(String::new());
        }
        let apps = crate::db::get_split_apps();
        if apps.is_empty() {
            return Err(String::from(
                "isolation is on but no apps are selected — select an app first",
            ));
        }
        let (trans_port, dns_port) = match (self.tor_trans_port, self.tor_dns_port) {
            (Some(t), Some(d)) => (t, d),
            _ => {
                return Err(String::from(
                    "no transparent-proxy ports reserved for this session — reconnect",
                ));
            }
        };
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            tokio::task::spawn_blocking(move || {
                crate::helper::send(
                    "tor_trans_apply",
                    serde_json::json!({
                        "trans_port": trans_port,
                        "dns_port": dns_port,
                        "apps": apps,
                    }),
                )
            }),
        )
        .await
        .unwrap_or(Ok(None))
        .unwrap_or(None);
        match reply {
            Some(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {
                let msg = v
                    .get("message")
                    .and_then(|x| x.as_str())
                    .unwrap_or("transparent Tor on")
                    .to_string();
                // Verify live (not just "replied ok").
                let live = crate::helper::send("status", serde_json::json!({}))
                    .and_then(|s| s.get("trans_active").and_then(|x| x.as_bool()))
                    .unwrap_or(false);
                if live {
                    self.tor_trans_active = true;
                    tracing::info!("tor transparent isolation enforced: {msg}");
                    // Belt-and-braces: no system-wide proxy may leak Tor
                    // past the isolated set.
                    platform::proxy_disable_all();
                    // Delayed connection record (routes/rules/cgroup/DNS)
                    // into vpn-client.log — answers "what does the rest of
                    // the system look like" with data.
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
                        let diag = tokio::task::spawn_blocking(|| {
                            crate::helper::send("tor_trans_diag", serde_json::json!({}))
                        })
                        .await
                        .unwrap_or(None);
                        match diag {
                            Some(d) if d.get("diag").is_some() => {
                                tracing::info!("trans diag @+25s: {d}")
                            }
                            Some(d) => tracing::info!(
                                "trans diag @+25s: helper predates tor_trans_diag ({d})"
                            ),
                            None => {
                                tracing::warn!("trans diag @+25s: helper unreachable")
                            }
                        }
                    });
                    Ok(msg)
                } else {
                    tracing::warn!("tor_trans_apply ok but status shows inactive");
                    let _ = crate::helper::send("tor_trans_clear", serde_json::json!({}));
                    Err(String::from(
                        "transparent Tor applied but verified inactive — cleared",
                    ))
                }
            }
            Some(v) => {
                let err = v
                    .get("error")
                    .and_then(|x| x.as_str())
                    .unwrap_or("helper error")
                    .to_string();
                if err.contains("unknown command") {
                    // Old helper: transparent path unavailable. Do NOT call
                    // the legacy split gate here — it requires the TUN to
                    // already exist (tor_start first), and calling it now
                    // fails with "no active VPN tunnel" + rolls Tor back,
                    // leaving "Connected" UI with no data-plane (the zero
                    // point). Return a sentinel so the CALLER runs the
                    // legacy sequence (tor_start → split) in the right order.
                    return Err(String::from(
                        "LEGACY_HELPER_NEEDS_TUN: helper predates transparent Tor — caller must tor_start first, then split",
                    ));
                }
                tracing::warn!("transparent Tor enforce failed ({err}) — no TUN was started, nothing to roll back");
                Err(err)
            }
            None => Err(String::from(
                "helper not running — isolation cannot be enforced",
            )),
        }
    }

    /// Legacy TUN+split sequence for helpers that predate transparent Tor
    /// (`tor_trans_apply` unknown). Order matters: `tor_start` FIRST (builds
    /// the TUN so `tunnel_routes()` is non-empty), THEN `enforce_split`.
    /// Calling the split gate before `tor_start` always fails with "no
    /// active VPN tunnel" and rolls Tor back — the exact zero-point the
    /// user hit. Only used when `enforce_trans_after_tor` returns the
    /// `LEGACY_HELPER_NEEDS_TUN` sentinel; modern helpers never reach here.
    async fn legacy_tor_tun_plus_split(&mut self, socks_port: u16) -> Result<String, String> {
        let seq0 = crate::disconnect_seq::current();
        let helper_reply = crate::helper::send(
            "tor_start",
            serde_json::json!({
                "socks_port": socks_port,
                "outbound_ip": self.tor_outbound_ip.clone(),
            }),
        );
        match helper_reply {
            Some(reply) if reply.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                if crate::disconnect_seq::changed_since(seq0) {
                    // User clicked Disconnect while tor_start was in flight:
                    // do NOT install the split — Disconnect owns teardown.
                    // (No rollback here either; Disconnect cleans up.)
                    return Err(String::from("cancelled — disconnect requested"));
                }
                self.tor_system_route_active = true;
                // No user-session proxy under isolation (would leak Tor
                // past the cgroup split — same rule as the transparent path).
                match self.enforce_split_after_tor().await {
                    Ok(detail) => {
                        // Delayed connection record, same as the pre-
                        // transparent builds (answers "what does the rest of
                        // the system look like" with data).
                        tokio::spawn(async move {
                            tokio::time::sleep(std::time::Duration::from_secs(25)).await;
                            let diag = tokio::task::spawn_blocking(|| {
                                crate::helper::send("split_diag", serde_json::json!({}))
                            })
                            .await
                            .unwrap_or(None);
                            match diag {
                                Some(v) if v.get("diag").is_some() => tracing::info!(
                                    "split diag @+25s (post-legacy-enforce): {v}"
                                ),
                                Some(v) => tracing::info!(
                                    "split diag @+25s: helper predates split_diag ({v})"
                                ),
                                None => tracing::warn!("split diag @+25s: helper unreachable"),
                            }
                        });
                        Ok(detail)
                    }
                    Err(reason) => Err(reason),
                }
            }
            Some(reply) => {
                let err = reply
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("helper error")
                    .to_string();
                self.tor_system_route_active = false;
                // Bootstrap still warming (no established guards yet):
                // retry via the fast-path instead of failing hard — but only
                // while the user still wants Tor.
                let still_wants_tor = self
                    .active_connection
                    .as_ref()
                    .map(|a| a.server_id == "tor_local")
                    .unwrap_or(false);
                if err.contains("no established guard")
                    && still_wants_tor
                    && self.tor_route_attempts < 24
                {
                    self.tor_route_attempts += 1;
                    let tx2 = self.command_tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        let _ = tx2.send(ClientCommand::ApplyTorSystemRoute);
                    });
                    return Err(format!(
                        "Tor still bootstrapping ({err}) — retrying automatically"
                    ));
                }
                tracing::warn!("legacy tor_start failed: {err}");
                Err(err)
            }
            None => {
                self.tor_system_route_active = false;
                Err(String::from(
                    "helper not running — isolation cannot be enforced",
                ))
            }
        }
    }

    /// Listener check WITHOUT connecting: a bare TCP connect TO TransPort
    /// looks like a NAT loop to Tor (it logs "Possible loop in your NAT
    /// rules?"), and DNSPort on this build is UDP-only, so a TCP probe
    /// fails closed-WRONG ("Tor DNSPort not up" even though UDP serves).
    /// `ss` output parsing is honest and side-effect free (unprivileged OK).
    /// `addr` pins the expected bind (veth for netns, loopback for the
    /// transparent path) so a half-bound Tor can't pass verification.
    fn ss_has_listener(addr: &str, port: u16, udp: bool) -> bool {
        let flag = if udp { "-lun" } else { "-ltn" };
        std::process::Command::new("ss")
            .arg(flag)
            .output()
            .ok()
            .map(|o| {
                let needle = format!("{addr}:{port}");
                String::from_utf8_lossy(&o.stdout).contains(needle.as_str())
            })
            .unwrap_or(false)
    }

    /// Hard-isolation gate via network namespace (Linux, preferred): verify
    /// the pre-created `zn-iso` netns is live and Tor listens on the host
    /// veth address. Starts NOTHING system-wide (no TUN, no host routes/DNS).
    ///
    /// Returns `Ok(detail)` when verified, `Err("NETNS_FALLBACK …")` when the
    /// netns path is unavailable (caller tries transparent, then legacy),
    /// `Err(reason)` on real failure. A Disconnect click mid-verify aborts
    /// fast with the cancelled sentinel (no rollback — Disconnect owns it).
    async fn enforce_netns_after_tor(&mut self) -> Result<String, String> {
        if !split_isolation_wanted() {
            return Ok(String::new());
        }
        let seq0 = crate::disconnect_seq::current();
        if !self.tor_netns_ready {
            return Err(String::from(
                "NETNS_FALLBACK: netns not pre-created (old helper or pre-create failed)",
            ));
        }
        let (trans_port, dns_port, socks_port) =
            match (self.tor_trans_port, self.tor_dns_port, self.tor_socks_port) {
                (Some(t), Some(d), Some(s)) => (t, d, s),
                _ => {
                    return Err(String::from(
                        "NETNS_FALLBACK: no ports reserved for this session",
                    ));
                }
            };
        // Status round-trip (also distinguishes "old helper" for the caller:
        // status itself always exists, but netns_* fields are missing → None).
        let status = crate::helper::send("status", serde_json::json!({}));
        match status {
            None => Err(String::from("helper not running — isolation cannot be enforced")),
            Some(s) => {
                if s.get("netns_active").is_none() {
                    return Err(String::from(
                        "NETNS_FALLBACK: helper predates netns (needs refresh)",
                    ));
                }
                if crate::disconnect_seq::changed_since(seq0) {
                    return Err(String::from("cancelled — disconnect requested"));
                }
                // Verify Tor actually listens for the ns (host-side `ss`, no
                // connections made). Fail-closed: refuse to claim isolation
                // when Tor isn't reachable there. Each outcome is LOGGED —
                // silent plain-Errs here once cost a full day of diagnosis.
                let tcp = Self::ss_has_listener("10.200.1.1", trans_port, false);
                let udp_dns = Self::ss_has_listener("10.200.1.1", dns_port, true);
                tracing::info!(
                    "netns verify: trans TCP listen={tcp} dns UDP listen={udp_dns} (ports {trans_port}/{dns_port})"
                );
                if !tcp {
                    return Err(format!(
                        "Tor TransPort {trans_port} not listening yet — retry once bootstrap finishes"
                    ));
                }
                if !udp_dns {
                    return Err(format!(
                        "Tor DNSPort {dns_port} not listening yet — retry once bootstrap finishes"
                    ));
                }
                if crate::disconnect_seq::changed_since(seq0) {
                    return Err(String::from("cancelled — disconnect requested"));
                }
                let live = s.get("netns_active").and_then(|x| x.as_bool()).unwrap_or(false);
                if live {
                    self.tor_netns_active = true;
                    tracing::info!("tor netns isolation verified (socks {socks_port} trans {trans_port} dns {dns_port})");
                    platform::proxy_disable_all();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(25)).await;
                        let diag = tokio::task::spawn_blocking(|| {
                            crate::helper::send("netns_diag", serde_json::json!({}))
                        })
                        .await
                        .unwrap_or(None);
                        match diag {
                            Some(d) if d.get("diag").is_some() => {
                                tracing::info!("netns diag @+25s: {d}")
                            }
                            Some(d) => tracing::info!(
                                "netns diag @+25s: helper predates netns_diag ({d})"
                            ),
                            None => tracing::warn!("netns diag @+25s: helper unreachable"),
                        }
                    });
                    Ok(format!(
                        "only selected apps inside the isolated network via Tor (host untouched)"
                    ))
                } else {
                    Err(String::from(
                        "NETNS_FALLBACK: isolation network not live",
                    ))
                }
            }
        }
    }

    /// Hot fallback: transparent failed at runtime but the netns path can
    /// still work — create the ns + veth NOW, rewrite torrc with the veth
    /// binds, and SIGHUP Tor (config reload adds listeners without a full
    /// restart). Returns Ok when 10.200.1.1 listeners verify. On failure
    /// the caller arms `tor_force_netns` so the NEXT manual Connect
    /// pre-creates the netns path (connect refuses re-entry while live —
    /// no auto-restart from here).
    async fn ensure_netns_hot(&mut self) -> Result<(), String> {
        let seq0 = crate::disconnect_seq::current();
        let (trans_port, dns_port, socks_port) =
            match (self.tor_trans_port, self.tor_dns_port, self.tor_socks_port) {
                (Some(t), Some(d), Some(s)) => (t, d, s),
                _ => return Err(String::from("no ports reserved for this session")),
            };
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            tokio::task::spawn_blocking(move || {
                crate::helper::send(
                    "netns_create",
                    serde_json::json!({
                        "trans_port": trans_port,
                        "dns_port": dns_port,
                        "socks_port": socks_port,
                    }),
                )
            }),
        )
        .await
        .unwrap_or(Ok(None))
        .unwrap_or(None);
        match reply {
            Some(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {
                self.tor_netns_ready = true;
            }
            Some(v) => {
                let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("helper error");
                return Err(format!("netns hot create failed: {err}"));
            }
            None => return Err(String::from("helper not running — isolation cannot be enforced")),
        }
        if crate::disconnect_seq::changed_since(seq0) {
            return Err(String::from("cancelled — disconnect requested"));
        }
        // Rewrite torrc with the veth binds (conditional binds were skipped
        // at preselect) + SIGHUP Tor to pick them up without restarting.
        let torrc = self.paths.base_dir.join("tor-data").join("torrc");
        let mut content = std::fs::read_to_string(&torrc)
            .map_err(|e| format!("cannot read torrc for veth rebind: {e}"))?;
        if !content.contains("10.200.1.1") {
            content.push_str(&format!(
                "SocksPort 10.200.1.1:{socks_port} IsolateSOCKSAuth NoIsolateDestAddr NoIsolateDestPort\nTransPort 10.200.1.1:{trans_port}\nDNSPort 10.200.1.1:{dns_port}\n"
            ));
            std::fs::write(&torrc, content)
                .map_err(|e| format!("cannot rewrite torrc for veth rebind: {e}"))?;
        }
        let mut tor_pids = platform::find_pids_by_name("tor");
        if tor_pids.is_empty() {
            return Err(String::from("Tor process gone — reconnect to recover"));
        }
        for pid in tor_pids.drain(..) {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGHUP);
            }
        }
        // Wait ≤12s for the veth listeners (warm Tor reloads fast).
        for _ in 0..6 {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if crate::disconnect_seq::changed_since(seq0) {
                return Err(String::from("cancelled — disconnect requested"));
            }
            if Self::ss_has_listener("10.200.1.1", trans_port, false)
                && Self::ss_has_listener("10.200.1.1", dns_port, true)
            {
                tracing::info!("netns hot fallback: Tor picked up veth listeners after SIGHUP");
                return Ok(());
            }
        }
        Err(String::from(
            "Tor did not pick up veth listeners after reload — Disconnect, then Connect again (netns path will be pre-created)",
        ))
    }

    /// Isolation chain (Linux, preferred-first): transparent → netns →
    /// legacy TUN+split. Returns `(mode, detail)`. Cancelled sentinel from
    /// any stage propagates immediately (Disconnect owns teardown — never
    /// fall through to another data-plane behind a cancel).
    ///
    /// Order rationale (verified live, Oct 2026): transparent (cgroup +
    /// REDIRECT, same netns as Tor) is FIRST because it is the only path
    /// that steers ALREADY-OPEN apps — moving a running PID into the
    /// cgroup redirects its NEW connections instantly (Mullvad split-tunnel
    /// method, cgroup2 + mark; established sockets stay till reconnect).
    /// Netns is SECOND: a process can never be moved into a netns live
    /// (setns is caller-only), so it needs a fresh launch — and worse,
    /// TransPort-across-namespaces is broken by conntrack namespacing
    /// (DNAT in the client ns, Tor reading SO_ORIGINAL_DST in the host ns:
    /// Tor sees only the DNAT'd private address and rejects every
    /// connection — "Possible loop in your NAT rules?", HTTPS RC=35).
    async fn enforce_tor_isolation(&mut self, socks_port: u16) -> Result<(String, String), String> {
        match self.enforce_trans_after_tor().await {
            Ok(detail) => {
                tracing::info!("isolation chain: transparent live ({detail})");
                return Ok((String::from("transparent"), detail));
            }
            Err(e) if e.contains("cancelled — disconnect") => return Err(e),
            Err(e) if e.contains("LEGACY_HELPER_NEEDS_TUN") => {
                tracing::info!("isolation chain: old helper — legacy TUN+split fallback");
                match self.legacy_tor_tun_plus_split(socks_port).await {
                    Ok(detail) => return Ok((String::from("legacy"), detail)),
                    Err(e) => return Err(e),
                }
            }
            Err(e) => {
                tracing::warn!("isolation chain: transparent failed ({e}) — trying netns");
                // Preselect chose transparent, so no veth exists yet: build
                // it hot (ns + torrc rebind + SIGHUP). Already-preslected
                // netns sessions skip straight to enforce below.
                if !self.tor_netns_ready {
                    match self.ensure_netns_hot().await {
                        Ok(()) => {
                            tracing::info!("isolation chain: hot netns ready, enforcing");
                        }
                        Err(hot) if hot.contains("cancelled — disconnect") => return Err(hot),
                        Err(hot) => {
                            // Next manual Connect pre-creates the netns path.
                            self.tor_force_netns = true;
                            return Err(format!("transparent Tor failed ({e}); netns fallback unavailable ({hot})"));
                        }
                    }
                }
            }
        }
        match self.enforce_netns_after_tor().await {
            Ok(detail) => {
                tracing::info!("isolation chain: netns live ({detail})");
                return Ok((String::from("netns"), detail));
            }
            Err(e) if e.contains("cancelled — disconnect") => return Err(e),
            Err(e) if e.contains("NETNS_FALLBACK") => {
                tracing::info!("isolation chain: netns unavailable ({e}) — trying legacy");
            }
            Err(e) => {
                tracing::warn!("isolation chain: netns verify failed ({e}) — trying legacy");
            }
        }
        match self.legacy_tor_tun_plus_split(socks_port).await {
            Ok(detail) => Ok((String::from("legacy"), detail)),
            Err(e) => Err(e),
        }
    }

    /// Launch an app inside the `zn-iso` netns (Tor-only network). Linux only.
    /// Gathers the invoking uid/gid + desktop session env (DISPLAY/Wayland/
    /// DBus for windowing) and asks the root helper to enter the ns and drop
    /// privileges. Refuses unless a tor_local session is Connected with the
    /// netns verified live (launching into a dead ns would show a blank
    /// browser with no Tor — fail-closed with a clear message instead).
    async fn launch_netns_app(&mut self, app: &str) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = app;
            self.notice = Some(String::from("Isolated launch is Linux-only."));
            return self.publish_snapshot();
        }
        #[cfg(target_os = "linux")]
        {
            let connected = self
                .active_connection
                .as_ref()
                .map(|a| a.server_id == "tor_local" && a.phase == ConnectionPhase::Connected)
                .unwrap_or(false);
            if !connected || !self.tor_netns_active {
                self.notice = Some(String::from(
                    "Isolated network is not live. Connect Tor with app isolation first.",
                ));
                return self.publish_snapshot();
            }
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            let user = std::env::var("USER").unwrap_or_else(|_| String::from("user"));
            let home = std::env::var("HOME").unwrap_or_else(|_| format!("/home/{user}"));
            // Profile choice (Chromium single-instance law): a new instance
            // with the SAME profile hands off to the already-running outside
            // process and exits — the "VPN window shows direct IP" trap.
            // So: if YOU already have Brave open, the isolated window gets a
            // separate Tor profile. NOTE the corrected scope: this "can never
            // be moved" applies to NETNS only (setns is caller-only, and its
            // sockets are already bound outside). The PREFERRED transparent
            // (cgroup) path DOES steer already-open Brave — moving its PIDs
            // into the cgroup redirects all NEW connections instantly with
            // the main profile intact (Mullvad split-tunnel method; already-
            // established sockets stay till reconnect). Netns launch is the
            // fallback for when transparent cannot install.
            // If Brave is fully closed, the isolated launch uses your MAIN
            // profile, so bookmarks/extensions carry over into Tor.
            let brave_outside = ["brave", "brave-browser", "brave-browser-stable"]
                .iter()
                .any(|n| !platform::find_pids_by_name(n).is_empty());
            let profile = if brave_outside {
                format!("{home}/.config/brave-tor-iso")
            } else {
                format!("{home}/.config/BraveSoftware/Brave-Browser")
            };
            // Pre-create the isolated profile as OURSELVES (we own HOME).
            // The helper runs sandboxed (ProtectHome) and must never be the
            // one to shape user files — it only enters the netns + drops
            // privileges. A clear error here beats a cryptic EROFS from root.
            if let Err(e) = std::fs::create_dir_all(&profile) {
                self.notice = Some(format!(
                    "Could not prepare the isolated Brave profile ({profile}): {e}. Check disk/home permissions, then retry."
                ));
                return self.publish_snapshot();
            }
            let mut envs = Vec::new();
            for k in [
                "DISPLAY",
                "XAUTHORITY",
                "WAYLAND_DISPLAY",
                "XDG_RUNTIME_DIR",
                "DBUS_SESSION_BUS_ADDRESS",
                "XDG_SESSION_TYPE",
            ] {
                if let Ok(v) = std::env::var(k) {
                    if !v.is_empty() {
                        envs.push(format!("{k}={v}"));
                    }
                }
            }
            // XAUTHORITY fallback: relauched-from-shell GUIs often lack it in
            // environ, but Xlib defaults to ~/.Xauthority — pass it
            // explicitly so the isolated child doesn't depend on that
            // default (an empty/missing authority = invisible window).
            if !envs.iter().any(|e| e.starts_with("XAUTHORITY=")) {
                let xa = format!("{home}/.Xauthority");
                if std::path::Path::new(&xa).is_file() {
                    envs.push(format!("XAUTHORITY={xa}"));
                }
            }
            let reply = crate::helper::send(
                "netns_launch",
                serde_json::json!({
                    "uid": uid,
                    "gid": gid,
                    "user": user,
                    "home": home,
                    "app": app,
                    "profile": profile,
                    "extra_args": [],
                    "env": envs,
                }),
            );
            match reply {
                Some(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {
                    let raw = v.get("message").and_then(|x| x.as_str()).unwrap_or("launched");
                    let mut msg = raw.to_string();
                    if let Some(first) = msg.get(..1) {
                        msg.replace_range(..1, &first.to_uppercase());
                    }
                    self.notice = Some(if brave_outside {
                        format!(
                            "{msg}. Use that Brave window for Tor (separate Tor profile — your open windows stay direct because live processes can never be moved into isolation; close all Brave windows first to browse your main profile via Tor). Everything else stays direct."
                        )
                    } else {
                        format!(
                            "{msg}. That Brave window uses your main profile, fully via Tor; everything else stays direct."
                        )
                    });
                }
                Some(v) => {
                    let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("helper error");
                    self.notice = Some(format!("Could not launch isolated Brave: {err}"));
                }
                None => {
                    self.notice = Some(String::from("Helper not running — cannot launch isolated app."));
                }
            }
            self.publish_snapshot()
        }
    }

    /// Close every running Brave window (gentle SIGTERM to OUR OWN processes
    /// only — never SIGKILL, never another user's) and reopen Brave with the
    /// MAIN profile inside the Tor-only netns. Why this exists: a process can
    /// never be moved into a netns live (setns is caller-only and its sockets
    /// are already bound outside), so an already-open Brave can only reach
    /// Tor by being reborn inside. System-wide VPN looks different because
    /// it changes the WORLD (default route/DNS) around existing sockets —
    /// every new page load opens fresh sockets that follow the new route;
    /// a netns instead requires living in the other world from birth.
    async fn restart_netns_brave(&mut self) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            self.notice = Some(String::from("Isolated restart is Linux-only."));
            return self.publish_snapshot();
        }
        #[cfg(target_os = "linux")]
        {
            let connected = self
                .active_connection
                .as_ref()
                .map(|a| a.server_id == "tor_local" && a.phase == ConnectionPhase::Connected)
                .unwrap_or(false);
            if !connected || !self.tor_netns_active {
                self.notice = Some(String::from(
                    "Isolated network is not live. Connect Tor with app isolation first.",
                ));
                return self.publish_snapshot();
            }
            const ALIASES: &[&str] = &["brave", "brave-browser", "brave-browser-stable"];
            let any_running = ALIASES
                .iter()
                .any(|n| !platform::find_pids_by_name(n).is_empty());
            if !any_running {
                // Nothing to close — a plain launch already uses the main
                // profile in this state.
                return self.launch_netns_app("brave").await;
            }
            self.notice = Some(String::from(
                "Closing Brave windows (tabs will restore)…",
            ));
            self.set_op_progress("restart", 0.3, "Closing Brave…");
            // Gentle SIGTERM to our own Brave processes only.
            for name in ALIASES {
                for pid in platform::find_pids_by_name(name) {
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGTERM);
                    }
                }
            }
            // Wait up to 6s for a clean exit (no SIGKILL: it is the user's
            // browser — a survivor means "close it manually", never data loss).
            let mut gone = false;
            for _ in 0..12 {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                gone = !ALIASES
                    .iter()
                    .any(|n| !platform::find_pids_by_name(n).is_empty());
                if gone {
                    break;
                }
            }
            self.clear_op_progress();
            if !gone {
                self.notice = Some(String::from(
                    "Some Brave windows are still open — close them manually, then use 'Launch Brave via Tor'. (Your tabs are safe; nothing was force-closed.)",
                ));
                return self.publish_snapshot();
            }
            self.notice = Some(String::from(
                "Brave closed — reopening your main profile inside the Tor-only network…",
            ));
            let _ = self.publish_snapshot();
            self.launch_netns_app("brave").await
        }
    }

    /// Shared Tor-connected epilogue: complete + fade the progress bar,
    /// then refine the exit card only when it is still unknown (bounded,
    /// generation-checked so a queued Disconnect always wins).
    async fn finish_tor_connected(&mut self) -> Result<()> {
        self.set_op_progress("connect", 1.0, "Tor active");
        let _ = self.publish_snapshot();
        self.clear_op_progress();

        // The exit card already carries TorConnected's GeoIP in the common
        // case — skip the redundant re-resolve (it costs 10s+ through fresh
        // Tor and is the main "slow vs Android" gap: Android marks usable
        // at circuit-built and refines async). Only refresh when we have no
        // exit yet, bounded.
        let need_exit = self
            .active_connection
            .as_ref()
            .map(|a| a.server_id == "tor_local" && a.tor_exit_info.is_none())
            .unwrap_or(false);
        if need_exit {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(20),
                self.refresh_public_ip_after_tunnel(),
            )
            .await;
            // A queued Disconnect during that wait wins: never publish
            // "connected" over a dead session.
            if self.tor_session_gen != self.connect_generation {
                return self.publish_snapshot();
            }
        }
        let _ = self.publish_snapshot();
        Ok(())
    }

    /// Fire one connection-geo scan on the shared runtime. Results (plus the
    /// evolved cache) come back as `ClientCommand::ConnGeoDone`. Overlap is
    /// prevented by `conn_geo_scanning`.
    fn kick_conn_geo_scan(&mut self) {
        if self.conn_geo_scanning {
            return;
        }
        self.conn_geo_scanning = true;
        let geoip = self.geoip.clone();
        // Shared cross-scan cache (B7): the task locks it per lookup instead
        // of cloning the whole map in and shipping it back out every scan.
        let cache = self.conn_geo_cache.clone();
        let dns_corr = self.dns_corr.clone();
        let dns_scoped = self.dns_scoped.clone();
        let import_resolver_names = self.dns_corr_active && self.dns_via_helper;
        let tx = self.command_tx.clone();
        let sni = self.sni.clone();
        tokio::spawn(async move {
            // ONE helper export per scan (was five full multi-MB round-trips):
            // fetched off the select-loop thread with a short ceiling, then
            // fanned to every importer from the single parsed reply (B1).
            let export = tokio::time::timeout(
                std::time::Duration::from_secs(8),
                tokio::task::spawn_blocking(|| {
                    crate::helper::send_with_timeout(
                        "dns_export",
                        serde_json::json!({}),
                        std::time::Duration::from_secs(8),
                    )
                }),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten();
            if let Some(reply) = export.as_ref() {
                if reply.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                    // Mirror the helper's live names into our correlator
                    // (root helper owns the forwarder; GUI unprivileged).
                    if import_resolver_names {
                        Self::import_helper_dns_names(dns_corr.clone(), reply);
                        Self::import_helper_dns_scoped(dns_scoped.clone(), reply);
                    }
                    // Passive DNS observation works whatever the resolver is.
                    Self::import_helper_observed(dns_corr.clone(), dns_scoped.clone(), reply);
                    // Root-owned sockets (sshd, DHCP, …) named by the sweep.
                    Self::import_helper_owners(reply);
                    // Captured ClientHello names (exact hostname per socket).
                    Self::import_helper_sni(sni.clone(), reply);
                }
            }
            // Scan inputs taken AFTER the import so this scan sees the
            // freshest names (same order as the old pre-kick imports).
            // Cheap clones of the best live domains — never hold the lock
            // through async PTR/geo I/O.
            let dns_names = dns_corr
                .lock()
                .map(|c| c.best_names(2048))
                .unwrap_or_default();
            let scoped = dns_scoped.lock().map(|t| t.snapshot()).unwrap_or_default();
            // Inner join: a panicking scan must still report Done, or the
            // in-flight flag sticks forever and scanning silently stops.
            let scan_cache = cache.clone();
            let scan = match tokio::task::spawn(async move {
                crate::conn_geo::scan_and_resolve(
                    geoip.as_ref(),
                    &scan_cache,
                    &dns_names,
                    &scoped,
                    Some(&sni),
                )
                .await
            })
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("conn scan task failed: {e}");
                    crate::conn_geo::ScanResult::default()
                }
            };
            // One-line ledger per scan (goes to vpn-client.log): pins,
            // unplaced, and top processes — the ground truth when the UI
            // is in doubt.
            {
                use std::collections::HashMap;
                let mut procs: HashMap<&str, usize> = HashMap::new();
                for d in &scan.dots {
                    for c in &d.conns {
                        *procs.entry(c.process.as_str()).or_default() += 1;
                    }
                }
                for c in &scan.unresolved {
                    *procs.entry(c.process.as_str()).or_default() += 1;
                }
                let mut top: Vec<(&str, usize)> = procs.into_iter().collect();
                top.sort_by(|a, b| b.1.cmp(&a.1));
                top.truncate(8);
                let totals = cache
                    .lock()
                    .map(|c| {
                        (
                            c.domain_sni_total,
                            c.domain_ptr_total,
                            c.domain_dns_total,
                            c.domain_none_total,
                            c.hint_hit_total,
                        )
                    })
                    .unwrap_or((0, 0, 0, 0, 0));
                tracing::info!(
                    "conn scan: {} pins ({} stored conns) + {} unplaced; flows new={} repeat={}; domain sni={} ptr={} dns={} none={}; hint_hits={}; top: {:?}",
                    scan.dots.len(),
                    scan.dots.iter().map(|d| d.conns.len()).sum::<usize>(),
                    scan.unresolved.len(),
                    scan.flows_new,
                    scan.flows_repeat,
                    totals.0,
                    totals.1,
                    totals.2,
                    totals.3,
                    totals.4,
                    top
                );
            }
            let _ = tx.send(ClientCommand::ConnGeoDone {
                dots: scan.dots,
                unresolved: scan.unresolved,
                all: scan.all,
            });
        });
    }

    /// Fold one scan's live connections into the full-session ledger:
    /// existing flows keep `first_seen` and refresh `last_seen`; flows
    /// missing from this scan are marked ended but stay listed. Bounded
    /// (oldest ended evicted first) so a long session can't grow forever.
    fn merge_conn_session(&mut self, all: Vec<vpn_suite_core::model::ConnGeoConn>) {
        const SESSION_CAP: usize = 4000;
        let now = unix_now();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for mut c in all {
            let mut key = c.id.clone();
            if key.is_empty() {
                key = format!(
                    "{}-{}-{}-{}",
                    c.proto.as_str().to_lowercase(),
                    c.local_port,
                    c.remote_ip,
                    c.remote_port,
                );
            }
            let first_seen = self
                .conn_geo_session
                .get(&key)
                .map(|e| e.first_seen_unix)
                .filter(|v| *v > 0)
                .unwrap_or(now);
            c.first_seen_unix = first_seen;
            c.last_seen_unix = now;
            c.active = true;
            seen.insert(key.clone());
            self.conn_geo_session.insert(key, c);
        }
        for (key, c) in self.conn_geo_session.iter_mut() {
            if !seen.contains(key) {
                c.active = false;
            }
        }
        if self.conn_geo_session.len() > SESSION_CAP {
            let mut ended: Vec<(String, u64)> = self
                .conn_geo_session
                .iter()
                .filter(|(_, c)| !c.active)
                .map(|(k, c)| (k.clone(), c.last_seen_unix))
                .collect();
            ended.sort_by_key(|(_, t)| *t);
            for (key, _) in ended {
                if self.conn_geo_session.len() <= SESSION_CAP {
                    break;
                }
                self.conn_geo_session.remove(&key);
            }
        }
        self.conn_geo_session_sorted = None;
        self.conn_geo_generation = self.conn_geo_generation.wrapping_add(1);
    }

    fn notify_ui(&self) {
        if let Some(cb) = &self.on_wake_ui {
            cb();
        }
    }

    fn send_event_result(&self, event: ClientEvent) -> std::result::Result<(), std::sync::mpsc::SendError<ClientEvent>> {
        self.event_tx.send(event)?;
        self.notify_ui();
        Ok(())
    }

    fn send_event(&self, event: ClientEvent) -> bool {
        let ok = self.send_event_result(event).is_ok();
        if ok {
            self.notify_ui();
        }
        ok
    }

    fn publish_snapshot(&mut self) -> Result<()> {
        crate::performance::bump(&crate::performance::PERF.snapshots);
        // Sorted server list: rebuilt only when discovery/cooldowns change,
        // then Arc-shared with every snapshot (B3 — no per-publish clone).
        let servers = match self.servers_sorted.clone() {
            Some(s) => s,
            None => {
                let mut v = self.servers.values().cloned().collect::<Vec<_>>();
                v.sort_by(|left, right| {
                    right
                        .online
                        .cmp(&left.online)
                        .then_with(|| left.name.cmp(&right.name))
                });
                let arc = Arc::new(v);
                self.servers_sorted = Some(arc.clone());
                arc
            }
        };
        // Local-server selection: TOML + interface query at most once per
        // 60 s (and instantly after a save), not on every publish (B4).
        let (local_server_selected_ipv4, local_server_selected_ipv6) = {
            let now = unix_now();
            let fresh = self
                .local_selection_cache
                .as_ref()
                .map(|(t, _, _)| now.saturating_sub(*t) < 60)
                .unwrap_or(false);
            if fresh {
                let (_, v4, v6) = self.local_selection_cache.as_ref().unwrap();
                (v4.clone(), v6.clone())
            } else {
                let sel = self.read_local_server_selection().unwrap_or_default();
                self.local_selection_cache = Some((now, sel.0.clone(), sel.1.clone()));
                sel
            }
        };

        // Full-session ledger, live entries first (freshest wins inside a
        // group) so the app → domain → IP hierarchy comes out deterministic.
        // Sorted once per scan change, then Arc-shared (B3): publishing no
        // longer deep-clones up to 4 000 rows every 5 s.
        let conn_geo_session = match self.conn_geo_session_sorted.clone() {
            Some(s) => s,
            None => {
                let mut v = self
                    .conn_geo_session
                    .values()
                    .cloned()
                    .collect::<Vec<_>>();
                v.sort_by(|a, b| {
                    b.active
                        .cmp(&a.active)
                        .then_with(|| b.last_seen_unix.cmp(&a.last_seen_unix))
                        .then_with(|| a.process.cmp(&b.process))
                });
                let arc = Arc::new(v);
                self.conn_geo_session_sorted = Some(arc.clone());
                arc
            }
        };

        self.send_event_result(ClientEvent::Snapshot(ClientSnapshot {
            servers,
            active_connection: self.active_connection.clone(),
            notice: self.notice.clone(),
            last_refresh_unix: unix_now(),
            local_server_active: self.local_server_active,
            local_server_peers: self.local_server_peers,
            local_server_port: self.local_server_port,
            local_server_public_key: self.local_server_public_key.clone(),
            local_server_selected_ipv4,
            local_server_selected_ipv6,
            // Surface the user's real public IP (NOT through Tor) so the
            // right-pane "Your IP Details" card can render the moment the
            // UI wakes up — and keep rendering through every refresh.
            local_ip_info: self.local_ip_info.clone(),
            local_ip_refresh_unix: self.local_ip_refresh_unix,
            // Whether `apply_tor_system_route()` has actually brought the
            // Wintun tunnel up. The Tor card shows "ACTIVE" / "OFF" based
            // on this and gates the Enable/Disable button.
            tor_system_route_active: self.tor_system_route_active,
            tor_trans_active: self.tor_trans_active,
            tor_netns_active: self.tor_netns_active,
            tor_socks_port: self.tor_socks_port,
            op_progress: self.op_progress,
            op_progress_label: self.op_progress_label.clone(),
            op_progress_kind: self.op_progress_kind.clone(),
            op_progress_pct: self.op_progress_pct,
            globe_pan_token: self.globe_pan_token,
            ipdb_installed_bytes: self.ipdb_size,
            conn_geo_dots: self.conn_geo_dots.clone(),
            conn_geo_unresolved: self.conn_geo_unresolved.clone(),
            conn_geo_session,
            conn_geo_generation: self.conn_geo_generation,
            conn_geo_enabled: crate::db::get_conn_geo_enabled(),
            conn_dns_active: self.dns_corr_active,
            conn_dns_note: self.dns_corr_note.clone(),
            dns_provider: crate::db::get_dns_provider(),
            dns_encrypted: crate::db::get_dns_encrypted(),
            dns_custom: crate::db::get_dns_custom(),
            dns_takeover: self.dns_takeover,
            dns_takeover_error: self.dns_takeover_error.clone(),
            dns_queries: self.dns_queries,
            dns_answered: self.dns_answered,
            dns_failed: self.dns_failed,
            dns_scoped_names: self.dns_scoped_names,
            dns_block_secure_dns: crate::db::get_dns_block_secure_dns(),
            dns_bypass_blocked: self.dns_bypass_blocked,
            dns_bypass_error: self.dns_bypass_error.clone(),
            conn_sni_active: self.sni_active,
            conn_sni_count: self.sni_count,
            dns_resolver_tap: self.dns_resolver_tap,
            dns_resolver_events: self.dns_resolver_events,
            browser_policy: self.browser_policy,
            browser_policy_note: self.browser_policy_note.clone(),
            conn_dns_names: self
                .dns_corr
                .lock()
                .map(|c| c.entry_count())
                .unwrap_or(0),
            conn_geo_interval_min: crate::db::get_conn_geo_interval_min(),
            conn_geo_live: crate::db::get_conn_geo_live(),
            conn_geo_updated_unix: self.conn_geo_last_scan_unix,
            auto_ip_enabled: crate::db::get_auto_ip_enabled(),
            auto_ip_interval_min: crate::db::get_auto_ip_interval_min(),
            auto_ip_on_startup: crate::db::get_auto_ip_on_startup(),
        }))?;
        Ok(())
    }

    fn persist_client_state(&mut self) -> Result<()> {
        self.client_state.last_active_connection = self.active_connection.clone();
        save_client_state(&self.paths, &self.client_state)
    }

    fn read_local_server_selection(&self) -> Result<(Vec<String>, Vec<String>)> {
        let paths = server_paths()?;
        let config = load_or_create_server_config(&paths, &server_bootstrap_options())?;
        let net_info = HostNetInfo::query();
        Ok((
            net_info.effective_selected_global_ipv4(&config.selected_global_ipv4),
            net_info.effective_selected_global_ipv6(&config.selected_global_ipv6),
        ))
    }

    fn save_local_server_selection(
        &mut self,
        selected_ipv4: Vec<String>,
        selected_ipv6: Vec<String>,
    ) -> Result<()> {
        let paths = server_paths()?;
        let mut config = load_or_create_server_config(&paths, &server_bootstrap_options())?;
        let net_info = HostNetInfo::query();
        config.selected_global_ipv4 = selected_ipv4
            .into_iter()
            .filter(|ip| net_info.global_ipv4.iter().any(|candidate| candidate == ip))
            .collect();
        config.selected_global_ipv6 = selected_ipv6
            .into_iter()
            .filter(|ip| net_info.global_ipv6.iter().any(|candidate| candidate == ip))
            .collect();
        config.selected_global_ipv4.sort();
        config.selected_global_ipv4.dedup();
        config.selected_global_ipv6.sort();
        config.selected_global_ipv6.dedup();
        save_server_config(&paths, &config)?;
        self.local_selection_cache = None;

        self.notice = Some(format!(
            "Saved server address selection: {} IPv4 / {} IPv6 selected.",
            config.selected_global_ipv4.len(),
            config.selected_global_ipv6.len()
        ));
        Ok(())
    }

    fn prepare_local_server_config_for_start(&mut self) -> Result<bool> {
        let paths = server_paths()?;
        let mut config = load_or_create_server_config(&paths, &server_bootstrap_options())?;
        let net_info = HostNetInfo::query();
        if !net_info.has_global_connectivity() {
            self.notice = Some(String::from(
                "No global/public IPv4 or IPv6 address was detected on this machine. Local/LAN addresses are not allowed for server hosting.",
            ));
            return Ok(false);
        }

        let selected_ipv4 = net_info.effective_selected_global_ipv4(&config.selected_global_ipv4);
        let selected_ipv6 = net_info.effective_selected_global_ipv6(&config.selected_global_ipv6);
        if selected_ipv4.is_empty() && selected_ipv6.is_empty() {
            self.notice = Some(String::from(
                "No public IPv4 or IPv6 address is selected for hosting. Open Settings on the hosting card and select at least one global address.",
            ));
            return Ok(false);
        }

        config.selected_global_ipv4 = selected_ipv4;
        config.selected_global_ipv6 = selected_ipv6;
        self.local_server_port = config.listen_port;
        self.local_server_public_key = config.wireguard_keys.public_key.clone();
        save_server_config(&paths, &config)?;
        Ok(true)
    }

    async fn handle_command(&mut self, command: ClientCommand) -> Result<()> {
        match command {
            ClientCommand::RefreshNow => self.refresh().await,
            ClientCommand::AddHost(host) => {
                if looks_like_wireguard_public_key(&host) {
                    self.notice = Some(String::from(
                        "That looks like a WireGuard public key, not a host or IP address. Use one of the server endpoint addresses shown on the hosting panel instead.",
                    ));
                    return self.publish_snapshot();
                }
                if !self.config.known_hosts.iter().any(|known| known == &host) {
                    self.config.known_hosts.push(host.clone());
                    save_client_config(&self.paths, &self.config)?;
                    self.notice = Some(format!("Saved manual host {host}."));
                }
                self.refresh().await
            }
            ClientCommand::ApplyTunnel => self.apply_kernel_tunnel().await,
            ClientCommand::RemoveTunnel => self.remove_kernel_tunnel(),
            ClientCommand::Connect {
                server_id,
                endpoint,
                server_name,
                password,
                protocol,
            } => {
                self.connect_to_server(server_id, endpoint, server_name, password, protocol)
                    .await
            }
            ClientCommand::ConnectOvpnFile {
                id,
                username,
                password,
            } => self.connect_to_ovpn_file(id, username, password).await,
            ClientCommand::ConnectSelectedOvpn {
                username,
                password,
            } => {
                if let Some(id) = crate::db::get_selected_ovpn_id() {
                    self.connect_to_ovpn_file(id, username, password).await
                } else if let Some(first) = crate::db::get_ovpn_configs()
                    .ok()
                    .and_then(|c| c.into_iter().next())
                {
                    self.connect_to_ovpn_file(first.id, username, password).await
                } else {
                    self.notice = Some(String::from(
                        "No OpenVPN server selected. Import a .ovpn profile first.",
                    ));
                    self.publish_snapshot()
                }
            }
            ClientCommand::EnrichOvpnProfile(id) => self.enrich_ovpn_profile(id).await,
            ClientCommand::EnsureOpenVpnBinary => {
                match crate::ovpn::ensure_openvpn_exe().await {
                    Ok(path) => {
                        self.notice =
                            Some(format!("OpenVPN ready: {}", path.display()));
                    }
                    Err(error) => {
                        self.notice = Some(format!("OpenVPN setup: {error:#}"));
                    }
                }
                self.publish_snapshot()
            }
            ClientCommand::ConnectWireGuard { id } => self.connect_to_wireguard(id).await,
            ClientCommand::EnrichWgProfile(id) => self.enrich_wg_profile(id).await,
            ClientCommand::ConnectPptp { id } => self.connect_to_pptp(id).await,
            ClientCommand::ConnectOutline { id, system_wide } => {
                self.connect_to_outline(id, system_wide).await
            }
            ClientCommand::EnrichOutlineProfile(id) => self.enrich_outline_profile(id).await,
            ClientCommand::ConnectProxy {
                id,
                system_wide,
                password,
            } => self.connect_to_proxy(id, system_wide, password).await,
            ClientCommand::EnrichProxyProfile(id) => self.enrich_proxy_profile(id).await,
            ClientCommand::ConnectTor => self.connect_to_tor().await,
            ClientCommand::ApplyTorSystemRoute => self.apply_tor_system_route().await,
            ClientCommand::RemoveTorSystemRoute => self.remove_tor_system_route().await,
            ClientCommand::ApplySplitTunnel { mode, apps } => {
                // Off the select loop + bounded: a slow helper must never
                // wedge the backend (that froze the whole UI mid-click).
                let reply = tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    tokio::task::spawn_blocking(move || {
                        crate::helper::send(
                            "split_apply",
                            serde_json::json!({ "mode": mode, "apps": apps }),
                        )
                    }),
                )
                .await
                .unwrap_or(Ok(None))
                .unwrap_or(None);
                match reply {
                    Some(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {
                        let msg = v
                            .get("message")
                            .and_then(|x| x.as_str())
                            .unwrap_or("split tunneling on");
                        // Logged (not just noticed): the placed-process count
                        // here is the ground truth for isolation adherence.
                        tracing::info!("split apply ok: {msg}");
                        self.notice = Some(msg.to_string());
                        // Isolation just went live: drop any system-wide
                        // user-session proxy set at connect time (Tor/proxy
                        // flows set it before the split lands). Otherwise
                        // NON-selected GTK apps would keep leaking into the
                        // tunnel past the cgroup split. TUN still covers the
                        // selected apps at L3.
                        if split_isolation_wanted() {
                            platform::proxy_disable_all();
                        }
                    }
                    Some(v) => {
                        let err = v
                            .get("error")
                            .and_then(|x| x.as_str())
                            .unwrap_or("helper error");
                        self.notice = Some(format!("Split tunneling: {err}"));
                    }
                    None => {
                        self.notice =
                            Some(String::from("Split tunneling: helper not running"));
                    }
                }
                let _ = self.publish_snapshot();
                Ok(())
            }
            ClientCommand::ClearSplitTunnel => {
                let r = crate::helper::send("split_clear", serde_json::json!({}));
                tracing::info!("split clear sent: {}", r.is_some());
                Ok(())
            }
            ClientCommand::LaunchIsolatedApp { app } => {
                self.launch_netns_app(&app).await
            }
            ClientCommand::RestartIsolatedApp => {
                self.restart_netns_brave().await
            }
            ClientCommand::SetTorIsolationMode(mode) => {
                crate::db::set_tor_isolation_mode(&mode);
                self.notice = Some(if mode == "apps" {
                    String::from(
                        "Tor isolation: selected apps via SOCKS5 (system-wide route off).",
                    )
                } else {
                    String::from(
                        "Tor isolation: whole PC (system-wide Wintun route when enabled).",
                    )
                });
                let _ = self.send_event_result(ClientEvent::ReloadTorApps);
                self.publish_snapshot()
            }
            ClientCommand::LaunchTorIsolatedApp(id) => {
                self.launch_tor_isolated_app(id).await
            }
            ClientCommand::SetConnGeoEnabled(on) => {
                crate::db::set_conn_geo_enabled(on);
                if !on {
                    self.conn_geo_dots = Arc::new(Vec::new());
                    self.conn_geo_unresolved = Arc::new(Vec::new());
                    self.conn_geo_generation = self.conn_geo_generation.wrapping_add(1);
                } else {
                    // Enabled: scan immediately instead of waiting for the tick.
                    self.conn_geo_last_scan_unix = 0;
                    self.kick_conn_geo_scan();
                }
                self.publish_snapshot()
            }
            ClientCommand::SetBrowserPolicy(on) => {
                crate::db::set_browser_policy(on);
                self.apply_browser_policy(on);
                self.publish_snapshot()
            }
            ClientCommand::SetConnDns(on) => {
                crate::db::set_conn_dns_enabled(on);
                if on && !self.dns_corr_active {
                    // Retry/activate: helper-owned when unprivileged.
                    let (corr, active, note, backup, via_helper) = Self::start_dns_corr();
                    self.dns_corr = corr;
                    self.dns_corr_active = active;
                    self.dns_via_helper = via_helper;
                    self.dns_corr_note = note;
                    self.resolv_backup = backup;
                    return self.publish_snapshot();
                }
                if !on {
                    // Nothing rerouted (takeover disabled), so nothing to
                    // restore — just mark down. Helper-owned collectors stop
                    // via quit; the observer socket is harmless idle.
                    let _ = self.resolv_backup.take();
                    self.dns_corr_active = false;
                    self.dns_corr_note = String::from("off in Settings");
                }
                self.publish_snapshot()
            }
            ClientCommand::SetDnsPlan {
                provider,
                encrypted,
                custom,
                takeover,
                block_secure_dns,
            } => {
                crate::db::set_dns_provider(&provider);
                crate::db::set_dns_encrypted(encrypted);
                crate::db::set_dns_custom(&custom);
                crate::db::set_dns_takeover(takeover);
                crate::db::set_dns_block_secure_dns(block_secure_dns);
                // The helper owns the resolver (root): it binds port 53 and
                // installs the redirect. Bounded call — a stuck helper must
                // not wedge the backend.
                let params = serde_json::json!({
                    "provider": provider,
                    "encrypted": encrypted,
                    "custom": custom.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect::<Vec<_>>(),
                    "takeover": takeover,
                    "block_secure_dns": block_secure_dns,
                });
                let reply = tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    tokio::task::spawn_blocking(move || {
                        crate::helper::send("dns_configure", params)
                    }),
                )
                .await
                .unwrap_or(Ok(None))
                .unwrap_or(None);
                match reply {
                    Some(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {
                        let note = v
                            .get("note")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();
                        self.dns_corr_note = note.clone();
                        self.dns_corr_active = true;
                        self.dns_via_helper = true;
                    }
                    Some(v) => {
                        let err = v
                            .get("error")
                            .and_then(|x| x.as_str())
                            .unwrap_or("helper refused")
                            .to_string();
                        self.dns_corr_note = format!("DNS setup failed: {err}");
                        self.dns_corr_active = false;
                    }
                    None => {
                        self.dns_corr_note =
                            String::from("helper unreachable — DNS unchanged");
                    }
                }
                self.refresh_dns_status().await;
                self.publish_snapshot()
            }
            ClientCommand::DnsRestoreSystem => {
                crate::db::set_dns_takeover(false);
                let _ = tokio::task::spawn_blocking(|| {
                    crate::helper::send("dns_takeover_off", serde_json::json!({}))
                })
                .await;
                self.dns_corr_note = String::from("system DNS restored");
                self.refresh_dns_status().await;
                self.publish_snapshot()
            }
            ClientCommand::RelaunchElevated => {
                #[cfg(target_os = "linux")]
                {
                    match platform::relaunch_elevated_with_args(&[]) {
                        Ok(()) => {
                            self.notice = Some(String::from(
                                "Accepted — restarting elevated (pkexec)…",
                            ));
                            let _ = self.publish_snapshot();
                            platform::exit_after_relaunch();
                        }
                        Err(error) => {
                            self.notice = Some(format!(
                                "Elevation needs administrator ({error:#}). Authenticate via pkexec or run with sudo."
                            ));
                            return self.publish_snapshot();
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    self.notice = Some(String::from("Elevation is automatic on this OS."));
                    self.publish_snapshot()
                }
            }
            ClientCommand::SetConnGeoIntervalMin(min) => {
                crate::db::set_conn_geo_interval_min(min);
                self.publish_snapshot()
            }
            ClientCommand::RefreshConnGeo => {
                self.conn_geo_last_scan_unix = 0;
                self.kick_conn_geo_scan();
                Ok(())
            }
            ClientCommand::SetAutoIpEnabled(on) => {
                crate::db::set_auto_ip_enabled(on);
                if on {
                    // Enabled: refresh now instead of waiting for the gate.
                    self.auto_ip_last_unix = 0;
                    if let Err(error) = self.refresh_local_ip().await {
                        self.notice = Some(format!("Local IP refresh failed: {error:#}"));
                    }
                }
                self.publish_snapshot()
            }
            ClientCommand::SetAutoIpIntervalMin(min) => {
                crate::db::set_auto_ip_interval_min(min);
                self.publish_snapshot()
            }
            ClientCommand::SetAutoIpOnStartup(on) => {
                crate::db::set_auto_ip_on_startup(on);
                self.publish_snapshot()
            }
            ClientCommand::ConnGeoDone { dots, unresolved, all } => {
                self.conn_geo_scanning = false;
                // Disabled mid-scan: keep the cache, drop the pins.
                if crate::db::get_conn_geo_enabled() {
                    self.merge_conn_session(all);
                    self.conn_geo_dots = Arc::new(dots);
                    self.conn_geo_unresolved = Arc::new(unresolved);
                    self.conn_geo_last_scan_unix = unix_now();
                }
                self.publish_snapshot()
            }
            ClientCommand::ShowMainWindow => {
                if let Some(cb) = &self.on_show_window {
                    cb();
                }
                tracing::info!("ShowMainWindow: tray requested restore");
                Ok(())
            }
            ClientCommand::QuitApp | ClientCommand::SignalQuit => {
                self.teardown_and_quit().await
            }
            ClientCommand::RefreshLocalIp => {
                if let Err(error) = self.refresh_local_ip().await {
                    self.notice = Some(format!("Local IP refresh failed: {error:#}"));
                }
                self.publish_snapshot()
            }
            ClientCommand::GeoIpReady(stack) => {
                self.geoip = Some(stack);
                Ok(())
            }
            ClientCommand::IpDbInstalled { bytes } => {
                self.ipdb_size = Some(bytes);
                self.notice = Some(format!(
                    "Offline IP database installed ({:.0} MB) and enabled.",
                    bytes as f64 / 1_048_576.0
                ));
                // Reopen the stack from disk (city edition preferred now).
                let geo_dir = self.paths.base_dir.join("geoip");
                if let Some(stack) = crate::tor_geo::try_open_geoip_stack(&geo_dir) {
                    self.geoip = Some(stack);
                }
                self.publish_snapshot()
            }
            ClientCommand::IpDbFailed(message) => {
                self.notice = Some(format!("IP database download failed: {message}"));
                self.publish_snapshot()
            }
            ClientCommand::IpDbRemoved => {
                let geo_dir = self.paths.base_dir.join("geoip");
                match vpn_suite_core::geoip::remove_ipdb_addon(&geo_dir) {
                    Ok(()) => {
                        self.ipdb_size = None;
                        self.notice = Some(String::from(
                            "Offline IP database removed — back to online lookups.",
                        ));
                    }
                    Err(e) => {
                        self.notice =
                            Some(format!("Could not remove database: {e:#}"));
                    }
                }
                if let Some(stack) = crate::tor_geo::try_open_geoip_stack(&geo_dir) {
                    self.geoip = Some(stack);
                }
                self.publish_snapshot()
            }
            ClientCommand::TorConnected { ip, country, socks_port, exit_info } => {
                // Stale-worker guard: the bootstrap thread that sent this may
                // belong to a previous session (user hit Disconnect/Cancel,
                // which bumps the generation). Only the CURRENT generation
                // may drive tunnel bring-up — otherwise a dead session
                // resurrects the TUN after Disconnect ("disconnect does
                // nothing").
                if self.tor_session_gen != self.connect_generation
                    || self.tor_socks_port != Some(socks_port)
                {
                    tracing::warn!(
                        "ignoring stale TorConnected for port {socks_port} (gen {} vs {})",
                        self.tor_session_gen,
                        self.connect_generation
                    );
                    return self.publish_snapshot();
                }
                if self
                    .active_connection
                    .as_ref()
                    .map(|a| a.server_id != "tor_local")
                    .unwrap_or(true)
                {
                    tracing::warn!(
                        "ignoring TorConnected for port {socks_port}: no live tor_local session"
                    );
                    return self.publish_snapshot();
                }
                self.tor_socks_port = Some(socks_port);
                if let Some(active) = &mut self.active_connection {
                    if active.server_id == "tor_local" {
                        active.phase = ConnectionPhase::Connected;
                        // Prefer a real exit IP over the local SOCKS endpoint.
                        if !ip.is_empty() && ip != "Unknown IP" {
                            active.endpoint = ip.clone();
                        }
                        // Prefer ISO from full exit_info when present.
                        let cc_from_info = exit_info
                            .as_ref()
                            .map(|e| e.country_code.trim().to_uppercase())
                            .filter(|c| c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()));
                        let cc_upper = country.to_uppercase();
                        let is_real_iso = cc_upper.len() == 2
                            && cc_upper.chars().all(|c| c.is_ascii_alphabetic());
                        let final_cc = cc_from_info.or_else(|| is_real_iso.then_some(cc_upper));

                        if let Some(ref cc) = final_cc {
                            active.country_code = Some(cc.clone());
                            let friendly = exit_info
                                .as_ref()
                                .map(|e| e.country.as_str())
                                .filter(|n| !n.is_empty() && *n != "Resolving…")
                                .map(|n| n.to_string())
                                .or_else(|| crate::tor_geo::country_name(cc))
                                .unwrap_or_else(|| cc.clone());
                            active.server_name = format!("Tor Exit: {friendly}");
                        } else {
                            active.country_code = None;
                            active.server_name = if ip != "Unknown IP" && !ip.is_empty() {
                                format!("Tor Exit: {ip}")
                            } else {
                                String::from("Tor Exit: Unknown")
                            };
                        }
                        // Full GeoIP card + exact lat/lon for the globe beacon.
                        active.tor_exit_info = exit_info.clone();
                    }
                }

                // Immediately push exit geo into "Your IP" so the right pane +
                // globe track the public address the world sees through Tor —
                // but ONLY without isolation. When isolated, this app rides
                // direct (it is not a selected app): Your IP must keep showing
                // the direct address, and the exit lives on the Tor panel
                // (`active.tor_exit_info`) only.
                if !split_isolation_wanted() {
                    if let Some(ref info) = exit_info {
                        if !info.ip.is_empty() && info.ip != "Unknown IP" {
                            self.local_ip_info = Some(info.clone());
                            self.local_ip_refresh_unix = unix_now();
                        }
                    }
                }

                // Computer-wide tunnel via temporary Wintun + tun2proxy — not a
                // permanent OS proxy. Requires Administrator; SOCKS stays up either way.
                // In "apps" isolation mode we intentionally leave Tor as SOCKS5-only
                // so only selected apps (launched via Tor) use the proxy.
                // Skip re-start when a refined GeoIP update arrives and the tunnel
                // is already running (avoids route flapping).
                let isolation = crate::db::get_tor_isolation_mode();
                let apps_only = isolation == "apps";
                #[cfg(target_os = "windows")]
                {
                    if apps_only {
                        self.tor_system_route_active = false;
                        self.notice = Some(format!(
                            "Tor SOCKS5 up on 127.0.0.1:{socks_port} (app isolation mode). Launch selected apps through Tor — system-wide route is off."
                        ));
                    } else if self.tor_system_route_active
                        && platform::is_tor_tunnel_running()
                    {
                        let label = self
                            .active_connection
                            .as_ref()
                            .map(|a| a.server_name.clone())
                            .unwrap_or_else(|| String::from("Tor"));
                        self.notice = Some(format!(
                            "Tor exit updated: {label}. System-wide VPN still active on SOCKS5 127.0.0.1:{socks_port}."
                        ));
                    } else if platform::is_elevated() {
                        match platform::start_tor_system_tunnel(socks_port) {
                            Ok(()) => {
                                self.tor_system_route_active = true;
                                self.notice = Some(format!(
                                    "Tor connected. System-wide VPN ACTIVE (Wintun → SOCKS5 127.0.0.1:{socks_port}). Routing: {}.",
                                    routing_suffix()
                                ));
                            }
                            Err(error) => {
                                self.tor_system_route_active = false;
                                tracing::error!("Tor system tunnel failed: {error:#}");
                                self.notice = Some(format!(
                                    "Tor SOCKS5 is up on 127.0.0.1:{socks_port}, but system-wide tunnel failed: {error:#}"
                                ));
                            }
                        }
                    } else {
                        self.tor_system_route_active = false;
                        self.notice = Some(format!(
                            "Tor SOCKS5 is up on 127.0.0.1:{socks_port} (browser proxy OK). System-wide VPN needs Administrator — click Connect again and accept UAC, or use “Enable System-Wide Routing”."
                        ));
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    // Never flip the system route while Tor is still
                    // bootstrapping: its guard connections would get routed
                    // into the TUN→SOCKS loop (stuck at ~18%). Wait until a
                    // real exit IP is known, then enable.
                    let geo_ready = !ip.is_empty() && ip != "Unknown IP";
                    if apps_only {
                        self.tor_system_route_active = false;
                        self.notice = Some(format!(
                            "Tor SOCKS5 up on 127.0.0.1:{socks_port} (app isolation mode). Launch selected apps through Tor — system-wide route is off."
                        ));
                        return Ok(());
                    }
                    if !geo_ready {
                        let still_wants_tor = self
                            .active_connection
                            .as_ref()
                            .map(|a| a.server_id == "tor_local")
                            .unwrap_or(false);
                        if isolation == "system"
                            && still_wants_tor
                            && self.tor_route_attempts < 24
                        {
                            self.tor_route_attempts += 1;
                            let n = self.tor_route_attempts;
                            self.notice = Some(format!(
                                "Tor bootstrapping… enabling system-wide VPN automatically ({n}/24)"
                            ));
                            let _ = self.publish_snapshot();
                            let tx2 = self.command_tx.clone();
                            tokio::spawn(async move {
                                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                                let _ = tx2.send(ClientCommand::ApplyTorSystemRoute);
                            });
                        } else if self.tor_route_attempts >= 24 {
                            self.tor_system_route_active = false;
                            self.notice = Some(String::from(
                                "Tor SOCKS5 is up but bootstrap is stuck — check your connection, then click Connect again.",
                            ));
                        }
                        return Ok(());
                    }
                    self.tor_route_attempts = 0;
                    // ISOLATION (Linux, preferred-first): transparent cgroup
                    // → netns → legacy TUN+split. Transparent/netns NEVER
                    // start a system-wide TUN (that is what starved
                    // non-selected apps); only the legacy fallback does, in
                    // tor_start-first order. Nothing host-wide changes on
                    // the first two.
                    if split_isolation_wanted() {
                        match self.enforce_tor_isolation(socks_port).await {
                            Ok((mode, detail)) => {
                                let how = match mode.as_str() {
                                    "netns" => format!(
                                        "Isolated network ({detail}). Open Brave with 'Launch Brave via Tor' below (separate Tor profile); everything else stays on your normal connection."
                                    ),
                                    "transparent" => format!(
                                        "Transparent isolation ({detail}). Your OPEN Brave windows are now the Tor windows — just reload the tab (new connections pick up Tor instantly, main profile/history untouched; a tab already mid-stream may need one reload). Tor hides your IP, not your identity — a logged-in profile stays linkable by cookies/history. Everything else stays on your normal connection."
                                    ),
                                    _ => format!(
                                        "Split enforced ({detail}). Refresh the IP page in a selected app (new sockets pick up the tunnel)."
                                    ),
                                };
                                self.notice = Some(format!(
                                    "Tor VPN connected — {}. {how}",
                                    routing_suffix()
                                ));
                            }
                            Err(reason)
                                if reason.contains("cancelled — disconnect") =>
                            {
                                // User clicked Disconnect mid-enforce: stay
                                // silent, let Disconnect own the notice.
                                return self.publish_snapshot();
                            }
                            Err(reason) => {
                                self.notice = Some(format!(
                                    "Tor SOCKS5 is up on 127.0.0.1:{socks_port}, but isolation could not be enforced ({reason}). No system-wide tunnel was started — nothing else on your machine changed."
                                ));
                            }
                        }
                        // Bar MUST complete here (Tor path never set 1.0
                        // before — the globe bar sat parked and read stuck).
                        // (The delayed trans diag is scheduled inside the
                        // enforce call on success.)
                        return self.finish_tor_connected().await;
                    }
                    // Full-tunnel path (no isolation): ProtonVPN-style root
                    // helper daemon — no polkit dialog, no second window.
                    let helper_reply = crate::helper::send(
                        "tor_start",
                        serde_json::json!({
                            "socks_port": socks_port,
                            "outbound_ip": self.tor_outbound_ip.clone(),
                        }),
                    );
                    match helper_reply {
                        Some(reply) => {
                            if reply.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                self.tor_system_route_active = true;
                                // The helper runs as root without the user's
                                // D-Bus session, so its own gsettings call is
                                // a no-op. Set the user-session SOCKS proxy
                                // here (GUI user owns the D-Bus session), so
                                // GTK/browser apps see the proxy too.
                                // Disconnect reverses it via proxy_disable_all.
                                let _ = platform::proxy_enable(socks_port);
                                // Post-install proof: fetches MUST come back
                                // through the TUN (3 tries, ~50s — a fresh
                                // circuit needs warm-up). Only sustained
                                // failure rolls the TUN back instead of
                                // leaving a blackhole (SOCKS stays up).
                                match Self::prove_tunnel_traffic().await {
                                    Ok(()) => {
                                        self.notice = Some(format!(
                                            "Tor VPN connected — {}.",
                                            routing_suffix()
                                        ));
                                    }
                                    Err(proof_err)
                                        if proof_err.contains("cancelled — disconnect") =>
                                    {
                                        return self.publish_snapshot();
                                    }
                                    Err(proof_err) => {
                                        tracing::warn!(
                                            "fresh Tor TUN failed 3 traffic proofs — rolling back to SOCKS-only ({proof_err})"
                                        );
                                        self.rollback_tor_tunnel().await;
                                        self.notice = Some(format!(
                                            "Tor SOCKS5 is up on 127.0.0.1:{socks_port}, but the system tunnel carried no traffic after 3 tries ({proof_err}) — rolled back to browser-proxy mode (no blackhole). Hit Retry system route to try again."
                                        ));
                                    }
                                }
                            } else {
                                let err = reply
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("helper error")
                                    .to_string();
                                self.tor_system_route_active = false;
                                tracing::error!("helper tor_start failed: {err}");
                                self.notice = Some(format!(
                                    "Tor connected (browser proxy OK); system-wide failed: {err}"
                                ));
                            }
                        }
                        None => {
                            if apps_only {
                                self.tor_system_route_active = false;
                                self.notice = Some(format!(
                                    "Tor SOCKS5 up on 127.0.0.1:{socks_port} (app isolation mode). Launch selected apps through Tor — system-wide route is off."
                                ));
                            } else if self.tor_system_route_active
                                && platform::is_tor_tunnel_running()
                            {
                                let label = self
                                    .active_connection
                                    .as_ref()
                                    .map(|a| a.server_name.clone())
                                    .unwrap_or_else(|| String::from("Tor"));
                                self.notice = Some(format!(
                                    "Tor exit updated: {label}. System-wide VPN still active on SOCKS5 127.0.0.1:{socks_port}."
                                ));
                            } else if platform::is_elevated() {
                                match platform::start_tor_system_tunnel(socks_port, self.tor_outbound_ip.clone()) {
                                    Ok(()) => {
                                        self.tor_system_route_active = true;
                                        self.notice = Some(format!(
                                            "Tor VPN connected — {}. Disconnect to restore.",
                                            routing_suffix()
                                        ));
                                    }
                                    Err(error) => {
                                        self.tor_system_route_active = false;
                                        tracing::error!("Tor system tunnel failed: {error:#}");
                                        self.notice = Some(format!(
                                            "Tor connected, but system-wide failed (will use browser proxy): {error:#}"
                                        ));
                                    }
                                }
                            } else {
                                // One-click fallback (no helper): auto-prompt pkexec once.
                                self.tor_system_route_active = false;
                                self.notice = Some(String::from("Tor connected — enabling system-wide VPN…"));
                                let _ = self.publish_snapshot();
                                let tx2 = self.command_tx.clone();
                                tokio::spawn(async move {
                                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                                    let _ = tx2.send(ClientCommand::ApplyTorSystemRoute);
                                });
                            }
                        }
                    }
                }
                #[cfg(not(any(target_os = "windows", target_os = "linux")))]
                {
                    let _ = apps_only;
                    self.notice = Some(format!(
                        "Tor SOCKS5 proxy listening on 127.0.0.1:{socks_port}."
                    ));
                }

                // Bar MUST complete here (the old code never set 1.0/clear
                // on the Tor path — the globe bar sat at 82% forever and
                // read as "stuck"). Complete + fade first, then refine the
                // exit card in the background without blocking Disconnect.
                return self.finish_tor_connected().await;
            },
            ClientCommand::Disconnect => self.disconnect().await,
            ClientCommand::TorBootstrapPct { socks_port, pct, phase } => {
                // Stale guard: a dead session's worker must not move the bar.
                // Generation check covers Cancel (port is cleared on
                // Disconnect, but a same-port re-dial could alias it).
                let live = self.tor_session_gen == self.connect_generation
                    && self.tor_socks_port == Some(socks_port)
                    && self
                        .active_connection
                        .as_ref()
                        .map(|a| {
                            a.server_id == "tor_local"
                                && a.phase == ConnectionPhase::Connecting
                        })
                        .unwrap_or(false);
                if live {
                    // Fill uses tor's raw percent across nearly the full
                    // range (0→0.85; the top is reserved for TUN install +
                    // IP refresh). The globe readout shows the SAME raw
                    // percent — fill and text can never disagree (that
                    // mismatch is what read as "stuck/broken").
                    let stage = 0.85 * (pct as f32 / 100.0);
                    // Stage label carries NO number: the globe card's right
                    // readout is the ONE AND ONLY percentage in the GUI.
                    // The phase tag keeps the slow middle stretch alive
                    // (directory fetch dwells at 45–80% for minutes).
                    let mut label = if phase.is_empty() {
                        if self.tor_via_label.is_empty() {
                            String::from("Tor bootstrapping…")
                        } else {
                            format!("Tor bootstrapping… ({})", self.tor_via_label)
                        }
                    } else {
                        // Capitalize first letter: "connecting to a relay"
                        // → "Connecting to a relay…".
                        let mut chars = phase.chars();
                        let capped = match chars.next() {
                            Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
                            None => String::from("Bootstrapping"),
                        };
                        if self.tor_via_label.is_empty() {
                            format!("Tor — {capped}…")
                        } else {
                            format!("Tor — {capped}… ({})", self.tor_via_label)
                        }
                    };
                    // Bridge sessions stall low while the PT dials — say so
                    // instead of looking stuck.
                    if pct < 10 && !self.tor_via_label.is_empty() {
                        label = format!("{label} — dialing bridge…");
                    }
                    // Stall detector: % unchanged for 90s below 15% almost
                    // always means a dead bridge/guard (10% = handshake with
                    // first hop). Say so honestly instead of a frozen bar —
                    // but never kill; tor can still break through.
                    let now = unix_now();
                    if pct != self.tor_last_pct {
                        self.tor_last_pct = pct;
                        self.tor_pct_stall_since = now;
                    } else if pct < 15
                        && now.saturating_sub(self.tor_pct_stall_since) >= 90
                        && crate::db::get_tor_bridges_enabled()
                    {
                        self.notice = Some(String::from(
                            "Tor is stuck dialing the bridge (no progress for 90s+) — the bridge may be down. Try fresh bridges or turn bridges off.",
                        ));
                    }
                    self.set_op_progress("connect", stage, &label);
                    // Single `%` source: the globe readout and the sidebar
                    // label both show tor's RAW percent (the fill reserves
                    // headroom for TUN + IP stages, so deriving from the
                    // fill read 12% while tor said 10%).
                    self.op_progress_pct = Some(pct as f32);
                    let _ = self.publish_snapshot();
                }
                Ok(())
            }
            ClientCommand::TorSocksReady { socks_port } => {
                // Fast path (phone parity): the circuit is built and SOCKS
                // is usable — mark Connected + install the system route NOW
                // instead of waiting for the exit GeoIP (which can lag 30s+
                // behind). TorConnected refines the exit details async.
                let live = self.tor_session_gen == self.connect_generation
                    && self.tor_socks_port == Some(socks_port)
                    && self
                        .active_connection
                        .as_ref()
                        .map(|a| {
                            a.server_id == "tor_local"
                                && a.phase == ConnectionPhase::Connecting
                        })
                        .unwrap_or(false);
                if !live {
                    tracing::info!(
                        "ignoring stale TorSocksReady for port {socks_port} (gen {} vs {}, socks {:?})",
                        self.tor_session_gen,
                        self.connect_generation,
                        self.tor_socks_port
                    );
                    return self.publish_snapshot();
                }
                if let Some(active) = self.active_connection.as_mut() {
                    active.phase = ConnectionPhase::Connected;
                    active.connected_at_unix = Some(unix_now());
                    active.endpoint = format!("127.0.0.1:{socks_port}");
                    active.server_name = String::from("Tor — verifying exit…");
                }
                self.set_op_progress("connect", 0.9, "Circuit built — installing system VPN…");
                // No `%` override here: the readout derives from the fill
                // (90%) so text and bar agree. (The old code forced 100%
                // text on an 82% fill — pure mismatch that read broken.)
                let _ = self.publish_snapshot();
                // Same route install as the exit-ready path (stale-safe:
                // ApplyTorSystemRoute re-checks generation + session).
                self.apply_tor_system_route().await
            }
            ClientCommand::TorFailed { socks_port } => {
                let live = self.tor_session_gen == self.connect_generation
                    && self.tor_socks_port == Some(socks_port)
                    && self
                        .active_connection
                        .as_ref()
                        .map(|a| a.server_id == "tor_local")
                        .unwrap_or(false);
                if !live {
                    tracing::warn!(
                        "ignoring stale TorFailed for port {socks_port} (current {:?})",
                        self.tor_socks_port
                    );
                    return self.publish_snapshot();
                }
                tracing::warn!("Tor process for port {socks_port} died unexpectedly — tearing down session");
                self.notice = Some(String::from(
                    "Tor stopped unexpectedly (process exited). Check the connection and click Connect again.",
                ));
                let _ = self.publish_snapshot();
                self.disconnect().await
            }
            ClientCommand::DisconnectThenQuit => {
                self.disconnect().await?;
                self.teardown_and_quit().await
            }
            ClientCommand::SaveLocalServerSelection { ipv4, ipv6 } => {
                self.save_local_server_selection(ipv4, ipv6)?;
                self.publish_snapshot()
            }
            ClientCommand::StartLocalServer => {
                if !self.prepare_local_server_config_for_start()? {
                    return self.publish_snapshot();
                }

                #[cfg(target_os = "windows")]
                {
                    // Force terminate any orphaned/hung vpn-server process to free the UDP socket port.
                    let _ = stop_windows_server_process();
                    std::thread::sleep(std::time::Duration::from_millis(300));

                    match ensure_windows_server_host_setup() {
                        Ok(setup_output) => match spawn_windows_server_process() {
                            Ok(child) => {
                                save_windows_server_pid(child.id())?;
                                self.notice = Some(format!(
                                    "Local server launch requested. Firewall prep: {} PID: {}",
                                    command_output_detail(&setup_output),
                                    child.id()
                                ));
                            }
                            Err(error) => {
                                self.notice = Some(format!(
                                    "Firewall prep succeeded, but starting vpn-server.exe failed: {error}. Setup: {}",
                                    command_output_detail(&setup_output)
                                ));
                            }
                        },
                        Err(error) => {
                            self.notice = Some(format!(
                                "Automatic Windows host setup failed before server launch: {error}"
                            ));
                        }
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    let start = std::process::Command::new("systemctl")
                        .args(["start", "zeronode-vpn-server.service"])
                        .output();
                    self.notice = Some(match start {
                        Ok(output) if output.status.success() => String::from(
                            "Local systemd service (zeronode-vpn-server) start requested.",
                        ),
                        Ok(output) => format!(
                            "Could not start zeronode-vpn-server.service. {}",
                            command_output_detail(&output)
                        ),
                        Err(error) => {
                            format!("Could not start zeronode-vpn-server.service: {error}")
                        }
                    });
                }
                #[cfg(not(any(target_os = "windows", target_os = "linux")))]
                {
                    self.notice = Some(String::from(
                        "Service control is only supported on Windows and Linux.",
                    ));
                }
                self.publish_snapshot()
            }
            ClientCommand::StopLocalServer => {
                #[cfg(target_os = "windows")]
                {
                    self.notice = Some(match stop_windows_server_process() {
                        Ok(summary) => summary,
                        Err(error) => format!("Could not stop local vpn-server.exe: {error}"),
                    });
                }
                #[cfg(target_os = "linux")]
                {
                    let stop = std::process::Command::new("systemctl")
                        .args(["stop", "zeronode-vpn-server.service"])
                        .output();
                    self.notice = Some(match stop {
                        Ok(output) if output.status.success() => String::from(
                            "Local systemd service (zeronode-vpn-server) stop requested.",
                        ),
                        Ok(output) => format!(
                            "Could not stop zeronode-vpn-server.service. {}",
                            command_output_detail(&output)
                        ),
                        Err(error) => {
                            format!("Could not stop zeronode-vpn-server.service: {error}")
                        }
                    });
                }
                #[cfg(not(any(target_os = "windows", target_os = "linux")))]
                {
                    self.notice = Some(String::from(
                        "Service control is only supported on Windows and Linux.",
                    ));
                }
                self.publish_snapshot()
            }
        }
    }

    async fn connect_to_server(
        &mut self,
        server_id: String,
        endpoint: String,
        server_name: String,
        password: Option<String>,
        _protocol: vpn_suite_core::model::VpnProtocol,
    ) -> Result<()> {
        self.prune_cooldowns()?;
        let now = unix_now();
        if let Some(entry) = self.client_state.cooldowns.get(&server_id) {
            if entry.until_unix > now {
                self.active_connection = Some(ActiveConnection {
                    server_id: server_id.clone(),
                    server_name,
                    endpoint,
                    protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
        phase: ConnectionPhase::Cooldown,
                    connected_at_unix: None,
                    attempt_count: 0,
                    session_id: None,
                    reserved_client_ip: None,
                    server_internal_ip: None,
                    tunnel_profile_path: None,
                    cooldown_until_unix: Some(entry.until_unix),
                    tor_exit_info: None,
                    country_code: None,
                    last_status_unix: None,
                });
                self.notice = Some(format!(
                    "Access Denied — Too many failed attempts. Try again in {}.",
                    format_remaining(entry.until_unix.saturating_sub(now))
                ));
                self.persist_client_state()?;
                return self.publish_snapshot();
            }
        }

        self.active_connection = Some(ActiveConnection {
            server_id: server_id.clone(),
            server_name: server_name.clone(),
            endpoint: endpoint.clone(),
            protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
        phase: ConnectionPhase::Connecting,
            connected_at_unix: None,
            attempt_count: 1,
            session_id: None,
            reserved_client_ip: None,
            server_internal_ip: None,
            tunnel_profile_path: None,
            cooldown_until_unix: None,
            tor_exit_info: None,
            country_code: None,
            last_status_unix: None,
        });
        self.persist_client_state()?;
        self.publish_snapshot()?;

        match attempt_auth(&self.config, &endpoint, &server_id, password).await {
            Ok(result) => {
                if result.accepted {
                    self.clear_cooldown(&server_id)?;
                    self.client_state.last_connected_server_id = Some(server_id.clone());
                    let lease = result.lease.clone();
                    let mut notice = result.message.clone();
                    let discovered_server = self.servers.get(&server_id).cloned();
                    let tunnel_profile_path = if let Some(lease) = lease.as_ref() {
                        match self.write_tunnel_artifact(&server_id, lease, _protocol) {
                            Ok(path) => {
                                self.client_state.last_tunnel_profile_path = Some(path.clone());
                                Some(path)
                            }
                            Err(error) => {
                                notice = format!(
                                    "Control session established, but profile generation failed: {error:#}"
                                );
                                None
                            }
                        }
                    } else {
                        None
                    };

                    self.active_connection = Some(connection_from_lease(
                        &server_id,
                        &server_name,
                        &endpoint,
                        lease.as_ref(),
                        tunnel_profile_path.clone(),
                        discovered_server.as_ref().map(|s| s.country_code.as_str()),
                    ));
                    if let (Some(server), Some(lease)) =
                        (discovered_server.as_ref(), lease.as_ref())
                    {
                        let tunnel_notice =
                            self.apply_platform_tunnel_for_connection(server, lease, _protocol);
                        notice = format!("{notice} {tunnel_notice}");
                    }
                    self.persist_client_state()?;
                    self.notice = Some(notice);
                    self.update_server_message(
                        &server_id,
                        Some(match tunnel_profile_path {
                            Some(path) => format!("VPN tunnel active. Profile: {path}"),
                            None => String::from("VPN tunnel active."),
                        }),
                    );
                } else if let Some(until) = result.cooldown_until_unix {
                    self.set_cooldown(
                        server_id.clone(),
                        endpoint.clone(),
                        until,
                        result.message.clone(),
                    )?;
                    self.active_connection = Some(ActiveConnection {
                        server_id: server_id.clone(),
                        server_name,
                        endpoint,
                        protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
        phase: ConnectionPhase::Cooldown,
                        connected_at_unix: None,
                        attempt_count: 0,
                        session_id: None,
                        reserved_client_ip: None,
                        server_internal_ip: None,
                        tunnel_profile_path: None,
                        cooldown_until_unix: Some(until),
                        tor_exit_info: None,
                        country_code: None,
                        last_status_unix: None,
                    });
                    self.persist_client_state()?;
                    self.notice = Some(result.message.clone());
                    self.update_server_message(&server_id, Some(result.message));
                } else {
                    self.active_connection = Some(ActiveConnection {
                        server_id: server_id.clone(),
                        server_name,
                        endpoint,
                        protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
        phase: ConnectionPhase::Error,
                        connected_at_unix: None,
                        attempt_count: 1,
                        session_id: None,
                        reserved_client_ip: None,
                        server_internal_ip: None,
                        tunnel_profile_path: None,
                        cooldown_until_unix: None,
                        tor_exit_info: None,
                        country_code: None,
                        last_status_unix: None,
                    });
                    self.persist_client_state()?;
                    self.notice = Some(result.message.clone());
                    self.update_server_message(&server_id, Some(result.message));
                }
            }
            Err(error) => {
                self.active_connection = Some(ActiveConnection {
                    server_id: server_id.clone(),
                    server_name,
                    endpoint,
                    protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
        phase: ConnectionPhase::Error,
                    connected_at_unix: None,
                    attempt_count: 1,
                    session_id: None,
                    reserved_client_ip: None,
                    server_internal_ip: None,
                    tunnel_profile_path: None,
                    cooldown_until_unix: None,
                    tor_exit_info: None,
                    country_code: None,
                    last_status_unix: None,
                });
                self.persist_client_state()?;
                self.notice = Some(format!("Could not reach the server: {error:#}"));
                self.update_server_message(
                    &server_id,
                    Some(String::from("Authentication attempt timed out or failed.")),
                );
            }
        }

        self.apply_cooldowns_to_servers();
        self.publish_snapshot()
    }

    async fn enrich_ovpn_profile(&mut self, id: i64) -> Result<()> {
        let Some(config) = crate::db::get_ovpn_config(id)? else {
            return Ok(());
        };
        let parsed = crate::ovpn::parse_ovpn(&config.content);
        let host = if !parsed.remote_host.is_empty() {
            parsed.remote_host.clone()
        } else {
            config.remote_host.clone().unwrap_or_default()
        };
        if host.is_empty() {
            self.notice = Some(format!(
                "OpenVPN profile '{}' has no remote host to geolocate.",
                config.name
            ));
            let _ = self.send_event_result(ClientEvent::ReloadOvpnConfigs);
            return self.publish_snapshot();
        }
        let info = crate::ovpn::enrich_remote_location(&host).await;
        if let Some(info) = info {
            crate::db::update_ovpn_location(
                id,
                &info,
                Some(&host),
                Some(parsed.remote_port),
                Some(&parsed.proto),
                if parsed.cipher.is_empty() {
                    None
                } else {
                    Some(parsed.cipher.as_str())
                },
                if parsed.auth.is_empty() {
                    None
                } else {
                    Some(parsed.auth.as_str())
                },
            )?;
            self.notice = Some(format!(
                "OpenVPN server '{}': {} · {} {}",
                config.name,
                if info.ip.is_empty() {
                    host.as_str()
                } else {
                    info.ip.as_str()
                },
                info.country,
                info.city
            ));
        } else {
            // Still persist parsed remote even without GeoIP.
            let partial = vpn_suite_core::model::TorExitInfo {
                ip: crate::ovpn::resolve_remote_ip(&host).unwrap_or_default(),
                ..Default::default()
            };
            let _ = crate::db::update_ovpn_location(
                id,
                &partial,
                Some(&host),
                Some(parsed.remote_port),
                Some(&parsed.proto),
                None,
                None,
            );
            self.notice = Some(format!(
                "Imported '{}'; location lookup incomplete (offline?).",
                config.name
            ));
        }
        let _ = self.send_event_result(ClientEvent::ReloadOvpnConfigs);
        self.publish_snapshot()
    }

    async fn connect_to_ovpn_file(
        &mut self,
        id: i64,
        username: Option<String>,
        password: Option<String>,
    ) -> Result<()> {
        let config = match crate::db::get_ovpn_config(id)? {
            Some(c) => c,
            None => {
                self.notice = Some(String::from("OpenVPN profile not found."));
                return self.publish_snapshot();
            }
        };

        crate::db::set_selected_ovpn_id(Some(id));
        std::fs::create_dir_all(&self.paths.profiles_dir)?;

        // Persist original profile and (optional) credentials before elevation
        // so the elevated process can reconnect without re-prompting.
        let source_path = self.paths.profiles_dir.join(format!("ovpn_{id}.ovpn"));
        std::fs::write(&source_path, &config.content)?;
        let auth_path = crate::ovpn::auth_file_path(&self.paths.profiles_dir, id);
        if let (Some(user), Some(pass)) = (username.as_ref(), password.as_ref()) {
            crate::ovpn::write_auth_file(&auth_path, user, pass)?;
        }

        let needs_auth = crate::ovpn::needs_auth_user_pass(&config.content);
        if needs_auth && !auth_path.is_file() {
            self.notice = Some(format!(
                "OpenVPN profile '{}' requires username/password (auth-user-pass). Enter credentials and Connect again.",
                config.name
            ));
            return self.publish_snapshot();
        }

        // System-wide OpenVPN needs Admin (TAP/Wintun + route add). Mirror Tor UAC.
        #[cfg(target_os = "windows")]
        {
            if !platform::is_elevated() {
                let id_arg = id.to_string();
                match platform::relaunch_elevated_with_args(&[
                    "--auto-connect-ovpn",
                    &id_arg,
                ]) {
                    Ok(()) => {
                        self.notice = Some(String::from(
                            "Accepted UAC — restarting elevated for system-wide OpenVPN…",
                        ));
                        let _ = self.publish_snapshot();
                        platform::exit_after_relaunch();
                    }
                    Err(error) => {
                        self.notice = Some(format!(
                            "System-wide OpenVPN needs Administrator ({error:#}). Accept UAC or Run as administrator."
                        ));
                        return self.publish_snapshot();
                    }
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            if !platform::is_elevated() {
                let id_arg = id.to_string();
                match platform::relaunch_elevated_with_args(&[
                    "--auto-connect-ovpn",
                    &id_arg,
                ]) {
                    Ok(()) => {
                        self.notice = Some(String::from(
                            "Accepted — restarting elevated for system-wide OpenVPN (pkexec)…",
                        ));
                        let _ = self.publish_snapshot();
                        platform::exit_after_relaunch();
                    }
                    Err(error) => {
                        self.notice = Some(format!(
                            "System-wide OpenVPN needs Administrator ({error:#}). Authenticate via pkexec or run with sudo."
                        ));
                        return self.publish_snapshot();
                    }
                }
            }
        }

        self.notice = Some(String::from(
            "Preparing OpenVPN binary and bringing up system tunnel…",
        ));
        let _ = self.publish_snapshot();
        let openvpn_exe = match crate::ovpn::ensure_openvpn_exe().await {
            Ok(p) => p,
            Err(error) => {
                self.notice = Some(format!("OpenVPN unavailable: {error:#}"));
                return self.publish_snapshot();
            }
        };

        let auth_opt = if auth_path.is_file() {
            Some(auth_path.as_path())
        } else {
            None
        };
        let runtime_profile = match crate::ovpn::prepare_runtime_profile_with_driver(
            &config.content,
            &self.paths.profiles_dir,
            id,
            auth_opt,
            Some(openvpn_exe.as_path()),
        ) {
            Ok(p) => p,
            Err(error) => {
                self.notice = Some(format!("Could not prepare OpenVPN profile: {error:#}"));
                return self.publish_snapshot();
            }
        };

        let log_path = crate::ovpn::log_file_path(&self.paths.profiles_dir, id);
        let endpoint = config.endpoint_label();
        let country_code = config.country_code.clone();
        let exit_info = {
            let info = config.location_info();
            if info.ip.is_empty() && info.country_code.is_empty() {
                None
            } else {
                Some(info)
            }
        };

        self.active_connection = Some(ActiveConnection {
            server_id: format!("ovpn_{id}"),
            server_name: config.name.clone(),
            endpoint: endpoint.clone(),
            protocol: vpn_suite_core::model::VpnProtocol::OpenVPN,
            phase: ConnectionPhase::Connecting,
            connected_at_unix: Some(unix_now()),
            attempt_count: config.fail_count as u32,
            session_id: None,
            reserved_client_ip: None,
            server_internal_ip: None,
            tunnel_profile_path: Some(runtime_profile.to_string_lossy().to_string()),
            cooldown_until_unix: None,
            tor_exit_info: exit_info,
            country_code,
            last_status_unix: Some(unix_now()),
        });
        let _ = self.publish_snapshot();

        crate::ovpn::kill_openvpn_processes();
        // Brief pause so TAP/Wintun releases cleanly after kill.
        tokio::time::sleep(Duration::from_millis(500)).await;

        match crate::ovpn::spawn_openvpn_with_log(
            &openvpn_exe,
            &runtime_profile,
            Some(&log_path),
        ) {
            Ok(child) => {
                std::mem::forget(child);
                self.notice = Some(format!(
                    "OpenVPN starting for '{}' ({endpoint})… waiting for tunnel up.",
                    config.name
                ));
                let _ = self.publish_snapshot();

                match crate::ovpn::wait_for_openvpn_up(
                    &log_path,
                    Duration::from_secs(60),
                )
                .await
                {
                    Ok(crate::ovpn::OvpnTunnelState::Up) => {
                        if let Some(active) = self.active_connection.as_mut() {
                            active.phase = ConnectionPhase::Connected;
                            active.connected_at_unix = Some(unix_now());
                        }
                        self.notice = Some(format!(
                            "OpenVPN system tunnel ACTIVE for '{}' ({endpoint}). Refreshing Your IP…",
                            config.name
                        ));
                        let _ = self.publish_snapshot();
                        // Let routes settle, then reverse-lookup public IP so
                        // Your IP + globe show the VPN exit.
                        let _ = self.refresh_public_ip_after_tunnel().await;
                    }
                    Ok(crate::ovpn::OvpnTunnelState::AuthFailed) => {
                        if let Some(active) = self.active_connection.as_mut() {
                            active.phase = ConnectionPhase::Error;
                        }
                        crate::ovpn::kill_openvpn_processes();
                        let _ = std::fs::remove_file(&auth_path);
                        self.notice = Some(format!(
                            "OpenVPN authentication failed for '{}'. Check username/password.",
                            config.name
                        ));
                    }
                    Ok(crate::ovpn::OvpnTunnelState::Fatal(detail)) => {
                        if let Some(active) = self.active_connection.as_mut() {
                            active.phase = ConnectionPhase::Error;
                        }
                        crate::ovpn::kill_openvpn_processes();
                        self.notice = Some(format!(
                            "OpenVPN failed for '{}': {detail}",
                            config.name
                        ));
                    }
                    Ok(crate::ovpn::OvpnTunnelState::Exited)
                    | Ok(crate::ovpn::OvpnTunnelState::Connecting) => {
                        if let Some(active) = self.active_connection.as_mut() {
                            active.phase = ConnectionPhase::Error;
                        }
                        crate::ovpn::kill_openvpn_processes();
                        self.notice = Some(format!(
                            "OpenVPN exited before the tunnel was ready for '{}'. See {}",
                            config.name,
                            log_path.display()
                        ));
                    }
                    Err(error) => {
                        if let Some(active) = self.active_connection.as_mut() {
                            active.phase = ConnectionPhase::Error;
                        }
                        crate::ovpn::kill_openvpn_processes();
                        self.notice = Some(format!(
                            "OpenVPN did not establish a system tunnel: {error:#}"
                        ));
                    }
                }
            }
            Err(error) => {
                if let Some(active) = self.active_connection.as_mut() {
                    active.phase = ConnectionPhase::Error;
                }
                self.notice = Some(format!(
                    "Failed to start OpenVPN ({}): {error:#}",
                    openvpn_exe.display()
                ));
            }
        }

        self.persist_client_state()?;
        self.publish_snapshot()
    }

    /// Reject connect if another non-Tor full tunnel is already up.
    fn reject_if_other_tunnel_busy(&mut self, want_prefix: &str) -> Option<Result<()>> {
        if let Some(active) = self.active_connection.as_ref() {
            let busy = matches!(
                active.phase,
                ConnectionPhase::Connecting | ConnectionPhase::Connected
            );
            if busy
                && active.server_id != "tor_local"
                && !active.server_id.starts_with(want_prefix)
            {
                let name = active.protocol.display_name();
                self.notice = Some(format!(
                    "{name} is already connected. Disconnect it before switching protocols."
                ));
                return Some(self.publish_snapshot());
            }
        }
        None
    }

    async fn enrich_wg_profile(&mut self, id: i64) -> Result<()> {
        let Some(config) = crate::db::get_wg_config(id)? else {
            return self.publish_snapshot();
        };
        let host = config
            .endpoint
            .as_ref()
            .map(|e| crate::wg_parse::host_from_endpoint(e))
            .unwrap_or_default();
        if host.is_empty() {
            let _ = self.send_event_result(ClientEvent::ReloadProtocolProfiles);
            return self.publish_snapshot();
        }
        if let Some(info) = crate::ovpn::enrich_remote_location(&host).await {
            let resolved = if info.ip.is_empty() {
                None
            } else {
                Some(info.ip.as_str())
            };
            let _ = crate::db::update_wg_location(id, &info, resolved);
            self.notice = Some(format!(
                "WireGuard '{}': {} · {} {}",
                config.name,
                if info.ip.is_empty() {
                    host.as_str()
                } else {
                    info.ip.as_str()
                },
                info.country,
                info.city
            ));
        }
        let _ = self.send_event_result(ClientEvent::ReloadProtocolProfiles);
        self.publish_snapshot()
    }

    async fn connect_to_wireguard(&mut self, id: i64) -> Result<()> {
        if let Some(r) = self.reject_if_other_tunnel_busy("wg_") {
            return r;
        }
        let config = match crate::db::get_wg_config(id)? {
            Some(c) => c,
            None => {
                self.notice = Some(String::from("WireGuard profile not found."));
                return self.publish_snapshot();
            }
        };
        crate::db::set_selected_wg_id(Some(id));
        std::fs::create_dir_all(&self.paths.profiles_dir)?;
        let profile_path = self
            .paths
            .profiles_dir
            .join(format!("wg_{id}.conf"));
        std::fs::write(&profile_path, &config.content)?;

        let endpoint = config
            .endpoint
            .clone()
            .unwrap_or_else(|| String::from("wireguard"));
        let country = config.country_code.clone();

        self.active_connection = Some(ActiveConnection {
            server_id: format!("wg_{id}"),
            server_name: config.name.clone(),
            endpoint: endpoint.clone(),
            protocol: VpnProtocol::WireGuard,
            phase: ConnectionPhase::Connecting,
            connected_at_unix: None,
            attempt_count: 1,
            session_id: None,
            reserved_client_ip: config.address.clone(),
            server_internal_ip: None,
            tunnel_profile_path: Some(profile_path.display().to_string()),
            country_code: country.clone(),
            tor_exit_info: None,
            cooldown_until_unix: None,
            last_status_unix: Some(unix_now()),
        });
        self.notice = Some(format!(
            "Starting WireGuard for '{}' ({endpoint})…",
            config.name
        ));
        self.set_op_progress("connect", 0.08, "Parsing WireGuard profile…");

        #[cfg(target_os = "windows")]
        {
            if !platform::is_elevated() {
                match platform::relaunch_elevated_with_args(&[
                    &format!("--auto-connect-wg={id}"),
                ]) {
                    Ok(()) => {
                        self.set_op_progress("connect", 0.15, "Requesting Administrator…");
                        self.notice = Some(String::from(
                            "Accepted UAC — restarting elevated for WireGuard…",
                        ));
                        let _ = self.publish_snapshot();
                        platform::exit_after_relaunch();
                    }
                    Err(error) => {
                        if let Some(active) = self.active_connection.as_mut() {
                            active.phase = ConnectionPhase::Error;
                        }
                        self.clear_op_progress();
                        self.notice = Some(format!(
                            "WireGuard needs Administrator ({error:#}). Accept UAC or Run as administrator."
                        ));
                        return self.publish_snapshot();
                    }
                }
            }

            // Prefer embedded boringtun + Wintun (no wireguard.exe).
            self.set_op_progress("connect", 0.22, "Preparing Wintun adapter…");
            let _ = platform::stop_wireguard_global();
            match platform::parse_wireguard_config(&config.content) {
                Ok(tc) => {
                    tracing::info!(
                        "WireGuard parsed: endpoint={} tunnel_ip={} allowed={:?}",
                        tc.server_endpoint,
                        tc.tunnel_ip,
                        tc.allowed_ips
                    );
                    self.set_op_progress("connect", 0.4, "Starting tunnel + routes…");
                    tokio::task::yield_now().await;
                    match platform::start_wireguard_global(tc) {
                        Ok(()) => {
                            self.set_op_progress("connect", 0.65, "Handshake in progress…");
                            // Brief settle then confirm the pump is still up.
                            tokio::time::sleep(Duration::from_millis(400)).await;
                            if !platform::is_wireguard_running() {
                                if let Some(active) = self.active_connection.as_mut() {
                                    active.phase = ConnectionPhase::Error;
                                }
                                self.clear_op_progress();
                                self.notice = Some(String::from(
                                    "WireGuard tunnel exited immediately. Run as Administrator and ensure wintun.dll is next to vpn-client.exe.",
                                ));
                            } else {
                                if let Some(active) = self.active_connection.as_mut() {
                                    active.phase = ConnectionPhase::Connected;
                                    active.connected_at_unix = Some(unix_now());
                                }
                                self.notice = Some(format!(
                                    "WireGuard ACTIVE for '{}' ({endpoint}). Refreshing Your IP…",
                                    config.name
                                ));
                                self.set_op_progress("connect", 0.8, "Refreshing Your IP…");
                                let _ = self.publish_snapshot();
                                let _ = self.refresh_public_ip_after_tunnel().await;
                                self.set_op_progress("connect", 1.0, "Connected");
                                tokio::time::sleep(Duration::from_millis(350)).await;
                                self.clear_op_progress();
                            }
                        }
                        Err(error) => {
                            if let Some(active) = self.active_connection.as_mut() {
                                active.phase = ConnectionPhase::Error;
                            }
                            self.clear_op_progress();
                            self.notice = Some(format!(
                                "WireGuard failed: {error:#}. Need Administrator + wintun.dll beside the app."
                            ));
                        }
                    }
                }
                Err(error) => {
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Error;
                    }
                    self.clear_op_progress();
                    self.notice = Some(format!("Invalid WireGuard config: {error:#}"));
                }
            }
        }

        #[cfg(target_os = "linux")]
        {
            if !platform::is_elevated() {
                match platform::relaunch_elevated_with_args(&[
                    &format!("--auto-connect-wg={id}"),
                ]) {
                    Ok(()) => {
                        self.set_op_progress("connect", 0.15, "Requesting Administrator…");
                        self.notice = Some(String::from(
                            "Accepted — restarting elevated for WireGuard (pkexec)…",
                        ));
                        let _ = self.publish_snapshot();
                        platform::exit_after_relaunch();
                    }
                    Err(error) => {
                        if let Some(active) = self.active_connection.as_mut() {
                            active.phase = ConnectionPhase::Error;
                        }
                        self.clear_op_progress();
                        self.notice = Some(format!(
                            "WireGuard needs Administrator ({error:#}). Authenticate via pkexec or run with sudo."
                        ));
                        return self.publish_snapshot();
                    }
                }
            }

            self.set_op_progress("connect", 0.22, "Preparing TUN adapter…");
            let _ = platform::stop_wireguard_global();
            match platform::parse_wireguard_config(&config.content) {
                Ok(tc) => {
                    tracing::info!(
                        "WireGuard parsed: endpoint={} tunnel_ip={} allowed={:?}",
                        tc.server_endpoint,
                        tc.tunnel_ip,
                        tc.allowed_ips
                    );
                    self.set_op_progress("connect", 0.4, "Starting tunnel + routes…");
                    tokio::task::yield_now().await;
                    match platform::start_wireguard_global(tc) {
                        Ok(()) => {
                            self.set_op_progress("connect", 0.65, "Handshake in progress…");
                            tokio::time::sleep(Duration::from_millis(400)).await;
                            if !platform::is_wireguard_running() {
                                if let Some(active) = self.active_connection.as_mut() {
                                    active.phase = ConnectionPhase::Error;
                                }
                                self.clear_op_progress();
                                self.notice = Some(String::from(
                                    "WireGuard tunnel exited immediately. Run as Administrator (pkexec) and ensure TUN is available.",
                                ));
                            } else {
                                if let Some(active) = self.active_connection.as_mut() {
                                    active.phase = ConnectionPhase::Connected;
                                    active.connected_at_unix = Some(unix_now());
                                }
                                self.notice = Some(format!(
                                    "WireGuard ACTIVE for '{}' ({endpoint}). Refreshing Your IP…",
                                    config.name
                                ));
                                self.set_op_progress("connect", 0.8, "Refreshing Your IP…");
                                let _ = self.publish_snapshot();
                                let _ = self.refresh_public_ip_after_tunnel().await;
                                self.set_op_progress("connect", 1.0, "Connected");
                                tokio::time::sleep(Duration::from_millis(350)).await;
                                self.clear_op_progress();
                            }
                        }
                        Err(error) => {
                            if let Some(active) = self.active_connection.as_mut() {
                                active.phase = ConnectionPhase::Error;
                            }
                            self.clear_op_progress();
                            self.notice = Some(format!(
                                "WireGuard failed: {error:#}. Need Administrator + TUN (pkexec)."
                            ));
                        }
                    }
                }
                Err(error) => {
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Error;
                    }
                    self.clear_op_progress();
                    self.notice = Some(format!("Invalid WireGuard config: {error:#}"));
                }
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            // Imported .conf full-tunnel apply for Linux will use userspace
            // boringtun or `wg-quick` in a follow-up; profile is already written.
            if let Some(active) = self.active_connection.as_mut() {
                active.phase = ConnectionPhase::Error;
            }
            self.notice = Some(format!(
                "WireGuard profile saved to {}. Full-tunnel apply for imported .conf is Windows-first; \
                 use ZeroNode control-plane WireGuard on Linux for now.",
                profile_path.display()
            ));
        }

        self.persist_client_state()?;
        self.publish_snapshot()
    }

    async fn connect_to_pptp(&mut self, id: i64) -> Result<()> {
        if let Some(r) = self.reject_if_other_tunnel_busy("pptp_") {
            return r;
        }
        let config = match crate::db::get_pptp_config(id)? {
            Some(c) => c,
            None => {
                self.notice = Some(String::from("PPTP profile not found."));
                return self.publish_snapshot();
            }
        };
        let ep = config.to_endpoint();
        if let Err(e) = ep.validate() {
            self.notice = Some(format!("PPTP profile invalid: {e:#}"));
            return self.publish_snapshot();
        }

        self.active_connection = Some(ActiveConnection {
            server_id: format!("pptp_{id}"),
            server_name: config.name.clone(),
            endpoint: ep.endpoint_label(),
            protocol: VpnProtocol::Pptp,
            phase: ConnectionPhase::Connecting,
            connected_at_unix: None,
            attempt_count: 1,
            session_id: None,
            reserved_client_ip: None,
            server_internal_ip: None,
            tunnel_profile_path: None,
            country_code: config.country_code.clone(),
            tor_exit_info: None,
            cooldown_until_unix: None,
            last_status_unix: Some(unix_now()),
        });
        self.notice = Some(format!("Dialing PPTP '{}'…", config.name));
        let _ = self.publish_snapshot();

        #[cfg(target_os = "windows")]
        {
            let user = ep.user_for_dial();
            match platform::start_pptp(&ep.dial_target(), &user, &ep.password) {
                Ok(()) => {
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Connected;
                        active.connected_at_unix = Some(unix_now());
                    }
                    self.notice = Some(format!(
                        "PPTP connected to '{}' (legacy). Refreshing Your IP…",
                        config.name
                    ));
                    let _ = self.publish_snapshot();
                    let _ = self.refresh_public_ip_after_tunnel().await;
                }
                Err(error) => {
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Error;
                    }
                    self.notice = Some(format!("PPTP dial failed: {error:#}"));
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            match platform::start_pptp(&ep.dial_target(), &ep.user_for_dial(), &ep.password) {
                Ok(()) => {
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Connected;
                        active.connected_at_unix = Some(unix_now());
                    }
                    self.notice = Some(format!(
                        "PPTP connected to '{}' (legacy). Refreshing Your IP…",
                        config.name
                    ));
                    let _ = self.publish_snapshot();
                    let _ = self.refresh_public_ip_after_tunnel().await;
                }
                Err(error) => {
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Error;
                    }
                    self.notice = Some(format!("PPTP dial failed: {error:#}"));
                }
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            if let Some(active) = self.active_connection.as_mut() {
                active.phase = ConnectionPhase::Error;
            }
            self.notice = Some(String::from(
                "PPTP is currently supported on Windows only (RAS).",
            ));
        }

        self.persist_client_state()?;
        self.publish_snapshot()
    }

    async fn enrich_outline_profile(&mut self, id: i64) -> Result<()> {
        let Some(config) = crate::db::get_outline_config(id)? else {
            return self.publish_snapshot();
        };
        let host = config.host.clone().unwrap_or_default();
        if host.is_empty() {
            let _ = self.send_event_result(ClientEvent::ReloadProtocolProfiles);
            return self.publish_snapshot();
        }
        if let Some(info) = crate::ovpn::enrich_remote_location(&host).await {
            let _ = crate::db::update_outline_location(id, &info);
            self.notice = Some(format!(
                "Outline '{}': {} · {} {}",
                config.name,
                if info.ip.is_empty() {
                    host.as_str()
                } else {
                    info.ip.as_str()
                },
                info.country,
                info.city
            ));
        }
        let _ = self.send_event_result(ClientEvent::ReloadProtocolProfiles);
        self.publish_snapshot()
    }

    /// Enrich a proxy profile's location from its host (GeoIP, no secrets).
    async fn enrich_proxy_profile(&mut self, id: i64) -> Result<()> {
        let Some(config) = crate::db::get_proxy_config(id)? else {
            return self.publish_snapshot();
        };
        let host = config.host.clone().unwrap_or_default();
        if host.is_empty() {
            let _ = self.send_event_result(ClientEvent::ReloadProtocolProfiles);
            return self.publish_snapshot();
        }
        if let Some(info) = crate::ovpn::enrich_remote_location(&host).await {
            let _ = crate::db::update_proxy_location(id, &info);
            self.notice = Some(format!(
                "Proxy '{}': {} · {} {}",
                config.name,
                if info.ip.is_empty() {
                    host.as_str()
                } else {
                    info.ip.as_str()
                },
                info.country,
                info.city
            ));
        }
        let _ = self.send_event_result(ClientEvent::ReloadProtocolProfiles);
        self.publish_snapshot()
    }

    /// Connect a plain proxy: verify TCP reachability, then apply OS
    /// system-proxy settings (desktop: gsettings / WinINET / macOS
    /// networksetup; Android: per-app SOCKS via VpnService — no system
    /// proxy change). No TUN, no kill-switch: the panel says so.
    async fn connect_to_proxy(
        &mut self,
        id: i64,
        _system_wide: bool,
        password: Option<String>,
    ) -> Result<()> {
        if let Some(r) = self.reject_if_other_tunnel_busy("proxy_") {
            return r;
        }
        // New session generation: a Cancel during bring-up aborts below.
        self.connect_generation = self.connect_generation.wrapping_add(1);
        let gen = self.connect_generation;
        self.set_op_progress("connect", 0.05, "Parsing proxy address…");
        let config = match crate::db::get_proxy_config(id)? {
            Some(c) => c,
            None => {
                self.clear_op_progress();
                self.notice = Some(String::from("Proxy profile not found."));
                return self.publish_snapshot();
            }
        };
        let kind = config.proxy_kind();
        let ep = match vpn_suite_core::proxy::parse_proxy_input(&config.address, kind) {
            Ok(e) => e,
            Err(error) => {
                self.clear_op_progress();
                self.notice = Some(format!("Invalid proxy: {error:#}"));
                return self.publish_snapshot();
            }
        };
        // Session-only auth: stored username + per-connect password.
        let username = config.username.clone().or(ep.username.clone());
        let secret = password.filter(|p| !p.is_empty()).or(ep.password.clone());

        // Remember the direct IP first so we can PROVE the exit changed
        // (this is the whatsmyip check, built in).
        let direct_ip = self
            .local_ip_info
            .as_ref()
            .map(|i| i.ip.clone())
            .unwrap_or_default();

        self.active_connection = Some(ActiveConnection {
            server_id: format!("proxy_{id}"),
            server_name: config.name.clone(),
            endpoint: ep.endpoint_label(),
            protocol: VpnProtocol::Proxy,
            phase: ConnectionPhase::Connecting,
            connected_at_unix: None,
            attempt_count: 1,
            session_id: None,
            reserved_client_ip: None,
            server_internal_ip: None,
            tunnel_profile_path: None,
            country_code: config.country_code.clone(),
            tor_exit_info: None,
            cooldown_until_unix: None,
            last_status_unix: Some(unix_now()),
        });
        self.notice = Some(format!(
            "Probing proxy '{}' ({})…",
            config.name,
            ep.endpoint_label()
        ));
        self.set_op_progress("connect", 0.2, "Dialing proxy endpoint…");

        // Verify reachability with a bounded TCP dial (never hang the loop).
        let dial_target = format!("{}:{}", ep.host, ep.port);
        let dial = tokio::time::timeout(
            Duration::from_secs(8),
            tokio::net::TcpStream::connect(dial_target.as_str()),
        )
        .await;
        let reachable = matches!(dial, Ok(Ok(_)));
        if !reachable {
            if let Some(active) = self.active_connection.as_mut() {
                active.phase = ConnectionPhase::Error;
            }
            self.clear_op_progress();
            self.notice = Some(format!(
                "Proxy '{}' unreachable at {} — check host/port and network.",
                config.name,
                ep.endpoint_label()
            ));
            return self.publish_snapshot();
        }
        if gen != self.connect_generation {
            // Cancelled during the dial. Leave teardown to disconnect().
            return self.publish_snapshot();
        }

        self.set_op_progress("connect", 0.4, "Installing system tunnel…");
        // System-wide TUN → remote proxy (root helper owns it, like Tor).
        // This is what routes EVERY app through the proxy so IP-check
        // sites show the proxy's IP — gsettings alone never did that.
        #[cfg(target_os = "linux")]
        {
            let kind_pref = kind.as_pref().to_string();
            let (host, port, user, pass) = (
                ep.host.clone(),
                ep.port,
                username.clone(),
                secret.clone(),
            );
            let reply = tokio::task::spawn_blocking(move || {
                crate::helper::send(
                    "proxy_start",
                    serde_json::json!({
                        "host": host,
                        "port": port,
                        "kind": kind_pref,
                        "username": user,
                        "password": pass,
                    }),
                )
            })
            .await
            .unwrap_or(None);
            match reply {
                Some(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {}
                Some(v) => {
                    let err = v
                        .get("error")
                        .and_then(|x| x.as_str())
                        .unwrap_or("helper error");
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Error;
                    }
                    self.clear_op_progress();
                    self.notice = Some(format!("Proxy tunnel failed: {err}"));
                    return self.publish_snapshot();
                }
                None => {
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Error;
                    }
                    self.clear_op_progress();
                    self.notice = Some(String::from(
                        "Proxy tunnel needs the helper service (sudo systemctl start zeronode-vpn-helper).",
                    ));
                    return self.publish_snapshot();
                }
            }
        }
        if gen != self.connect_generation {
            return self.publish_snapshot();
        }

        self.set_op_progress("connect", 0.65, "Applying proxy settings…");
        // User-session proxy for apps that respect gsettings/env
        // (browsers, flatpaks) + per-app isolation env. TUN covers L3 —
        // and under isolation the system-wide setting is SKIPPED (it would
        // leak the proxy into non-selected apps past the cgroup split).
        let isolated = crate::db::get_split_enabled() && !crate::db::get_split_apps().is_empty();
        if !isolated {
            let apply_ep = ep.clone();
            let apply_user = username.clone();
            let _ = tokio::task::spawn_blocking(move || {
                platform::proxy_apply(&apply_ep.host, apply_ep.port, apply_ep.kind, apply_user)
            })
            .await;
        }

        // Split tunneling / app isolation: same engine as Tor (cgroup
        // fwmark tables live in the helper). Only the selected apps ride
        // the proxy TUN; everything else goes direct. Prefs are read from
        // the DB here (this is BackendState; the UI mirror lives on the
        // app struct).
        #[cfg(target_os = "linux")]
        {
            let split_on = crate::db::get_split_enabled();
            let split_apps = crate::db::get_split_apps();
            if split_on && !split_apps.is_empty() {
                let apps = split_apps.clone();
                // Bounded: a slow helper must not wedge the connect.
                let _ = tokio::time::timeout(
                    Duration::from_secs(20),
                    tokio::task::spawn_blocking(move || {
                        crate::helper::send(
                            "split_apply",
                            serde_json::json!({ "mode": "only", "apps": apps }),
                        )
                    }),
                )
                .await;
            }
        }
        if gen != self.connect_generation {
            return self.publish_snapshot();
        }

        self.set_op_progress("connect", 0.85, "Verifying exit IP…");
        // Prove the exit. Full-tunnel mode: fetch the public IP THROUGH the
        // tunnel routes (leaves via the proxy) and compare with direct.
        // Isolation mode: this backend rides direct BY DESIGN (it is not a
        // selected app), so a route-based fetch can never show the proxy
        // exit — prove it by speaking THROUGH the proxy instead. Give routes
        // a moment to settle first.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let exit_ip = if isolated {
            probe_exit_via_proxy(
                &ep.host,
                ep.port,
                kind.as_pref(),
                username.clone(),
                secret.clone(),
            )
            .await
        } else {
            tokio::time::timeout(
                Duration::from_secs(12),
                crate::tor_geo::resolve_local_ip(),
            )
            .await
            .ok()
            .flatten()
            .map(|info| info.ip)
            .unwrap_or_default()
        };
        // Enrich location from the exit IP when it changed.
        if !exit_ip.is_empty() && exit_ip != direct_ip {
            if let Some(info) = crate::ovpn::enrich_remote_location(&exit_ip).await {
                let _ = crate::db::update_proxy_location(id, &info);
                if let Some(active) = self.active_connection.as_mut() {
                    if !info.country_code.is_empty() {
                        active.country_code = Some(info.country_code.clone());
                    }
                    active.endpoint = exit_ip.clone();
                }
            }
        }

        if let Some(active) = self.active_connection.as_mut() {
            active.phase = ConnectionPhase::Connected;
            active.connected_at_unix = Some(unix_now());
        }
        crate::db::set_selected_proxy_id(Some(id));
        // Exit-IP proof decides the outcome. Full-tunnel mode: an unchanged
        // or missing exit means traffic bypassed the proxy — roll the TUN
        // straight back instead of showing a fake "ACTIVE". Isolation mode:
        // an empty probe means "unverified" (the dial + split_apply are the
        // enforcement — a route-based proof is impossible by design); only
        // an explicit UNCHANGED ip seen THROUGH the proxy itself proves a
        // leak and rolls back.
        let failed = if isolated {
            !exit_ip.is_empty() && !direct_ip.is_empty() && exit_ip == direct_ip
        } else {
            exit_ip.is_empty() || exit_ip == direct_ip
        };
        if failed {
            #[cfg(target_os = "linux")]
            {
                let _ = tokio::time::timeout(
                    Duration::from_secs(8),
                    tokio::task::spawn_blocking(|| {
                        crate::helper::send("proxy_stop", serde_json::json!({}))
                    }),
                )
                .await;
                let _ = tokio::task::spawn_blocking(|| {
                    let _ = platform::stop_socks_system_tunnel();
                    platform::proxy_disable_all();
                })
                .await;
            }
            if let Some(active) = self.active_connection.as_mut() {
                active.phase = ConnectionPhase::Error;
            }
            self.clear_op_progress();
            self.notice = Some(if exit_ip.is_empty() {
                format!(
                    "Proxy tunnel carried no verifiable traffic for '{}' — rolled back (no blackhole). Check the proxy and retry.",
                    config.name,
                )
            } else {
                format!(
                    "Proxy tunnel is up for '{}' but the exit IP is unchanged ({exit_ip}) — traffic bypassed the proxy, so it was rolled back. Check split-tunnel settings.",
                    config.name,
                )
            });
            return self.publish_snapshot();
        }
        self.set_op_progress("connect", 1.0, "Proxy active");
        self.clear_op_progress();
        let split_suffix = {
            let n = crate::db::get_split_apps().len();
            if crate::db::get_split_enabled() && n > 0 {
                format!(" Split tunnel: only {n} selected app(s) via proxy")
            } else {
                String::from(" All apps via proxy")
            }
        };
        self.notice = Some(if isolated && exit_ip.is_empty() {
            // Proved via dial + split_apply; the exit can't be observed from
            // here because this app rides direct. Verify inside a selected
            // app (e.g. whatsmyip in Brave).
            format!(
                "Proxy ACTIVE for '{}' ({} {}) — isolated: only {} selected app(s) via proxy, rest direct (this app shows its direct IP). Exit IP unverified from here — check it inside a selected app.",
                config.name,
                kind.display_name(),
                ep.endpoint_label(),
                crate::db::get_split_apps().len(),
            )
        } else {
            format!(
                "Proxy ACTIVE for '{}' ({} {}) — exit IP {exit_ip} (was {direct_ip}). System-wide{split_suffix}.",
                config.name,
                kind.display_name(),
                ep.endpoint_label(),
                split_suffix = if kind == vpn_suite_core::proxy::ProxyKind::Https {
                    format!("{split_suffix}; note: TUN drives it as HTTP CONNECT")
                } else {
                    split_suffix
                },
            )
        });
        let _ = self.send_event_result(ClientEvent::ReloadProtocolProfiles);
        self.publish_snapshot()
    }

    async fn connect_to_outline(&mut self, id: i64, system_wide: bool) -> Result<()> {
        if let Some(r) = self.reject_if_other_tunnel_busy("outline_") {
            return r;
        }
        self.set_op_progress("connect", 0.05, "Parsing access key…");
        let config = match crate::db::get_outline_config(id)? {
            Some(c) => c,
            None => {
                self.clear_op_progress();
                self.notice = Some(String::from("Outline profile not found."));
                return self.publish_snapshot();
            }
        };
        let ep = match vpn_suite_core::outline::parse_outline_input(&config.access_key) {
            Ok(e) => e,
            Err(error) => {
                self.clear_op_progress();
                self.notice = Some(format!("Invalid Outline key: {error:#}"));
                return self.publish_snapshot();
            }
        };

        self.active_connection = Some(ActiveConnection {
            server_id: format!("outline_{id}"),
            server_name: config.name.clone(),
            endpoint: ep.endpoint_label(),
            protocol: VpnProtocol::Outline,
            phase: ConnectionPhase::Connecting,
            connected_at_unix: None,
            attempt_count: 1,
            session_id: None,
            reserved_client_ip: None,
            server_internal_ip: None,
            tunnel_profile_path: None,
            country_code: config.country_code.clone(),
            tor_exit_info: None,
            cooldown_until_unix: None,
            last_status_unix: Some(unix_now()),
        });
        self.notice = Some(format!(
            "Starting Outline '{}' ({})…",
            config.name,
            ep.endpoint_label()
        ));
        self.set_op_progress("connect", 0.12, "Preparing Shadowsocks…");

        #[cfg(target_os = "windows")]
        {
            if system_wide && !platform::is_elevated() {
                match platform::relaunch_elevated_with_args(&[
                    &format!("--auto-connect-outline={id}"),
                ]) {
                    Ok(()) => {
                        self.set_op_progress("connect", 0.2, "Requesting Administrator…");
                        self.notice = Some(String::from(
                            "Accepted UAC — restarting elevated for Outline…",
                        ));
                        let _ = self.publish_snapshot();
                        platform::exit_after_relaunch();
                    }
                    Err(error) => {
                        if let Some(active) = self.active_connection.as_mut() {
                            active.phase = ConnectionPhase::Error;
                        }
                        self.clear_op_progress();
                        self.notice = Some(format!(
                            "Outline system tunnel needs Administrator ({error:#})."
                        ));
                        return self.publish_snapshot();
                    }
                }
            }

            self.set_op_progress(
                "connect",
                0.28,
                "Starting embedded Shadowsocks (SOCKS)…",
            );
            // Yield so the UI paints the progress stage before the blocking start.
            tokio::task::yield_now().await;
            match platform::start_outline(
                &ep.method,
                &ep.password,
                &ep.host,
                ep.port,
                system_wide,
            ) {
                Ok(socks_port) => {
                    self.set_op_progress(
                        "connect",
                        if system_wide { 0.72 } else { 0.85 },
                        if system_wide {
                            "System TUN up — verifying routes…"
                        } else {
                            "SOCKS ready…"
                        },
                    );
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Connected;
                        active.connected_at_unix = Some(unix_now());
                    }
                    self.notice = Some(format!(
                        "Outline ACTIVE for '{}' (SOCKS 127.0.0.1:{socks_port}{}). Refreshing Your IP…",
                        config.name,
                        if system_wide { " + system TUN" } else { "" }
                    ));
                    let _ = self.publish_snapshot();
                    if system_wide {
                        self.set_op_progress("connect", 0.85, "Refreshing public IP…");
                        let _ = self.refresh_public_ip_after_tunnel().await;
                    }
                    self.set_op_progress("connect", 1.0, "Connected");
                    // Brief hold at 100% then clear so the bar doesn't stick forever.
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    self.clear_op_progress();
                }
                Err(error) => {
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Error;
                    }
                    self.clear_op_progress();
                    self.notice = Some(format!("Outline failed: {error:#}"));
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            if system_wide && !platform::is_elevated() {
                match platform::relaunch_elevated_with_args(&[
                    &format!("--auto-connect-outline={id}"),
                ]) {
                    Ok(()) => {
                        self.set_op_progress("connect", 0.2, "Requesting Administrator…");
                        self.notice = Some(String::from(
                            "Accepted — restarting elevated for Outline (pkexec)…",
                        ));
                        let _ = self.publish_snapshot();
                        platform::exit_after_relaunch();
                    }
                    Err(error) => {
                        if let Some(active) = self.active_connection.as_mut() {
                            active.phase = ConnectionPhase::Error;
                        }
                        self.clear_op_progress();
                        self.notice = Some(format!(
                            "Outline system tunnel needs Administrator ({error:#})."
                        ));
                        return self.publish_snapshot();
                    }
                }
            }

            self.set_op_progress(
                "connect",
                0.28,
                "Starting embedded Shadowsocks (SOCKS)…",
            );
            tokio::task::yield_now().await;
            match platform::start_outline(
                &ep.method,
                &ep.password,
                &ep.host,
                ep.port,
                system_wide,
            ) {
                Ok(socks_port) => {
                    self.set_op_progress(
                        "connect",
                        if system_wide { 0.72 } else { 0.85 },
                        if system_wide {
                            "System TUN up — verifying routes…"
                        } else {
                            "SOCKS ready…"
                        },
                    );
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Connected;
                        active.connected_at_unix = Some(unix_now());
                    }
                    self.notice = Some(format!(
                        "Outline ACTIVE for '{}' (SOCKS 127.0.0.1:{socks_port}{}). Refreshing Your IP…",
                        config.name,
                        if system_wide { " + system TUN" } else { "" }
                    ));
                    let _ = self.publish_snapshot();
                    if system_wide {
                        self.set_op_progress("connect", 0.85, "Refreshing public IP…");
                        let _ = self.refresh_public_ip_after_tunnel().await;
                    }
                    self.set_op_progress("connect", 1.0, "Connected");
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    self.clear_op_progress();
                }
                Err(error) => {
                    if let Some(active) = self.active_connection.as_mut() {
                        active.phase = ConnectionPhase::Error;
                    }
                    self.clear_op_progress();
                    self.notice = Some(format!("Outline failed: {error:#}"));
                }
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            let _ = system_wide;
            if let Some(active) = self.active_connection.as_mut() {
                active.phase = ConnectionPhase::Error;
            }
            self.clear_op_progress();
            self.notice = Some(String::from(
                "Outline system tunnel is currently implemented on Windows (sslocal + TUN).",
            ));
        }

        self.persist_client_state()?;
        self.publish_snapshot()
    }

    async fn launch_tor_isolated_app(&mut self, id: i64) -> Result<()> {
        let apps = crate::db::list_tor_isolated_apps().unwrap_or_default();
        let Some(app) = apps.into_iter().find(|a| a.id == id) else {
            self.notice = Some(String::from("Isolated app not found."));
            return self.publish_snapshot();
        };
        let port = match self.tor_socks_port {
            Some(p) => p,
            None => {
                self.notice = Some(String::from(
                    "Tor SOCKS5 is not up. Connect Tor first, then launch the app.",
                ));
                return self.publish_snapshot();
            }
        };
        let proxy = format!("socks5://127.0.0.1:{port}");
        let socks_url = format!("socks5h://127.0.0.1:{port}");
        let path = std::path::PathBuf::from(&app.path);
        if !path.is_file() {
            self.notice = Some(format!("App path missing: {}", app.path));
            return self.publish_snapshot();
        }

        let mut cmd = std::process::Command::new(&path);
        cmd.env("ALL_PROXY", &socks_url);
        cmd.env("all_proxy", &socks_url);
        cmd.env("HTTP_PROXY", &proxy);
        cmd.env("HTTPS_PROXY", &proxy);
        cmd.env("http_proxy", &proxy);
        cmd.env("https_proxy", &proxy);
        // Chromium-family browsers honor --proxy-server.
        let lower = app.path.to_ascii_lowercase();
        if lower.contains("chrome")
            || lower.contains("msedge")
            || lower.contains("brave")
            || lower.contains("chromium")
            || lower.contains("opera")
            || lower.contains("vivaldi")
        {
            cmd.arg(format!("--proxy-server=socks5://127.0.0.1:{port}"));
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x00000010); // CREATE_NEW_CONSOLE so GUI apps work
        }
        match cmd.spawn() {
            Ok(_) => {
                self.notice = Some(format!(
                    "Launched '{}' through Tor SOCKS5 127.0.0.1:{port}.",
                    app.name
                ));
            }
            Err(error) => {
                self.notice = Some(format!("Could not launch {}: {error}", app.name));
            }
        }
        self.publish_snapshot()
    }

    async fn connect_to_tor(&mut self) -> Result<()> {
        // Serialize Connect: a second click while a Tor session already
        // exists (Connecting OR Connected) must NOT kill + respawn tor —
        // that orphans the first bootstrap worker, whose premature-death
        // path then tears down the NEW session ("connected, then suddenly
        // broken"). One session at a time; Disconnect first to restart.
        if let Some(active) = self.active_connection.as_ref() {
            if active.server_id == "tor_local" {
                let what = match active.phase {
                    ConnectionPhase::Connecting => "already bootstrapping",
                    _ => "already connected",
                };
                self.notice = Some(format!(
                    "Tor is {what} (SOCKS5 on {}). Disconnect first to restart it.",
                    self.tor_socks_port
                        .map(|p| format!("127.0.0.1:{p}"))
                        .unwrap_or_else(|| String::from("local port"))
                ));
                return self.publish_snapshot();
            }
            // A *different* protocol is up — same rule as the other cards.
            self.notice = Some(String::from(
                "Another VPN is connected — disconnect it first to use Tor.",
            ));
            return self.publish_snapshot();
        }
        // New session generation: any worker from a previous session is
        // stale from here on (its commands are ignored by the handlers).
        self.connect_generation = self.connect_generation.wrapping_add(1);
        self.tor_session_gen = self.connect_generation;
        self.tor_last_pct = 0;
        self.tor_pct_stall_since = unix_now();
        self.disconnect_in_flight = false;
        // ISOLATION PRE-FLIGHT: never start Tor when isolation is wanted
        // but cannot be enforced (helper down). Otherwise we'd bring up a
        // system-wide TUN with no split to ride it — exactly the "Brave
        // shows the real IP / tunnel without isolation" circle.
        // SOCKS-only ("apps" tor isolation mode) needs no helper and is
        // always safe, so only gate the system-route path.
        #[cfg(target_os = "linux")]
        {
            let apps_only = crate::db::get_tor_isolation_mode() == "apps";
            if !apps_only && split_isolation_wanted() && !crate::helper::available() {
                self.notice = Some(String::from(
                    "Not connecting: app isolation is on but the helper service is down, so the split could not be enforced. Start the helper (sudo systemctl start zeronode-vpn-helper) and retry — refusing to leave a tunnel up without isolation.",
                ));
                return self.publish_snapshot();
            }
        }
        // System-wide Tor VPN needs Administrator (Wintun + route add).
        // App-isolation mode only needs the local SOCKS5 — skip UAC.
        // If we are not elevated, offer UAC once; on Accept we relaunch with
        // `--auto-connect-tor` and exit this process. On Cancel we still
        // bring up SOCKS5-only so GeoIP/animation work (no silent kill).
        let apps_only = crate::db::get_tor_isolation_mode() == "apps";
        #[cfg(target_os = "windows")]
        {
            if !apps_only && !platform::is_elevated() {
                match platform::relaunch_elevated_with_args(&["--auto-connect-tor"]) {
                    Ok(()) => {
                        self.notice = Some(String::from(
                            "Accepted UAC — restarting elevated for system-wide Tor VPN…",
                        ));
                        let _ = self.publish_snapshot();
                        platform::exit_after_relaunch();
                    }
                    Err(error) => {
                        tracing::warn!(
                            "UAC elevation declined/failed for Tor system VPN: {error:#}; continuing SOCKS5-only"
                        );
                        self.notice = Some(format!(
                            "System-wide Tor VPN needs Administrator ({error:#}). Starting SOCKS5-only — enable routing after running as admin."
                        ));
                        let _ = self.publish_snapshot();
                    }
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = apps_only;
        }

        // Linux: use distro-aware resolver (bundled expert bundle 15.0.17 with fallback to system tor).
        // Windows: legacy tor.exe bundle.
        #[cfg(target_os = "linux")]
        let tor_exe = match platform::resolve_tor_binary() {
            Some(p) => p,
            None => {
                self.notice = Some(String::from(
                    "Tor not found. Install tor (sudo apt install tor / sudo pacman -S tor / sudo dnf install tor) or run tools/fetch-tor-linux.sh and rebuild.",
                ));
                return self.publish_snapshot();
            }
        };
        #[cfg(not(target_os = "linux"))]
        let tor_exe = {
            let exe_path = std::env::current_exe().unwrap_or_default();
            let exe_dir = exe_path.parent().unwrap_or(std::path::Path::new("")).to_path_buf();
            let mut tor_exe = exe_dir.join("assets/tor/tor.exe");
            if !tor_exe.exists() {
                tor_exe = std::env::current_dir().unwrap_or_default().join("apps/client/assets/tor/tor.exe");
            }
            if !tor_exe.exists() {
                tor_exe = exe_dir.join("../../apps/client/assets/tor/tor.exe");
            }
            if !tor_exe.exists() {
                self.notice = Some(format!("Tor executable not found in bundle. Looked for {:?}", tor_exe));
                return self.publish_snapshot();
            }
            tor_exe
        };

        // Find free loopback ports: Tor SOCKS5 + the transparent-proxy
        // listeners (TransPort/DNSPort) used by the isolation path.
        fn free_port(fallback: u16) -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .ok()
                .and_then(|l| l.local_addr().ok().map(|a| a.port()))
                .unwrap_or(fallback)
        }
        let socks_port = free_port(9050);
        let trans_port = free_port(9040);
        let dns_port = free_port(5353);

        // Remember the port so a later `ApplyTorSystemRoute` command can
        // attach tun2proxy to the right SOCKS5 listener. Fresh session:
        // allow the full bootstrap retry budget again even if a previous
        // session's Disconnect had parked it at the cancelled sentinel.
        self.tor_socks_port = Some(socks_port);
        self.tor_trans_port = Some(trans_port);
        self.tor_dns_port = Some(dns_port);
        self.tor_trans_active = false;
        self.tor_netns_active = false;
        self.tor_netns_ready = false;
        self.tor_route_attempts = 0;
        // Consume a forced-netns restart request (set by the isolation
        // fallback when transparent failed at runtime): this connect skips
        // the transparent candidate and pre-creates the netns path.
        let force_netns = self.tor_force_netns;
        self.tor_force_netns = false;

        // MODE PRESELECT (Linux, B11): the transparent candidate (cgroup2 +
        // iptables cgroup match) gets a loopback-only torrc and NO veth —
        // the host stays untouched. Otherwise (or on forced retry) build
        // the `zn-iso` netns + veth BEFORE writing torrc, so Tor can bind
        // Socks/Trans/DNS on the host veth address (10.200.1.1). No TUN,
        // no host routes/DNS touched either way. On an old helper (unknown
        // command) this fails fast with the legacy sentinel and we proceed
        // without veth binds (enforce falls back).
        #[cfg(target_os = "linux")]
        {
            if split_isolation_wanted() && (!trans_candidate() || force_netns) {
                let reply = tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    tokio::task::spawn_blocking(move || {
                        crate::helper::send(
                            "netns_create",
                            serde_json::json!({
                                "trans_port": trans_port,
                                "dns_port": dns_port,
                                "socks_port": socks_port,
                            }),
                        )
                    }),
                )
                .await
                .unwrap_or(Ok(None))
                .unwrap_or(None);
                match reply {
                    Some(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {
                        self.tor_netns_ready = true;
                        tracing::info!("netns pre-created for Tor isolation");
                    }
                    Some(v) => {
                        let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("");
                        if err.contains("unknown command") {
                            tracing::info!("old helper — no netns_create; continuing without veth binds");
                        } else {
                            tracing::warn!("netns pre-create failed ({err}); continuing without veth binds");
                        }
                    }
                    None => {
                        tracing::warn!("helper not running at Tor connect; continuing without netns");
                    }
                }
            }
        }

        // Detect Tor's LAN source IP BEFORE any TUN exists. It becomes
        // torrc `OutboundBindAddress` + the helper's `from <ip> lookup 100`
        // policy route, so ALL of Tor's egress bypasses the TUN uniformly.
        // Without this, Tor's later guard rotations fall into the TUN and
        // circuits collapse ~1 min after connect ("no internet" in Firefox
        // while the app says Connected). Unprivileged `ip` is enough.
        // `None` simply means "guard-IP bypass only" (legacy behaviour).
        #[cfg(target_os = "linux")]
        let outbound_ip: Option<String> = detect_lan_source_ip();
        #[cfg(not(target_os = "linux"))]
        let outbound_ip: Option<String> = None;
        self.tor_outbound_ip = outbound_ip.clone();
        if let Some(ref ip) = outbound_ip {
            tracing::info!("Tor outbound bind address: {ip}");
        }

        self.active_connection = Some(ActiveConnection {
            server_id: "tor_local".into(),
            server_name: "Tor (Connecting...)".into(),
            endpoint: format!("127.0.0.1:{}", socks_port),
            protocol: vpn_suite_core::model::VpnProtocol::WireGuard, // Hack for UI
            phase: ConnectionPhase::Connecting,
            connected_at_unix: Some(unix_now()),
            attempt_count: 0,
            session_id: None,
            reserved_client_ip: None,
            server_internal_ip: None,
            tunnel_profile_path: None,
            cooldown_until_unix: None,
            tor_exit_info: None,
            country_code: None,
            last_status_unix: None,
        });

        let tor_dir = tor_exe.parent().unwrap_or(std::path::Path::new("")).to_path_buf();

        // Kill any existing tor processes first (fully silent — no console flash).
        #[cfg(target_os = "linux")]
        {
            let _ = platform::kill_process_by_name("tor");
        }
        // Small non-blocking wait so the old port releases. (A blocking
        // std sleep here used to stall the whole backend select loop —
        // queued Disconnect clicks waited behind it.)
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        // Persistent DataDirectory (NOT a fresh temp dir per connect): Tor
        // caches consensus + guard state on disk, so reconnects bootstrap in
        // ~6s warm instead of cold-fetching every time (the old
        // `temp_dir/vpn_suite_tor_data_{now}` + `AvoidDiskWrites 1` threw the
        // cache away on every click — a measurable share of the "3 minutes
        // vs Android <1 minute" gap; Android reuses its cache). Truncate only
        // the notice.log so the bootstrap worker never reads a stale 100%.
        let tor_data_dir = self.paths.base_dir.join("tor-data");
        let _ = std::fs::create_dir_all(&tor_data_dir);
        let stale_log = tor_data_dir.join("notice.log");
        let _ = std::fs::remove_file(&stale_log);
        let torrc_path = tor_data_dir.join("torrc");
        // Linux: bundled geoip at tor_dir/geoip (/usr/share/vpn-client/tor-linux/geoip),
        // system tor geoip at /usr/share/tor/geoip, dev fallback.
        let geoip_path = {
            #[cfg(target_os = "linux")]
            {
                let candidates = [
                    tor_dir.join("geoip"),
                    std::path::PathBuf::from("/usr/share/tor/geoip"),
                    std::path::PathBuf::from("/usr/share/vpn-client/tor-linux/geoip"),
                    std::path::PathBuf::from("apps/client/assets/tor-linux/geoip"),
                ];
                candidates
                    .into_iter()
                    .find(|p| p.is_file())
                    .unwrap_or_else(|| tor_dir.join("geoip"))
                    .display()
                    .to_string()
                    .replace('\\', "/")
            }
            #[cfg(not(target_os = "linux"))]
            {
                tor_dir.join("geoip").display().to_string().replace('\\', "/")
            }
        };
        let geoip6_path = {
            #[cfg(target_os = "linux")]
            {
                let candidates = [
                    tor_dir.join("geoip6"),
                    std::path::PathBuf::from("/usr/share/tor/geoip6"),
                    std::path::PathBuf::from("/usr/share/vpn-client/tor-linux/geoip6"),
                    std::path::PathBuf::from("apps/client/assets/tor-linux/geoip6"),
                ];
                candidates
                    .into_iter()
                    .find(|p| p.is_file())
                    .unwrap_or_else(|| tor_dir.join("geoip6"))
                    .display()
                    .to_string()
                    .replace('\\', "/")
            }
            #[cfg(not(target_os = "linux"))]
            {
                tor_dir.join("geoip6").display().to_string().replace('\\', "/")
            }
        };
    // SocksPort: fixed auth is used by our GeoIP client so IsolateSOCKSAuth
    // reuses one circuit family. NoIsolateDest* reduces exit hopping between
    // different probe hosts (still real Tor privacy; just less confusing IPs).
    // NOTE: no PreferIPv6 flag here — the TUN is IPv4-only and the global
    // ClientUseIPv6 0 below already keeps Tor on IPv4 guards. (A stray
    // "PreferIPv6 0" on the SocksPort line was parsed as an unknown
    // SocksPort option '"0"' and actually ENABLED v6 preference.)
    // IPv6 is forced off for the Tor *client* path: on IPv4-only consumer
    // links the default "auto" makes Tor attempt IPv6 ORPorts that fail,
    // stalling bootstrap at 80% and breaking Tor via our TUN which is
    // IPv4-only. Explicit 0 makes Tor content with IPv4 guards (polished).
    //
    // Bridges (default OFF): Snowflake is built in (bundled lyrebird PT +
    // the default bridge line with full params — lyrebird is not Tor
    // Browser and needs url/front/ice spelled out). obfs4 reuses lyrebird
    // as the transport, but bridge lines MUST be pasted by the user.
    // Exit-country forcing appends ExitNodes + StrictNodes when set.
    let bridge_snippet = match self.tor_bridge_torrc() {
        Ok(s) => s,
        Err(msg) => {
            self.notice = Some(msg);
            return self.publish_snapshot();
        }
    };
    let exit_snippet = self.tor_exit_torrc();
    // Short session label for the progress bar ("via Snowflake · exit DE").
    self.tor_via_label = self.tor_via_label_text();
    // veth binds for hard isolation: ONLY when the netns pre-create above
    // succeeded (veth 10.200.1.1 exists). Binding a non-existent address
    // makes Tor refuse to start — never emit these speculatively.
    let veth_binds = if self.tor_netns_ready {
        format!(
            "SocksPort 10.200.1.1:{socks_port} IsolateSOCKSAuth NoIsolateDestAddr NoIsolateDestPort\n\
             TransPort 10.200.1.1:{trans_port}\n\
             DNSPort 10.200.1.1:{dns_port}\n"
        )
    } else {
        String::new()
    };
    let torrc_content = format!(
            "DataDirectory {}\n\
             SocksPort 127.0.0.1:{} IsolateSOCKSAuth NoIsolateDestAddr NoIsolateDestPort\n\
             TransPort 127.0.0.1:{}\n\
             DNSPort 127.0.0.1:{}\n\
             {}\
             ClientUseIPv6 0\n\
             ClientPreferIPv6ORPort 0\n\
             {}\
             {}\
             {}\
             GeoIPFile {}\n\
             GeoIPv6File {}\n\
             Log notice file {}\n",
            tor_data_dir.display().to_string().replace('\\', "/"),
            socks_port,
            // Transparent-proxy listeners for the isolation path (Linux:
            // selected apps' TCP/DNS are REDIRECTed here by iptables — no
            // TUN, no routes, no DNS takeover, so non-selected apps stay
            // fully direct). Always configured; harmless when unused.
            trans_port,
            dns_port,
            // Hard-isolation listeners on the host veth (netns processes
            // reach Tor here; host loopback keeps working as before).
            veth_binds,
            // Pin ALL of Tor's outbound TCP to the LAN source address so the
            // helper's `from <ip> lookup 100` policy route keeps Tor's guard
            // + directory connections off the TUN (no routing loop, no guard
            // chasing). Empty when detection failed — plain Tor behaviour.
            outbound_ip
                .as_deref()
                .map(|ip| format!("OutboundBindAddress {ip}\n"))
                .unwrap_or_default(),
            bridge_snippet,
            exit_snippet,
            geoip_path,
            geoip6_path,
            tor_data_dir
                .join("notice.log")
                .display()
                .to_string()
                .replace('\\', "/"),
        );
        let _ = std::fs::write(&torrc_path, torrc_content);

        // Spawn Tor and verify it started
        let tor_exe_clone = tor_exe.clone();
        let torrc_path_clone = torrc_path.clone();
        let tor_dir_clone = tor_dir.clone();
        let tx = self.command_tx.clone();
        let mut geoip = self.geoip.clone();
        // Always re-open mmdb from disk in the worker if the in-memory stack
        // was still None when Connect was clicked (download race).
        let geo_dir = self.paths.base_dir.join("geoip");
        // Worker's copy for real bootstrap-% reporting (kills the "stuck at
        // 18%" perception: the bar now tracks tor's actual notice.log).
        let tor_notice_log = tor_data_dir.join("notice.log");

        std::thread::spawn(move || {
            let child = {
                let mut cmd = std::process::Command::new(&tor_exe_clone);
                cmd.args(["-f", torrc_path_clone.to_str().unwrap_or("")])
                    .current_dir(&tor_dir_clone)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                #[cfg(target_os = "windows")]
                {
                    use std::os::windows::process::CommandExt;
                    // CREATE_NO_WINDOW — tor.exe is a console subsystem binary.
                    cmd.creation_flags(0x08000000);
                }
                #[cfg(target_os = "linux")]
                {
                    // If the GUI is hard-killed (SIGKILL / task manager End
                    // Task), the child tor would otherwise orphan and keep its
                    // circuits + SocksPort open, leaking the VPN and blocking
                    // the next bootstrap at 18%. PDEATHSIG makes the kernel
                    // deliver SIGTERM to tor automatically when this parent dies.
                    use std::os::unix::process::CommandExt;
                    unsafe {
                        cmd.pre_exec(|| {
                            // SAFETY: prctl is async-signal-safe; we are in the
                            // child after fork but before exec.
                            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                            Ok(())
                        });
                    }
                }
                cmd.spawn()
            };

            match child {
                Ok(mut process) => {
                    // Give tor a few seconds to bind SOCKS, then confirm it's alive.
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    match process.try_wait() {
                        Ok(Some(_status)) => {
                            // Stale-safe death report ( NOT a blind Disconnect:
                            // a second Connect may own the session by now).
                            let _ = tx.send(ClientCommand::TorFailed { socks_port });
                            return;
                        }
                        Ok(None) => {}
                        Err(_) => {
                            let _ = tx.send(ClientCommand::TorFailed { socks_port });
                            return;
                        }
                    }

                    // Run the async half on the shared backend runtime —
                    // a throwaway current-thread runtime per click wasted an
                    // I/O driver + timer wheel every time.
                    let Some(handle) = BACKEND_RT.get().cloned() else {
                        let _ = tx.send(ClientCommand::TorFailed { socks_port });
                        return;
                    };
                    // Lifetime anchor: the prelude thread must outlive tor.
                    // Tor is spawned with PR_SET_PDEATHSIG (dies with its
                    // spawner); if this thread returns now, tor is orphaned
                    // into a half-dead state and exits within seconds, every
                    // time. So park here until the async half observes tor's
                    // end (or fails to start) — same lifetime as the old
                    // block_on model, minus the private runtime.
                    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
                    struct DoneGuard(Option<tokio::sync::oneshot::Sender<()>>);
                    impl Drop for DoneGuard {
                        fn drop(&mut self) {
                            if let Some(tx) = self.0.take() {
                                let _ = tx.send(());
                            }
                        }
                    }
                    handle.spawn(async move {
                        // Fires on EVERY exit path (all returns + panic).
                        let _done = DoneGuard(Some(done_tx));
                        // Late-bind local GeoIP DBs so enrichment works even if
                        // the download finished after the GUI started.
                        if geoip.is_none() {
                            geoip = crate::tor_geo::open_geoip_stack(&geo_dir).await;
                            if let Some(stack) = geoip.clone() {
                                let _ = tx.send(ClientCommand::GeoIpReady(stack));
                            }
                        }

                        let Some(client) = crate::tor_geo::tor_proxy_client(socks_port) else {
                            let _ = tx.send(ClientCommand::TorFailed { socks_port });
                            return;
                        };

                        // Tor bootstrap can take 60–120s+. Poll up to ~6 minutes.
                        let mut geoip_resolved = false;
                        // Real bootstrap % for the progress bar (notice.log).
                        let mut last_pct: u8 = 0;
                        // Fast-path flag: circuit-built signal is sent once.
                        let mut socks_ready_sent = false;
                        for attempt in 0..180 {
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                            if let Ok(Some(status)) = process.try_wait() {
                                tracing::warn!(
                                    "tor.exe exited prematurely (status={status}); aborting GeoIP poll"
                                );
                                let _ = tx.send(ClientCommand::TorFailed { socks_port });
                                return;
                            }
                            // Report tor's REAL bootstrap percent + phase so the
                            // UI bar tracks reality instead of parking at 18%.
                            let pct = tor_bootstrap_pct(&tor_notice_log);
                            if pct != last_pct {
                                last_pct = pct;
                                let phase = tor_bootstrap_phase(&tor_notice_log);
                                let _ = tx.send(ClientCommand::TorBootstrapPct { socks_port, pct, phase });
                            }
                            // Fast path: at 100% the circuit is built and
                            // SOCKS is usable — tell the backend to mark
                            // Connected + install the route NOW (phone-fast),
                            // without waiting for the exit GeoIP below.
                            if pct >= 100 && !socks_ready_sent {
                                socks_ready_sent = true;
                                let _ = tx.send(ClientCommand::TorSocksReady { socks_port });
                            }
                            // Retry opening mmdb periodically if still missing.
                            if geoip.is_none() && attempt % 10 == 0 {
                                geoip = crate::tor_geo::try_open_geoip_stack(&geo_dir);
                            }
                            // Exit resolve is EXPENSIVE (rich APIs through
                            // fresh Tor, 10s+ each). Android doesn't gate
                            // usability on it — SocksReady already marked us
                            // Connected at 100% bootstrap. So only resolve
                            // near-done (or rarely as a safety net), never
                            // every few seconds from the start: those doomed
                            // early attempts were the main "slow vs Android"
                            // gap and rate-limited the exits.
                            let want_exit = last_pct >= 90 || attempt % 15 == 0;
                            if want_exit {
                                match crate::tor_geo::resolve_tor_exit(&client, geoip.as_deref()).await {
                                Some(exit_info) => {
                                    let has_country = !exit_info.country_code.is_empty();
                                    tracing::info!(
                                        "Tor GeoIP resolved after {} attempts: {} ({})",
                                        attempt + 1,
                                        exit_info.ip,
                                        exit_info.country_code
                                    );
                                    let _ = tx.send(ClientCommand::TorConnected {
                                        ip: exit_info.ip.clone(),
                                        country: if has_country {
                                            exit_info.country_code.clone()
                                        } else {
                                            String::from("TOR")
                                        },
                                        socks_port,
                                        exit_info: Some(exit_info),
                                    });
                                    // If we only got a partial IP (no country yet),
                                    // keep polling a bit longer for full details.
                                    if has_country {
                                        geoip_resolved = true;
                                        break;
                                    }
                                    // Partial success: still mark resolved so we don't
                                    // fall back to Unknown, but allow a few more tries
                                    // for richer fields by continuing briefly.
                                    geoip_resolved = true;
                                    // Brief refinement for richer fields (was
                                    // 20 rounds / ~40s+ of slow exit fetches
                                    // that held "connecting" long after the
                                    // tunnel was usable — Android refines
                                    // async instead). 4 rounds max (~8s).
                                    for refine in 0..4 {
                                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                                        if let Ok(Some(_)) = process.try_wait() {
                                            break;
                                        }
                                        if geoip.is_none() {
                                            geoip = crate::tor_geo::try_open_geoip_stack(&geo_dir);
                                        }
                                        if let Some(better) =
                                            crate::tor_geo::resolve_tor_exit(&client, geoip.as_deref())
                                                .await
                                        {
                                            if !better.country_code.is_empty() {
                                                tracing::info!(
                                                    "Tor GeoIP refined after partial (try {}): {} ({})",
                                                    refine + 1,
                                                    better.ip,
                                                    better.country_code
                                                );
                                                let _ = tx.send(ClientCommand::TorConnected {
                                                    ip: better.ip.clone(),
                                                    country: better.country_code.clone(),
                                                    socks_port,
                                                    exit_info: Some(better),
                                                });
                                                break;
                                            }
                                        }
                                    }
                                    break;
                                }
                                None => {
                                    if attempt == 0 || attempt % 15 == 0 {
                                        tracing::info!(
                                            "still waiting for Tor GeoIP (attempt {}/180)",
                                            attempt + 1
                                        );
                                    }
                                }
                                }
                            }
                        }
                        if !geoip_resolved {
                            tracing::warn!(
                                "Tor GeoIP never resolved after 180 attempts; UI will show 'Unknown'"
                            );
                            let _ = tx.send(ClientCommand::TorConnected {
                                ip: "Unknown IP".to_string(),
                                country: "TOR".to_string(),
                                socks_port,
                                exit_info: None,
                            });
                        }
                        // Post-connect health monitor: a TUN without a live
                        // Tor behind it bricks the network ("Connected, no
                        // internet" until manual Disconnect). Probe the exit
                        // periodically; three consecutive failures (or a dead
                        // process) report TorFailed, whose handler tears the
                        // session down to idle — but only if this worker's
                        // port still owns the session (stale-safe).
                        // Relaxed on purpose: exits flap, and killing the
                        // whole session on two slow probes is what made Tor
                        // feel broken (the phone app rides through blips).
                        let mut unhealthy = 0u8;
                        let mut ticks = 0u32;
                        loop {
                            // Process-gone is checked every 10s (a dead Tor
                            // with live redirect chains must be torn down
                            // fast — otherwise member traffic piles onto a
                            // dead port, and a local port-reuse could even
                            // capture it). The heavier exit probe stays
                            // ~50s cadence (every 5th tick).
                            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                            if process.try_wait().ok().flatten().is_some() {
                                tracing::warn!("Tor health monitor: tor process gone — reporting TorFailed");
                                let _ = tx.send(ClientCommand::TorFailed { socks_port });
                                return;
                            }
                            ticks += 1;
                            if ticks % 5 != 0 {
                                continue;
                            }
                            match crate::tor_geo::resolve_tor_exit(&client, geoip.as_deref()).await {
                                Some(_) => unhealthy = 0,
                                None => {
                                    unhealthy += 1;
                                    if unhealthy >= 3 {
                                        tracing::warn!("Tor health monitor: exit probe failed 3x (~2min) — reporting TorFailed");
                                        let _ = tx.send(ClientCommand::TorFailed { socks_port });
                                        return;
                                    }
                                }
                            }
                        }
                    });
                    // Park the prelude until the async half observes tor's end
                    // (DoneGuard). Keeps tor's spawner alive exactly as long
                    // as tor itself — see the anchor comment above.
                    let _ = done_rx.blocking_recv();
                }
                Err(_e) => {
                    let _ = tx.send(ClientCommand::TorFailed { socks_port });
                }
            }
        });

        self.persist_client_state()?;
        self.notice = Some(format!(
            "Starting Tor (SOCKS5 on 127.0.0.1:{socks_port})… bootstrapping circuit, then system-wide tunnel."
        ));
        self.publish_snapshot()
    }

    /// Full teardown used by tray Quit and SIGTERM: stop every tunnel via the
    /// root helper (falling back to direct calls), kill Tor, then exit.
    /// Covers: GUI Quit button, tray Quit, tray Disconnect&Quit, SIGTERM from
    /// task manager (`kill`/`pkill`), and the X close→Quit fallback.
    /// Every helper call is spawn_blocking so a hung Unix socket never stalls
    /// the async select loop — and every direct platform call is retried even
    /// if the helper already cleaned up (idempotent).
    async fn teardown_and_quit(&mut self) -> Result<()> {
        tracing::warn!("teardown_and_quit: stopping all tunnels (user Quit / SIGTERM / task manager)");
        // Stop the helper collector (no DNS was ever rerouted, so there
        // is nothing to restore — the danger that caused the wifi outage
        // is gone by construction).
        let _ = self.resolv_backup.take();
        if self.dns_corr_active {
            // Helper-owned collector: ask the root side to stop + restore.
            let _ = tokio::task::spawn_blocking(|| {
                crate::helper::send("dns_stop", serde_json::json!({}));
            })
            .await;
        }
        #[cfg(target_os = "linux")]
        {
            // Helper owns TUN/routes (root). Ask it first — still try direct
            // cleanup afterwards so a helper that wasn't running is not fatal.
            let _ = tokio::task::spawn_blocking(|| {
                let _ = crate::helper::send("tor_stop", serde_json::json!({}));
                let _ = crate::helper::send("wg_stop", serde_json::json!({}));
                let _ = crate::helper::send("ovpn_stop", serde_json::json!({}));
                let _ = crate::helper::send("pptp_stop", serde_json::json!({}));
                let _ = crate::helper::send("ss_stop", serde_json::json!({}));
            })
            .await;
            let _ = tokio::task::spawn_blocking(|| {
                let _ = platform::stop_tor_system_tunnel();
                let _ = platform::stop_wireguard_global();
                let _ = platform::stop_openvpn();
                let _ = platform::stop_pptp();
                let _ = platform::stop_outline();
                let _ = platform::kill_process_by_name("tor");
            })
            .await;
            // Final hard kill of any remaining tor children (pdeathsig not set
            // on older Tor builds → orphans after SIGKILL of GUI).
            let _ = tokio::task::spawn_blocking(|| platform::kill_process_by_name("tor"))
                .await;
        }
        #[cfg(target_os = "windows")]
        {
            let _ = platform::stop_tor_system_tunnel();
            let _ = platform::stop_wireguard_global();
            let _ = platform::stop_pptp();
            let _ = platform::stop_outline();
            silent_windows_kill_image("tor.exe");
        }
        self.tor_system_route_active = false;
        self.tor_socks_port = None;
        self.tor_outbound_ip = None;
        self.tor_route_attempts = 0;
        let _ = self.persist_client_state();
        // Give the helper a beat to apply, then hard-exit the GUI.
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        std::process::exit(0);
    }

    async fn disconnect(&mut self) -> Result<()> {
        // Generation bump FIRST: every background worker (Tor bootstrap
        // loop, retry timers, proxy bring-up) dies on generation mismatch
        // from this point on. This is the core Cancel fix.
        self.connect_generation = self.connect_generation.wrapping_add(1);
        if self.disconnect_in_flight {
            // A teardown is already running — don't queue another behind
            // it (that read as "Cancel does nothing"). Just re-assert the
            // visible state so the click clearly "did something".
            self.set_op_progress("disconnect", 0.5, "Cancelling…");
            return self.publish_snapshot();
        }
        self.disconnect_in_flight = true;
        self.set_op_progress("disconnect", 0.08, "Stopping tunnel…");
        let mut removal_notice = String::new();
        // Capture the active connection before we clear it so UI notices
        // "Disconnecting…" immediately. `publish_snapshot` is emitted inside
        // `set_op_progress`, so the button disables right away.
        let taken = self.active_connection.take();
        let was_connecting = taken
            .as_ref()
            .map(|a| a.phase == ConnectionPhase::Connecting)
            .unwrap_or(false);
        let _ = self.publish_snapshot();
        if let Some(active) = taken {
            if active.server_id == "tor_local" {
                // STRICT REVERSE of connect_to_tor, step by step:
                // connect did: (1) reserve port -> (2) spawn tor -> (3) helper
                // tor_start (TUN/routes/DNS/IPv6) + GUI proxy_enable ->
                // (4) refresh IP via Tor.
                // disconnect undoes: (1) cancel FIRST so stale workers/retries
                // can never resurrect the tunnel -> (2) helper tor_stop ->
                // (3) direct stop + user proxy disable -> (4) kill tor ->
                // (5) refresh IP direct (with timeout, never hang).
                //
                // Step 1 — cancel FIRST (closes the race where a stale
                // TorConnected/ApplyTorSystemRoute in flight re-installs the
                // TUN after we tore it down). Attempts=99 parks the retry
                // budget at "exhausted" until the next Connect resets it.
                self.tor_socks_port = None;
                self.tor_trans_port = None;
                self.tor_dns_port = None;
                self.tor_trans_active = false;
        self.tor_netns_active = false;
                self.tor_outbound_ip = None;
                self.tor_route_attempts = 99;
                self.tor_system_route_active = false;
                let _ = self.publish_snapshot();
                // Step 1b — hard + transparent isolation tear down in
                // milliseconds (netns delete / iptables deletes + cgroup):
                // clear netns FIRST (it owns the isolated Brave processes),
                // then transparent. Bounded, so Disconnect from isolation mode
                // is instant even if the TUN teardown below is slow.
                // Best-effort no-ops when a mode was never on.
                self.set_op_progress("disconnect", 0.15, "Clearing app isolation…");
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    tokio::task::spawn_blocking(|| {
                        crate::helper::send("netns_clear", serde_json::json!({}))
                    }),
                )
                .await;
                self.tor_netns_active = false;
                self.tor_netns_ready = false;
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    tokio::task::spawn_blocking(|| {
                        crate::helper::send("tor_trans_clear", serde_json::json!({}))
                    }),
                )
                .await;
                self.set_op_progress("disconnect", 0.3, "Stopping Tor system route…");
                #[cfg(target_os = "windows")]
                {
                    if let Err(error) = platform::stop_tor_system_tunnel() {
                        removal_notice = format!("Tor tunnel stop warning: {error:#}. ");
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    // Step 2 — helper owns the TUN (root); ask it to tear down.
                    // Tight 3s bounds: Unix-socket round-trips are ~ms; a
                    // longer wait here is what made Disconnect feel dead.
                    // Progress publishes between each stage so the bar moves
                    // for real instead of parking.
                    self.set_op_progress("disconnect", 0.4, "Stopping helper tunnel…");
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        tokio::task::spawn_blocking(|| {
                            crate::helper::send("tor_stop", serde_json::json!({}))
                        }),
                    )
                    .await;
                    // Step 3a — direct stop best-effort for the GUI-owned slot
                    // (no-op when helper owned it; also disables gsettings proxy
                    // via the empty-slot branch).
                    self.set_op_progress("disconnect", 0.55, "Restoring routes…");
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        tokio::task::spawn_blocking(|| platform::stop_tor_system_tunnel()),
                    )
                    .await
                    .unwrap_or(Ok(Ok(())))
                    .unwrap_or(Ok(()))
                    .map_err(|error| removal_notice = format!("Tor tunnel stop warning: {error:#}. "));
                    // Step 3b — explicit user-session proxy off (reverses the
                    // GUI-side proxy_enable done after helper tor_start).
                    self.set_op_progress("disconnect", 0.68, "Restoring proxy…");
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        tokio::task::spawn_blocking(|| {
                            platform::proxy_disable_all();
                        }),
                    )
                    .await;
                }
                self.set_op_progress("disconnect", 0.8, "Stopping Tor process…");
                #[cfg(target_os = "windows")]
                {
                    silent_windows_kill_image("tor.exe");
                    clear_stale_wininet_socks_hint();
                }
                #[cfg(target_os = "linux")]
                {
                    // Step 4 — kill the user-owned tor process (connect spawned it).
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        tokio::task::spawn_blocking(|| platform::kill_process_by_name("tor")),
                    )
                    .await;
                    // Belt-and-braces: ensure routes are gone even if the
                    // helper worker was detached (stop_tor_system_tunnel already
                    // runs tproxy_remove internally when detached, but we retry
                    // once more here for the GUI-owned slot).
                    self.set_op_progress("disconnect", 0.9, "Verifying cleanup…");
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        tokio::task::spawn_blocking(|| {
                            let _ = platform::stop_tor_system_tunnel();
                            platform::proxy_disable_all();
                        }),
                    )
                    .await;
                }
                removal_notice.push_str(
                    "Tor stopped; system routes, DNS, IPv6 and proxy restored.",
                );
            } else if active.server_id.starts_with("ovpn_") {
                self.set_op_progress("disconnect", 0.4, "Stopping OpenVPN…");
                let _ = self.publish_snapshot();
                tokio::time::sleep(Duration::from_millis(220)).await;
                #[cfg(target_os = "linux")]
                {
                    let _ = tokio::task::spawn_blocking(|| crate::helper::send("ovpn_stop", serde_json::json!({})))
                        .await
                        .unwrap_or(None);
                    let _ = tokio::task::spawn_blocking(|| platform::stop_openvpn())
                        .await
                        .unwrap_or(Ok(()));
                }
                #[cfg(not(target_os = "linux"))]
                crate::ovpn::kill_openvpn_processes();
                #[cfg(target_os = "linux")]
                crate::ovpn::kill_openvpn_processes();
                self.set_op_progress("disconnect", 0.65, "Cleaning up…");
                let _ = self.publish_snapshot();
                tokio::time::sleep(Duration::from_millis(180)).await;
                removal_notice.push_str("OpenVPN disconnected; profile stopped.");
            } else if active.server_id.starts_with("wg_") {
                self.set_op_progress("disconnect", 0.4, "Stopping WireGuard…");
                let _ = self.publish_snapshot();
                tokio::time::sleep(Duration::from_millis(220)).await;
                #[cfg(target_os = "linux")]
                {
                    let _ = tokio::task::spawn_blocking(|| crate::helper::send("wg_stop", serde_json::json!({})))
                        .await
                        .unwrap_or(None);
                    let _ = tokio::task::spawn_blocking(|| platform::stop_wireguard_global())
                        .await
                        .unwrap_or(Ok(()));
                }
                #[cfg(target_os = "windows")]
                {
                    let _ = platform::stop_wireguard_global();
                }
                #[cfg(not(any(target_os = "windows", target_os = "linux")))]
                {
                    let _ = platform::stop_wireguard_global();
                }
                self.set_op_progress("disconnect", 0.65, "WireGuard stopped…");
                let _ = self.publish_snapshot();
                tokio::time::sleep(Duration::from_millis(180)).await;
                removal_notice.push_str("WireGuard disconnected; tunnel stopped.");
            } else if active.server_id.starts_with("pptp_") {
                self.set_op_progress("disconnect", 0.4, "Stopping PPTP…");
                let _ = self.publish_snapshot();
                tokio::time::sleep(Duration::from_millis(220)).await;
                #[cfg(target_os = "linux")]
                {
                    let _ = tokio::task::spawn_blocking(|| crate::helper::send("pptp_stop", serde_json::json!({})))
                        .await
                        .unwrap_or(None);
                    let _ = tokio::task::spawn_blocking(|| platform::stop_pptp())
                        .await
                        .unwrap_or(Ok(()));
                }
                #[cfg(target_os = "windows")]
                {
                    let _ = platform::stop_pptp();
                }
                self.set_op_progress("disconnect", 0.65, "PPTP link down…");
                let _ = self.publish_snapshot();
                tokio::time::sleep(Duration::from_millis(180)).await;
                removal_notice.push_str("PPTP disconnected.");
            } else if active.server_id.starts_with("outline_") {
                self.set_op_progress("disconnect", 0.3, "Stopping Outline TUN…");
                let _ = self.publish_snapshot();
                tokio::time::sleep(Duration::from_millis(220)).await;
                #[cfg(target_os = "linux")]
                {
                    let _ = tokio::task::spawn_blocking(|| crate::helper::send("ss_stop", serde_json::json!({})))
                        .await
                        .unwrap_or(None);
                    let _ = tokio::task::spawn_blocking(|| platform::stop_outline())
                        .await
                        .unwrap_or(Ok(()));
                }
                #[cfg(target_os = "windows")]
                {
                    let _ = platform::stop_outline();
                }
                self.set_op_progress("disconnect", 0.65, "Outline stopped…");
                let _ = self.publish_snapshot();
                tokio::time::sleep(Duration::from_millis(180)).await;
                removal_notice.push_str("Outline disconnected; SOCKS/TUN stopped.");
            } else if active.server_id.starts_with("proxy_") {
                self.set_op_progress("disconnect", 0.4, "Stopping proxy tunnel…");
                let _ = self.publish_snapshot();
                // Strict reverse of connect_to_proxy: helper-owned TUN first
                // (root), then direct stop, then user-session proxy off,
                // then split-tunnel restore. Bounded so Cancel never hangs.
                #[cfg(target_os = "linux")]
                {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        tokio::task::spawn_blocking(|| {
                            crate::helper::send("proxy_stop", serde_json::json!({}))
                        }),
                    )
                    .await;
                    let _ = tokio::task::spawn_blocking(|| {
                        let _ = platform::stop_socks_system_tunnel();
                        platform::proxy_disable_all();
                        let _ = platform::clear_split_tunnel();
                    })
                    .await;
                }
                // NOTE: the session-only password lives in UI RAM only (never
                // persisted); it is dropped when the app exits or the user
                // edits the field — the backend never sees it stored.
                self.set_op_progress("disconnect", 0.65, "Proxy cleared…");
                let _ = self.publish_snapshot();
                removal_notice.push_str("Proxy disconnected; tunnel, routes and proxy settings restored.");
            } else {
                self.set_op_progress("disconnect", 0.4, "Tearing down session…");
                if let Some(session_id) = active.session_id.clone() {
                    let _ = send_disconnect_notice(
                        &active.endpoint,
                        &active.server_id,
                        &self.config.client_id,
                        &session_id,
                    )
                    .await;
                }
                // Also clear any control-plane tunnel that might be up.
                #[cfg(target_os = "linux")]
                {
                    let _ = tokio::task::spawn_blocking(|| crate::helper::send("wg_stop", serde_json::json!({})))
                        .await
                        .unwrap_or(None);
                }
                self.remove_kernel_tunnel()?;
                removal_notice = remove_platform_tunnel();
            }
        } else {
            self.set_op_progress("disconnect", 0.35, "Cleaning residual tunnels…");
            removal_notice = remove_platform_tunnel();
            #[cfg(target_os = "windows")]
            {
                let _ = platform::stop_tor_system_tunnel();
                let _ = platform::stop_wireguard_global();
                let _ = platform::stop_pptp();
                let _ = platform::stop_outline();
                self.tor_system_route_active = false;
                self.tor_socks_port = None;
                self.tor_outbound_ip = None;
                self.tor_route_attempts = 0;
            }
            #[cfg(target_os = "linux")]
            {
                let _ = tokio::task::spawn_blocking(|| {
                    let _ = crate::helper::send("tor_stop", serde_json::json!({}));
                    let _ = crate::helper::send("wg_stop", serde_json::json!({}));
                    let _ = crate::helper::send("ovpn_stop", serde_json::json!({}));
                    let _ = crate::helper::send("pptp_stop", serde_json::json!({}));
                    let _ = crate::helper::send("ss_stop", serde_json::json!({}));
                })
                .await;
                let _ = tokio::task::spawn_blocking(|| {
                    let _ = platform::stop_tor_system_tunnel();
                    let _ = platform::stop_wireguard_global();
                    let _ = platform::stop_pptp();
                    let _ = platform::stop_outline();
                    let _ = platform::kill_process_by_name("tor");
                })
                .await;
                self.tor_system_route_active = false;
                self.tor_socks_port = None;
                self.tor_outbound_ip = None;
                self.tor_route_attempts = 0;
            }
        }

        self.active_connection = None;
        self.tor_system_route_active = false;
        // Cancelled mid-connect reads differently from a full disconnect —
        // the user explicitly asked "stop making that connection".
        self.notice = Some(if was_connecting {
            format!("Connection cancelled. {removal_notice}")
        } else {
            format!("Disconnected. {removal_notice}")
        });
        // Done FIRST: teardown already happened above, so report completion
        // immediately. The Your-IP refresh runs AFTER as a background
        // command — parking the bar at "Refreshing…" for up to 8s is what
        // made Disconnect feel hung (settling network blocked Done).
        self.set_op_progress("disconnect", 1.0, "Done");
        let _ = self.publish_snapshot();
        self.clear_op_progress();
        self.disconnect_in_flight = false;
        // Never fail Disconnect on a state-save error — teardown already
        // happened; a `?` here would skip publish and wedge in_flight.
        if let Err(error) = self.persist_client_state() {
            tracing::warn!("persist after disconnect failed: {error:#}");
        }
        let _ = self.publish_snapshot();
        // Refresh the real public IP without blocking Done.
        let _ = self.command_tx.send(ClientCommand::RefreshLocalIp);
        self.publish_snapshot()
    }

    /// Resolve the user's *real* (non-Tor) public IP + GeoIP details and
    /// stash them on `self.local_ip_info` so the right-pane "Your IP
    /// Details" card has live data the moment the GUI wakes up.
    ///
    /// This is independent of any VPN/Tor session — it always hits
    /// ip-api.com directly and reflects the IP your ISP currently assigns
    /// to your router. The right pane uses it to show the user "this is
    /// who you look like right now" before any tunnel is up.
    async fn refresh_local_ip(&mut self) -> Result<()> {
        // When a Tor session is CONNECTED, the "public IP" the world sees
        // is the Tor exit — even if the system TUN is down (SOCKS-only
        // mode, or TUN still installing). Probing direct in that state
        // overwrites the exit with the ISP address ("app shows my real IP
        // while Tor says connected"). So prefer the Tor SOCKS probe for any
        // live tor_local session; direct is only the fallback. While still
        // bootstrapping (Connecting) we skip entirely to avoid clobbering
        // the exit card TorConnected just wrote.
        let tor_live = self
            .active_connection
            .as_ref()
            .map(|a| a.server_id == "tor_local")
            .unwrap_or(false);
        let tor_connected = self
            .active_connection
            .as_ref()
            .map(|a| a.server_id == "tor_local" && a.phase == ConnectionPhase::Connected)
            .unwrap_or(false);
        if tor_live && !tor_connected {
            // Bootstrapping: keep whatever TorConnected/exit wrote; do not
            // stamp the ISP address over it.
            return Ok(());
        }
        if tor_connected && self.tor_socks_port.is_some() {
            // Isolation: THIS app rides direct (it is not a selected app),
            // so "Your IP" + the globe must show the direct address — never
            // the Tor exit (that lives on the Tor panel). Refresh the exit
            // card via SOCKS only when we lack one, then fall through to the
            // direct probe below.
            if split_isolation_wanted() {
                let need_exit = self
                    .active_connection
                    .as_ref()
                    .map(|a| a.server_id == "tor_local" && a.tor_exit_info.is_none())
                    .unwrap_or(false);
                if need_exit {
                    if let Some(port) = self.tor_socks_port {
                        if let Some(client) = crate::tor_geo::tor_proxy_client(port) {
                            if let Some(info) = crate::tor_geo::resolve_tor_exit(
                                &client,
                                self.geoip.as_deref(),
                            )
                            .await
                            {
                                if let Some(active) = self.active_connection.as_mut() {
                                    if active.server_id == "tor_local" {
                                        if !info.country_code.is_empty() {
                                            active.country_code =
                                                Some(info.country_code.clone());
                                        }
                                        if !info.ip.is_empty() {
                                            active.endpoint = info.ip.clone();
                                        }
                                        active.tor_exit_info = Some(info);
                                    }
                                }
                            }
                        }
                    }
                }
            } else if let Some(port) = self.tor_socks_port {
                if let Some(client) = crate::tor_geo::tor_proxy_client(port) {
                    if let Some(info) =
                        crate::tor_geo::resolve_tor_exit(&client, self.geoip.as_deref()).await
                    {
                        tracing::info!(
                            "Your IP refreshed via Tor SOCKS (system route active): {} ({})",
                            info.ip,
                            info.country_code
                        );
                        if let Some(active) = self.active_connection.as_mut() {
                            if active.server_id == "tor_local" {
                                if !info.country_code.is_empty() {
                                    active.country_code = Some(info.country_code.clone());
                                }
                                if !info.ip.is_empty() {
                                    active.endpoint = info.ip.clone();
                                }
                                active.tor_exit_info = Some(info.clone());
                            }
                        }
                        self.local_ip_info = Some(info);
                        self.local_ip_refresh_unix = unix_now();
                        self.globe_pan_token = self.globe_pan_token.wrapping_add(1);
                        return Ok(());
                    }
                    tracing::warn!(
                        "Tor Your-IP probe via SOCKS 127.0.0.1:{} failed — falling back to direct ip-api",
                        port
                    );
                }
            }
        }
        match crate::tor_geo::resolve_local_ip().await {
            Some(info) => {
                tracing::info!(
                    "Local IP refreshed: {} ({})",
                    info.ip,
                    info.country_code
                );
                self.local_ip_info = Some(info);
                self.local_ip_refresh_unix = unix_now();
                // Always bump so manual Refresh re-triggers globe pan/tilt
                // even when the public IP string did not change.
                self.globe_pan_token = self.globe_pan_token.wrapping_add(1);
            }
            None => {
                tracing::warn!(
                    "Local IP / GeoIP lookup failed (ip-api unreachable or rate-limited); \
                     right pane will keep showing the last good result or 'Looking up...'"
                );
                // Don't clobber a previously-good result on a transient
                // failure — leave the prior `local_ip_info` in place and
                // just don't bump the refresh timestamp.
            }
        }
        Ok(())
    }

    /// After Tor/OpenVPN hit Connected (100%), refresh **Your IP** via reverse
    /// GeoIP so the right pane + globe show the public address the world sees.
    /// Under app isolation Your IP stays DIRECT (this app is not selected) —
    /// the exit is recorded on the protocol panel only.
    ///
    /// - Tor: lookup through local SOCKS5 (exit IP)
    /// - OpenVPN / system routes: direct lookup (follows default route)
    /// - Idle: same as manual Refresh
    async fn refresh_public_ip_after_tunnel(&mut self) -> Result<()> {
        let server_id = self
            .active_connection
            .as_ref()
            .map(|a| a.server_id.clone())
            .unwrap_or_default();

        if server_id == "tor_local" {
            if let Some(port) = self.tor_socks_port {
                // Brief settle so the circuit / system tunnel is usable.
                tokio::time::sleep(Duration::from_secs(1)).await;
                if let Some(client) = crate::tor_geo::tor_proxy_client(port) {
                    if let Some(info) =
                        crate::tor_geo::resolve_tor_exit(&client, self.geoip.as_deref()).await
                    {
                        tracing::info!(
                            "Your IP refreshed via Tor SOCKS after connect: {} ({})",
                            info.ip,
                            info.country_code
                        );
                        // Keep active connection exit card in sync.
                        if let Some(active) = self.active_connection.as_mut() {
                            if active.server_id == "tor_local" {
                                if !info.country_code.is_empty() {
                                    active.country_code = Some(info.country_code.clone());
                                }
                                if !info.ip.is_empty() {
                                    active.endpoint = info.ip.clone();
                                }
                                active.tor_exit_info = Some(info.clone());
                            }
                        }
                        // Isolation: this app rides direct, so Your IP must
                        // show the direct address (not the exit). The exit
                        // above stays on the Tor panel only.
                        if split_isolation_wanted() {
                            if let Some(direct) =
                                crate::tor_geo::resolve_local_ip().await
                            {
                                self.local_ip_info = Some(direct);
                                self.local_ip_refresh_unix = unix_now();
                                self.globe_pan_token =
                                    self.globe_pan_token.wrapping_add(1);
                            }
                            return Ok(());
                        }
                        self.local_ip_info = Some(info);
                        self.local_ip_refresh_unix = unix_now();
                        self.globe_pan_token = self.globe_pan_token.wrapping_add(1);
                        return Ok(());
                    }
                }
            }
            // Fall through: keep any exit_info already written into local_ip_info.
            return Ok(());
        }

        // OpenVPN / WireGuard / PPTP / Outline: wait for routes, then reverse-IP.
        let is_profile_tunnel = server_id.starts_with("ovpn_")
            || server_id.starts_with("wg_")
            || server_id.starts_with("pptp_")
            || server_id.starts_with("outline_");
        if is_profile_tunnel {
            // WireGuard / Outline often need a few extra seconds for handshake
            // + route install before the public IP flips.
            let (settle, attempts, gap) = if server_id.starts_with("pptp_") {
                (Duration::from_secs(3), 6usize, Duration::from_millis(1500))
            } else if server_id.starts_with("wg_") {
                (Duration::from_secs(2), 8usize, Duration::from_millis(1200))
            } else if server_id.starts_with("outline_") {
                (Duration::from_secs(2), 8usize, Duration::from_millis(1200))
            } else {
                (Duration::from_secs(2), 5usize, Duration::from_secs(1))
            };
            tokio::time::sleep(settle).await;
            let before = self.local_ip_info.as_ref().map(|i| i.ip.clone());
            let mut changed = false;
            for attempt in 0..attempts {
                let stage = 0.85 + 0.12 * ((attempt as f32 + 1.0) / attempts as f32);
                self.set_op_progress(
                    "connect",
                    stage.min(0.97),
                    &format!("Refreshing Your IP… (try {}/{})", attempt + 1, attempts),
                );
                let _ = self.refresh_local_ip().await;
                let after = self.local_ip_info.as_ref().map(|i| i.ip.clone());
                if before != after && after.as_ref().map(|s| !s.is_empty()).unwrap_or(false) {
                    tracing::info!(
                        "Your IP changed after tunnel connect ({server_id}): {:?} → {:?}",
                        before,
                        after
                    );
                    changed = true;
                    break;
                }
                if attempt + 1 < attempts {
                    tokio::time::sleep(gap).await;
                }
            }
            if !changed {
                tracing::warn!(
                    "Your IP unchanged after tunnel connect ({server_id}, {:?}) — \
                     routes may still be settling; use Refresh",
                    self.local_ip_info.as_ref().map(|i| i.ip.clone())
                );
                // Still bump pan token so globe recenters on current geo.
                self.globe_pan_token = self.globe_pan_token.wrapping_add(1);
            }
            // Stash geo on active connection so cards + globe share the same exit.
            if let (Some(info), Some(active)) = (
                self.local_ip_info.clone(),
                self.active_connection.as_mut(),
            ) {
                if active.server_id == server_id {
                    if !info.country_code.is_empty() {
                        active.country_code = Some(info.country_code.clone());
                    }
                    active.tor_exit_info = Some(info);
                }
            }
            return Ok(());
        }

        self.refresh_local_ip().await
    }

    /// Apply (or remove) the system-wide routing for an active Tor SOCKS5
    /// session. On Windows this requires Administrator and uses
    /// `start_tor_system_tunnel()` / `stop_tor_system_tunnel()` from the
    /// platform crate; on other operating systems it's a no-op because the
    /// Tor SOCKS5 proxy alone is the only thing we expose.
    async fn apply_tor_system_route(&mut self) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            if !platform::is_elevated() {
                // Relaunch elevated and auto-reconnect Tor (fresh process has no
                // live SOCKS; ConnectTor after elevation rebuilds everything).
                match platform::relaunch_elevated_with_args(&["--auto-connect-tor"]) {
                    Ok(()) => {
                        self.notice = Some(String::from(
                            "Accepted UAC — restarting elevated for system-wide Tor VPN…",
                        ));
                        let _ = self.publish_snapshot();
                        platform::exit_after_relaunch();
                    }
                    Err(error) => {
                        self.notice = Some(format!(
                            "System-wide Tor VPN needs Administrator: {error:#}"
                        ));
                        return self.publish_snapshot();
                    }
                }
            }

            let port = match self.tor_socks_port {
                Some(port) => port,
                None => {
                    self.notice = Some(String::from(
                        "No active Tor SOCKS5 session — connecting Tor first…",
                    ));
                    let _ = self.publish_snapshot();
                    return self.connect_to_tor().await;
                }
            };
            match platform::start_tor_system_tunnel(port) {
                Ok(()) => {
                    self.tor_system_route_active = true;
                    self.notice = Some(format!(
                        "Tor system-wide VPN ACTIVE (Wintun → SOCKS5 127.0.0.1:{port}). Routing: {}.",
                        routing_suffix()
                    ));
                }
                Err(error) => {
                    self.tor_system_route_active = false;
                    self.notice = Some(format!(
                        "Could not install Tor system-wide route: {error:#}"
                    ));
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            // Helper daemon path: root service does the work, GUI stays put —
            // no pkexec prompt, no second window.
            // NOTE: a stale retry arriving after Disconnect finds port None
            // AND a generation mismatch. It must be IGNORED — never
            // auto-reconnect here, or Disconnect appears to "do nothing"
            // (tunnel comes straight back).
            let port_opt = self.tor_socks_port;
            let still_wants_tor = self
                .active_connection
                .as_ref()
                .map(|a| a.server_id == "tor_local")
                .unwrap_or(false);
            if port_opt.is_none()
                || !still_wants_tor
                || self.tor_session_gen != self.connect_generation
            {
                tracing::warn!(
                    "ignoring stale ApplyTorSystemRoute (port {:?}, want_tor={})",
                    port_opt,
                    still_wants_tor
                );
                self.tor_system_route_active = false;
                self.notice = Some(String::from(
                    "No active Tor session — system route not applied.",
                ));
                return self.publish_snapshot();
            }
            // Isolation (preferred-first chain, no TUN first): a system-wide
            // tunnel can never precede isolation.
            if split_isolation_wanted() {
                let port = port_opt.unwrap();
                match self.enforce_tor_isolation(port).await {
                    Ok((mode, detail)) => {
                        let how = match mode.as_str() {
                            "netns" => format!(
                                "Isolated network ({detail}). Open Brave with 'Launch Brave via Tor' below; everything else stays on your normal connection."
                            ),
                            "transparent" => format!(
                                "Transparent isolation ({detail}). Refresh the IP page in a selected app; everything else stays on your normal connection."
                            ),
                            _ => format!(
                                "Split enforced ({detail}). Refresh the IP page in a selected app."
                            ),
                        };
                        self.notice = Some(format!(
                            "Tor VPN connected — {}. {how}",
                            routing_suffix()
                        ));
                    }
                    Err(reason)
                        if reason.contains("cancelled — disconnect") =>
                    {
                        return self.publish_snapshot();
                    }
                    Err(reason) => {
                        self.notice = Some(format!(
                            "Tor circuit is up but isolation could not be enforced ({reason}). No system-wide tunnel was started; exit details still loading."
                        ));
                    }
                }
                // Complete the bar here too (fast-path otherwise leaves it
                // parked — same "stuck" bug as the exit-ready path had).
                self.set_op_progress("connect", 1.0, "Tor active");
                let _ = self.publish_snapshot();
                self.clear_op_progress();
                return self.publish_snapshot();
            }
            match crate::helper::send(
                "tor_start",
                serde_json::json!({
                    "socks_port": port_opt.unwrap(),
                    "outbound_ip": self.tor_outbound_ip.clone(),
                }),
            ) {
                Some(reply) if reply.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                    self.tor_system_route_active = true;
                    // User-session proxy (helper-as-root cannot set gsettings)
                    // — full-tunnel path only (this branch is unreachable
                    // under isolation now).
                    let _ = platform::proxy_enable(port_opt.unwrap());
                    // Post-install proof (fast-path installs the route at
                    // circuit-built, before the exit GeoIP exists):
                    // sustained failure rolls straight back — never a
                    // blackhole.
                    match Self::prove_tunnel_traffic().await {
                        Ok(()) => {
                            self.notice = Some(format!(
                                "Tor VPN connected — {}.",
                                routing_suffix()
                            ));
                            self.set_op_progress("connect", 1.0, "Tor active");
                            let _ = self.publish_snapshot();
                            self.clear_op_progress();
                        }
                        Err(proof_err)
                            if proof_err.contains("cancelled — disconnect") =>
                        {
                            return self.publish_snapshot();
                        }
                        Err(proof_err) => {
                            tracing::warn!(
                                "fast-path Tor TUN failed 3 traffic proofs — rolling back to SOCKS-only ({proof_err})"
                            );
                            self.rollback_tor_tunnel().await;
                            self.notice = Some(format!(
                                "Tor circuit is up but the system tunnel carried no traffic after 3 tries ({proof_err}) — rolled back to browser-proxy mode. Exit details still loading; hit Retry system route to try again."
                            ));
                        }
                    }
                    return self.publish_snapshot();
                }
                Some(reply) => {
                    let err = reply
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("helper error")
                        .to_string();
                    self.tor_system_route_active = false;
                    // Bootstrap still in progress (no established guards yet):
                    // retry automatically instead of failing hard — but only
                    // while the user still wants Tor (else a post-Disconnect
                    // retry resurrects the tunnel).
                    let still_wants_tor = self
                        .active_connection
                        .as_ref()
                        .map(|a| a.server_id == "tor_local")
                        .unwrap_or(false);
                    if err.contains("no established guard")
                        && still_wants_tor
                        && self.tor_route_attempts < 24
                    {
                        self.tor_route_attempts += 1;
                        let n = self.tor_route_attempts;
                        self.notice = Some(format!(
                            "Tor bootstrapping… enabling system-wide VPN automatically ({n}/24)"
                        ));
                        let _ = self.publish_snapshot();
                        let tx2 = self.command_tx.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                            let _ = tx2.send(ClientCommand::ApplyTorSystemRoute);
                        });
                        return self.publish_snapshot();
                    }
                    self.tor_route_attempts = 0;
                    self.notice = Some(format!("Could not install Tor system-wide route: {err}"));
                    return self.publish_snapshot();
                }
                None => { /* no helper — legacy flow below */ }
            }

            // Legacy fallback: connect Tor first if needed, then relaunch elevated.
            if !platform::is_elevated() {
                if port_opt.is_none() {
                    self.notice = Some(String::from(
                        "No active Tor SOCKS5 session — connecting Tor first…",
                    ));
                    let _ = self.publish_snapshot();
                    return self.connect_to_tor().await;
                }
                match platform::relaunch_elevated_with_args(&["--auto-connect-tor"]) {
                    Ok(()) => {
                        self.notice = Some(String::from(
                            "Accepted — restarting elevated for system-wide Tor VPN (pkexec)…",
                        ));
                        let _ = self.publish_snapshot();
                        platform::exit_after_relaunch();
                    }
                    Err(error) => {
                        self.notice = Some(format!(
                            "System-wide Tor VPN needs Administrator: {error:#}"
                        ));
                        return self.publish_snapshot();
                    }
                }
            }

            let port = match port_opt {
                Some(port) => port,
                None => {
                    self.notice = Some(String::from(
                        "No active Tor SOCKS5 session — connecting Tor first…",
                    ));
                    let _ = self.publish_snapshot();
                    return self.connect_to_tor().await;
                }
            };
            match platform::start_tor_system_tunnel(port, self.tor_outbound_ip.clone()) {
                Ok(()) => {
                    self.tor_system_route_active = true;
                    self.notice = Some(format!(
                        "Tor system-wide VPN ACTIVE (TUN → SOCKS5 127.0.0.1:{port}). Routing: {}.",
                        routing_suffix()
                    ));
                }
                Err(error) => {
                    self.tor_system_route_active = false;
                    self.notice = Some(format!(
                        "Could not install Tor system-wide route: {error:#}"
                    ));
                }
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            self.notice = Some(String::from(
                "System-wide routing is only implemented on Windows and Linux. Use the Tor SOCKS5 proxy directly on other platforms.",
            ));
        }
        self.publish_snapshot()
    }

    async fn remove_tor_system_route(&mut self) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            match platform::stop_tor_system_tunnel() {
                Ok(()) => {
                    self.tor_system_route_active = false;
                    self.notice = Some(String::from(
                        "Tor system-wide route removed. SOCKS5 proxy is still running.",
                    ));
                }
                Err(error) => {
                    self.notice = Some(format!(
                        "Could not remove Tor system-wide route: {error:#}"
                    ));
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            // Helper first (root service tears down TUN/routes).
            let _ = crate::helper::send("tor_stop", serde_json::json!({}));
            match platform::stop_tor_system_tunnel() {
                Ok(()) => {
                    self.tor_system_route_active = false;
                    self.notice = Some(String::from(
                        "Tor system-wide route removed. SOCKS5 proxy is still running.",
                    ));
                }
                Err(error) => {
                    self.notice = Some(format!(
                        "Could not remove Tor system-wide route: {error:#}"
                    ));
                }
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            self.tor_system_route_active = false;
            self.notice = Some(String::from(
                "System-wide routing is only implemented on Windows and Linux.",
            ));
        }
        self.publish_snapshot()
    }

    #[allow(unused_variables)]
    fn apply_platform_tunnel_for_connection(
        &mut self,
        server: &ServerSummary,
        lease: &ControlSessionLease,
        protocol: vpn_suite_core::model::VpnProtocol,
    ) -> String {
        let profile_path = self.client_state.last_tunnel_profile_path.as_deref();

        if protocol == vpn_suite_core::model::VpnProtocol::OpenVPN {
            if let Some(path) = profile_path {
                crate::ovpn::kill_openvpn_processes();
                match crate::ovpn::find_openvpn_exe() {
                    Some(exe) => match crate::ovpn::spawn_openvpn(&exe, std::path::Path::new(path))
                    {
                        Ok(child) => {
                            std::mem::forget(child);
                            return format!(
                                "OpenVPN tunnel launched via {}.",
                                exe.display()
                            );
                        }
                        Err(error) => {
                            return format!("OpenVPN tunnel failed to spawn: {error:#}");
                        }
                    },
                    None => {
                        return String::from(
                            "OpenVPN not found. Import a .ovpn and use Connect to auto-provision, or install OpenVPN Community.",
                        );
                    }
                }
            }
            return String::from("OpenVPN tunnel failed: no profile path.");
        }

        #[cfg(target_os = "windows")]
        {
            let checks = platform::apply_client_tunnel_service(profile_path);
            if checks.is_empty() {
                return String::from("Tunnel: no action taken (no profile).");
            }
            let passed = checks
                .iter()
                .filter(|c| c.status == vpn_suite_core::setup::SetupStatus::Pass)
                .count();
            let failed = checks
                .iter()
                .filter(|c| c.status == vpn_suite_core::setup::SetupStatus::Fail)
                .count();
            let warned = checks
                .iter()
                .filter(|c| c.status == vpn_suite_core::setup::SetupStatus::Warn)
                .count();
            if failed > 0 {
                let detail = checks
                    .iter()
                    .filter(|c| {
                        matches!(
                            c.status,
                            vpn_suite_core::setup::SetupStatus::Fail
                                | vpn_suite_core::setup::SetupStatus::Warn
                        )
                    })
                    .map(|c| format!("{}: {}", c.name, c.detail))
                    .collect::<Vec<_>>()
                    .join("; ");
                return format!("Tunnel setup issues: {detail}");
            }
            return format!("VPN tunnel active ({passed} ok, {warned} warnings).");
        }

        #[cfg(target_os = "linux")]
        {
            let checks = vpn_platform_linux::apply_client_tunnel(&self.config, server, lease);
            let passed = checks
                .iter()
                .filter(|c| c.status == vpn_suite_core::setup::SetupStatus::Pass)
                .count();
            let failed = checks
                .iter()
                .filter(|c| c.status == vpn_suite_core::setup::SetupStatus::Fail)
                .count();
            if failed > 0 {
                return format!("Tunnel setup failed ({failed} errors).");
            }
            return format!("VPN tunnel active ({passed} steps passed).");
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            String::from("Tunnel: platform not supported.")
        }
    }

    async fn apply_kernel_tunnel(&mut self) -> Result<()> {
        let Some(active) = self.active_connection.clone() else {
            self.notice = Some(String::from(
                "Connect to a server before applying a tunnel.",
            ));
            return self.publish_snapshot();
        };
        let Some(session_id) = active.session_id.clone() else {
            self.notice = Some(String::from("No active session id is available."));
            return self.publish_snapshot();
        };

        let status = query_server_status(
            &active.endpoint,
            &active.server_id,
            Some(self.config.client_id.clone()),
            Some(session_id),
        )
        .await?;
        let Some(lease) = status.active_session else {
            self.notice = Some(String::from("Server did not return an active session."));
            return self.publish_snapshot();
        };

        let Some(server) = self.servers.get(&active.server_id).cloned() else {
            self.notice = Some(String::from(
                "Refresh discovery before applying the tunnel.",
            ));
            return self.publish_snapshot();
        };
        let tunnel_notice = self.apply_platform_tunnel_for_connection(&server, &lease, active.protocol);
        self.notice = Some(tunnel_notice);
        self.publish_snapshot()
    }

    fn remove_kernel_tunnel(&mut self) -> Result<()> {
        self.notice = Some(remove_platform_tunnel());
        self.publish_snapshot()
    }

    async fn poll_local_server_status(&mut self) {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
        use std::time::Duration;
        use tokio::net::UdpSocket;
        use tokio::time::timeout;
        use vpn_suite_core::protocol::{
            decode_packet, encode_packet, Packet, StatusQuery, MAX_PACKET_SIZE, PROTOCOL_VERSION,
        };

        self.local_server_active = false;
        self.local_server_peers = 0;

        let Ok(paths) = server_paths() else {
            return;
        };
        let Ok(srv_cfg) = load_or_create_server_config(&paths, &server_bootstrap_options()) else {
            return;
        };

        self.local_server_port = srv_cfg.listen_port;
        self.local_server_public_key = srv_cfg.wireguard_keys.public_key.clone();

        let payload = match encode_packet(&Packet::StatusQuery(StatusQuery {
            protocol_version: PROTOCOL_VERSION,
            server_id: srv_cfg.server_id.clone(),
            client_id: None,
            session_id: None,
        })) {
            Ok(payload) => payload,
            Err(_) => return,
        };

        for target in [
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), srv_cfg.listen_port),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), srv_cfg.listen_port),
        ] {
            let bind_addr = match target {
                SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
                SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0),
            };
            let Ok(socket) = UdpSocket::bind(bind_addr).await else {
                continue;
            };
            if socket.send_to(&payload, target).await.is_err() {
                continue;
            }

            let mut buffer = [0_u8; MAX_PACKET_SIZE];
            match timeout(Duration::from_millis(250), socket.recv_from(&mut buffer)).await {
                Ok(Ok((bytes_read, _))) => {
                    if let Ok(Packet::StatusResponse(status)) = decode_packet(&buffer[..bytes_read])
                    {
                        self.local_server_active = true;
                        self.local_server_peers = status.connected_peers;
                        return;
                    }
                }
                _ => continue,
            }
        }
    }

    async fn poll_active_connection(&mut self) -> Result<()> {
        self.prune_cooldowns()?;
        self.poll_local_server_status().await;

        let Some(active) = self.active_connection.clone() else {
            self.publish_snapshot()?;
            return Ok(());
        };

        if active.phase == ConnectionPhase::Cooldown {
            if let Some(until) = active.cooldown_until_unix {
                if until <= unix_now() {
                    self.active_connection = None;
                    self.notice = Some(String::from("Cooldown expired. You can try again."));
                    self.apply_cooldowns_to_servers();
                    self.persist_client_state()?;
                    self.publish_snapshot()?;
                }
            }
            return Ok(());
        }

        let Some(session_id) = active.session_id.clone() else {
            // For OpenVPN files, we don't have a session ID, but we should check if openvpn.exe is still running
            if active.server_id.starts_with("ovpn_") {
                #[cfg(target_os = "windows")]
                {
                    use std::os::windows::process::CommandExt;
                    let output = std::process::Command::new("tasklist")
                        .args(["/FI", "IMAGENAME eq openvpn.exe", "/NH"])
                        .creation_flags(0x08000000)
                        .output();
                    
                    if let Ok(output) = output {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        if !stdout.to_lowercase().contains("openvpn.exe") {
                            // Process died or failed to start
                            if let Some(id_str) = active.server_id.strip_prefix("ovpn_") {
                                if let Ok(id) = id_str.parse::<i64>() {
                                    let _ = crate::db::increment_ovpn_fail_count(id);
                                    let _ = self.send_event_result(ClientEvent::ReloadOvpnConfigs);
                                }
                            }
                            self.active_connection = None;
                            self.notice = Some(String::from("OpenVPN connection failed or process died."));
                            self.persist_client_state()?;
                            self.publish_snapshot()?;
                        }
                    }
                }
            }
            return Ok(());
        };

        match query_server_status(
            &active.endpoint,
            &active.server_id,
            Some(self.config.client_id.clone()),
            Some(session_id),
        )
        .await
        {
            Ok(status) => {
                self.consume_status(active, status)?;
            }
            Err(error) => {
                if let Some(connection) = self.active_connection.as_mut() {
                    connection.phase = ConnectionPhase::Reconnecting;
                    connection.attempt_count = connection.attempt_count.saturating_add(1);
                    connection.last_status_unix = Some(unix_now());
                    if connection.attempt_count >= 4 {
                        connection.phase = ConnectionPhase::Error;
                    }
                }
                self.notice = Some(format!("Background status check failed: {error:#}"));
            }
        }

        self.publish_snapshot()
    }

    fn consume_status(&mut self, previous: ActiveConnection, status: StatusResponse) -> Result<()> {
        let now = unix_now();
        self.update_server_message(
            &status.server_id,
            status.banner_message.clone().or_else(|| {
                if status.locked_down {
                    Some(String::from("Server locked down."))
                } else {
                    None
                }
            }),
        );

        if status.locked_down {
            self.active_connection = Some(ActiveConnection {
                protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
        phase: ConnectionPhase::Error,
                tor_exit_info: None,
                country_code: None,
                last_status_unix: Some(now),
                ..previous
            });
            self.persist_client_state()?;
            self.notice = Some(String::from(
                "SERVER LOCKED DOWN — Contact the server owner to restore access.",
            ));
            return Ok(());
        }

        if let Some(lease) = status.active_session {
            let server_name = status.server_name.clone();
            let connected_peers = status.connected_peers;
            self.active_connection = Some(ActiveConnection {
                server_id: lease.server_id.clone(),
                server_name: server_name.clone(),
                endpoint: previous.endpoint,
                protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
        phase: ConnectionPhase::Connected,
                connected_at_unix: previous.connected_at_unix.or(Some(now)),
                attempt_count: 0,
                session_id: Some(lease.session_id.clone()),
                reserved_client_ip: Some(lease.reserved_client_ip.clone()),
                server_internal_ip: Some(lease.server_internal_ip.clone()),
                tunnel_profile_path: previous.tunnel_profile_path,
                cooldown_until_unix: None,
                tor_exit_info: None,
                country_code: None,
                last_status_unix: Some(now),
            });
            self.persist_client_state()?;
            self.notice = Some(format!(
                "Connected to {}. {} authenticated peer(s) currently active.",
                server_name, connected_peers
            ));
        } else if previous.attempt_count >= 3 {
            self.active_connection = Some(ActiveConnection {
                protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
        phase: ConnectionPhase::Error,
                tor_exit_info: None,
                country_code: None,
                last_status_unix: Some(now),
                attempt_count: previous.attempt_count.saturating_add(1),
                ..previous
            });
            self.persist_client_state()?;
            self.notice = Some(String::from(
                "The control session expired or could not be resumed.",
            ));
        } else {
            self.active_connection = Some(ActiveConnection {
                protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
        phase: ConnectionPhase::Reconnecting,
                tor_exit_info: None,
                country_code: None,
                last_status_unix: Some(now),
                attempt_count: previous.attempt_count.saturating_add(1),
                ..previous
            });
            self.persist_client_state()?;
            self.notice = Some(String::from(
                "Session is being checked and may be reconnecting.",
            ));
        }

        Ok(())
    }

    async fn refresh(&mut self) -> Result<()> {
        self.prune_cooldowns()?;

        for server in self.servers.values_mut() {
            server.online = false;
        }

        let discovered = discover_servers(&self.config).await?;
        for server in discovered {
            self.servers
                .entry(server.server_id.clone())
                .and_modify(|existing| {
                    existing.name = server.name.clone();
                    existing.country_code = server.country_code.clone();
                    existing.country_name = server.country_name.clone();
                    existing.endpoint = server.endpoint.clone();
                    existing.wireguard_endpoint = server.wireguard_endpoint.clone();
                    existing.masked_endpoint = server.masked_endpoint.clone();
                    existing.listen_port = server.listen_port;
                    existing.has_password = server.has_password;
                    existing.last_seen_unix = server.last_seen_unix;
                    existing.public_key = server.public_key.clone();
                    existing.online = true;
                })
                .or_insert(server);
        }

        self.apply_cooldowns_to_servers();
        self.servers_sorted = None;

        let online = self.servers.values().filter(|server| server.online).count();
        self.notice = Some(format!(
            "Discovered {} online node(s); {} saved node(s) are currently offline.",
            online,
            self.servers.len().saturating_sub(online)
        ));
        self.publish_snapshot()
    }

    fn prune_cooldowns(&mut self) -> Result<()> {
        let now = unix_now();
        let before = self.client_state.cooldowns.len();
        self.client_state
            .cooldowns
            .retain(|_, entry| entry.until_unix > now);
        if self.client_state.cooldowns.len() != before {
            save_client_state(&self.paths, &self.client_state)?;
        }
        Ok(())
    }

    fn set_cooldown(
        &mut self,
        server_id: String,
        endpoint: String,
        until_unix: u64,
        reason: String,
    ) -> Result<()> {
        self.client_state.cooldowns.insert(
            server_id.clone(),
            CooldownEntry {
                server_id,
                endpoint,
                until_unix,
                reason,
            },
        );
        save_client_state(&self.paths, &self.client_state)?;
        Ok(())
    }

    fn clear_cooldown(&mut self, server_id: &str) -> Result<()> {
        if self.client_state.cooldowns.remove(server_id).is_some() {
            save_client_state(&self.paths, &self.client_state)?;
        }
        Ok(())
    }

    fn apply_cooldowns_to_servers(&mut self) {
        let now = unix_now();
        for server in self.servers.values_mut() {
            if let Some(entry) = self.client_state.cooldowns.get(&server.server_id) {
                if entry.until_unix > now {
                    server.cooldown_until_unix = Some(entry.until_unix);
                    server.last_message = Some(entry.reason.clone());
                } else {
                    server.cooldown_until_unix = None;
                }
            } else {
                server.cooldown_until_unix = None;
            }
        }
        self.servers_sorted = None;
    }

    fn update_server_message(&mut self, server_id: &str, message: Option<String>) {
        if let Some(server) = self.servers.get_mut(server_id) {
            server.last_message = message;
            self.servers_sorted = None;
        }
    }

    fn write_tunnel_artifact(
        &self,
        server_id: &str,
        lease: &ControlSessionLease,
        protocol: vpn_suite_core::model::VpnProtocol,
    ) -> Result<String> {
        let server = self.servers.get(server_id).with_context(|| {
            format!("server {server_id} is not available for profile rendering")
        })?;
        
        if protocol == vpn_suite_core::model::VpnProtocol::OpenVPN {
            let artifact = vpn_suite_core::openvpn::build_client_artifact(&self.config, server, lease)?;
            return vpn_suite_core::control_plane::write_client_tunnel_artifact(&self.paths.profiles_dir, server_id, &artifact.contents);
        }
        
        let artifact = vpn_suite_core::wireguard::build_client_artifact(&self.config, server, lease)?;
        vpn_suite_core::control_plane::write_client_tunnel_artifact(&self.paths.profiles_dir, server_id, &artifact.contents)
    }
}

fn server_bootstrap_options() -> ServerBootstrapOptions {
    ServerBootstrapOptions {
        name: None,
        country_code: None,
        country_name: None,
        listen_port: None,
    }
}

fn command_output_detail(output: &std::process::Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("Exit code {:?}.", output.status.code())
    }
}

#[cfg(target_os = "windows")]
fn ensure_windows_server_host_setup() -> Result<std::process::Output> {
    let server_exe = find_windows_server_exe()
        .context("could not locate vpn-server.exe beside the installed client")?;
    let output = windows_command_no_window(&server_exe)
        .args(["host-setup", "apply"])
        .output()
        .with_context(|| format!("failed to run {}", server_exe.display()))?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(anyhow!(
            "{} returned a non-zero exit status. {}",
            server_exe.display(),
            command_output_detail(&output)
        ))
    }
}

#[cfg(target_os = "windows")]
fn spawn_windows_server_process() -> Result<std::process::Child> {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let server_exe = find_windows_server_exe()
        .context("could not locate vpn-server.exe beside the installed client")?;

    let log_file = if let Ok(paths) = server_paths() {
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .append(true)
            .open(paths.base_dir.join("vpn-server-process.log"))
            .ok()
    } else {
        None
    };

    let mut cmd = std::process::Command::new(&server_exe);
    cmd.arg("run")
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);

    if let Some(ref file) = log_file {
        if let Ok(clone) = file.try_clone() {
            cmd.stdout(Stdio::from(clone));
        } else {
            cmd.stdout(Stdio::null());
        }
        if let Ok(clone2) = file.try_clone() {
            cmd.stderr(Stdio::from(clone2));
        } else {
            cmd.stderr(Stdio::null());
        }
    } else {
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
    }

    cmd.spawn()
        .with_context(|| format!("failed to start {}", server_exe.display()))
}

#[cfg(target_os = "windows")]
fn stop_windows_server_process() -> Result<String> {
    let pid_path = windows_server_pid_path()?;
    let mut details = Vec::new();
    if let Ok(pid_text) = std::fs::read_to_string(&pid_path) {
        let pid = pid_text.trim();
        if !pid.is_empty() {
            let output = windows_command_no_window("taskkill")
                .args(["/PID", pid, "/T", "/F"])
                .output()
                .with_context(|| format!("failed to stop pid {pid}"))?;
            details.push(format!("taskkill: {}", command_output_detail(&output)));
        }
    } else {
        let output = windows_command_no_window("taskkill")
            .args(["/IM", "vpn-server.exe", "/F"])
            .output()
            .with_context(|| String::from("failed to stop vpn-server.exe by image name"))?;
        details.push(format!("taskkill: {}", command_output_detail(&output)));
    }

    let server_exe = find_windows_server_exe()
        .context("could not locate vpn-server.exe beside the installed client")?;
    let cleanup = windows_command_no_window(&server_exe)
        .args(["host-setup", "remove"])
        .output()
        .with_context(|| format!("failed to run {} host-setup remove", server_exe.display()))?;
    details.push(format!("cleanup: {}", command_output_detail(&cleanup)));
    let _ = std::fs::remove_file(pid_path);
    Ok(format!(
        "Local server stop requested. {}",
        details.join(" | ")
    ))
}

#[cfg(target_os = "windows")]
fn save_windows_server_pid(pid: u32) -> Result<()> {
    let pid_path = windows_server_pid_path()?;
    if let Some(parent) = pid_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(&pid_path, pid.to_string())
        .with_context(|| format!("failed to write {}", pid_path.display()))
}

#[cfg(target_os = "windows")]
fn windows_server_pid_path() -> Result<PathBuf> {
    Ok(server_paths()?.base_dir.join("server-process.pid"))
}

#[cfg(target_os = "windows")]
fn find_windows_server_exe() -> Option<PathBuf> {
    let current_exe = env::current_exe().ok()?;
    let exe_dir = current_exe.parent()?;
    let sibling = exe_dir.join("vpn-server.exe");
    if sibling.exists() {
        return Some(sibling);
    }

    let install_bin = PathBuf::from(r"C:\Program Files\ZeroNode VPN\bin\vpn-server.exe");
    if install_bin.exists() {
        return Some(install_bin);
    }

    None
}

#[cfg(target_os = "windows")]
fn windows_command_no_window(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut command = std::process::Command::new(program);
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

fn connection_from_lease(
    server_id: &str,
    server_name: &str,
    endpoint: &str,
    lease: Option<&ControlSessionLease>,
    tunnel_profile_path: Option<String>,
    country_code: Option<&str>,
) -> ActiveConnection {
    ActiveConnection {
        server_id: server_id.to_owned(),
        server_name: server_name.to_owned(),
        endpoint: endpoint.to_owned(),
        protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
        phase: ConnectionPhase::Connected,
        connected_at_unix: Some(unix_now()),
        attempt_count: 0,
        session_id: lease.map(|lease| lease.session_id.clone()),
        reserved_client_ip: lease.map(|lease| lease.reserved_client_ip.clone()),
        server_internal_ip: lease.map(|lease| lease.server_internal_ip.clone()),
        tunnel_profile_path,
        cooldown_until_unix: None,
        tor_exit_info: None,
        country_code: country_code
            .filter(|cc| !cc.is_empty())
            .map(|cc| cc.to_uppercase()),
        last_status_unix: Some(unix_now()),
    }
}

/// Detect the LAN source IPv4 the OS would use for outbound traffic
/// (e.g. `192.168.1.7`). Used as Tor's `OutboundBindAddress` + the helper's
/// policy-routing selector. Unprivileged (`ip route get`); `None` on any
/// failure (caller falls back to guard-IP bypass only). Must run BEFORE any
/// TUN exists — afterwards the answer would be the TUN address.
#[cfg(target_os = "linux")]
fn detect_lan_source_ip() -> Option<String> {
    let out = std::process::Command::new("ip")
        .args(["route", "get", "1.1.1.1"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // "1.1.1.1 via 192.168.1.1 dev wlp58s0 src 192.168.1.7 uid 1000"
    let toks: Vec<&str> = text.split_whitespace().collect();
    let mut i = 0;
    while i < toks.len() {
        if toks[i] == "src" && i + 1 < toks.len() {
            let ip = toks[i + 1];
            if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                return Some(ip.to_string());
            }
            return None;
        }
        i += 1;
    }
    None
}

/// Tor bridge + exit-country torrc helpers.
/// Snowflake default bridge, FULL params (lyrebird is not Tor Browser — the
/// short line alone does not connect). Verified live 2026-09-19: bootstrap
/// 100% + `{"IsTor":true}` through this exact line.
const TOR_SNOWFLAKE_BRIDGE: &str = "Bridge snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://snowflake-broker.torproject.net/ ampcache=https://cdn.ampproject.org/ front=www.google.com ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478 utls-imitate=hellorandomizedalpn";
/// Exit-country choices: (code, name). "" = worldwide.
pub const TOR_EXIT_COUNTRIES: &[(&str, &str)] = &[
    ("", "WORLDWIDE"),
    ("nl", "Netherlands"),
    ("de", "Germany"),
    ("us", "United States"),
    ("ca", "Canada"),
    ("in", "India"),
    ("ir", "Iran"),
    ("pk", "Pakistan"),
];

impl BackendState {
    /// torrc snippet for the bridges switch. `Ok("")` = bridges off.
    /// `Err(msg)` = misconfigured (shown as a notice, connect aborted).
    /// Reads the persisted prefs — the backend owns Connect, the UI only
    /// edits + persists them.
    fn tor_bridge_torrc(&self) -> Result<String, String> {
        if !crate::db::get_tor_bridges_enabled() {
            return Ok(String::new());
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(String::from(
                "Bridges are only available on Linux in this build.",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let lyrebird = match platform::resolve_lyrebird_binary() {
                Some(p) => p,
                None => {
                    return Err(String::from(
                        "Bridge transport (lyrebird) not found. Reinstall the app package — \
                         it ships inside tor-linux/.",
                    ));
                }
            };
            let pt_path = lyrebird.display().to_string().replace('\\', "/");
            let pt_path = if pt_path.contains(' ') {
                format!("\"{pt_path}\"")
            } else {
                pt_path
            };
            if crate::db::get_tor_bridge_kind() == "obfs4" {
                let mut lines: Vec<String> = Vec::new();
                for raw in crate::db::get_tor_obfs4_bridges().lines() {
                    let mut line = raw.trim().to_string();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if line.to_lowercase().starts_with("bridge ") {
                        line = line[7..].trim_start().to_string();
                    }
                    if !line.to_lowercase().starts_with("obfs4 ") {
                        continue;
                    }
                    lines.push(format!("Bridge {line}"));
                }
                if lines.is_empty() {
                    return Err(String::from(
                        "obfs4 needs at least one bridge line. Paste lines from \
                         Telegram @GetBridgesBot, one per row.",
                    ));
                }
                Ok(format!(
                    "UseBridges 1\nClientTransportPlugin obfs4 exec {pt_path}\n{}\n",
                    lines.join("\n")
                ))
            } else {
                // Snowflake: built in, nothing to paste.
                Ok(format!(
                    "UseBridges 1\nClientTransportPlugin snowflake exec {pt_path}\n{TOR_SNOWFLAKE_BRIDGE}\n"
                ))
            }
        }
    }

    /// torrc snippet for exit-country forcing. Empty = worldwide.
    fn tor_exit_torrc(&self) -> String {
        let cc = crate::db::get_tor_exit_country();
        if matches!(cc.as_str(), "nl" | "de" | "us" | "ca" | "in" | "ir" | "pk") {
            format!("ExitNodes {{{cc}}}\nStrictNodes 1\n")
        } else {
            String::new()
        }
    }

    /// Short session descriptor for honest progress labels.
    fn tor_via_label_text(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if crate::db::get_tor_bridges_enabled() {
            parts.push(if crate::db::get_tor_bridge_kind() == "obfs4" {
                String::from("via obfs4 bridge")
            } else {
                String::from("via Snowflake")
            });
        }
        let cc = crate::db::get_tor_exit_country();
        if matches!(cc.as_str(), "nl" | "de" | "us" | "ca" | "in" | "ir" | "pk") {
            parts.push(format!("exit {}", cc.to_uppercase()));
        }
        parts.join(" · ")
    }
}

/// Parse Tor's bootstrap phase tag from its notice.log
/// (`Bootstrapped 73% (connecting to a relay): ...`). Returns "" when
/// unreadable. Shown in the progress label so the slow middle stretch
/// (directory fetch dwells at 45–80% for minutes) reads alive instead of
/// stuck — stage labels carry no number, the globe readout owns the `%`.
fn tor_bootstrap_phase(notice_log: &std::path::Path) -> String {
    let Ok(content) = std::fs::read_to_string(notice_log) else {
        return String::new();
    };
    let tail = if content.len() > 8192 {
        content.get(content.len() - 8192..).unwrap_or(&content)
    } else {
        &content[..]
    };
    // Last "Bootstrapped N% (phase)" wins.
    let mut best = String::new();
    for chunk in tail.split("Bootstrapped ") {
        // chunk starts with "73% (phase): ..." — grab the (...) tag.
        if let Some(open) = chunk.find('(') {
            let after = &chunk[open + 1..];
            if let Some(close) = after.find(')') {
                let tag = after[..close].trim();
                // Skip summary tags ("done") and keep the human phase.
                if !tag.is_empty() && tag.len() < 80 {
                    best = tag.to_string();
                }
            }
        }
    }
    best
}

/// Parse Tor's real bootstrap percent from its notice.log
/// (`Bootstrapped 73% ...`). Returns 0 when unreadable. Feeds the progress
/// bar — cheap enough to call every worker poll (log tail only).
fn tor_bootstrap_pct(notice_log: &std::path::Path) -> u8 {    let Ok(content) = std::fs::read_to_string(notice_log) else {
        return 0;
    };
    let tail = if content.len() > 8192 {
        content.get(content.len() - 8192..).unwrap_or(&content)
    } else {
        &content[..]
    };
    // Last occurrence wins (the log only moves forward).
    let mut best = 0u8;
    for chunk in tail.split("Bootstrapped ") {
        let digits: String = chunk.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(pct) = digits.parse::<u8>() {
            if pct <= 100 {
                best = pct;
            }
        }
    }
    best
}

fn remove_platform_tunnel() -> String {    #[cfg(target_os = "windows")]
    {
        crate::ovpn::kill_openvpn_processes();
        let _ = std::process::Command::new("taskkill")
            .args(&["/F", "/IM", "openvpn.exe"])
            .status();

        let checks = platform::remove_client_tunnel_service();
        let passed = checks
            .iter()
            .filter(|c| c.status == vpn_suite_core::setup::SetupStatus::Pass)
            .count();
        return format!("Tunnel removed ({passed} step(s) passed).");
    }
    #[cfg(target_os = "linux")]
    {
        let checks = vec![vpn_platform_linux::remove_client_tunnel()];
        let passed = checks
            .iter()
            .filter(|c| c.status == vpn_suite_core::setup::SetupStatus::Pass)
            .count();
        return format!("Tunnel removed ({passed} step(s) passed).");
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        String::from("Tunnel removal: platform not supported.")
    }
}


#[cfg(target_os = "linux")]
pub static SIGNAL_QUIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(target_os = "linux")]
pub static SIGNAL_QUIT_TAKEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
extern "C" fn on_signal(_sig: libc::c_int) {
    SIGNAL_QUIT.store(true, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(target_os = "linux")]
pub fn install_signal_handlers(tx: Sender<ClientCommand>) {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        unsafe {
            libc::signal(libc::SIGTERM, on_signal as usize);
            libc::signal(libc::SIGINT, on_signal as usize);
        }
        // Forwarder thread so we never do real work inside the handler.
        std::thread::Builder::new()
            .name("zn-signal".into())
            .spawn(move || loop {
                if SIGNAL_QUIT.load(std::sync::atomic::Ordering::SeqCst)
                    && !SIGNAL_QUIT_TAKEN.swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    let _ = tx.send(ClientCommand::SignalQuit);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            })
            .ok();
    });
}
