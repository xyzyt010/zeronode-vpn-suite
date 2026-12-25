use anyhow::{anyhow, Context, Result};
use eframe::{
    egui::{
        self, Align, Color32, FontFamily, FontId, Layout, Margin, Pos2, RichText, Sense, Stroke,
        Vec2,
    },
    App, NativeOptions,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env,
    io::Cursor,
    path::{Path, PathBuf},
    sync::{
        mpsc::{self, Receiver, Sender},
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
#[cfg(target_os = "windows")]
use vpn_platform_windows as platform;
#[cfg(target_os = "linux")]
use vpn_platform_linux as platform;
#[cfg(target_os = "android")]
use vpn_platform_android as platform;
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "android")))]
use vpn_platform_linux as platform;
use vpn_suite_core::{
    app_paths::{client_paths, server_paths, AppPaths},
    config::{
        load_or_create_client_config, load_or_create_client_state, load_or_create_server_config,
        save_client_config, save_client_state, save_server_config, ClientConfig,
        ServerBootstrapOptions,
    },
    control_plane::{
        attempt_auth, discover_servers, query_server_status, send_disconnect_notice,
    },
    geoip::GeoIpStack,
    model::{
        ActiveConnection, ClientSnapshot, ClientState, ConnectionPhase, ControlSessionLease,
        CooldownEntry, ServerSummary, VpnProtocol, VpnUiProtocol,
    },
    net_info::HostNetInfo,
    protocol::StatusResponse,
    unix_now,
    APP_NAME,
};
#[cfg(target_os = "android")]
use winit::platform::android::{activity::AndroidApp, EventLoopBuilderExtAndroid};

pub fn run_desktop() -> Result<()> {
    run_desktop_with_options(false)
}

/// Launch the desktop GUI.
/// - `auto_connect_tor`: after elevated UAC relaunch, start Tor system tunnel.
/// - `auto_connect_ovpn`: after elevated UAC relaunch, connect this OpenVPN profile id.
pub fn run_desktop_with_options(auto_connect_tor: bool) -> Result<()> {
    run_desktop_with_auto(auto_connect_tor, None)
}

pub fn run_desktop_with_auto(auto_connect_tor: bool, auto_connect_ovpn: Option<i64>) -> Result<()> {
    run_desktop_with_auto_ex(DesktopAutoConnect {
        tor: auto_connect_tor,
        ovpn: auto_connect_ovpn,
        wg: None,
        outline: None,
    })
}

/// Auto-connect flags used after elevated UAC relaunch.
#[derive(Clone, Debug, Default)]
pub struct DesktopAutoConnect {
    pub tor: bool,
    pub ovpn: Option<i64>,
    pub wg: Option<i64>,
    pub outline: Option<i64>,
}

pub fn run_desktop_with_auto_ex(auto: DesktopAutoConnect) -> Result<()> {
    crate::db::init_db().context("Failed to initialize database")?;
    let paths = client_paths()?;
    // Rotate the log before opening: it used to append forever (observed
    // 100KB+ and growing on every launch; a 24/7 tray app would bloat disk).
    let log_path = paths.base_dir.join("vpn-client.log");
    if let Ok(meta) = std::fs::metadata(&log_path) {
        if meta.len() > 2 * 1024 * 1024 {
            let rotated = paths.base_dir.join("vpn-client.log.1");
            let _ = std::fs::remove_file(&rotated);
            let _ = std::fs::rename(&log_path, &rotated);
        }
    }
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(true)
        .open(&log_path)?;

    tracing_subscriber::fmt()
        .with_writer(log_file)
        .with_env_filter("info")
        .with_target(false)
        .init();

    let config = load_or_create_client_config(&paths)?;
    let (command_tx, command_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    start_backend(paths.clone(), config, command_rx, event_tx);

    if auto.tor {
        tracing::info!("--auto-connect-tor: scheduling Tor system-wide connect");
        let _ = command_tx.send(ClientCommand::ConnectTor);
    }
    if let Some(id) = auto.ovpn {
        tracing::info!("--auto-connect-ovpn={id}: scheduling OpenVPN system-wide connect");
        let _ = command_tx.send(ClientCommand::ConnectOvpnFile {
            id,
            username: None,
            password: None,
        });
    }
    if let Some(id) = auto.wg {
        tracing::info!("--auto-connect-wg={id}: scheduling WireGuard system-wide connect");
        let _ = command_tx.send(ClientCommand::ConnectWireGuard { id });
    }
    if let Some(id) = auto.outline {
        tracing::info!("--auto-connect-outline={id}: scheduling Outline system-wide connect");
        let _ = command_tx.send(ClientCommand::ConnectOutline {
            id,
            system_wide: true,
        });
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1160.0, 720.0])
        .with_min_inner_size([680.0, 480.0])
        .with_title(APP_NAME)
        .with_app_id("io.zeronode.vpn");

    if let Some(icon) = load_icon_data() {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }

    // Linux DE adaptation: detect backend and log
    #[cfg(target_os = "linux")]
    {
        let backend = std::env::var("ZERONODE_BACKEND").unwrap_or_default();
        let session_type = std::env::var("XDG_SESSION_TYPE").unwrap_or_default();
        let wayland_display = std::env::var("WAYLAND_DISPLAY").unwrap_or_default();
        tracing::info!(
            "DE backend: ZERONODE_BACKEND={} XDG_SESSION_TYPE={} WAYLAND_DISPLAY={} DISPLAY={}",
            backend,
            session_type,
            if wayland_display.is_empty() { "(none)" } else { &wayland_display },
            std::env::var("DISPLAY").unwrap_or_else(|_| "(none)".to_string())
        );
        if wayland_display.is_empty() {
            tracing::info!("Running on X11/XFCE4");
        } else {
            tracing::info!("Running on Wayland/GNOME (elevated will use X11 via XWayland)");
        }
    }

    let mut options = NativeOptions {
        viewport,
        // 2D UI needs neither: kills the 24-bit depth + 8-bit stencil
        // framebuffers (several MB of GPU memory at 1160×720, more on HiDPI).
        depth_buffer: 0,
        stencil_buffer: 0,
        ..Default::default()
    };

    // Linux: force winit backend via ZERONODE_BACKEND=x11|wayland when set.
    // winit 0.30 removed WINIT_UNIX_BACKEND, so we must use EventLoopBuilderExtX11/ExtWayland.
    // Auto-detect (WAYLAND_DISPLAY/DISPLAY) is used when the env is absent. The pkexec helper
    // already forces ZERONODE_BACKEND=x11 for the elevated child on Wayland (root cannot open
    // the user Wayland socket), so that child will use XWayland correctly.
    #[cfg(target_os = "linux")]
    {
        let backend = std::env::var("ZERONODE_BACKEND")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if backend == "x11" || backend == "wayland" {
            let forced = backend.clone();
            options.event_loop_builder = Some(Box::new(move |builder| {
                use winit::platform::wayland::EventLoopBuilderExtWayland;
                use winit::platform::x11::EventLoopBuilderExtX11;
                if forced == "x11" {
                    builder.with_x11();
                } else {
                    builder.with_wayland();
                }
            }));
            tracing::info!("Forcing winit backend to {} via ZERONODE_BACKEND", backend);
        }
    }

    run_client_window(options, command_tx, event_rx)
}

fn load_icon_data() -> Option<egui::IconData> {
    let image_bytes = include_bytes!("../../../assets/icon.png");
    let image = image::load_from_memory(image_bytes).ok()?;
    let rgba = image.to_rgba8().into_raw();
    let width = image.width();
    let height = image.height();
    Some(egui::IconData {
        rgba,
        width,
        height,
    })
}

#[cfg(target_os = "android")]
pub fn run_android(android_app: AndroidApp) -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_target(false)
        .try_init();

    let paths = client_paths()?;
    let config = load_or_create_client_config(&paths)?;
    let (command_tx, command_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    start_backend(paths.clone(), config, command_rx, event_tx);

    let options = NativeOptions {
        viewport: egui::ViewportBuilder::default().with_title(APP_NAME),
        event_loop_builder: Some(Box::new(move |builder| {
            builder.with_android_app(android_app);
        })),
        ..Default::default()
    };

    run_client_window(options, command_tx, event_rx)
}

fn run_client_window(
    options: NativeOptions,
    command_tx: Sender<ClientCommand>,
    event_rx: Receiver<ClientEvent>,
) -> Result<()> {
    eframe::run_native(
        APP_NAME,
        options,
        Box::new(|_cc| {
            egui_extras::install_image_loaders(&_cc.egui_ctx);
            let renderer = crate::globe::renderer::GlobeRenderer::new();
            Ok(Box::new(VpnClientApp::new(command_tx, event_rx, renderer)))
        }),
    )
    .map_err(|error| anyhow!(error.to_string()))?;

    Ok(())
}

/// Shared egui context for tray/signal handlers (set on first frame).
static APP_EGUI_CTX: std::sync::OnceLock<egui::Context> = std::sync::OnceLock::new();

/// Handle of the backend tokio runtime (built once in start_backend).
/// Tor-connect workers spawn their async half here instead of building a
/// throwaway single-thread runtime per click (each build allocated its own
/// I/O driver + timer wheel and leaked them until the worker exited).
static BACKEND_RT: std::sync::OnceLock<tokio::runtime::Handle> = std::sync::OnceLock::new();

/// Accurate IPDB download progress shared from the async download task to
/// the UI thread. `TOTAL=0` means length unknown (indeterminate).
static IPDB_DL_DONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static IPDB_DL_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Clone)]
enum ClientCommand {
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
    /// Fired by the Tor bootstrap thread once the GeoIP lookup resolves.
    /// Replaces the legacy message that always attempted to start the
    /// system tunnel (and therefore required elevation). System tunnel is
    /// now opt-in via `ApplyTorSystemRoute`.
    TorConnected { ip: String, country: String, socks_port: u16, exit_info: Option<vpn_suite_core::model::TorExitInfo> },
    /// Tor's REAL bootstrap percent, parsed from notice.log by the worker
    /// (~every 2s). Stale-safe via socks_port (ignored after Disconnect or
    /// a newer session). Drives the connect progress bar so it tracks
    /// reality instead of parking at a fake 18%.
    TorBootstrapPct { socks_port: u16, pct: u8 },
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
enum ClientEvent {
    Snapshot(ClientSnapshot),
    ReloadOvpnConfigs,
    /// Reload WireGuard / PPTP / Outline profile lists from SQLite.
    ReloadProtocolProfiles,
    ReloadTorApps,
    #[allow(dead_code)]
    Notice(String),
}

struct VpnClientApp {
    command_tx: Sender<ClientCommand>,
    event_rx: Receiver<ClientEvent>,
    snapshot: ClientSnapshot,
    manual_host_input: String,
    password_dialog: Option<PasswordDialog>,
    ovpn_auth_dialog: Option<OvpnAuthDialog>,
    server_settings_dialog: Option<ServerSettingsDialog>,
    globe_renderer: crate::globe::renderer::GlobeRenderer,
    ovpn_configs: Vec<crate::db::OvpnConfig>,
    /// Selected OpenVPN profile id (combo + connect target).
    selected_ovpn_id: Option<i64>,
    /// Right-pane multi-protocol dropdown (default OpenVPN).
    selected_vpn_protocol: VpnUiProtocol,
    /// Split tunneling master switch (persisted).
    split_enabled: bool,
    /// `"only"` (only listed apps use VPN) or `"except"` (all but listed).
    split_mode: String,
    /// Selected app exe basenames for split tunneling (persisted).
    split_apps: Vec<String>,
    split_section_open: bool,
    /// Cached `/proc` scan + when it was taken (unix secs).
    split_scan: Vec<crate::split_apps::RunningApp>,
    split_scan_unix: u64,
    /// Rescan in flight + egui time it finished (drives fade bar).
    split_rescanning: bool,
    split_rescan_done_at: f64,
    /// Last (connected, fingerprint) pushed to the helper — edge-triggered
    /// so we send Apply/Clear exactly on transitions, never per-frame.
    last_split_sent: Option<(bool, String)>,
    /// Tor bridges master switch (default OFF) + transport kind
    /// (`"snowflake"` built in / `"obfs4"` user-supplied) + pasted lines.
    tor_bridges_on: bool,
    tor_bridge_kind: String,
    tor_obfs4_text: String,
    /// Tor exit-country forcing: `""` = worldwide, else nl|de|us|ca|in.
    tor_exit_country: String,
    /// Offline IP-database addon: toggle, download in flight, confirm popup.
    /// Installed bytes come from the snapshot (backend owns the files).
    ipdb_enabled: bool,
    ipdb_installing: bool,
    ipdb_confirm_open: bool,
    /// Uninstall in flight 0..1 (staged delete of tmp + main file).
    ipdb_uninstalling: Option<f32>,
    wg_configs: Vec<crate::db::WgConfig>,
    selected_wg_id: Option<i64>,
    /// Paste buffer for WireGuard `.conf` text.
    wg_draft_paste: String,
    wg_draft_name: String,
    pptp_configs: Vec<crate::db::PptpConfig>,
    selected_pptp_id: Option<i64>,
    /// Draft fields for "Add PPTP server" form.
    pptp_draft_name: String,
    pptp_draft_host: String,
    pptp_draft_user: String,
    pptp_draft_pass: String,
    pptp_draft_domain: String,
    outline_configs: Vec<crate::db::OutlineConfig>,
    selected_outline_id: Option<i64>,
    /// Paste buffer for Outline access key / JSON.
    outline_draft_key: String,
    outline_draft_name: String,
    /// Track previous active server to detect connection changes.
    prev_active_server_id: Option<String>,
    /// Track previous connection phase.
    prev_phase: Option<ConnectionPhase>,
    /// Track previous exit country code so the globe pan animation can fire
    /// when the Tor GeoIP lookup resolves (which happens after the connection
    /// server_id has already been set to "tor_local").
    prev_country_code: Option<String>,
    /// Previous public-IP country (direct lookup) so we re-pan on launch/refresh.
    prev_local_country: Option<String>,
    /// Previous public-IP coords for change detection on Refresh.
    prev_local_coords: Option<(f64, f64)>,
    /// Previous public IP string — re-trigger pin/glow even if country is unchanged.
    prev_local_ip: Option<String>,
    /// Last seen `globe_pan_token` from the backend — force pan on every Refresh.
    prev_globe_pan_token: u64,
    /// Whether the current process is running elevated. Populated once on
    /// startup; used to decide whether to render the
    /// "Enable System-Wide Routing" button (vs. just showing "Admin only").
    elevated: bool,
    /// User-controlled right pane width (pixels). Content never drives this —
    /// only the left-edge drag grip does. Prevents the classic egui feedback
    /// loop where PanelState stores content rect width and the pane creeps wider.
    side_panel_width: f32,
    /// True while the user is dragging the side-panel resize grip.
    side_panel_resizing: bool,
    /// Wall-clock (egui time) when Tor bootstrap started — drives the fill bar.
    tor_bootstrap_started: Option<f64>,
    /// Wall-clock (egui time) when OpenVPN connect started — green fill bar.
    ovpn_bootstrap_started: Option<f64>,
    /// Progress bars for other imported protocols.
    wg_bootstrap_started: Option<f64>,
    pptp_bootstrap_started: Option<f64>,
    outline_bootstrap_started: Option<f64>,
    /// Fonts + theme installed once (Segoe UI / Consolas when available).
    fonts_installed: bool,
    /// Collapsed state for optional side-pane sections.
    net_section_open: bool,
    ipdb_section_open: bool,
    host_section_open: bool,
    /// VPN dropdown section (hosts the protocol combo + panels).
    vpn_section_open: bool,
    /// Manual "Your IP" refresh in flight: (egui time sent, globe_pan_token
    /// at click). The Refresh button shows a spinner until the backend
    /// bumps the token (success) or 15s elapse (failure/timeout).
    ip_refresh_pending: Option<(f64, u64)>,
    /// Close→Quit sends QuitApp exactly once. Without this, a close request
    /// that the WM keeps reporting re-queues QuitApp every frame and the
    /// backend tears down in a loop instead of exiting (observed ~10×/30s).
    close_quit_sent: bool,
    /// Right sidebar collapsed to a chevron rail (user toggle).
    right_collapsed: bool,
    /// Linux system-tray icon. Owned HERE on the main thread (GTK objects are
    /// !Send) and pumped every frame via tray::pump().
    #[cfg(target_os = "linux")]
    tray: Option<tray_icon::TrayIcon>,
}

/// Side pane width bounds (user-resizable within this range).
/// MIN 300 is the narrowest width where every card, combo and button stays
/// fully visible without clipping (measured against the Tor/OpenVPN cards,
/// protocol combo minimums and card inner margins). DEFAULT equals MIN so
/// the app always opens in its most compressed fully-visible state.
/// Collapsed strip is 18px: just the edge line + mid-edge notch.
const SIDE_PANEL_MIN: f32 = 300.0;
const SIDE_PANEL_MAX: f32 = 620.0;
/// Open at the most compressed fully-visible width on launch.
const SIDE_PANEL_DEFAULT: f32 = 300.0;
const SIDE_PANEL_COLLAPSED_W: f32 = 18.0;
/// Below this content width, Tor/OpenVPN headers stack buttons vertically.
const PANE_NARROW_BREAK: f32 = 300.0;

struct PasswordDialog {
    server_id: String,
    server_name: String,
    endpoint: String,
    value: String,
}

/// Credentials for OpenVPN profiles that declare `auth-user-pass`.
struct OvpnAuthDialog {
    profile_id: i64,
    profile_name: String,
    username: String,
    password: String,
}

struct ServerSettingsDialog {
    selected_ipv4: BTreeSet<String>,
    selected_ipv6: BTreeSet<String>,
}

impl VpnClientApp {
    fn new(command_tx: Sender<ClientCommand>, event_rx: Receiver<ClientEvent>, globe_renderer: crate::globe::renderer::GlobeRenderer) -> Self {
        let _ = command_tx.send(ClientCommand::RefreshNow);
        let _ = command_tx.send(ClientCommand::RefreshLocalIp);
        Self {
            command_tx,
            event_rx,
            snapshot: ClientSnapshot::default(),
            manual_host_input: String::new(),
            password_dialog: None,
            ovpn_auth_dialog: None,
            server_settings_dialog: None,
            globe_renderer,
            ovpn_configs: crate::db::get_ovpn_configs().unwrap_or_default(),
            selected_ovpn_id: crate::db::get_selected_ovpn_id(),
            selected_vpn_protocol: crate::db::get_selected_vpn_protocol(),
            split_enabled: crate::db::get_split_enabled(),
            split_mode: crate::db::get_split_mode(),
            split_apps: crate::db::get_split_apps(),
            split_section_open: false,
            split_scan: Vec::new(),
            split_scan_unix: 0,
            split_rescanning: false,
            split_rescan_done_at: 0.0,
            last_split_sent: None,
            tor_bridges_on: crate::db::get_tor_bridges_enabled(),
            tor_bridge_kind: crate::db::get_tor_bridge_kind(),
            tor_obfs4_text: crate::db::get_tor_obfs4_bridges(),
            tor_exit_country: crate::db::get_tor_exit_country(),
            ipdb_enabled: crate::db::get_ipdb_enabled(),
            ipdb_installing: false,
            ipdb_confirm_open: false,
            ipdb_uninstalling: None,
            wg_configs: crate::db::get_wg_configs().unwrap_or_default(),
            selected_wg_id: crate::db::get_selected_wg_id(),
            wg_draft_paste: String::new(),
            wg_draft_name: String::new(),
            pptp_configs: crate::db::get_pptp_configs().unwrap_or_default(),
            selected_pptp_id: crate::db::get_selected_pptp_id(),
            pptp_draft_name: String::new(),
            pptp_draft_host: String::new(),
            pptp_draft_user: String::new(),
            pptp_draft_pass: String::new(),
            pptp_draft_domain: String::new(),
            outline_configs: crate::db::get_outline_configs().unwrap_or_default(),
            selected_outline_id: crate::db::get_selected_outline_id(),
            outline_draft_key: String::new(),
            outline_draft_name: String::new(),
            prev_active_server_id: None,
            prev_phase: None,
            prev_country_code: None,
            prev_local_country: None,
            prev_local_coords: None,
            prev_local_ip: None,
            prev_globe_pan_token: 0,
            elevated: platform::is_elevated(),
            side_panel_width: SIDE_PANEL_DEFAULT,
            side_panel_resizing: false,
            tor_bootstrap_started: None,
            ovpn_bootstrap_started: None,
            wg_bootstrap_started: None,
            pptp_bootstrap_started: None,
            outline_bootstrap_started: None,
            fonts_installed: false,
            net_section_open: false,
            ipdb_section_open: false,
            host_section_open: true,
            vpn_section_open: true,
            ip_refresh_pending: None,
            close_quit_sent: false,
            right_collapsed: false,
            // Created on the main thread (GTK requirement); pumped in update().
            #[cfg(target_os = "linux")]
            tray: tray::create_tray(),
        }
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                ClientEvent::Snapshot(snapshot) => {
                    self.snapshot = snapshot;
                    #[cfg(target_os = "linux")]
                    tray::notify_status(&self.snapshot);
                    self.pump_split_tunnel();
                }
                ClientEvent::ReloadOvpnConfigs => {
                    self.ovpn_configs = crate::db::get_ovpn_configs().unwrap_or_default();
                    // Keep selection valid after deletes.
                    if let Some(id) = self.selected_ovpn_id {
                        if !self.ovpn_configs.iter().any(|c| c.id == id) {
                            self.selected_ovpn_id = self.ovpn_configs.first().map(|c| c.id);
                            crate::db::set_selected_ovpn_id(self.selected_ovpn_id);
                        }
                    } else if let Some(first) = self.ovpn_configs.first() {
                        self.selected_ovpn_id = Some(first.id);
                        crate::db::set_selected_ovpn_id(self.selected_ovpn_id);
                    }
                }
                ClientEvent::ReloadProtocolProfiles => {
                    self.wg_configs = crate::db::get_wg_configs().unwrap_or_default();
                    self.pptp_configs = crate::db::get_pptp_configs().unwrap_or_default();
                    self.outline_configs = crate::db::get_outline_configs().unwrap_or_default();
                    if let Some(id) = self.selected_wg_id {
                        if !self.wg_configs.iter().any(|c| c.id == id) {
                            self.selected_wg_id = self.wg_configs.first().map(|c| c.id);
                            crate::db::set_selected_wg_id(self.selected_wg_id);
                        }
                    }
                    if let Some(id) = self.selected_pptp_id {
                        if !self.pptp_configs.iter().any(|c| c.id == id) {
                            self.selected_pptp_id = self.pptp_configs.first().map(|c| c.id);
                            crate::db::set_selected_pptp_id(self.selected_pptp_id);
                        }
                    }
                    if let Some(id) = self.selected_outline_id {
                        if !self.outline_configs.iter().any(|c| c.id == id) {
                            self.selected_outline_id =
                                self.outline_configs.first().map(|c| c.id);
                            crate::db::set_selected_outline_id(self.selected_outline_id);
                        }
                    }
                }
                ClientEvent::ReloadTorApps => {
                    // Isolation-app UI was removed (minimal Tor panel);
                    // the backend still honors the stored mode directly.
                }
                ClientEvent::Notice(msg) => {
                    self.snapshot.notice = Some(msg);
                }
            }
        }
    }

    /// Start OpenVPN connect: prompt for credentials when the profile needs
    /// `auth-user-pass`, otherwise send the backend command immediately.
    fn request_openvpn_connect(&mut self, id: Option<i64>) {
        let Some(id) = id else {
            self.snapshot.notice =
                Some(String::from("Select an OpenVPN server first."));
            return;
        };
        let Some(cfg) = self.ovpn_configs.iter().find(|c| c.id == id) else {
            self.snapshot.notice = Some(String::from("OpenVPN profile not found."));
            return;
        };
        // If credentials were saved for this profile, connect without a dialog.
        let auth_path = vpn_suite_core::app_paths::client_paths()
            .ok()
            .map(|p| crate::ovpn::auth_file_path(&p.profiles_dir, id));
        let has_saved_auth = auth_path
            .as_ref()
            .map(|p| p.is_file())
            .unwrap_or(false);
        if crate::ovpn::needs_auth_user_pass(&cfg.content) && !has_saved_auth {
            self.ovpn_auth_dialog = Some(OvpnAuthDialog {
                profile_id: id,
                profile_name: cfg.name.clone(),
                username: String::new(),
                password: String::new(),
            });
            return;
        }
        let _ = self.command_tx.send(ClientCommand::ConnectOvpnFile {
            id,
            username: None,
            password: None,
        });
    }

    /// Import a `.ovpn` path: store profile, parse remotes, kick GeoIP enrich.
    fn import_ovpn_path(&mut self, path: &std::path::Path) {
        let Ok(content) = std::fs::read_to_string(path) else {
            return;
        };
        let name = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let parsed = crate::ovpn::parse_ovpn(&content);
        let resolved = if parsed.remote_host.is_empty() {
            None
        } else {
            crate::ovpn::resolve_remote_ip(&parsed.remote_host)
        };
        let mut cfg = crate::db::OvpnConfig {
            id: 0,
            name: name.clone(),
            content,
            country_code: None,
            fail_count: 0,
            remote_host: if parsed.remote_host.is_empty() {
                None
            } else {
                Some(parsed.remote_host.clone())
            },
            remote_port: Some(parsed.remote_port),
            proto: Some(parsed.proto.clone()),
            resolved_ip: resolved,
            city: None,
            region: None,
            country: None,
            isp: None,
            org: None,
            as_name: None,
            timezone: None,
            lat: None,
            lon: None,
            cipher: if parsed.cipher.is_empty() {
                None
            } else {
                Some(parsed.cipher)
            },
            auth: if parsed.auth.is_empty() {
                None
            } else {
                Some(parsed.auth)
            },
        };
        if let Ok(id) = crate::db::add_ovpn_config_full(&cfg) {
            cfg.id = id;
            self.ovpn_configs.push(cfg);
            self.selected_ovpn_id = Some(id);
            crate::db::set_selected_ovpn_id(Some(id));
            let _ = self.command_tx.send(ClientCommand::EnrichOvpnProfile(id));
            self.snapshot.notice = Some(format!("Imported OpenVPN server '{name}'. Looking up location…"));
        }
    }

    /// Import a WireGuard `.conf` profile into the multi-protocol store.
    fn import_wg_path(&mut self, path: &std::path::Path) {
        let Ok(content) = std::fs::read_to_string(path) else {
            self.snapshot.notice = Some(String::from("Could not read WireGuard config file."));
            return;
        };
        let name = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        self.import_wg_content(&name, &content);
    }

    fn import_wg_content(&mut self, name: &str, content: &str) {
        let content = content.trim();
        if content.is_empty() {
            self.snapshot.notice = Some(String::from("WireGuard config is empty."));
            return;
        }
        let summary = crate::protocols::parse_wg_summary(content);
        // Require Interface PrivateKey + Peer PublicKey + Endpoint for a usable client conf.
        let has_private = content.lines().any(|l| {
            let t = l.trim();
            t.starts_with("PrivateKey") && t.contains('=')
        });
        if !has_private || summary.endpoint.is_none() || summary.public_key.is_none() {
            self.snapshot.notice = Some(String::from(
                "Invalid WireGuard config: need [Interface] PrivateKey and [Peer] PublicKey + Endpoint.",
            ));
            return;
        }
        let name = if name.trim().is_empty() {
            summary
                .endpoint
                .clone()
                .unwrap_or_else(|| String::from("WireGuard"))
        } else {
            name.trim().to_string()
        };
        let mut cfg = crate::db::WgConfig {
            id: 0,
            name: name.clone(),
            content: content.to_string(),
            endpoint: summary.endpoint,
            public_key: summary.public_key,
            address: summary.address,
            country_code: None,
            resolved_ip: None,
            city: None,
            region: None,
            country: None,
            isp: None,
            lat: None,
            lon: None,
        };
        match crate::db::add_wg_config(&cfg) {
            Ok(id) => {
                cfg.id = id;
                self.wg_configs.push(cfg);
                self.selected_wg_id = Some(id);
                crate::db::set_selected_wg_id(Some(id));
                let _ = self.command_tx.send(ClientCommand::EnrichWgProfile(id));
                self.snapshot.notice =
                    Some(format!("Imported WireGuard profile '{name}'. Looking up location…"));
            }
            Err(e) => {
                self.snapshot.notice = Some(format!("Could not save WireGuard profile: {e:#}"));
            }
        }
    }

    // --- Split tunneling -------------------------------------------------
    // Per-app VPN routing (any protocol incl. Tor): the UI owns the config,
    // the root helper owns cgroups/routes. Sync is edge-triggered — Apply on
    // (connected + config) transitions, Clear when it stops being wanted.

    /// A tunnel counts once its routes exist: any Connected session, or the
    /// Tor system route (Tor's TUN behaves like every other transport here).
    fn split_tunnel_live(&self) -> bool {
        let tun_up = self
            .snapshot
            .active_connection
            .as_ref()
            .is_some_and(|a| a.phase == ConnectionPhase::Connected);
        tun_up || self.snapshot.tor_system_route_active
    }

    fn split_fingerprint(&self) -> String {
        let mut apps = self.split_apps.clone();
        apps.sort();
        format!(
            "{}|{}|{}",
            self.split_enabled,
            self.split_mode,
            apps.join(",")
        )
    }

    fn pump_split_tunnel(&mut self) {
        let want = self.split_enabled && self.split_tunnel_live();
        let fp = self.split_fingerprint();
        if want {
            if self.last_split_sent.as_ref() != Some(&(true, fp.clone())) {
                let _ = self.command_tx.send(ClientCommand::ApplySplitTunnel {
                    mode: self.split_mode.clone(),
                    apps: self.split_apps.clone(),
                });
                self.last_split_sent = Some((true, fp));
            }
        } else if self.last_split_sent.is_some() {
            let _ = self.command_tx.send(ClientCommand::ClearSplitTunnel);
            self.last_split_sent = None;
        }
    }

    fn set_split_app(&mut self, name: &str, on: bool) {
        if on {
            if !self.split_apps.iter().any(|a| a == name) {
                self.split_apps.push(name.to_string());
            }
        } else {
            self.split_apps.retain(|a| a != name);
        }
        crate::db::set_split_apps(&self.split_apps);
    }

    fn render_split_section(&mut self, ui: &mut egui::Ui, _panel_w: f32) {
        use crate::protocols::VPN_GREEN;
        use std::time::Duration;

        // Pill is ON while full-system-wide (no isolation): the default.
        let full_wide = !self.split_enabled;
        let (pill_label, pill_color) = if full_wide {
            ("ON", VPN_GREEN)
        } else {
            ("OFF", Color32::from_rgb(120, 120, 120))
        };
        section_header(ui, &mut self.split_section_open, "App isolation", Color32::WHITE, 15.0, |ui| {
            ui.label(
                RichText::new(pill_label)
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .strong()
                    .color(pill_color),
            );
        });
        if !self.split_section_open {
            return;
        }
        ui.add_space(4.0);

        // Fresh process list (throttled) + a slow repaint so late starters
        // appear without any manual refresh. Skipped while a manual rescan
        // is in flight to avoid double scans in one frame.
        let now = unix_now();
        if !self.split_rescanning
            && (self.split_scan.is_empty() || now.saturating_sub(self.split_scan_unix) >= 10)
        {
            self.split_scan = crate::split_apps::scan_running_apps();
            self.split_scan_unix = now;
        }
        ui.ctx().request_repaint_after(Duration::from_secs(3));

        // Master switch card: "Full system-wide" (default ON = every app
        // uses the VPN). Turning it OFF enables isolation and clears the
        // app picker so the user starts from a clean slate.
        pane_card(ui, Color32::from_rgb(40, 40, 40), |ui| {
            ui.horizontal(|ui| {
                let mut full = !self.split_enabled;
                let before = full;
                crate::protocols::animated_toggle(ui, "split_master", &mut full);
                if full != before {
                    if full {
                        self.split_enabled = false;
                    } else {
                        self.split_enabled = true;
                        self.split_apps.clear();
                    }
                    crate::db::set_split_enabled(self.split_enabled);
                    crate::db::set_split_apps(&self.split_apps);
                }
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Full system-wide")
                            .font(FontId::new(13.0, FontFamily::Proportional))
                            .strong()
                            .color(Color32::WHITE),
                    );
                    let n = self.split_apps.len();
                    let hint = if full {
                        String::from("On — every app uses the VPN.")
                    } else if n == 0 {
                        String::from("Off — pick apps below to begin.")
                    } else {
                        format!(
                            "Only {n} app{} use{} the VPN — the rest goes direct.",
                            if n == 1 { "" } else { "s" },
                            if n == 1 { "s" } else { "" },
                        )
                    };
                    ui.label(
                        RichText::new(hint)
                            .font(FontId::new(11.0, FontFamily::Proportional))
                            .color(Color32::from_rgb(150, 150, 150)),
                    );
                });
            });
        });

        if full_wide {
            return;
        }
        // Isolation behavior is fixed: only the selected apps use the VPN,
        // everything else goes direct. The Select-all / Deselect-all checkbox
        // below is the single control — no mode cards.
        if self.split_mode != "only" {
            self.split_mode = String::from("only");
            crate::db::set_split_mode("only");
        }
        ui.add_space(8.0);

        // ---- Rescan row + single app picker dropdown ----
        let now_t = ui.input(|i| i.time);
        // Finish rescan animation after scan lands.
        if self.split_rescanning {
            self.split_scan = crate::split_apps::scan_running_apps();
            self.split_scan_unix = now;
            self.split_rescanning = false;
            self.split_rescan_done_at = now_t;
            ui.ctx().request_repaint();
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Apps")
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .strong()
                    .color(Color32::WHITE),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let spinning = self.split_rescanning;
                let btn_label = if spinning {
                    "⟳  Scanning…"
                } else {
                    "⟳  Rescan"
                };
                if ui
                    .add_enabled(
                        !spinning,
                        egui::Button::new(
                            RichText::new(btn_label)
                                .font(FontId::new(14.0, FontFamily::Proportional))
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(28, 28, 28))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(70, 70, 70)))
                        .rounding(8.0)
                        .min_size(Vec2::new(132.0, 34.0)),
                    )
                    .on_hover_text("Re-scan running + installed apps")
                    .clicked()
                {
                    self.split_rescanning = true;
                    ui.ctx().request_repaint();
                }
                if spinning {
                    ui.add(egui::Spinner::new().size(18.0).color(VPN_GREEN));
                    ui.ctx().request_repaint();
                }
            });
        });
        // Thin appearing/fading progress bar for rescan.
        {
            let fade = if self.split_rescanning {
                1.0
            } else {
                let dt = (now_t - self.split_rescan_done_at) as f32;
                (1.0 - dt / 0.8).clamp(0.0, 1.0)
            };
            if fade > 0.01 {
                let (rect, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 3.0), Sense::hover());
                let p = ui.painter_at(rect);
                p.rect_filled(rect, 1.5, Color32::from_rgb(24, 24, 24));
                let w = rect.width() * if self.split_rescanning {
                    // Indeterminate sweep while scanning.
                    ui.ctx().request_repaint();
                    0.35
                } else {
                    fade
                };
                let x0 = if self.split_rescanning {
                    let t = (now_t * 2.0) % 1.0;
                    rect.left() + (rect.width() - w) * t as f32
                } else {
                    rect.left()
                };
                p.rect_filled(
                    egui::Rect::from_min_size(egui::pos2(x0, rect.top()), Vec2::new(w, 3.0)),
                    1.5,
                    Color32::from_rgba_unmultiplied(0, 255, 127, (220.0 * fade) as u8),
                );
                if !self.split_rescanning && fade < 1.0 {
                    ui.ctx().request_repaint();
                }
            }
        }
        ui.add_space(4.0);
        // Borrow-safe: collect owned (exe-name, display, instances, browser).
        let mut browsers: Vec<(String, String, usize)> = Vec::new();
        let mut others: Vec<(String, String, usize)> = Vec::new();
        for a in &self.split_scan {
            let row = (a.name.clone(), a.friendly.clone(), a.instances());
            if a.browser {
                browsers.push(row);
            } else {
                others.push(row);
            }
        }
        let total = browsers.len() + others.len();
        let n = self.split_apps.len();
        let combo_label = if n == 0 {
            String::from("Select apps…")
        } else {
            format!("{n} app{} selected", if n == 1 { "" } else { "s" })
        };
        let all_on = total > 0
            && browsers
                .iter()
                .chain(others.iter())
                .all(|(name, _, _)| self.split_apps.iter().any(|a| a == name));
        let mut flips: Vec<(String, bool)> = Vec::new();
        let mut select_all_toggle: Option<bool> = None;
        let combo_w = (ui.available_width() - 4.0).clamp(120.0, 420.0);
        crate::protocols::black_combo(ui, "split_apps_combo", &combo_label, combo_w, |ui| {
            if total == 0 {
                ui.label(
                    RichText::new("No apps detected yet — try Rescan.")
                        .font(FontId::new(11.0, FontFamily::Proportional))
                        .color(Color32::from_rgb(200, 200, 200)),
                );
            } else {
                // Single Select-all checkbox: label flips with state, proper grammar.
                let mut all = all_on;
                let select_label = if all_on {
                    format!(
                        "Deselect all ({} app{})",
                        total,
                        if total == 1 { "" } else { "s" }
                    )
                } else {
                    format!(
                        "Select all ({} app{})",
                        total,
                        if total == 1 { "" } else { "s" }
                    )
                };
                let resp = ui.checkbox(
                    &mut all,
                    RichText::new(select_label)
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .strong()
                    .color(Color32::WHITE),
                );
                if resp.changed() {
                    select_all_toggle = Some(all);
                }
                ui.separator();
                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if !browsers.is_empty() {
                            ui.label(
                                RichText::new(format!("#BROWSERS ({})", browsers.len()))
                                    .font(FontId::new(11.0, FontFamily::Proportional))
                                    .strong()
                                    .color(Color32::from_rgb(150, 150, 150)),
                            );
                            for (name, friendly, instances) in &browsers {
                                let mut on = self.split_apps.iter().any(|a| a == name);
                                let sub = if *instances <= 1 {
                                    friendly.clone()
                                } else {
                                    format!("{friendly} ({instances} running)")
                                };
                                if ui
                                    .checkbox(
                                        &mut on,
                                        RichText::new(sub)
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(Color32::WHITE),
                                    )
                                    .changed()
                                {
                                    flips.push((name.clone(), on));
                                }
                            }
                        }
                        if !others.is_empty() {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!("#OTHER APPS ({})", others.len()))
                                    .font(FontId::new(11.0, FontFamily::Proportional))
                                    .strong()
                                    .color(Color32::from_rgb(150, 150, 150)),
                            );
                            for (name, friendly, instances) in &others {
                                let mut on = self.split_apps.iter().any(|a| a == name);
                                let sub = if *instances == 0 {
                                    format!("{friendly} (installed)")
                                } else if *instances <= 1 {
                                    friendly.clone()
                                } else {
                                    format!("{friendly} ({instances} running)")
                                };
                                if ui
                                    .checkbox(
                                        &mut on,
                                        RichText::new(sub)
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(Color32::WHITE),
                                    )
                                    .changed()
                                {
                                    flips.push((name.clone(), on));
                                }
                            }
                        }
                    });
            }
        });
        if let Some(want_all) = select_all_toggle {
            if want_all {
                for (name, _, _) in browsers.iter().chain(others.iter()) {
                    if !self.split_apps.iter().any(|a| a == name) {
                        self.split_apps.push(name.clone());
                    }
                }
            } else {
                self.split_apps.clear();
            }
            crate::db::set_split_apps(&self.split_apps);
            self.sync_full_wide_after_pick();
        }
        for (name, on) in flips {
            self.set_split_app(&name, on);
            self.sync_full_wide_after_pick();
        }

        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "Takes effect on new connections — restart an app to move it instantly. \
                 DNS still uses the VPN while connected.",
            )
            .font(FontId::new(10.5, FontFamily::Proportional))
            .color(Color32::from_rgb(130, 130, 130)),
        );
    }

    /// Selecting every running app in "only" mode is identical to
    /// full-system-wide, so the master switch flips back ON automatically
    /// (spec: select-all + close → toggle on). Runs only on explicit picks,
    /// never on the toggle itself (OFF + empty list is a valid setup state).
    fn sync_full_wide_after_pick(&mut self) {
        if self.split_mode != "only" || !self.split_enabled {
            return;
        }
        let total = self.split_scan.len();
        if total == 0 {
            return;
        }
        let all = self
            .split_scan
            .iter()
            .all(|a| self.split_apps.iter().any(|s| s == &a.name));
        if all {
            self.split_enabled = false;
            crate::db::set_split_enabled(false);
        }
    }

    /// Offline IP-database addon (same DB-IP source family as Android's
    /// offline flavor: City Lite + ASN). Installed on demand from inside
    /// the app — no separate package per distro — then toggled on/off.
    fn render_ipdb_section(&mut self, ui: &mut egui::Ui, _panel_w: f32) {
        use crate::protocols::VPN_GREEN;
        // Installed bytes are backend-owned (snapshot); toggle + popup are
        // UI-local.
        let installed_bytes = self.snapshot.ipdb_installed_bytes;
        let installed = installed_bytes.is_some();
        // Download finished behind us → stop spinning, auto-enable.
        if self.ipdb_installing && installed {
            self.ipdb_installing = false;
            self.ipdb_enabled = true;
            crate::db::set_ipdb_enabled(true);
        }
        // Download failed behind us (backend published the notice) → stop.
        if self.ipdb_installing
            && self
                .snapshot
                .notice
                .as_deref()
                .is_some_and(|n| n.starts_with("IP database download failed"))
        {
            self.ipdb_installing = false;
        }
        // Files deleted behind our back (or never installed): the toggle
        // must not claim offline lookups.
        if !installed && self.ipdb_enabled {
            self.ipdb_enabled = false;
            crate::db::set_ipdb_enabled(false);
        }
        let (pill_label, pill_color) = if self.ipdb_installing {
            ("…", VPN_GREEN)
        } else if self.ipdb_enabled {
            ("ON", VPN_GREEN)
        } else {
            ("OFF", Color32::from_rgb(120, 120, 120))
        };
        section_header(ui, &mut self.ipdb_section_open, "Offline IP database", Color32::WHITE, 15.0, |ui| {
            ui.label(
                RichText::new(pill_label)
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .strong()
                    .color(pill_color),
            );
        });
        if !self.ipdb_section_open {
            return;
        }
        ui.add_space(4.0);

        pane_card(ui, Color32::from_rgb(40, 40, 40), |ui| {
            ui.horizontal(|ui| {
                let mut on = self.ipdb_enabled;
                let before = on;
                // Toggle is only meaningful with the DB on disk.
                if installed && !self.ipdb_installing {
                    crate::protocols::animated_toggle(ui, "ipdb_master", &mut on);
                }
                if on != before {
                    self.ipdb_enabled = on;
                    crate::db::set_ipdb_enabled(on);
                    // Reopen the stack from disk so the toggle takes effect
                    // immediately (city edition preferred when present).
                    if let Ok(paths) = vpn_suite_core::app_paths::client_paths() {
                        let dir = paths.base_dir.join("geoip");
                        if let Some(stack) = crate::tor_geo::try_open_geoip_stack(&dir) {
                            let _ = self.command_tx.send(ClientCommand::GeoIpReady(stack));
                        }
                    }
                }
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Offline lookups")
                            .font(FontId::new(13.0, FontFamily::Proportional))
                            .strong()
                            .color(Color32::WHITE),
                    );
                    let status = if self.ipdb_installing {
                        let done = IPDB_DL_DONE.load(std::sync::atomic::Ordering::Relaxed);
                        let total = IPDB_DL_TOTAL.load(std::sync::atomic::Ordering::Relaxed);
                        if total > 0 {
                            format!(
                                "Downloading… {:.1} / {:.1} MB ({:.0}%).",
                                done as f64 / 1_048_576.0,
                                total as f64 / 1_048_576.0,
                                (done as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
                            )
                        } else if done > 0 {
                            format!(
                                "Downloading… {:.1} MB (decompressing…).",
                                done as f64 / 1_048_576.0
                            )
                        } else {
                            String::from("Starting download…")
                        }
                    } else if self.ipdb_uninstalling.is_some() {
                        String::from("Removing database files…")
                    } else if let Some(bytes) = installed_bytes {
                        format!(
                            "Installed ({:.0} MB on disk).",
                            bytes as f64 / 1_048_576.0
                        )
                    } else {
                        String::from("Not installed — online APIs only.")
                    };
                    ui.label(
                        RichText::new(status)
                            .font(FontId::new(11.0, FontFamily::Proportional))
                            .color(Color32::from_rgb(150, 150, 150)),
                    );
                });
            });
            // Accurate progress bars for install + uninstall.
            if self.ipdb_installing {
                ui.add_space(6.0);
                let done = IPDB_DL_DONE.load(std::sync::atomic::Ordering::Relaxed) as f32;
                let total = IPDB_DL_TOTAL.load(std::sync::atomic::Ordering::Relaxed) as f32;
                let frac = if total > 0.0 {
                    (done / total).clamp(0.0, 1.0)
                } else {
                    -1.0 // indeterminate
                };
                if frac >= 0.0 {
                    paint_connect_progress_bar(
                        ui,
                        frac,
                        (ui.available_width() - 4.0).max(80.0),
                        VPN_GREEN,
                    );
                    ui.label(
                        RichText::new(format!("{:.0}%", frac * 100.0))
                            .font(FontId::new(11.0, FontFamily::Proportional))
                            .color(Color32::from_rgb(140, 220, 170)),
                    );
                } else {
                    ui.add(egui::Spinner::new().size(14.0).color(VPN_GREEN));
                }
                ui.ctx().request_repaint();
            }
            if let Some(p) = self.ipdb_uninstalling {
                ui.add_space(6.0);
                paint_connect_progress_bar(
                    ui,
                    p.clamp(0.0, 1.0),
                    (ui.available_width() - 4.0).max(80.0),
                    Color32::from_rgb(180, 180, 180),
                );
                ui.label(
                    RichText::new(format!("Removing… {:.0}%", p.clamp(0.0, 1.0) * 100.0))
                        .font(FontId::new(11.0, FontFamily::Proportional))
                        .color(Color32::from_rgb(170, 170, 170)),
                );
                ui.ctx().request_repaint();
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if !installed && !self.ipdb_installing && self.ipdb_uninstalling.is_none() {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Install database").color(Color32::BLACK),
                            )
                            .fill(VPN_GREEN),
                        )
                        .clicked()
                    {
                        self.ipdb_confirm_open = true;
                    }
                }
                if installed && !self.ipdb_installing && self.ipdb_uninstalling.is_none() {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Uninstall").color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(70, 70, 70)),
                        )
                        .clicked()
                    {
                        // Staged uninstall with accurate bar: tmp 0→0.3,
                        // main 0.3→0.9, reopen 0.9→1.
                        self.ipdb_uninstalling = Some(0.05);
                        self.ipdb_enabled = false;
                        crate::db::set_ipdb_enabled(false);
                    }
                }
            });
            // Drive staged uninstall on the UI thread (file ops are instant;
            // staging makes the bar honest per-file instead of fake).
            if let Some(p) = self.ipdb_uninstalling {
                if let Ok(paths) = vpn_suite_core::app_paths::client_paths() {
                    let dir = paths.base_dir.join("geoip");
                    let tmp = dir.join("dbip-city-lite.mmdb.tmp");
                    let main = dir.join("dbip-city-lite.mmdb");
                    if p < 0.3 {
                        let _ = std::fs::remove_file(&tmp);
                        self.ipdb_uninstalling = Some(0.35);
                    } else if p < 0.9 {
                        let _ = std::fs::remove_file(&main);
                        let _ = std::fs::remove_file(dir.join("dbip-city-lite.mmdb.gz.tmp"));
                        let _ = self.command_tx.send(ClientCommand::IpDbRemoved);
                        self.ipdb_uninstalling = Some(0.95);
                    } else {
                        self.ipdb_uninstalling = None;
                    }
                } else {
                    let _ = self.command_tx.send(ClientCommand::IpDbRemoved);
                    self.ipdb_uninstalling = None;
                }
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "DB-IP City Lite + ASN, same source as the Android offline flavor. \
                     Accuracy: country ≈99% · city 60–80% (varies by region) · ASN ≈99%. \
                     Online APIs stay as fallback.",
                )
                .font(FontId::new(10.5, FontFamily::Proportional))
                .color(Color32::from_rgb(130, 130, 130)),
            );
        });

        // Install confirm popup: size + compute cost, up front.
        if self.ipdb_confirm_open {
            let mut close = false;
            let mut install = false;
            egui::Window::new("Install offline IP database?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .show(ui.ctx(), |ui| {
                    ui.set_max_width(320.0);
                    ui.label(
                        RichText::new(
                            "Downloads ≈25–35 MB (≈60–90 MB on disk) from DB-IP, \
                             refreshed monthly. Lookups stay fast (memory-mapped, \
                             paged on demand), the cost is bandwidth + disk — \
                             heavier than the light country file the app uses today.",
                        )
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(Color32::WHITE),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Install").color(Color32::BLACK),
                                )
                                .fill(VPN_GREEN),
                            )
                            .clicked()
                        {
                            install = true;
                            close = true;
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                });
            if close {
                self.ipdb_confirm_open = false;
            }
            if install {
                let tx = self.command_tx.clone();
                match vpn_suite_core::app_paths::client_paths() {
                    Ok(paths) => {
                        let dir = paths.base_dir.join("geoip");
                        if let Some(handle) = BACKEND_RT.get().cloned() {
                            self.ipdb_installing = true;
                            IPDB_DL_DONE.store(0, std::sync::atomic::Ordering::Relaxed);
                            IPDB_DL_TOTAL.store(0, std::sync::atomic::Ordering::Relaxed);
                            handle.spawn(async move {
                                let res = vpn_suite_core::geoip::download_ipdb_addon_with_progress(
                                    &dir,
                                    |done, total| {
                                        IPDB_DL_DONE.store(done, std::sync::atomic::Ordering::Relaxed);
                                        IPDB_DL_TOTAL.store(
                                            total.unwrap_or(0),
                                            std::sync::atomic::Ordering::Relaxed,
                                        );
                                    },
                                )
                                .await;
                                match res
                                {
                                    Ok(bytes) => {
                                        let _ =
                                            tx.send(ClientCommand::IpDbInstalled { bytes });
                                    }
                                    Err(e) => {
                                        let _ = tx.send(ClientCommand::IpDbFailed(format!(
                                            "{e:#}"
                                        )));
                                    }
                                }
                            });
                        } else {
                            self.snapshot.notice = Some(String::from(
                                "Backend runtime not ready — try again in a moment.",
                            ));
                        }
                    }
                    Err(e) => {
                        self.snapshot.notice =
                            Some(format!("Could not locate app data dir: {e:#}"));
                    }
                }
            }
        }
    }

    fn render_wireguard_panel(&mut self, ui: &mut egui::Ui, narrow: bool, panel_w: f32) {
        use crate::protocols::{VPN_CARD_BG, VPN_GREEN, VPN_GREEN_DIM};

        let wg_conn = self
            .snapshot
            .active_connection
            .as_ref()
            .filter(|a| a.server_id.starts_with("wg_"));
        let is_connecting = wg_conn
            .map(|a| a.phase == ConnectionPhase::Connecting)
            .unwrap_or(false);
        let is_connected = wg_conn
            .map(|a| a.phase == ConnectionPhase::Connected)
            .unwrap_or(false);
        let is_busy = is_connecting || is_connected;

        egui::Frame::none()
            .fill(VPN_CARD_BG)
            .stroke(Stroke::new(1.0, VPN_GREEN_DIM))
            .rounding(8.0)
            .inner_margin(Margin::symmetric(if narrow { 8.0 } else { 10.0 }, 8.0))
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width());
                let title = RichText::new(if narrow {
                    "WireGuard"
                } else {
                    "WireGuard tunnel"
                })
                .color(Color32::WHITE)
                .strong()
                .font(FontId::new(
                    if narrow { 14.0 } else { 15.0 },
                    FontFamily::Proportional,
                ));
                let mut actions = |ui: &mut egui::Ui| {
                    if is_busy {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Disconnect").color(Color32::WHITE),
                                )
                                .fill(Color32::from_rgb(48, 48, 48))
                                .min_size(Vec2::new(
                                    if narrow { ui.available_width() } else { 0.0 },
                                    26.0,
                                )),
                            )
                            .clicked()
                        {
                            let _ = self.command_tx.send(ClientCommand::Disconnect);
                        }
                    } else {
                        let can = self.selected_wg_id.is_some() && !self.wg_configs.is_empty();
                        if ui
                            .add_enabled(
                                can,
                                egui::Button::new(
                                    RichText::new("Connect").color(Color32::BLACK),
                                )
                                .fill(VPN_GREEN)
                                .min_size(Vec2::new(
                                    if narrow { ui.available_width() } else { 0.0 },
                                    26.0,
                                )),
                            )
                            .clicked()
                        {
                            if let Some(id) = self.selected_wg_id {
                                self.wg_bootstrap_started = Some(ui.input(|i| i.time));
                                let _ =
                                    self.command_tx.send(ClientCommand::ConnectWireGuard { id });
                            }
                        }
                    }
                };
                if narrow {
                    ui.label(title);
                    ui.add_space(4.0);
                    actions(ui);
                } else {
                    ui.horizontal(|ui| {
                        ui.label(title);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            actions(ui);
                        });
                    });
                }
                let disconnecting = self.snapshot.op_progress_kind.as_deref() == Some("disconnect")
                    && self.snapshot.op_progress > 0.0
                    && self.snapshot.op_progress < 1.0;
                if is_connecting || disconnecting {
                    ui.add_space(10.0);
                    let started = self
                        .wg_bootstrap_started
                        .unwrap_or(ui.input(|i| i.time));
                    let elapsed = (ui.input(|i| i.time) - started).max(0.0) as f32;
                    let kind = if disconnecting { "disconnect" } else { "connect" };
                    let (progress, label) = self.real_op_progress(kind, elapsed);
                    ui.label(
                        RichText::new(label)
                            .color(VPN_GREEN)
                            .font(FontId::new(13.0, FontFamily::Proportional))
                            .strong(),
                    );
                    ui.add_space(6.0);
                    let bar_width = (ui.available_width() - 4.0).max(80.0);
                    paint_connect_progress_bar(ui, progress, bar_width, VPN_GREEN);
                    ui.label(
                        RichText::new(format!("{:.0}%", progress * 100.0))
                            .color(Color32::from_rgb(140, 220, 170))
                            .font(FontId::new(12.0, FontFamily::Proportional)),
                    );
                    ui.ctx().request_repaint();
                } else if is_connected {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("WireGuard system tunnel ACTIVE")
                            .color(VPN_GREEN)
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .strong(),
                    );
                }
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Select profile:")
                        .color(Color32::from_rgb(170, 170, 170))
                        .font(FontId::new(11.0, FontFamily::Proportional)),
                );
                let selected_label = self
                    .selected_wg_id
                    .and_then(|id| self.wg_configs.iter().find(|c| c.id == id))
                    .map(|c| {
                        let loc = c
                            .country
                            .as_deref()
                            .or(c.country_code.as_deref())
                            .unwrap_or("");
                        if loc.is_empty() {
                            c.name.clone()
                        } else {
                            format!("{} · {}", c.name, loc)
                        }
                    })
                    .unwrap_or_else(|| String::from("(import a .conf profile)"));
                let combo_w = (ui.available_width() - 4.0).clamp(80.0, panel_w.max(80.0));
                crate::protocols::black_combo(ui, "wg_server_select", &selected_label, combo_w, |ui| {
                    for c in &self.wg_configs {
                        let label = {
                            let loc = c
                                .country
                                .as_deref()
                                .or(c.country_code.as_deref())
                                .unwrap_or("");
                            if loc.is_empty() {
                                c.name.clone()
                            } else {
                                format!("{} · {}", c.name, loc)
                            }
                        };
                        if crate::protocols::menu_item(ui, self.selected_wg_id == Some(c.id), &label)
                            .clicked()
                        {
                            self.selected_wg_id = Some(c.id);
                            crate::db::set_selected_wg_id(Some(c.id));
                        }
                    }
                });
                if let Some(id) = self.selected_wg_id {
                    if let Some(sel) = self.wg_configs.iter().find(|c| c.id == id) {
                        ui.add_space(4.0);
                        let small = FontId::new(10.0, FontFamily::Proportional);
                        ui.label(
                            RichText::new(sel.endpoint_label())
                                .color(VPN_GREEN)
                                .font(small.clone()),
                        );
                        if let Some(addr) = sel.address.as_ref() {
                            ui.label(
                                RichText::new(format!("Address: {addr}"))
                                    .color(Color32::from_rgb(160, 160, 160))
                                    .font(small.clone()),
                            );
                        }
                        if let Some(pk) = sel.public_key.as_ref() {
                            let short = if pk.len() > 20 {
                                format!("{}…", &pk[..16])
                            } else {
                                pk.clone()
                            };
                            ui.label(
                                RichText::new(format!("Peer: {short}"))
                                    .color(Color32::from_rgb(140, 140, 140))
                                    .font(small),
                            );
                        }
                    }
                }
            });

        ui.add_space(10.0);
        // Paste full .conf text
        egui::Frame::none()
            .fill(VPN_CARD_BG)
            .stroke(Stroke::new(1.0, Color32::from_rgb(50, 50, 50)))
            .rounding(8.0)
            .inner_margin(Margin::symmetric(10.0, 8.0))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Paste WireGuard config")
                        .color(Color32::WHITE)
                        .strong(),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Name").color(Color32::from_rgb(150, 150, 150)));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.wg_draft_name)
                            .desired_width(ui.available_width())
                            .hint_text("optional label"),
                    );
                });
                ui.add(
                    egui::TextEdit::multiline(&mut self.wg_draft_paste)
                        .desired_width(ui.available_width())
                        .desired_rows(5)
                        .hint_text("[Interface]\nPrivateKey = …\nAddress = …\n\n[Peer]\nPublicKey = …\nEndpoint = host:51820\nAllowedIPs = 0.0.0.0/0"),
                );
                if ui
                    .add(
                        egui::Button::new(RichText::new("Save config").color(Color32::BLACK))
                            .fill(VPN_GREEN),
                    )
                    .clicked()
                {
                    let paste = self.wg_draft_paste.clone();
                    let name = self.wg_draft_name.clone();
                    self.import_wg_content(&name, &paste);
                    if self
                        .snapshot
                        .notice
                        .as_deref()
                        .map(|n| n.contains("Imported"))
                        .unwrap_or(false)
                    {
                        self.wg_draft_paste.clear();
                        self.wg_draft_name.clear();
                    }
                }
            });

        ui.add_space(10.0);
        let drop_resp = egui::Frame::none()
            .fill(Color32::from_rgb(18, 22, 20))
            .stroke(Stroke::new(1.5, VPN_GREEN_DIM))
            .rounding(8.0)
            .inner_margin(Margin::symmetric(10.0, 12.0))
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width());
                ui.set_min_height(52.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("Drop .conf here  ·  or click to browse")
                            .color(Color32::from_rgb(0, 220, 150))
                            .strong()
                            .font(FontId::new(12.0, FontFamily::Proportional)),
                    );
                    ui.label(
                        RichText::new("WireGuard client config only (.conf files)")
                            .color(Color32::from_rgb(140, 140, 140))
                            .font(FontId::new(11.0, FontFamily::Proportional)),
                    );
                });
            })
            .response
            .interact(Sense::click());
        // Also accept drops while hovering this zone (global drop already handled).
        if drop_resp.hovered() {
            ui.ctx().input(|i| {
                for f in &i.raw.dropped_files {
                    if let Some(path) = &f.path {
                        if path
                            .extension()
                            .map(|e| e.eq_ignore_ascii_case("conf"))
                            .unwrap_or(false)
                        {
                            // Handled globally; keep zone visual only.
                        }
                    }
                }
            });
        }
        if drop_resp.clicked() {
            #[cfg(not(target_os = "android"))]
            if let Some(path) = rfd::FileDialog::new()
                .set_title("Select WireGuard config (.conf)")
                .add_filter("WireGuard config (*.conf)", &["conf"])
                .pick_file()
            {
                // Enforce extension even if the OS dialog allows "All files".
                let ok = path
                    .extension()
                    .map(|e| e.eq_ignore_ascii_case("conf"))
                    .unwrap_or(false);
                if ok {
                    self.import_wg_path(&path);
                } else {
                    self.snapshot.notice = Some(String::from(
                        "Please select a .conf WireGuard configuration file.",
                    ));
                }
            }
            #[cfg(target_os = "android")]
            {
                self.snapshot.notice = Some(String::from(
                    "File picker is desktop-only — paste the .conf contents on Android.",
                ));
            }
        }

        ui.add_space(10.0);
        let mut delete_idx = None;
        for (idx, config) in self.wg_configs.iter().enumerate() {
            let is_sel = self.selected_wg_id == Some(config.id);
            let stroke = if is_sel {
                Stroke::new(1.5, Color32::from_rgb(0, 200, 120))
            } else {
                Stroke::new(1.0, Color32::from_rgb(31, 31, 31))
            };
            egui::Frame::none()
                .fill(VPN_CARD_BG)
                .stroke(stroke)
                .rounding(8.0)
                .inner_margin(Margin::symmetric(10.0, 8.0))
                .show(ui, |ui| {
                    ui.set_max_width(ui.available_width());
                    ui.horizontal(|ui| {
                        if is_sel {
                            ui.label(RichText::new("●").color(VPN_GREEN));
                        }
                        ui.label(RichText::new(&config.name).color(Color32::WHITE).strong());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .button(RichText::new("🗑").color(Color32::from_rgb(180, 180, 180)))
                                .clicked()
                            {
                                let _ = crate::db::delete_wg_config(config.id);
                                delete_idx = Some(idx);
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(if is_sel { "Selected" } else { "Select" })
                                            .color(Color32::BLACK),
                                    )
                                    .fill(if is_sel {
                                        Color32::from_rgb(0, 180, 100)
                                    } else {
                                        Color32::from_rgb(80, 80, 80)
                                    }),
                                )
                                .clicked()
                            {
                                self.selected_wg_id = Some(config.id);
                                crate::db::set_selected_wg_id(Some(config.id));
                            }
                        });
                    });
                    ui.label(
                        RichText::new(config.endpoint_label())
                            .color(VPN_GREEN)
                            .font(FontId::new(10.0, FontFamily::Proportional)),
                    );
                });
            ui.add_space(8.0);
        }
        if let Some(idx) = delete_idx {
            let removed = self.wg_configs.remove(idx);
            if self.selected_wg_id == Some(removed.id) {
                self.selected_wg_id = self.wg_configs.first().map(|c| c.id);
                crate::db::set_selected_wg_id(self.selected_wg_id);
            }
        }
    }

    fn render_pptp_panel(&mut self, ui: &mut egui::Ui, narrow: bool, _panel_w: f32) {
        use crate::protocols::{VPN_CARD_BG, VPN_GREEN, VPN_GREEN_DIM, WARN_AMBER};
        use vpn_suite_core::pptp::SECURITY_WARNING;

        ui.label(
            RichText::new(SECURITY_WARNING)
                .color(WARN_AMBER)
                .font(FontId::new(10.0, FontFamily::Proportional)),
        );
        ui.add_space(6.0);

        let pptp_conn = self
            .snapshot
            .active_connection
            .as_ref()
            .filter(|a| a.server_id.starts_with("pptp_"));
        let is_connecting = pptp_conn
            .map(|a| a.phase == ConnectionPhase::Connecting)
            .unwrap_or(false);
        let is_connected = pptp_conn
            .map(|a| a.phase == ConnectionPhase::Connected)
            .unwrap_or(false);
        let is_busy = is_connecting || is_connected;

        egui::Frame::none()
            .fill(VPN_CARD_BG)
            .stroke(Stroke::new(1.0, VPN_GREEN_DIM))
            .rounding(8.0)
            .inner_margin(Margin::symmetric(if narrow { 8.0 } else { 10.0 }, 8.0))
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("PPTP tunnel")
                            .color(Color32::WHITE)
                            .strong()
                            .font(FontId::new(15.0, FontFamily::Proportional)),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if is_busy {
                            if ui
                                .button(RichText::new("Disconnect").color(Color32::WHITE))
                                .clicked()
                            {
                                let _ = self.command_tx.send(ClientCommand::Disconnect);
                            }
                        } else {
                            let can = self.selected_pptp_id.is_some();
                            if ui
                                .add_enabled(
                                    can,
                                    egui::Button::new(
                                        RichText::new("Connect").color(Color32::BLACK),
                                    )
                                    .fill(VPN_GREEN),
                                )
                                .clicked()
                            {
                                if let Some(id) = self.selected_pptp_id {
                                    self.pptp_bootstrap_started = Some(ui.input(|i| i.time));
                                    let _ =
                                        self.command_tx.send(ClientCommand::ConnectPptp { id });
                                }
                            }
                        }
                    });
                });
                let disconnecting = self.snapshot.op_progress_kind.as_deref() == Some("disconnect")
                    && self.snapshot.op_progress > 0.0
                    && self.snapshot.op_progress < 1.0;
                if is_connecting || disconnecting {
                    ui.add_space(8.0);
                    let started = self
                        .pptp_bootstrap_started
                        .unwrap_or(ui.input(|i| i.time));
                    let elapsed = (ui.input(|i| i.time) - started).max(0.0) as f32;
                    let kind = if disconnecting { "disconnect" } else { "connect" };
                    let (progress, label) = self.real_op_progress(kind, elapsed);
                    ui.label(
                        RichText::new(label)
                            .color(VPN_GREEN)
                            .font(FontId::new(12.0, FontFamily::Proportional)),
                    );
                    paint_connect_progress_bar(
                        ui,
                        progress,
                        (ui.available_width() - 4.0).max(80.0),
                        VPN_GREEN,
                    );
                    ui.label(
                        RichText::new(format!("{:.0}%", progress * 100.0))
                            .color(Color32::from_rgb(140, 220, 170))
                            .font(FontId::new(11.0, FontFamily::Proportional)),
                    );
                    ui.ctx().request_repaint();
                } else if is_connected {
                    ui.label(
                        RichText::new("PPTP connected (legacy)")
                            .color(VPN_GREEN)
                            .strong(),
                    );
                }
            });

        ui.add_space(10.0);
        egui::Frame::none()
            .fill(VPN_CARD_BG)
            .stroke(Stroke::new(1.0, Color32::from_rgb(50, 50, 50)))
            .rounding(8.0)
            .inner_margin(Margin::symmetric(10.0, 8.0))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Add PPTP server")
                        .color(Color32::WHITE)
                        .strong(),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Name").color(Color32::from_rgb(150, 150, 150)));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.pptp_draft_name)
                            .desired_width(ui.available_width()),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Host").color(Color32::from_rgb(150, 150, 150)));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.pptp_draft_host)
                            .desired_width(ui.available_width()),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("User").color(Color32::from_rgb(150, 150, 150)));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.pptp_draft_user)
                            .desired_width(ui.available_width()),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Pass").color(Color32::from_rgb(150, 150, 150)));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.pptp_draft_pass)
                            .password(true)
                            .desired_width(ui.available_width()),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Domain").color(Color32::from_rgb(150, 150, 150)));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.pptp_draft_domain)
                            .desired_width(ui.available_width())
                            .hint_text("optional"),
                    );
                });
                ui.add_space(4.0);
                if ui
                    .add(
                        egui::Button::new(RichText::new("Save profile").color(Color32::BLACK))
                            .fill(VPN_GREEN),
                    )
                    .clicked()
                {
                    let host = self.pptp_draft_host.trim().to_string();
                    let user = self.pptp_draft_user.trim().to_string();
                    if host.is_empty() || user.is_empty() {
                        self.snapshot.notice =
                            Some(String::from("PPTP requires host and username."));
                    } else {
                        let name = if self.pptp_draft_name.trim().is_empty() {
                            host.clone()
                        } else {
                            self.pptp_draft_name.trim().to_string()
                        };
                        let cfg = crate::db::PptpConfig {
                            id: 0,
                            name,
                            host,
                            port: 1723,
                            username: user,
                            password: self.pptp_draft_pass.clone(),
                            domain: self.pptp_draft_domain.trim().to_string(),
                            country_code: None,
                            resolved_ip: None,
                            city: None,
                            region: None,
                            country: None,
                            lat: None,
                            lon: None,
                        };
                        if let Ok(id) = crate::db::add_pptp_config(&cfg) {
                            let mut saved = cfg;
                            saved.id = id;
                            self.pptp_configs.push(saved);
                            self.selected_pptp_id = Some(id);
                            crate::db::set_selected_pptp_id(Some(id));
                            self.pptp_draft_name.clear();
                            self.pptp_draft_host.clear();
                            self.pptp_draft_user.clear();
                            self.pptp_draft_pass.clear();
                            self.pptp_draft_domain.clear();
                            self.snapshot.notice =
                                Some(String::from("PPTP profile saved."));
                        }
                    }
                }
            });

        ui.add_space(8.0);
        let mut delete_idx = None;
        for (idx, config) in self.pptp_configs.iter().enumerate() {
            let is_sel = self.selected_pptp_id == Some(config.id);
            egui::Frame::none()
                .fill(VPN_CARD_BG)
                .stroke(Stroke::new(
                    1.0,
                    if is_sel {
                        Color32::from_rgb(0, 200, 120)
                    } else {
                        Color32::from_rgb(31, 31, 31)
                    },
                ))
                .rounding(8.0)
                .inner_margin(Margin::symmetric(10.0, 8.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&config.name)
                                .color(Color32::WHITE)
                                .strong(),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("🗑").clicked() {
                                let _ = crate::db::delete_pptp_config(config.id);
                                delete_idx = Some(idx);
                            }
                            if ui
                                .button(if is_sel { "Selected" } else { "Select" })
                                .clicked()
                            {
                                self.selected_pptp_id = Some(config.id);
                                crate::db::set_selected_pptp_id(Some(config.id));
                            }
                        });
                    });
                    ui.label(
                        RichText::new(format!(
                            "{} · {}",
                            config.endpoint_label(),
                            config.username
                        ))
                        .color(Color32::from_rgb(160, 160, 160))
                        .font(FontId::new(10.0, FontFamily::Proportional)),
                    );
                });
            ui.add_space(6.0);
        }
        if let Some(idx) = delete_idx {
            let removed = self.pptp_configs.remove(idx);
            if self.selected_pptp_id == Some(removed.id) {
                self.selected_pptp_id = self.pptp_configs.first().map(|c| c.id);
                crate::db::set_selected_pptp_id(self.selected_pptp_id);
            }
        }
    }

    fn render_outline_panel(&mut self, ui: &mut egui::Ui, narrow: bool, _panel_w: f32) {
        use crate::protocols::{VPN_CARD_BG, VPN_GREEN, VPN_GREEN_DIM, WARN_AMBER};

        ui.label(
            RichText::new(
                "Paste an Outline access key (ss://…) or dynamic-key JSON. \
                 Shadowsocks runs embedded in ZeroNode — no external sslocal.exe.",
            )
            .color(Color32::from_rgb(150, 150, 150))
            .font(FontId::new(11.0, FontFamily::Proportional)),
        );
        ui.add_space(6.0);

        let outline_conn = self
            .snapshot
            .active_connection
            .as_ref()
            .filter(|a| a.server_id.starts_with("outline_"));
        let is_connecting = outline_conn
            .map(|a| a.phase == ConnectionPhase::Connecting)
            .unwrap_or(false);
        let is_connected = outline_conn
            .map(|a| a.phase == ConnectionPhase::Connected)
            .unwrap_or(false);
        let is_busy = is_connecting || is_connected;

        egui::Frame::none()
            .fill(VPN_CARD_BG)
            .stroke(Stroke::new(1.0, VPN_GREEN_DIM))
            .rounding(8.0)
            .inner_margin(Margin::symmetric(if narrow { 8.0 } else { 10.0 }, 8.0))
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Outline tunnel")
                            .color(Color32::WHITE)
                            .strong()
                            .font(FontId::new(15.0, FontFamily::Proportional)),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if is_busy {
                            if ui
                                .button(RichText::new("Disconnect").color(Color32::WHITE))
                                .clicked()
                            {
                                let _ = self.command_tx.send(ClientCommand::Disconnect);
                            }
                        } else {
                            let can = self.selected_outline_id.is_some();
                            if ui
                                .add_enabled(
                                    can,
                                    egui::Button::new(
                                        RichText::new("Connect").color(Color32::BLACK),
                                    )
                                    .fill(VPN_GREEN),
                                )
                                .on_hover_text("System-wide Outline (sslocal + Wintun)")
                                .clicked()
                            {
                                if let Some(id) = self.selected_outline_id {
                                    self.outline_bootstrap_started = Some(ui.input(|i| i.time));
                                    let _ = self.command_tx.send(ClientCommand::ConnectOutline {
                                        id,
                                        system_wide: true,
                                    });
                                }
                            }
                        }
                    });
                });
                let disconnecting = self.snapshot.op_progress_kind.as_deref() == Some("disconnect")
                    && self.snapshot.op_progress > 0.0
                    && self.snapshot.op_progress < 1.0;
                if is_connecting || disconnecting {
                    ui.add_space(8.0);
                    let started = self
                        .outline_bootstrap_started
                        .unwrap_or(ui.input(|i| i.time));
                    let elapsed = (ui.input(|i| i.time) - started).max(0.0) as f32;
                    let kind = if disconnecting { "disconnect" } else { "connect" };
                    let (progress, label) = self.real_op_progress(kind, elapsed);
                    ui.label(
                        RichText::new(label)
                            .color(VPN_GREEN)
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .strong(),
                    );
                    ui.add_space(4.0);
                    paint_connect_progress_bar(
                        ui,
                        progress,
                        (ui.available_width() - 4.0).max(80.0),
                        VPN_GREEN,
                    );
                    ui.label(
                        RichText::new(format!("{:.0}%", progress * 100.0))
                            .color(Color32::from_rgb(140, 220, 170))
                            .font(FontId::new(11.0, FontFamily::Proportional)),
                    );
                    ui.ctx().request_repaint();
                } else if is_connected {
                    ui.label(
                        RichText::new("Outline system tunnel ACTIVE")
                            .color(VPN_GREEN)
                            .strong(),
                    );
                }
            });

        ui.add_space(10.0);
        egui::Frame::none()
            .fill(VPN_CARD_BG)
            .stroke(Stroke::new(1.0, Color32::from_rgb(50, 50, 50)))
            .rounding(8.0)
            .inner_margin(Margin::symmetric(10.0, 8.0))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Import access key")
                        .color(Color32::WHITE)
                        .strong(),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Name").color(Color32::from_rgb(150, 150, 150)));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.outline_draft_name)
                            .desired_width(ui.available_width())
                            .hint_text("optional label"),
                    );
                });
                ui.label(
                    RichText::new("Access key / JSON")
                        .color(Color32::from_rgb(150, 150, 150)),
                );
                ui.add(
                    egui::TextEdit::multiline(&mut self.outline_draft_key)
                        .desired_width(ui.available_width())
                        .desired_rows(3)
                        .hint_text("ss://… or {\"server\":…}"),
                );
                if ui
                    .add(
                        egui::Button::new(RichText::new("Save key").color(Color32::BLACK))
                            .fill(VPN_GREEN),
                    )
                    .clicked()
                {
                    match vpn_suite_core::outline::parse_outline_input(&self.outline_draft_key) {
                        Ok(ep) => {
                            if let Some(w) = ep.security_warning() {
                                self.snapshot.notice = Some(w.to_string());
                            }
                            let name = if self.outline_draft_name.trim().is_empty() {
                                ep.name.clone().unwrap_or_else(|| ep.endpoint_label())
                            } else {
                                self.outline_draft_name.trim().to_string()
                            };
                            let cfg = crate::db::OutlineConfig {
                                id: 0,
                                name,
                                access_key: self.outline_draft_key.trim().to_string(),
                                method: Some(ep.method.clone()),
                                host: Some(ep.host.clone()),
                                port: Some(ep.port),
                                country_code: None,
                                resolved_ip: None,
                                city: None,
                                region: None,
                                country: None,
                                lat: None,
                                lon: None,
                            };
                            if let Ok(id) = crate::db::add_outline_config(&cfg) {
                                let mut saved = cfg;
                                saved.id = id;
                                self.outline_configs.push(saved);
                                self.selected_outline_id = Some(id);
                                crate::db::set_selected_outline_id(Some(id));
                                self.outline_draft_key.clear();
                                self.outline_draft_name.clear();
                                let _ = self
                                    .command_tx
                                    .send(ClientCommand::EnrichOutlineProfile(id));
                                self.snapshot.notice =
                                    Some(String::from("Outline key saved. Looking up location…"));
                            }
                        }
                        Err(e) => {
                            self.snapshot.notice =
                                Some(format!("Invalid Outline key: {e:#}"));
                        }
                    }
                }
                #[cfg(target_os = "windows")]
                {
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("Embedded Shadowsocks · system tunnel via Wintun")
                            .color(Color32::from_rgb(100, 180, 130))
                            .font(FontId::new(10.0, FontFamily::Proportional)),
                    );
                    let _ = WARN_AMBER; // keep import used if other warns remain
                }
            });

        ui.add_space(8.0);
        let mut delete_idx = None;
        for (idx, config) in self.outline_configs.iter().enumerate() {
            let is_sel = self.selected_outline_id == Some(config.id);
            egui::Frame::none()
                .fill(VPN_CARD_BG)
                .stroke(Stroke::new(
                    1.0,
                    if is_sel {
                        Color32::from_rgb(0, 200, 120)
                    } else {
                        Color32::from_rgb(31, 31, 31)
                    },
                ))
                .rounding(8.0)
                .inner_margin(Margin::symmetric(10.0, 8.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&config.name)
                                .color(Color32::WHITE)
                                .strong(),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("🗑").clicked() {
                                let _ = crate::db::delete_outline_config(config.id);
                                delete_idx = Some(idx);
                            }
                            if ui
                                .button(if is_sel { "Selected" } else { "Select" })
                                .clicked()
                            {
                                self.selected_outline_id = Some(config.id);
                                crate::db::set_selected_outline_id(Some(config.id));
                            }
                        });
                    });
                    let method = config.method.as_deref().unwrap_or("?");
                    ui.label(
                        RichText::new(format!("{} · {}", config.endpoint_label(), method))
                            .color(Color32::from_rgb(160, 160, 160))
                            .font(FontId::new(10.0, FontFamily::Proportional)),
                    );
                });
            ui.add_space(6.0);
        }
        if let Some(idx) = delete_idx {
            let removed = self.outline_configs.remove(idx);
            if self.selected_outline_id == Some(removed.id) {
                self.selected_outline_id = self.outline_configs.first().map(|c| c.id);
                crate::db::set_selected_outline_id(self.selected_outline_id);
            }
        }
    }

    /// Drive globe pan/zoom exclusively from **Your IP** (`local_ip_info`).
    ///
    /// That card is reverse-IP/GeoIP refreshed on launch, manual Refresh, and
    /// immediately after Tor/OpenVPN reach Connected — so the globe always
    /// tracks the public IP the world currently sees.
    fn update_globe_animation(&mut self, time: f64) {
        let current = self.snapshot.active_connection.as_ref();
        let current_id = current.map(|a| a.server_id.clone());
        let current_phase = current.map(|a| a.phase.clone());

        let local_country = self
            .snapshot
            .local_ip_info
            .as_ref()
            .map(|i| i.country_code.clone())
            .filter(|c| !c.is_empty());
        let local_coords = self.snapshot.local_ip_info.as_ref().and_then(|i| {
            if i.lat != 0.0 || i.lon != 0.0 {
                Some((i.lat, i.lon))
            } else {
                None
            }
        });
        let local_ip = self
            .snapshot
            .local_ip_info
            .as_ref()
            .map(|i| i.ip.clone())
            .filter(|s| !s.is_empty());

        let local_country_changed =
            local_country != self.prev_local_country && local_country.is_some();
        let local_coords_changed = match (local_coords, self.prev_local_coords) {
            (Some((a, b)), Some((c, d))) => (a - c).abs() > 0.05 || (b - d).abs() > 0.05,
            (Some(_), None) => true,
            _ => false,
        };
        let local_ip_changed =
            local_ip.is_some() && local_ip != self.prev_local_ip;
        let first_resolve = (local_coords.is_some() || local_country.is_some())
            && self.prev_local_country.is_none()
            && self.prev_local_coords.is_none();
        // Backend bumps globe_pan_token on every successful IP refresh (including
        // manual Refresh) so we always pan/tilt from wherever the user left the
        // globe to the current public-IP location.
        let pan_token = self.snapshot.globe_pan_token;
        let token_bumped =
            pan_token != 0 && pan_token != self.prev_globe_pan_token;
        let needs_pan = local_country_changed
            || local_coords_changed
            || local_ip_changed
            || first_resolve
            || token_bumped;

        if needs_pan {
            if let Some((lat, lon)) = local_coords {
                self.globe_renderer
                    .trigger_connection_anim_coords("your_ip", lat, lon, time);
            } else if let Some(ref cc) = local_country {
                self.globe_renderer
                    .trigger_connection_anim("your_ip", cc, time);
            }
            self.globe_renderer.mark_connected(time);
        } else if matches!(current_phase, Some(ConnectionPhase::Connected))
            && self.prev_phase.as_ref() != Some(&ConnectionPhase::Connected)
        {
            // Connected with same geo already shown — still pulse the beacon.
            if let Some((lat, lon)) = local_coords {
                self.globe_renderer
                    .trigger_connection_anim_coords("your_ip", lat, lon, time);
            } else if let Some(ref cc) = local_country {
                self.globe_renderer
                    .trigger_connection_anim("your_ip", cc, time);
            }
            self.globe_renderer.mark_connected(time);
        }

        // Keep tunnel country field for side-card UI; globe no longer keys off it.
        let tunnel_country = current.and_then(|a| a.country_code.clone());

        self.prev_active_server_id = current_id;
        self.prev_phase = current_phase;
        self.prev_country_code = tunnel_country;
        self.prev_local_country = local_country;
        self.prev_local_coords = local_coords;
        self.prev_local_ip = local_ip;
        self.prev_globe_pan_token = pan_token;
    }

    /// Real progress from backend stages; falls back to a mild time ramp only
    /// while waiting for the first stage update.
    fn real_op_progress(&self, kind: &str, elapsed: f32) -> (f32, String) {
        let snap_kind = self.snapshot.op_progress_kind.as_deref().unwrap_or("");
        if snap_kind == kind && self.snapshot.op_progress > 0.0 {
            let label = self
                .snapshot
                .op_progress_label
                .clone()
                .unwrap_or_else(|| {
                    if kind == "disconnect" {
                        String::from("Disconnecting…")
                    } else {
                        String::from("Connecting…")
                    }
                });
            return (self.snapshot.op_progress.clamp(0.0, 1.0), label);
        }
        // Soft bootstrap until backend publishes first stage (max ~18%).
        let soft = (1.0 - (-elapsed / 6.0).exp()) * 0.18;
        let label = if kind == "disconnect" {
            String::from("Disconnecting…")
        } else {
            String::from("Starting…")
        };
        (soft, label)
    }

    fn open_server_settings(&mut self) {
        let net_info = HostNetInfo::query();
        let selected_ipv4 = net_info
            .effective_selected_global_ipv4(&self.snapshot.local_server_selected_ipv4)
            .into_iter()
            .collect();
        let selected_ipv6 = net_info
            .effective_selected_global_ipv6(&self.snapshot.local_server_selected_ipv6)
            .into_iter()
            .collect();
        self.server_settings_dialog = Some(ServerSettingsDialog {
            selected_ipv4,
            selected_ipv6,
        });
    }
}

impl App for VpnClientApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Publish context once for tray Show / quit repaints.
        let _ = APP_EGUI_CTX.set(ctx.clone());
        // Remember the context for command handlers (tray Show / Quit).
        #[cfg(target_os = "linux")]
        install_signal_handlers(self.command_tx.clone());
        // Pump the main-thread tray (menu events, tooltip/protocol-dot).
        #[cfg(target_os = "linux")]
        tray::pump(self.tray.as_ref(), &self.command_tx);

        // Polished close behavior:
        // - If VPN is actively connected (any protocol) → close means "Disconnect & Quit"
        //   so user doesn't orphan a TUN that kills internet until reboot.
        // - If disconnected/idle → hide to tray (VPN stays down, app remains for quick reuse).
        // This matches user expectation: close while VPN up restores internet immediately.
        let close_requested = ctx.input(|i| i.viewport().close_requested());
        if close_requested {
            let vpn_active = self.snapshot.active_connection.as_ref()
                .map(|a| matches!(a.phase, ConnectionPhase::Connected | ConnectionPhase::Connecting))
                .unwrap_or(false);
            #[cfg(target_os = "linux")]
            let tray_ok = tray::is_available();
            #[cfg(not(target_os = "linux"))]
            let tray_ok = true;

            if vpn_active {
                tracing::warn!("close requested while VPN active — quitting with teardown (internet will restore)");
                if !self.close_quit_sent {
                    self.close_quit_sent = true;
                    let _ = self.command_tx.send(ClientCommand::QuitApp);
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            } else if tray_ok {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                let is_wayland = std::env::var("WAYLAND_DISPLAY").map(|v| !v.is_empty()).unwrap_or(false);
                if is_wayland {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                    tracing::info!("close requested: Minimized on Wayland (no VPN active)");
                } else {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                    tracing::info!("close requested: hid to tray (no VPN active)");
                }
                let _ = self.command_tx.send(ClientCommand::RefreshNow);
                // Background mode: hand freed heap pages back to the OS now
                // that no frames will render for a while. glibc otherwise
                // hoards tens of MB of transient tessellation/image buffers
                // in the heap forever (the #1 private-RSS consumer at idle).
                #[cfg(target_os = "linux")]
                unsafe {
                    libc::malloc_trim(0);
                }
                ctx.request_repaint();
            } else {
                tracing::warn!("close requested but tray not available — quitting with teardown");
                if !self.close_quit_sent {
                    self.close_quit_sent = true;
                    let _ = self.command_tx.send(ClientCommand::QuitApp);
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
        }

        // OS signals (SIGTERM/SIGINT) → graceful teardown.
        // The dedicated `zn-signal` thread already forwards SignalQuit via
        // the std channel; this backup poll guarantees delivery even if the
        // thread raced or the first send was dropped (direct std send, no
        // tokio::spawn needed — we are on the GUI thread outside any runtime).
        #[cfg(target_os = "linux")]
        if SIGNAL_QUIT.load(std::sync::atomic::Ordering::SeqCst)
            && !SIGNAL_QUIT_TAKEN.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            tracing::warn!("GUI polled SIGTERM/SIGINT — forwarding SignalQuit");
            let _ = self.command_tx.send(ClientCommand::SignalQuit);
        }

        let dropped_files = ctx.input(|i| i.raw.dropped_files.clone());
        for file in dropped_files {
            if let Some(path) = &file.path {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                match ext.as_str() {
                    "ovpn" => {
                        self.selected_vpn_protocol = VpnUiProtocol::OpenVPN;
                        crate::db::set_selected_vpn_protocol(VpnUiProtocol::OpenVPN);
                        self.import_ovpn_path(path);
                    }
                    "conf" | "wg" => {
                        self.selected_vpn_protocol = VpnUiProtocol::WireGuard;
                        crate::db::set_selected_vpn_protocol(VpnUiProtocol::WireGuard);
                        self.import_wg_path(path);
                    }
                    _ => {}
                }
            }
        }

        self.drain_events();
        // Keep UI live while real connect/disconnect stages advance.
        if self.snapshot.op_progress_kind.is_some()
            && self.snapshot.op_progress > 0.0
            && self.snapshot.op_progress < 1.0
        {
            ctx.request_repaint();
        }
        let time = ctx.input(|i| i.time);
        self.update_globe_animation(time);

        // Clear bootstrap timers when no longer in Connecting phase.
        let phase_connecting = |prefix: &str| {
            self.snapshot
                .active_connection
                .as_ref()
                .map(|a| {
                    a.server_id.starts_with(prefix) && a.phase == ConnectionPhase::Connecting
                })
                .unwrap_or(false)
        };
        let tor_still_connecting = self
            .snapshot
            .active_connection
            .as_ref()
            .map(|a| a.server_id == "tor_local" && a.phase == ConnectionPhase::Connecting)
            .unwrap_or(false);
        if !tor_still_connecting {
            self.tor_bootstrap_started = None;
        }
        let ovpn_still_connecting = phase_connecting("ovpn_");
        if !ovpn_still_connecting {
            self.ovpn_bootstrap_started = None;
        }
        let wg_still_connecting = phase_connecting("wg_");
        if !wg_still_connecting {
            self.wg_bootstrap_started = None;
        }
        let pptp_still_connecting = phase_connecting("pptp_");
        if !pptp_still_connecting {
            self.pptp_bootstrap_started = None;
        }
        let outline_still_connecting = phase_connecting("outline_");
        if !outline_still_connecting {
            self.outline_bootstrap_started = None;
        }

        // Continuous repaint only while something is actively animating
        // (globe pan/drag, live connect stages, panel resize). A settled
        // connection beacon is a slow pulse — 10fps renders it identically
        // to 60fps. Fully idle: 2fps focused, 0.5fps in background (any real
        // input/OS event still repaints instantly regardless of these timers).
        let settled_beacon =
            self.globe_renderer.is_animating() && self.globe_renderer.anim_settled();
        if tor_still_connecting
            || ovpn_still_connecting
            || wg_still_connecting
            || pptp_still_connecting
            || outline_still_connecting
            || self.globe_renderer.is_dragging
            || self.side_panel_resizing
            || (self.globe_renderer.is_animating() && !settled_beacon)
        {
            ctx.request_repaint();
        } else if settled_beacon {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else {
            let focused = ctx.input(|i| i.viewport().focused).unwrap_or(true);
            ctx.request_repaint_after(Duration::from_millis(if focused {
                500
            } else {
                2000
            }));
        }
        // One-time style install. install_theme rebuilds visuals + the whole
        // text-style map on every call (fresh allocations per frame for zero
        // benefit — nothing changes the theme at runtime).
        if !self.fonts_installed {
            install_crisp_fonts(ctx);
            install_theme(ctx);
            self.fonts_installed = true;
        }

        // Keep side-panel width under our control even while resizing mid-frame.
        if self.side_panel_resizing {
            if let Some(pos) = ctx.pointer_interact_pos() {
                let right = ctx.screen_rect().right();
                self.side_panel_width = (right - pos.x).clamp(SIDE_PANEL_MIN, SIDE_PANEL_MAX);
            }
            if ctx.input(|i| !i.pointer.any_down()) {
                self.side_panel_resizing = false;
            }
            ctx.request_repaint();
        }
        self.side_panel_width = self.side_panel_width.clamp(SIDE_PANEL_MIN, SIDE_PANEL_MAX);

        // (Top header bar removed: the window/title-bar already identifies the
        // app, and the reclaimed 50px go to content. Side panel below.)

        let mut open_server_settings = false;
        // Right sidebar: mid-edge curved notch owns collapse (no top bar),
        // single 1px left-edge line (Frame stroke NONE everywhere else so the
        // right edge sits flush to the window), floating scrollbar overlay.
        // Collapse animates the width; content hides past the midpoint.
        let collapse_t = ctx.animate_bool(egui::Id::new("right_collapse_anim"), self.right_collapsed);
        if (collapse_t > 0.0 && collapse_t < 1.0) || self.side_panel_resizing {
            ctx.request_repaint();
        }
        let panel_width = SIDE_PANEL_COLLAPSED_W
            + (self.side_panel_width - SIDE_PANEL_COLLAPSED_W) * (1.0 - collapse_t);
        egui::SidePanel::right("details")
            .exact_width(panel_width)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(8, 8, 8))
                    .inner_margin(Margin {
                        left: 10.0,
                        right: 6.0,
                        top: 10.0,
                        bottom: 12.0,
                    })
                    .stroke(Stroke::NONE),
            )
            .show(ctx, |ui| {
                // Collapsed: strip only, content hidden. The notch (drawn as a
                // foreground Area after the panels) stays visible to expand.
                if collapse_t >= 0.5 {
                    return;
                }
                // Left-edge resize grip drawn exactly on the panel edge so the
                // border reads as one seamless thin line, not a floating rule.
                let full = ui.max_rect();
                let grip = egui::Rect::from_x_y_ranges(
                    (full.left() - 3.0)..=(full.left() + 5.0),
                    full.y_range(),
                );
                let grip_resp =
                    ui.interact(grip, egui::Id::new("details_width_grip"), Sense::click_and_drag());
                if grip_resp.hovered() || grip_resp.dragged() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
                }
                if grip_resp.drag_started() || grip_resp.dragged() {
                    self.side_panel_resizing = true;
                    if let Some(pos) = grip_resp.interact_pointer_pos() {
                        let right = ui.ctx().screen_rect().right();
                        self.side_panel_width =
                            (right - pos.x).clamp(SIDE_PANEL_MIN, SIDE_PANEL_MAX);
                    }
                }
                // THE single edge line: 1px, touching the border, green glow
                // only while resizing/hovering the grip.
                let grip_color = if grip_resp.hovered() || self.side_panel_resizing {
                    Color32::from_rgb(0, 255, 127)
                } else {
                    Color32::from_rgb(46, 46, 46)
                };
                ui.painter().vline(
                    full.left(),
                    full.y_range(),
                    Stroke::new(1.0, grip_color),
                );

                // Floating scrollbar overlays at the extreme edge (allocated
                // width 0), so content uses the full width minus a small
                // breathing-room inset — never under the bar.
                let panel_w = ui.available_width().max(180.0);
                ui.set_max_width(panel_w);
                let narrow = panel_w < PANE_NARROW_BREAK;

                // Floating overlay bar: invisible until hover, expands on
                // hover, high-contrast handle (never camouflaged), zero
                // allocated width when idle.
                ui.style_mut().spacing.scroll = egui::style::ScrollStyle {
                    floating: true,
                    bar_width: 10.0,
                    handle_min_length: 24.0,
                    bar_inner_margin: 2.0,
                    bar_outer_margin: 0.0,
                    floating_width: 3.0,
                    floating_allocated_width: 0.0,
                    foreground_color: true,
                    dormant_background_opacity: 0.0,
                    dormant_handle_opacity: 0.0,
                    active_background_opacity: 0.35,
                    active_handle_opacity: 0.85,
                    interact_background_opacity: 0.5,
                    interact_handle_opacity: 1.0,
                };
                egui::ScrollArea::vertical()
                    .id_salt("details_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Breathing room: inset content so the floating bar
                        // never touches text/cards/buttons when expanded.
                        ui.set_max_width(panel_w - 8.0);
                        ui.set_width(panel_w - 8.0);

                        render_session_section(ui, &self.snapshot, panel_w);

                        ui.add_space(14.0);
                        render_ip_details_card(
                            ui,
                            &self.snapshot,
                            &self.command_tx,
                            panel_w,
                            &mut self.ip_refresh_pending,
                        );
                        
                        ui.add_space(16.0);
                        // --- App isolation (split tunneling, all protocols) ---
                        // Sits on top of the protocol dropdowns: one
                        // full-system-wide switch + app picker that applies
                        // to whichever VPN/Tor tunnel is up.
                        self.render_split_section(ui, panel_w);

                        ui.add_space(16.0);
                        // VPN section: protocol combo + per-protocol panels.
                        // Tor lives here as a protocol option (not a separate
                        // section). Pill shows ON while any tunnel is up, …
                        // while busy. Precompute from the snapshot so the
                        // header closure only touches its own open flag
                        // (no borrow conflict).
                        let vpn_hdr_state: Option<bool> = self
                            .snapshot
                            .active_connection
                            .as_ref()
                            .map(|a| {
                                matches!(
                                    a.phase,
                                    ConnectionPhase::Connecting | ConnectionPhase::Connected
                                )
                            });
                        let vpn_hdr_busy = self.snapshot.op_progress_kind.is_some()
                            && self.snapshot.op_progress > 0.0
                            && self.snapshot.op_progress < 1.0;
                        section_header(
                            ui,
                            &mut self.vpn_section_open,
                            "VPN",
                            Color32::from_rgb(0, 255, 127),
                            15.0,
                            |ui| {
                                let (label, color) = match vpn_hdr_state {
                                    Some(true) => ("ON", Color32::from_rgb(0, 255, 127)),
                                    _ if vpn_hdr_busy => ("…", Color32::from_rgb(0, 255, 127)),
                                    Some(false) => ("…", Color32::from_rgb(0, 255, 127)),
                                    None => ("OFF", Color32::from_rgb(120, 120, 120)),
                                };
                                ui.label(
                                    RichText::new(label)
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .strong()
                                        .color(color),
                                );
                            },
                        );
                        if self.vpn_section_open {
                        ui.label(
                            RichText::new(
                                "Choose a protocol, then import a profile and Connect.",
                            )
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(Color32::from_rgb(150, 150, 150)),
                        );
                        ui.add_space(6.0);

                        // Cross-protocol busy banner (switching dropdown does not disconnect).
                        let busy_banner = self.snapshot.active_connection.as_ref().and_then(|a| {
                            let phase_busy = matches!(
                                a.phase,
                                ConnectionPhase::Connecting | ConnectionPhase::Connected
                            );
                            if !phase_busy {
                                return None;
                            }
                            let active_ui = if a.server_id == "tor_local" {
                                VpnUiProtocol::Tor
                            } else {
                                match a.protocol {
                                    VpnProtocol::OpenVPN => VpnUiProtocol::OpenVPN,
                                    VpnProtocol::WireGuard => VpnUiProtocol::WireGuard,
                                    VpnProtocol::Pptp => VpnUiProtocol::Pptp,
                                    VpnProtocol::Outline => VpnUiProtocol::Outline,
                                    VpnProtocol::Proxy => VpnUiProtocol::Proxy,
                                }
                            };
                            if active_ui == self.selected_vpn_protocol {
                                None
                            } else {
                                Some(format!(
                                    "{} is connected — disconnect first to use {}.",
                                    active_ui.display_name(),
                                    self.selected_vpn_protocol.display_name()
                                ))
                            }
                        });
                        let combo_w = (panel_w - 90.0).clamp(120.0, 280.0);
                        if crate::protocols::protocol_combo(
                            ui,
                            &mut self.selected_vpn_protocol,
                            combo_w,
                            busy_banner.as_deref(),
                        ) {
                            crate::db::set_selected_vpn_protocol(self.selected_vpn_protocol);
                        }
                        ui.add_space(8.0);

                        // ---- Tor panel: a protocol option inside VPN ----
                        if self.selected_vpn_protocol == VpnUiProtocol::Tor {

                        // Clone so later UI can mutably borrow `self` without
                        // holding a reference into snapshot.active_connection.
                        let tor_conn = self
                            .snapshot
                            .active_connection
                            .clone()
                            .filter(|a| a.server_id == "tor_local");
                        let is_tor_connecting = tor_conn
                            .as_ref()
                            .map_or(false, |a| a.phase == vpn_suite_core::model::ConnectionPhase::Connecting);
                        let is_tor_connected = tor_conn
                            .as_ref()
                            .map_or(false, |a| a.phase == vpn_suite_core::model::ConnectionPhase::Connected);
                        let tor_purple = Color32::from_rgb(168, 85, 247);
                        let tor_disconnecting = self.snapshot.op_progress_kind.as_deref()
                            == Some("disconnect")
                            && self.snapshot.op_progress > 0.0
                            && self.snapshot.op_progress < 1.0;
                        let now_t = ui.input(|i| i.time);
                        if (is_tor_connecting || tor_disconnecting)
                            && self.tor_bootstrap_started.is_none()
                        {
                            self.tor_bootstrap_started = Some(now_t);
                        }
                        let tor_elapsed = self
                            .tor_bootstrap_started
                            .map(|s| (now_t - s).max(0.0) as f32)
                            .unwrap_or(0.0);
                        let tor_kind = if tor_disconnecting {
                            "disconnect"
                        } else {
                            "connect"
                        };
                        let (tor_progress, mut tor_progress_label) =
                            self.real_op_progress(tor_kind, tor_elapsed);
                        if tor_progress_label == "Starting…" && !tor_disconnecting {
                            tor_progress_label = String::from("Bootstrapping Tor circuit…");
                        }

                        ui.push_id("tor_card", |ui| {
                        egui::Frame::none()
                            .fill(Color32::from_rgb(12, 10, 16))
                            .stroke(Stroke::new(1.0, tor_purple))
                            .rounding(8.0)
                            .inner_margin(Margin::symmetric(if narrow { 8.0 } else { 10.0 }, 10.0))
                            .show(ui, |ui| {
                                // Stay inside the frame; do not force outer panel width.
                                ui.set_max_width(ui.available_width());
                                let title = RichText::new("Tor VPN")
                                    .font(FontId::new(if narrow { 14.0 } else { 16.0 }, FontFamily::Proportional))
                                    .color(Color32::WHITE)
                                    .strong();
                                let mut connect_btn = |ui: &mut egui::Ui| {
                                    if is_tor_connected {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Disconnect").color(Color32::WHITE),
                                                )
                                                .fill(Color32::from_rgb(42, 42, 48))
                                                .min_size(Vec2::new(if narrow { ui.available_width() } else { 0.0 }, 26.0)),
                                            )
                                            .clicked()
                                        {
                                            let _ = self.command_tx.send(ClientCommand::Disconnect);
                                        }
                                    } else if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("Connect").color(Color32::WHITE),
                                            )
                                            .fill(tor_purple)
                                            .min_size(Vec2::new(if narrow { ui.available_width() } else { 0.0 }, 26.0)),
                                        )
                                        .clicked()
                                    {
                                        if !is_tor_connecting {
                                            self.tor_bootstrap_started = Some(ui.input(|i| i.time));
                                            let _ = self.command_tx.send(ClientCommand::ConnectTor);
                                        }
                                    }
                                };
                                if narrow {
                                    ui.label(title);
                                    ui.add_space(4.0);
                                    connect_btn(ui);
                                } else {
                                    ui.horizontal(|ui| {
                                        ui.label(title);
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            connect_btn(ui);
                                        });
                                    });
                                }
                                ui.add_space(8.0);

                                // ---- Exit country (Tor-specific) ----
                                // Scrollable black dropdown: worldwide + 5 forced
                                // exits with real flag images. Applies on next Connect.
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new("Exit country:")
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(Color32::from_rgb(170, 170, 170)),
                                    );
                                    let current = TOR_EXIT_COUNTRIES
                                        .iter()
                                        .find(|(c, _)| *c == self.tor_exit_country)
                                        .map(|(_, n)| *n)
                                        .unwrap_or("WORLDWIDE");
                                    let current_label = if self.tor_exit_country.is_empty() {
                                        String::from("WORLDWIDE (auto)")
                                    } else {
                                        format!("{current} ({})", self.tor_exit_country.to_uppercase())
                                    };
                                    let mut picked: Option<String> = None;
                                    let combo_w = (ui.available_width() - 92.0).clamp(140.0, 260.0);
                                    crate::protocols::black_combo(
                                        ui,
                                        "tor_exit_country_combo",
                                        &current_label,
                                        combo_w,
                                        |ui| {
                                            egui::ScrollArea::vertical()
                                                .max_height(220.0)
                                                .auto_shrink([false, false])
                                                .show(ui, |ui| {
                                                    for (code, name) in TOR_EXIT_COUNTRIES {
                                                        let label = if code.is_empty() {
                                                            String::from("WORLDWIDE (auto)")
                                                        } else {
                                                            format!(
                                                                "{name} ({})",
                                                                code.to_uppercase()
                                                            )
                                                        };
                                                        let sel = self.tor_exit_country == *code;
                                                        ui.horizontal(|ui| {
                                                            if code.is_empty() {
                                                                // Worldwide vector glyph (not emoji).
                                                                let (rrect, _) = ui.allocate_exact_size(
                                                                    Vec2::new(26.0, 18.0),
                                                                    Sense::hover(),
                                                                );
                                                                let p = ui.painter_at(rrect);
                                                                let c = rrect.center();
                                                                let fg = if sel {
                                                                    Color32::BLACK
                                                                } else {
                                                                    Color32::WHITE
                                                                };
                                                                // Backing pill so icon is visible on black.
                                                                if sel {
                                                                    p.rect_filled(
                                                                        rrect,
                                                                        3.0,
                                                                        crate::protocols::VPN_GREEN,
                                                                    );
                                                                }
                                                                let rr = 7.0;
                                                                p.circle_stroke(
                                                                    c,
                                                                    rr,
                                                                    Stroke::new(1.6, fg),
                                                                );
                                                                p.line_segment(
                                                                    [
                                                                        egui::pos2(c.x - rr, c.y),
                                                                        egui::pos2(c.x + rr, c.y),
                                                                    ],
                                                                    Stroke::new(1.1, fg),
                                                                );
                                                                p.line_segment(
                                                                    [
                                                                        egui::pos2(c.x, c.y - rr),
                                                                        egui::pos2(c.x, c.y + rr),
                                                                    ],
                                                                    Stroke::new(1.1, fg),
                                                                );
                                                            } else {
                                                                show_flag(ui, code, Vec2::new(24.0, 16.0));
                                                            }
                                                            if crate::protocols::menu_item(
                                                                ui, sel, &label,
                                                            )
                                                            .clicked()
                                                            {
                                                                picked = Some(code.to_string());
                                                            }
                                                        });
                                                    }
                                                });
                                        },
                                    );
                                    if let Some(code) = picked {
                                        self.tor_exit_country = code.clone();
                                        crate::db::set_tor_exit_country(&code);
                                    }
                                });

                                // ---- Bridges (Tor circumvention, Linux) ----
                                #[cfg(target_os = "linux")]
                                {
                                    ui.add_space(6.0);
                                    // Toggle + tappable label (whole row flips).
                                    let mut on = self.tor_bridges_on;
                                    let before = on;
                                    ui.horizontal(|ui| {
                                        crate::protocols::animated_toggle(ui, "tor_bridges", &mut on);
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Use bridges")
                                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                                        .color(Color32::WHITE),
                                                )
                                                .frame(false),
                                            )
                                            .clicked()
                                        {
                                            on = !on;
                                        }
                                        ui.label(
                                            RichText::new(if on { "ON" } else { "OFF" })
                                                .font(FontId::new(11.0, FontFamily::Proportional))
                                                .color(if on {
                                                    Color32::from_rgb(0, 255, 127)
                                                } else {
                                                    Color32::from_rgb(120, 120, 120)
                                                }),
                                        );
                                    });
                                    if on != before {
                                        self.tor_bridges_on = on;
                                        crate::db::set_tor_bridges_enabled(on);
                                        // Turning ON defaults to Snowflake
                                        // (built in, nothing to paste).
                                        if on && self.tor_bridge_kind != "obfs4" {
                                            self.tor_bridge_kind = String::from("snowflake");
                                            crate::db::set_tor_bridge_kind("snowflake");
                                        }
                                    }
                                    if self.tor_bridges_on {
                                        ui.add_space(4.0);
                                        // Transport picker: Snowflake default, uniform black style.
                                        let kind_label = if self.tor_bridge_kind == "obfs4" {
                                            "obfs4 (paste bridges)"
                                        } else {
                                            "Snowflake (automatic, built in)"
                                        };
                                        let mut kind_picked: Option<String> = None;
                                        let kind_w =
                                            (ui.available_width() - 4.0).clamp(140.0, 300.0);
                                        crate::protocols::black_combo(
                                            ui,
                                            "tor_bridge_kind_combo",
                                            kind_label,
                                            kind_w,
                                            |ui| {
                                                if crate::protocols::menu_item(
                                                    ui,
                                                    self.tor_bridge_kind == "snowflake",
                                                    "Snowflake (automatic, built in)",
                                                )
                                                .clicked()
                                                {
                                                    kind_picked = Some(String::from("snowflake"));
                                                }
                                                if crate::protocols::menu_item(
                                                    ui,
                                                    self.tor_bridge_kind == "obfs4",
                                                    "obfs4 (paste bridges)",
                                                )
                                                .clicked()
                                                {
                                                    kind_picked = Some(String::from("obfs4"));
                                                }
                                            },
                                        );
                                        if let Some(kind) = kind_picked {
                                            crate::db::set_tor_bridge_kind(&kind);
                                        }
                                        if self.tor_bridge_kind == "obfs4" {
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new("Paste obfs4 bridge lines, one per row:")
                                                    .font(FontId::new(11.0, FontFamily::Proportional))
                                                    .color(Color32::from_rgb(170, 170, 170)),
                                            );
                                            let mut text = self.tor_obfs4_text.clone();
                                            let resp = ui.add(
                                                egui::TextEdit::multiline(&mut text)
                                                    .desired_rows(4)
                                                    .desired_width(f32::INFINITY)
                                                    .font(FontId::new(11.0, FontFamily::Monospace))
                                                    .hint_text("obfs4 1.2.3.4:443 FINGERPRINT cert=... iat-mode=0"),
                                            );
                                            if resp.changed() {
                                                self.tor_obfs4_text = text;
                                                crate::db::set_tor_obfs4_bridges(&self.tor_obfs4_text);
                                            }
                                            // Little vertical breathing room, link-blue + underline.
                                            ui.add_space(6.0);
                                            ui.scope(|ui| {
                                                ui.visuals_mut().hyperlink_color =
                                                    Color32::from_rgb(96, 165, 250);
                                                let resp = ui.hyperlink_to(
                                                    "Get bridges via Telegram @GetBridgesBot",
                                                    "https://t.me/GetBridgesBot",
                                                );
                                                // Underline in link blue.
                                                let rect = resp.rect;
                                                ui.painter().line_segment(
                                                    [
                                                        egui::pos2(rect.left(), rect.bottom() + 1.0),
                                                        egui::pos2(rect.right(), rect.bottom() + 1.0),
                                                    ],
                                                    Stroke::new(
                                                        1.0,
                                                        Color32::from_rgb(96, 165, 250),
                                                    ),
                                                );
                                            });
                                            ui.add_space(2.0);
                                        } else {
                                            ui.label(
                                                RichText::new("Snowflake is built in — nothing to paste.")
                                                    .font(FontId::new(11.0, FontFamily::Proportional))
                                                    .color(Color32::from_rgb(0, 255, 127)),
                                            );
                                        }
                                    }
                                    if (is_tor_connecting || is_tor_connected)
                                        && (self.tor_bridges_on || !self.tor_exit_country.is_empty())
                                    {
                                        ui.label(
                                            RichText::new("Country / bridge changes apply on next Connect.")
                                                .font(FontId::new(10.5, FontFamily::Proportional))
                                                .color(Color32::from_rgb(200, 160, 60)),
                                        );
                                    }
                                }

                                if is_tor_connecting || tor_disconnecting {
                                    ui.add_space(10.0);
                                    let progress = tor_progress;
                                    let label = tor_progress_label.clone();
                                    ui.label(
                                        RichText::new(label)
                                            .color(tor_purple)
                                            .font(FontId::new(13.0, FontFamily::Proportional))
                                            .strong(),
                                    );
                                    ui.add_space(6.0);
                                    let bar_width = (ui.available_width() - 4.0).max(80.0);
                                    paint_connect_progress_bar(ui, progress, bar_width, tor_purple);
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new(format!("{:.0}%", progress * 100.0))
                                            .color(Color32::from_rgb(180, 160, 210))
                                            .font(FontId::new(12.0, FontFamily::Proportional)),
                                    );
                                    ui.ctx().request_repaint();
                                } else if is_tor_connected {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new("Connected")
                                            .color(tor_purple)
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .strong(),
                                    );
                                }

                                // Connected state: compact status only. The flag,
                                // country and exit IP live in the "Your IP" card
                                // above — the backend keeps it in sync with the
                                // live Tor exit.
                                if is_tor_connected {
                                    ui.add_space(8.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new("● Exit active — details in Your IP ↑")
                                                .color(tor_purple)
                                                .font(FontId::new(11.0, FontFamily::Proportional))
                                                .strong(),
                                        );
                                    });
                                }

                                // All-apps routing: one status line + the Enable
                                // button. Shown only once connected (the bar
                                // above covers the connecting state).
                                if is_tor_connected {
                                    ui.add_space(8.0);
                                    ui.separator();
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new("All apps:")
                                            .font(FontId::new(10.0, FontFamily::Proportional))
                                            .color(Color32::from_rgb(170, 170, 170)),
                                    );
                                    if self.snapshot.tor_system_route_active {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new("● On — all apps use Tor")
                                                    .color(Color32::from_rgb(0, 255, 127))
                                                    .strong()
                                                    .font(FontId::new(11.0, FontFamily::Proportional)),
                                            );
                                        });
                                    } else {
                                        ui.label(
                                            RichText::new("○ Off")
                                                .color(Color32::from_rgb(180, 180, 180))
                                                .font(FontId::new(11.0, FontFamily::Proportional)),
                                        );
                                        ui.add_space(4.0);
                                        let btn_label = if self.elevated {
                                            "Enable for all apps"
                                        } else {
                                            "Enable for all apps (Admin)"
                                        };
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new(btn_label).color(Color32::WHITE),
                                                )
                                                .fill(Color32::from_rgb(138, 43, 226))
                                                .min_size(Vec2::new(ui.available_width().min(panel_w), 26.0)),
                                            )
                                            .clicked()
                                        {
                                            let _ = self
                                                .command_tx
                                                .send(ClientCommand::ApplyTorSystemRoute);
                                        }
                                    }
                                    }
                            });
                        });

                        } // ── end Tor panel ──

                        // ---- Protocol-specific body ----
                        if self.selected_vpn_protocol == VpnUiProtocol::OpenVPN {
                        let ovpn_conn = self
                            .snapshot
                            .active_connection
                            .as_ref()
                            .filter(|a| a.server_id.starts_with("ovpn_"));
                        let is_ovpn_connecting = ovpn_conn
                            .map(|a| a.phase == vpn_suite_core::model::ConnectionPhase::Connecting)
                            .unwrap_or(false);
                        let is_ovpn_connected = ovpn_conn
                            .map(|a| a.phase == vpn_suite_core::model::ConnectionPhase::Connected)
                            .unwrap_or(false);
                        let is_ovpn_busy = is_ovpn_connecting || is_ovpn_connected;

                        // Connect card: toggle + server picker (mirrors Tor card flow).
                        egui::Frame::none()
                            .fill(Color32::from_rgb(13, 13, 13))
                            .stroke(Stroke::new(1.0, Color32::from_rgb(0, 180, 120)))
                            .rounding(8.0)
                            .inner_margin(Margin::symmetric(if narrow { 8.0 } else { 10.0 }, 8.0))
                            .show(ui, |ui| {
                                ui.set_max_width(ui.available_width());
                                let ovpn_title = RichText::new(if narrow {
                                    "OpenVPN"
                                } else {
                                    "OpenVPN tunnel"
                                })
                                .color(Color32::WHITE)
                                .strong()
                                .font(FontId::new(
                                    if narrow { 14.0 } else { 15.0 },
                                    FontFamily::Proportional,
                                ));
                                let mut ovpn_actions = |ui: &mut egui::Ui| {
                                    if is_ovpn_busy {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Disconnect")
                                                        .color(Color32::WHITE),
                                                )
                                                .fill(Color32::from_rgb(48, 48, 48))
                                                .min_size(Vec2::new(
                                                    if narrow {
                                                        ui.available_width()
                                                    } else {
                                                        0.0
                                                    },
                                                    26.0,
                                                )),
                                            )
                                            .clicked()
                                        {
                                            let _ =
                                                self.command_tx.send(ClientCommand::Disconnect);
                                        }
                                    } else {
                                        let can_connect = self.selected_ovpn_id.is_some()
                                            && !self.ovpn_configs.is_empty();
                                        if ui
                                            .add_enabled(
                                                can_connect,
                                                egui::Button::new(
                                                    RichText::new("Connect")
                                                        .color(Color32::BLACK),
                                                )
                                                .fill(Color32::from_rgb(0, 255, 127))
                                                .min_size(Vec2::new(
                                                    if narrow {
                                                        ui.available_width()
                                                    } else {
                                                        0.0
                                                    },
                                                    26.0,
                                                )),
                                            )
                                            .clicked()
                                        {
                                            if !is_ovpn_connecting {
                                                self.ovpn_bootstrap_started =
                                                    Some(ui.input(|i| i.time));
                                            }
                                            self.request_openvpn_connect(self.selected_ovpn_id);
                                        }
                                    }
                                };
                                if narrow {
                                    ui.label(ovpn_title);
                                    ui.add_space(4.0);
                                    ovpn_actions(ui);
                                } else {
                                    ui.horizontal(|ui| {
                                        ui.label(ovpn_title);
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ovpn_actions(ui);
                                            },
                                        );
                                    });
                                }
                                let ovpn_green = Color32::from_rgb(0, 255, 127);
                                let ovpn_disconnecting = self.snapshot.op_progress_kind.as_deref()
                                    == Some("disconnect")
                                    && self.snapshot.op_progress > 0.0
                                    && self.snapshot.op_progress < 1.0;
                                if is_ovpn_connecting || ovpn_disconnecting {
                                    ui.add_space(10.0);
                                    if self.ovpn_bootstrap_started.is_none() {
                                        self.ovpn_bootstrap_started =
                                            Some(ui.input(|i| i.time));
                                    }
                                    let started = self
                                        .ovpn_bootstrap_started
                                        .unwrap_or(ui.input(|i| i.time));
                                    let elapsed =
                                        (ui.input(|i| i.time) - started).max(0.0) as f32;
                                    let kind = if ovpn_disconnecting {
                                        "disconnect"
                                    } else {
                                        "connect"
                                    };
                                    let (progress, label) = self.real_op_progress(kind, elapsed);
                                    let label = if label == "Starting…" && !ovpn_disconnecting {
                                        String::from(
                                            "Establishing OpenVPN tunnel… routes + adapter",
                                        )
                                    } else {
                                        label
                                    };
                                    ui.label(
                                        RichText::new(label)
                                        .color(ovpn_green)
                                        .font(FontId::new(13.0, FontFamily::Proportional))
                                        .strong(),
                                    );
                                    ui.add_space(6.0);
                                    let bar_width = (ui.available_width() - 4.0).max(80.0);
                                    paint_connect_progress_bar(
                                        ui, progress, bar_width, ovpn_green,
                                    );
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new(format!("{:.0}%", progress * 100.0))
                                            .color(Color32::from_rgb(140, 220, 170))
                                            .font(FontId::new(12.0, FontFamily::Proportional)),
                                    );
                                    ui.ctx().request_repaint();
                                } else if is_ovpn_connected {
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new("OpenVPN system tunnel ACTIVE")
                                            .color(ovpn_green)
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .strong(),
                                    );
                                    ui.label(
                                        RichText::new(
                                            "Default route via OpenVPN. Your IP refreshes automatically.",
                                        )
                                        .color(Color32::from_rgb(160, 160, 160))
                                        .font(FontId::new(10.0, FontFamily::Proportional)),
                                    );
                                }
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new("Select server:")
                                        .color(Color32::from_rgb(170, 170, 170))
                                        .font(FontId::new(11.0, FontFamily::Proportional)),
                                );
                                let selected_label = self
                                    .selected_ovpn_id
                                    .and_then(|id| {
                                        self.ovpn_configs.iter().find(|c| c.id == id)
                                    })
                                    .map(|c| {
                                        let loc = c
                                            .country
                                            .as_deref()
                                            .or(c.country_code.as_deref())
                                            .unwrap_or("");
                                        if loc.is_empty() {
                                            c.name.clone()
                                        } else {
                                            format!("{} · {}", c.name, loc)
                                        }
                                    })
                                    .unwrap_or_else(|| String::from("(add a .ovpn profile)"));
                                let combo_w = (ui.available_width() - 4.0)
                                    .clamp(80.0, panel_w.max(80.0));
                                crate::protocols::black_combo(
                                    ui,
                                    "ovpn_server_select",
                                    &selected_label,
                                    combo_w,
                                    |ui| {
                                        for c in &self.ovpn_configs {
                                            let label = {
                                                let loc = c
                                                    .country
                                                    .as_deref()
                                                    .or(c.country_code.as_deref())
                                                    .unwrap_or("");
                                                if loc.is_empty() {
                                                    c.name.clone()
                                                } else {
                                                    format!("{} · {}", c.name, loc)
                                                }
                                            };
                                            if crate::protocols::menu_item(
                                                ui,
                                                self.selected_ovpn_id == Some(c.id),
                                                &label,
                                            )
                                            .clicked()
                                            {
                                                self.selected_ovpn_id = Some(c.id);
                                                crate::db::set_selected_ovpn_id(Some(c.id));
                                            }
                                        }
                                    },
                                );
                                if let Some(id) = self.selected_ovpn_id {
                                    if let Some(sel) =
                                        self.ovpn_configs.iter().find(|c| c.id == id)
                                    {
                                        ui.add_space(4.0);
                                        let info = sel.location_info();
                                        let label_col = Color32::from_rgb(140, 140, 140);
                                        let value_col = Color32::from_rgb(210, 210, 210);
                                        let small = FontId::new(10.0, FontFamily::Proportional);
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new("Endpoint:")
                                                    .color(label_col)
                                                    .font(small.clone()),
                                            );
                                            ui.label(
                                                RichText::new(sel.endpoint_label())
                                                    .color(Color32::from_rgb(0, 255, 127))
                                                    .font(small.clone()),
                                            );
                                            if let Some(proto) = sel.proto.as_ref() {
                                                ui.label(
                                                    RichText::new(format!("({proto})"))
                                                        .color(label_col)
                                                        .font(small.clone()),
                                                );
                                            }
                                        });
                                        if !info.ip.is_empty() && Some(info.ip.as_str()) != sel.remote_host.as_deref()
                                        {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new("Resolved IP:")
                                                        .color(label_col)
                                                        .font(small.clone()),
                                                );
                                                ui.label(
                                                    RichText::new(&info.ip)
                                                        .color(value_col)
                                                        .font(small.clone()),
                                                );
                                            });
                                        }
                                        if !info.country_code.is_empty() || !info.country.is_empty()
                                        {
                                            ui.horizontal(|ui| {
                                                if !info.country_code.is_empty() {
                                                    show_flag(
                                                        ui,
                                                        &info.country_code,
                                                        Vec2::new(28.0, 20.0),
                                                    );
                                                }
                                                let name = if info.country.is_empty() {
                                                    info.country_code.clone()
                                                } else {
                                                    info.country.clone()
                                                };
                                                ui.label(
                                                    RichText::new(name)
                                                        .color(Color32::WHITE)
                                                        .font(small.clone()),
                                                );
                                            });
                                        }
                                        let mut loc_parts = Vec::new();
                                        if !info.city.is_empty() {
                                            loc_parts.push(info.city.clone());
                                        }
                                        if !info.region.is_empty() {
                                            loc_parts.push(info.region.clone());
                                        }
                                        if !loc_parts.is_empty() {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new("Location:")
                                                        .color(label_col)
                                                        .font(small.clone()),
                                                );
                                                ui.label(
                                                    RichText::new(loc_parts.join(", "))
                                                        .color(value_col)
                                                        .font(small.clone()),
                                                );
                                            });
                                        }
                                        if !info.isp.is_empty() {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new("ISP:")
                                                        .color(label_col)
                                                        .font(small.clone()),
                                                );
                                                ui.label(
                                                    RichText::new(&info.isp)
                                                        .color(value_col)
                                                        .font(small.clone()),
                                                );
                                            });
                                        }
                                        if let Some(cipher) = sel.cipher.as_ref() {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new("Cipher:")
                                                        .color(label_col)
                                                        .font(small.clone()),
                                                );
                                                ui.label(
                                                    RichText::new(cipher)
                                                        .color(value_col)
                                                        .font(small.clone()),
                                                );
                                            });
                                        }
                                    }
                                }
                            });

                        ui.add_space(10.0);
                        // Drop / click-to-browse import zone.
                        let drop_resp = egui::Frame::none()
                            .fill(Color32::from_rgb(18, 22, 20))
                            .stroke(Stroke::new(1.5, Color32::from_rgb(0, 180, 120)))
                            .rounding(8.0)
                            .inner_margin(Margin::symmetric(10.0, 12.0))
                            .show(ui, |ui| {
                                ui.set_max_width(ui.available_width());
                                ui.set_min_height(52.0);
                                ui.vertical_centered(|ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new("Drop .ovpn here  ·  or click to browse")
                                                .color(Color32::from_rgb(0, 220, 150))
                                                .strong()
                                                .font(FontId::new(12.0, FontFamily::Proportional)),
                                        )
                                        .wrap(),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new("Import remote + location details")
                                                .color(Color32::from_rgb(140, 140, 140))
                                                .font(FontId::new(11.0, FontFamily::Proportional)),
                                        )
                                        .wrap(),
                                    );
                                });
                            })
                            .response
                            .interact(Sense::click());
                        if drop_resp.clicked() {
                            #[cfg(not(target_os = "android"))]
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("OpenVPN profile", &["ovpn"])
                                .pick_file()
                            {
                                self.import_ovpn_path(&path);
                            }
                            #[cfg(target_os = "android")]
                            {
                                self.snapshot.notice = Some(String::from(
                                    "File picker is desktop-only — paste the .ovpn contents on Android.",
                                ));
                            }
                        }

                        ui.add_space(10.0);
                        let mut delete_idx = None;
                        for (idx, config) in self.ovpn_configs.iter().enumerate() {
                            let is_sel = self.selected_ovpn_id == Some(config.id);
                            let stroke = if is_sel {
                                Stroke::new(1.5, Color32::from_rgb(0, 200, 120))
                            } else {
                                Stroke::new(1.0, Color32::from_rgb(31, 31, 31))
                            };
                            egui::Frame::none()
                                .fill(Color32::from_rgb(13, 13, 13))
                                .stroke(stroke)
                                .rounding(8.0)
                                .inner_margin(Margin::symmetric(10.0, 8.0))
                                .show(ui, |ui| {
                                    ui.set_max_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        if is_sel {
                                            ui.label(
                                                RichText::new("●")
                                                    .color(Color32::from_rgb(0, 255, 127)),
                                            );
                                        }
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&config.name)
                                                    .color(Color32::WHITE)
                                                    .strong(),
                                            )
                                            .wrap(),
                                        );
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui
                                                .button(
                                                    RichText::new("🗑")
                                                        .color(Color32::from_rgb(180, 180, 180)),
                                                )
                                                .on_hover_text("Remove profile")
                                                .clicked()
                                            {
                                                let _ = crate::db::delete_ovpn_config(config.id);
                                                // Also drop written profile file if present.
                                                if let Ok(paths) =
                                                    vpn_suite_core::app_paths::client_paths()
                                                {
                                                    let p = paths
                                                        .profiles_dir
                                                        .join(format!("ovpn_{}.ovpn", config.id));
                                                    let _ = std::fs::remove_file(p);
                                                }
                                                delete_idx = Some(idx);
                                            }
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new(if is_sel {
                                                            "Selected"
                                                        } else {
                                                            "Select"
                                                        })
                                                        .color(Color32::BLACK),
                                                    )
                                                    .fill(if is_sel {
                                                        Color32::from_rgb(0, 180, 100)
                                                    } else {
                                                        Color32::from_rgb(80, 80, 80)
                                                    }),
                                                )
                                                .clicked()
                                            {
                                                self.selected_ovpn_id = Some(config.id);
                                                crate::db::set_selected_ovpn_id(Some(config.id));
                                            }
                                        });
                                    });
                                    ui.add_space(4.0);
                                    let small = FontId::new(10.0, FontFamily::Proportional);
                                    ui.label(
                                        RichText::new(config.endpoint_label())
                                            .color(Color32::from_rgb(0, 255, 127))
                                            .font(small.clone()),
                                    );
                                    let info = config.location_info();
                                    if !info.country.is_empty() || !info.city.is_empty() {
                                        let mut parts = Vec::new();
                                        if !info.city.is_empty() {
                                            parts.push(info.city);
                                        }
                                        if !info.region.is_empty() {
                                            parts.push(info.region);
                                        }
                                        if !info.country.is_empty() {
                                            parts.push(info.country);
                                        } else if !info.country_code.is_empty() {
                                            parts.push(info.country_code);
                                        }
                                        ui.label(
                                            RichText::new(parts.join(", "))
                                                .color(Color32::from_rgb(180, 180, 180))
                                                .font(small),
                                        );
                                    } else if config.country_code.is_none()
                                        && config.resolved_ip.is_some()
                                    {
                                        ui.label(
                                            RichText::new("Looking up location…")
                                                .color(Color32::from_rgb(180, 180, 180))
                                                .font(small),
                                        );
                                    }
                                });
                            ui.add_space(8.0);
                        }
                        if let Some(idx) = delete_idx {
                            let removed = self.ovpn_configs.remove(idx);
                            if self.selected_ovpn_id == Some(removed.id) {
                                self.selected_ovpn_id =
                                    self.ovpn_configs.first().map(|c| c.id);
                                crate::db::set_selected_ovpn_id(self.selected_ovpn_id);
                            }
                        }
                        } // end OpenVPN panel
                        else if self.selected_vpn_protocol == VpnUiProtocol::WireGuard {
                            self.render_wireguard_panel(ui, narrow, panel_w);
                        } else if self.selected_vpn_protocol == VpnUiProtocol::Pptp {
                            self.render_pptp_panel(ui, narrow, panel_w);
                        } else if self.selected_vpn_protocol == VpnUiProtocol::Outline {
                            self.render_outline_panel(ui, narrow, panel_w);
                        }
                        } // ── end VPN dropdown body ──

                        // --- Hosting (collapsible) ---
                        ui.add_space(16.0);
                        render_hosting_section(
                            ui,
                            &self.snapshot,
                            &self.command_tx,
                            &mut open_server_settings,
                            &mut self.host_section_open,
                            panel_w,
                        );

                        // --- Network (collapsible, closed by default) ---
                        ui.add_space(12.0);
                        render_network_section(ui, &mut self.net_section_open, panel_w);

                        // --- Offline IP database addon (closed by default) ---
                        ui.add_space(12.0);
                        self.render_ipdb_section(ui, panel_w);

                        ui.add_space(12.0);
                    }); // ScrollArea
            }); // SidePanel

        egui::CentralPanel::default().show(ctx, |ui| {
            let rect = ui.available_rect_before_wrap();
            let center = crate::globe::renderer::GlobeRenderer::globe_center(rect);
            let radius = rect.width().min(rect.height()) * 0.42 * self.globe_renderer.zoom;
            let interact_radius = radius + 36.0;
            let globe_rect = egui::Rect::from_center_size(
                center,
                egui::vec2(interact_radius * 2.0, interact_radius * 2.0),
            )
            .intersect(rect);

            let is_hovered = ui.rect_contains_pointer(globe_rect);
            // Guard stable_dt against 0 / NaN on first frame or odd Windows timers.
            let raw_dt = ui.input(|i| i.stable_dt);
            let dt = if raw_dt.is_finite() && raw_dt > 0.0 {
                raw_dt.clamp(1.0 / 240.0, 1.0 / 20.0)
            } else {
                0.016
            };

            // Primary button drag only (avoid accidental orbit on other buttons).
            if is_hovered && ui.input(|i| i.pointer.primary_pressed()) {
                self.globe_renderer.is_dragging = true;
                self.globe_renderer.velocity_x = 0.0;
                self.globe_renderer.velocity_y = 0.0;
            }
            if ui.input(|i| !i.pointer.primary_down()) {
                self.globe_renderer.is_dragging = false;
            }

            let scroll_delta = if is_hovered {
                ui.input(|i| i.smooth_scroll_delta)
            } else {
                egui::Vec2::ZERO
            };
            let zoom_delta = if is_hovered {
                ui.input(|i| i.zoom_delta())
            } else {
                1.0
            };

            // Orbit: drag/scroll moves the globe with the pointer (trackball feel).
            // Sensitivity tuned for 60–144 Hz; velocity blending lives in apply_orbit_delta.
            const ORBIT_DRAG: f32 = 0.0065;
            const ORBIT_SCROLL: f32 = 0.0035;

            if scroll_delta.x != 0.0 || scroll_delta.y != 0.0 {
                self.globe_renderer.apply_orbit_delta(
                    scroll_delta.x * ORBIT_SCROLL,
                    scroll_delta.y * ORBIT_SCROLL,
                    dt,
                );
                ui.ctx().request_repaint();
            }
            if zoom_delta != 1.0 {
                // Smooth zoom around a gentle exponential step.
                let z = self.globe_renderer.zoom * zoom_delta.powf(0.85);
                self.globe_renderer.zoom = z.clamp(0.55, 4.5);
                ui.ctx().request_repaint();
            }

            if self.globe_renderer.is_dragging {
                let delta = ui.input(|i| i.pointer.delta());
                if delta.x != 0.0 || delta.y != 0.0 {
                    self.globe_renderer.apply_orbit_delta(
                        delta.x * ORBIT_DRAG,
                        delta.y * ORBIT_DRAG,
                        dt,
                    );
                }
                ui.ctx().request_repaint();
            } else {
                self.globe_renderer.update(dt);
            }
            
            // Globe pin always follows **Your IP** (`local_ip_info`) — same source
            // as the side pane and pan animation. Fall back to active tunnel
            // exit metadata only when Your IP has not resolved yet.
            let beacon = if let Some(info) = self.snapshot.local_ip_info.as_ref() {
                let (lat, lon) = if info.lat != 0.0 || info.lon != 0.0 {
                    (Some(info.lat), Some(info.lon))
                } else if !info.country_code.is_empty() {
                    self.globe_renderer
                        .centroids
                        .get(&info.country_code)
                        .map(|c| (Some(c.lat), Some(c.lng)))
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                let display = if !info.city.is_empty() && !info.country.is_empty() {
                    format!("{}, {}", info.city, info.country)
                } else if !info.country.is_empty() {
                    info.country.clone()
                } else if !info.country_code.is_empty() {
                    info.country_code.clone()
                } else {
                    String::from("Your location")
                };
                let sid = self
                    .snapshot
                    .active_connection
                    .as_ref()
                    .map(|a| a.server_id.clone())
                    .unwrap_or_else(|| String::from("local_ip"));
                crate::globe::renderer::ActiveBeacon {
                    server_id: Some(sid),
                    lat,
                    lon,
                    country_code: if info.country_code.is_empty() {
                        None
                    } else {
                        Some(info.country_code.clone())
                    },
                    display_name: Some(display),
                }
            } else if let Some(a) = self.snapshot.active_connection.as_ref() {
                let (lat, lon) = a
                    .tor_exit_info
                    .as_ref()
                    .map(|t| (t.lat, t.lon))
                    .unwrap_or((0.0, 0.0));
                let (lat, lon) = if lat != 0.0 || lon != 0.0 {
                    (Some(lat), Some(lon))
                } else if let Some(cc) = a.country_code.as_deref() {
                    self.globe_renderer
                        .centroids
                        .get(cc)
                        .map(|c| (Some(c.lat), Some(c.lng)))
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                crate::globe::renderer::ActiveBeacon {
                    server_id: Some(a.server_id.clone()),
                    lat,
                    lon,
                    country_code: a.country_code.clone(),
                    display_name: Some(a.server_name.clone()),
                }
            } else {
                crate::globe::renderer::ActiveBeacon::default()
            };
            let clicked = self.globe_renderer.paint(ui, rect, &self.snapshot.servers, &beacon);
            if let Some(server_id) = clicked {
                if let Some(server) = self.snapshot.servers.iter().find(|s| s.server_id == server_id) {
                    if server.has_password {
                        self.password_dialog = Some(PasswordDialog {
                            server_id: server.server_id.clone(),
                            server_name: server.name.clone(),
                            endpoint: server.endpoint.clone(),
                            value: String::new(),
                        });
                    } else {
                        let _ = self.command_tx.send(ClientCommand::Connect {
                            server_id: server.server_id.clone(),
                            endpoint: server.endpoint.clone(),
                            server_name: server.name.clone(),
                            password: None,
                            protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
                        });
                    }
                }
            }

            // Toolbar under the globe (no discovery notice / Available Nodes list).
            ui.add_space(10.0);
            render_notice(ui, self.snapshot.notice.as_deref());

            ui.horizontal_wrapped(|ui| {
                ui.add_sized(
                    [200.0, 32.0],
                    egui::TextEdit::singleline(&mut self.manual_host_input)
                        .hint_text("Server IP or host")
                        .text_color(Color32::WHITE),
                );
                if ui
                    .add_sized(
                        [80.0, 32.0],
                        egui::Button::new(RichText::new("Add").color(Color32::BLACK))
                            .fill(Color32::from_rgb(0, 255, 127)),
                    )
                    .clicked()
                {
                    let host = self.manual_host_input.trim().to_owned();
                    if !host.is_empty() {
                        let _ = self.command_tx.send(ClientCommand::AddHost(host));
                        self.manual_host_input.clear();
                    }
                }
                if ui
                    .add_sized(
                        [70.0, 32.0],
                        egui::Button::new(RichText::new("Refresh").color(Color32::WHITE))
                            .fill(Color32::from_rgb(26, 26, 26)),
                    )
                    .clicked()
                {
                    let _ = self.command_tx.send(ClientCommand::RefreshNow);
                }
                if ui
                    .add_sized(
                        [70.0, 32.0],
                        egui::Button::new(RichText::new("Tunnel").color(Color32::BLACK))
                            .fill(Color32::from_rgb(210, 210, 210)),
                    )
                    .clicked()
                {
                    let _ = self.command_tx.send(ClientCommand::ApplyTunnel);
                }
                if ui
                    .add_sized(
                        [80.0, 32.0],
                        egui::Button::new(RichText::new("Disconnect").color(Color32::WHITE))
                            .fill(Color32::from_rgb(42, 45, 53)),
                    )
                    .clicked()
                {
                    let _ = self.command_tx.send(ClientCommand::Disconnect);
                }
                if ui
                    .add_sized(
                        [90.0, 32.0],
                        egui::Button::new(RichText::new("Remove Tunnel").color(Color32::WHITE))
                            .fill(Color32::from_rgb(26, 26, 26)),
                    )
                    .clicked()
                {
                    let _ = self.command_tx.send(ClientCommand::RemoveTunnel);
                }
            });
        });

        // Mid-edge collapse notch: small curved tab straddling the sidebar's
        // left edge at vertical center, protruding ~13px into the globe area.
        // Bigger chevron (‹ collapse / › expand), sleek rounded tab, click
        // toggles with the width animation above. Always on top.
        {
            let screen = ctx.screen_rect();
            let mid_y = screen.center().y;
            let edge_x = screen.right() - panel_width;
            let notch_w = 26.0;
            let notch_h = 52.0;
            let pos = egui::pos2(edge_x - 13.0, mid_y - notch_h / 2.0);
            // Keep the toggle state change out of the Area borrow.
            let mut notch_clicked = false;
            egui::Area::new(egui::Id::new("sidebar_notch"))
                .order(egui::Order::Foreground)
                .fixed_pos(pos)
                .interactable(true)
                .show(ctx, |ui| {
                    ui.set_min_size(Vec2::new(notch_w, notch_h));
                    ui.set_max_size(Vec2::new(notch_w, notch_h));
                    let rect = egui::Rect::from_min_size(pos, Vec2::new(notch_w, notch_h));
                    let p = ui.painter();
                    // Curved tab body: dark pill slightly lighter than the
                    // panel, thin structural outline, green tint on hover.
                    let hovered = ui.rect_contains_pointer(rect);
                    let fill = if hovered {
                        Color32::from_rgb(26, 26, 26)
                    } else {
                        Color32::from_rgb(16, 16, 16)
                    };
                    p.rect_filled(rect, 9.0, fill);
                    p.rect_stroke(
                        rect,
                        9.0,
                        Stroke::new(
                            1.2,
                            if hovered {
                                Color32::from_rgb(0, 255, 127)
                            } else {
                                Color32::from_rgb(64, 64, 64)
                            },
                        ),
                    );
                    // Big chevron glyph centered in the tab.
                    let glyph = if self.right_collapsed { "›" } else { "‹" };
                    p.text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        glyph,
                        FontId::new(24.0, FontFamily::Proportional),
                        if self.right_collapsed {
                            Color32::from_rgb(0, 255, 127)
                        } else {
                            Color32::from_rgb(220, 220, 220)
                        },
                    );
                    let resp = ui.interact(rect, egui::Id::new("sidebar_notch_hit"), Sense::click());
                    if resp.hovered() {
                        ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if resp.clicked() {
                        notch_clicked = true;
                    }
                    if hovered {
                        resp.on_hover_text(if self.right_collapsed {
                            "Expand sidebar"
                        } else {
                            "Collapse sidebar"
                        });
                    }
                });
            if notch_clicked {
                self.right_collapsed = !self.right_collapsed;
            }
        }

        if open_server_settings {
            self.open_server_settings();
        }

        if let Some(dialog) = &mut self.password_dialog {
            let mut submitted = false;
            let mut should_close = false;
            egui::Window::new("Protected Node")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .frame(
                    egui::Frame::window(&ctx.style())
                        .fill(Color32::from_rgb(13, 13, 13))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(31, 31, 31))),
                )
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new(format!("Authenticate to {}", dialog.server_name))
                            .font(FontId::new(18.0, FontFamily::Proportional))
                            .color(Color32::WHITE),
                    );
                    ui.add_space(8.0);
                    ui.add_sized(
                        [300.0, 36.0],
                        egui::TextEdit::singleline(&mut dialog.value)
                            .password(true)
                            .hint_text("Server password")
                            .text_color(Color32::WHITE),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_sized(
                                [120.0, 34.0],
                                egui::Button::new(RichText::new("Connect").color(Color32::BLACK))
                                    .fill(Color32::from_rgb(0, 255, 127)),
                            )
                            .clicked()
                        {
                            submitted = true;
                        }
                        if ui
                            .add_sized(
                                [120.0, 34.0],
                                egui::Button::new(RichText::new("Cancel").color(Color32::WHITE))
                                    .fill(Color32::from_rgb(42, 45, 53)),
                            )
                            .clicked()
                        {
                            should_close = true;
                        }
                    });
                });

            if submitted {
                let _ = self.command_tx.send(ClientCommand::Connect {
                    server_id: dialog.server_id.clone(),
                    endpoint: dialog.endpoint.clone(),
                    server_name: dialog.server_name.clone(),
                    password: Some(dialog.value.clone()),
                    protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
                });
                should_close = true;
            }

            if should_close {
                self.password_dialog = None;
            }
        }

        if let Some(dialog) = &mut self.ovpn_auth_dialog {
            let mut submitted = false;
            let mut should_close = false;
            egui::Window::new("OpenVPN Credentials")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .frame(
                    egui::Frame::window(&ctx.style())
                        .fill(Color32::from_rgb(13, 13, 13))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(0, 180, 120))),
                )
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Login required for '{}'",
                            dialog.profile_name
                        ))
                        .font(FontId::new(16.0, FontFamily::Proportional))
                        .color(Color32::WHITE),
                    );
                    ui.label(
                        RichText::new(
                            "This .ovpn uses auth-user-pass. Enter VPN username and password.",
                        )
                        .font(FontId::new(11.0, FontFamily::Proportional))
                        .color(Color32::from_rgb(170, 170, 170)),
                    );
                    ui.add_space(10.0);
                    ui.add_sized(
                        [320.0, 32.0],
                        egui::TextEdit::singleline(&mut dialog.username)
                            .hint_text("Username")
                            .text_color(Color32::WHITE),
                    );
                    ui.add_space(6.0);
                    ui.add_sized(
                        [320.0, 32.0],
                        egui::TextEdit::singleline(&mut dialog.password)
                            .password(true)
                            .hint_text("Password")
                            .text_color(Color32::WHITE),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_sized(
                                [140.0, 34.0],
                                egui::Button::new(RichText::new("Connect").color(Color32::BLACK))
                                    .fill(Color32::from_rgb(0, 255, 127)),
                            )
                            .clicked()
                        {
                            submitted = true;
                        }
                        if ui
                            .add_sized(
                                [140.0, 34.0],
                                egui::Button::new(RichText::new("Cancel").color(Color32::WHITE))
                                    .fill(Color32::from_rgb(42, 45, 53)),
                            )
                            .clicked()
                        {
                            should_close = true;
                        }
                    });
                });

            if submitted {
                let id = dialog.profile_id;
                let user = dialog.username.clone();
                let pass = dialog.password.clone();
                let _ = self.command_tx.send(ClientCommand::ConnectOvpnFile {
                    id,
                    username: Some(user),
                    password: Some(pass),
                });
                should_close = true;
            }
            if should_close {
                self.ovpn_auth_dialog = None;
            }
        }

        if let Some(dialog) = &mut self.server_settings_dialog {
            let net_info = HostNetInfo::query();
            let mut should_save = false;
            let mut should_close = false;
            egui::Window::new("Server Address Selection")
                .collapsible(false)
                .resizable(true)
                .default_size([520.0, 420.0])
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .frame(
                    egui::Frame::window(&ctx.style())
                        .fill(Color32::from_rgb(13, 13, 13))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(31, 31, 31))),
                )
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new("Public address selection")
                            .font(FontId::new(20.0, FontFamily::Proportional))
                            .color(Color32::WHITE),
                    );
                    ui.label(
                        RichText::new(
                            "Only globally routable addresses are allowed. Local/LAN IPv4 and private/link-local IPv6 addresses are excluded.",
                        )
                        .color(Color32::from_rgb(170, 170, 170)),
                    );
                    ui.add_space(12.0);

                    ui.columns(2, |columns| {
                        render_ip_selection_group(
                            &mut columns[0],
                            "IPv4",
                            &net_info.global_ipv4,
                            &mut dialog.selected_ipv4,
                            "This machine has no global/public IPv4.",
                        );
                        render_ip_selection_group(
                            &mut columns[1],
                            "IPv6",
                            &net_info.global_ipv6,
                            &mut dialog.selected_ipv6,
                            "This machine has no global/public IPv6.",
                        );
                    });

                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_sized(
                                [120.0, 34.0],
                                egui::Button::new(RichText::new("Save").color(Color32::BLACK))
                                    .fill(Color32::from_rgb(0, 255, 127)),
                            )
                            .clicked()
                        {
                            should_save = true;
                        }
                        if ui
                            .add_sized(
                                [120.0, 34.0],
                                egui::Button::new(RichText::new("Cancel").color(Color32::WHITE))
                                    .fill(Color32::from_rgb(42, 45, 53)),
                            )
                            .clicked()
                        {
                            should_close = true;
                        }
                    });
                });

            if should_save {
                let _ = self
                    .command_tx
                    .send(ClientCommand::SaveLocalServerSelection {
                        ipv4: dialog.selected_ipv4.iter().cloned().collect(),
                        ipv6: dialog.selected_ipv6.iter().cloned().collect(),
                    });
                should_close = true;
            }

            if should_close {
                self.server_settings_dialog = None;
            }
        }
    }
}

fn install_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(Color32::WHITE);
    visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(0, 0, 0);
    visuals.widgets.noninteractive.fg_stroke.color = Color32::from_rgb(210, 210, 210);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(16, 16, 16);
    visuals.widgets.inactive.fg_stroke.color = Color32::WHITE;
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(28, 28, 28);
    visuals.widgets.hovered.fg_stroke.color = Color32::WHITE;
    visuals.widgets.active.bg_fill = Color32::from_rgb(0, 204, 102);
    visuals.widgets.active.fg_stroke.color = Color32::BLACK;
    visuals.widgets.open.bg_fill = Color32::from_rgb(20, 20, 20);
    visuals.panel_fill = Color32::from_rgb(0, 0, 0);
    visuals.window_fill = Color32::from_rgb(12, 12, 12);
    visuals.extreme_bg_color = Color32::from_rgb(0, 0, 0);
    visuals.faint_bg_color = Color32::from_rgb(18, 18, 18);
    visuals.code_bg_color = Color32::from_rgb(16, 16, 16);
    visuals.selection.bg_fill = Color32::from_rgb(0, 255, 127).linear_multiply(0.35);
    visuals.selection.stroke = Stroke::new(1.0, Color32::from_rgb(0, 255, 127));
    visuals.hyperlink_color = Color32::from_rgb(0, 255, 127);
    visuals.warn_fg_color = Color32::from_rgb(200, 200, 200);
    visuals.error_fg_color = Color32::from_rgb(220, 220, 220);
    visuals.window_stroke = Stroke::new(1.0, Color32::from_rgb(40, 40, 40));
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(36, 36, 36));
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(48, 48, 48));
    ctx.set_visuals(visuals);

    // Slightly larger base text + solid contrast for website-like sharpness.
    // Flexible spacing + scrollbar sits at the edge with a gutter so it
    // never overlaps section text.
    ctx.style_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(12.0, 7.0);
        // Floating overlay scrollbars app-wide: invisible at rest (zero
        // allocated width, nothing to camouflage against), expand on hover
        // with a high-contrast handle. Solid always-visible bars used the
        // widget active visuals (green/black) which made the handle flash
        // black while dragging.
        style.spacing.scroll = egui::style::ScrollStyle {
            floating: true,
            bar_width: 10.0,
            handle_min_length: 24.0,
            bar_inner_margin: 2.0,
            bar_outer_margin: 0.0,
            floating_width: 3.0,
            floating_allocated_width: 0.0,
            foreground_color: true,
            dormant_background_opacity: 0.0,
            dormant_handle_opacity: 0.0,
            active_background_opacity: 0.35,
            active_handle_opacity: 0.85,
            interact_background_opacity: 0.5,
            interact_handle_opacity: 1.0,
        };
        style.visuals.override_text_color = Some(Color32::from_rgb(245, 245, 245));
        style.text_styles.insert(
            egui::TextStyle::Heading,
            FontId::new(22.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Body,
            FontId::new(15.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Button,
            FontId::new(14.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Small,
            FontId::new(12.5, FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Monospace,
            FontId::new(13.5, FontFamily::Monospace),
        );
    });
}

/// Load system fonts for sharp high-DPI text. Falls back silently to egui defaults.
fn install_crisp_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    // Linux: probe DejaVu/Liberation/Noto first (cheap hit), then Windows fallback.
    // Windows: prefer modern UI fonts before cross-platform fallbacks.
    #[cfg(target_os = "linux")]
    let prop_candidates = [
        // Debian/Ubuntu/Mint
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/opentype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
        // Arch (TTF)
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/LiberationSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        // Fedora (dejavu-sans-fonts, google-noto, cantarell)
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/google-noto-sans-fonts/NotoSans-Regular.ttf",
        "/usr/share/fonts/cantarell/Cantarell-Regular.otf",
        "/usr/share/fonts/cantarell/Cantarell-Regular.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\SegoeUI.ttf",
        r"C:\Windows\Fonts\calibri.ttf",
    ];
    #[cfg(not(target_os = "linux"))]
    let prop_candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\SegoeUI.ttf",
        r"C:\Windows\Fonts\calibri.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
        "/usr/share/fonts/opentype/noto/NotoSans-Regular.ttf",
    ];
    #[cfg(target_os = "linux")]
    let mono_candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
        // Arch
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/usr/share/fonts/TTF/LiberationMono-Regular.ttf",
        // Fedora
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSansMono.ttf",
        "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/adobe-source-code-pro/SourceCodePro-Regular.otf",
        "/usr/share/fonts/truetype/freefont/FreeMono.ttf",
        r"C:\Windows\Fonts\cascadiamono.ttf",
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
    ];
    #[cfg(not(target_os = "linux"))]
    let mono_candidates = [
        r"C:\Windows\Fonts\cascadiamono.ttf",
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/truetype/freefont/FreeMono.ttf",
    ];

    for path in prop_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("ui_prop".to_owned(), egui::FontData::from_owned(bytes));
            if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
                prop.insert(0, "ui_prop".to_owned());
            }
            break;
        }
    }
    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("ui_mono".to_owned(), egui::FontData::from_owned(bytes));
            if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
                mono.insert(0, "ui_mono".to_owned());
            }
            break;
        }
    }

    ctx.set_fonts(fonts);

    // Tighter feathering = crisper edges on high-DPI (less soft glow on glyphs).
    ctx.tessellation_options_mut(|opts| {
        opts.feathering = true;
        opts.feathering_size_in_pixels = 0.6;
    });
}

/// Finite-width connection progress bar (Tor purple or OpenVPN neon green).
fn paint_connect_progress_bar(ui: &mut egui::Ui, progress: f32, width: f32, fill: Color32) {
    let height = 10.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    // Track: dark neutral; stroke tinted toward fill.
    let track = Color32::from_rgb(18, 22, 20);
    let stroke_col = Color32::from_rgba_unmultiplied(fill.r(), fill.g(), fill.b(), 90);
    painter.rect_filled(rect, 5.0, track);
    painter.rect_stroke(rect, 5.0, Stroke::new(1.0, stroke_col));
    let p = progress.clamp(0.0, 1.0);
    let fill_w = (rect.width() * p).max(if p > 0.01 { 6.0 } else { 0.0 });
    if fill_w > 0.0 {
        let fill_rect = egui::Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));
        painter.rect_filled(fill_rect, 5.0, fill);
        let edge_x = fill_rect.right().min(rect.right());
        painter.circle_filled(
            Pos2::new(edge_x - 2.0, fill_rect.center().y),
            3.0,
            Color32::from_rgba_unmultiplied(255, 255, 255, 70),
        );
    }
}

fn render_notice(ui: &mut egui::Ui, notice: Option<&str>) {
    let Some(notice) = notice else {
        return;
    };
    // Hide discovery chatter and empty-status noise from the main view.
    let lower = notice.to_ascii_lowercase();
    if lower.starts_with("discovered ")
        || lower.contains("online node")
        || lower.contains("saved node")
        || lower.contains("currently offline")
    {
        return;
    }
    egui::Frame::none()
        .fill(Color32::from_rgb(18, 18, 18))
        .stroke(Stroke::new(1.0, Color32::from_rgb(40, 40, 40)))
        .rounding(8.0)
        .inner_margin(Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_max_width(ui.available_width());
            ui.add(
                egui::Label::new(RichText::new(notice).color(Color32::from_rgb(210, 210, 210)))
                    .wrap(),
            );
        });
    ui.add_space(10.0);
}

#[allow(dead_code)] // kept for optional header status chrome
fn render_connection_pill(ui: &mut egui::Ui, active: &Option<ActiveConnection>) {
    let (label, color, subtitle) = if let Some(active) = active {
        match active.phase {
            ConnectionPhase::Connecting => (
                "CONNECTING",
                Color32::from_rgb(168, 85, 247),
                String::from("Negotiating"),
            ),
            ConnectionPhase::Connected => (
                "CONNECTED",
                Color32::from_rgb(0, 255, 127),
                active
                    .connected_at_unix
                    .map(|started| format_elapsed(unix_now().saturating_sub(started)))
                    .unwrap_or_else(|| String::from("00:00:00")),
            ),
            ConnectionPhase::Reconnecting => (
                "RECONNECTING",
                Color32::from_rgb(200, 200, 200),
                format!("attempt {}", active.attempt_count.max(1)),
            ),
            ConnectionPhase::Cooldown => (
                "COOLDOWN",
                Color32::from_rgb(160, 160, 160),
                active
                    .cooldown_until_unix
                    .map(|until| format_remaining(until.saturating_sub(unix_now())))
                    .unwrap_or_else(|| String::from("Blocked")),
            ),
            ConnectionPhase::Error => (
                "ERROR",
                Color32::from_rgb(200, 200, 200),
                String::from("Connection issue"),
            ),
            ConnectionPhase::Disconnected => (
                "IDLE",
                Color32::from_rgb(68, 68, 68),
                String::from("Not connected"),
            ),
        }
    } else {
        (
            "IDLE",
            Color32::from_rgb(68, 68, 68),
            String::from("Not connected"),
        )
    };

    // Shrink to fit narrow panes instead of overflowing them.
    let pill_w = ui.available_width().min(150.0).max(80.0);
    let (rect, _response) = ui.allocate_exact_size(Vec2::new(pill_w, 36.0), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 12.0, Color32::from_rgb(13, 13, 13));
    painter.circle_filled(rect.left_center() + Vec2::new(14.0, 0.0), 4.0, color);
    painter.text(
        rect.left_center() + Vec2::new(26.0, -7.0),
        egui::Align2::LEFT_TOP,
        label,
        FontId::new(12.0, FontFamily::Proportional),
        Color32::WHITE,
    );
    painter.text(
        rect.left_center() + Vec2::new(26.0, 5.0),
        egui::Align2::LEFT_TOP,
        subtitle,
        FontId::new(10.0, FontFamily::Monospace),
        Color32::from_rgb(170, 170, 170),
    );
}

#[allow(dead_code)]
fn country_code_to_emoji(code: &str) -> String {
    code.to_uppercase()
        .chars()
        .map(|c| std::char::from_u32(c as u32 + 127397).unwrap_or(c))
        .collect()
}

/// Resolve a country flag PNG/SVG path. Prefer PNGs from the w2560 set.
///
/// Directory probing (~12 dirs × 2 extensions of stat/open per flag) used to
/// run on EVERY frame for every visible flag. Flag locations never change at
/// runtime, so results are cached process-wide after the first lookup.
fn resolve_flag_path(country_code: &str) -> Option<PathBuf> {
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

/// In-memory cache of Lanczos-resized flag PNGs keyed by country + pixel size.
fn flag_png_cache() -> &'static Mutex<HashMap<String, Arc<[u8]>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<[u8]>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// High-quality downscale of a source flag (often 2560px wide) to the exact
/// physical pixel box the UI will paint. GPU bilinear from 2560→~64px looks
/// soft; Lanczos3 at 1:1 physical pixels stays razor-sharp.
fn prepare_crisp_flag_png(path: &Path, target_w: u32, target_h: u32) -> Option<Arc<[u8]>> {
    use image::imageops::FilterType;
    use image::{DynamicImage, ImageFormat, RgbaImage};

    let img = image::open(path).ok()?;
    // Fit inside the box, preserve aspect (flags are not always 3:2).
    let fitted = img.resize(target_w.max(1), target_h.max(1), FilterType::Lanczos3);
    let rgba = fitted.to_rgba8();
    let (rw, rh) = (rgba.width(), rgba.height());

    // Center on a transparent canvas so the widget size stays exact.
    let mut canvas = RgbaImage::new(target_w.max(1), target_h.max(1));
    let ox = target_w.saturating_sub(rw) / 2;
    let oy = target_h.saturating_sub(rh) / 2;
    image::imageops::overlay(&mut canvas, &rgba, ox as i64, oy as i64);

    let mut buf = Vec::new();
    DynamicImage::ImageRgba8(canvas)
        .write_to(&mut Cursor::new(&mut buf), ImageFormat::Png)
        .ok()?;
    if buf.is_empty() {
        return None;
    }
    Some(Arc::from(buf.into_boxed_slice()))
}

/// Load a flag as an egui Image from **pre-resized PNG bytes** (not file:// URI).
///
/// Source assets are huge (w2560). We Lanczos3-resize to the physical pixel
/// size of the widget (`logical * pixels_per_point`) so the GPU does almost
/// no minification and the flag stays super crisp. `bytes://` URIs are
/// cacheable; `file://` breaks on Windows paths with spaces.
pub fn flag_image(
    country_code: &str,
    size: Vec2,
    pixels_per_point: f32,
) -> Option<egui::Image<'static>> {
    let path = resolve_flag_path(country_code)?;
    let ppp = pixels_per_point.max(1.0);
    // 3×–4× supersample of logical size so GPU sampling stays sharp on every
    // DPI (w2560 sources are large enough to feed this without upscaling).
    // Bucketed to 4 steps: every flag then yields at most 4 distinct texture
    // URIs — unbucketed, each DPI move minted a fresh WxH texture per flag
    // and leaked the old one in the image cache forever.
    let scale = match (ppp * 3.5).clamp(2.0, 6.0) {
        s if s <= 2.5 => 2.0,
        s if s <= 3.5 => 3.0,
        s if s <= 5.0 => 4.5,
        _ => 6.0,
    };
    let tw = (size.x * scale).ceil().clamp(48.0, 1280.0) as u32;
    let th = (size.y * scale).ceil().clamp(32.0, 1280.0) as u32;

    let cc = country_code.to_lowercase();
    let cache_key = format!("{cc}:{tw}x{th}");
    let uri = format!("bytes://zeronode/flag/crisp/{cc}/{tw}x{th}.png");

    let bytes: Arc<[u8]> = {
        if let Ok(cache) = flag_png_cache().lock() {
            if let Some(hit) = cache.get(&cache_key) {
                hit.clone()
            } else {
                drop(cache);
                let prepared = prepare_crisp_flag_png(&path, tw, th)?;
                if let Ok(mut cache) = flag_png_cache().lock() {
                    // Country set is finite, but cap defensively so exotic
                    // size/DPI combos can't grow this without bound.
                    if cache.len() >= 64 {
                        cache.clear();
                    }
                    cache.insert(cache_key, prepared.clone());
                }
                prepared
            }
        } else {
            prepare_crisp_flag_png(&path, tw, th)?
        }
    };

    // Supersampled texture + linear filter ≈ sharp website-quality flags.
    // Mipmaps keep fine stripes clean when the widget is slightly smaller
    // than the texture.
    let tex_opts = egui::TextureOptions {
        magnification: egui::TextureFilter::Linear,
        minification: egui::TextureFilter::Linear,
        wrap_mode: egui::TextureWrapMode::ClampToEdge,
        mipmap_mode: Some(egui::TextureFilter::Linear),
    };

    Some(
        egui::Image::from_bytes(uri, bytes)
            .texture_options(tex_opts)
            .fit_to_exact_size(size)
            .maintain_aspect_ratio(true)
            .sense(Sense::hover()),
    )
}

/// Back-compat helper used by call sites that still want a URI string.
/// Prefer `flag_image` for rendering.
pub fn get_flag_uri(country_code: &str) -> Option<String> {
    let path = resolve_flag_path(country_code)?;
    // Percent-encode spaces so file:// still works as a fallback path.
    let mut s = path
        .canonicalize()
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/") {
        s = rest.to_string();
    }
    if let Some(rest) = s.strip_prefix("/?/") {
        s = rest.to_string();
    }
    s = s.replace(' ', "%20");
    if s.len() >= 2 && s.as_bytes().get(1) == Some(&b':') {
        Some(format!("file:///{s}"))
    } else if s.starts_with('/') {
        Some(format!("file://{s}"))
    } else {
        Some(format!("file:///{s}"))
    }
}

/// Render a flag image into the UI, or a small ISO code badge as fallback.
pub fn show_flag(ui: &mut egui::Ui, country_code: &str, size: Vec2) {
    if country_code.is_empty() {
        return;
    }
    let ppp = ui.ctx().pixels_per_point();
    // Prefer a slightly larger on-screen flag so the supersampled texture
    // has more physical pixels to work with (still constrained by `size`).
    if let Some(img) = flag_image(country_code, size, ppp) {
        egui::Frame::none()
            .stroke(Stroke::new(
                1.0,
                Color32::from_rgb(0, 255, 127).linear_multiply(0.45),
            ))
            .rounding(1.0)
            .inner_margin(0.5)
            .fill(Color32::from_rgb(6, 6, 6))
            .show(ui, |ui| {
                ui.set_min_size(size);
                ui.add(img.rounding(0.0));
            });
    } else {
        // Visible fallback so missing assets never look like "nothing".
        ui.label(
            RichText::new(country_code.to_uppercase())
                .font(FontId::new(11.0, FontFamily::Monospace))
                .color(Color32::from_rgb(0, 255, 127))
                .strong(),
        );
    }
}

/// Kill a process image without spawning `taskkill.exe` (no console flash).
#[cfg(target_os = "windows")]
fn silent_windows_kill_image(image: &str) {
    let n = platform::kill_process_image(image);
    tracing::info!("terminated {n} process(es) matching {image}");
}

/// Best-effort cleanup of leftover WinINet SOCKS hints (Win32 registry only).
#[cfg(target_os = "windows")]
fn clear_stale_wininet_socks_hint() {
    platform::clear_stale_wininet_socks_hint();
}

#[allow(dead_code)] // kept for optional header status chrome
fn render_hosting_pill(ui: &mut egui::Ui, active: bool, port: u16) {
    let label = if active { "HOST ON" } else { "HOST OFF" };
    let color = if active {
        Color32::from_rgb(0, 255, 127)
    } else {
        Color32::from_rgb(68, 68, 68)
    };
    let subtitle = if active {
        format!("UDP {}", if port == 0 { 51820 } else { port })
    } else {
        String::from("Not running")
    };

    // Shrink to fit narrow panes instead of overflowing them.
    let pill_w = ui.available_width().min(130.0).max(80.0);
    let (rect, _response) = ui.allocate_exact_size(Vec2::new(pill_w, 36.0), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 12.0, Color32::from_rgb(13, 13, 13));
    painter.circle_filled(rect.left_center() + Vec2::new(14.0, 0.0), 4.0, color);
    painter.text(
        rect.left_center() + Vec2::new(26.0, -7.0),
        egui::Align2::LEFT_TOP,
        label,
        FontId::new(12.0, FontFamily::Proportional),
        Color32::WHITE,
    );
    painter.text(
        rect.left_center() + Vec2::new(26.0, 5.0),
        egui::Align2::LEFT_TOP,
        subtitle,
        FontId::new(10.0, FontFamily::Monospace),
        Color32::from_rgb(170, 170, 170),
    );
}

#[allow(dead_code)] // Available Nodes list intentionally removed from main view
fn render_server_card(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    server: &ServerSummary,
    active: Option<&ActiveConnection>,
    password_dialog: &mut Option<PasswordDialog>,
    command_tx: &Sender<ClientCommand>,
) {
    let now = unix_now();
    let is_active = active
        .map(|connection| connection.server_id == server.server_id)
        .unwrap_or(false);
    let cooldown_active = server.cooldown_until_unix.filter(|until| *until > now);
    
    // Theme: neon green / black / greys only (no blue/orange accents).
    let fill = if is_active {
        Color32::from_rgba_unmultiplied(12, 36, 24, 230)
    } else if server.online {
        Color32::from_rgba_unmultiplied(16, 16, 16, 230)
    } else {
        Color32::from_rgba_unmultiplied(10, 10, 10, 200)
    };

    let stroke = if is_active {
        Stroke::new(1.5, Color32::from_rgb(0, 255, 127).linear_multiply(0.7))
    } else if cooldown_active.is_some() {
        Stroke::new(1.0, Color32::from_rgb(140, 140, 140))
    } else if server.online {
        Stroke::new(1.0, Color32::from_rgb(48, 48, 48))
    } else {
        Stroke::new(1.0, Color32::from_rgb(28, 28, 28))
    };

    let time = ctx.input(|input| input.time) as f32;
    let pulse = (time * 2.5).sin().abs();
    let status_color = if server.online {
        Color32::from_rgb(0, (200.0 + pulse * 55.0) as u8, 127)
    } else {
        Color32::from_rgb(68, 68, 68)
    };

    // The old "Connected / cooldown / Connect" label was replaced by the
    // per-protocol `wg_label` / `ovpn_label` buttons below. Keep this
    // expression under `_` so the logic stays readable but doesn't warn on
    // unused bindings — it's still useful as documentation of intent.
    let _button_label = if is_active {
        String::from("Connected")
    } else if let Some(until) = cooldown_active {
        format_remaining(until.saturating_sub(now))
    } else {
        String::from("Connect")
    };

    let button_fill = if cooldown_active.is_some() {
        Color32::from_rgb(90, 90, 90)
    } else if server.online {
        Color32::from_rgb(0, 200, 100)
    } else {
        Color32::from_rgb(48, 48, 48)
    };
    
    let endpoint = if server.has_password {
        server.masked_endpoint.clone()
    } else {
        server.endpoint.clone()
    };
    
    let message = server.last_message.clone();

    let flag = country_code_to_emoji(&server.country_code);

    egui::Frame::none()
        .fill(fill)
        .stroke(stroke)
        .rounding(8.0)
        .inner_margin(Margin::symmetric(14.0, 12.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                if get_flag_uri(&server.country_code).is_some()
                    || resolve_flag_path(&server.country_code).is_some()
                {
                    show_flag(ui, &server.country_code, Vec2::new(40.0, 28.0));
                } else {
                    ui.label(RichText::new(flag).font(FontId::new(22.0, FontFamily::Proportional)));
                }
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(&server.name)
                                .font(FontId::new(17.0, FontFamily::Proportional))
                                .strong()
                                .color(Color32::WHITE),
                        );
                        let (dot_rect, _) = ui.allocate_exact_size(Vec2::new(10.0, 10.0), Sense::hover());
                        ui.painter().circle_filled(dot_rect.center(), 4.0, status_color);
                        if server.has_password {
                            ui.label(RichText::new("LOCK").color(Color32::from_rgb(180, 180, 180)).font(FontId::new(11.0, FontFamily::Proportional)));
                        }
                    });
                    ui.label(
                        RichText::new(&server.country_name)
                            .font(FontId::new(13.0, FontFamily::Proportional))
                            .color(Color32::from_rgb(190, 190, 190)),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    // OpenVPN Button
                    if server.openvpn_endpoint.is_some() {
                        let ovpn_label = "OVPN";
                        let ovpn_active = is_active && active.map(|a| a.protocol == vpn_suite_core::model::VpnProtocol::OpenVPN).unwrap_or(false);
                        let ovpn_fill = if ovpn_active { Color32::from_rgb(0, 200, 100) } else { button_fill };
                        let ovpn_text = if ovpn_active { Color32::BLACK } else { Color32::WHITE };
                        let ovpn_button = egui::Button::new(RichText::new(ovpn_label).color(ovpn_text).strong())
                            .fill(ovpn_fill)
                            .rounding(6.0)
                            .min_size(Vec2::new(60.0, 32.0));
                        let response = ui.add(ovpn_button);
                        let is_enabled = server.online && !is_active && cooldown_active.is_none();
                        if response.clicked() && is_enabled {
                            if server.has_password {
                                *password_dialog = Some(PasswordDialog {
                                    server_id: server.server_id.clone(),
                                    server_name: server.name.clone(),
                                    endpoint: server.endpoint.clone(),
                                    value: String::new(),
                                });
                            } else {
                                let _ = command_tx.send(ClientCommand::Connect {
                                    server_id: server.server_id.clone(),
                                    endpoint: server.endpoint.clone(),
                                    server_name: server.name.clone(),
                                    password: None,
                                    protocol: vpn_suite_core::model::VpnProtocol::OpenVPN,
                                });
                            }
                        }
                    }

                    // WireGuard Button (Default)
                    let wg_label = "WG";

                    let wg_active = is_active && active.map(|a| a.protocol == vpn_suite_core::model::VpnProtocol::WireGuard).unwrap_or(false);
                    let wg_fill = if wg_active {
                        Color32::from_rgb(0, 200, 100)
                    } else if cooldown_active.is_some() {
                        Color32::from_rgb(90, 90, 90)
                    } else {
                        button_fill
                    };
                    let wg_text = if wg_active || (server.online && cooldown_active.is_none()) {
                        if wg_active || button_fill == Color32::from_rgb(0, 200, 100) {
                            Color32::BLACK
                        } else {
                            Color32::WHITE
                        }
                    } else {
                        Color32::from_rgb(180, 180, 180)
                    };
                    let button = egui::Button::new(RichText::new(wg_label).color(wg_text).strong())
                        .fill(wg_fill)
                        .rounding(6.0)
                        .min_size(Vec2::new(60.0, 32.0));
                    let response = ui.add(button);
                    let is_enabled = server.online && !is_active && cooldown_active.is_none();
                    if response.clicked() && is_enabled {
                        if server.has_password {
                            *password_dialog = Some(PasswordDialog {
                                server_id: server.server_id.clone(),
                                server_name: server.name.clone(),
                                endpoint: server.endpoint.clone(),
                                value: String::new(),
                            });
                        } else {
                            let _ = command_tx.send(ClientCommand::Connect {
                                server_id: server.server_id.clone(),
                                endpoint: server.endpoint.clone(),
                                server_name: server.name.clone(),
                                password: None,
                                protocol: vpn_suite_core::model::VpnProtocol::WireGuard,
                            });
                        }
                    }
                });
            });

            ui.add_space(8.0);
            
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{}", endpoint))
                        .font(FontId::new(11.0, FontFamily::Monospace))
                        .color(if server.online {
                            Color32::from_rgb(200, 220, 255)
                        } else {
                            Color32::from_rgb(120, 120, 120)
                        }),
                );
            });
            ui.label(
                RichText::new(format!(
                    "Port: UDP {}  |  {}",
                    server.listen_port,
                    if server.has_password {
                        "Protected"
                    } else {
                        "Open"
                    }
                ))
                .font(FontId::new(11.0, FontFamily::Monospace))
                .color(Color32::from_rgb(170, 170, 170)),
            );

            if let Some(message) = message {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(message)
                        .font(FontId::new(11.0, FontFamily::Monospace))
                        .color(if cooldown_active.is_some() {
                            Color32::from_rgb(180, 180, 180)
                        } else if server.online {
                            Color32::from_rgb(170, 170, 170)
                        } else {
                            Color32::from_rgb(100, 100, 100)
                        }),
                );
            }
        });
}


fn section_title(ui: &mut egui::Ui, title: &str, accent: Option<Color32>) {
    ui.horizontal(|ui| {
        if let Some(c) = accent {
            let (rect, _) = ui.allocate_exact_size(Vec2::new(4.0, 16.0), Sense::hover());
            ui.painter().rect_filled(rect, 2.0, c);
            ui.add_space(6.0);
        }
        ui.label(
            RichText::new(title)
                .font(FontId::new(17.0, FontFamily::Proportional))
                .strong()
                .color(Color32::WHITE),
        );
    });
}

/// Collapsible section header: a painted vector chevron (› collapsed, ∨ open)
/// plus the title. The glyph's vertical center is locked to the TITLE's
/// vertical center (not the row box), so chevron and text sit on one optical
/// line at every DPI — and the arms open at a full ~55° for a crisp,
/// professional read. Clicking either the chevron or the title toggles.
fn section_header(
    ui: &mut egui::Ui,
    open: &mut bool,
    title: &str,
    color: Color32,
    font_size: f32,
    right: impl FnOnce(&mut egui::Ui),
) {
    ui.horizontal(|ui| {
        let (crect, cresp) = ui.allocate_exact_size(Vec2::new(20.0, 20.0), Sense::click());
        let title_resp = ui.add(
            egui::Button::new(
                RichText::new(title)
                    .font(FontId::new(font_size, FontFamily::Proportional))
                    .strong()
                    .color(color),
            )
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE),
        );
        if cresp.clicked() || title_resp.clicked() {
            *open = !*open;
        }
        if cresp.hovered() || title_resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if ui.is_rect_visible(crect) {
            // Optical alignment: glyph shares the title text's center line.
            // Matches combo chevron proportions: symmetric, 2.0px stroke.
            let cx = crect.center().x;
            let cy = title_resp.rect.center().y;
            let hw = 6.5;
            let hh = 4.0;
            let (a, b, d) = if *open {
                // ∨ (down): apex below center.
                (
                    egui::pos2(cx - hw, cy - hh),
                    egui::pos2(cx, cy + hh),
                    egui::pos2(cx + hw, cy - hh),
                )
            } else {
                // › (right): apex right of center.
                (
                    egui::pos2(cx - hh, cy - hw),
                    egui::pos2(cx + hh, cy),
                    egui::pos2(cx - hh, cy + hw),
                )
            };
            let stroke = Stroke::new(2.0, color);
            let p = ui.painter();
            p.line_segment([a, b], stroke);
            p.line_segment([b, d], stroke);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), right);
    });
}

fn pane_card(ui: &mut egui::Ui, stroke: Color32, add_contents: impl FnOnce(&mut egui::Ui)) {
    // Important: do NOT set inner content width to the *outer* available width.
    // Frame margins would then push the card past the panel/window edge.
    egui::Frame::none()
        .fill(Color32::from_rgb(12, 12, 12))
        .stroke(Stroke::new(1.0, stroke))
        .rounding(8.0)
        .inner_margin(Margin::symmetric(10.0, 10.0))
        .show(ui, |ui| {
            let inner = ui.available_width();
            ui.set_max_width(inner);
            add_contents(ui);
        });
}

fn kv_row(ui: &mut egui::Ui, label: &str, value: &str, value_color: Color32) {
    // Vertical stack avoids horizontal overflow for long values on narrow panes.
    ui.vertical(|ui| {
        ui.label(
            RichText::new(label)
                .font(FontId::new(11.0, FontFamily::Proportional))
                .color(Color32::from_rgb(140, 140, 140)),
        );
        ui.add(
            egui::Label::new(
                RichText::new(value)
                    .font(FontId::new(13.0, FontFamily::Proportional))
                    .color(value_color),
            )
            .wrap(),
        );
    });
    ui.add_space(4.0);
}

/// Compact session strip at the top of the side pane — no empty "not connected" cards.
fn render_session_section(ui: &mut egui::Ui, snapshot: &ClientSnapshot, _panel_w: f32) {
    section_title(ui, "Session", Some(Color32::from_rgb(0, 255, 127)));
    ui.add_space(6.0);

    let online = snapshot.servers.iter().filter(|s| s.online).count();
    let refresh = format_elapsed(unix_now().saturating_sub(snapshot.last_refresh_unix));

    pane_card(ui, Color32::from_rgb(40, 40, 40), |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{online} online"))
                    .font(FontId::new(14.0, FontFamily::Proportional))
                    .color(if online > 0 {
                        Color32::from_rgb(0, 255, 127)
                    } else {
                        Color32::from_rgb(160, 160, 160)
                    })
                    .strong(),
            );
            ui.label(
                RichText::new(format!("·  refreshed {refresh}"))
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(Color32::from_rgb(140, 140, 140)),
            );
        });

        if let Some(active) = &snapshot.active_connection {
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);
            ui.label(
                RichText::new(&active.server_name)
                    .font(FontId::new(14.0, FontFamily::Proportional))
                    .strong()
                    .color(Color32::WHITE),
            );
            if let Some(ip) = active.reserved_client_ip.as_deref() {
                kv_row(ui, "Client IP", ip, Color32::from_rgb(0, 255, 127));
            }
            if let Some(ip) = active.server_internal_ip.as_deref() {
                kv_row(ui, "Server IP", ip, Color32::from_rgb(210, 210, 210));
            }
            if let Some(sid) = active.session_id.as_deref().filter(|s| !s.is_empty()) {
                let short = if sid.len() > 28 {
                    format!("{}…", &sid[..28])
                } else {
                    sid.to_string()
                };
                kv_row(ui, "Session", &short, Color32::from_rgb(180, 180, 180));
            }
        } else {
            ui.add_space(4.0);
            ui.label(
                RichText::new("No active tunnel")
                    .font(FontId::new(13.0, FontFamily::Proportional))
                    .color(Color32::from_rgb(130, 130, 130)),
            );
        }
    });
}

/// Direct public-IP card — compact, high contrast, no filler copy.
fn render_ip_details_card(
    ui: &mut egui::Ui,
    snapshot: &ClientSnapshot,
    command_tx: &Sender<ClientCommand>,
    _panel_w: f32,
    ip_refresh_pending: &mut Option<(f64, u64)>,
) {
    section_title(ui, "Your IP", Some(Color32::from_rgb(0, 255, 127)));
    ui.add_space(6.0);

    // Spinner state: pending = (egui time sent, globe_pan_token at click).
    // The backend bumps globe_pan_token on every successful IP refresh, so a
    // changed token means "refreshed" — no extra backend plumbing needed. A
    // 15s timeout covers failures (token never bumps) so the spinner can't
    // stick forever.
    let now_t = ui.input(|i| i.time);
    let refreshing = match *ip_refresh_pending {
        Some((sent, base_token)) => {
            if snapshot.globe_pan_token != base_token || now_t - sent >= 15.0 {
                *ip_refresh_pending = None;
                false
            } else {
                true
            }
        }
        None => false,
    };
    if refreshing {
        // Keep the spinner animating until the fresh snapshot lands.
        ui.ctx().request_repaint();
    }

    pane_card(ui, Color32::from_rgb(0, 255, 127).linear_multiply(0.3), |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Public")
                    .font(FontId::new(13.0, FontFamily::Proportional))
                    .color(Color32::from_rgb(160, 160, 160)),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if refreshing {
                    // Small round loading animation, shown instantly on click
                    // until the refreshed IP arrives. Button greys out meanwhile.
                    ui.add(
                        egui::Spinner::new()
                            .size(13.0)
                            .color(Color32::from_rgb(0, 255, 127)),
                    );
                    ui.add_enabled(
                        false,
                        egui::Button::new(RichText::new("Refresh").color(Color32::BLACK))
                            .fill(Color32::from_rgb(0, 255, 127).linear_multiply(0.45))
                            .min_size(Vec2::new(70.0, 24.0)),
                    );
                } else if ui
                    .add(
                        egui::Button::new(RichText::new("Refresh").color(Color32::BLACK))
                            .fill(Color32::from_rgb(0, 255, 127))
                            .min_size(Vec2::new(70.0, 24.0)),
                    )
                    .clicked()
                {
                    let _ = command_tx.send(ClientCommand::RefreshLocalIp);
                    *ip_refresh_pending = Some((ui.input(|i| i.time), snapshot.globe_pan_token));
                }
            });
        });

        if let Some(info) = snapshot.local_ip_info.as_ref() {
            let cc = info.country_code.as_str();
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if !cc.is_empty() {
                    show_flag(ui, cc, Vec2::new(52.0, 36.0));
                    ui.add_space(8.0);
                }
                let name = if !cc.is_empty() {
                    crate::tor_geo::country_name(cc).unwrap_or_else(|| cc.to_string())
                } else if !info.country.is_empty() {
                    info.country.clone()
                } else {
                    String::from("Unknown")
                };
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(name)
                            .font(FontId::new(14.0, FontFamily::Proportional))
                            .strong()
                            .color(Color32::WHITE),
                    );
                    let (v4_label, v4_val) = if info.ip.parse::<std::net::Ipv4Addr>().is_ok() {
                        ("IPv4", info.ip.as_str())
                    } else if info.ip.parse::<std::net::Ipv6Addr>().is_ok() {
                        ("IPv6", info.ip.as_str())
                    } else {
                        ("IP", info.ip.as_str())
                    };
                    ui.label(
                        RichText::new(format!("{v4_label}  {v4_val}"))
                            .font(FontId::new(13.0, FontFamily::Monospace))
                            .color(Color32::from_rgb(0, 255, 127)),
                    );
                });
            });
            // Dual-stack: show public IPv6 when we resolved one separately.
            if !info.ipv6.is_empty() && info.ipv6 != info.ip {
                ui.add_space(2.0);
                kv_row(ui, "IPv6", &info.ipv6, Color32::from_rgb(120, 220, 180));
            }

            let mut loc = Vec::new();
            if !info.city.is_empty() {
                loc.push(info.city.clone());
            }
            if !info.region.is_empty() {
                loc.push(info.region.clone());
            }
            if !loc.is_empty() {
                kv_row(ui, "Location", &loc.join(", "), Color32::from_rgb(210, 210, 210));
            }
            if !info.isp.is_empty() {
                kv_row(ui, "ISP", &info.isp, Color32::from_rgb(210, 210, 210));
            }
            if info.lat != 0.0 || info.lon != 0.0 {
                kv_row(
                    ui,
                    "Coords",
                    &format!("{:.2}, {:.2}", info.lat, info.lon),
                    Color32::from_rgb(180, 180, 180),
                );
            }
            let age = unix_now().saturating_sub(snapshot.local_ip_refresh_unix);
            ui.add_space(2.0);
            ui.label(
                RichText::new(format!("Updated {}", format_elapsed(age)))
                    .font(FontId::new(11.0, FontFamily::Proportional))
                    .color(Color32::from_rgb(110, 110, 110)),
            );
        } else {
            ui.add_space(6.0);
            ui.label(
                RichText::new("Looking up public IP…")
                    .font(FontId::new(13.0, FontFamily::Proportional))
                    .color(Color32::from_rgb(150, 150, 150)),
            );
        }
    });
}

fn render_hosting_section(
    ui: &mut egui::Ui,
    snapshot: &ClientSnapshot,
    command_tx: &Sender<ClientCommand>,
    open_server_settings: &mut bool,
    open: &mut bool,
    _panel_w: f32,
) {
    section_header(ui, open, "Hosting", Color32::WHITE, 15.0, |ui| {
        let (label, color) = if snapshot.local_server_active {
            ("ONLINE", Color32::from_rgb(0, 255, 127))
        } else {
            ("OFFLINE", Color32::from_rgb(120, 120, 120))
        };
        ui.label(
            RichText::new(label)
                .font(FontId::new(12.0, FontFamily::Proportional))
                .strong()
                .color(color),
        );
    });

    if !*open {
        return;
    }
    ui.add_space(6.0);

    pane_card(ui, Color32::from_rgb(40, 40, 40), |ui| {
        ui.horizontal(|ui| {
            if ui
                .add(
                    egui::Button::new(RichText::new("Settings").color(Color32::BLACK))
                        .fill(Color32::from_rgb(0, 255, 127))
                        .min_size(Vec2::new(80.0, 26.0)),
                )
                .clicked()
            {
                *open_server_settings = true;
            }
            ui.add_space(6.0);
            if snapshot.local_server_active {
                if ui
                    .add(
                        egui::Button::new(RichText::new("Stop").color(Color32::WHITE))
                            .fill(Color32::from_rgb(48, 48, 48))
                            .min_size(Vec2::new(64.0, 26.0)),
                    )
                    .clicked()
                {
                    let _ = command_tx.send(ClientCommand::StopLocalServer);
                }
            } else if ui
                .add(
                    egui::Button::new(RichText::new("Start Server").color(Color32::BLACK))
                        .fill(Color32::from_rgb(0, 255, 127))
                        .min_size(Vec2::new(100.0, 26.0)),
                )
                .clicked()
            {
                let _ = command_tx.send(ClientCommand::StartLocalServer);
            }
        });

        if snapshot.local_server_active {
            ui.add_space(8.0);
            kv_row(
                ui,
                "Port",
                &format!("UDP {}", snapshot.local_server_port),
                Color32::WHITE,
            );
            kv_row(
                ui,
                "Peers",
                &format!("{}", snapshot.local_server_peers),
                Color32::WHITE,
            );
            let endpoints = local_server_endpoints(snapshot);
            if let Some(ep) = endpoints.first() {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(ep)
                                .font(FontId::new(12.0, FontFamily::Monospace))
                                .color(Color32::from_rgb(0, 255, 127)),
                        )
                        .wrap(),
                    );
                    if ui.small_button("Copy").clicked() {
                        ui.output_mut(|o| o.copied_text = ep.clone());
                    }
                });
            }
            if !snapshot.local_server_public_key.is_empty() {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let key = &snapshot.local_server_public_key;
                    let short = if key.len() > 22 {
                        format!("{}…{}", &key[..10], &key[key.len().saturating_sub(8)..])
                    } else {
                        key.clone()
                    };
                    ui.label(
                        RichText::new(short)
                            .font(FontId::new(11.0, FontFamily::Monospace))
                            .color(Color32::from_rgb(180, 180, 180)),
                    );
                    if ui.small_button("Copy key").clicked() {
                        ui.output_mut(|o| o.copied_text = key.clone());
                    }
                });
            }
        }
    });
}

fn render_network_section(ui: &mut egui::Ui, open: &mut bool, _panel_w: f32) {
    section_header(ui, open, "Network", Color32::WHITE, 15.0, |_| {});
    if !*open {
        return;
    }
    ui.add_space(6.0);

    let net_info = vpn_suite_core::net_info::HostNetInfo::query();
    pane_card(ui, Color32::from_rgb(40, 40, 40), |ui| {
        ui.label(
            RichText::new("Public")
                .font(FontId::new(12.0, FontFamily::Proportional))
                .color(Color32::from_rgb(140, 140, 140)),
        );
        if net_info.global_ipv4.is_empty() && net_info.global_ipv6.is_empty() {
            ui.label(
                RichText::new("none detected")
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(Color32::from_rgb(130, 130, 130)),
            );
        } else {
            for ip in &net_info.global_ipv4 {
                ui.add(
                    egui::Label::new(
                        RichText::new(ip)
                            .font(FontId::new(12.0, FontFamily::Monospace))
                            .color(Color32::WHITE),
                    )
                    .wrap(),
                );
            }
            for ip in &net_info.global_ipv6 {
                ui.add(
                    egui::Label::new(
                        RichText::new(ip)
                            .font(FontId::new(12.0, FontFamily::Monospace))
                            .color(Color32::from_rgb(200, 200, 200)),
                    )
                    .wrap(),
                );
            }
        }
        ui.add_space(6.0);
        ui.label(
            RichText::new("LAN")
                .font(FontId::new(12.0, FontFamily::Proportional))
                .color(Color32::from_rgb(140, 140, 140)),
        );
        if net_info.local_ipv4.is_empty() && net_info.local_ipv6.is_empty() {
            ui.label(
                RichText::new("none")
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(Color32::from_rgb(130, 130, 130)),
            );
        } else {
            for ip in &net_info.local_ipv4 {
                ui.add(
                    egui::Label::new(
                        RichText::new(ip)
                            .font(FontId::new(12.0, FontFamily::Monospace))
                            .color(Color32::WHITE),
                    )
                    .wrap(),
                );
            }
            for ip in &net_info.local_ipv6 {
                ui.add(
                    egui::Label::new(
                        RichText::new(ip)
                            .font(FontId::new(12.0, FontFamily::Monospace))
                            .color(Color32::from_rgb(200, 200, 200)),
                    )
                    .wrap(),
                );
            }
        }
    });
}

fn local_server_endpoints(snapshot: &ClientSnapshot) -> Vec<String> {
    let port = if snapshot.local_server_port == 0 {
        51820
    } else {
        snapshot.local_server_port
    };
    let mut endpoints = snapshot
        .local_server_selected_ipv4
        .iter()
        .map(|ip| format!("{}:{}", ip, port))
        .collect::<Vec<_>>();
    endpoints.extend(
        snapshot
            .local_server_selected_ipv6
            .iter()
            .map(|ip| format!("[{}]:{}", ip, port)),
    );
    endpoints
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

fn render_ip_selection_group(
    ui: &mut egui::Ui,
    title: &str,
    available: &[String],
    selected: &mut BTreeSet<String>,
    empty_message: &str,
) {
    egui::Frame::group(ui.style())
        .fill(Color32::from_rgb(13, 13, 13))
        .stroke(Stroke::new(1.0, Color32::from_rgb(31, 31, 31)))
        .inner_margin(Margin::same(12.0))
        .show(ui, |ui| {
            ui.label(
                RichText::new(title)
                    .font(FontId::new(16.0, FontFamily::Proportional))
                    .color(Color32::WHITE),
            );
            ui.add_space(8.0);

            if available.is_empty() {
                ui.label(
                    RichText::new(empty_message)
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(Color32::from_rgb(170, 170, 170)),
                );
                return;
            }

            for ip in available {
                let mut checked = selected.contains(ip);
                if ui.checkbox(&mut checked, ip).changed() {
                    if checked {
                        selected.insert(ip.clone());
                    } else {
                        selected.remove(ip);
                    }
                }
            }
        });
}

fn format_elapsed(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    format!("{hours:02}:{minutes:02}:{secs:02}")
}

fn format_remaining(seconds: u64) -> String {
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

fn start_backend(
    paths: AppPaths,
    config: ClientConfig,
    command_rx: Receiver<ClientCommand>,
    event_tx: Sender<ClientEvent>,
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

            let mut backend = BackendState::new(paths.clone(), config, state, event_tx, async_tx.clone());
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
            // makes its first paint. The VpnClientApp::new() also fires this,
            // but we don't depend on that — doing it from the backend too
            // means the very first refresh-publish after startup already
            // carries local_ip_info.
            let _ = backend.refresh_local_ip().await;

            let mut discovery_interval = time::interval(Duration::from_secs(30));
            let mut status_interval = time::interval(Duration::from_secs(5));
            let mut local_ip_interval = time::interval(Duration::from_secs(5 * 60));

            loop {
                tokio::select! {
                    _ = discovery_interval.tick() => {
                        if let Err(error) = backend.refresh().await {
                            backend.notice = Some(format!("Refresh failed: {error:#}"));
                            let _ = backend.publish_snapshot();
                        }
                    }
                    _ = status_interval.tick() => {
                        if let Err(error) = backend.poll_active_connection().await {
                            backend.notice = Some(format!("Status check failed: {error:#}"));
                            let _ = backend.publish_snapshot();
                        }
                    }
                    _ = local_ip_interval.tick() => {
                        // Refresh the user's real public IP info every
                        // 5 minutes so the right-pane card stays current
                        // even on long-lived idle sessions.
                        if let Err(error) = backend.refresh_local_ip().await {
                            tracing::warn!("local IP refresh failed: {error:#}");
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
    /// SOCKS5 port the most recent `connect_to_tor()` allocated. The backend
    /// stashes this so a later `apply_tor_system_route()` can attach tun2proxy
    /// to the right listener without re-discovering it.
    tor_socks_port: Option<u16>,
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
    /// Incremented on each public-IP refresh so the globe re-pans every time.
    globe_pan_token: u64,
    /// Short Tor session descriptor for honest progress labels, e.g.
    /// "via Snowflake · exit DE". Set at Connect from prefs, read by the bar.
    tor_via_label: String,
    /// Installed size of the offline IP-database addon (None = absent).
    /// Refreshed on install/uninstall; published via the snapshot.
    ipdb_size: Option<u64>,
}

impl BackendState {
    fn new(
        paths: AppPaths,
        config: ClientConfig,
        client_state: ClientState,
        event_tx: Sender<ClientEvent>,
        command_tx: tokio_mpsc::UnboundedSender<ClientCommand>,
    ) -> Self {
        Self {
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
            // Set by `connect_to_tor()` once it's reserved a free
            // 127.0.0.1 port for the local SOCKS5 listener. The
            // `ApplyTorSystemRoute` handler reads it so it knows which
            // port to attach tun2proxy to.
            tor_socks_port: None,
            tor_outbound_ip: None,
            tor_route_attempts: 0,
            op_progress: 0.0,
            op_progress_label: None,
            op_progress_kind: None,
            globe_pan_token: 0,
            tor_via_label: String::new(),
            ipdb_size: None,
        }
    }

    /// Publish a real progress stage (0..1) so the UI bar tracks backend work.
    fn set_op_progress(&mut self, kind: &str, pct: f32, label: &str) {
        self.op_progress = pct.clamp(0.0, 1.0);
        self.op_progress_label = Some(label.to_string());
        self.op_progress_kind = Some(kind.to_string());
        let _ = self.publish_snapshot();
    }

    fn clear_op_progress(&mut self) {
        self.op_progress = 0.0;
        self.op_progress_label = None;
        self.op_progress_kind = None;
    }

    fn publish_snapshot(&self) -> Result<()> {
        let mut servers = self.servers.values().cloned().collect::<Vec<_>>();
        servers.sort_by(|left, right| {
            right
                .online
                .cmp(&left.online)
                .then_with(|| left.name.cmp(&right.name))
        });
        let (local_server_selected_ipv4, local_server_selected_ipv6) =
            self.read_local_server_selection().unwrap_or_default();

        self.event_tx.send(ClientEvent::Snapshot(ClientSnapshot {
            servers: std::sync::Arc::new(servers),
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
            tor_socks_port: self.tor_socks_port,
            op_progress: self.op_progress,
            op_progress_label: self.op_progress_label.clone(),
            op_progress_kind: self.op_progress_kind.clone(),
            globe_pan_token: self.globe_pan_token,
            ipdb_installed_bytes: self.ipdb_size,
            ..Default::default()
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
            ClientCommand::ConnectTor => self.connect_to_tor().await,
            ClientCommand::ApplyTorSystemRoute => self.apply_tor_system_route().await,
            ClientCommand::RemoveTorSystemRoute => self.remove_tor_system_route().await,
            ClientCommand::ApplySplitTunnel { mode, apps } => {
                let reply = crate::helper::send(
                    "split_apply",
                    serde_json::json!({ "mode": mode, "apps": apps }),
                );
                match reply {
                    Some(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {
                        let msg = v
                            .get("message")
                            .and_then(|x| x.as_str())
                            .unwrap_or("split tunneling on");
                        self.notice = Some(msg.to_string());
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
                let _ = crate::helper::send("split_clear", serde_json::json!({}));
                Ok(())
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
                let _ = self.event_tx.send(ClientEvent::ReloadTorApps);
                self.publish_snapshot()
            }
            ClientCommand::LaunchTorIsolatedApp(id) => {
                self.launch_tor_isolated_app(id).await
            }
            ClientCommand::ShowMainWindow => {
                if let Some(ctx) = APP_EGUI_CTX.get() {
                    // Undo both X11 hide and Wayland minimize. Visible(true)
                    // is a no-op on Wayland but harmless; Minimized(false)
                    // restores a minimized Wayland window.
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    ctx.request_repaint();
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
                // belong to a previous session (user hit Disconnect, or hit
                // Connect twice quickly). Only the CURRENT session's port may
                // drive tunnel bring-up — otherwise a dead session resurrects
                // the TUN after Disconnect ("disconnect does nothing").
                if self.tor_socks_port != Some(socks_port) {
                    tracing::warn!(
                        "ignoring stale TorConnected for port {socks_port} (current {:?})",
                        self.tor_socks_port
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
                // globe track the public address the world sees through Tor.
                if let Some(ref info) = exit_info {
                    if !info.ip.is_empty() && info.ip != "Unknown IP" {
                        self.local_ip_info = Some(info.clone());
                        self.local_ip_refresh_unix = unix_now();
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
                                    "Tor connected. System-wide VPN ACTIVE (Wintun → SOCKS5 127.0.0.1:{socks_port}). All apps route through Tor; disconnect restores normal routing."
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
                    // ProtonVPN-style: ask the root helper daemon first — no
                    // polkit dialog, no second window.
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
                                // GTK/browser apps see the proxy too. TUN
                                // already covers L3; this is best-effort.
                                // Disconnect reverses it via proxy_disable_all.
                                let _ = platform::proxy_enable(socks_port);
                                self.notice = Some(String::from(
                                    "Tor VPN connected — all apps now use Tor.",
                                ));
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
                                        self.notice = Some(String::from(
                                            "Tor VPN connected — all apps now use Tor. Disconnect to restore.",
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

                // Reverse-IP refresh of Your IP through the live Tor path so
                // globe + right pane stay in sync after 100% connected.
                let _ = self.refresh_public_ip_after_tunnel().await;
                let _ = self.publish_snapshot();
                Ok(())
            },
            ClientCommand::Disconnect => self.disconnect().await,
            ClientCommand::TorBootstrapPct { socks_port, pct } => {
                // Stale guard: a dead session's worker must not move the bar.
                let live = self.tor_socks_port == Some(socks_port)
                    && self
                        .active_connection
                        .as_ref()
                        .map(|a| {
                            a.server_id == "tor_local"
                                && a.phase == ConnectionPhase::Connecting
                        })
                        .unwrap_or(false);
                if live {
                    // Reserve the top of the bar for TUN install + IP refresh.
                    let stage = 0.05 + 0.75 * (pct as f32 / 100.0);
                    // Honest label: real tor % + how this session connects
                    // (direct / Snowflake / obfs4, forced exit). No fake
                    // phases — the number IS tor's notice.log talking.
                    let label = if self.tor_via_label.is_empty() {
                        format!("Tor bootstrapping… {pct}%")
                    } else {
                        format!("Tor bootstrapping… {pct}% ({})", self.tor_via_label)
                    };
                    // Bridge sessions stall low while the PT dials — say so
                    // instead of looking stuck.
                    let label = if pct < 10 && !self.tor_via_label.is_empty() {
                        format!("{label} — dialing bridge…")
                    } else {
                        label
                    };
                    self.set_op_progress("connect", stage, &label);
                }
                Ok(())
            }
            ClientCommand::TorFailed { socks_port } => {
                let live = self.tor_socks_port == Some(socks_port)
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
            let _ = self.event_tx.send(ClientEvent::ReloadOvpnConfigs);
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
        let _ = self.event_tx.send(ClientEvent::ReloadOvpnConfigs);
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
            .map(|e| crate::protocols::host_from_endpoint(e))
            .unwrap_or_default();
        if host.is_empty() {
            let _ = self.event_tx.send(ClientEvent::ReloadProtocolProfiles);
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
        let _ = self.event_tx.send(ClientEvent::ReloadProtocolProfiles);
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
            let _ = self.event_tx.send(ClientEvent::ReloadProtocolProfiles);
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
        let _ = self.event_tx.send(ClientEvent::ReloadProtocolProfiles);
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

        // Find a free port for Tor SOCKS5
        let socks_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0");
            match listener {
                Ok(l) => {
                    let port = l.local_addr().map(|a| a.port()).unwrap_or(9050);
                    drop(l);
                    port
                }
                Err(_) => 9050,
            }
        };

        // Remember the port so a later `ApplyTorSystemRoute` command can
        // attach tun2proxy to the right SOCKS5 listener. Fresh session:
        // allow the full bootstrap retry budget again even if a previous
        // session's Disconnect had parked it at the cancelled sentinel.
        self.tor_socks_port = Some(socks_port);
        self.tor_route_attempts = 0;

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
        #[cfg(target_os = "linux")]
        {
            let _ = platform::kill_process_by_name("tor");
        }
        // Small sleep to ensure port is released
        std::thread::sleep(std::time::Duration::from_millis(500));

        // Generate a writable DataDirectory and torrc to prevent tor from crashing.
        let tor_data_dir = std::env::temp_dir().join(format!("vpn_suite_tor_data_{}", unix_now()));
        let _ = std::fs::create_dir_all(&tor_data_dir);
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
    let torrc_content = format!(
            "DataDirectory {}\n\
             SocksPort 127.0.0.1:{} IsolateSOCKSAuth NoIsolateDestAddr NoIsolateDestPort\n\
             ClientUseIPv6 0\n\
             ClientPreferIPv6ORPort 0\n\
             {}\
             {}\
             {}\
             GeoIPFile {}\n\
             GeoIPv6File {}\n\
             AvoidDiskWrites 1\n\
             Log notice file {}\n",
            tor_data_dir.display().to_string().replace('\\', "/"),
            socks_port,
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
                        for attempt in 0..180 {
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                            if let Ok(Some(status)) = process.try_wait() {
                                tracing::warn!(
                                    "tor.exe exited prematurely (status={status}); aborting GeoIP poll"
                                );
                                let _ = tx.send(ClientCommand::TorFailed { socks_port });
                                return;
                            }
                            // Report tor's REAL bootstrap percent so the UI
                            // bar tracks reality instead of parking at 18%.
                            let pct = tor_bootstrap_pct(&tor_notice_log);
                            if pct != last_pct {
                                last_pct = pct;
                                let _ = tx.send(ClientCommand::TorBootstrapPct { socks_port, pct });
                            }
                            // Retry opening mmdb periodically if still missing.
                            if geoip.is_none() && attempt % 10 == 0 {
                                geoip = crate::tor_geo::try_open_geoip_stack(&geo_dir);
                            }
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
                                    // Keep improving details for up to ~40s more.
                                    for refine in 0..20 {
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
                        // every 30s; two consecutive failures (or a dead
                        // process) report TorFailed, whose handler tears the
                        // session down to idle — but only if this worker's
                        // port still owns the session (stale-safe).
                        let mut unhealthy = 0u8;
                        loop {
                            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                            if process.try_wait().ok().flatten().is_some() {
                                tracing::warn!("Tor health monitor: tor process gone — reporting TorFailed");
                                let _ = tx.send(ClientCommand::TorFailed { socks_port });
                                return;
                            }
                            match crate::tor_geo::resolve_tor_exit(&client, geoip.as_deref()).await {
                                Some(_) => unhealthy = 0,
                                None => {
                                    unhealthy += 1;
                                    if unhealthy >= 2 {
                                        tracing::warn!("Tor health monitor: exit probe failed twice — reporting TorFailed");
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
        self.set_op_progress("disconnect", 0.08, "Stopping tunnel…");
        let mut removal_notice = String::new();
        // Capture the active connection before we clear it so UI notices
        // "Disconnecting…" immediately. `publish_snapshot` is emitted inside
        // `set_op_progress`, so the button disables right away.
        let taken = self.active_connection.take();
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
                self.tor_outbound_ip = None;
                self.tor_route_attempts = 99;
                self.tor_system_route_active = false;
                let _ = self.publish_snapshot();
                self.set_op_progress("disconnect", 0.25, "Stopping Tor system route…");
                let _ = self.publish_snapshot();
                tokio::time::sleep(Duration::from_millis(220)).await;
                #[cfg(target_os = "windows")]
                {
                    if let Err(error) = platform::stop_tor_system_tunnel() {
                        removal_notice = format!("Tor tunnel stop warning: {error:#}. ");
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    // Step 2 — helper owns the TUN (root); ask it to tear down.
                    // Run in blocking pool so we never stall the tokio select loop
                    // for 90s on a hung socket.
                    let _ = tokio::task::spawn_blocking(|| crate::helper::send("tor_stop", serde_json::json!({})))
                        .await
                        .unwrap_or(None);
                    // Step 3a — direct stop best-effort for the GUI-owned slot
                    // (no-op when helper owned it; also disables gsettings proxy
                    // via the empty-slot branch).
                    let _ = tokio::task::spawn_blocking(|| platform::stop_tor_system_tunnel())
                        .await
                        .unwrap_or(Ok(()))
                        .map_err(|error| removal_notice = format!("Tor tunnel stop warning: {error:#}. "));
                    // Step 3b — explicit user-session proxy off (reverses the
                    // GUI-side proxy_enable done after helper tor_start).
                    let _ = tokio::task::spawn_blocking(|| {
                        platform::proxy_disable_all();
                    })
                    .await;
                }
                self.set_op_progress("disconnect", 0.55, "Stopping Tor process…");
                let _ = self.publish_snapshot();
                tokio::time::sleep(Duration::from_millis(220)).await;
                #[cfg(target_os = "windows")]
                {
                    silent_windows_kill_image("tor.exe");
                    clear_stale_wininet_socks_hint();
                }
                #[cfg(target_os = "linux")]
                {
                    // Step 4 — kill the user-owned tor process (connect spawned it).
                    let _ = tokio::task::spawn_blocking(|| platform::kill_process_by_name("tor"))
                        .await
                        .unwrap_or(0);
                    // Belt-and-braces: ensure routes are gone even if the
                    // helper worker was detached (stop_tor_system_tunnel already
                    // runs tproxy_remove internally when detached, but we retry
                    // once more here for the GUI-owned slot).
                    let _ = tokio::task::spawn_blocking(|| {
                        let _ = platform::stop_tor_system_tunnel();
                        platform::proxy_disable_all();
                    })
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
        self.notice = Some(format!("Disconnected. {removal_notice} Refreshing Your IP…"));
        self.set_op_progress("disconnect", 0.8, "Refreshing Your IP…");
        let _ = self.publish_snapshot();
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Restore real public IP + globe home pin after tunnel teardown.
        // Bounded: if the network is still settling (routes/DNS just
        // restored), this must NEVER hang Disconnect on "Refreshing…".
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            self.refresh_local_ip(),
        )
        .await;
        self.set_op_progress("disconnect", 0.92, "Finalizing…");
        let _ = self.publish_snapshot();
        tokio::time::sleep(Duration::from_millis(180)).await;
        self.set_op_progress("disconnect", 1.0, "Disconnected");
        tokio::time::sleep(Duration::from_millis(300)).await;
        self.clear_op_progress();
        self.persist_client_state()?;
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
            if let Some(port) = self.tor_socks_port {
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
                        "Tor system-wide VPN ACTIVE (Wintun → SOCKS5 127.0.0.1:{port}). All apps route through Tor."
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
            // NOTE: a stale retry arriving after Disconnect finds port None.
            // It must be IGNORED — never auto-reconnect here, or Disconnect
            // appears to "do nothing" (tunnel comes straight back).
            let port_opt = self.tor_socks_port;
            let still_wants_tor = self
                .active_connection
                .as_ref()
                .map(|a| a.server_id == "tor_local")
                .unwrap_or(false);
            if port_opt.is_none() || !still_wants_tor {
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
            match crate::helper::send(
                "tor_start",
                serde_json::json!({
                    "socks_port": port_opt.unwrap(),
                    "outbound_ip": self.tor_outbound_ip.clone(),
                }),
            ) {
                Some(reply) if reply.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                    self.tor_system_route_active = true;
                    // User-session proxy (helper-as-root cannot set gsettings).
                    let _ = platform::proxy_enable(port_opt.unwrap());
                    self.notice = Some(String::from(
                        "Tor VPN connected — all apps now use Tor.",
                    ));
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
                        "Tor system-wide VPN ACTIVE (TUN → SOCKS5 127.0.0.1:{port}). All apps route through Tor."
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
                                    let _ = self.event_tx.send(ClientEvent::ReloadOvpnConfigs);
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
    }

    fn update_server_message(&mut self, server_id: &str, message: Option<String>) {
        if let Some(server) = self.servers.get_mut(server_id) {
            server.last_message = message;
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
const TOR_EXIT_COUNTRIES: &[(&str, &str)] = &[
    ("", "WORLDWIDE"),
    ("nl", "Netherlands"),
    ("de", "Germany"),
    ("us", "United States"),
    ("ca", "Canada"),
    ("in", "India"),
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
        if matches!(cc.as_str(), "nl" | "de" | "us" | "ca" | "in") {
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
        if matches!(cc.as_str(), "nl" | "de" | "us" | "ca" | "in") {
            parts.push(format!("exit {}", cc.to_uppercase()));
        }
        parts.join(" · ")
    }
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

// ---------------------------------------------------------------------------
// System tray (Linux) + SIGTERM graceful teardown
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod tray {
    use std::sync::mpsc::{self, Sender};
    use std::sync::OnceLock;
    use tray_icon::{menu, TrayIconBuilder};
    use crate::app::ClientCommand;
    use vpn_suite_core::model::{ClientSnapshot, ConnectionPhase};

    static TRAY_AVAILABLE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static STATUS_TX: OnceLock<Sender<ClientSnapshot>> = OnceLock::new();
    // Receiver is !Sync so it lives behind a Mutex (only the main thread
    // ever locks it, via pump()).
    static STATUS_RX: OnceLock<std::sync::Mutex<std::sync::mpsc::Receiver<ClientSnapshot>>> =
        OnceLock::new();

    pub fn is_available() -> bool {
        TRAY_AVAILABLE.load(std::sync::atomic::Ordering::SeqCst)
    }

    const MENU_SHOW_ID: &str = "zn-show";
    const MENU_DISCONNECT_QUIT_ID: &str = "zn-dq";
    const MENU_QUIT_ID: &str = "zn-quit";

    pub fn create_tray() -> Option<tray_icon::TrayIcon> {
        if gtk::init().is_err() {
            tracing::warn!("tray: gtk::init failed — tray disabled (no display?)");
            return None;
        }
        let icon = load_tray_image(Some("disconnected"))?;
        let menu = menu::Menu::new();
        let item_status = menu::MenuItem::with_id("zn-status", "● Disconnected", false, None);
        let item_show = menu::MenuItem::with_id(MENU_SHOW_ID, "Show ZeroNode", true, None);
        let item_dq = menu::MenuItem::with_id(MENU_DISCONNECT_QUIT_ID, "Disconnect & Quit", true, None);
        let item_quit = menu::MenuItem::with_id(MENU_QUIT_ID, "Quit", true, None);
        let _ = menu.append_items(&[&item_status, &menu::PredefinedMenuItem::separator(), &item_show, &item_dq, &item_quit]);
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("ZeroNode VPN — Disconnected")
            .with_icon(icon)
            .with_title("ZeroNode VPN")
            .build()
            .ok()?;
        TRAY_AVAILABLE.store(true, std::sync::atomic::Ordering::SeqCst);
        let (tx, rx) = mpsc::channel::<ClientSnapshot>();
        let _ = STATUS_TX.set(tx);
        let _ = STATUS_RX.set(std::sync::Mutex::new(rx));
        // NOTE: TrayIcon stays on the MAIN thread (GTK objects are !Send).
        // The caller (VpnClientApp, main thread) owns it and calls pump()
        // every egui frame. A previous revision moved it into a spawned
        // thread — that never compiled (Rc<RefCell<..>> is !Send) and would
        // be unsound on GTK even with unsafe.
        Some(tray)
    }

    /// Pump tray work on the MAIN thread (call once per egui frame):
    /// menu events -> ClientCommand, status snapshots -> tooltip + protocol
    /// dot icon, plus a non-blocking GTK main-context iteration so the
    /// status-notifier item stays alive.
    pub fn pump(tray: Option<&tray_icon::TrayIcon>, command_tx: &Sender<ClientCommand>) {
        // menu events (global receiver, thread-safe to poll here)
        let menu_rx = tray_icon::menu::MenuEvent::receiver();
        while let Ok(event) = menu_rx.try_recv() {
            let id: &str = &event.id.0;
            if id == MENU_SHOW_ID {
                let _ = command_tx.send(ClientCommand::ShowMainWindow);
            } else if id == MENU_DISCONNECT_QUIT_ID {
                let _ = command_tx.send(ClientCommand::DisconnectThenQuit);
            } else if id == MENU_QUIT_ID {
                let _ = command_tx.send(ClientCommand::QuitApp);
            }
        }
        // status updates (drain; apply latest)
        if let Some(tray) = tray {
            let mut latest: Option<ClientSnapshot> = None;
            if let Some(rx) = STATUS_RX.get() {
                if let Ok(rx) = rx.lock() {
                    while let Ok(snapshot) = rx.try_recv() {
                        latest = Some(snapshot);
                    }
                }
            }
            if let Some(snapshot) = latest {
                let (tooltip, color_key) = match snapshot.active_connection.as_ref() {
                    Some(conn) if conn.phase == ConnectionPhase::Connected => {
                        let proto = if conn.server_id == "tor_local" { "Tor" }
                        else if conn.server_id.starts_with("ovpn_") { "OpenVPN" }
                        else if conn.server_id.starts_with("wg_") { "WireGuard" }
                        else if conn.server_id.starts_with("pptp_") { "PPTP" }
                        else if conn.server_id.starts_with("outline_") { "Outline" } else { "VPN" };
                        let extra = if conn.server_id == "tor_local" && snapshot.tor_system_route_active { " — System" }
                        else if conn.server_id == "tor_local" { " — SOCKS" } else { "" };
                        (format!("ZeroNode VPN — {} Connected{}", proto, extra), proto.to_lowercase())
                    }
                    Some(conn) if conn.phase == ConnectionPhase::Connecting => (String::from("ZeroNode VPN — Connecting…"), String::from("connecting")),
                    _ => (String::from("ZeroNode VPN — Disconnected"), String::from("disconnected")),
                };
                let _ = tray.set_tooltip(Some(tooltip));
                if let Some(icon) = load_tray_image(Some(&color_key)) {
                    let _ = tray.set_icon(Some(icon));
                }
            }
        }
        gtk_tick();
    }

    pub fn notify_status(snapshot: &ClientSnapshot) {
        if let Some(tx) = STATUS_TX.get() {
            let _ = tx.send(snapshot.clone());
        }
    }

    fn load_tray_image(status: Option<&str>) -> Option<tray_icon::Icon> {
        let png = include_bytes!("../../../assets/icon.png");
        let mut img = image::load_from_memory(png).ok()?.to_rgba8();
        let (w, h) = img.dimensions();
        if let Some(s) = status {
            let color = match s {
                "tor" => [168, 85, 247, 255],
                "wireguard" => [0, 255, 127, 255],
                "openvpn" => [255, 180, 60, 255],
                "outline" => [60, 140, 255, 255],
                "pptp" => [255, 70, 70, 255],
                "connecting" => [255, 220, 0, 255],
                _ => [90, 90, 90, 255],
            };
            let dot_size = (w.min(h) / 3).max(8) as i32;
            let cx = w as i32 - dot_size / 2 - 3;
            let cy = h as i32 - dot_size / 2 - 3;
            let raw_len = img.as_mut().len();
            let raw = img.as_mut();
            for y in 0..h as i32 {
                for x in 0..w as i32 {
                    let dx = x - cx;
                    let dy = y - cy;
                    if dx * dx + dy * dy <= (dot_size / 2) * (dot_size / 2) {
                        let idx = ((y as u32 * w + x as u32) * 4) as usize;
                        if idx + 3 < raw_len {
                            raw[idx] = color[0];
                            raw[idx + 1] = color[1];
                            raw[idx + 2] = color[2];
                            raw[idx + 3] = 255;
                        }
                    }
                }
            }
        }
        tray_icon::Icon::from_rgba(img.into_raw(), w, h).ok()
    }

    fn gtk_tick() {
        unsafe extern "C" {
            fn g_main_context_default() -> *mut std::ffi::c_void;
            fn g_main_context_iteration(context: *mut std::ffi::c_void, may_block: i32) -> i32;
        }
        unsafe { g_main_context_iteration(g_main_context_default(), 0); }
    }
}

#[cfg(target_os = "linux")]
static SIGNAL_QUIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(target_os = "linux")]
static SIGNAL_QUIT_TAKEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
extern "C" fn on_signal(_sig: libc::c_int) {
    SIGNAL_QUIT.store(true, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(target_os = "linux")]
fn install_signal_handlers(tx: Sender<ClientCommand>) {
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
