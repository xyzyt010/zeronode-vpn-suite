slint::include_modules!();

mod icons;
mod map2d;
mod theme;
#[cfg(target_os = "linux")]
mod tray_ksni;
mod ui_bridge;

use anyhow::{Context, Result};
use slint::{CloseRequestResponse, ComponentHandle, Timer, TimerMode};
use std::{
    sync::{mpsc, Arc},
    time::Duration,
};
use ui_bridge::UiController;
use vpn_client_backend::{
    backend::{
        install_signal_handlers, start_backend_with_callbacks, ClientCommand, DesktopAutoConnect,
        UiCallback,
    },
    db,
};
use vpn_suite_core::{app_paths::client_paths, config::load_or_create_client_config};

#[cfg(target_os = "linux")]
fn apply_linux_env_tuning() {
    unsafe {
        unsafe extern "C" {
            fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
        }
        const M_MMAP_THRESHOLD: libc::c_int = -3;
        const M_TRIM_THRESHOLD: libc::c_int = -1;
        const M_ARENA_MAX: libc::c_int = -8;
        mallopt(M_ARENA_MAX, 2);
        mallopt(M_MMAP_THRESHOLD, 65536);
        mallopt(M_TRIM_THRESHOLD, 65536);
    }

    // Prefer GPU hardware OpenGL rendering (femtovg) for razor-sharp HiDPI typography & 60fps UI,
    // while mapping ZERONODE_BACKEND (elevated X11/Wayland relaunch) onto WINIT_UNIX_BACKEND.
    let zn_backend = std::env::var("ZERONODE_BACKEND")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if zn_backend == "x11" {
        if std::env::var("WINIT_UNIX_BACKEND").is_err() {
            std::env::set_var("WINIT_UNIX_BACKEND", "x11");
        }
    } else if zn_backend == "wayland" {
        if std::env::var("WINIT_UNIX_BACKEND").is_err() {
            std::env::set_var("WINIT_UNIX_BACKEND", "wayland");
        }
    }
    if std::env::var("SLINT_BACKEND").is_err() {
        std::env::set_var("SLINT_BACKEND", "winit-femtovg");
    }
}

fn parse_auto_connect_args() -> DesktopAutoConnect {
    let mut auto = DesktopAutoConnect::default();
    for arg in std::env::args().skip(1) {
        if arg == "--auto-connect-tor" {
            auto.tor = true;
        } else if let Some(v) = arg.strip_prefix("--auto-connect-ovpn=") {
            auto.ovpn = v.parse::<i64>().ok();
        } else if let Some(v) = arg.strip_prefix("--auto-connect-wg=") {
            auto.wg = v.parse::<i64>().ok();
        } else if let Some(v) = arg.strip_prefix("--auto-connect-outline=") {
            auto.outline = v.parse::<i64>().ok();
        } else if let Some(v) = arg.strip_prefix("--auto-connect-proxy=") {
            auto.proxy = v.parse::<i64>().ok();
        }
    }
    auto
}

/// Bring the ZeroNode window to the foreground on top of every other window
/// after the system-tray "Show ZeroNode" action (WM-friendly, retried briefly
/// so it wins even if the window manager is still mapping the window).
#[cfg(target_os = "linux")]
fn raise_window_to_front() {
    std::thread::spawn(|| {
        for _ in 0..5 {
            std::thread::sleep(Duration::from_millis(90));
            let ok = std::process::Command::new("wmctrl")
                .args(["-a", "ZeroNode VPN"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                let _ = std::process::Command::new("xdotool")
                    .args(["search", "--class", "vpn-client-slint", "windowactivate", "--sync"])
                    .status();
            }
        }
    });
}

#[cfg(not(target_os = "linux"))]
fn raise_window_to_front() {}

fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    apply_linux_env_tuning();

    db::init_db().context("Failed to initialize client SQLite database")?;
    let paths = client_paths()?;

    let log_path = paths.base_dir.join("vpn-client.log");
    if let Ok(meta) = std::fs::metadata(&log_path) {
        if meta.len() > 2 * 1024 * 1024 {
            let rotated = paths.base_dir.join("vpn-client.log.1");
            let _ = std::fs::remove_file(&rotated);
            let _ = std::fs::rename(&log_path, &rotated);
        }
    }
    if let Ok(log_file) = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(true)
        .open(&log_path)
    {
        let _ = tracing_subscriber::fmt()
            .with_writer(log_file)
            .with_env_filter("info,tiny_skia=error")
            .with_target(false)
            .try_init();
    }

    let auto = parse_auto_connect_args();
    let config = load_or_create_client_config(&paths)?;
    let (command_tx, command_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();

    let win = AppWindow::new()?;
    let win_weak_show = win.as_weak();
    let win_weak_wake = win.as_weak();

    let ctrl = UiController::new(win.as_weak(), command_tx.clone(), event_rx);
    // Single-thread UI wake signal (coalesced cleanly via Slint event loop)
    let wake_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let wake_pending_cb = wake_pending.clone();

    let ctrl_show_ptr = {
        let raw_show = win_weak_show.clone();
        let wake_flag = wake_pending.clone();
        let on_show_window: UiCallback = Arc::new(move || {
            let ww = raw_show.clone();
            let wf = wake_flag.clone();
            let _ = slint::invoke_from_event_loop(move || {
                wf.store(true, std::sync::atomic::Ordering::SeqCst);
                if let Some(w) = ww.upgrade() {
                    let _ = w.show();
                    w.window().set_minimized(false);
                    let _ = w.window().request_redraw();
                    raise_window_to_front();
                }
            });
        });
        on_show_window
    };

    // Coalesce backend wakeups -> invoke_from_event_loop notifies via dedicated UI wake pipe/timer
    let on_wake_ui: UiCallback = Arc::new(move || {
        if !wake_pending_cb.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let ww = win_weak_wake.clone();
            let _ = slint::invoke_from_event_loop(move || {
                let _ = ww;
            });
        }
    });

    start_backend_with_callbacks(
        paths.clone(),
        config,
        command_rx,
        event_tx,
        Some(ctrl_show_ptr),
        Some(on_wake_ui),
    );

    #[cfg(target_os = "linux")]
    {
        crate::tray_ksni::start_tray(command_tx.clone());
        install_signal_handlers(command_tx.clone());
    }

    if auto.tor {
        let _ = command_tx.send(ClientCommand::ConnectTor);
    }
    if let Some(id) = auto.ovpn {
        let _ = command_tx.send(ClientCommand::ConnectOvpnFile {
            id,
            username: None,
            password: None,
        });
    }
    if let Some(id) = auto.wg {
        let _ = command_tx.send(ClientCommand::ConnectWireGuard { id });
    }
    if let Some(id) = auto.outline {
        let _ = command_tx.send(ClientCommand::ConnectOutline {
            id,
            system_wide: true,
        });
    }
    if let Some(id) = auto.proxy {
        let _ = command_tx.send(ClientCommand::ConnectProxy {
            id,
            system_wide: true,
            password: None,
        });
    }

    // Main-thread reactive drain & adaptive 30fps pulse timer (0% idle map repaint, low CPU)
    let wake_timer = Timer::default();
    let ctrl_tick = ctrl.clone();
    let wake_flag_tick = wake_pending.clone();
    let mut anim_counter: u8 = 0;
    wake_timer.start(TimerMode::Repeated, Duration::from_millis(33), move || {
        let mut c = ctrl_tick.borrow_mut();
        let restored = c
            .win
            .upgrade()
            .map(|w| w.window().is_visible() && !w.window().is_minimized())
            .unwrap_or(false);
        if c.hidden_to_tray {
            if restored {
                c.leave_eco_mode();
            }
            if wake_flag_tick.swap(false, std::sync::atomic::Ordering::SeqCst) || restored {
                c.poll_events();
            }
            if c.hidden_to_tray {
                return;
            }
        }
        // Check if minimized for eco memory trim
        if let Some(w) = c.win.upgrade() {
            if w.window().is_minimized() {
                c.enter_eco_mode();
                return;
            }
        }
        if wake_flag_tick.swap(false, std::sync::atomic::Ordering::SeqCst) {
            c.poll_events();
        }
        c.poll_async_tasks();
        c.update_tor_flow();
        anim_counter = anim_counter.wrapping_add(1);
        if let Some(w) = c.win.upgrade() {
            // Every ~1s update elapsed timers + UI notice TTL; faster during IPDB download
            if (c.ipdb_downloading && anim_counter % 8 == 0) || anim_counter % 30 == 0 {
                c.update_dynamic_timers(&w);
            }
            // Animate map pulses (~30 FPS) only when viewing Map and active layers animate
            if w.get_active_tab() == 0 {
                let has_anim = c.map.is_globe()
                    || (c.map.show_traffic && !c.snapshot.conn_geo_dots.is_empty())
                    || (c.map.show_beacon && c.snapshot.local_ip_info.is_some())
                    || ((c.map.show_beacon || c.map.show_route)
                        && c.snapshot.active_connection.is_some());
                if has_anim {
                    c.render_map_now();
                }
            }
        }
    });

    // Close button -> hide to tray (with eco RAM trim) when tray available, else clean teardown
    let cmd_close = command_tx.clone();
    let ctrl_close = ctrl.clone();
    win.window().on_close_requested(move || {
        #[cfg(target_os = "linux")]
        if crate::tray_ksni::is_available() {
            ctrl_close.borrow_mut().enter_eco_mode();
            return CloseRequestResponse::HideWindow;
        }
        let _ = ctrl_close;
        let _ = cmd_close.send(ClientCommand::DisconnectThenQuit);
        CloseRequestResponse::KeepWindowShown
    });

    // Also poll once cleanly after first frame renders
    let _ = command_tx.send(ClientCommand::RefreshLocalIp);
    win.run()?;
    Ok(())
}
