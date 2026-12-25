#[cfg(target_os = "linux")]
use {
    ksni::menu::{MenuItem, StandardItem},
    ksni::TrayMethods,
    std::{
        collections::HashMap,
        sync::{mpsc::Sender, Mutex, OnceLock},
    },
    vpn_client_backend::backend::{ClientCommand, BACKEND_RT},
    vpn_suite_core::model::{ClientSnapshot, ConnectionPhase},
};

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
struct TrayStatus {
    tooltip: String,
    color_key: String,
    status_label: String,
}

#[cfg(target_os = "linux")]
impl Default for TrayStatus {
    fn default() -> Self {
        Self {
            tooltip: String::from("ZeroNode VPN — Disconnected"),
            color_key: String::from("disconnected"),
            status_label: String::from("● Disconnected"),
        }
    }
}

#[cfg(target_os = "linux")]
static TRAY_HANDLE: OnceLock<ksni::Handle<ZeroNodeTray>> = OnceLock::new();
#[cfg(target_os = "linux")]
static LAST_KEY: OnceLock<Mutex<String>> = OnceLock::new();
#[cfg(target_os = "linux")]
static ICON_CACHE: OnceLock<Mutex<HashMap<String, Vec<ksni::Icon>>>> = OnceLock::new();

#[cfg(target_os = "linux")]
struct ZeroNodeTray {
    status: TrayStatus,
    cmd_tx: Sender<ClientCommand>,
}

#[cfg(target_os = "linux")]
impl ksni::Tray for ZeroNodeTray {
    fn id(&self) -> String {
        String::from("zeronode-vpn")
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }

    fn title(&self) -> String {
        String::from("ZeroNode VPN")
    }

    fn icon_name(&self) -> String {
        String::new()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        cached_tray_pixmap(&self.status.color_key)
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: self.status.tooltip.clone(),
            description: String::new(),
            icon_name: String::new(),
            icon_pixmap: Vec::new(),
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.cmd_tx.send(ClientCommand::ShowMainWindow);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let tx_show = self.cmd_tx.clone();
        let tx_dq = self.cmd_tx.clone();
        let tx_quit = self.cmd_tx.clone();
        vec![
            MenuItem::Standard(StandardItem {
                label: self.status.status_label.clone(),
                enabled: false,
                icon_data: status_dot_png(&self.status.color_key),
                ..Default::default()
            }),
            MenuItem::Separator,
            MenuItem::Standard(StandardItem {
                label: String::from("Show ZeroNode"),
                activate: Box::new(move |_| {
                    let _ = tx_show.send(ClientCommand::ShowMainWindow);
                }),
                ..Default::default()
            }),
            MenuItem::Standard(StandardItem {
                label: String::from("Disconnect & Quit"),
                activate: Box::new(move |_| {
                    let _ = tx_dq.send(ClientCommand::DisconnectThenQuit);
                }),
                ..Default::default()
            }),
            MenuItem::Standard(StandardItem {
                label: String::from("Quit"),
                activate: Box::new(move |_| {
                    let _ = tx_quit.send(ClientCommand::QuitApp);
                }),
                ..Default::default()
            }),
        ]
    }
}

#[cfg(target_os = "linux")]
pub fn start_tray(cmd_tx: Sender<ClientCommand>) {
    let tray = ZeroNodeTray {
        status: TrayStatus::default(),
        cmd_tx,
    };
    let spawn_on = BACKEND_RT.get().cloned();
    std::thread::Builder::new()
        .name("zn-ksni-tray".into())
        .spawn(move || {
            let fut = async move {
                match tray.spawn().await {
                    Ok(handle) => {
                        let _ = TRAY_HANDLE.set(handle);
                        tracing::info!("ksni StatusNotifierItem tray active (no GTK)");
                    }
                    Err(e) => {
                        tracing::warn!("ksni tray unavailable: {e}");
                    }
                }
            };
            if let Some(rt) = spawn_on {
                rt.spawn(fut);
            } else if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(fut);
            }
        })
        .ok();
}

#[cfg(target_os = "linux")]
pub fn is_available() -> bool {
    TRAY_HANDLE.get().is_some()
}

#[cfg(target_os = "linux")]
pub fn notify_status(snapshot: &ClientSnapshot) {
    let Some(handle) = TRAY_HANDLE.get().cloned() else {
        return;
    };
    let status = derive_status(snapshot);
    let last_lock = LAST_KEY.get_or_init(|| Mutex::new(String::new()));
    if let Ok(mut last) = last_lock.lock() {
        let key = format!("{}|{}", status.color_key, status.tooltip);
        if *last == key {
            return;
        }
        *last = key;
    }
    if let Some(rt) = BACKEND_RT.get() {
        rt.spawn(async move {
            let _ = handle
                .update(|tray| {
                    tray.status = status;
                })
                .await;
        });
    }
}

#[cfg(target_os = "linux")]
fn derive_status(snapshot: &ClientSnapshot) -> TrayStatus {
    match snapshot.active_connection.as_ref() {
        Some(conn) if conn.phase == ConnectionPhase::Connected => {
            let proto = if conn.server_id == "tor_local" {
                "Tor"
            } else if conn.server_id.starts_with("ovpn_") {
                "OpenVPN"
            } else if conn.server_id.starts_with("wg_") {
                "WireGuard"
            } else if conn.server_id.starts_with("pptp_") {
                "PPTP"
            } else if conn.server_id.starts_with("outline_") {
                "Outline"
            } else if conn.server_id.starts_with("proxy_") {
                "Proxy"
            } else {
                "VPN"
            };
            let extra = if conn.server_id == "tor_local" && snapshot.tor_system_route_active {
                " — System"
            } else if conn.server_id == "tor_local" {
                " — SOCKS"
            } else {
                ""
            };
            TrayStatus {
                tooltip: format!("ZeroNode VPN — {proto} Connected{extra}"),
                color_key: proto.to_ascii_lowercase(),
                status_label: format!("● {proto} Connected{extra}"),
            }
        }
        Some(conn) if conn.phase == ConnectionPhase::Connecting => TrayStatus {
            tooltip: String::from("ZeroNode VPN — Connecting..."),
            color_key: String::from("connecting"),
            status_label: String::from("◐ Connecting..."),
        },
        _ => TrayStatus::default(),
    }
}

#[cfg(target_os = "linux")]
fn cached_tray_pixmap(color_key: &str) -> Vec<ksni::Icon> {
    let cache = ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(v) = guard.get(color_key) {
            return v.clone();
        }
    }
    let built = render_tray_icon(color_key);
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 16 {
            guard.clear();
        }
        guard.insert(color_key.to_string(), built.clone());
    }
    built
}

#[cfg(target_os = "linux")]
fn render_tray_icon(color_key: &str) -> Vec<ksni::Icon> {
    let raw = include_bytes!("../../../assets/icon.png");
    let Ok(decoded) = image::load_from_memory(raw) else {
        return Vec::new();
    };
    let mut img = image::imageops::resize(
        &decoded.to_rgba8(),
        24,
        24,
        image::imageops::FilterType::Triangle,
    );
    let (w, h) = (img.width() as i32, img.height() as i32);
    let dot: Option<[u8; 3]> = match color_key {
        "tor" => Some([168, 85, 247]),
        "openvpn" | "wireguard" | "outline" | "pptp" | "proxy" | "vpn" => Some([0, 255, 127]),
        "connecting" => Some([255, 180, 60]),
        _ => None,
    };
    if let Some([dr, dg, db]) = dot {
        let cx = (w - 7) as f32;
        let cy = (h - 7) as f32;
        for y in 0..h {
            for x in 0..w {
                let dx = x as f32 - cx;
                let dy = y as f32 - cy;
                let dist = (dx * dx + dy * dy).sqrt();
                if dist <= 5.6 {
                    img.put_pixel(x as u32, y as u32, image::Rgba([dr, dg, db, 255]));
                } else if dist <= 7.1 {
                    img.put_pixel(x as u32, y as u32, image::Rgba([10, 14, 20, 255]));
                }
            }
        }
    }
    // StatusNotifierItem expects network byte order ARGB32
    let mut argb = Vec::with_capacity((w * h * 4) as usize);
    for p in img.pixels() {
        let [r, g, b, a] = p.0;
        argb.push(a);
        argb.push(r);
        argb.push(g);
        argb.push(b);
    }
    vec![ksni::Icon {
        width: w,
        height: h,
        data: argb,
    }]
}


#[cfg(target_os = "linux")]
fn status_dot_png(color_key: &str) -> Vec<u8> {
    let (r, g, b) = match color_key {
        "tor" => (168u8, 85u8, 247u8),
        "connecting" => (255, 180, 60),
        "disconnected" => (140, 140, 140),
        _ => (0, 255, 127),
    };
    let (size, cx, cy) = (16i32, 7.5f32, 7.5f32);
    let mut img = image::RgbaImage::new(size as u32, size as u32);
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist <= 6.4 {
                img.put_pixel(x as u32, y as u32, image::Rgba([r, g, b, 255]));
            } else if dist <= 7.4 {
                // soft transparent alpha edge for anti-aliasing
                let a = ((7.4 - dist).clamp(0.0, 1.0) * 255.0) as u8;
                img.put_pixel(x as u32, y as u32, image::Rgba([r, g, b, a]));
            }
        }
    }
    let mut buf = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut buf);
    if image::DynamicImage::ImageRgba8(img)
        .write_to(&mut cursor, image::ImageFormat::Png)
        .is_err()
    {
        return Vec::new();
    }
    buf
}
