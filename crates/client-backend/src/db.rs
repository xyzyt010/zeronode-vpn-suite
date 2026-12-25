use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::PathBuf;
use vpn_suite_core::model::TorExitInfo;

#[derive(Clone, Debug, Default)]
pub struct OvpnConfig {
    pub id: i64,
    pub name: String,
    pub content: String,
    pub country_code: Option<String>,
    pub fail_count: i32,
    /// Primary remote host from the profile (`remote` directive).
    pub remote_host: Option<String>,
    pub remote_port: Option<u16>,
    pub proto: Option<String>,
    /// Resolved A/AAAA for remote_host (may equal remote_host if already an IP).
    pub resolved_ip: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub as_name: Option<String>,
    pub timezone: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub cipher: Option<String>,
    pub auth: Option<String>,
}

impl OvpnConfig {
    /// Structured location view for the UI (mirrors Tor exit card fields).
    pub fn location_info(&self) -> TorExitInfo {
        TorExitInfo {
            ip: self
                .resolved_ip
                .clone()
                .or_else(|| self.remote_host.clone())
                .unwrap_or_default(),
            ipv6: String::new(),
            country_code: self.country_code.clone().unwrap_or_default(),
            country: self.country.clone().unwrap_or_default(),
            region_code: String::new(),
            region: self.region.clone().unwrap_or_default(),
            city: self.city.clone().unwrap_or_default(),
            zip: String::new(),
            lat: self.lat.unwrap_or(0.0),
            lon: self.lon.unwrap_or(0.0),
            timezone: self.timezone.clone().unwrap_or_default(),
            isp: self.isp.clone().unwrap_or_default(),
            org: self.org.clone().unwrap_or_default(),
            as_name: self.as_name.clone().unwrap_or_default(),
        }
    }

    pub fn endpoint_label(&self) -> String {
        match (&self.remote_host, self.remote_port) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.clone(),
            _ => String::from("OpenVPN profile"),
        }
    }
}

/// App paths isolated through Tor SOCKS5 (launch-through-proxy list).
#[derive(Clone, Debug)]
pub struct TorIsolatedApp {
    pub id: i64,
    pub name: String,
    pub path: String,
    pub enabled: bool,
}

pub fn get_db_path() -> Result<PathBuf> {
    let mut path = vpn_suite_core::app_paths::client_paths()?.base_dir;
    path.push("client_db.sqlite");
    Ok(path)
}

pub fn init_db() -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS ovpn_configs (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            content TEXT NOT NULL,
            country_code TEXT,
            fail_count INTEGER NOT NULL DEFAULT 0
        )",
        [],
    )?;
    // Additive migrations for structured OpenVPN server details.
    for (col, decl) in [
        ("remote_host", "TEXT"),
        ("remote_port", "INTEGER"),
        ("proto", "TEXT"),
        ("resolved_ip", "TEXT"),
        ("city", "TEXT"),
        ("region", "TEXT"),
        ("country", "TEXT"),
        ("isp", "TEXT"),
        ("org", "TEXT"),
        ("as_name", "TEXT"),
        ("timezone", "TEXT"),
        ("lat", "REAL"),
        ("lon", "REAL"),
        ("cipher", "TEXT"),
        ("auth", "TEXT"),
    ] {
        let _ = conn.execute(
            &format!("ALTER TABLE ovpn_configs ADD COLUMN {col} {decl}"),
            [],
        );
    }

    conn.execute(
        "CREATE TABLE IF NOT EXISTS tor_isolated_apps (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            path TEXT NOT NULL UNIQUE,
            enabled INTEGER NOT NULL DEFAULT 1
        )",
        [],
    )?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS client_prefs (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )",
        [],
    )?;
    ensure_protocol_tables(&conn)?;
    Ok(())
}

fn map_ovpn_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OvpnConfig> {
    Ok(OvpnConfig {
        id: row.get(0)?,
        name: row.get(1)?,
        content: row.get(2)?,
        country_code: row.get(3)?,
        fail_count: row.get(4)?,
        remote_host: row.get(5)?,
        remote_port: row.get::<_, Option<i64>>(6)?.map(|v| v as u16),
        proto: row.get(7)?,
        resolved_ip: row.get(8)?,
        city: row.get(9)?,
        region: row.get(10)?,
        country: row.get(11)?,
        isp: row.get(12)?,
        org: row.get(13)?,
        as_name: row.get(14)?,
        timezone: row.get(15)?,
        lat: row.get(16)?,
        lon: row.get(17)?,
        cipher: row.get(18)?,
        auth: row.get(19)?,
    })
}

const OVPN_SELECT: &str = "SELECT id, name, content, country_code, fail_count,
    remote_host, remote_port, proto, resolved_ip, city, region, country,
    isp, org, as_name, timezone, lat, lon, cipher, auth
    FROM ovpn_configs";

pub fn add_ovpn_config(name: &str, content: &str, country_code: Option<&str>) -> Result<i64> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "INSERT INTO ovpn_configs (name, content, country_code, fail_count) VALUES (?1, ?2, ?3, 0)",
        params![name, content, country_code],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn add_ovpn_config_full(cfg: &OvpnConfig) -> Result<i64> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "INSERT INTO ovpn_configs (
            name, content, country_code, fail_count,
            remote_host, remote_port, proto, resolved_ip,
            city, region, country, isp, org, as_name, timezone, lat, lon,
            cipher, auth
        ) VALUES (
            ?1, ?2, ?3, 0,
            ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18
        )",
        params![
            cfg.name,
            cfg.content,
            cfg.country_code,
            cfg.remote_host,
            cfg.remote_port.map(|p| p as i64),
            cfg.proto,
            cfg.resolved_ip,
            cfg.city,
            cfg.region,
            cfg.country,
            cfg.isp,
            cfg.org,
            cfg.as_name,
            cfg.timezone,
            cfg.lat,
            cfg.lon,
            cfg.cipher,
            cfg.auth,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn get_ovpn_configs() -> Result<Vec<OvpnConfig>> {
    let conn = Connection::open(get_db_path()?)?;
    let mut stmt = conn.prepare(OVPN_SELECT)?;
    let config_iter = stmt.query_map([], map_ovpn_row)?;
    let mut configs = Vec::new();
    for config in config_iter {
        configs.push(config?);
    }
    Ok(configs)
}

pub fn get_ovpn_config(id: i64) -> Result<Option<OvpnConfig>> {
    let conn = Connection::open(get_db_path()?)?;
    let mut stmt = conn.prepare(&format!("{OVPN_SELECT} WHERE id = ?1"))?;
    let row = stmt
        .query_row(params![id], map_ovpn_row)
        .optional()?;
    Ok(row)
}

pub fn update_ovpn_country(id: i64, country_code: &str) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "UPDATE ovpn_configs SET country_code = ?1 WHERE id = ?2",
        params![country_code, id],
    )?;
    Ok(())
}

pub fn update_ovpn_location(id: i64, info: &TorExitInfo, remote_host: Option<&str>, remote_port: Option<u16>, proto: Option<&str>, cipher: Option<&str>, auth: Option<&str>) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "UPDATE ovpn_configs SET
            country_code = ?1,
            resolved_ip = ?2,
            city = ?3,
            region = ?4,
            country = ?5,
            isp = ?6,
            org = ?7,
            as_name = ?8,
            timezone = ?9,
            lat = ?10,
            lon = ?11,
            remote_host = COALESCE(?12, remote_host),
            remote_port = COALESCE(?13, remote_port),
            proto = COALESCE(?14, proto),
            cipher = COALESCE(?15, cipher),
            auth = COALESCE(?16, auth)
         WHERE id = ?17",
        params![
            if info.country_code.is_empty() {
                None
            } else {
                Some(info.country_code.as_str())
            },
            if info.ip.is_empty() { None } else { Some(info.ip.as_str()) },
            if info.city.is_empty() { None } else { Some(info.city.as_str()) },
            if info.region.is_empty() { None } else { Some(info.region.as_str()) },
            if info.country.is_empty() { None } else { Some(info.country.as_str()) },
            if info.isp.is_empty() { None } else { Some(info.isp.as_str()) },
            if info.org.is_empty() { None } else { Some(info.org.as_str()) },
            if info.as_name.is_empty() { None } else { Some(info.as_name.as_str()) },
            if info.timezone.is_empty() { None } else { Some(info.timezone.as_str()) },
            info.lat,
            info.lon,
            remote_host,
            remote_port.map(|p| p as i64),
            proto,
            cipher,
            auth,
            id,
        ],
    )?;
    Ok(())
}

pub fn increment_ovpn_fail_count(id: i64) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "UPDATE ovpn_configs SET fail_count = fail_count + 1 WHERE id = ?1",
        params![id],
    )?;
    let mut stmt = conn.prepare("SELECT fail_count FROM ovpn_configs WHERE id = ?1")?;
    let fail_count: i32 = stmt.query_row(params![id], |row| row.get(0))?;
    if fail_count > 5 {
        conn.execute("DELETE FROM ovpn_configs WHERE id = ?1", params![id])?;
    }
    Ok(())
}

pub fn delete_ovpn_config(id: i64) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute("DELETE FROM ovpn_configs WHERE id = ?1", params![id])?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Prefs cache (efficiency plan B4): every snapshot publish used to open the
// SQLite file ~10 times; the tick loops added more. All prefs reads/writes
// funnel through get_pref/set_pref, so one write-through in-memory cache
// removes every per-publish open. The whole table is (re)loaded at most once
// per PREF_RELOAD_SECS — that also picks up writes from another instance.
// ---------------------------------------------------------------------------

struct PrefCache {
    map: std::collections::HashMap<String, Option<String>>,
    fully_loaded: bool,
    loaded_unix: u64,
}

static PREF_CACHE: std::sync::OnceLock<std::sync::Mutex<PrefCache>> = std::sync::OnceLock::new();
const PREF_RELOAD_SECS: u64 = 30;

fn pref_cache() -> &'static std::sync::Mutex<PrefCache> {
    PREF_CACHE.get_or_init(|| {
        std::sync::Mutex::new(PrefCache {
            map: std::collections::HashMap::new(),
            fully_loaded: false,
            loaded_unix: 0,
        })
    })
}

fn db_unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_all_prefs() -> Result<std::collections::HashMap<String, Option<String>>> {
    let conn = Connection::open(get_db_path()?)?;
    let mut stmt = conn.prepare("SELECT key, value FROM client_prefs")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut map = std::collections::HashMap::new();
    for row in rows {
        let (k, v) = row?;
        map.insert(k, Some(v));
    }
    Ok(map)
}

pub fn get_pref(key: &str) -> Result<Option<String>> {
    let now = db_unix_now();
    let mut guard = pref_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !guard.fully_loaded || now.saturating_sub(guard.loaded_unix) >= PREF_RELOAD_SECS {
        guard.map = load_all_prefs()?;
        guard.fully_loaded = true;
        guard.loaded_unix = now;
    }
    Ok(guard.map.get(key).cloned().flatten())
}

pub fn set_pref(key: &str, value: &str) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "INSERT INTO client_prefs (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    // Write-through: our own writes are visible to every reader instantly.
    if let Ok(mut guard) = pref_cache().lock() {
        guard.map.insert(key.to_string(), Some(value.to_string()));
    }
    Ok(())
}

pub fn get_selected_ovpn_id() -> Option<i64> {
    get_pref("selected_ovpn_id")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
}

pub fn set_selected_ovpn_id(id: Option<i64>) {
    let _ = match id {
        Some(id) => set_pref("selected_ovpn_id", &id.to_string()),
        None => set_pref("selected_ovpn_id", ""),
    };
}

pub fn get_tor_isolation_mode() -> String {
    get_pref("tor_isolation_mode")
        .ok()
        .flatten()
        .unwrap_or_else(|| String::from("system"))
}

pub fn set_tor_isolation_mode(mode: &str) {
    let _ = set_pref("tor_isolation_mode", mode);
}

pub fn add_tor_isolated_app(name: &str, path: &str) -> Result<i64> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "INSERT INTO tor_isolated_apps (name, path, enabled) VALUES (?1, ?2, 1)
         ON CONFLICT(path) DO UPDATE SET name = excluded.name, enabled = 1",
        params![name, path],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn list_tor_isolated_apps() -> Result<Vec<TorIsolatedApp>> {
    let conn = Connection::open(get_db_path()?)?;
    let mut stmt =
        conn.prepare("SELECT id, name, path, enabled FROM tor_isolated_apps ORDER BY name")?;
    let iter = stmt.query_map([], |row| {
        Ok(TorIsolatedApp {
            id: row.get(0)?,
            name: row.get(1)?,
            path: row.get(2)?,
            enabled: row.get::<_, i64>(3)? != 0,
        })
    })?;
    let mut out = Vec::new();
    for a in iter {
        out.push(a?);
    }
    Ok(out)
}

pub fn set_tor_isolated_app_enabled(id: i64, enabled: bool) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "UPDATE tor_isolated_apps SET enabled = ?1 WHERE id = ?2",
        params![if enabled { 1 } else { 0 }, id],
    )?;
    Ok(())
}

pub fn delete_tor_isolated_app(id: i64) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute("DELETE FROM tor_isolated_apps WHERE id = ?1", params![id])?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Multi-protocol profile store (WireGuard / PPTP / Outline)
// ---------------------------------------------------------------------------

pub fn get_selected_vpn_protocol() -> vpn_suite_core::model::VpnUiProtocol {
    get_pref("selected_vpn_protocol")
        .ok()
        .flatten()
        .map(|s| vpn_suite_core::model::VpnUiProtocol::from_pref(&s))
        .unwrap_or_default()
}

pub fn set_selected_vpn_protocol(p: vpn_suite_core::model::VpnUiProtocol) {
    let _ = set_pref("selected_vpn_protocol", p.as_pref());
}

// ---------------------------------------------------------------------------
// Split tunneling prefs (master switch, mode, selected app exe basenames)
// ---------------------------------------------------------------------------

pub fn get_split_enabled() -> bool {
    get_pref("split_enabled")
        .ok()
        .flatten()
        .map(|s| s == "1")
        .unwrap_or(false)
}

pub fn set_split_enabled(on: bool) {
    let _ = set_pref("split_enabled", if on { "1" } else { "0" });
}

/// `"only"` (default) or `"except"`.
pub fn get_split_mode() -> String {
    get_pref("split_mode")
        .ok()
        .flatten()
        .filter(|s| s == "only" || s == "except")
        .unwrap_or_else(|| String::from("only"))
}

pub fn set_split_mode(mode: &str) {
    let mode = if mode == "except" { "except" } else { "only" };
    let _ = set_pref("split_mode", mode);
}

/// Selected app exe basenames, stored as a JSON array string.
pub fn get_split_apps() -> Vec<String> {
    get_pref("split_apps")
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default()
}

pub fn set_split_apps(apps: &[String]) {
    let s = serde_json::to_string(apps).unwrap_or_else(|_| String::from("[]"));
    let _ = set_pref("split_apps", &s);
}

// ---------------------------------------------------------------------------
// Tor bridges prefs (bridges toggle, transport kind, user obfs4 lines)
// ---------------------------------------------------------------------------

/// Bridges master switch. Default OFF (direct guard connection).
pub fn get_tor_bridges_enabled() -> bool {
    get_pref("tor_bridges_enabled")
        .ok()
        .flatten()
        .map(|s| s == "1")
        .unwrap_or(false)
}

pub fn set_tor_bridges_enabled(on: bool) {
    let _ = set_pref("tor_bridges_enabled", if on { "1" } else { "0" });
}

/// `"snowflake"` (default, built in) or `"obfs4"` (user-supplied lines).
pub fn get_tor_bridge_kind() -> String {
    get_pref("tor_bridge_kind")
        .ok()
        .flatten()
        .filter(|s| s == "snowflake" || s == "obfs4")
        .unwrap_or_else(|| String::from("snowflake"))
}

pub fn set_tor_bridge_kind(kind: &str) {
    let kind = if kind == "obfs4" { "obfs4" } else { "snowflake" };
    let _ = set_pref("tor_bridge_kind", kind);
}

/// Raw multiline obfs4 bridge text pasted by the user.
pub fn get_tor_obfs4_bridges() -> String {
    get_pref("tor_obfs4_bridges").ok().flatten().unwrap_or_default()
}

pub fn set_tor_obfs4_bridges(text: &str) {
    let _ = set_pref("tor_obfs4_bridges", text);
}

// ---------------------------------------------------------------------------
// Tor exit-country forcing: "" = worldwide, else "nl"|"de"|"us"|"ca"|"in"
// ---------------------------------------------------------------------------

/// Tor exit-country forcing. Empty = worldwide (default).
pub fn get_tor_exit_country() -> String {
    get_pref("tor_exit_country")
        .ok()
        .flatten()
        .map(|s| s.to_lowercase())
        .filter(|s| matches!(s.as_str(), "nl" | "de" | "us" | "ca" | "in"))
        .unwrap_or_default()
}

pub fn set_tor_exit_country(cc: &str) {
    let cc = cc.to_lowercase();
    let cc = if matches!(cc.as_str(), "nl" | "de" | "us" | "ca" | "in") {
        cc
    } else {
        String::new()
    };
    let _ = set_pref("tor_exit_country", &cc);
}

// ---------------------------------------------------------------------------
// Offline IP-database addon (DB-IP City Lite + ASN, in-app install)
// ---------------------------------------------------------------------------

/// Addon master toggle. Default OFF — online APIs only until installed.
pub fn get_ipdb_enabled() -> bool {
    get_pref("ipdb_enabled")
        .ok()
        .flatten()
        .map(|s| s == "1")
        .unwrap_or(false)
}

pub fn set_ipdb_enabled(on: bool) {
    let _ = set_pref("ipdb_enabled", if on { "1" } else { "0" });
}

// ---------------------------------------------------------------------------
// Connection-geolocation map layer (globe pins, rescan interval)
// ---------------------------------------------------------------------------

/// Map-layer master switch. Default ON — one cheap socket snapshot per
/// interval, geo cached per IP, online lookups budgeted.
pub fn get_conn_geo_enabled() -> bool {
    get_pref("conn_geo_enabled")
        .ok()
        .flatten()
        .map(|s| s != "0")
        .unwrap_or(true)
}

pub fn set_conn_geo_enabled(on: bool) {
    let _ = set_pref("conn_geo_enabled", if on { "1" } else { "0" });
}

/// Live mode: scan whenever the connection set changes (≈10 s floor) instead
/// of waiting for the interval. Default on — that is what makes new
/// connections appear quickly.
pub fn get_conn_geo_live() -> bool {
    get_pref("conn_geo_live")
        .ok()
        .flatten()
        .map(|s| s == "1")
        .unwrap_or(true)
}

pub fn set_conn_geo_live(on: bool) {
    let _ = set_pref("conn_geo_live", if on { "1" } else { "0" });
}

/// Rescan interval in minutes. Default 5, clamped 1–120.
pub fn get_conn_geo_interval_min() -> u64 {
    get_pref("conn_geo_interval_min")
        .ok()
        .flatten()
        .and_then(|s| s.parse::<u64>().ok())
        .map(|m| m.clamp(1, 120))
        .unwrap_or(5)
}

pub fn set_conn_geo_interval_min(min: u64) {
    let _ = set_pref("conn_geo_interval_min", &min.clamp(1, 120).to_string());
}

/// Map base style: "builtin" (default, offline vector), "globe" (3D orthographic),
/// "dark"|"street"|"satellite"|"esri"|"nasa"|"terrain" (free raster tiles, no key),
/// or "cesium"|"cesium_labels"|"cesium_road" (Cesium ion → Bing imagery, needs
/// `cesium_access_token`).
pub fn get_map_style() -> String {
    get_pref("map_style")
        .ok()
        .flatten()
        .filter(|s| {
            matches!(
                s.as_str(),
                "builtin"
                    | "globe"
                    | "dark"
                    | "street"
                    | "satellite"
                    | "esri"
                    | "nasa"
                    | "terrain"
                    | "cesium"
                    | "cesium_labels"
                    | "cesium_road"
            )
        })
        .unwrap_or_else(|| String::from("builtin"))
}

pub fn set_map_style(style: &str) {
    let style = match style {
        "globe" | "dark" | "street" | "satellite" | "esri" | "nasa" | "terrain"
        | "cesium" | "cesium_labels" | "cesium_road" => style,
        _ => "builtin",
    };
    let _ = set_pref("map_style", style);
}

/// Cesium ion access token (user-supplied, stored locally like obfs4 bridge
/// text). Used to resolve Bing Aerial/Aerial-with-labels/Road imagery via the
/// Cesium ion asset endpoint API. Empty = not configured.
pub fn get_cesium_token() -> String {
    get_pref("cesium_access_token")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn set_cesium_token(token: &str) {
    let _ = set_pref("cesium_access_token", token.trim());
}

/// UI theme id: "ember" (default), "midnight", "oled", "nord", "violet", "daylight".
pub fn get_theme() -> String {
    get_pref("ui_theme")
        .ok()
        .flatten()
        .filter(|s| matches!(s.as_str(), "ember" | "midnight" | "oled" | "nord" | "violet" | "daylight" | "custom"))
        .unwrap_or_else(|| String::from("ember"))
}

pub fn set_theme(theme: &str) {
    let theme = match theme {
        "midnight" | "oled" | "nord" | "violet" | "daylight" | "custom" => theme,
        _ => "ember",
    };
    let _ = set_pref("ui_theme", theme);
}

fn clean_hex(s: &str, fallback: &str) -> String {
    let t = s.trim();
    let h = t.strip_prefix('#').unwrap_or(t);
    if h.len() == 6 && h.chars().all(|c| c.is_ascii_hexdigit()) {
        format!("#{}", h.to_ascii_lowercase())
    } else {
        fallback.to_string()
    }
}

/// Custom theme slots: [background, surface, text, accent] as #rrggbb.
pub fn get_custom_theme() -> [String; 4] {
    let get = |key: &str, fallback: &str| -> String {
        get_pref(key)
            .ok()
            .flatten()
            .map(|v| clean_hex(&v, fallback))
            .unwrap_or_else(|| fallback.to_string())
    };
    [
        get("ui_custom_bg", "#1c1c1c"),
        get("ui_custom_surface", "#262626"),
        get("ui_custom_text", "#ffffff"),
        get("ui_custom_accent", "#60a5fa"),
    ]
}

pub fn set_custom_theme_slot(slot: &str, value: &str) {
    let (key, fallback) = match slot {
        "bg" => ("ui_custom_bg", "#1c1c1c"),
        "surface" => ("ui_custom_surface", "#262626"),
        "text" => ("ui_custom_text", "#ffffff"),
        "accent" => ("ui_custom_accent", "#60a5fa"),
        _ => return,
    };
    let clean = clean_hex(value, fallback);
    let _ = set_pref(key, &clean);
}

/// Browser engine policy lock (Firefox DNSOverHTTPS Locked off; Chrome/
/// Brave DnsOverHttpsMode=off). Default OFF: opt-in, helper-owned files.
pub fn get_browser_policy() -> bool {
    get_pref("browser_policy")
        .ok()
        .flatten()
        .map(|s| s == "1")
        .unwrap_or(false)
}

pub fn set_browser_policy(on: bool) {
    let _ = set_pref("browser_policy", if on { "1" } else { "0" });
}

/// DNS-answer domain attribution (local forwarder). Default ON: it binds
/// 127.0.0.1:53 when admin, else stays down with an honest status and the
/// scanner falls back to reverse-DNS only.
pub fn get_conn_dns_enabled() -> bool {
    get_pref("conn_dns_enabled")
        .ok()
        .flatten()
        .map(|s| s != "0")
        .unwrap_or(true)
}

pub fn set_conn_dns_enabled(on: bool) {
    let _ = set_pref("conn_dns_enabled", if on { "1" } else { "0" });
}

// ---------------------------------------------------------------------------
// Direct DNS (our own resolver + user-selectable provider)
// ---------------------------------------------------------------------------

/// Resolver provider id (`cloudflare`, `google`, … or `system`). Default
/// Cloudflare — encrypted by default, like the user asked for.
pub fn get_dns_provider() -> String {
    get_pref("dns_provider")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| String::from("cloudflare"))
}

pub fn set_dns_provider(provider: &str) {
    let _ = set_pref("dns_provider", provider.trim());
}

/// Encrypted transport (DoH) where the provider supports it. Default ON.
pub fn get_dns_encrypted() -> bool {
    get_pref("dns_encrypted")
        .ok()
        .flatten()
        .map(|s| s != "0")
        .unwrap_or(true)
}

pub fn set_dns_encrypted(on: bool) {
    let _ = set_pref("dns_encrypted", if on { "1" } else { "0" });
}

/// Custom server list (newline separated).
pub fn get_dns_custom() -> String {
    get_pref("dns_custom").ok().flatten().unwrap_or_default()
}

pub fn set_dns_custom(list: &str) {
    let _ = set_pref("dns_custom", list);
}

/// Take over the system resolver (port 53 → our resolver). Default OFF:
/// the user turns it on when they want ZeroNode to own DNS.
pub fn get_dns_takeover() -> bool {
    get_pref("dns_takeover")
        .ok()
        .flatten()
        .map(|s| s == "1")
        .unwrap_or(false)
}

pub fn set_dns_takeover(on: bool) {
    let _ = set_pref("dns_takeover", if on { "1" } else { "0" });
}

/// Keep browsers from resolving names with their own secure resolver
/// (Chromium "Secure DNS", Firefox TRR, DNS-over-TLS).
///
/// Off by default: blocking a user's encrypted DNS is a policy decision.
/// When on, the helper drops DoH/DoT to the public resolvers and the
/// resolver denies the secure-DNS canary, so browser lookups reach the
/// system resolver — which is us — and every browser connection gets its
/// real hostname (Portmaster's "prevent bypassing" behaviour).
pub fn get_dns_block_secure_dns() -> bool {
    get_pref("dns_block_secure_dns")
        .ok()
        .flatten()
        .map(|s| s == "1")
        .unwrap_or(false)
}

pub fn set_dns_block_secure_dns(on: bool) {
    let _ = set_pref("dns_block_secure_dns", if on { "1" } else { "0" });
}

// ---------------------------------------------------------------------------
// Auto IP lookup (Your-IP card refresh cadence, settings-driven)
// ---------------------------------------------------------------------------

/// Master switch. Default ON — replaces the old hardcoded 5-min refresh.
pub fn get_auto_ip_enabled() -> bool {
    get_pref("auto_ip_enabled")
        .ok()
        .flatten()
        .map(|s| s != "0")
        .unwrap_or(true)
}

pub fn set_auto_ip_enabled(on: bool) {
    let _ = set_pref("auto_ip_enabled", if on { "1" } else { "0" });
}

/// Refresh interval in minutes. Default 5, clamped 1–120.
pub fn get_auto_ip_interval_min() -> u64 {
    get_pref("auto_ip_interval_min")
        .ok()
        .flatten()
        .and_then(|s| s.parse::<u64>().ok())
        .map(|m| m.clamp(1, 120))
        .unwrap_or(5)
}

pub fn set_auto_ip_interval_min(min: u64) {
    let _ = set_pref("auto_ip_interval_min", &min.clamp(1, 120).to_string());
}

/// Lookup once at startup. Default ON.
pub fn get_auto_ip_on_startup() -> bool {
    get_pref("auto_ip_on_startup")
        .ok()
        .flatten()
        .map(|s| s != "0")
        .unwrap_or(true)
}

pub fn set_auto_ip_on_startup(on: bool) {
    let _ = set_pref("auto_ip_on_startup", if on { "1" } else { "0" });
}

fn ensure_protocol_tables(conn: &Connection) -> Result<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS wg_configs (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            content TEXT NOT NULL,
            endpoint TEXT,
            public_key TEXT,
            address TEXT,
            country_code TEXT,
            resolved_ip TEXT,
            city TEXT,
            region TEXT,
            country TEXT,
            isp TEXT,
            lat REAL,
            lon REAL
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS pptp_configs (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            host TEXT NOT NULL,
            port INTEGER NOT NULL DEFAULT 1723,
            username TEXT NOT NULL,
            password TEXT NOT NULL DEFAULT '',
            domain TEXT NOT NULL DEFAULT '',
            country_code TEXT,
            resolved_ip TEXT,
            city TEXT,
            region TEXT,
            country TEXT,
            lat REAL,
            lon REAL
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS outline_configs (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            access_key TEXT NOT NULL,
            method TEXT,
            host TEXT,
            port INTEGER,
            country_code TEXT,
            resolved_ip TEXT,
            city TEXT,
            region TEXT,
            country TEXT,
            lat REAL,
            lon REAL
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS proxy_configs (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL DEFAULT 'socks5',
            address TEXT NOT NULL,
            host TEXT,
            port INTEGER,
            username TEXT,
            country_code TEXT,
            resolved_ip TEXT,
            city TEXT,
            region TEXT,
            country TEXT,
            lat REAL,
            lon REAL
        )",
        [],
    )?;
    Ok(())
}

/// Call from init_db (and safe to re-call).
pub fn migrate_protocol_tables() -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)
}

// --- WireGuard profiles ----------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct WgConfig {
    pub id: i64,
    pub name: String,
    pub content: String,
    pub endpoint: Option<String>,
    pub public_key: Option<String>,
    pub address: Option<String>,
    pub country_code: Option<String>,
    pub resolved_ip: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub isp: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

impl WgConfig {
    pub fn location_info(&self) -> TorExitInfo {
        TorExitInfo {
            ip: self
                .resolved_ip
                .clone()
                .or_else(|| {
                    self.endpoint
                        .as_ref()
                        .and_then(|e| e.rsplit_once(':').map(|(h, _)| h.to_string()))
                })
                .unwrap_or_default(),
            ipv6: String::new(),
            country_code: self.country_code.clone().unwrap_or_default(),
            country: self.country.clone().unwrap_or_default(),
            region_code: String::new(),
            region: self.region.clone().unwrap_or_default(),
            city: self.city.clone().unwrap_or_default(),
            zip: String::new(),
            lat: self.lat.unwrap_or(0.0),
            lon: self.lon.unwrap_or(0.0),
            timezone: String::new(),
            isp: self.isp.clone().unwrap_or_default(),
            org: String::new(),
            as_name: String::new(),
        }
    }

    pub fn endpoint_label(&self) -> String {
        self.endpoint
            .clone()
            .unwrap_or_else(|| String::from("WireGuard profile"))
    }
}

fn map_wg_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WgConfig> {
    Ok(WgConfig {
        id: row.get(0)?,
        name: row.get(1)?,
        content: row.get(2)?,
        endpoint: row.get(3)?,
        public_key: row.get(4)?,
        address: row.get(5)?,
        country_code: row.get(6)?,
        resolved_ip: row.get(7)?,
        city: row.get(8)?,
        region: row.get(9)?,
        country: row.get(10)?,
        isp: row.get(11)?,
        lat: row.get(12)?,
        lon: row.get(13)?,
    })
}

const WG_SELECT: &str = "SELECT id, name, content, endpoint, public_key, address,
    country_code, resolved_ip, city, region, country, isp, lat, lon FROM wg_configs";

pub fn add_wg_config(cfg: &WgConfig) -> Result<i64> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    conn.execute(
        "INSERT INTO wg_configs (name, content, endpoint, public_key, address,
            country_code, resolved_ip, city, region, country, isp, lat, lon)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![
            cfg.name,
            cfg.content,
            cfg.endpoint,
            cfg.public_key,
            cfg.address,
            cfg.country_code,
            cfg.resolved_ip,
            cfg.city,
            cfg.region,
            cfg.country,
            cfg.isp,
            cfg.lat,
            cfg.lon,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn get_wg_configs() -> Result<Vec<WgConfig>> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    let mut stmt = conn.prepare(WG_SELECT)?;
    let iter = stmt.query_map([], map_wg_row)?;
    let mut out = Vec::new();
    for r in iter {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_wg_config(id: i64) -> Result<Option<WgConfig>> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    let mut stmt = conn.prepare(&format!("{WG_SELECT} WHERE id = ?1"))?;
    Ok(stmt.query_row(params![id], map_wg_row).optional()?)
}

pub fn update_wg_location(id: i64, info: &TorExitInfo, resolved_ip: Option<&str>) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "UPDATE wg_configs SET country_code=?1, resolved_ip=COALESCE(?2, resolved_ip),
            city=?3, region=?4, country=?5, isp=?6, lat=?7, lon=?8 WHERE id=?9",
        params![
            if info.country_code.is_empty() {
                None
            } else {
                Some(info.country_code.as_str())
            },
            resolved_ip,
            if info.city.is_empty() {
                None
            } else {
                Some(info.city.as_str())
            },
            if info.region.is_empty() {
                None
            } else {
                Some(info.region.as_str())
            },
            if info.country.is_empty() {
                None
            } else {
                Some(info.country.as_str())
            },
            if info.isp.is_empty() {
                None
            } else {
                Some(info.isp.as_str())
            },
            info.lat,
            info.lon,
            id,
        ],
    )?;
    Ok(())
}

pub fn delete_wg_config(id: i64) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute("DELETE FROM wg_configs WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn get_selected_wg_id() -> Option<i64> {
    get_pref("selected_wg_id")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
}

pub fn set_selected_wg_id(id: Option<i64>) {
    let _ = match id {
        Some(id) => set_pref("selected_wg_id", &id.to_string()),
        None => set_pref("selected_wg_id", ""),
    };
}

// --- PPTP profiles ---------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct PptpConfig {
    pub id: i64,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub domain: String,
    pub country_code: Option<String>,
    pub resolved_ip: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

impl PptpConfig {
    pub fn location_info(&self) -> TorExitInfo {
        TorExitInfo {
            ip: self
                .resolved_ip
                .clone()
                .unwrap_or_else(|| self.host.clone()),
            ipv6: String::new(),
            country_code: self.country_code.clone().unwrap_or_default(),
            country: self.country.clone().unwrap_or_default(),
            region_code: String::new(),
            region: self.region.clone().unwrap_or_default(),
            city: self.city.clone().unwrap_or_default(),
            zip: String::new(),
            lat: self.lat.unwrap_or(0.0),
            lon: self.lon.unwrap_or(0.0),
            timezone: String::new(),
            isp: String::new(),
            org: String::new(),
            as_name: String::new(),
        }
    }

    pub fn endpoint_label(&self) -> String {
        if self.port == 1723 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn to_endpoint(&self) -> vpn_suite_core::pptp::PptpEndpoint {
        vpn_suite_core::pptp::PptpEndpoint {
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            password: self.password.clone(),
            domain: self.domain.clone(),
        }
    }
}

fn map_pptp_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PptpConfig> {
    Ok(PptpConfig {
        id: row.get(0)?,
        name: row.get(1)?,
        host: row.get(2)?,
        port: row.get::<_, i64>(3)? as u16,
        username: row.get(4)?,
        password: row.get(5)?,
        domain: row.get(6)?,
        country_code: row.get(7)?,
        resolved_ip: row.get(8)?,
        city: row.get(9)?,
        region: row.get(10)?,
        country: row.get(11)?,
        lat: row.get(12)?,
        lon: row.get(13)?,
    })
}

const PPTP_SELECT: &str = "SELECT id, name, host, port, username, password, domain,
    country_code, resolved_ip, city, region, country, lat, lon FROM pptp_configs";

pub fn add_pptp_config(cfg: &PptpConfig) -> Result<i64> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    conn.execute(
        "INSERT INTO pptp_configs (name, host, port, username, password, domain,
            country_code, resolved_ip, city, region, country, lat, lon)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![
            cfg.name,
            cfg.host,
            cfg.port as i64,
            cfg.username,
            cfg.password,
            cfg.domain,
            cfg.country_code,
            cfg.resolved_ip,
            cfg.city,
            cfg.region,
            cfg.country,
            cfg.lat,
            cfg.lon,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn get_pptp_configs() -> Result<Vec<PptpConfig>> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    let mut stmt = conn.prepare(PPTP_SELECT)?;
    let iter = stmt.query_map([], map_pptp_row)?;
    let mut out = Vec::new();
    for r in iter {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_pptp_config(id: i64) -> Result<Option<PptpConfig>> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    let mut stmt = conn.prepare(&format!("{PPTP_SELECT} WHERE id = ?1"))?;
    Ok(stmt.query_row(params![id], map_pptp_row).optional()?)
}

pub fn delete_pptp_config(id: i64) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute("DELETE FROM pptp_configs WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn get_selected_pptp_id() -> Option<i64> {
    get_pref("selected_pptp_id")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
}

pub fn set_selected_pptp_id(id: Option<i64>) {
    let _ = match id {
        Some(id) => set_pref("selected_pptp_id", &id.to_string()),
        None => set_pref("selected_pptp_id", ""),
    };
}

// --- Outline profiles ------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct OutlineConfig {
    pub id: i64,
    pub name: String,
    pub access_key: String,
    pub method: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub country_code: Option<String>,
    pub resolved_ip: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

impl OutlineConfig {
    pub fn location_info(&self) -> TorExitInfo {
        TorExitInfo {
            ip: self
                .resolved_ip
                .clone()
                .or_else(|| self.host.clone())
                .unwrap_or_default(),
            ipv6: String::new(),
            country_code: self.country_code.clone().unwrap_or_default(),
            country: self.country.clone().unwrap_or_default(),
            region_code: String::new(),
            region: self.region.clone().unwrap_or_default(),
            city: self.city.clone().unwrap_or_default(),
            zip: String::new(),
            lat: self.lat.unwrap_or(0.0),
            lon: self.lon.unwrap_or(0.0),
            timezone: String::new(),
            isp: String::new(),
            org: String::new(),
            as_name: String::new(),
        }
    }

    pub fn endpoint_label(&self) -> String {
        match (&self.host, self.port) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.clone(),
            _ => String::from("Outline access key"),
        }
    }
}

fn map_outline_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OutlineConfig> {
    Ok(OutlineConfig {
        id: row.get(0)?,
        name: row.get(1)?,
        access_key: row.get(2)?,
        method: row.get(3)?,
        host: row.get(4)?,
        port: row.get::<_, Option<i64>>(5)?.map(|p| p as u16),
        country_code: row.get(6)?,
        resolved_ip: row.get(7)?,
        city: row.get(8)?,
        region: row.get(9)?,
        country: row.get(10)?,
        lat: row.get(11)?,
        lon: row.get(12)?,
    })
}

const OUTLINE_SELECT: &str = "SELECT id, name, access_key, method, host, port,
    country_code, resolved_ip, city, region, country, lat, lon FROM outline_configs";

pub fn add_outline_config(cfg: &OutlineConfig) -> Result<i64> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    conn.execute(
        "INSERT INTO outline_configs (name, access_key, method, host, port,
            country_code, resolved_ip, city, region, country, lat, lon)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![
            cfg.name,
            cfg.access_key,
            cfg.method,
            cfg.host,
            cfg.port.map(|p| p as i64),
            cfg.country_code,
            cfg.resolved_ip,
            cfg.city,
            cfg.region,
            cfg.country,
            cfg.lat,
            cfg.lon,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn get_outline_configs() -> Result<Vec<OutlineConfig>> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    let mut stmt = conn.prepare(OUTLINE_SELECT)?;
    let iter = stmt.query_map([], map_outline_row)?;
    let mut out = Vec::new();
    for r in iter {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_outline_config(id: i64) -> Result<Option<OutlineConfig>> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    let mut stmt = conn.prepare(&format!("{OUTLINE_SELECT} WHERE id = ?1"))?;
    Ok(stmt.query_row(params![id], map_outline_row).optional()?)
}

pub fn update_outline_location(id: i64, info: &TorExitInfo) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "UPDATE outline_configs SET country_code=?1, resolved_ip=?2,
            city=?3, region=?4, country=?5, lat=?6, lon=?7 WHERE id=?8",
        params![
            if info.country_code.is_empty() {
                None
            } else {
                Some(info.country_code.as_str())
            },
            if info.ip.is_empty() {
                None
            } else {
                Some(info.ip.as_str())
            },
            if info.city.is_empty() {
                None
            } else {
                Some(info.city.as_str())
            },
            if info.region.is_empty() {
                None
            } else {
                Some(info.region.as_str())
            },
            if info.country.is_empty() {
                None
            } else {
                Some(info.country.as_str())
            },
            info.lat,
            info.lon,
            id,
        ],
    )?;
    Ok(())
}

pub fn delete_outline_config(id: i64) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute("DELETE FROM outline_configs WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn get_selected_outline_id() -> Option<i64> {
    get_pref("selected_outline_id")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
}

pub fn set_selected_outline_id(id: Option<i64>) {
    let _ = match id {
        Some(id) => set_pref("selected_outline_id", &id.to_string()),
        None => set_pref("selected_outline_id", ""),
    };
}

// --- Proxy profiles (one umbrella, four kinds) ------------------------------

/// Stored proxy profile. `password` is intentionally NOT persisted: it lives
/// only for the session (entered per connect), never in code/binaries/git.
#[derive(Clone, Debug, Default)]
pub struct ProxyConfig {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub address: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub country_code: Option<String>,
    pub resolved_ip: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

impl ProxyConfig {
    pub fn endpoint_label(&self) -> String {
        match (&self.host, self.port) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.clone(),
            _ => self.address.clone(),
        }
    }

    pub fn proxy_kind(&self) -> vpn_suite_core::proxy::ProxyKind {
        vpn_suite_core::proxy::ProxyKind::from_pref(&self.kind)
    }
}

fn map_proxy_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProxyConfig> {
    Ok(ProxyConfig {
        id: row.get(0)?,
        name: row.get(1)?,
        kind: row.get::<_, Option<String>>(2)?.unwrap_or_else(|| String::from("socks5")),
        address: row.get(3)?,
        host: row.get(4)?,
        port: row.get::<_, Option<i64>>(5)?.map(|p| p as u16),
        username: row.get(6)?,
        country_code: row.get(7)?,
        resolved_ip: row.get(8)?,
        city: row.get(9)?,
        region: row.get(10)?,
        country: row.get(11)?,
        lat: row.get(12)?,
        lon: row.get(13)?,
    })
}

const PROXY_SELECT: &str = "SELECT id, name, kind, address, host, port, username,
    country_code, resolved_ip, city, region, country, lat, lon FROM proxy_configs";

pub fn add_proxy_config(cfg: &ProxyConfig) -> Result<i64> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    conn.execute(
        "INSERT INTO proxy_configs (name, kind, address, host, port, username,
            country_code, resolved_ip, city, region, country, lat, lon)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![
            cfg.name,
            cfg.kind,
            cfg.address,
            cfg.host,
            cfg.port.map(|p| p as i64),
            cfg.username,
            cfg.country_code,
            cfg.resolved_ip,
            cfg.city,
            cfg.region,
            cfg.country,
            cfg.lat,
            cfg.lon,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn get_proxy_configs() -> Result<Vec<ProxyConfig>> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    let mut stmt = conn.prepare(PROXY_SELECT)?;
    let iter = stmt.query_map([], map_proxy_row)?;
    let mut out = Vec::new();
    for r in iter {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_proxy_config(id: i64) -> Result<Option<ProxyConfig>> {
    let conn = Connection::open(get_db_path()?)?;
    ensure_protocol_tables(&conn)?;
    let mut stmt = conn.prepare(&format!("{PROXY_SELECT} WHERE id = ?1"))?;
    Ok(stmt.query_row(params![id], map_proxy_row).optional()?)
}

pub fn update_proxy_location(id: i64, info: &TorExitInfo) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute(
        "UPDATE proxy_configs SET country_code=?1, resolved_ip=?2,
            city=?3, region=?4, country=?5, lat=?6, lon=?7 WHERE id=?8",
        params![
            if info.country_code.is_empty() {
                None
            } else {
                Some(info.country_code.as_str())
            },
            if info.ip.is_empty() {
                None
            } else {
                Some(info.ip.as_str())
            },
            if info.city.is_empty() {
                None
            } else {
                Some(info.city.as_str())
            },
            if info.region.is_empty() {
                None
            } else {
                Some(info.region.as_str())
            },
            if info.country.is_empty() {
                None
            } else {
                Some(info.country.as_str())
            },
            info.lat,
            info.lon,
            id,
        ],
    )?;
    Ok(())
}

pub fn delete_proxy_config(id: i64) -> Result<()> {
    let conn = Connection::open(get_db_path()?)?;
    conn.execute("DELETE FROM proxy_configs WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn get_selected_proxy_id() -> Option<i64> {
    get_pref("selected_proxy_id")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
}

pub fn set_selected_proxy_id(id: Option<i64>) {
    let _ = match id {
        Some(id) => set_pref("selected_proxy_id", &id.to_string()),
        None => set_pref("selected_proxy_id", ""),
    };
}

pub fn get_selected_proxy_kind() -> vpn_suite_core::proxy::ProxyKind {
    get_pref("selected_proxy_kind")
        .ok()
        .flatten()
        .map(|s| vpn_suite_core::proxy::ProxyKind::from_pref(&s))
        .unwrap_or_default()
}

pub fn set_selected_proxy_kind(k: vpn_suite_core::proxy::ProxyKind) {
    let _ = set_pref("selected_proxy_kind", k.as_pref());
}
