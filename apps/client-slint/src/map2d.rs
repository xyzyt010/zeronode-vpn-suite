use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use std::{
    collections::{HashMap, HashSet},
    f64::consts::PI,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};
use tiny_skia::{
    Color, FillRule, FilterQuality, GradientStop, IntSize, LinearGradient, Paint, Path,
    PathBuilder, Pixmap, PixmapPaint, Point, RadialGradient, SpreadMode, Stroke, StrokeDash,
    Transform,
};
use vpn_client_backend::centroids::CentroidTable;
use vpn_suite_core::model::{ClientSnapshot, ConnGeoDot, ConnectionPhase};

const BAKED_MAP_BIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/countries_50m.bin"));

#[derive(Clone, Debug)]
pub struct CountryShape {
    pub iso: String,
    pub name: String,
    pub label_mx: f32,
    pub label_my: f32,
    pub min_label: f32,
    pub bbox_mx: [f32; 4], // [min_mx, min_my, max_mx, max_my]
    pub rings: Vec<Vec<(f32, f32)>>,
}

static COUNTRIES: OnceLock<Vec<CountryShape>> = OnceLock::new();
static CENTROIDS: OnceLock<CentroidTable> = OnceLock::new();
/// Frame rate of the 3D globe base (rotation steps); overlays share the bucket.
const GLOBE_FPS: f64 = 24.0;

pub fn countries() -> &'static [CountryShape] {
    COUNTRIES.get_or_init(parse_baked_map)
}

pub fn centroids() -> &'static CentroidTable {
    CENTROIDS.get_or_init(CentroidTable::load)
}

fn read_u16(bytes: &[u8], off: &mut usize) -> u16 {
    let v = u16::from_le_bytes([bytes[*off], bytes[*off + 1]]);
    *off += 2;
    v
}

fn read_u32(bytes: &[u8], off: &mut usize) -> u32 {
    let v = u32::from_le_bytes([bytes[*off], bytes[*off + 1], bytes[*off + 2], bytes[*off + 3]]);
    *off += 4;
    v
}

fn read_f32(bytes: &[u8], off: &mut usize) -> f32 {
    let v = f32::from_le_bytes([bytes[*off], bytes[*off + 1], bytes[*off + 2], bytes[*off + 3]]);
    *off += 4;
    v
}

fn parse_baked_map() -> Vec<CountryShape> {
    let b = BAKED_MAP_BIN;
    if b.len() < 12 || &b[0..8] != b"ZNMAP1\0\0" {
        return Vec::new();
    }
    let mut off = 8usize;
    let count = read_u32(b, &mut off) as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 4 > b.len() {
            break;
        }
        let iso = std::str::from_utf8(&b[off..off + 2])
            .unwrap_or("--")
            .to_string();
        off += 2;
        let name_len = read_u16(b, &mut off) as usize;
        let name = std::str::from_utf8(&b[off..off + name_len])
            .unwrap_or("")
            .to_string();
        off += name_len;
        let _label_lon = read_f32(b, &mut off);
        let _label_lat = read_f32(b, &mut off);
        let label_mx = read_f32(b, &mut off);
        let label_my = read_f32(b, &mut off);
        let min_label = read_f32(b, &mut off);
        let _label_rank = read_f32(b, &mut off);
        let min_mx = read_f32(b, &mut off);
        let min_my = read_f32(b, &mut off);
        let max_mx = read_f32(b, &mut off);
        let max_my = read_f32(b, &mut off);
        let ring_count = read_u32(b, &mut off) as usize;
        let mut rings = Vec::with_capacity(ring_count);
        for _ in 0..ring_count {
            let pt_count = read_u32(b, &mut off) as usize;
            let mut pts = Vec::with_capacity(pt_count);
            for _ in 0..pt_count {
                let mx = read_f32(b, &mut off);
                let my = read_f32(b, &mut off);
                pts.push((mx, my));
            }
            rings.push(pts);
        }
        out.push(CountryShape {
            iso,
            name,
            label_mx,
            label_my,
            min_label,
            bbox_mx: [min_mx, min_my, max_mx, max_my],
            rings,
        });
    }
    out
}

pub fn lat_lon_to_mx_my(lat: f64, lon: f64) -> (f64, f64) {
    let lon = lon.clamp(-180.0, 180.0);
    let lat = lat.clamp(-84.5, 84.5);
    let mx = (lon + 180.0) / 360.0;
    let rad = lat * PI / 180.0;
    let my = 0.5 - ((rad.tan() + 1.0 / rad.cos()).ln()) / (2.0 * PI);
    (mx, my.clamp(0.0, 1.0))
}

pub fn my_to_lat(my: f64) -> f64 {
    (PI * (1.0 - 2.0 * my.clamp(0.0, 1.0))).sinh().atan().to_degrees()
}

/// Colour palette used by the built-in vector map (and shared by the globe's
/// land/ocean accents) so each UI theme gets a matching basemap.
#[derive(Clone, Debug, PartialEq)]
pub struct MapPalette {
    pub id: String,
    pub ocean_top: (u8, u8, u8),
    pub ocean_mid: (u8, u8, u8),
    pub ocean_bot: (u8, u8, u8),
    pub grid: (u8, u8, u8),
    pub land: (u8, u8, u8),
    pub home_land: (u8, u8, u8),
    pub exit_vpn: (u8, u8, u8),
    pub exit_tor: (u8, u8, u8),
    pub hover_land: (u8, u8, u8),
    pub border: (u8, u8, u8),
    pub hover_border: (u8, u8, u8),
    pub home_dot: (u8, u8, u8),
}

impl Default for MapPalette {
    fn default() -> Self {
        Self {
            id: String::from("ember"),
            ocean_top: (20, 20, 20),
            ocean_mid: (24, 24, 24),
            ocean_bot: (19, 19, 19),
            grid: (32, 32, 32),
            land: (37, 37, 37),
            home_land: (48, 48, 48),
            exit_vpn: (24, 52, 38),
            exit_tor: (50, 32, 72),
            hover_land: (54, 54, 54),
            border: (58, 58, 58),
            hover_border: (160, 160, 160),
            home_dot: (255, 255, 255),
        }
    }
}

/// Base-map style. Tile styles are free public XYZ services (no key);
/// `Cesium*` styles resolve Bing Aerial / Aerial-with-labels / Road imagery
/// through the Cesium ion asset endpoint API using the user's ion token;
/// `Globe` is a built-in orthographic 3D view over the baked vector land data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MapStyle {
    Builtin,
    Globe,
    Dark,
    Street,
    Satellite,
    Esri,
    Nasa,
    Terrain,
    Cesium,
    CesiumLabels,
    CesiumRoad,
}

impl MapStyle {
    pub fn from_pref(s: &str) -> Self {
        match s {
            "globe" => MapStyle::Globe,
            "dark" => MapStyle::Dark,
            "street" => MapStyle::Street,
            "satellite" => MapStyle::Satellite,
            "esri" => MapStyle::Esri,
            "nasa" => MapStyle::Nasa,
            "terrain" => MapStyle::Terrain,
            "cesium" => MapStyle::Cesium,
            "cesium_labels" => MapStyle::CesiumLabels,
            "cesium_road" => MapStyle::CesiumRoad,
            _ => MapStyle::Builtin,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            MapStyle::Builtin => "builtin",
            MapStyle::Globe => "globe",
            MapStyle::Dark => "dark",
            MapStyle::Street => "street",
            MapStyle::Satellite => "satellite",
            MapStyle::Esri => "esri",
            MapStyle::Nasa => "nasa",
            MapStyle::Terrain => "terrain",
            MapStyle::Cesium => "cesium",
            MapStyle::CesiumLabels => "cesium_labels",
            MapStyle::CesiumRoad => "cesium_road",
        }
    }

    pub fn is_cesium(self) -> bool {
        matches!(self, MapStyle::Cesium | MapStyle::CesiumLabels | MapStyle::CesiumRoad)
    }

    /// Cesium ion asset id: 2 = Bing Aerial, 3 = Aerial with labels, 4 = Road.
    fn cesium_asset_id(self) -> Option<u32> {
        match self {
            MapStyle::Cesium => Some(2),
            MapStyle::CesiumLabels => Some(3),
            MapStyle::CesiumRoad => Some(4),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            MapStyle::Builtin => "Vector",
            MapStyle::Globe => "3D Globe",
            MapStyle::Dark => "Dark Vector",
            MapStyle::Street => "OSM Street",
            MapStyle::Satellite => "Satellite · EOX",
            MapStyle::Esri => "Satellite · Esri",
            MapStyle::Nasa => "NASA Night",
            MapStyle::Terrain => "Terrain",
            MapStyle::Cesium => "Cesium Aerial",
            MapStyle::CesiumLabels => "Cesium Hybrid",
            MapStyle::CesiumRoad => "Cesium Road",
        }
    }

    /// Optional transparent label layer drawn above the base tiles.
    fn tile_label_url(self, z: u8, x: u32, y: u32) -> Option<String> {
        match self {
            MapStyle::Dark => Some(format!(
                "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}"
            )),
            _ => None,
        }
    }

    pub fn is_tile(self) -> bool {
        matches!(
            self,
            MapStyle::Dark
                | MapStyle::Street
                | MapStyle::Satellite
                | MapStyle::Esri
                | MapStyle::Nasa
                | MapStyle::Terrain
                | MapStyle::Cesium
                | MapStyle::CesiumLabels
                | MapStyle::CesiumRoad
        )
    }

    fn max_zoom(self) -> u8 {
        match self {
            MapStyle::Dark => 16,
            MapStyle::Street => 19,
            MapStyle::Satellite => 14,
            MapStyle::Esri => 18,
            MapStyle::Nasa => 8,
            MapStyle::Terrain => 17,
            MapStyle::Cesium | MapStyle::CesiumLabels | MapStyle::CesiumRoad => 19,
            _ => 0,
        }
    }

    fn tile_url(self, z: u8, x: u32, y: u32) -> Option<String> {
        match self {
            // Esri "Dark Gray Canvas" — free, no API key (CARTO now watermarks
            // keyless requests). Labels come from the matching Reference layer.
            MapStyle::Dark => Some(format!(
                "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}"
            )),
            MapStyle::Street => {
                Some(format!("https://tile.openstreetmap.org/{z}/{x}/{y}.png"))
            }
            MapStyle::Satellite => Some(format!(
                "https://tiles.maps.eox.at/wmts/1.0.0/s2cloudless-2020_3857/default/g/{z}/{y}/{x}.jpg"
            )),
            MapStyle::Esri => Some(format!(
                "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}"
            )),
            // NASA GIBS VIIRS city-lights (public domain, no key).
            MapStyle::Nasa => Some(format!(
                "https://gibs.earthdata.nasa.gov/wmts/epsg3857/best/VIIRS_CityLights_2012/default/2012-01-01/GoogleMapsCompatible_Level8/{z}/{y}/{x}.jpg"
            )),
            MapStyle::Terrain => {
                let sub = ["a", "b", "c"][((x + y) % 3) as usize];
                Some(format!(
                    "https://{sub}.tile.opentopomap.org/{z}/{x}/{y}.png"
                ))
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Tile fetching/caching (memory + disk under <base>/map-tiles) and the
// Google Static Maps single-image cache. Fetching runs on short-lived
// threads with their own current-thread tokio runtime; completion bumps
// TILE_EPOCH so the UI timer repaints with the new tile.
// ---------------------------------------------------------------------------

static TILE_MEM: OnceLock<Mutex<HashMap<String, Arc<Pixmap>>>> = OnceLock::new();
static TILE_INFLIGHT: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static TILE_FAILED: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
static TILE_EPOCH: AtomicU64 = AtomicU64::new(0);

pub fn tiles_epoch() -> u64 {
    TILE_EPOCH.load(Ordering::Relaxed)
}

fn tile_mem() -> &'static Mutex<HashMap<String, Arc<Pixmap>>> {
    TILE_MEM.get_or_init(|| Mutex::new(HashMap::new()))
}

fn tile_inflight() -> &'static Mutex<HashSet<String>> {
    TILE_INFLIGHT.get_or_init(|| Mutex::new(HashSet::new()))
}

fn tile_failed() -> &'static Mutex<HashMap<String, Instant>> {
    TILE_FAILED.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn tile_http_client() -> reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("ZeroNodeVPN/0.2 (map-tiles)")
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
    .clone()
}

fn map_tiles_dir() -> PathBuf {
    match vpn_suite_core::app_paths::client_paths() {
        Ok(p) => p.base_dir.join("map-tiles"),
        Err(_) => std::env::temp_dir().join("zeronode-map-tiles"),
    }
}

fn decode_tile(bytes: &[u8]) -> Option<Pixmap> {
    let img = image::load_from_memory(bytes).ok()?;
    let rgba = img.to_rgba8();
    let (w, h) = (rgba.width(), rgba.height());
    Pixmap::from_vec(rgba.into_raw(), IntSize::from_wh(w, h)?)
}

fn fetch_bytes_blocking(url: &str) -> Result<Vec<u8>, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    rt.block_on(async {
        // Two attempts per fetch; transient CDN hiccups are common when a
        // whole viewport of tiles is requested at once.
        let mut last_err = String::from("unknown");
        for attempt in 0..2 {
            match tile_http_client().get(url).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        match resp.bytes().await {
                            Ok(b) => return Ok(b.to_vec()),
                            Err(e) => last_err = format!("body: {e}"),
                        }
                    } else {
                        last_err = format!("HTTP {}", status.as_u16());
                    }
                }
                Err(e) => last_err = format!("{e}"),
            }
            if attempt == 0 {
                tokio::time::sleep(Duration::from_millis(350)).await;
            }
        }
        Err(last_err)
    })
}

fn tile_cache_path(style: MapStyle, layer: u8, z: u8, x: u32, y: u32) -> PathBuf {
    let name = if layer == 1 {
        format!("{x}_{y}_l.tile")
    } else {
        format!("{x}_{y}.tile")
    };
    map_tiles_dir()
        .join(style.as_str())
        .join(z.to_string())
        .join(name)
}

// ---------------------------------------------------------------------------
// Cesium ion: access token + per-style resolved Bing imagery config.
// Flow (all lazy, background thread):
//   GET https://api.cesium.com/v1/assets/{2|3|4}/endpoint?access_token=...
//     -> options { key, url, mapStyle }
//   GET {url}/REST/v1/Imagery/Metadata/{mapStyle}?incl=ImageryProviders&key=..&uriScheme=https
//     -> resourceSets[0].resources[0] { imageUrl, imageUrlSubdomains }
//   tile = imageUrl with {subdomain}, {quadkey}, {culture} substituted.
// ---------------------------------------------------------------------------

static CESIUM_TOKEN: OnceLock<Mutex<String>> = OnceLock::new();
static CESIUM_CFG: OnceLock<Mutex<HashMap<MapStyle, CesiumBing>>> = OnceLock::new();
static CESIUM_ERR: OnceLock<Mutex<HashMap<MapStyle, String>>> = OnceLock::new();
static CESIUM_INFLIGHT: OnceLock<Mutex<HashSet<MapStyle>>> = OnceLock::new();

#[derive(Clone)]
struct CesiumBing {
    image_url: String,
    subdomains: Vec<String>,
}

fn cesium_token_cell() -> &'static Mutex<String> {
    CESIUM_TOKEN.get_or_init(|| Mutex::new(String::new()))
}
fn cesium_cfg() -> &'static Mutex<HashMap<MapStyle, CesiumBing>> {
    CESIUM_CFG.get_or_init(|| Mutex::new(HashMap::new()))
}
fn cesium_err() -> &'static Mutex<HashMap<MapStyle, String>> {
    CESIUM_ERR.get_or_init(|| Mutex::new(HashMap::new()))
}
fn cesium_inflight() -> &'static Mutex<HashSet<MapStyle>> {
    CESIUM_INFLIGHT.get_or_init(|| Mutex::new(HashSet::new()))
}

pub fn set_cesium_token(token: String) {
    let t = token.trim().to_string();
    let mut cur = lock(cesium_token_cell());
    if *cur != t {
        *cur = t;
        lock(cesium_cfg()).clear();
        lock(cesium_err()).clear();
        lock(tile_failed()).clear();
        TILE_EPOCH.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn cesium_token_present() -> bool {
    !lock(cesium_token_cell()).trim().is_empty()
}

pub fn cesium_error() -> String {
    let map = lock(cesium_err());
    map.values().next().cloned().unwrap_or_default()
}

fn quadkey(z: u8, x: u32, y: u32) -> String {
    let mut q = String::with_capacity(z as usize);
    for i in (0..z).rev() {
        let mask = 1u32 << i;
        let mut digit = 0u8;
        if x & mask != 0 {
            digit += 1;
        }
        if y & mask != 0 {
            digit += 2;
        }
        q.push((b'0' + digit) as char);
    }
    q
}

fn http_get_text(url: &str) -> Result<(u16, String), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    rt.block_on(async {
        let resp = tile_http_client()
            .get(url)
            .send()
            .await
            .map_err(|e| format!("network: {e}"))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(|e| format!("body: {e}"))?;
        Ok((status, text))
    })
}

fn resolve_cesium_bing(style: MapStyle, token: &str) -> Result<CesiumBing, String> {
    let asset = style.cesium_asset_id().ok_or_else(|| String::from("not a Cesium style"))?;
    let (st, body) = http_get_text(&format!(
        "https://api.cesium.com/v1/assets/{asset}/endpoint?access_token={token}"
    ))?;
    if st != 200 {
        let msg = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(|s| s.to_string()))
            .unwrap_or_else(|| format!("HTTP {st}"));
        return Err(format!("Cesium ion: {msg}"));
    }
    let v: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("Cesium endpoint parse: {e}"))?;
    let opts = v.get("options").ok_or_else(|| String::from("Cesium endpoint: missing options"))?;
    let key = opts.get("key").and_then(|k| k.as_str()).unwrap_or("");
    let base = opts.get("url").and_then(|k| k.as_str()).unwrap_or("https://dev.virtualearth.net");
    let map_style = opts.get("mapStyle").and_then(|k| k.as_str()).unwrap_or("Aerial");
    let (st2, meta) = http_get_text(&format!(
        "{base}/REST/v1/Imagery/Metadata/{map_style}?incl=ImageryProviders&key={key}&uriScheme=https"
    ))?;
    if st2 != 200 {
        return Err(format!("Bing metadata: HTTP {st2}"));
    }
    let m: serde_json::Value =
        serde_json::from_str(&meta).map_err(|e| format!("Bing metadata parse: {e}"))?;
    let res = m
        .pointer("/resourceSets/0/resources/0")
        .ok_or_else(|| String::from("Bing metadata: no imagery resources"))?;
    let image_url = res
        .get("imageUrl")
        .and_then(|s| s.as_str())
        .ok_or_else(|| String::from("Bing metadata: missing imageUrl"))?
        .to_string();
    let subdomains: Vec<String> = res
        .get("imageUrlSubdomains")
        .and_then(|a| a.as_array())
        .map(|a| a.iter().filter_map(|s| s.as_str().map(|x| x.to_string())).collect())
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec![String::from("t0")]);
    Ok(CesiumBing {
        image_url,
        subdomains,
    })
}

fn spawn_cesium_resolve(style: MapStyle, token: String) {
    {
        let mut inf = lock(cesium_inflight());
        if !inf.insert(style) {
            return;
        }
    }
    std::thread::spawn(move || {
        let res = resolve_cesium_bing(style, &token);
        match res {
            Ok(cfg) => {
                lock(cesium_cfg()).insert(style, cfg);
                lock(cesium_err()).remove(&style);
            }
            Err(e) => {
                tracing::warn!("cesium resolve failed ({}): {}", style.as_str(), e);
                lock(cesium_err()).insert(style, e);
            }
        }
        lock(cesium_inflight()).remove(&style);
        TILE_EPOCH.fetch_add(1, Ordering::Relaxed);
    });
}

/// Tile URL for a style/layer, or None when unavailable (Cesium config not
/// resolved yet, or the style has no URL for this layer).
fn resolve_tile_url(style: MapStyle, layer: u8, z: u8, x: u32, y: u32) -> Option<String> {
    if let Some(asset) = style.cesium_asset_id() {
        if layer == 1 {
            return None;
        }
        let token = lock(cesium_token_cell()).clone();
        if token.trim().is_empty() {
            return None;
        }
        let cfg = lock(cesium_cfg()).get(&style).cloned();
        match cfg {
            Some(cfg) => {
                let sub = &cfg.subdomains[((x + y) as usize) % cfg.subdomains.len()];
                let qk = quadkey(z, x, y);
                let _ = asset;
                Some(
                    cfg.image_url
                        .replace("{subdomain}", sub)
                        .replace("{quadkey}", &qk)
                        .replace("{culture}", "en-US"),
                )
            }
            None => {
                // Retry resolving only if there is no recent error for this style.
                if !lock(cesium_err()).contains_key(&style) {
                    spawn_cesium_resolve(style, token);
                }
                None
            }
        }
    } else if layer == 1 {
        style.tile_label_url(z, x, y)
    } else {
        style.tile_url(z, x, y)
    }
}

fn get_tile(style: MapStyle, layer: u8, z: u8, x: u32, y: u32) -> Option<Arc<Pixmap>> {
    let key = format!("{}:{layer}:{z}:{x}:{y}", style.as_str());
    if let Some(p) = lock(tile_mem()).get(&key) {
        return Some(p.clone());
    }
    let path = tile_cache_path(style, layer, z, x, y);
    if let Ok(bytes) = std::fs::read(&path) {
        if let Some(pm) = decode_tile(&bytes) {
            let arc = Arc::new(pm);
            let mut mem = lock(tile_mem());
            if mem.len() > 400 {
                mem.clear();
            }
            mem.insert(key, arc.clone());
            return Some(arc);
        }
    }
    let url = resolve_tile_url(style, layer, z, x, y);
    if let Some(url) = url {
        spawn_tile_fetch(key, path, url);
    }
    None
}

fn spawn_tile_fetch(key: String, path: PathBuf, url: String) {
    {
        let failed = lock(tile_failed());
        if let Some(t) = failed.get(&key) {
            if t.elapsed() < Duration::from_secs(15) {
                return;
            }
        }
    }
    {
        // Cap parallel tile fetches; the retry tick picks up the rest.
        let mut inflight = lock(tile_inflight());
        if inflight.len() >= 4 || !inflight.insert(key.clone()) {
            return;
        }
    }
    std::thread::spawn(move || {
        let mut ok = false;
        match fetch_bytes_blocking(&url) {
            Ok(bytes) => {
                if let Some(pm) = decode_tile(&bytes) {
                    if let Some(parent) = path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::write(&path, &bytes);
                    lock(tile_failed()).remove(&key);
                    let mut mem = lock(tile_mem());
                    if mem.len() > 400 {
                        mem.clear();
                    }
                    mem.insert(key.clone(), Arc::new(pm));
                    ok = true;
                } else {
                    tracing::warn!("map tile decode failed: {}", url);
                }
            }
            Err(e) => tracing::warn!("map tile fetch failed: {} ({})", url, e),
        }
        if ok {
            TILE_EPOCH.fetch_add(1, Ordering::Relaxed);
        } else {
            lock(tile_failed()).insert(key.clone(), Instant::now());
        }
        lock(tile_inflight()).remove(&key);
    });
}

fn lat_lon_to_vec(lat_deg: f64, lon_deg: f64) -> [f32; 3] {
    let la = lat_deg.to_radians();
    let lo = lon_deg.to_radians();
    let c = la.cos();
    [(c * lo.cos()) as f32, (c * lo.sin()) as f32, la.sin() as f32]
}

struct GlobeView {
    east: [f64; 3],
    north: [f64; 3],
    view: [f64; 3],
}

fn globe_rings() -> &'static Vec<Vec<Vec<[f32; 3]>>> {
    static R: OnceLock<Vec<Vec<Vec<[f32; 3]>>>> = OnceLock::new();
    R.get_or_init(|| {
        countries()
            .iter()
            .map(|c| {
                c.rings
                    .iter()
                    .map(|ring| {
                        ring.iter()
                            .map(|&(mx, my)| {
                                lat_lon_to_vec(my_to_lat(my as f64), (mx as f64) * 360.0 - 180.0)
                            })
                            .collect()
                    })
                    .collect()
            })
            .collect()
    })
}

/// Smooth 0..1 breathing phase (sine + smoothstep, ~0.8 Hz) — replaces the
/// old sawtooth radar-style expanding rings.
fn breath01(t: f32, offset: f32) -> f32 {
    let s = 0.5 - 0.5 * (t * 5.0 + offset).sin();
    s * s * (3.0 - 2.0 * s)
}

/// Soft shaded halo around a dot: one radial-gradient disc whose radius and
/// alpha breathe with `breath` (0..1), giving a glowing/shade pulse.
fn glow_circle(
    pm: &mut Pixmap,
    x: f32,
    y: f32,
    core_r: f32,
    red: u8,
    green: u8,
    blue: u8,
    breath: f32,
) {
    let halo_r = core_r * (2.4 + 1.1 * breath);
    if halo_r <= core_r {
        return;
    }
    let Some(path) = PathBuilder::from_circle(x, y, halo_r) else {
        return;
    };
    let a1 = (26.0 + 58.0 * breath).clamp(0.0, 150.0) as u8;
    let a2 = (12.0 + 28.0 * breath).clamp(0.0, 80.0) as u8;
    let mut painted = false;
    if let Some(shader) = RadialGradient::new(
        Point::from_xy(x, y),
        Point::from_xy(x, y),
        halo_r,
        vec![
            GradientStop::new(0.0, Color::from_rgba8(red, green, blue, a1)),
            GradientStop::new(0.45, Color::from_rgba8(red, green, blue, a2)),
            GradientStop::new(1.0, Color::from_rgba8(red, green, blue, 0)),
        ],
        SpreadMode::Pad,
        Transform::identity(),
    ) {
        let mut p = Paint::default();
        p.shader = shader;
        p.anti_alias = true;
        pm.fill_path(&path, &p, FillRule::Winding, Transform::identity(), None);
        painted = true;
    }
    if !painted {
        fill_circle(pm, x, y, halo_r, red, green, blue, a2);
        fill_circle(pm, x, y, halo_r * 0.62, red, green, blue, a1);
    }
}

#[derive(Clone, Debug, PartialEq)]
struct BaseCacheKey {
    phys_w: u32,
    phys_h: u32,
    logical_w_bits: u32,
    logical_h_bits: u32,
    center_mx: u64,
    center_my: u64,
    zoom: u64,
    hovered_country: Option<usize>,
    home_iso: String,
    exit_iso: String,
    is_tor: bool,
    style: MapStyle,
    palette_id: String,
    tile_epoch: u64,
    globe_bucket: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProjectedBadge {
    pub dot_idx: usize,
    pub x: f32,
    pub y: f32,
    pub text: String,
    pub selected: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProjectedBeaconLabel {
    pub x: f32,
    pub y: f32,
    pub text: String,
    pub kind: u8, // 0 = home/your ip, 1 = vpn green, 2 = tor purple, 3 = connecting amber
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProjectedCountryLabel {
    pub x: f32,
    pub y: f32,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct ProjectedServerPt {
    pub server_idx: usize,
    pub x: f32,
    pub y: f32,
}

#[derive(Clone, Debug)]
pub enum MapHit {
    ConnDot(usize),
    Server(usize),
    Beacon { label: String, ip: String, location: String },
    Country { idx: usize, iso: String, name: String },
    None,
}

pub struct MapRenderOutput {
    pub image: Image,
    pub badges: Vec<ProjectedBadge>,
    pub beacon_labels: Vec<ProjectedBeaconLabel>,
    pub country_labels: Vec<ProjectedCountryLabel>,
    pub animating: bool,
    pub tiles_loading: bool,
}

#[derive(Clone, Copy)]
struct MapCam {
    center_mx: f64,
    center_my: f64,
    zoom: f64,
}

impl MapCam {
    fn world_px(self, w: f32, _h: f32) -> f64 {
        (w.max(320.0) as f64) * 0.95 * self.zoom
    }

    fn project_mx_my(self, mx: f64, my: f64, w: f32, h: f32) -> (f32, f32) {
        let wp = self.world_px(w, h);
        let mut dmx = mx - self.center_mx;
        if dmx > 0.5 {
            dmx -= 1.0;
        } else if dmx < -0.5 {
            dmx += 1.0;
        }
        let sx = (w as f64) * 0.5 + dmx * wp;
        let sy = (h as f64) * 0.5 + (my - self.center_my) * wp;
        (sx as f32, sy as f32)
    }
}

pub struct Map2dRenderer {
    pub center_mx: f64,
    pub center_my: f64,
    pub zoom: f64,
    pub show_servers: bool,
    pub show_traffic: bool,
    pub show_beacon: bool,
    pub show_route: bool,
    pub hovered_country: Option<usize>,
    pub hovered_dot: Option<usize>,
    pub hovered_server: Option<usize>,
    pub hovered_beacon: Option<u8>,
    pub selected_dot: Option<usize>,
    base_key: Option<BaseCacheKey>,
    base_pixmap: Option<Pixmap>,
    frame_pixmap: Option<Pixmap>,
    // Double-buffered SharedPixelBuffers avoid per-frame CoW heap clones while Slint renders prior frame
    pixel_bufs: [Option<SharedPixelBuffer<Rgba8Pixel>>; 2],
    buf_idx: usize,
    pulse_epoch: std::time::Instant,
    last_globe_pan_token: u64,
    pub style: MapStyle,
    pub palette: MapPalette,
    base_tiles_loading: bool,
}

impl Default for Map2dRenderer {
    fn default() -> Self {
        Self::new()
    }
}

impl Map2dRenderer {
    pub fn new() -> Self {
        Self {
            center_mx: 0.52,
            center_my: 0.43,
            zoom: 1.05,
            show_servers: true,
            show_traffic: true,
            show_beacon: true,
            show_route: true,
            hovered_country: None,
            hovered_dot: None,
            hovered_server: None,
            hovered_beacon: None,
            selected_dot: None,
            base_key: None,
            base_pixmap: None,
            frame_pixmap: None,
            pixel_bufs: [None, None],
            buf_idx: 0,
            pulse_epoch: std::time::Instant::now(),
            last_globe_pan_token: 0,
            style: MapStyle::Builtin,
            palette: MapPalette::default(),
            base_tiles_loading: false,
        }
    }

    pub fn style(&self) -> MapStyle {
        self.style
    }

    pub fn is_globe(&self) -> bool {
        self.style == MapStyle::Globe
    }

    pub fn tiles_loading(&self) -> bool {
        self.base_tiles_loading
    }

    pub fn set_palette(&mut self, palette: MapPalette) {
        if self.palette != palette {
            self.palette = palette;
            self.base_key = None;
        }
    }

    pub fn set_style(&mut self, style: MapStyle) {
        self.style = style;
        self.base_key = None;
    }


    pub fn release_caches(&mut self) {
        self.base_key = None;
        self.base_pixmap = None;
        self.frame_pixmap = None;
        self.pixel_bufs = [None, None];
    }

    pub fn reset_view(&mut self) {
        self.center_mx = 0.52;
        self.center_my = 0.43;
        self.zoom = 1.05;
    }

    pub fn focus_lat_lon(&mut self, lat: f64, lon: f64, min_zoom: f64) {
        let (mx, my) = lat_lon_to_mx_my(lat, lon);
        self.center_mx = mx.rem_euclid(1.0);
        self.center_my = my.clamp(0.08, 0.92);
        if self.zoom < min_zoom {
            self.zoom = min_zoom;
        }
    }

    fn cam(&self) -> MapCam {
        MapCam {
            center_mx: self.center_mx,
            center_my: self.center_my,
            zoom: self.zoom,
        }
    }

    fn world_px(&self, w: f32, h: f32) -> f64 {
        self.cam().world_px(w, h)
    }

    pub fn pan_by_pixels(&mut self, dx: f32, dy: f32, w: f32, h: f32) {
        if self.style == MapStyle::Globe {
            let r = self.globe_radius(w, h);
            if r <= 1.0 {
                return;
            }
            let dlon = -(dx as f64) / r * (180.0 / PI);
            let dlat = (dy as f64) / r * (180.0 / PI);
            let clon = self.center_mx * 360.0 - 180.0 + dlon;
            let clat = (my_to_lat(self.center_my) + dlat).clamp(-75.0, 75.0);
            let (mx, my) = lat_lon_to_mx_my(clat, clon);
            self.center_mx = mx.rem_euclid(1.0);
            self.center_my = my;
            return;
        }
        let wp = self.world_px(w, h);
        if wp <= 1.0 {
            return;
        }
        self.center_mx = (self.center_mx - (dx as f64) / wp).rem_euclid(1.0);
        self.center_my = (self.center_my - (dy as f64) / wp).clamp(0.08, 0.92);
    }

    fn globe_radius(&self, w: f32, h: f32) -> f64 {
        (w.min(h) as f64) * 0.40 * self.zoom.clamp(0.6, 3.0)
    }

    fn globe_view(&self) -> GlobeView {
        // Slow auto-rotation: +1.5°/s of centre longitude (render-only; the
        // stored centre_mx is the user's pan anchor, rotation never drifts it).
        // Time is quantised to the 24 Hz globe frame bucket so dots, route and
        // the cached land base all advance in lockstep.
        let tq = (self.pulse_epoch.elapsed().as_secs_f64() * GLOBE_FPS).floor() / GLOBE_FPS;
        let rot = tq * 1.5;
        let clon = ((self.center_mx * 360.0 - 180.0 + rot).rem_euclid(360.0)).to_radians();
        let clat = my_to_lat(self.center_my).to_radians();
        let (sc, cc, sl, cl) = (clon.sin(), clon.cos(), clat.sin(), clat.cos());
        GlobeView {
            east: [-sc, cc, 0.0],
            north: [-sl * cc, -sl * sc, cl],
            view: [cl * cc, cl * sc, sl],
        }
    }

    fn project_vec(&self, v: [f64; 3], basis: &GlobeView, w: f32, h: f32) -> (f32, f32, f32) {
        let dot = |a: [f64; 3]| v[0] * a[0] + v[1] * a[1] + v[2] * a[2];
        let front = dot(basis.view);
        let r = self.globe_radius(w, h);
        let sx = (w as f64) * 0.5 + dot(basis.east) * r;
        let sy = (h as f64) * 0.5 - dot(basis.north) * r;
        (sx as f32, sy as f32, front as f32)
    }

    /// Project a lat/lon to logical screen px. Flat styles use the Mercator
    /// camera; Globe uses orthographic projection (front = cos of the angle
    /// from disc centre, <= 0 means on the far hemisphere).
    fn project_lat_lon(&self, lat: f64, lon: f64, w: f32, h: f32) -> (f32, f32, f32) {
        if self.style == MapStyle::Globe {
            let basis = self.globe_view();
            let v = lat_lon_to_vec(lat, lon).map(|c| c as f64);
            return self.project_vec(v, &basis, w, h);
        }
        let (mx, my) = lat_lon_to_mx_my(lat, lon);
        let (sx, sy) = self.project_mx_my(mx, my, w, h);
        (sx, sy, 1.0)
    }

    pub fn zoom_at_pixel(&mut self, factor: f64, px: f32, py: f32, w: f32, h: f32) {
        if self.style == MapStyle::Globe {
            self.zoom = (self.zoom * factor).clamp(0.6, 3.0);
            return;
        }
        let old_zoom = self.zoom;
        let new_zoom = (old_zoom * factor).clamp(0.85, 400_000.0);
        if (new_zoom - old_zoom).abs() < 1e-6 {
            return;
        }
        let old_wp = self.world_px(w, h);
        let cursor_mx = self.center_mx + ((px as f64) - (w as f64) * 0.5) / old_wp;
        let cursor_my = self.center_my + ((py as f64) - (h as f64) * 0.5) / old_wp;

        self.zoom = new_zoom;
        let new_wp = self.world_px(w, h);
        self.center_mx = (cursor_mx - ((px as f64) - (w as f64) * 0.5) / new_wp).rem_euclid(1.0);
        self.center_my = (cursor_my - ((py as f64) - (h as f64) * 0.5) / new_wp).clamp(0.08, 0.92);
    }

    fn project_mx_my(&self, mx: f64, my: f64, w: f32, h: f32) -> (f32, f32) {
        self.cam().project_mx_my(mx, my, w, h)
    }

    fn screen_to_mx_my(&self, px: f32, py: f32, w: f32, h: f32) -> (f64, f64) {
        let wp = self.world_px(w, h);
        let mx = (self.center_mx + ((px as f64) - (w as f64) * 0.5) / wp).rem_euclid(1.0);
        let my = (self.center_my + ((py as f64) - (h as f64) * 0.5) / wp).clamp(0.0, 1.0);
        (mx, my)
    }

    pub fn maybe_auto_pan(&mut self, snap: &ClientSnapshot) {
        if snap.globe_pan_token != self.last_globe_pan_token {
            self.last_globe_pan_token = snap.globe_pan_token;
            if let Some(exit) = snap
                .active_connection
                .as_ref()
                .filter(|c| c.phase == ConnectionPhase::Connected)
                .and_then(|c| c.tor_exit_info.as_ref())
            {
                if exit.lat != 0.0 || exit.lon != 0.0 {
                    self.focus_lat_lon(exit.lat, exit.lon, 1.5);
                    return;
                }
            }
            if let Some(local) = &snap.local_ip_info {
                if local.lat != 0.0 || local.lon != 0.0 {
                    self.focus_lat_lon(local.lat, local.lon, 1.25);
                }
            }
        }
    }

    pub fn server_points(&self, snap: &ClientSnapshot, w: f32, h: f32) -> Vec<ProjectedServerPt> {
        let table = centroids();
        let mut out = Vec::new();
        for (idx, srv) in snap.servers.iter().enumerate() {
            let cc = srv.country_code.trim().to_ascii_uppercase();
            let Some(c) = table.get(&cc) else {
                continue;
            };
            let jitter_idx = out
                .iter()
                .filter(|p: &&ProjectedServerPt| snap.servers[p.server_idx].country_code.eq_ignore_ascii_case(&cc))
                .count() as f64;
            let lat = c.lat + ((jitter_idx * 1.3).sin() * 0.9);
            let lon = c.lng + ((jitter_idx * 1.7).cos() * 1.1);
            let (sx, sy, front) = self.project_lat_lon(lat, lon, w, h);
            if front <= 0.03 {
                continue;
            }
            out.push(ProjectedServerPt {
                server_idx: idx,
                x: sx,
                y: sy,
            });
        }
        out
    }

    pub fn hit_test(
        &self,
        snap: &ClientSnapshot,
        px: f32,
        py: f32,
        w: f32,
        h: f32,
    ) -> MapHit {
        if w < 10.0 || h < 10.0 {
            return MapHit::None;
        }
        if self.show_traffic {
            let mut best: Option<(usize, f32)> = None;
            for (idx, dot) in snap.conn_geo_dots.iter().enumerate() {
                let (sx, sy, front) = self.project_lat_lon(dot.lat, dot.lon, w, h);
                if front <= 0.03 {
                    continue;
                }
                let d2 = (px - sx) * (px - sx) + (py - sy) * (py - sy);
                if d2 <= 15.0 * 15.0 && best.map(|b| d2 < b.1).unwrap_or(true) {
                    best = Some((idx, d2));
                }
            }
            if let Some((idx, _)) = best {
                return MapHit::ConnDot(idx);
            }
        }

        let tor_hit_mode = snap
            .active_connection
            .as_ref()
            .map(|c| c.server_id == "tor_local")
            .unwrap_or(false);
        if self.show_beacon && !tor_hit_mode {
            if let Some((lat, lon, label, ip, loc)) = active_exit_beacon_info(snap) {
                let (sx, sy, front) = self.project_lat_lon(lat, lon, w, h);
                let d2 = (px - sx) * (px - sx) + (py - sy) * (py - sy);
                if front > 0.03 && d2 <= 14.0 * 14.0 {
                    return MapHit::Beacon {
                        label,
                        ip,
                        location: loc,
                    };
                }
            }
            if let Some(local) = &snap.local_ip_info {
                if local.lat != 0.0 || local.lon != 0.0 {
                    let (sx, sy, front) = self.project_lat_lon(local.lat, local.lon, w, h);
                    let d2 = (px - sx) * (px - sx) + (py - sy) * (py - sy);
                    if front > 0.03 && d2 <= 14.0 * 14.0 {
                        let loc = fmt_city_country(&local.city, &local.country);
                        return MapHit::Beacon {
                            label: String::from("Your Real IP"),
                            ip: local.ip.clone(),
                            location: loc,
                        };
                    }
                }
            }
        }

        if self.style == MapStyle::Globe {
            return MapHit::None;
        }
        let (mx, my) = self.screen_to_mx_my(px, py, w, h);
        let mx32 = mx as f32;
        let my32 = my as f32;
        for (idx, c) in countries().iter().enumerate() {
            if mx32 < c.bbox_mx[0]
                || mx32 > c.bbox_mx[2]
                || my32 < c.bbox_mx[1]
                || my32 > c.bbox_mx[3]
            {
                continue;
            }
            if point_in_rings(mx32, my32, &c.rings) {
                return MapHit::Country {
                    idx,
                    iso: c.iso.clone(),
                    name: c.name.clone(),
                };
            }
        }
        MapHit::None
    }

    pub fn render(
        &mut self,
        snap: &ClientSnapshot,
        logical_w: f32,
        logical_h: f32,
        scale_factor: f32,
    ) -> MapRenderOutput {
        let lw = logical_w.clamp(64.0, 2400.0);
        let lh = logical_h.clamp(64.0, 1600.0);
        // 1.25x supersampling: the pixmap is rendered above device resolution
        // and downscaled by the final blit, smoothing lines/dots (SSAA).
        let scale = scale_factor.clamp(1.0, 3.0) * 1.25;
        let phys_w = (lw * scale).round().clamp(64.0, 4800.0) as u32;
        let phys_h = (lh * scale).round().clamp(64.0, 3000.0) as u32;
        let sx_scale = (phys_w as f32) / lw;
        let sy_scale = (phys_h as f32) / lh;
        let ps = sx_scale.min(sy_scale);

        let is_tor = snap
            .active_connection
            .as_ref()
            .map(|c| c.server_id == "tor_local")
            .unwrap_or(false);
        let home_iso = snap
            .local_ip_info
            .as_ref()
            .map(|i| i.country_code.to_ascii_uppercase())
            .unwrap_or_default();
        let exit_iso = snap
            .active_connection
            .as_ref()
            .filter(|c| c.phase == ConnectionPhase::Connected)
            .and_then(|c| {
                c.tor_exit_info
                    .as_ref()
                    .map(|e| e.country_code.to_ascii_uppercase())
                    .or_else(|| {
                        snap.servers
                            .iter()
                            .find(|s| s.server_id == c.server_id)
                            .map(|s| s.country_code.to_ascii_uppercase())
                    })
            })
            .unwrap_or_default();

        let key = BaseCacheKey {
            phys_w,
            phys_h,
            logical_w_bits: lw.to_bits(),
            logical_h_bits: lh.to_bits(),
            center_mx: self.center_mx.to_bits(),
            center_my: self.center_my.to_bits(),
            zoom: self.zoom.to_bits(),
            hovered_country: self.hovered_country,
            home_iso,
            exit_iso,
            is_tor,
            style: self.style,
            palette_id: self.palette.id.clone(),
            tile_epoch: tiles_epoch(),
            globe_bucket: if self.style == MapStyle::Globe {
                (self.pulse_epoch.elapsed().as_secs_f64() * GLOBE_FPS) as u64
            } else {
                0
            },
        };

        if self.base_key.as_ref() != Some(&key) || self.base_pixmap.is_none() {
            self.rebuild_base(&key, lw, lh, phys_w, phys_h, sx_scale, sy_scale, ps);
            self.base_key = Some(key);
        }

        if self
            .frame_pixmap
            .as_ref()
            .map(|p| (p.width(), p.height()))
            != Some((phys_w, phys_h))
        {
            self.frame_pixmap = Pixmap::new(phys_w, phys_h);
        }

        let cam = self.cam();
        // Map nodes layer removed: only traffic pins + the "us" (home) node are drawn.

        let Some(base) = &self.base_pixmap else {
            return MapRenderOutput {
                image: Image::default(),
                badges: Vec::new(),
                beacon_labels: Vec::new(),
                country_labels: Vec::new(),
                animating: false,
                tiles_loading: false,
            };
        };
        let Some(mut frame_owned) = self.frame_pixmap.take() else {
            return MapRenderOutput {
                image: Image::default(),
                badges: Vec::new(),
                beacon_labels: Vec::new(),
                country_labels: Vec::new(),
                animating: false,
                tiles_loading: false,
            };
        };
        frame_owned.data_mut().copy_from_slice(base.data());
        let frame = &mut frame_owned;

        let t = self.pulse_epoch.elapsed().as_secs_f32();
        let mut badges = Vec::new();
        let mut beacon_labels = Vec::new();

        let wp = cam.world_px(lw, lh);
        let home_coord = snap
            .local_ip_info
            .as_ref()
            .filter(|i| i.lat != 0.0 || i.lon != 0.0)
            .map(|i| (i.lat, i.lon, i.ip.clone()));
        let exit_coord = active_exit_beacon_info(snap);

        // Globe route: great-circle (slerp) arc, only while both ends are on
        // the visible hemisphere. Flat styles use the quadratic arc below.
        if self.show_route && self.style == MapStyle::Globe {
            if let (Some((hlat, hlon, _)), Some((elat, elon, _, _, _))) = (&home_coord, &exit_coord)
            {
                let basis = self.globe_view();
                let a = lat_lon_to_vec(*hlat, *hlon).map(|c| c as f64);
                let b = lat_lon_to_vec(*elat, *elon).map(|c| c as f64);
                let dotab = (a[0] * b[0] + a[1] * b[1] + a[2] * b[2]).clamp(-1.0, 1.0);
                if dotab < 0.999 {
                    let omega = dotab.acos();
                    let so = omega.sin();
                    if so > 1e-4 {
                        let mid = [
                            (a[0] + b[0]) * 0.5,
                            (a[1] + b[1]) * 0.5,
                            (a[2] + b[2]) * 0.5,
                        ];
                        let (_, _, mid_front) = self.project_vec(mid, &basis, lw, lh);
                        let (_, _, a_front) = self.project_vec(a, &basis, lw, lh);
                        let (_, _, b_front) = self.project_vec(b, &basis, lw, lh);
                        if mid_front > 0.0 && a_front > 0.02 && b_front > 0.02 {
                            let (r, g, bcol) = if is_tor {
                                (168u8, 85u8, 247u8)
                            } else if snap
                                .active_connection
                                .as_ref()
                                .map(|c| c.phase == ConnectionPhase::Connecting)
                                .unwrap_or(false)
                            {
                                (255, 180, 60)
                            } else {
                                (0, 255, 127)
                            };
                            let mut pb = PathBuilder::new();
                            for i in 0..=28 {
                                let u = (i as f64) / 28.0;
                                let wa = ((1.0 - u) * omega).sin() / so;
                                let wb = (u * omega).sin() / so;
                                let v = [
                                    a[0] * wa + b[0] * wb,
                                    a[1] * wa + b[1] * wb,
                                    a[2] * wa + b[2] * wb,
                                ];
                                let (x_l, y_l, _) = self.project_vec(v, &basis, lw, lh);
                                let x = x_l * sx_scale;
                                let y = y_l * sy_scale;
                                if i == 0 {
                                    pb.move_to(x, y);
                                } else {
                                    pb.line_to(x, y);
                                }
                            }
                            if let Some(arc_path) = pb.finish() {
                                let mut glow = Paint::default();
                                glow.set_color_rgba8(r, g, bcol, 48);
                                glow.anti_alias = true;
                                frame.stroke_path(
                                    &arc_path,
                                    &glow,
                                    &Stroke {
                                        width: 4.5 * ps,
                                        ..Default::default()
                                    },
                                    Transform::identity(),
                                    None,
                                );
                                let mut line = Paint::default();
                                line.set_color_rgba8(r, g, bcol, 215);
                                line.anti_alias = true;
                                let mut stroke = Stroke {
                                    width: 1.8 * ps,
                                    ..Default::default()
                                };
                                stroke.dash = StrokeDash::new(
                                    vec![7.0 * ps, 5.0 * ps],
                                    -(t * 28.0 * ps) % (12.0 * ps),
                                );
                                frame.stroke_path(
                                    &arc_path,
                                    &line,
                                    &stroke,
                                    Transform::identity(),
                                    None,
                                );
                            }
                        }
                    }
                }
            }
        }

        // Route arc between Local IP and Active Exit (not while Tor is in use —
        // Tor never reveals the user's real location or per-circuit exits)
        if self.show_route && !is_tor && self.style != MapStyle::Globe {
            if let (Some((hlat, hlon, _)), Some((elat, elon, _, _, _))) = (&home_coord, &exit_coord)
            {
                let (hmx, hmy) = lat_lon_to_mx_my(*hlat, *hlon);
                let (emx, emy) = lat_lon_to_mx_my(*elat, *elon);
                if (hmx - emx).abs() > 0.001 || (hmy - emy).abs() > 0.001 {
                    let (hx_l, hy_l) = cam.project_mx_my(hmx, hmy, lw, lh);
                    let mut dmx = emx - hmx;
                    if dmx > 0.5 {
                        dmx -= 1.0;
                    } else if dmx < -0.5 {
                        dmx += 1.0;
                    }
                    let hx = hx_l * sx_scale;
                    let hy = hy_l * sy_scale;
                    let ex = (hx_l + (dmx * wp) as f32) * sx_scale;
                    let ey = (hy_l + ((emy - hmy) * wp) as f32) * sy_scale;
                    let mid_x = (hx + ex) * 0.5;
                    let span = ((ex - hx).hypot(ey - hy)).max(1.0);
                    let mid_y = (hy + ey) * 0.5 - (span * 0.22).min(110.0 * ps);

                    let (r, g, b) = if is_tor {
                        (168u8, 85u8, 247u8)
                    } else if snap
                        .active_connection
                        .as_ref()
                        .map(|c| c.phase == ConnectionPhase::Connecting)
                        .unwrap_or(false)
                    {
                        (255, 180, 60)
                    } else {
                        (0, 255, 127)
                    };

                    let mut pb = PathBuilder::new();
                    pb.move_to(hx, hy);
                    pb.quad_to(mid_x, mid_y, ex, ey);
                    if let Some(arc_path) = pb.finish() {
                        let mut glow = Paint::default();
                        glow.set_color_rgba8(r, g, b, 48);
                        glow.anti_alias = true;
                        frame.stroke_path(
                            &arc_path,
                            &glow,
                            &Stroke {
                                width: 4.5 * ps,
                                ..Default::default()
                            },
                            Transform::identity(),
                            None,
                        );
                        let mut line = Paint::default();
                        line.set_color_rgba8(r, g, b, 215);
                        line.anti_alias = true;
                        let mut stroke = Stroke {
                            width: 1.8 * ps,
                            ..Default::default()
                        };
                        stroke.dash = StrokeDash::new(vec![7.0 * ps, 5.0 * ps], -(t * 28.0 * ps) % (12.0 * ps));
                        frame.stroke_path(&arc_path, &line, &stroke, Transform::identity(), None);
                    }
                }
            }
        }

        // Live Traffic ConnGeoDot Pins
        if self.show_traffic {
            for (idx, dot) in snap.conn_geo_dots.iter().enumerate() {
                let (sx_l, sy_l, front) = self.project_lat_lon(dot.lat, dot.lon, lw, lh);
                if front <= 0.03 {
                    continue;
                }
                if sx_l < -24.0 || sx_l > lw + 24.0 || sy_l < -24.0 || sy_l > lh + 24.0 {
                    continue;
                }
                let px = sx_l * sx_scale;
                let py = sy_l * sy_scale;
                let has_live = dot.conns.iter().any(|c| c.active);
                // Tor connections render as purple Tor dots; ordinary traffic uses
                // muted slate dots (no red), slightly smaller and easier on the eye.
                let (cr, cg, cb) = if is_tor {
                    (188u8, 132u8, 255u8)
                } else {
                    (150u8, 160u8, 174u8)
                };
                let base_r_l = if is_tor {
                    (3.1 + (dot.count as f32).ln_1p() * 0.7).min(5.6)
                } else {
                    (3.3 + (dot.count as f32).ln_1p() * 0.72).min(5.9)
                };
                let base_r = base_r_l * ps;
                if has_live {
                    // Breathing shade glow (grows/shrinks smoothly), not a radar ring.
                    glow_circle(frame, px, py, base_r, cr, cg, cb, breath01(t, idx as f32 * 0.9) * if is_tor { 1.0 } else { 0.7 });
                }
                if self.selected_dot == Some(idx) || self.hovered_dot == Some(idx) {
                    stroke_circle(frame, px, py, base_r + 4.0 * ps, 1.7 * ps, 255, 220, 120, 235);
                }
                fill_circle(frame, px, py, base_r + 2.2 * ps, cr, cg, cb, 46);
                fill_circle(frame, px, py, base_r + 1.0 * ps, 20, 20, 20, 255);
                fill_circle(frame, px, py, base_r, cr, cg, cb, if has_live { 255 } else { 170 });
                fill_circle(frame, px - base_r * 0.25, py - base_r * 0.25, base_r * 0.30, 235, 238, 245, 200);

                if (dot.count > 1 || self.selected_dot == Some(idx)) && badges.len() < 48 {
                    badges.push(ProjectedBadge {
                        dot_idx: idx,
                        x: sx_l + base_r_l + 2.0,
                        y: sy_l - base_r_l - 7.0,
                        text: dot.count.to_string(),
                        selected: self.selected_dot == Some(idx),
                    });
                }
            }
        }

        // Local IP Beacon + Exit IP Beacon. While Tor is active neither the home
        // IP nor a per-circuit exit is labelled — each Tor connection is just a
        // purple Tor dot. Labels appear only while hovering a beacon/dot.
        if self.show_beacon && !is_tor {
            if let Some((hlat, hlon, _)) = &home_coord {
                let (sx_l, sy_l, front) = self.project_lat_lon(*hlat, *hlon, lw, lh);
                if front > 0.03 && sx_l >= -24.0 && sx_l <= lw + 24.0 && sy_l >= -24.0 && sy_l <= lh + 24.0 {
                    let px = sx_l * sx_scale;
                    let py = sy_l * sy_scale;
                    let b = breath01(t, 0.0);
                    let (hr, hg, hb) = self.palette.home_dot;
                    glow_circle(frame, px, py, 3.5 * ps, hr, hg, hb, b);
                    stroke_circle(frame, px, py, (6.2 + 1.4 * b) * ps, 1.5 * ps, hr, hg, hb, 210);
                    fill_circle(frame, px, py, 3.5 * ps, hr, hg, hb, 255);
                    let hi = if hr > 180 { 190 } else { 255 };
                    fill_circle(frame, px - 0.9 * ps, py - 0.9 * ps, 1.3 * ps, hi, hi, hi, 110);
                    if self.hovered_beacon == Some(0) {
                        beacon_labels.push(ProjectedBeaconLabel {
                            x: sx_l,
                            y: sy_l + 11.0,
                            text: String::from("Home"),
                            kind: 0,
                        });
                    }
                }
            }
            if let Some((elat, elon, label, _, _)) = &exit_coord {
                let (sx_l, sy_l, front) = self.project_lat_lon(*elat, *elon, lw, lh);
                if front > 0.03 && sx_l >= -24.0 && sx_l <= lw + 24.0 && sy_l >= -24.0 && sy_l <= lh + 24.0 {
                    let px = sx_l * sx_scale;
                    let py = sy_l * sy_scale;
                    let (r, g, b, kind) = if is_tor {
                        (168u8, 85u8, 247u8, 2u8)
                    } else if snap
                        .active_connection
                        .as_ref()
                        .map(|c| c.phase == ConnectionPhase::Connecting)
                        .unwrap_or(false)
                    {
                        (255u8, 180u8, 60u8, 3u8)
                    } else {
                        (0u8, 255u8, 127u8, 1u8)
                    };
                    glow_circle(frame, px, py, 4.2 * ps, r, g, b, breath01(t, 1.7));
                    fill_circle(frame, px, py, 5.5 * ps, 20, 20, 20, 255);
                    fill_circle(frame, px, py, 4.2 * ps, r, g, b, 255);
                    fill_circle(frame, px - 1.2 * ps, py - 1.2 * ps, 1.4 * ps, 255, 255, 255, 190);
                    if self.hovered_beacon == Some(1) {
                        beacon_labels.push(ProjectedBeaconLabel {
                            x: sx_l,
                            y: sy_l - 18.0,
                            text: label.clone(),
                            kind,
                        });
                    }
                }
            }
        }

        // Visible Country Labels (density-capped so labels never collide)
        let mut country_labels: Vec<ProjectedCountryLabel> = Vec::new();
        if self.style != MapStyle::Globe && self.zoom >= 1.45 {
            for (idx, c) in countries().iter().enumerate() {
                let is_hov = self.hovered_country == Some(idx);
                if !is_hov && (c.min_label as f64) > self.zoom * 1.9 {
                    continue;
                }
                let (sx, sy) = cam.project_mx_my(c.label_mx as f64, c.label_my as f64, lw, lh);
                if sx < 24.0 || sx > lw - 24.0 || sy < 16.0 || sy > lh - 16.0 {
                    continue;
                }
                if !is_hov
                    && country_labels
                        .iter()
                        .any(|p| (p.x - sx).abs() < 78.0 && (p.y - sy).abs() < 22.0)
                {
                    continue;
                }
                country_labels.push(ProjectedCountryLabel {
                    x: sx,
                    y: sy,
                    name: c.name.clone(),
                });
                if country_labels.len() >= 22 {
                    break;
                }
            }
        }

        // Put the frame pixmap back before the transfer (drops the &mut borrow)
        self.frame_pixmap = Some(frame_owned);
        // Double-buffered zero-alloc frame transfer
        self.buf_idx ^= 1;
        let slot = &mut self.pixel_bufs[self.buf_idx];
        let need_new = slot
            .as_ref()
            .map(|b| (b.width(), b.height()) != (phys_w, phys_h))
            .unwrap_or(true);
        if need_new {
            *slot = Some(SharedPixelBuffer::<Rgba8Pixel>::new(phys_w, phys_h));
        }
        let buf = slot.as_mut().unwrap();
        buf.make_mut_bytes()
            .copy_from_slice(self.frame_pixmap.as_ref().unwrap().data());
        let image = Image::from_rgba8(buf.clone());

        let animating = (self.show_traffic && !snap.conn_geo_dots.is_empty())
            || (self.show_beacon && exit_coord.is_some())
            || (self.show_beacon && home_coord.is_some())
            || self.style == MapStyle::Globe;
        let tiles_loading = self.base_tiles_loading
            || (self.style.is_cesium()
                && cesium_token_present()
                && lock(cesium_err()).is_empty()
                && !lock(cesium_cfg()).contains_key(&self.style));

        MapRenderOutput {
            image,
            badges,
            beacon_labels,
            country_labels,
            animating,
            tiles_loading,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rebuild_base(
        &mut self,
        key: &BaseCacheKey,
        lw: f32,
        lh: f32,
        phys_w: u32,
        phys_h: u32,
        sx_scale: f32,
        sy_scale: f32,
        ps: f32,
    ) {
        if self
            .base_pixmap
            .as_ref()
            .map(|p| (p.width(), p.height()))
            != Some((phys_w, phys_h))
        {
            self.base_pixmap = Pixmap::new(phys_w, phys_h);
        }
        self.base_tiles_loading = false;
        // Style dispatch: 3D globe and raster tile styles (free XYZ + Cesium
        // ion/Bing) replace the built-in vector base.
        if self.style == MapStyle::Globe {
            if let Some(mut pm) = self.base_pixmap.take() {
                self.rebuild_base_globe(&mut pm, lw, lh, sx_scale, sy_scale, ps, key);
                self.base_pixmap = Some(pm);
            }
            return;
        }
        if self.style.is_tile() {
            if let Some(mut pm) = self.base_pixmap.take() {
                pm.fill(Color::from_rgba8(18, 18, 18, 255));
                self.base_tiles_loading = self.draw_tile_layer(&mut pm, lw, lh, sx_scale, sy_scale);
                self.base_pixmap = Some(pm);
            }
            return;
        }
        let w = phys_w as f32;
        let h = phys_h as f32;
        let wp_x = (self.world_px(lw, lh) as f32) * sx_scale;
        let wp_y = (self.world_px(lw, lh) as f32) * sy_scale;
        let cx = w * 0.5;
        let cy = h * 0.5;
        let cmx = self.center_mx as f32;
        let cmy = self.center_my as f32;
        let Some(pm) = &mut self.base_pixmap else {
            return;
        };
        let pal = self.palette.clone();
        let p = pal.ocean_top;
        let q = pal.ocean_mid;
        let r = pal.ocean_bot;

        // 1. Monochrome obsidian #141414 -> #181818 ocean gradient (harmonizes with #1c1c1c chrome)
        if let Some(grad) = LinearGradient::new(
            Point::from_xy(0.0, 0.0),
            Point::from_xy(0.0, h),
            vec![
                GradientStop::new(0.0, Color::from_rgba8(p.0, p.1, p.2, 255)),
                GradientStop::new(0.5, Color::from_rgba8(q.0, q.1, q.2, 255)),
                GradientStop::new(1.0, Color::from_rgba8(r.0, r.1, r.2, 255)),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        ) {
            let paint = Paint {
                shader: grad,
                ..Default::default()
            };
            if let Some(rect) = tiny_skia::Rect::from_xywh(0.0, 0.0, w, h) {
                pm.fill_rect(rect, &paint, Transform::identity(), None);
            }
        } else {
            pm.fill(Color::from_rgba8(q.0, q.1, q.2, 255));
        }

        // 2. Hairline neutral graticule grid (#202020)
        let mut grid_pb = PathBuilder::new();
        for lon_step in (-180..=180).step_by(30) {
            let (mx, _) = lat_lon_to_mx_my(0.0, lon_step as f64);
            let mut dmx = (mx as f32) - cmx;
            if dmx > 0.5 {
                dmx -= 1.0;
            } else if dmx < -0.5 {
                dmx += 1.0;
            }
            for shift in [-1.0f32, 0.0, 1.0] {
                let x = cx + (dmx + shift) * wp_x;
                if x >= -2.0 && x <= w + 2.0 {
                    grid_pb.move_to(x, 0.0);
                    grid_pb.line_to(x, h);
                }
            }
        }
        for lat_step in [-60, -30, 0, 30, 60] {
            let (_, my) = lat_lon_to_mx_my(lat_step as f64, 0.0);
            let y = cy + ((my as f32) - cmy) * wp_y;
            if y >= -2.0 && y <= h + 2.0 {
                grid_pb.move_to(0.0, y);
                grid_pb.line_to(w, y);
            }
        }
        if let Some(grid_path) = grid_pb.finish() {
            let mut gp = Paint::default();
            gp.set_color_rgba8(pal.grid.0, pal.grid.1, pal.grid.2, 255);
            pm.stroke_path(
                &grid_path,
                &gp,
                &Stroke {
                    width: (1.0 * ps).max(1.0),
                    ..Default::default()
                },
                Transform::identity(),
                None,
            );
        }

        let half_mx = (w * 0.5) / wp_x + 0.03;
        let min_vis_my = cmy - (h * 0.5) / wp_y - 0.03;
        let max_vis_my = cmy + (h * 0.5) / wp_y + 0.03;

        // Clean grey-on-charcoal land surfaces matching #1c1c1c design language
        let mut base_fill = Paint::default();
        base_fill.set_color_rgba8(pal.land.0, pal.land.1, pal.land.2, 255);
        base_fill.anti_alias = true;

        let mut home_fill = Paint::default();
        home_fill.set_color_rgba8(pal.home_land.0, pal.home_land.1, pal.home_land.2, 255);
        home_fill.anti_alias = true;

        let mut exit_fill = Paint::default();
        if key.is_tor {
            exit_fill.set_color_rgba8(pal.exit_tor.0, pal.exit_tor.1, pal.exit_tor.2, 255);
        } else {
            exit_fill.set_color_rgba8(pal.exit_vpn.0, pal.exit_vpn.1, pal.exit_vpn.2, 255);
        }
        exit_fill.anti_alias = true;

        let mut hov_fill = Paint::default();
        hov_fill.set_color_rgba8(pal.hover_land.0, pal.hover_land.1, pal.hover_land.2, 255);
        hov_fill.anti_alias = true;

        let mut border_paint = Paint::default();
        border_paint.set_color_rgba8(pal.border.0, pal.border.1, pal.border.2, 255);
        border_paint.anti_alias = true;

        let mut exit_border = Paint::default();
        if key.is_tor {
            exit_border.set_color_rgba8(168, 85, 247, 195);
        } else {
            exit_border.set_color_rgba8(0, 255, 127, 180);
        }
        exit_border.anti_alias = true;

        let mut hov_border = Paint::default();
        hov_border.set_color_rgba8(pal.hover_border.0, pal.hover_border.1, pal.hover_border.2, 210);
        hov_border.anti_alias = true;

        let normal_stroke = Stroke {
            width: 0.95 * ps,
            ..Default::default()
        };
        let highlight_stroke = Stroke {
            width: 1.45 * ps,
            ..Default::default()
        };

        let vis_min_x = cmx - half_mx;
        let vis_max_x = cmx + half_mx;
        let decimate_px = 0.75 * ps;

        for (idx, country) in countries().iter().enumerate() {
            if country.bbox_mx[3] < min_vis_my || country.bbox_mx[1] > max_vis_my {
                continue;
            }
            if (country.bbox_mx[2] - country.bbox_mx[0]) * wp_x < 1.1 * ps
                && (country.bbox_mx[3] - country.bbox_mx[1]) * wp_y < 1.1 * ps
            {
                continue;
            }
            let is_hov = key.hovered_country == Some(idx);
            let is_exit = !key.exit_iso.is_empty() && country.iso.eq_ignore_ascii_case(&key.exit_iso);
            let is_home = !key.home_iso.is_empty() && country.iso.eq_ignore_ascii_case(&key.home_iso);

            for shift in [-1.0f32, 0.0, 1.0] {
                let bmin_x = country.bbox_mx[0] + shift;
                let bmax_x = country.bbox_mx[2] + shift;
                if bmax_x < vis_min_x || bmin_x > vis_max_x {
                    continue;
                }
                let Some(path) = build_country_path(
                    &country.rings,
                    shift,
                    cmx,
                    cmy,
                    cx,
                    cy,
                    wp_x,
                    wp_y,
                    decimate_px,
                ) else {
                    continue;
                };
                let fill = if is_hov {
                    &hov_fill
                } else if is_exit {
                    &exit_fill
                } else if is_home {
                    &home_fill
                } else {
                    &base_fill
                };
                pm.fill_path(&path, fill, FillRule::Winding, Transform::identity(), None);
                if is_hov {
                    pm.stroke_path(&path, &hov_border, &highlight_stroke, Transform::identity(), None);
                } else if is_exit {
                    pm.stroke_path(&path, &exit_border, &highlight_stroke, Transform::identity(), None);
                } else {
                    pm.stroke_path(&path, &border_paint, &normal_stroke, Transform::identity(), None);
                }
            }
        }
    }

    /// Composite the visible slippy tiles for the current style/camera into
    /// the base pixmap. Missing tiles are requested in the background and
    /// report loading=true (the UI repaints when TILE_EPOCH bumps).
    fn draw_tile_layer(
        &self,
        pm: &mut Pixmap,
        lw: f32,
        lh: f32,
        sx_scale: f32,
        sy_scale: f32,
    ) -> bool {
        let wp = self.world_px(lw, lh);
        if wp <= 1.0 {
            return false;
        }
        let style = self.style;
        let tz = (wp / 256.0).log2();
        let z = tz.round().clamp(0.0, style.max_zoom() as f64) as u8;
        let n: i64 = 1i64 << z;
        let ratio = (n as f64 * 256.0) / wp; // source px per logical px
        let world_src = n as f64 * 256.0;
        let cx_s = self.center_mx * world_src;
        let cy_s = self.center_my * world_src;
        let left_s = cx_s - (lw as f64 * 0.5) * ratio;
        let top_s = cy_s - (lh as f64 * 0.5) * ratio;
        let tx0 = ((left_s / 256.0).floor() as i64) - 1;
        let tx1 = (((left_s + (lw as f64) * ratio) / 256.0).ceil() as i64) + 1;
        let ty0 = (((top_s / 256.0).floor() as i64) - 1).max(0);
        let ty1 = (((top_s + (lh as f64) * ratio) / 256.0).ceil() as i64).min(n - 1);
        let paint = PixmapPaint {
            quality: FilterQuality::Bilinear,
            ..Default::default()
        };
        let mut loading = false;
        let layers: &[u8] = if !style.is_cesium() && style.tile_label_url(z, 0, 0).is_some() {
            &[0, 1]
        } else {
            &[0]
        };
        for &layer in layers {
            for ty in ty0..=ty1 {
                for tx_raw in tx0..=tx1 {
                    let x = tx_raw.rem_euclid(n) as u32;
                    let y = ty as u32;
                    let dest_lx = ((tx_raw * 256) as f64 - left_s) / ratio;
                    let dest_ly = ((ty * 256) as f64 - top_s) / ratio;
                    let dest_lw = 256.0 / ratio;
                    match get_tile(style, layer, z, x, y) {
                        Some(img) => {
                            let dx = (dest_lx * sx_scale as f64) as f32;
                            let dy = (dest_ly * sy_scale as f64) as f32;
                            let dw = (dest_lw * sx_scale as f64) as f32;
                            let dh = (dest_lw * sy_scale as f64) as f32;
                            let tr = Transform::from_row(
                                dw / (img.width() as f32),
                                0.0,
                                0.0,
                                dh / (img.height() as f32),
                                dx,
                                dy,
                            );
                            pm.draw_pixmap(0, 0, (&*img).as_ref(), &paint, tr, None);
                        }
                        None => {
                            // Only base tiles gate the loading state; missing
                            // labels just appear a moment later.
                            if layer == 0 {
                                loading = true;
                            }
                        }
                    }
                }
            }
        }
        loading
    }

    /// Orthographic 3D globe base: shaded ocean sphere, graticule, land
    /// clipped to the visible hemisphere, terminator shading, rim light.
    #[allow(clippy::too_many_arguments)]
    fn rebuild_base_globe(
        &self,
        pm: &mut Pixmap,
        lw: f32,
        lh: f32,
        sx_scale: f32,
        sy_scale: f32,
        ps: f32,
        key: &BaseCacheKey,
    ) {
        pm.fill(Color::from_rgba8(16, 17, 20, 255));
        let basis = self.globe_view();
        let r_l = self.globe_radius(lw, lh);
        let (cx, cy) = ((lw as f64) * 0.5 * (sx_scale as f64), (lh as f64) * 0.5 * (sy_scale as f64));
        let r_phys = (r_l * ps as f64) as f32;
        let (cx, cy) = (cx as f32, cy as f32);
        let proj = |v: [f32; 3]| -> (f32, f32, f32) {
            let (x, y, f) = self.project_vec(v.map(|c| c as f64), &basis, lw, lh);
            (x * sx_scale, y * sy_scale, f)
        };

        // Ocean sphere disc with a soft light gradient.
        if let Some(disc) = PathBuilder::from_circle(cx, cy, r_phys) {
            let mut painted = false;
            if let Some(shader) = LinearGradient::new(
                Point::from_xy(cx - r_phys * 0.7, cy - r_phys * 0.7),
                Point::from_xy(cx + r_phys * 0.5, cy + r_phys * 0.8),
                vec![
                    GradientStop::new(0.0, Color::from_rgba8(48, 52, 58, 255)),
                    GradientStop::new(0.55, Color::from_rgba8(28, 29, 34, 255)),
                    GradientStop::new(1.0, Color::from_rgba8(17, 18, 22, 255)),
                ],
                SpreadMode::Pad,
                Transform::identity(),
            ) {
                let mut p = Paint::default();
                p.shader = shader;
                p.anti_alias = true;
                pm.fill_path(&disc, &p, FillRule::Winding, Transform::identity(), None);
                painted = true;
            }
            if !painted {
                fill_circle(pm, cx, cy, r_phys, 24, 25, 29, 255);
            }
        }

        // Graticule (parallels + meridians) over the ocean.
        let tq = (self.pulse_epoch.elapsed().as_secs_f64() * GLOBE_FPS).floor() / GLOBE_FPS;
        let rot = tq * 1.5;
        let clon_deg = (self.center_mx * 360.0 - 180.0 + rot).rem_euclid(360.0);
        let mut grid_pb = PathBuilder::new();
        for lat in [-60.0f64, -30.0, 0.0, 30.0, 60.0] {
            let mut started = false;
            let mut step = -90.0f64;
            while step <= 90.0 {
                let (x, y, f) = proj(lat_lon_to_vec(lat, clon_deg + step));
                if f > 0.01 {
                    if started {
                        grid_pb.line_to(x, y);
                    } else {
                        grid_pb.move_to(x, y);
                        started = true;
                    }
                } else {
                    started = false;
                }
                step += 3.0;
            }
        }
        let base_lon = (clon_deg / 30.0).floor() * 30.0;
        for k in -3..=3 {
            let lon = base_lon + (k as f64) * 30.0;
            let mut started = false;
            let mut lat = -78.0f64;
            while lat <= 78.0 {
                let (x, y, f) = proj(lat_lon_to_vec(lat, lon));
                if f > 0.01 {
                    if started {
                        grid_pb.line_to(x, y);
                    } else {
                        grid_pb.move_to(x, y);
                        started = true;
                    }
                } else {
                    started = false;
                }
                lat += 4.0;
            }
        }
        if let Some(grid_path) = grid_pb.finish() {
            let mut gp = Paint::default();
            gp.set_color_rgba8(120, 128, 138, 64);
            gp.anti_alias = true;
            pm.stroke_path(
                &grid_path,
                &gp,
                &Stroke {
                    width: (0.7 * ps).max(0.6),
                    ..Default::default()
                },
                Transform::identity(),
                None,
            );
        }

        // Land: rings clipped to the visible hemisphere in 3D, then projected.
        let mk_paint = |r: u8, g: u8, b: u8, a: u8| {
            let mut p = Paint::default();
            p.set_color_rgba8(r, g, b, a);
            p.anti_alias = true;
            p
        };
        let bl = self.palette.land;
        let base_fill = mk_paint(
            bl.0.saturating_add(21).min(255),
            bl.1.saturating_add(23).min(255),
            bl.2.saturating_add(27).min(255),
            255,
        );
        let home_fill = mk_paint(76, 78, 84, 255);
        let exit_fill_tor = mk_paint(80, 46, 110, 255);
        let exit_fill_vpn = mk_paint(30, 72, 50, 255);
        let hov_fill = mk_paint(92, 94, 100, 255);
        let base_border = mk_paint(112, 116, 124, 180);
        let hov_border = mk_paint(170, 174, 182, 210);
        let exit_border_tor = mk_paint(168, 85, 247, 170);
        let exit_border_vpn = mk_paint(0, 255, 127, 160);
        let normal_stroke = Stroke {
            width: 0.85 * ps,
            ..Default::default()
        };
        let highlight_stroke = Stroke {
            width: 1.3 * ps,
            ..Default::default()
        };
        let rings_all = globe_rings();
        for (idx, country) in countries().iter().enumerate() {
            let is_hov = key.hovered_country == Some(idx);
            let is_exit = !key.exit_iso.is_empty() && country.iso.eq_ignore_ascii_case(&key.exit_iso);
            let is_home = !key.home_iso.is_empty() && country.iso.eq_ignore_ascii_case(&key.home_iso);
            let fill = if is_hov {
                &hov_fill
            } else if is_exit {
                if key.is_tor {
                    &exit_fill_tor
                } else {
                    &exit_fill_vpn
                }
            } else if is_home {
                &home_fill
            } else {
                &base_fill
            };
            let border = if is_hov {
                &hov_border
            } else if is_exit {
                if key.is_tor {
                    &exit_border_tor
                } else {
                    &exit_border_vpn
                }
            } else {
                &base_border
            };
            let stroke = if is_hov || is_exit {
                &highlight_stroke
            } else {
                &normal_stroke
            };
            for ring in &rings_all[idx] {
                if ring.len() < 3 {
                    continue;
                }
                let clipped = clip_ring_hemisphere(ring, &basis.view);
                if clipped.len() < 3 {
                    continue;
                }
                let mut pb = PathBuilder::new();
                let (mut lx, mut ly, _) = proj(clipped[0]);
                pb.move_to(lx, ly);
                for v in &clipped[1..] {
                    let (x, y, _) = proj(*v);
                    if (x - lx).abs() + (y - ly).abs() >= 1.3 * ps {
                        pb.line_to(x, y);
                        lx = x;
                        ly = y;
                    }
                }
                pb.close();
                if let Some(path) = pb.finish() {
                    pm.fill_path(&path, fill, FillRule::Winding, Transform::identity(), None);
                    pm.stroke_path(&path, border, stroke, Transform::identity(), None);
                }
            }
        }

        // Terminator shading (soft darkening toward the limb) + rim light.
        if let Some(disc) = PathBuilder::from_circle(cx, cy, r_phys) {
            if let Some(shader) = RadialGradient::new(
                Point::from_xy(cx - r_phys * 0.38, cy - r_phys * 0.38),
                Point::from_xy(cx - r_phys * 0.38, cy - r_phys * 0.38),
                r_phys * 1.55,
                vec![
                    GradientStop::new(0.0, Color::from_rgba8(0, 0, 0, 0)),
                    GradientStop::new(0.55, Color::from_rgba8(0, 0, 0, 0)),
                    GradientStop::new(0.88, Color::from_rgba8(0, 0, 0, 54)),
                    GradientStop::new(1.0, Color::from_rgba8(0, 0, 0, 120)),
                ],
                SpreadMode::Pad,
                Transform::identity(),
            ) {
                let mut p = Paint::default();
                p.shader = shader;
                p.anti_alias = true;
                pm.fill_path(&disc, &p, FillRule::Winding, Transform::identity(), None);
            }
        }
        stroke_circle(pm, cx, cy, r_phys, 1.2 * ps, 150, 160, 175, 80);
    }
}

fn clip_ring_hemisphere(ring: &[[f32; 3]], view: &[f64; 3]) -> Vec<[f32; 3]> {
    let dot = |v: &[f32; 3]| (v[0] as f64) * view[0] + (v[1] as f64) * view[1] + (v[2] as f64) * view[2];
    let inter = |a: &[f32; 3], b: &[f32; 3], da: f64, db: f64| -> [f32; 3] {
        let t = (da / (da - db)) as f32;
        let mut v = [
            a[0] + (b[0] - a[0]) * t,
            a[1] + (b[1] - a[1]) * t,
            a[2] + (b[2] - a[2]) * t,
        ];
        let l = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt().max(1e-6);
        v[0] /= l;
        v[1] /= l;
        v[2] /= l;
        v
    };
    let mut out = Vec::new();
    let n = ring.len();
    if n < 3 {
        return out;
    }
    for i in 0..n {
        let cur = &ring[i];
        let prev = &ring[(i + n - 1) % n];
        let dc = dot(cur);
        let dp = dot(prev);
        let cur_in = dc >= 0.0;
        let prev_in = dp >= 0.0;
        if cur_in {
            if !prev_in {
                out.push(inter(prev, cur, dp, dc));
            }
            out.push(*cur);
        } else if prev_in {
            out.push(inter(prev, cur, dp, dc));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_country_path(
    rings: &[Vec<(f32, f32)>],
    shift: f32,
    cmx: f32,
    cmy: f32,
    cx: f32,
    cy: f32,
    wp_x: f32,
    wp_y: f32,
    decimate_px: f32,
) -> Option<Path> {
    let mut pb = PathBuilder::new();
    for ring in rings {
        if ring.len() < 3 {
            continue;
        }
        let (mx0, my0) = ring[0];
        let mut prev_x = cx + (mx0 + shift - cmx) * wp_x;
        let mut prev_y = cy + (my0 - cmy) * wp_y;
        pb.move_to(prev_x, prev_y);
        for &(mx, my) in &ring[1..] {
            let x = cx + (mx + shift - cmx) * wp_x;
            let y = cy + (my - cmy) * wp_y;
            if (x - prev_x).abs() + (y - prev_y).abs() >= decimate_px {
                pb.line_to(x, y);
                prev_x = x;
                prev_y = y;
            }
        }
        pb.close();
    }
    pb.finish()
}

fn point_in_rings(px: f32, py: f32, rings: &[Vec<(f32, f32)>]) -> bool {
    let mut inside = false;
    for ring in rings {
        let n = ring.len();
        if n < 3 {
            continue;
        }
        let mut j = n - 1;
        for i in 0..n {
            let (xi, yi) = ring[i];
            let (xj, yj) = ring[j];
            let intersect = ((yi > py) != (yj > py))
                && (px < (xj - xi) * (py - yi) / ((yj - yi) + 1e-12) + xi);
            if intersect {
                inside = !inside;
            }
            j = i;
        }
    }
    inside
}

fn fill_circle(pm: &mut Pixmap, cx: f32, cy: f32, r: f32, red: u8, green: u8, blue: u8, alpha: u8) {
    if let Some(path) = PathBuilder::from_circle(cx, cy, r) {
        let mut p = Paint::default();
        p.set_color_rgba8(red, green, blue, alpha);
        p.anti_alias = true;
        pm.fill_path(&path, &p, FillRule::Winding, Transform::identity(), None);
    }
}

fn stroke_circle(
    pm: &mut Pixmap,
    cx: f32,
    cy: f32,
    r: f32,
    width: f32,
    red: u8,
    green: u8,
    blue: u8,
    alpha: u8,
) {
    if let Some(path) = PathBuilder::from_circle(cx, cy, r) {
        let mut p = Paint::default();
        p.set_color_rgba8(red, green, blue, alpha);
        p.anti_alias = true;
        pm.stroke_path(
            &path,
            &p,
            &Stroke {
                width,
                ..Default::default()
            },
            Transform::identity(),
            None,
        );
    }
}

pub fn active_exit_beacon_info(snap: &ClientSnapshot) -> Option<(f64, f64, String, String, String)> {
    let conn = snap.active_connection.as_ref()?;
    if let Some(exit) = &conn.tor_exit_info {
        if exit.lat != 0.0 || exit.lon != 0.0 {
            let tag = if conn.server_id == "tor_local" {
                format!("Tor · {}", exit.country_code.to_ascii_uppercase())
            } else {
                format!("Exit · {}", exit.country_code.to_ascii_uppercase())
            };
            return Some((
                exit.lat,
                exit.lon,
                tag,
                exit.ip.clone(),
                fmt_city_country(&exit.city, &exit.country),
            ));
        }
    }
    if let Some(srv) = snap.servers.iter().find(|s| s.server_id == conn.server_id) {
        if let Some(c) = centroids().get(&srv.country_code.to_ascii_uppercase()) {
            let tag = if conn.phase == ConnectionPhase::Connecting {
                srv.name.clone()
            } else {
                format!("VPN · {}", srv.name)
            };
            return Some((
                c.lat,
                c.lng,
                tag,
                conn.endpoint.clone(),
                srv.country_name.clone(),
            ));
        }
    }
    None
}

fn fmt_city_country(city: &str, country: &str) -> String {
    match (city.trim(), country.trim()) {
        ("", "") => String::from("Unknown"),
        ("", c) => c.to_string(),
        (ct, "") => ct.to_string(),
        (ct, c) => format!("{ct}, {c}"),
    }
}

pub fn conn_geo_summary_text(dot: &ConnGeoDot) -> String {
    let loc = fmt_city_country(&dot.city, &dot.country);
    let live = dot.conns.iter().filter(|c| c.active).count();
    format!("{loc} · {live} live / {}", dot.count)
}
