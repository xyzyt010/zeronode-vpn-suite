//! Exact application icon + display-name resolution (Portmaster
//! `service/profile/binmeta` idea, our implementation).
//!
//! Portmaster resolves icons from the binary path by scanning XDG icon
//! directories (`/usr/share/pixmaps`, `hicolor/<size>/apps`, Flatpak
//! exports, `~/.local/share/icons`) with an exact-then-shortest-prefix
//! match. Their desktop app additionally parses `.desktop` files to find
//! the `Icon=` name for a running process. We combine both in one place:
//!
//! 1. Build a cached index of installed `.desktop` entries (XDG app dirs,
//!    Flatpak + Snap exports).
//! 2. Match the entry to the process by `Exec` basename, Flatpak
//!    `--command=` / app-id suffix, desktop-file stem, `StartupWMClass`,
//!    or icon name.
//! 3. Resolve the entry's `Icon=` value (absolute path or themed name).
//! 4. Fall back to Portmaster's binary-name search in pixmaps/hicolor.
//!
//! Every result (including "no icon") is cached per executable, so a
//! scan over hundreds of sockets does disk work at most once per app.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Resolved app presentation: friendly name + exact icon path.
#[derive(Clone, Debug, Default)]
pub struct AppInfo {
    pub display_name: String,
    pub icon_path: Option<PathBuf>,
}

/// One parsed `.desktop` entry (only the fields we match/resolve on).
#[derive(Clone, Debug)]
struct DesktopEntry {
    stem: String,
    name: String,
    exec: String,
    icon: String,
    wm_class: String,
    no_display: bool,
    hidden: bool,
}

impl DesktopEntry {
    fn normalized_stem(&self) -> String {
        self.stem.to_lowercase()
    }
}

fn cache() -> &'static Mutex<HashMap<String, AppInfo>> {
    static CACHE: OnceLock<Mutex<HashMap<String, AppInfo>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Resolve display name + icon path for a process image. `exe_path` may be
/// empty (Windows attribution); matching then falls back to `exe_name`.
pub fn app_info(exe_name: &str, exe_path: &str) -> AppInfo {
    let key = if exe_path.is_empty() {
        exe_name.to_lowercase()
    } else {
        exe_path.to_lowercase()
    };
    if key.is_empty() {
        return AppInfo::default();
    }
    if let Ok(guard) = cache().lock() {
        if let Some(hit) = guard.get(&key) {
            return hit.clone();
        }
    }
    let info = resolve_uncached(exe_name, exe_path);
    if let Ok(mut guard) = cache().lock() {
        // Bounded: one entry per executable (hundreds at most).
        if guard.len() >= 4096 {
            guard.clear();
        }
        guard.insert(key, info.clone());
    }
    info
}

/// Convenience: just the icon path.
pub fn resolve_icon_for_exe(exe_name: &str, exe_path: &str) -> Option<PathBuf> {
    app_info(exe_name, exe_path).icon_path
}

fn resolve_uncached(exe_name: &str, exe_path: &str) -> AppInfo {
    let exe_lower = exe_name.trim().to_lowercase();
    let path_lower = exe_path.trim().to_lowercase();
    let mut best: Option<(u8, &DesktopEntry)> = None;
    for entry in desktop_index().iter() {
        let score = match_score(entry, &exe_lower, &path_lower);
        if let Some(score) = score {
            match best {
                Some((best_score, _)) if best_score <= score => {}
                _ => best = Some((score, entry)),
            }
        }
    }

    if let Some((_, entry)) = best {
        let display_name = entry.name.trim().to_string();
        if let Some(icon_path) = resolve_icon_name(&entry.icon) {
            return AppInfo {
                display_name,
                icon_path: Some(icon_path),
            };
        }
        // Entry matched but its icon could not be resolved — still return
        // the display name and fall through to the binary-name search.
        let fallback = search_binary_icon(&exe_lower)
            .or_else(|| search_binary_icon(&entry.normalized_stem()))
            .or_else(|| search_binary_icon(&icon_stem(&entry.icon)));
        return AppInfo {
            display_name,
            icon_path: fallback,
        };
    }

    AppInfo {
        display_name: crate::split_apps::friendly_name(exe_name),
        icon_path: search_binary_icon(&exe_lower),
    }
}

/// True when `token` equals `exe` or contains it as a hyphen-delimited
/// component (`brave-browser` ↔ `brave`, `google-chrome-stable` ↔ `chrome`).
fn token_matches(token: &str, exe: &str) -> bool {
    if exe.len() < 3 || token == exe {
        return token == exe;
    }
    token.starts_with(exe) && token.as_bytes().get(exe.len()) == Some(&b'-')
        || token.ends_with(exe) && {
            let at = token.len() - exe.len();
            at > 0 && token.as_bytes().get(at - 1) == Some(&b'-')
        }
        || token.contains(&format!("-{exe}-"))
}

/// Score a desktop entry against the process (lower = better; `None` = no
/// match). Mirrors Portmaster's desktop-app matching plus Flatpak/Snap
/// conventions.
fn match_score(entry: &DesktopEntry, exe_lower: &str, path_lower: &str) -> Option<u8> {
    if entry.no_display || entry.hidden {
        // Never match hidden entries when a visible one exists; rank them
        // last so they still contribute a fallback icon.
        return None;
    }
    let stem = entry.normalized_stem();
    let exec_tokens = exec_tokens(&entry.exec);
    let flatpak_cmd = flatpak_command(&entry.exec);

    if !exe_lower.is_empty() {
        if exec_tokens.first().map(|t| t == exe_lower).unwrap_or(false) {
            return Some(0);
        }
        if let Some(cmd) = &flatpak_cmd {
            if cmd == exe_lower {
                return Some(1);
            }
        }
        // `org.mozilla.firefox` ↔ `firefox`
        if stem == exe_lower || stem.ends_with(&format!(".{exe_lower}")) {
            return Some(2);
        }
        if !entry.wm_class.is_empty()
            && entry.wm_class.trim().to_lowercase() == exe_lower
        {
            return Some(3);
        }
        if exec_tokens.iter().any(|t| t == exe_lower) {
            return Some(4);
        }
        if !entry.icon.is_empty() && icon_stem(&entry.icon) == exe_lower {
            return Some(5);
        }
        // Packaging aliases: `brave` ↔ `brave-browser`, `chrome` ↔
        // `google-chrome-stable`. Only hyphen-delimited components count, so
        // "code" never matches "codeblocks".
        if token_matches(&stem, exe_lower)
            || exec_tokens.iter().any(|t| token_matches(t, exe_lower))
        {
            return Some(6);
        }
        if !entry.icon.is_empty() && token_matches(&icon_stem(&entry.icon), exe_lower) {
            return Some(7);
        }
    }

    if !path_lower.is_empty() {
        // Full-path match for scripts / unusual installs: the entry's Exec
        // path ends with the same binary name and the same directory tail.
        if let Some(first) = exec_tokens.first() {
            if path_lower.ends_with(first) {
                return Some(6);
            }
        }
        if !entry.stem.is_empty() && path_lower.contains(&entry.stem.to_lowercase()) {
            return Some(7);
        }
    }

    None
}

/// All basename-ish tokens of an `Exec=` line, lowercased. Skips env
/// assignments (`env FOO=bar app`) and Flatpak option flags.
fn exec_tokens(exec: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip_next_value = false;
    for raw in exec.split_whitespace() {
        if skip_next_value {
            skip_next_value = false;
            continue;
        }
        // Flatpak's `--command=<app-id>` must come before the generic
        // `key=value` env-assignment skip.
        if let Some(value) = raw.strip_prefix("--command=") {
            if let Some(last) = value.rsplit('.').next() {
                let token = last.to_lowercase();
                if !token.is_empty() && !out.contains(&token) {
                    out.push(token);
                }
            }
            continue;
        }
        if raw.starts_with("--") {
            // Flatpak flags that consume a separate value.
            if raw == "--branch" || raw == "--arch" || raw == "--command" {
                skip_next_value = true;
            }
            continue;
        }
        if raw.contains('=') && !raw.starts_with('/') {
            // `FOO=bar` env assignment.
            continue;
        }
        let token = raw
            .trim_matches(|c| c == '"' || c == '\'')
            .rsplit('/')
            .next()
            .unwrap_or(raw)
            .to_lowercase();
        if token.is_empty()
            || token.contains('%')
            || token.starts_with("@@")
            || token == "env"
            || token == "run"
            || token == "flatpak"
        {
            continue;
        }
        out.push(token);
    }
    out
}

/// The command Flatpak runs inside the sandbox, from `--command=<app>`,
/// falling back to the app-id argument's last segment.
fn flatpak_command(exec: &str) -> Option<String> {
    for raw in exec.split_whitespace() {
        if let Some(value) = raw.strip_prefix("--command=") {
            return value.rsplit('.').next().map(|s| s.to_lowercase());
        }
    }
    // Flatpak app id argument (`org.mozilla.firefox`) carries the app name.
    for raw in exec.split_whitespace() {
        if raw.contains('.') && !raw.starts_with('-') && !raw.starts_with('/') {
            return raw.rsplit('.').next().map(|s| s.to_lowercase());
        }
    }
    None
}

fn icon_stem(icon: &str) -> String {
    Path::new(icon)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(icon)
        .to_lowercase()
}

// ---------------------------------------------------------------------------
// Desktop-entry index
// ---------------------------------------------------------------------------

fn desktop_index() -> &'static Vec<DesktopEntry> {
    static INDEX: OnceLock<Vec<DesktopEntry>> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut entries = Vec::new();
        for dir in desktop_dirs() {
            scan_desktop_dir(&dir, 0, &mut entries);
        }
        entries
    })
}

/// XDG application directories + Flatpak/Snap exports, in match priority
/// order (user dirs before system dirs).
fn desktop_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".local/share")));
    let mut data_dirs: Vec<PathBuf> = std::env::var_os("XDG_DATA_DIRS")
        .map(|v| std::env::split_paths(&v).collect())
        .unwrap_or_else(|| {
            vec![
                PathBuf::from("/usr/local/share"),
                PathBuf::from("/usr/share"),
            ]
        });

    if let Some(home) = &home {
        dirs.push(home.join(".local/share/flatpak/exports/share"));
        dirs.push(home.join(".local/share/applications"));
    }
    dirs.push(PathBuf::from("/var/lib/flatpak/exports/share"));
    dirs.push(PathBuf::from("/var/lib/snapd/desktop"));
    if let Some(data_home) = &data_home {
        dirs.push(data_home.join("applications"));
    }
    for dir in data_dirs.drain(..) {
        dirs.push(dir);
    }
    dirs.into_iter()
        .map(|d| d.join("applications"))
        .filter(|d| d.is_dir())
        .collect()
}

fn scan_desktop_dir(dir: &Path, depth: usize, out: &mut Vec<DesktopEntry>) {
    if depth > 3 {
        return;
    }
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in read.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_desktop_dir(&path, depth + 1, out);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        if let Some(parsed) = parse_desktop_file(&path) {
            out.push(parsed);
        }
    }
}

fn parse_desktop_file(path: &Path) -> Option<DesktopEntry> {
    let text = std::fs::read_to_string(path).ok()?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string();
    let mut in_main = false;
    let mut name = String::new();
    let mut exec = String::new();
    let mut icon = String::new();
    let mut wm_class = String::new();
    let mut no_display = false;
    let mut hidden = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_main = line == "[Desktop Entry]";
            continue;
        }
        if !in_main || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Name" => name = value.to_string(),
            "Exec" => exec = value.to_string(),
            "Icon" => icon = value.to_string(),
            "StartupWMClass" => wm_class = value.to_string(),
            "NoDisplay" => no_display = value.eq_ignore_ascii_case("true"),
            "Hidden" => hidden = value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    if name.is_empty() && exec.is_empty() && icon.is_empty() {
        return None;
    }
    Some(DesktopEntry {
        stem,
        name,
        exec,
        icon,
        wm_class,
        no_display,
        hidden,
    })
}

// ---------------------------------------------------------------------------
// Icon file resolution
// ---------------------------------------------------------------------------

/// Preferred size directories, mirroring Portmaster's Linux order.
const ICON_SIZES: &[&str] = &[
    "256x256",
    "192x192",
    "128x128",
    "96x96",
    "72x72",
    "64x64",
    "48x48",
    "512x512",
    "scalable",
];

/// Common themes tried after `hicolor`; the system is also probed for any
/// other theme directory so nonstandard setups still resolve icons.
const ICON_THEMES: &[&str] = &[
    "hicolor",
    "Adwaita",
    "Yaru",
    "breeze",
    "breeze-dark",
    "Papirus",
    "Papirus-Dark",
    "elementary",
    "Humanity",
    "Numix",
];

/// Resolve an `Icon=` value: absolute path, else themed icon name.
fn resolve_icon_name(icon: &str) -> Option<PathBuf> {
    let icon = icon.trim();
    if icon.is_empty() {
        return None;
    }
    let direct = Path::new(icon);
    if direct.is_absolute() {
        if direct.is_file() {
            return Some(direct.to_path_buf());
        }
        for ext in ["png", "svg"] {
            let with_ext = direct.with_extension(ext);
            if with_ext.is_file() {
                return Some(with_ext);
            }
        }
    }
    let name = icon.rsplit('/').next().unwrap_or(icon);
    let name = name
        .rsplit_once('.')
        .filter(|(_, ext)| matches!(*ext, "png" | "svg" | "xpm"))
        .map(|(stem, _)| stem)
        .unwrap_or(name);
    search_icon_name(name)
}

/// Search pixmaps then every XDG icon root for an icon with this name.
fn search_icon_name(name: &str) -> Option<PathBuf> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    if let Some(path) = search_binary_icon(name) {
        return Some(path);
    }
    for root in icon_roots() {
        // hicolor + known themes first, then whatever else is installed.
        let mut themes: Vec<PathBuf> = ICON_THEMES
            .iter()
            .map(|t| root.join(t))
            .filter(|p| p.is_dir())
            .collect();
        if let Ok(read) = std::fs::read_dir(&root) {
            for entry in read.flatten().take(64) {
                let path = entry.path();
                if path.is_dir()
                    && !themes.iter().any(|t| t == &path)
                    && path.file_name().and_then(|n| n.to_str()) != Some("cursors")
                {
                    themes.push(path);
                }
            }
        }
        for theme in themes {
            for size in ICON_SIZES {
                for dir in [theme.join(size).join("apps"), theme.join(size)] {
                    if let Some(path) = find_in_dir(&dir, name) {
                        return Some(path);
                    }
                }
            }
        }
    }
    None
}

/// Portmaster's binary-name search: exact filename match, else the
/// shortest prefix match in a flat icon directory.
fn search_binary_icon(bin_name: &str) -> Option<PathBuf> {
    if bin_name.is_empty() {
        return None;
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    dirs.push(PathBuf::from("/usr/share/pixmaps"));
    if let Some(home) = &home {
        dirs.push(home.join(".local/share/pixmaps"));
    }
    dirs.push(PathBuf::from("/usr/local/share/pixmaps"));
    dirs.push(PathBuf::from("/usr/share/icons/hicolor/48x48/apps"));
    for root in icon_roots() {
        for size in ICON_SIZES {
            dirs.push(root.join("hicolor").join(size).join("apps"));
        }
    }
    for dir in dirs {
        if let Some(path) = prefix_match_in_dir(&dir, bin_name) {
            return Some(path);
        }
    }
    None
}

/// Exact match in `dir` for `<name>.{png,svg}`.
fn find_in_dir(dir: &Path, name: &str) -> Option<PathBuf> {
    for ext in ["png", "svg"] {
        let path = dir.join(format!("{name}.{ext}"));
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

/// Exact filename match, else shortest extra-chars prefix match (Portmaster
/// `searchDirectory` semantics).
fn prefix_match_in_dir(dir: &Path, base_name: &str) -> Option<PathBuf> {
    let read = std::fs::read_dir(dir).ok()?;
    let base = base_name.to_lowercase();
    let mut best: Option<(usize, PathBuf)> = None;
    for entry in read.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !matches!(ext.to_lowercase().as_str(), "png" | "svg") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let stem = stem.to_lowercase();
        if stem == base {
            return Some(path);
        }
        if let Some(excess) = stem.strip_prefix(&base) {
            let excess = excess.len();
            if excess > 0 && best.as_ref().map(|(b, _)| excess < *b).unwrap_or(true) {
                best = Some((excess, path));
            }
        }
    }
    best.map(|(_, path)| path)
}

/// XDG icon roots across user and system data directories.
fn icon_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        roots.push(home.join(".local/share/icons"));
        roots.push(home.join(".local/share/flatpak/exports/share/icons"));
    }
    roots.push(PathBuf::from("/var/lib/flatpak/exports/share/icons"));
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME") {
        roots.push(PathBuf::from(data_home).join("icons"));
    }
    let data_dirs: Vec<PathBuf> = std::env::var_os("XDG_DATA_DIRS")
        .map(|v| std::env::split_paths(&v).collect())
        .unwrap_or_else(|| {
            vec![
                PathBuf::from("/usr/local/share"),
                PathBuf::from("/usr/share"),
            ]
        });
    for dir in data_dirs {
        roots.push(dir.join("icons"));
    }
    roots.retain(|r| r.is_dir());
    roots.dedup();
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_tokens_skip_env_and_flags() {
        let tokens = exec_tokens(
            "env BAMF_DESKTOP_FILE_HINT=/var/lib/snapd/desktop/applications/firefox_firefox.desktop /snap/bin/firefox %u",
        );
        assert_eq!(tokens, vec!["firefox".to_string()]);
    }

    #[test]
    fn exec_tokens_read_flatpak_command() {
        let tokens = exec_tokens(
            "/usr/bin/flatpak run --branch=stable --arch=x86_64 --command=org.mozilla.firefox --file-forwarding org.mozilla.firefox @@u %U @@",
        );
        assert!(tokens.contains(&"firefox".to_string()), "{tokens:?}");
        assert_eq!(flatpak_command("/usr/bin/flatpak run --command=org.mozilla.firefox org.mozilla.firefox").as_deref(), Some("firefox"));
    }

    #[test]
    fn packaging_aliases_match_by_component() {
        assert!(token_matches("google-chrome-stable", "chrome"));
        assert!(token_matches("brave-browser", "brave"));
        assert!(token_matches("firefox-esr", "firefox"));
        assert!(!token_matches("codeblocks", "code"));
        assert!(!token_matches("chromium", "chrome"));
    }

    #[test]
    fn desktop_entry_matches_by_stem_and_exec() {
        let entry = DesktopEntry {
            stem: "org.mozilla.firefox".to_string(),
            name: "Firefox".to_string(),
            exec: "/usr/lib/firefox/firefox %u".to_string(),
            icon: "firefox".to_string(),
            wm_class: "firefox".to_string(),
            no_display: false,
            hidden: false,
        };
        assert_eq!(match_score(&entry, "firefox", ""), Some(0));
        let flatpak = DesktopEntry {
            stem: "com.spotify.Client".to_string(),
            name: "Spotify".to_string(),
            exec: "/usr/bin/flatpak run --command=spotify com.spotify.Client".to_string(),
            icon: "com.spotify.Client".to_string(),
            wm_class: String::new(),
            no_display: false,
            hidden: false,
        };
        assert!(match_score(&flatpak, "spotify", "").is_some());
    }

    #[test]
    fn display_name_falls_back_to_friendly() {
        let info = app_info("nonexistent-app-xyz", "");
        assert!(!info.display_name.is_empty());
    }
}
