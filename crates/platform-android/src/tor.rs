//! Tor on Android via the official expert bundle (`libTor.so` + geoip + PTs).
//!
//! Bundle layout expected under the app files / native lib dir:
//! - `{native_lib_dir}/libTor.so`          — PIE tor binary packaged as .so
//! - `{tor_home}/data/geoip`, `geoip6`
//! - `{tor_home}/pluggable_transports/lyrebird`
//! - generated `{tor_home}/torrc` + `{tor_home}/data/` DataDirectory

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::progress::set_progress;
use crate::socks_tun::{start_socks_system_tunnel, stop_socks_system_tunnel};

static TOR: OnceLock<Mutex<Option<TorHandle>>> = OnceLock::new();

struct TorHandle {
    child: Option<Child>,
    socks_port: u16,
    home: PathBuf,
}

fn slot() -> &'static Mutex<Option<TorHandle>> {
    TOR.get_or_init(|| Mutex::new(None))
}

pub fn is_tor_running() -> bool {
    slot().lock().map(|g| g.is_some()).unwrap_or(false)
}

pub fn tor_socks_port() -> Option<u16> {
    slot()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|h| h.socks_port))
}

pub fn tor_bootstrap_hint() -> String {
    // Real bootstrap: SOCKS opens before consensus, so port-only is fake.
    // Parse "Bootstrapped NN%" from tor-stdout.log (Log notice stdout).
    let guard = slot().lock().ok();
    let info = guard.as_ref().and_then(|g| {
        g.as_ref().map(|h| (h.socks_port, h.home.clone()))
    });
    match info {
        None => String::from("STOPPED"),
        Some((port, home)) => {
            let pct = bootstrap_percent(&home);
            if pct >= 100 && port_open(port) {
                format!("OK pct=100 socks=127.0.0.1:{port}")
            } else if pct >= 0 {
                format!("BOOTSTRAPPING pct={pct} socks_port={port}")
            } else if port_open(port) {
                // No log line yet — still bootstrapping, not ready.
                format!("BOOTSTRAPPING pct=5 socks_port={port}")
            } else {
                format!("BOOTSTRAPPING pct=0 socks_port={port}")
            }
        }
    }
}

fn bootstrap_percent(home: &Path) -> i32 {
    // Prefer the dedicated notice log (line-flushed by Tor), and fall back to
    // the older stdout capture so both layouts work.
    for name in ["tor-notice.log", "tor-stdout.log"] {
        let log = home.join(name);
        let data = match fs::read(&log) {
            Ok(d) => d,
            Err(_) => continue,
        };
        // Tail 64 KB is enough (bootstrap lines are recent).
        let start = data.len().saturating_sub(65536);
        let tail = String::from_utf8_lossy(&data[start..]);
        let mut last = -1;
        for line in tail.lines().rev() {
            if let Some(idx) = line.rfind("Bootstrapped ") {
                let rest = &line[idx + "Bootstrapped ".len()..];
                let mut num = String::new();
                for ch in rest.chars() {
                    if ch.is_ascii_digit() {
                        num.push(ch);
                    } else if !num.is_empty() {
                        break;
                    }
                }
                if let Ok(v) = num.parse::<i32>() {
                    last = v.clamp(0, 100);
                    break;
                }
            }
        }
        if last >= 0 {
            return last;
        }
    }
    -1
}

fn port_open(port: u16) -> bool {
    TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).is_ok()
}

fn pick_free_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn wait_for_port(port: u16, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if port_open(port) {
            return true;
        }
        thread::sleep(Duration::from_millis(120));
    }
    false
}

fn log_line(home: &Path, msg: &str) {
    let path = home.join("tor-tunnel.log");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(
            f,
            "[{}] {}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            msg
        );
    }
    eprintln!("tor: {msg}");
}

/// Prepare Tor home from Java-extracted assets.
///
/// `tor_home` should already contain:
/// - data/geoip, data/geoip6 (and optionally torrc-defaults)
/// - pluggable_transports/lyrebird (chmod +x done on Java side)
///
/// `native_lib_dir` is `ApplicationInfo.nativeLibraryDir` (contains libTor.so).
pub fn prepare_tor_home(tor_home: &Path, native_lib_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(tor_home.join("data")).context("create tor data dir")?;
    let bundled = native_lib_dir.join("libTor.so");
    let local = tor_home.join("libTor.so");
    // Execute the bundled binary directly from nativeLibraryDir: it is the
    // one location Android 10+ (W^X) allows an app to exec from, and the
    // per-ABI packaging guarantees its ELF matches this device. A stale
    // files-dir copy (older builds copied it there) must never shadow it —
    // a wrong-arch or blocked copy is exactly the "OS error" users saw.
    let lib_tor = if bundled.exists() {
        bundled
    } else if local.exists() {
        local
    } else {
        bail!(
            "libTor.so not found in {} or {}. This build bundles Tor for arm64-v8a only; \
             this device reports {}.",
            tor_home.display(),
            native_lib_dir.display(),
            std::env::consts::ARCH
        );
    };
    // Mark executable best-effort (extracted native libs already are).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&lib_tor) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(&lib_tor, perms);
        }
    }
    Ok(lib_tor)
}

fn write_torrc(home: &Path, socks_port: u16) -> Result<PathBuf> {
    let data_dir = home.join("data");
    fs::create_dir_all(&data_dir)?;
    let geoip = data_dir.join("geoip");
    let geoip6 = data_dir.join("geoip6");
    let lyrebird = home.join("pluggable_transports").join("lyrebird");

    let mut body = String::new();
    body.push_str(&format!("DataDirectory {}\n", data_dir.display()));
    body.push_str(&format!("SocksPort 127.0.0.1:{socks_port}\n"));
    body.push_str("SocksPolicy accept 127.0.0.1\n");
    body.push_str("SocksPolicy reject *\n");
    body.push_str("AvoidDiskWrites 1\n");
    body.push_str("CookieAuthentication 0\n");
    body.push_str("ControlPort 0\n");
    // Hard Tor RAM caps (v0.4.24 ultra): single CPU, one pending onion,
    // lazy consensus (no early dir fetch, no extra-info), connection
    // padding off, no unused ports. Static accounting in RAM_ACCOUNTING.md:
    // consensus ~70 MB gz decompressed -> ~35-45 MB with lazy fetch;
    // circuit/onion heap 15-25 MB -> 8-12 MB. Trims ~20 MB vs 0.4.23 caps.
    body.push_str("NumCPUs 1\n");
    body.push_str("ClientOnly 1\n");
    // Keep the default entry-guard behaviour: disabling guards (older build)
    // made some networks limp at "Asking for relay descriptors".
    body.push_str("ORPort 0\n");
    body.push_str("DirPort 0\n");
    body.push_str("HTTPTunnelPort 0\n");
    body.push_str("ConnectionPadding 0\n");
    body.push_str("ReducedConnectionPadding 1\n");
    body.push_str("DownloadExtraInfo 0\n");
    body.push_str("TestSocks 0\n");
    body.push_str("WarnUnsafeSocks 0\n");
    body.push_str("DisableNetwork 0\n");
    // Bootstrap reliability on slow mobile networks: keep retrying dir
    // mirrors and keep several descriptor fetches in flight so a single
    // flaky mirror can never pin us at 45-50%.
    body.push_str("ClientBootstrapConsensusAuthorityDownloadSchedule 2,4,8,16,32,60,120\n");
    body.push_str("ClientBootstrapConsensusFallbackDownloadSchedule 2,4,8,16,32,60,120\n");
    body.push_str("ClientBootstrapConsensusMaxInProgressTries 6\n");
    body.push_str("ClientBootstrapConsensusMaxDownloadTries 12\n");
    // Log to a real file too: when stdout is a file, C stdio may buffer, so
    // the UI could read a stale percentage. Tor's file logger flushes per line.
    body.push_str("Log notice stdout\n");
    body.push_str(&format!("Log notice file {}\n", home.join("tor-notice.log").display()));
    if geoip.exists() {
        body.push_str(&format!("GeoIPFile {}\n", geoip.display()));
    }
    // No GeoIPv6File: Android Tor is IPv4-only (proxy bypass + ForceVpn).
    // geoip6 mmap cost ~10-15 MB RSS for no visible feature.
    if let Some(_v6) = geoip6.exists().then_some(()) {
        // Keep the file on disk for debugging but do not mmap it via torrc.
        let _ = _v6;
    }
    if lyrebird.exists() {
        body.push_str(&format!(
            "ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec {}\n",
            lyrebird.display()
        ));
        body.push_str(&format!(
            "ClientTransportPlugin snowflake exec {}\n",
            lyrebird.display()
        ));
    }
    for name in ["user-bridges.conf", "user-exit.conf"] {
        let extra = home.join(name);
        match fs::symlink_metadata(&extra) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("inspect {}", extra.display())),
        }
        let s = fs::read_to_string(&extra).with_context(|| format!("read {}", extra.display()))?;
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            body.push('\n');
            body.push_str(trimmed);
            body.push('\n');
        }
    }

    let torrc = home.join("torrc");
    fs::write(&torrc, body).context("write torrc")?;
    Ok(torrc)
}

/// Start Tor SOCKS only (no system tunnel yet).
pub fn start_tor_socks(tor_home: &Path, native_lib_dir: &Path) -> Result<u16> {
    stop_tor()?;
    set_progress("tor", 0.1, "preparing expert bundle");

    let lib_tor = prepare_tor_home(tor_home, native_lib_dir)?;
    let socks_port = pick_free_port()?;
    let torrc = write_torrc(tor_home, socks_port)?;
    log_line(tor_home, &format!("starting {} -f {}", lib_tor.display(), torrc.display()));

    set_progress("tor", 0.25, format!("launching libTor.so socks={socks_port}"));

    let log_path = tor_home.join("tor-stdout.log");
    let stdout_file = fs::File::create(&log_path).ok();
    let stderr_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(tor_home.join("tor-stderr.log"))
        .ok();

    let mut cmd = Command::new(&lib_tor);
    cmd.arg("-f")
        .arg(&torrc)
        .current_dir(tor_home)
        .stdin(Stdio::null());
    if let Some(f) = stdout_file {
        cmd.stdout(Stdio::from(f));
    } else {
        cmd.stdout(Stdio::null());
    }
    if let Some(f) = stderr_file {
        cmd.stderr(Stdio::from(f));
    } else {
        cmd.stderr(Stdio::null());
    }

    let child = cmd.spawn().with_context(|| {
        format!(
            "failed to exec {}. Tor is bundled for arm64-v8a; verify the APK's lib/arm64-v8a/libTor.so.",
            lib_tor.display()
        )
    })?;

    set_progress("tor", 0.45, "bootstrapping (waiting for SOCKS)");
    if !wait_for_port(socks_port, Duration::from_secs(90)) {
        // Kill failed child
        let mut handle = TorHandle {
            child: Some(child),
            socks_port,
            home: tor_home.to_path_buf(),
        };
        if let Some(mut c) = handle.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        bail!(
            "Tor SOCKS did not become ready on 127.0.0.1:{socks_port} within 90s. See {}",
            log_path.display()
        );
    }

    log_line(tor_home, &format!("SOCKS ready on {socks_port}"));
    *slot()
        .lock()
        .map_err(|_| anyhow::anyhow!("tor lock poisoned"))? = Some(TorHandle {
        child: Some(child),
        socks_port,
        home: tor_home.to_path_buf(),
    });

    // 0.70 = SOCKS listening; full device tunnel still required for 1.0.
    // UI continues progress while circuits build, then attaches VpnService.
    set_progress(
        "tor",
        0.70,
        format!("SOCKS ready :{socks_port} — attaching system tunnel next"),
    );
    Ok(socks_port)
}

/// Attach system-wide routing: tun2proxy on VpnService TUN → Tor SOCKS.
pub fn start_tor_system_tunnel(tun_fd: i32) -> Result<()> {
    let port = tor_socks_port().ok_or_else(|| anyhow::anyhow!("Tor SOCKS is not running"))?;
    set_progress("tor", 0.82, format!("starting system tunnel via tun2proxy → :{port}"));
    // Tor OR connections must not loop — Java VpnService.protect / package
    // exclusion is primary; we do not add broad bypass here (guards change).
    start_socks_system_tunnel(tun_fd, port, &[])?;
    set_progress("tor", 1.0, "system tunnel active — device traffic via Tor");
    Ok(())
}

pub fn stop_tor() -> Result<()> {
    let _ = stop_socks_system_tunnel();
    let mut guard = slot()
        .lock()
        .map_err(|_| anyhow::anyhow!("tor lock poisoned"))?;
    if let Some(mut handle) = guard.take() {
        if let Some(mut child) = handle.child.take() {
            let _ = child.kill();
            // Short wait
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
        log_line(&handle.home, "tor stopped");
    }
    Ok(())
}
