//! macOS platform implementation for the ZeroNode VPN suite (client v1).
//!
//! Scope for v1:
//! - Plain **Proxy** profiles fully work: applied via `networksetup`
//!   (`-setwebproxy` / `-setsecurewebproxy` / `-setsocksfirewallproxy`)
//!   on the default network service, restored on disconnect. No secrets
//!   are stored — only host:port + enable flag.
//! - VPN tunnels (WireGuard / OpenVPN / PPTP / Outline / Tor system route)
//!   are honest stubs: every start path returns an "unsupported on macOS
//!   v1" notice instead of pretending. The app still builds, lists
//!   profiles, resolves GeoIP, and runs the connection map.
//!
//! Non-macOS builds get inert stubs so shared call sites compile anywhere.

use std::process::Command;
use vpn_suite_core::proxy::ProxyKind;

fn macos() -> bool {
    cfg!(target_os = "macos")
}

/// True when running as root.
pub fn is_elevated() -> bool {
    // `id -u` is universal on macOS; insecure env vars are not consulted.
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_some_and(|s| s.trim() == "0")
}

/// macOS has no UAC-style self-relaunch; elevation goes through `osascript`.
/// v1 returns an error so callers show the honest "Admin only" state.
pub fn relaunch_elevated_with_args(_args: &[&str]) -> anyhow::Result<()> {
    anyhow::bail!("elevation relaunch is not implemented on macOS v1")
}

/// Exit after a (never-happening on macOS) relaunch.
pub fn exit_after_relaunch() -> ! {
    std::process::exit(0)
}

/// Best-effort process kill by image name (`pkill -x`).
pub fn kill_process_by_name(image: &str) -> u32 {
    if !macos() {
        return 0;
    }
    let base = image.trim_end_matches(".exe");
    match Command::new("pkill").arg("-x").arg(base).status() {
        Ok(_) => 1,
        Err(_) => 0,
    }
}

pub fn kill_process_image(image: &str) -> u32 {
    kill_process_by_name(image)
}

// ---------------------------------------------------------------------------
// Proxy (real on macOS via networksetup)
// ---------------------------------------------------------------------------

/// Opaque guard for API parity with Linux; macOS restore is explicit
/// (all proxies off) rather than value-restore in v1.
#[derive(Clone, Debug, Default)]
pub struct ProxyGuard;

fn network_service() -> Option<String> {
    // Preferred service: the one carrying the default route.
    let out = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let iface = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface:"))
        .map(str::trim)?
        .to_string();
    // Map interface → service name via networksetup -listnetworkserviceorder.
    let order = Command::new("networksetup")
        .arg("-listnetworkserviceorder")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&order.stdout);
    // Lines look like: `(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)`.
    let mut current: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix('(').and_then(|s| s.split_once(')')) {
            current = Some(rest.1.trim().to_string());
        } else if t.starts_with("(Hardware Port:") && t.contains(&iface) {
            if let Some(name) = current.clone() {
                if !name.is_empty() {
                    return Some(name);
                }
            }
        }
    }
    None
}

fn ns(args: &[&str]) -> bool {
    Command::new("networksetup")
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Apply a plain proxy as the macOS system proxy on the default service.
/// Returns true when networksetup accepted the change.
pub fn proxy_apply(host: &str, port: u16, kind: ProxyKind, _username: Option<String>) -> bool {
    if !macos() || host.trim().is_empty() || port == 0 {
        return false;
    }
    let Some(service) = network_service() else {
        tracing::warn!("proxy: no default network service found");
        return false;
    };
    let port_s = port.to_string();
    let ok = match kind {
        ProxyKind::Socks4 | ProxyKind::Socks5 => {
            ns(&[
                "-setsocksfirewallproxy",
                &service,
                host,
                &port_s,
            ]) && ns(&["-setsocksfirewallproxystate", &service, "on"])
        }
        ProxyKind::Http => {
            ns(&["-setwebproxy", &service, host, &port_s])
                && ns(&["-setwebproxystate", &service, "on"])
        }
        ProxyKind::Https => {
            ns(&["-setsecurewebproxy", &service, host, &port_s])
                && ns(&["-setsecurewebproxystate", &service, "on"])
        }
    };
    // Never proxy localhost (loopback services must keep working).
    let _ = ns(&[
        "-setproxybypassdomains",
        &service,
        "*.local",
        "169.254/16",
        "127.0.0.1",
        "localhost",
    ]);
    if ok {
        tracing::info!(
            "proxy: applied {} {host}:{port} on service {service}",
            kind.display_name()
        );
    }
    ok
}

/// Tor-compat shim: enable a local SOCKS5 (127.0.0.1:port) for the session.
pub fn proxy_enable(socks_port: u16) -> Option<ProxyGuard> {
    if proxy_apply("127.0.0.1", socks_port, ProxyKind::Socks5, None) {
        Some(ProxyGuard)
    } else {
        None
    }
}

/// Restore: all proxy protocols off on the default service.
pub fn proxy_disable_all() {
    if !macos() {
        return;
    }
    let Some(service) = network_service() else {
        return;
    };
    for args in [
        vec!["-setwebproxystate", &service, "off"],
        vec!["-setsecurewebproxystate", &service, "off"],
        vec!["-setsocksfirewallproxystate", &service, "off"],
    ] {
        let _ = ns(&args);
    }
    tracing::info!("proxy: macOS system proxy disabled");
}

// ---------------------------------------------------------------------------
// Tunnels: honest v1 stubs (never pretend)
// ---------------------------------------------------------------------------

fn unsupported<T>(what: &str) -> anyhow::Result<T> {
    anyhow::bail!("{what} is not implemented on macOS v1 (proxy profiles work; tunnels are Windows/Linux-first)")
}

/// Same arity as Linux (`socks_port` + outbound IP hint).
pub fn start_tor_system_tunnel(_socks_port: u16, _outbound_ip: Option<String>) -> anyhow::Result<()> {
    unsupported("Tor system route")
}
pub fn stop_tor_system_tunnel() -> anyhow::Result<()> {
    Ok(())
}
pub fn is_tor_tunnel_running() -> bool {
    false
}

/// Same shape as the Linux `TunnelConfig` fields the UI reads
/// (`server_endpoint` / `tunnel_ip` / `allowed_ips`).
#[derive(Clone, Debug)]
pub struct WireGuardTunnelConfig {
    pub server_endpoint: std::net::SocketAddr,
    pub tunnel_ip: std::net::IpAddr,
    pub allowed_ips: Vec<String>,
}

/// Minimal real parser (endpoint/address/allowed-ips) so profile import and
/// the endpoint display work on macOS; full-tunnel *apply* stays unsupported.
pub fn parse_wireguard_config(contents: &str) -> anyhow::Result<WireGuardTunnelConfig> {
    wg_parse(contents)
}

/// Full-tunnel apply (unsupported v1) — takes the parsed config by value
/// like the Linux/Windows variants.
pub fn start_wireguard_global(_tc: WireGuardTunnelConfig) -> anyhow::Result<()> {
    unsupported("WireGuard")
}
pub fn stop_wireguard_global() -> anyhow::Result<()> {
    Ok(())
}
pub fn is_wireguard_running() -> bool {
    false
}

pub fn start_pptp(
    _server: &str,
    _username: &str,
    _password: &str,
) -> anyhow::Result<()> {
    unsupported("PPTP")
}
pub fn stop_pptp() -> anyhow::Result<()> {
    Ok(())
}
pub fn start_outline(
    _method: &str,
    _password: &str,
    _server_host: &str,
    _server_port: u16,
    _system_wide: bool,
) -> anyhow::Result<u16> {
    unsupported("Outline")
}
pub fn stop_outline() -> anyhow::Result<()> {
    Ok(())
}
pub fn start_openvpn(
    _profile_path: &str,
    _auth_file: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    unsupported("OpenVPN")
}
pub fn stop_openvpn() -> anyhow::Result<()> {
    Ok(())
}
pub fn resolve_tor_binary() -> Option<std::path::PathBuf> {
    // Homebrew / Tor Browser bundle locations (best-effort, v1).
    for cand in [
        "/opt/homebrew/bin/tor",
        "/usr/local/bin/tor",
        "/Applications/Tor Browser.app/Contents/MacOS/Tor/tor",
    ] {
        let p = std::path::PathBuf::from(cand);
        if p.exists() {
            return Some(p);
        }
    }
    None
}
pub fn resolve_lyrebird_binary() -> Option<std::path::PathBuf> {
    None
}

/// Minimal WireGuard `.conf` parse (shared display fields only).
fn wg_parse(contents: &str) -> anyhow::Result<WireGuardTunnelConfig> {
    let mut endpoint = None;
    let mut address = None;
    let mut allowed: Vec<String> = Vec::new();
    let mut section = "";
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = match line.to_ascii_lowercase().as_str() {
                "[interface]" => "if",
                "[peer]" => "peer",
                _ => "",
            };
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match (k.trim(), section) {
                ("Endpoint", "peer") => endpoint = Some(v.trim().to_string()),
                ("Address", "if") => {
                    address = v.split(',').next().map(|s| s.trim().to_string())
                }
                ("AllowedIPs", "peer") => allowed.push(v.trim().to_string()),
                _ => {}
            }
        }
    }
    let endpoint: std::net::SocketAddr = endpoint
        .ok_or_else(|| anyhow::anyhow!("missing Endpoint in [Peer]"))?
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid Endpoint (expected host:port)"))?;
    let tunnel_ip: std::net::IpAddr = address
        .as_deref()
        .and_then(|a| a.split('/').next())
        .ok_or_else(|| anyhow::anyhow!("missing Address in [Interface]"))?
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid Address"))?;
    if allowed.is_empty() {
        allowed.push(String::from("0.0.0.0/0"));
    }
    Ok(WireGuardTunnelConfig {
        server_endpoint: endpoint,
        tunnel_ip,
        allowed_ips: allowed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_wg_conf() {
        let cfg = parse_wireguard_config(
            "[Interface]\nAddress = 10.0.0.2/32\n\n[Peer]\nEndpoint = 1.2.3.4:51820\n",
        )
        .unwrap();
        assert_eq!(cfg.server_endpoint.port(), 51820);
        assert_eq!(cfg.tunnel_ip.to_string(), "10.0.0.2");
        assert_eq!(cfg.allowed_ips, vec![String::from("0.0.0.0/0")]);
    }

    #[test]
    fn rejects_bare_host_endpoint() {
        assert!(parse_wireguard_config("[Interface]\nAddress=10.0.0.2/32\n[Peer]\nEndpoint=host\n").is_err());
    }
}
