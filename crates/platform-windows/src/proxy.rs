//! Plain-proxy system settings on Windows (WinINet registry).
//!
//! Unlike the Tor system TUN (which deliberately writes NO permanent proxy
//! values), an explicit user Proxy profile means "route my apps through
//! this host" — so we set the per-user WinINet proxy and restore it on
//! disconnect. No secrets are written: only `host:port` + enable flag.
//!
//! Non-Windows builds get inert stubs so shared call sites compile.

use vpn_suite_core::proxy::ProxyKind;

/// Apply the OS proxy for a plain proxy profile. Returns true when applied.
///
/// SOCKS kinds map to a `socks=host:port` override; HTTP/HTTPS map to
/// `http=`/`https=` so browsers pick the right handler.
#[cfg(target_os = "windows")]
pub fn proxy_apply(host: &str, port: u16, kind: ProxyKind, _username: Option<String>) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    if host.trim().is_empty() || port == 0 {
        return false;
    }
    let server_value: String = match kind {
        ProxyKind::Socks4 | ProxyKind::Socks5 => format!("socks={host}:{port}"),
        ProxyKind::Http => format!("http={host}:{port}"),
        ProxyKind::Https => format!("https={host}:{port}"),
    };
    // HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    let subkey: Vec<u16> = OsStr::new(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
    )
    .encode_wide()
    .chain(std::iter::once(0))
    .collect();
    let server_w: Vec<u16> = OsStr::new(&server_value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let r#override: Vec<u16> = OsStr::new("<local>")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
            KEY_SET_VALUE, REG_DWORD, REG_SZ,
        };
        let mut key: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        ) != 0
        {
            return false;
        }
        let mut ok = true;
        let set_dword = |name: &str, v: u32| -> bool {
            let n: Vec<u16> = OsStr::new(name).encode_wide().chain(std::iter::once(0)).collect();
            RegSetValueExW(
                key,
                n.as_ptr(),
                0,
                REG_DWORD,
                &v as *const u32 as *const u8,
                4,
            ) == 0
        };
        let set_sz = |name: &str, val: &[u16]| -> bool {
            let n: Vec<u16> = OsStr::new(name).encode_wide().chain(std::iter::once(0)).collect();
            RegSetValueExW(
                key,
                n.as_ptr(),
                0,
                REG_SZ,
                val.as_ptr() as *const u8,
                (val.len() * 2) as u32,
            ) == 0
        };
        ok &= set_sz("ProxyServer", &server_w);
        ok &= set_sz("ProxyOverride", &r#override);
        ok &= set_dword("ProxyEnable", 1);
        RegCloseKey(key);
        if ok {
            tracing::info!(
                "proxy: applied {} {host}:{port} via WinINet",
                kind.display_name()
            );
        }
        ok
    }
}

#[cfg(not(target_os = "windows"))]
pub fn proxy_apply(
    _host: &str,
    _port: u16,
    _kind: ProxyKind,
    _username: Option<String>,
) -> bool {
    false
}

/// Restore: disable the WinINet proxy (inert off Windows).
#[cfg(target_os = "windows")]
pub fn proxy_disable_all() {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    unsafe {
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY_CURRENT_USER, KEY_SET_VALUE,
            REG_DWORD,
        };
        let subkey: Vec<u16> = OsStr::new(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
        )
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
        let mut key = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        ) != 0
        {
            return;
        }
        let name: Vec<u16> = OsStr::new("ProxyEnable")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let v: u32 = 0;
        RegSetValueExW(
            key,
            name.as_ptr(),
            0,
            REG_DWORD,
            &v as *const u32 as *const u8,
            4,
        );
        RegCloseKey(key);
        tracing::info!("proxy: WinINet proxy disabled");
    }
}

#[cfg(not(target_os = "windows"))]
pub fn proxy_disable_all() {}
