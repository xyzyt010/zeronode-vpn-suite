/// Parsed metadata from a WireGuard `.conf` file for summary display.
#[derive(Clone, Debug, Default)]
pub struct WgSummary {
    pub endpoint: Option<String>,
    pub public_key: Option<String>,
    pub address: Option<String>,
}

/// Extract `[Interface] Address`, `[Peer] PublicKey`, and `[Peer] Endpoint` from WireGuard config text.
pub fn parse_wg_summary(content: &str) -> WgSummary {
    let mut endpoint = None;
    let mut public_key = None;
    let mut address = None;
    let mut in_interface = false;
    let mut in_peer = false;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") {
            in_interface = true;
            in_peer = false;
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            in_interface = false;
            in_peer = true;
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            match (k, in_interface, in_peer) {
                ("Address", true, false) => {
                    address = v.split(',').next().map(|s| s.trim().to_string());
                }
                ("PublicKey", false, true) => public_key = Some(v.to_string()),
                ("Endpoint", false, true) => endpoint = Some(v.to_string()),
                _ => {}
            }
        }
    }
    WgSummary {
        endpoint,
        public_key,
        address,
    }
}

/// Host portion of `host:port` or `[ipv6]:port`.
pub fn host_from_endpoint(endpoint: &str) -> String {
    let e = endpoint.trim();
    if let Some(rest) = e.strip_prefix('[') {
        return rest
            .split_once(']')
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| e.to_string());
    }
    e.rsplit_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| e.to_string())
}
