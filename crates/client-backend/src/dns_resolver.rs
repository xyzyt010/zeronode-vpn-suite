//! Our own DNS resolver (the "direct DNS" feature).
//!
//! This is the piece Portmaster calls its nameserver: we answer the
//! machine's DNS queries ourselves, forward them to the provider the user
//! picked (plain UDP or encrypted DoH), observe every answer, and hand the
//! answer back byte-for-byte.
//!
//! Why this fixes domain matching: the only way to know *which site* an IP
//! belongs to is to see the answer that produced it. Reverse DNS cannot
//! (CDN edges publish no PTR), and a passive observer sees nothing when the
//! system resolver is never routed through us. Owning the query path gives
//! authoritative, app-scoped answers: the client socket that asked is
//! attributed to a process, and the answer is filed under that app.
//!
//! Safety rules baked in here:
//! * **Never hang** — every upstream exchange has a hard timeout; a failed
//!   upstream yields a fast SERVFAIL, never a stalled client.
//! * **Never loop** — our own upstream sockets carry `SO_MARK`; the
//!   redirect rule returns marked traffic untouched (see `helper.rs`).
//! * **Never blackhole** — the helper's watchdog removes the redirect when
//!   this resolver stops answering (fail-open back to the system resolver).
//! * **Never break the system** — with the takeover OFF (the default until
//!   the user asks for it) this resolver is simply not in the path.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::dns_settings::{DnsPlan, Upstream};

/// SO_MARK value on our own upstream sockets — the redirect rule returns
/// marked traffic untouched, so our resolver can never redirect to itself.
pub const UPSTREAM_MARK: u32 = 0x2A2A;

/// Hard ceiling for one upstream exchange. A slow resolver must not hold a
/// client's query open.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);

/// Live counters for the status line (honest numbers, no fakes).
#[derive(Debug, Default)]
pub struct ResolverStats {
    pub queries: AtomicU64,
    pub answered: AtomicU64,
    pub servfail: AtomicU64,
    pub failed: AtomicU64,
    /// Answers learned (A/AAAA/SVCB records filed into the scoped table).
    pub learned: AtomicU64,
    /// Queries we could not attribute to a process (still answered, but the
    /// name lands in the global scope instead of the app scope).
    pub unattributed: AtomicU64,
}

impl ResolverStats {
    pub fn snapshot(&self) -> ResolverStatsSnapshot {
        ResolverStatsSnapshot {
            queries: self.queries.load(Ordering::Relaxed),
            answered: self.answered.load(Ordering::Relaxed),
            servfail: self.servfail.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            learned: self.learned.load(Ordering::Relaxed),
            unattributed: self.unattributed.load(Ordering::Relaxed),
        }
    }
}

/// Plain snapshot of the counters (for JSON export).
#[derive(Clone, Copy, Debug, Default)]
pub struct ResolverStatsSnapshot {
    pub queries: u64,
    pub answered: u64,
    pub servfail: u64,
    pub failed: u64,
    pub learned: u64,
    pub unattributed: u64,
}

// ---------------------------------------------------------------------------
// Client attribution: which process asked?
// ---------------------------------------------------------------------------

/// Maps the local UDP port of a query to the process that owns it.
///
/// Portmaster does the same thing (`dnsRequestConnections`): the query's
/// source socket identifies the app, which is what makes the domain
/// attribution per-app instead of global.
#[derive(Debug, Default)]
pub struct ClientAttributor {
    /// local port → (pid, exe name)
    map: Mutex<HashMap<u16, (u32, String)>>,
    stop: AtomicBool,
}

impl ClientAttributor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Owner of a client port, if known.
    pub fn lookup(&self, port: u16) -> Option<(u32, String)> {
        self.map.lock().ok()?.get(&port).cloned()
    }

    /// Refresh the port → owner map from `/proc` (Linux only).
    pub fn refresh(&self) {
        #[cfg(target_os = "linux")]
        {
            let map = build_port_owners();
            if let Ok(mut guard) = self.map.lock() {
                *guard = map;
            }
        }
    }

    /// Background refresher thread (2 s cadence — cheap enough, fast enough
    /// that a freshly started app is attributed within two seconds).
    pub fn spawn_refresher(self: &Arc<Self>) {
        #[cfg(target_os = "linux")]
        {
            let me = self.clone();
            let _ = std::thread::Builder::new()
                .name("zn-dns-attr".into())
                .spawn(move || {
                    while !me.stop.load(Ordering::Relaxed) {
                        me.refresh();
                        std::thread::sleep(Duration::from_secs(2));
                    }
                });
        }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Build `local UDP port → (pid, exe name)` from `/proc/net/udp{,6}` plus a
/// `/proc/<pid>/fd` sweep for the socket inodes.
#[cfg(target_os = "linux")]
fn build_port_owners() -> HashMap<u16, (u32, String)> {
    use std::collections::HashMap;
    let mut inode_to_port: HashMap<u64, u16> = HashMap::new();
    for path in ["/proc/net/udp", "/proc/net/udp6"] {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            // local_address = "0100007F:0035"
            let Some((addr_hex, port_hex)) = f[1].split_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            let Ok(inode) = f[9].parse::<u64>() else {
                continue;
            };
            // Only loopback clients matter (our stub is reached via
            // 127.0.0.1), but a local socket on any address is still ours.
            let _ = addr_hex;
            inode_to_port.insert(inode, port);
        }
    }
    if inode_to_port.is_empty() {
        return HashMap::new();
    }
    let mut out: HashMap<u16, (u32, String)> = HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            let mut exe: Option<String> = None;
            for fd in fds.flatten() {
                let Ok(target) = std::fs::read_link(fd.path()) else {
                    continue;
                };
                let target = target.to_string_lossy();
                let Some(ino) = target
                    .strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.parse::<u64>().ok())
                else {
                    continue;
                };
                let Some(port) = inode_to_port.get(&ino) else {
                    continue;
                };
                let exe = exe.get_or_insert_with(|| {
                    std::fs::read_link(format!("/proc/{pid}/exe"))
                        .ok()
                        .and_then(|p| {
                            p.file_name().map(|s| s.to_string_lossy().into_owned())
                        })
                        .unwrap_or_default()
                });
                if !exe.is_empty() {
                    out.insert(*port, (pid, exe.clone()));
                }
            }
        }
    }
    out
}

/// HTTP client for DoH. Each DoH hostname is pinned to an address resolved
/// with a MARKED PLAIN query straight to a plaintext upstream — never via
/// libc. libc goes through the system stub, the stub is forwarded to this
/// resolver, and the resolver is precisely what is waiting on the DoH
/// request: a self-resolution cycle that melts under load (thousands of
/// queries/second, total DNS outage). The plaintext fallbacks still cover a
/// dead pinned IP — and when no pin can be obtained the DoH upstream is
/// dropped rather than left to loop through libc.
fn doh_http_client(upstreams: &[Upstream]) -> Option<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(UPSTREAM_TIMEOUT)
        .user_agent("ZeroNodeVPN/dns");
    for url in upstreams.iter().filter_map(|u| u.doh.as_deref()) {
        let Ok(parsed) = reqwest::Url::parse(url) else {
            continue;
        };
        let Some(host) = parsed.host_str() else {
            continue;
        };
        if host.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        let pin = resolve_doh_host(host, upstreams);
        match pin {
            Some(addr) => builder = builder.resolve(host, addr),
            None => {
                tracing::warn!(
                    "dns: cannot pin DoH host {host} — dropping its encrypted upstream"
                );
            }
        }
    }
    builder.build().ok()
}

/// Minimal A/AAAA query (RD set, no EDNS) for the DoH hostname.
fn build_addr_query(name: &str, qtype: u16, id: u16) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&[0u8; 6]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Some(q)
}

/// Skip one (possibly compressed) DNS name; `off` ends past it.
fn skip_name(msg: &[u8], off: &mut usize) -> Option<()> {
    loop {
        let b = *msg.get(*off)?;
        if b & 0xC0 == 0xC0 {
            *off += 2;
            return Some(());
        }
        if b == 0 {
            *off += 1;
            return Some(());
        }
        *off += 1 + b as usize;
    }
}

/// First answer of `qtype` in a response (A or AAAA).
fn first_address(resp: &[u8], qtype: u16) -> Option<IpAddr> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        skip_name(resp, &mut off)?;
        off += 4;
    }
    for _ in 0..an {
        skip_name(resp, &mut off)?;
        if off + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        off += 10;
        if off + rdlen > resp.len() {
            return None;
        }
        let rd = &resp[off..off + rdlen];
        match (rtype, rd.len()) {
            (1, 4) if rtype == qtype => {
                return Some(IpAddr::from([rd[0], rd[1], rd[2], rd[3]]));
            }
            (28, 16) if rtype == qtype => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rd);
                return Some(IpAddr::from(octets));
            }
            _ => {}
        }
        off += rdlen;
    }
    None
}

/// Resolve `host` through the plan's plain IPv4 upstreams with a marked
/// socket (the port-53 redirect returns marked traffic untouched). This is
/// the only recursion-free way to learn a DoH endpoint before the DoH
/// client exists.
fn resolve_doh_host(host: &str, upstreams: &[Upstream]) -> Option<SocketAddr> {
    let servers: Vec<SocketAddr> = upstreams
        .iter()
        .filter_map(|u| u.addr)
        .filter(SocketAddr::is_ipv4)
        .collect();
    for qtype in [1u16, 28u16] {
        let Some(query) = build_addr_query(host, qtype, 0x5A4E) else {
            continue;
        };
        for srv in &servers {
            let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") else {
                continue;
            };
            set_socket_mark(&sock);
            if sock.connect(srv).is_err() {
                continue;
            }
            let _ = sock.set_read_timeout(Some(Duration::from_millis(1200)));
            if sock.send(&query).is_err() {
                continue;
            }
            let mut buf = [0u8; 2048];
            let Ok(n) = sock.recv(&mut buf) else {
                continue;
            };
            if let Some(ip) = first_address(&buf[..n], qtype) {
                return Some(SocketAddr::new(ip, 443));
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// The resolver
// ---------------------------------------------------------------------------

/// Everything the resolver needs, shared with the helper.
#[derive(Clone)]
pub struct Resolver {
    pub plan: DnsPlan,
    pub upstreams: Vec<Upstream>,
    /// Flat IP → name map (what the scanner uses today).
    pub corr: Arc<Mutex<crate::dns_corr::DnsCorrelator>>,
    /// Per-app scoped IP → (domain, CNAME chain) table — the
    /// Portmaster-style exact-domain matching.
    pub table: Arc<Mutex<crate::flow_inspect::ScopedIpTable>>,
    /// 3 s merge window between a query and the connection that follows.
    pub open: Arc<Mutex<crate::flow_inspect::OpenRequests>>,
    /// Failed-name cache (10 s) so a dead name is not retried blindly.
    pub neg: Arc<Mutex<crate::flow_inspect::NegativeCache>>,
    pub attrib: Arc<ClientAttributor>,
    pub stats: Arc<ResolverStats>,
    stop: Arc<AtomicBool>,
    http: Option<reqwest::Client>,
    /// Unix seconds until which failing DoH upstreams are skipped: a dead
    /// encrypted endpoint must not tax every query with connect timeouts.
    doh_skip_until: Arc<AtomicU64>,
    doh_fail_streak: Arc<AtomicU64>,
}

impl Resolver {
    pub fn new(plan: DnsPlan) -> Self {
        let upstreams = plan.upstreams();
        let http = doh_http_client(&upstreams);
        Self {
            plan,
            upstreams,
            corr: Arc::new(Mutex::new(crate::dns_corr::DnsCorrelator::default())),
            table: Arc::new(Mutex::new(crate::flow_inspect::ScopedIpTable::default())),
            open: Arc::new(Mutex::new(crate::flow_inspect::OpenRequests::default())),
            neg: Arc::new(Mutex::new(crate::flow_inspect::NegativeCache::default())),
            attrib: Arc::new(ClientAttributor::new()),
            stats: Arc::new(ResolverStats::default()),
            stop: Arc::new(AtomicBool::new(false)),
            http,
            doh_skip_until: Arc::new(AtomicU64::new(0)),
            doh_fail_streak: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.attrib.stop();
    }

    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Run the resolver until stopped. Blocking entry point (the helper
    /// calls it on its own thread).
    pub fn run_blocking(self: Arc<Self>, listen: SocketAddr) -> std::io::Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?;
        rt.block_on(self.run(listen))
    }

    /// Async core: UDP + TCP listeners, per-query upstream exchange.
    pub async fn run(self: Arc<Self>, listen: SocketAddr) -> std::io::Result<()> {
        let udp = Arc::new(tokio::net::UdpSocket::bind(listen).await?);
        let tcp = tokio::net::TcpListener::bind(listen).await?;
        self.attrib.spawn_refresher();
        // Prime the attribution map so the very first query is attributed.
        self.attrib.refresh();
        // Warm the first upstream (TLS handshake for DoH): otherwise the
        // first real query eats the cold-connect cost and can trip the
        // helper's health probe.
        {
            let me = self.clone();
            tokio::spawn(async move {
                if let Some(up) = me.upstreams.first().cloned() {
                    let mut q = vec![
                        0x5A, 0x5A, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    ];
                    for b in [
                        7u8, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
                        0, 0x00, 0x01, 0x00, 0x01,
                    ] {
                        q.push(b);
                    }
                    let _ = me.exchange(&up, &q).await;
                }
            });
        }
        tracing::info!(
            "dns resolver up on {listen} with {} upstream(s) ({} )",
            self.upstreams.len(),
            self.plan.summary()
        );
        let udp_task = {
            let me = self.clone();
            tokio::spawn(async move { me.serve_udp(udp).await })
        };
        let tcp_task = {
            let me = self.clone();
            tokio::spawn(async move { me.serve_tcp(tcp).await })
        };
        // Sweeper: expired names + the 3 s merge window (5 s tick).
        let sweep_task = {
            let me = self.clone();
            tokio::spawn(async move {
                while !me.is_stopped() {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if let Ok(mut t) = me.table.lock() {
                        t.sweep_expired();
                    }
                    if let Ok(mut n) = me.neg.lock() {
                        n.sweep();
                    }
                    if let Ok(mut o) = me.open.lock() {
                        o.sweep();
                    }
                }
            })
        };
        let _ = tokio::select! {
            _ = udp_task => {},
            _ = tcp_task => {},
            _ = sweep_task => {},
        };
        Ok(())
    }

    async fn serve_udp(self: Arc<Self>, sock: Arc<tokio::net::UdpSocket>) {
        let mut buf = vec![0u8; 4096];
        loop {
            if self.is_stopped() {
                return;
            }
            // 200 ms read ceiling: the stop flag is honoured quickly, so a
            // provider switch frees port 53 without a long stall.
            let (n, from) = match tokio::time::timeout(
                Duration::from_millis(200),
                sock.recv_from(&mut buf),
            )
            .await
            {
                Ok(Ok(v)) => v,
                Ok(Err(_)) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                Err(_) => continue,
            };
            let query = buf[..n].to_vec();
            let me = self.clone();
            let sock2 = sock.clone();
            // One task per query: a slow upstream never blocks other
            // clients (the old single-threaded relay did — that is exactly
            // how the first version blackholed DNS).
            tokio::spawn(async move {
                if let Some(reply) = me.handle_query(&query, from.port()).await {
                    let _ = sock2.send_to(&reply, from).await;
                }
            });
        }
    }

    async fn serve_tcp(self: Arc<Self>, listener: tokio::net::TcpListener) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            if self.is_stopped() {
                return;
            }
            let (mut stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let me = self.clone();
            tokio::spawn(async move {
                // DNS-over-TCP: 2-byte length prefix both ways.
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                if len == 0 || len > 4096 {
                    return;
                }
                let mut query = vec![0u8; len];
                if stream.read_exact(&mut query).await.is_err() {
                    return;
                }
                if let Some(reply) = me.handle_query(&query, peer.port()).await {
                    let mut framed = Vec::with_capacity(reply.len() + 2);
                    framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&reply);
                    let _ = stream.write_all(&framed).await;
                }
            });
        }
    }

    /// Handle one query end-to-end: attribute → forward → learn → reply.
    async fn handle_query(&self, query: &[u8], client_port: u16) -> Option<Vec<u8>> {
        self.stats.queries.fetch_add(1, Ordering::Relaxed);
        let (name, qtype) = crate::dns_corr::parse_query_name_type(query)?;
        let scope = match self.attrib.lookup(client_port) {
            Some((_pid, exe)) => {
                if exe.is_empty() {
                    "global".to_string()
                } else {
                    // Scope = the app's executable name (not the pid): the
                    // query socket and the connection socket are different
                    // sockets of the same app, so the scope must survive
                    // across them.
                    exe.to_lowercase()
                }
            }
            None => {
                self.stats.unattributed.fetch_add(1, Ordering::Relaxed);
                "global".to_string()
            }
        };
        // Localhost never leaves the box: the helper's health probe asks
        // for it, and routing that through an upstream would make the
        // watchdog measure internet latency instead of resolver health.
        if name.eq_ignore_ascii_case("localhost") || name.ends_with(".localhost") {
            self.stats.answered.fetch_add(1, Ordering::Relaxed);
            return Some(local_answer(query, qtype));
        }
        // Secure-DNS canary: Chromium and Firefox ask
        // `use-application-dns.net` to find out whether a secure resolver
        // is available. Answering NXDOMAIN keeps their "automatic" mode
        // off, so the browser uses the system resolver — which is us, and
        // then we see every name it looks up. (Portmaster blocks the
        // canary connection for the same reason.)
        if self.plan.block_secure_dns && crate::secure_dns::is_canary(&name) {
            self.stats.answered.fetch_add(1, Ordering::Relaxed);
            return Some(nxdomain(query));
        }
        // Negative cache: a name that just failed is not re-queried blindly.
        if let Ok(neg) = self.neg.lock() {
            if neg.is_failing(&scope, &name, qtype) {
                self.stats.servfail.fetch_add(1, Ordering::Relaxed);
                return Some(servfail(query));
            }
        }
        // Open-request merge window: a connection that follows within 3 s
        // inherits this name (Portmaster's `openDNSRequests`).
        if let Ok(mut open) = self.open.lock() {
            open.save(&scope, &name, qtype);
        }
        // Forward to the first upstream that answers.
        let mut last_err: Option<String> = None;
        for up in &self.upstreams {
            match self.exchange(up, query).await {
                Ok(resp) => {
                    self.learn(&scope, &name, qtype, &resp);
                    self.stats.answered.fetch_add(1, Ordering::Relaxed);
                    return Some(resp);
                }
                Err(e) => last_err = Some(e),
            }
        }
        // No upstream answered: fail fast (never hang the client).
        self.stats.failed.fetch_add(1, Ordering::Relaxed);
        self.stats.servfail.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut neg) = self.neg.lock() {
            neg.insert(&scope, &name, qtype);
        }
        tracing::debug!("dns: no upstream answered for {name}: {last_err:?}");
        Some(servfail(query))
    }

    /// Send the query upstream (plain UDP or DoH) and return the raw reply.
    async fn exchange(&self, up: &Upstream, query: &[u8]) -> Result<Vec<u8>, String> {
        if let Some(url) = &up.doh {
            if unix_now() < self.doh_skip_until.load(Ordering::Relaxed) {
                return Err(String::from("doh cooling down after failures"));
            }
            return match self.exchange_doh(url, query).await {
                Ok(resp) => {
                    self.doh_fail_streak.store(0, Ordering::Relaxed);
                    Ok(resp)
                }
                Err(e) => {
                    let streak = self.doh_fail_streak.fetch_add(1, Ordering::Relaxed) + 1;
                    if streak >= 3 {
                        self.doh_fail_streak.store(0, Ordering::Relaxed);
                        self.doh_skip_until.store(unix_now() + 60, Ordering::Relaxed);
                        tracing::warn!(
                            "dns: DoH failing ({e}) — plain upstreams only for 60 s"
                        );
                    }
                    Err(e)
                }
            };
        }
        let Some(addr) = up.addr else {
            return Err(String::from("upstream has no address"));
        };
        // Plain DNS on an ASYNC socket: a blocking recv here pins a runtime
        // worker for the full timeout, and a burst of queries then starves
        // the listener itself (that is how the resolver once stalled under
        // browser load while the watchdog declared it dead).
        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("bind: {e}"))?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            set_fd_mark(sock.as_raw_fd());
        }
        sock.connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        sock.send(query).await.map_err(|e| format!("send: {e}"))?;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(UPSTREAM_TIMEOUT, sock.recv(&mut buf))
            .await
            .map_err(|_| format!("recv {addr}: timed out"))?
            .map_err(|e| format!("recv {addr}: {e}"))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// One RFC 8484 POST: wire message out, wire message back.
    async fn exchange_doh(&self, url: &str, query: &[u8]) -> Result<Vec<u8>, String> {
        let client = self
            .http
            .as_ref()
            .ok_or_else(|| String::from("no HTTP client"))?;
        let resp = client
            .post(url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(query.to_vec())
            .send()
            .await
            .map_err(|e| format!("doh transport: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("doh status {}", resp.status()));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("doh body: {e}"))?;
        if bytes.len() < 12 {
            return Err(String::from("doh short answer"));
        }
        Ok(bytes.to_vec())
    }

    /// File the answer into the correlator + the app-scoped table.
    fn learn(&self, scope: &str, name: &str, qtype: u16, response: &[u8]) {
        // The flat correlator (IP → name) — the scanner's fast path.
        {
            let mut corr = match self.corr.lock() {
                Ok(c) => c,
                Err(_) => return,
            };
            crate::dns_corr::learn_into(&mut corr, name, qtype, response);
        }
        // The scoped table (app → IP → domain + CNAME chain).
        let resolved = crate::dns_corr::resolved_addresses(response);
        if resolved.is_empty() {
            return;
        }
        self.stats.learned.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut table) = self.table.lock() {
            for (ip, cnames) in resolved {
                table.insert(scope, ip, name, cnames, "zeronode", 300);
            }
        }
    }
}

/// Unix seconds (0 when the clock is before the epoch).
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Set `SO_MARK` on a socket (Linux). Best effort: without it the
/// redirect rule would loop our own upstream traffic back to us.
#[cfg(target_os = "linux")]
fn set_fd_mark(fd: std::os::unix::io::RawFd) {
    let value = UPSTREAM_MARK;
    // SAFETY: setsockopt on a valid fd with a correct option/value pair.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &value as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        // Without the mark the redirect chain would loop our own upstream
        // traffic back into this resolver — worth a loud line, once.
        tracing::warn!(
            "dns: SO_MARK failed on upstream socket: {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(target_os = "linux")]
fn set_socket_mark(sock: &std::net::UdpSocket) {
    use std::os::unix::io::AsRawFd;
    set_fd_mark(sock.as_raw_fd());
}

#[cfg(not(target_os = "linux"))]
fn set_socket_mark(_sock: &std::net::UdpSocket) {}

/// Public wrapper (the helper's health probe needs the same mark so its
/// own probe traffic is never redirected back into the resolver).
pub fn set_mark_public(sock: &std::net::UdpSocket) {
    set_socket_mark(sock);
}

/// Build a SERVFAIL answer for a query (fast failure, never a hang).
pub fn servfail(query: &[u8]) -> Vec<u8> {
    build_error(query, 2)
}

/// Build an NXDOMAIN answer for a query.
pub fn nxdomain(query: &[u8]) -> Vec<u8> {
    build_error(query, 3)
}

/// Answer for `localhost` without any upstream round trip: A → 127.0.0.1,
/// AAAA → ::1, everything else NOERROR/empty. The question section is
/// echoed verbatim so the client matches the reply.
fn local_answer(query: &[u8], qtype: u16) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let mut i = 12;
    loop {
        if i >= query.len() {
            return Vec::new();
        }
        let l = query[i] as usize;
        if l == 0 {
            i += 1;
            break;
        }
        if l & 0xC0 != 0 {
            return Vec::new();
        }
        i += 1 + l;
        if i > query.len() {
            return Vec::new();
        }
    }
    if i + 4 > query.len() {
        return Vec::new();
    }
    let qend = i + 4;
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&query[0..2]);
    out.extend_from_slice(&[0x81, 0x80]); // response, RD+RA
    out.extend_from_slice(&[0x00, 0x01]); // qdcount
    let answer = qtype == 1 || qtype == 28;
    out.extend_from_slice(&[0x00, if answer { 0x01 } else { 0x00 }]);
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&query[12..qend]);
    if qtype == 1 {
        out.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 127, 0, 0,
            1,
        ]);
    } else if qtype == 28 {
        out.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10,
        ]);
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }
    out
}

/// DNS error answer with the given RCODE (2 = SERVFAIL, 3 = NXDOMAIN).
fn build_error(query: &[u8], rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    if query.len() < 12 {
        return out;
    }
    out.extend_from_slice(&query[0..2]); // transaction id
    out.extend_from_slice(&[0x81, 0x82]); // response, recursion desired
    out.extend_from_slice(&[0x00, 0x00]); // qdcount
    out.extend_from_slice(&[0x00, 0x00]); // ancount
    out.extend_from_slice(&[0x00, 0x00]); // nscount
    out.extend_from_slice(&[0x00, 0x00]); // arcount
    out[3] = (out[3] & 0xF0) | (rcode & 0x0F);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servfail_echoes_transaction_id() {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        q.push(0);
        let r = servfail(&q);
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_eq!(r[3] & 0x0F, 2, "RCODE must be SERVFAIL");
        assert_eq!(r.len(), 12);
    }

    #[test]
    fn servfail_of_garbage_is_empty() {
        assert!(servfail(&[0u8; 4]).is_empty());
    }

    #[test]
    fn resolver_uses_provider_upstreams() {
        let r = Resolver::new(DnsPlan::default());
        assert!(!r.upstreams.is_empty());
        assert!(r.upstreams.iter().any(|u| u.is_doh()));
    }

    #[test]
    fn attribution_map_is_optional_but_never_wrong() {
        let a = ClientAttributor::new();
        a.refresh();
        // Whatever the map holds must be self-consistent: a port maps to a
        // pid and a name.
        if let Some((pid, name)) = a.lookup(53) {
            assert!(pid > 0);
            assert!(!name.is_empty());
        }
    }

    /// Live end-to-end (needs outbound network): our resolver answers a
    /// real query over the configured transport and learns the name.
    /// Gated so CI stays hermetic: ZN_TEST_DOH=1.
    #[test]
    fn resolver_answers_and_learns_the_name() {
        if std::env::var("ZN_TEST_DOH").ok().as_deref() != Some("1") {
            return;
        }
        let plan = crate::dns_settings::DnsPlan {
            provider: crate::dns_settings::DnsProvider::Cloudflare,
            encrypted: true,
            block_secure_dns: false,
            custom: Vec::new(),
        };
        let resolver = Arc::new(Resolver::new(plan));
        let listen: std::net::SocketAddr = "127.0.0.1:15353".parse().unwrap();
        let r2 = resolver.clone();
        let handle = std::thread::spawn(move || {
            let _ = r2.run_blocking(listen);
        });
        std::thread::sleep(Duration::from_millis(400));

        // Ask for example.com A.
        let mut q = vec![0x2A, 0x2B, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for label in ["example", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        eprintln!("[test] sending query to {listen}");
        sock.send_to(&q, listen).expect("query sent");
        let mut buf = vec![0u8; 4096];
        let (n, _) = sock.recv_from(&mut buf).expect("answer received");
        eprintln!("[test] answer {n} bytes");
        assert!(n > 12, "short answer");
        // RCODE must be 0 (success) — our upstream answered.
        assert_eq!(buf[3] & 0x0F, 0, "resolver did not answer successfully");
        // The answer must have been learned (flat + scoped tables).
        let learned = {
            // One lock scope — a re-entrant lock would deadlock.
            let corr = resolver.corr.lock().unwrap();
            let names = corr.best_names(64);
            names
                .iter()
                .find(|(_, (d, _))| d == "example.com")
                .map(|(ip, (d, src))| (ip.to_string(), d.clone(), src.to_string()))
        };
        assert!(
            learned.is_some(),
            "resolver answered but learned no name (tables empty)"
        );
        let stats = resolver.stats.snapshot();
        assert!(stats.answered >= 1, "answered counter did not move");
        eprintln!("[test] learned {learned:?} stats {stats:?}");
        resolver.stop();
        eprintln!("[test] stopping resolver");
        let _ = handle.join();
        eprintln!("[test] resolver thread joined");
    }
}
