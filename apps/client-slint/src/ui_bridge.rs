use crate::{
    icons::IconCache,
    map2d::{
        conn_geo_summary_text, Map2dRenderer, MapHit, MapStyle, ProjectedBadge,
        ProjectedBeaconLabel, ProjectedCountryLabel,
    },
    *,
};
use slint::{ModelRc, SharedString, VecModel, Weak};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    rc::Rc,
    sync::{
        mpsc::{Receiver, Sender},
        Arc,
    },
};
use vpn_client_backend::{
    backend::{
        ipdb_download_progress, spawn_ipdb_download, ClientCommand, ClientEvent, TOR_EXIT_COUNTRIES,
    },
    conn_view::{
        clock_hms, conn_type_label, domain_text, ellipsize, format_elapsed, is_lan_conn,
        name_source_text, short_ago, transfer_compact, transfer_text, ConnViewCache, ConnViewKey,
        EndpointGroup,
    },
    db::{
        self, OutlineConfig, OvpnConfig, PptpConfig, ProxyConfig, WgConfig,
    },
    dns_settings::DnsProvider,
    ovpn::{needs_auth_user_pass, parse_ovpn},
    performance::{perf_line, perf_visible, qa_fixture_rows, qa_rows_requested},
    split_apps::{canonical_split_name, scan_running_apps, RunningApp},
    tor_geo::country_name,
    wg_parse::parse_wg_summary,
};
use vpn_suite_core::{
    model::{ClientSnapshot, ConnGeoConn, ConnectionPhase, VpnProtocol, VpnUiProtocol},
    net_info::HostNetInfo,
    outline::parse_outline_input,
    pptp::SECURITY_WARNING as PPTP_SECURITY_WARNING,
    proxy::{parse_proxy_input, ProxyKind},
    unix_now,
};

#[derive(Clone)]
pub enum PendingPasswordAction {
    Server {
        server_id: String,
        endpoint: String,
        server_name: String,
    },
    Proxy {
        id: i64,
        system_wide: bool,
    },
}

/// Results delivered by short-lived background worker threads (file dialogs, process scan)
/// back to the main Slint thread without capturing non-`Send` `Rc<RefCell<UiController>>`.
pub enum AsyncUiResult {
    RunningApps(Vec<RunningApp>),
    ImportedWg(Option<i64>),
    ImportedOvpn(Option<i64>),
}

pub struct UiController {
    pub win: Weak<AppWindow>,
    pub command_tx: Sender<ClientCommand>,
    pub event_rx: Receiver<ClientEvent>,
    pub snapshot: ClientSnapshot,
    pub qa_fixture: Option<Arc<Vec<ConnGeoConn>>>,
    pub icons: IconCache,
    pub map: Map2dRenderer,
    pub map_w: f32,
    pub map_h: f32,

    // Live Connections cache & interactive expand state
    pub conn_cache: ConnViewCache,
    pub live_search: String,
    pub live_app_filter: String,
    pub live_view_mode: usize,
    pub live_proto_filter: usize,
    pub live_kind_filter: usize,
    pub live_bittorrent: bool,
    pub collapsed_groups: HashSet<String>,
    pub expanded_endpoints: HashSet<String>,
    pub lan_expanded: bool,
    pub live_rows_model: Rc<VecModel<LiveRowItem>>,
    pub dismissed_backend_notice: Option<String>,
    pub ui_notice: Option<(String, bool, u64)>,

    // Protocol profiles
    pub selected_protocol: VpnUiProtocol,
    pub wg_configs: Vec<WgConfig>,
    pub ovpn_configs: Vec<OvpnConfig>,
    pub proxy_configs: Vec<ProxyConfig>,
    pub outline_configs: Vec<OutlineConfig>,
    pub pptp_configs: Vec<PptpConfig>,
    pub selected_server_id: String,

    // Split tunneling cache & async UI worker channel
    pub running_apps: Vec<RunningApp>,
    pub split_apps: Vec<String>,
    pub split_search: String,
    pub last_split_sent: Option<(bool, String)>,
    pub async_tx: Sender<AsyncUiResult>,
    pub async_rx: Receiver<AsyncUiResult>,

    // Modals state
    pub pending_password: Option<PendingPasswordAction>,
    pub pending_ovpn_id: Option<i64>,
    pub server_ipv4_choices: Vec<(String, bool)>,
    pub server_ipv6_choices: Vec<(String, bool)>,
    pub sticky_pin_idx: Option<usize>,
    pub sticky_pin_key: Option<(String, String, String)>,
    pub sticky_pin_filter: String,
    pub host_net: HostNetInfo,
    pub host_net_checked_unix: u64,

    // Track window state
    pub hidden_to_tray: bool,
    pub ipdb_downloading: bool,
    pub tor_bridges_saved_until: u64,
    pub last_local_ip_refresh_unix: u64,
    pub proxy_session_passwords: HashMap<i64, String>,
    pub last_badges: Vec<ProjectedBadge>,
    pub last_beacons: Vec<ProjectedBeaconLabel>,
    pub last_countries: Vec<ProjectedCountryLabel>,
    pub last_zoom_text: String,
    pub last_scale_bits: u32,
    pub last_tile_epoch: u64,
    pub last_map_note: String,
    pub last_tile_retry: std::time::Instant,
    pub tor_anchor: std::time::Instant,
    pub tor_connecting_since: Option<std::time::Instant>,
    pub tor_connected_at: Option<std::time::Instant>,
    pub tor_was_connected: bool,
    pub tor_guide_until: Option<std::time::Instant>,
}

impl UiController {
    pub fn new(
        win: Weak<AppWindow>,
        command_tx: Sender<ClientCommand>,
        event_rx: Receiver<ClientEvent>,
    ) -> Rc<RefCell<Self>> {
        let mut snap = ClientSnapshot::default();
        let qa_fixture = {
            let n = qa_rows_requested();
            if n > 0 {
                let rows = Arc::new(qa_fixture_rows(n));
                snap.conn_geo_session = rows.clone();
                snap.conn_geo_generation = 1;
                Some(rows)
            } else {
                None
            }
        };

        let proto = db::get_selected_vpn_protocol();
        let live_rows_model = Rc::new(VecModel::default());
        if let Some(w) = win.upgrade() {
            w.set_live_rows(ModelRc::from(live_rows_model.clone()));
            w.set_pptp_warning(SharedString::from(PPTP_SECURITY_WARNING));
        }

        let (async_tx, async_rx) = std::sync::mpsc::channel();
        let ctrl = Rc::new(RefCell::new(Self {
            win,
            command_tx,
            event_rx,
            snapshot: snap,
            qa_fixture,
            icons: IconCache::default(),
            map: Map2dRenderer::new(),
            map_w: 880.0,
            map_h: 580.0,
            conn_cache: ConnViewCache::default(),
            live_search: String::new(),
            live_app_filter: String::new(),
            live_view_mode: 2,
            live_proto_filter: 0,
            live_kind_filter: 0,
            live_bittorrent: false,
            collapsed_groups: HashSet::new(),
            expanded_endpoints: HashSet::new(),
            lan_expanded: false,
            live_rows_model,
            dismissed_backend_notice: None,
            ui_notice: None,
            selected_protocol: proto,
            wg_configs: Vec::new(),
            ovpn_configs: Vec::new(),
            proxy_configs: Vec::new(),
            outline_configs: Vec::new(),
            pptp_configs: Vec::new(),
            selected_server_id: String::new(),
            running_apps: scan_running_apps(),
            split_apps: db::get_split_apps(),
            split_search: String::new(),
            last_split_sent: None,
            async_tx,
            async_rx,
            pending_password: None,
            pending_ovpn_id: None,
            server_ipv4_choices: Vec::new(),
            server_ipv6_choices: Vec::new(),
            sticky_pin_idx: None,
            sticky_pin_key: None,
            sticky_pin_filter: String::new(),
            host_net: HostNetInfo::query(),
            host_net_checked_unix: unix_now(),
            hidden_to_tray: false,
            ipdb_downloading: false,
            tor_bridges_saved_until: 0,
            last_local_ip_refresh_unix: 0,
            proxy_session_passwords: HashMap::new(),
            last_badges: Vec::new(),
            last_beacons: Vec::new(),
            last_countries: Vec::new(),
            last_zoom_text: String::new(),
            last_scale_bits: 0,
            last_tile_epoch: 0,
            last_map_note: String::new(),
            last_tile_retry: std::time::Instant::now(),
            tor_anchor: std::time::Instant::now(),
            tor_connecting_since: None,
            tor_connected_at: None,
            tor_was_connected: false,
            tor_guide_until: None,
        }));

        {
            let mut c = ctrl.borrow_mut();
            c.reload_profiles();
            c.sync_prefs_to_ui();
            c.sync_snapshot_to_ui();
            c.sync_interfaces_to_ui();
            c.render_map_now();
        }
        Self::bind_callbacks(&ctrl);
        ctrl
    }

    pub fn poll_async_tasks(&mut self) {
        let mut need_reload = false;
        while let Ok(res) = self.async_rx.try_recv() {
            match res {
                AsyncUiResult::RunningApps(apps) => {
                    self.running_apps = apps;
                    if db::get_split_enabled() {
                        self.select_all_split_apps_if_empty();
                        self.pump_split_tunnel();
                    }
                    if let Some(win) = self.win.upgrade() {
                        self.populate_split_picker(&win);
                        self.sync_split_summary(&win);
                        win.set_split_scanning(false);
                    }
                }
                AsyncUiResult::ImportedWg(id_opt) => {
                    if let Some(id) = id_opt {
                        db::set_selected_wg_id(Some(id));
                        let _ = self.command_tx.send(ClientCommand::EnrichWgProfile(id));
                    }
                    need_reload = true;
                }
                AsyncUiResult::ImportedOvpn(id_opt) => {
                    if let Some(id) = id_opt {
                        db::set_selected_ovpn_id(Some(id));
                        let _ = self.command_tx.send(ClientCommand::EnrichOvpnProfile(id));
                    }
                    need_reload = true;
                }
            }
        }
        if need_reload {
            self.reload_profiles();
        }
        // Map tiles / Google image arrived in the background — repaint once
        // with the new base (epoch-guarded so idle cost stays zero).
        let ep = crate::map2d::tiles_epoch();
        let mut need_repaint = ep != self.last_tile_epoch;
        if need_repaint {
            self.last_tile_epoch = ep;
        }
        // While tiles are still missing, periodically re-run the base draw so
        // failed / throttled tile requests are retried instead of stalling on
        // "Loading map tiles…" until the user pans.
        if !need_repaint
            && self.map.tiles_loading()
            && self.last_tile_retry.elapsed() > std::time::Duration::from_millis(1200)
        {
            self.last_tile_retry = std::time::Instant::now();
            need_repaint = true;
        }
        if need_repaint && !self.hidden_to_tray {
            let on_map = self
                .win
                .upgrade()
                .map(|w| w.get_active_tab() == 0)
                .unwrap_or(false);
            if on_map {
                self.render_map_now();
            }
        }
    }

    pub fn poll_events(&mut self) -> bool {
        let mut changed = false;
        let mut reload_ovpn = false;
        let mut reload_profiles = false;
        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                ClientEvent::Snapshot(mut snap) => {
                    if let Some(qa) = &self.qa_fixture {
                        snap.conn_geo_session = qa.clone();
                        snap.conn_geo_generation = snap.conn_geo_generation.max(1);
                    }
                    self.snapshot = snap;
                    if self.snapshot.ipdb_installed_bytes.is_some() {
                        self.ipdb_downloading = false;
                    }
                    #[cfg(target_os = "linux")]
                    crate::tray_ksni::notify_status(&self.snapshot);
                    changed = true;
                }
                ClientEvent::ReloadOvpnConfigs => {
                    reload_ovpn = true;
                    changed = true;
                }
                ClientEvent::ReloadProtocolProfiles | ClientEvent::ReloadTorApps => {
                    reload_profiles = true;
                    changed = true;
                }
                ClientEvent::Notice(msg) => {
                    self.snapshot.notice = Some(msg);
                    self.dismissed_backend_notice = None;
                    changed = true;
                }
            }
        }
        if reload_ovpn || reload_profiles {
            self.reload_profiles();
        }
        if changed && !self.hidden_to_tray {
            self.map.maybe_auto_pan(&self.snapshot);
            self.sync_snapshot_to_ui();
            if let Some(w) = self.win.upgrade() {
                if w.get_active_tab() == 0 {
                    self.render_map_now();
                }
            }
        }
        changed
    }

    pub fn reload_profiles(&mut self) {
        self.ovpn_configs = db::get_ovpn_configs().unwrap_or_default();
        self.wg_configs = db::get_wg_configs().unwrap_or_default();
        self.proxy_configs = db::get_proxy_configs().unwrap_or_default();
        self.outline_configs = db::get_outline_configs().unwrap_or_default();
        self.pptp_configs = db::get_pptp_configs().unwrap_or_default();
        self.split_apps = db::get_split_apps();

        let sel_wg = db::get_selected_wg_id().or_else(|| self.wg_configs.first().map(|c| c.id));
        if db::get_selected_wg_id().is_none() && sel_wg.is_some() {
            db::set_selected_wg_id(sel_wg);
        }
        let sel_ovpn =
            db::get_selected_ovpn_id().or_else(|| self.ovpn_configs.first().map(|c| c.id));
        if db::get_selected_ovpn_id().is_none() && sel_ovpn.is_some() {
            db::set_selected_ovpn_id(sel_ovpn);
        }
        let sel_proxy =
            db::get_selected_proxy_id().or_else(|| self.proxy_configs.first().map(|c| c.id));
        if db::get_selected_proxy_id().is_none() && sel_proxy.is_some() {
            db::set_selected_proxy_id(sel_proxy);
        }
        let sel_outline =
            db::get_selected_outline_id().or_else(|| self.outline_configs.first().map(|c| c.id));
        if db::get_selected_outline_id().is_none() && sel_outline.is_some() {
            db::set_selected_outline_id(sel_outline);
        }
        let sel_pptp =
            db::get_selected_pptp_id().or_else(|| self.pptp_configs.first().map(|c| c.id));
        if db::get_selected_pptp_id().is_none() && sel_pptp.is_some() {
            db::set_selected_pptp_id(sel_pptp);
        }

        let Some(w) = self.win.upgrade() else { return };

        let wg_items: Vec<ProtocolProfileItem> = self
            .wg_configs
            .iter()
            .map(|c| {
                let cc = c.country_code.as_deref().unwrap_or("");
                ProtocolProfileItem {
                    id: c.id as i32,
                    name: c.name.clone().into(),
                    subtitle: c.endpoint_label().into(),
                    flag: self.icons.get_flag(cc),
                    has_flag: !cc.is_empty(),
                    location: c.country.clone().unwrap_or_default().into(),
                    badge: "".into(),
                    fail_count: 0,
                    selected: Some(c.id) == sel_wg,
                }
            })
            .collect();
        w.set_wg_profiles(ModelRc::new(VecModel::from(wg_items)));

        let ovpn_items: Vec<ProtocolProfileItem> = self
            .ovpn_configs
            .iter()
            .map(|c| {
                let cc = c.country_code.as_deref().unwrap_or("");
                let badge = if needs_auth_user_pass(&c.content) {
                    "AUTH"
                } else {
                    ""
                };
                ProtocolProfileItem {
                    id: c.id as i32,
                    name: c.name.clone().into(),
                    subtitle: c.endpoint_label().into(),
                    flag: self.icons.get_flag(cc),
                    has_flag: !cc.is_empty(),
                    location: c.country.clone().unwrap_or_default().into(),
                    badge: badge.into(),
                    fail_count: c.fail_count,
                    selected: Some(c.id) == sel_ovpn,
                }
            })
            .collect();
        w.set_ovpn_profiles(ModelRc::new(VecModel::from(ovpn_items)));

        let proxy_items: Vec<ProtocolProfileItem> = self
            .proxy_configs
            .iter()
            .map(|c| {
                let cc = c.country_code.as_deref().unwrap_or("");
                ProtocolProfileItem {
                    id: c.id as i32,
                    name: c.name.clone().into(),
                    subtitle: c.endpoint_label().into(),
                    flag: self.icons.get_flag(cc),
                    has_flag: !cc.is_empty(),
                    location: c.country.clone().unwrap_or_default().into(),
                    badge: c.proxy_kind().display_name().into(),
                    fail_count: 0,
                    selected: Some(c.id) == sel_proxy,
                }
            })
            .collect();
        w.set_proxy_profiles(ModelRc::new(VecModel::from(proxy_items)));

        let outline_items: Vec<ProtocolProfileItem> = self
            .outline_configs
            .iter()
            .map(|c| {
                let cc = c.country_code.as_deref().unwrap_or("");
                ProtocolProfileItem {
                    id: c.id as i32,
                    name: c.name.clone().into(),
                    subtitle: c.endpoint_label().into(),
                    flag: self.icons.get_flag(cc),
                    has_flag: !cc.is_empty(),
                    location: c.country.clone().unwrap_or_default().into(),
                    badge: c.method.clone().unwrap_or_default().into(),
                    fail_count: 0,
                    selected: Some(c.id) == sel_outline,
                }
            })
            .collect();
        w.set_outline_profiles(ModelRc::new(VecModel::from(outline_items)));

        let pptp_items: Vec<ProtocolProfileItem> = self
            .pptp_configs
            .iter()
            .map(|c| ProtocolProfileItem {
                id: c.id as i32,
                name: c.name.clone().into(),
                subtitle: c.endpoint_label().into(),
                flag: Default::default(),
                has_flag: false,
                location: c.country.clone().unwrap_or_default().into(),
                badge: "PPTP".into(),
                fail_count: 0,
                selected: Some(c.id) == sel_pptp,
            })
            .collect();
        w.set_pptp_profiles(ModelRc::new(VecModel::from(pptp_items)));

        self.sync_split_summary(&w);
    }

    fn sync_split_summary(&self, w: &AppWindow) {
        w.set_split_enabled(db::get_split_enabled());
        w.set_split_mode(db::get_split_mode().into());
        // While isolation is ON, an empty selection means ALL apps (see
        // effective_split_apps) — the badge/count must reflect what routes.
        let apps = self.effective_split_apps();
        w.set_split_selected_count(apps.len() as i32);
        let summary = if apps.is_empty() {
            String::from("No apps selected")
        } else if apps.len() <= 3 {
            apps.join(", ")
        } else {
            format!(
                "{}, {} +{} more",
                apps[0],
                apps[1],
                apps.len() - 2
            )
        };
        w.set_split_summary(summary.into());
    }

    /// Materialise "all apps" into the persisted selection when isolation is
    /// turned on (or found already on) with nothing selected.
    pub fn select_all_split_apps_if_empty(&mut self) {
        if !self.split_apps.is_empty() {
            return;
        }
        let mut all: Vec<String> = Vec::new();
        for a in &self.running_apps {
            let n = canonical_split_name(&a.name);
            if !n.is_empty() && !all.contains(&n) {
                all.push(n);
            }
        }
        if !all.is_empty() {
            self.split_apps = all;
            db::set_split_apps(&self.split_apps);
        }
    }

    /// Apps that isolation currently routes. Turning isolation ON with an
    /// empty selection materialises ALL discovered apps into `split_apps`
    /// (see select_all_split_apps_if_empty), so this is simply the selection.
    pub fn effective_split_apps(&self) -> Vec<String> {
        self.split_apps.clone()
    }

    fn map_note_for(&self, tiles_loading: bool) -> String {
        match self.map.style() {
            s if s.is_cesium() => {
                if !crate::map2d::cesium_token_present() {
                    String::from(
                        "Cesium imagery needs an access token — add it in Settings → Map.",
                    )
                } else {
                    let err = crate::map2d::cesium_error();
                    if !err.is_empty() {
                        format!("Cesium: {err}")
                    } else if tiles_loading {
                        String::from("Loading Cesium imagery…")
                    } else {
                        String::new()
                    }
                }
            }
            s if s.is_tile() && tiles_loading => {
                String::from("Loading map tiles…")
            }
            _ => String::new(),
        }
    }

    fn sync_map_style_ui(&self, w: &AppWindow) {
        w.set_map_style(db::get_map_style().into());
        w.set_map_style_label(self.map.style().label().into());
        let note = self.map_note_for(self.map.tiles_loading());
        w.set_map_style_note(note.into());
    }

    pub fn sync_prefs_to_ui(&mut self) {
        let Some(w) = self.win.upgrade() else { return };
        let pidx = VpnUiProtocol::ALL
            .iter()
            .position(|&p| p == self.selected_protocol)
            .unwrap_or(0) as i32;
        w.set_selected_protocol_idx(pidx);
        w.set_selected_protocol_name(proto_label(self.selected_protocol).into());

        let exit_cc = db::get_tor_exit_country();
        w.set_tor_exit_code(exit_cc.clone().into());
        w.set_tor_exit_label(tor_country_label(&exit_cc).into());
        w.set_tor_exit_flag(self.icons.get_flag(&exit_cc));
        w.set_tor_exit_has_flag(!exit_cc.is_empty());

        w.set_tor_bridges_enabled(db::get_tor_bridges_enabled());
        w.set_tor_bridge_kind(db::get_tor_bridge_kind().into());
        w.set_tor_obfs4_text(db::get_tor_obfs4_bridges().into());
        w.set_proxy_kind(db::get_selected_proxy_kind().as_pref().into());

        // Legacy/already-on isolation with an empty selection materialises
        // to all discovered apps (the default with no pref is OFF).
        if db::get_split_enabled() {
            self.select_all_split_apps_if_empty();
        }
        self.sync_split_summary(&w);
        self.sync_dns_provider_details(&w, &db::get_dns_provider());
        w.set_dns_custom_text(db::get_dns_custom().into());
        w.set_dns_encrypted(db::get_dns_encrypted());
        w.set_dns_takeover(db::get_dns_takeover());
        w.set_dns_block_secure_dns(db::get_dns_block_secure_dns());
        w.set_browser_policy(db::get_browser_policy());
        w.set_auto_ip_enabled(db::get_auto_ip_enabled());
        w.set_auto_ip_on_startup(db::get_auto_ip_on_startup());
        w.set_auto_ip_interval_min(db::get_auto_ip_interval_min() as i32);
        w.set_conn_geo_enabled(db::get_conn_geo_enabled());
        w.set_conn_geo_live(db::get_conn_geo_live());
        w.set_conn_geo_interval_min(db::get_conn_geo_interval_min() as i32);
        w.set_conn_dns_enabled(db::get_conn_dns_enabled());
        self.map
            .set_style(MapStyle::from_pref(&db::get_map_style()));
        let cesium_tok = db::get_cesium_token();
        crate::map2d::set_cesium_token(cesium_tok.clone());
        w.set_cesium_token(cesium_tok.into());
        let theme_name = db::get_theme();
        let palette = crate::theme::apply_theme(&w, &theme_name);
        self.map.set_palette(palette);
        let custom = db::get_custom_theme();
        w.set_custom_bg(custom[0].as_str().into());
        w.set_custom_surface(custom[1].as_str().into());
        w.set_custom_text(custom[2].as_str().into());
        w.set_custom_accent(custom[3].as_str().into());
        w.set_ui_theme(theme_name.into());
        self.sync_map_style_ui(&w);
    }

    fn sync_dns_provider_details(&self, w: &AppWindow, pref: &str) {
        let p = DnsProvider::from_pref(pref);
        w.set_dns_provider_id(p.as_str().into());
        w.set_dns_provider_label(p.label().into());
        w.set_resolver_info_title(p.label().into());
        let servers = if p == DnsProvider::Custom {
            let txt = db::get_dns_custom();
            if txt.trim().is_empty() {
                String::from("None entered yet")
            } else {
                txt
            }
        } else if p == DnsProvider::System {
            let hrs = vpn_client_backend::dns_settings::host_resolvers();
            if hrs.is_empty() {
                String::from("System /etc/resolv.conf")
            } else {
                hrs.iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        } else {
            p.plain_servers().join(", ")
        };
        w.set_resolver_info_servers(servers.into());
        w.set_resolver_info_doh(
            p.doh_endpoint()
                .unwrap_or("Not available for this selection")
                .into(),
        );
        w.set_resolver_info_operator(p.operator().into());
        w.set_resolver_info_base(p.base().into());
        w.set_resolver_info_note(p.note().into());
    }

    fn sync_interfaces_to_ui(&mut self) {
        let now = unix_now();
        if now.saturating_sub(self.host_net_checked_unix) >= 15 {
            self.host_net = HostNetInfo::query();
            self.host_net_checked_unix = now;
        }
        let Some(w) = self.win.upgrade() else { return };
        let mut items = Vec::new();
        if !self.host_net.global_ipv4.is_empty() || !self.host_net.global_ipv6.is_empty() {
            items.push(InterfaceItem {
                summary: "Public / Routable Addresses".into(),
                ipv4: self.host_net.global_ipv4.join(", ").into(),
                ipv6: self.host_net.global_ipv6.join(", ").into(),
            });
        }
        if !self.host_net.local_ipv4.is_empty() || !self.host_net.local_ipv6.is_empty() {
            items.push(InterfaceItem {
                summary: "LAN / Link-Local Addresses".into(),
                ipv4: self.host_net.local_ipv4.join(", ").into(),
                ipv6: self.host_net.local_ipv6.join(", ").into(),
            });
        }
        w.set_interfaces(ModelRc::new(VecModel::from(items)));
    }

    pub fn sync_snapshot_to_ui(&mut self) {
        let Some(w) = self.win.upgrade() else { return };
        let snap = &self.snapshot;

        let active = snap.active_connection.as_ref();
        let is_connected = active
            .map(|c| c.phase == ConnectionPhase::Connected)
            .unwrap_or(false);
        let is_connecting = active
            .map(|c| c.phase == ConnectionPhase::Connecting)
            .unwrap_or(false);
        let is_tor = active.map(|c| c.server_id == "tor_local").unwrap_or(false);
        let is_disconn = snap.op_progress_kind.as_deref() == Some("disconnect");

        w.set_is_connected(is_connected);
        w.set_is_connecting(is_connecting);
        w.set_is_disconnecting(is_disconn);
        w.set_active_is_tor(is_tor);

        let status_label = match active {
            Some(c) if c.phase == ConnectionPhase::Connected => {
                if c.server_id == "tor_local" {
                    let mode = if snap.tor_netns_active {
                        "Tor · netns"
                    } else if snap.tor_trans_active {
                        "Tor · Transparent"
                    } else if snap.tor_system_route_active {
                        "Tor · System Route"
                    } else {
                        "Tor · SOCKS5"
                    };
                    mode.to_string()
                } else {
                    format!("Connected · {}", c.server_name)
                }
            }
            Some(c) if c.phase == ConnectionPhase::Connecting => {
                format!("Connecting · {}", c.server_name)
            }
            _ => String::from("Disconnected"),
        };
        w.set_status_pill_text(status_label.clone().into());
        w.set_active_proto_label(status_label.into());

        if let Some(c) = active {
            w.set_active_endpoint(c.endpoint.clone().into());
            let mut loc = String::new();
            let mut cc = String::new();
            let mut isp = String::new();
            if let Some(ex) = &c.tor_exit_info {
                cc = ex.country_code.clone();
                loc = match (ex.city.trim(), ex.country.trim()) {
                    ("", "") => String::new(),
                    ("", ctr) => ctr.to_string(),
                    (cty, "") => cty.to_string(),
                    (cty, ctr) => format!("{cty}, {ctr}"),
                };
                isp = if !ex.isp.is_empty() {
                    ex.isp.clone()
                } else {
                    ex.org.clone()
                };
            }
            w.set_active_location(loc.into());
            w.set_active_isp(isp.into());
            w.set_active_flag(self.icons.get_flag(&cc));
            w.set_active_has_flag(!cc.is_empty());
        } else {
            w.set_active_endpoint("".into());
            w.set_active_location("".into());
            w.set_active_isp("".into());
            w.set_active_has_flag(false);
        }

        // Tor runtime status
        w.set_tor_socks_up(snap.tor_socks_port.is_some());
        w.set_tor_socks_port(snap.tor_socks_port.unwrap_or(0) as i32);
        w.set_tor_system_route_active(snap.tor_system_route_active);
        w.set_tor_trans_active(snap.tor_trans_active);
        w.set_tor_netns_active(snap.tor_netns_active);
        w.set_tor_bridges_saved_hint(unix_now() <= self.tor_bridges_saved_until);

        // Your Public IP card
        if let Some(info) = &snap.local_ip_info {
            w.set_local_ipv4(info.ip.clone().into());
            w.set_local_ipv6(info.ipv6.clone().into());
            let loc = match (info.city.trim(), info.country.trim()) {
                ("", "") => String::new(),
                ("", c) => c.to_string(),
                (cty, "") => cty.to_string(),
                (cty, c) => format!("{cty}, {c}"),
            };
            w.set_local_location(loc.into());
            w.set_local_isp(info.isp.clone().into());
            w.set_local_flag(self.icons.get_flag(&info.country_code));
            w.set_local_has_flag(!info.country_code.is_empty());
        } else {
            w.set_local_ipv4("".into());
            w.set_local_ipv6("".into());
            w.set_local_location("".into());
            w.set_local_isp("".into());
            w.set_local_has_flag(false);
        }
        if snap.local_ip_refresh_unix != self.last_local_ip_refresh_unix {
            self.last_local_ip_refresh_unix = snap.local_ip_refresh_unix;
            w.set_local_ip_refreshing(false);
        }

        // Clear cached session proxy password if an auth error occurs so user can re-enter
        if let Some(c) = active {
            if c.phase == ConnectionPhase::Error {
                if let Some(id_str) = c.server_id.strip_prefix("proxy_") {
                    if let Ok(id) = id_str.parse::<i64>() {
                        let low_notice = snap
                            .notice
                            .as_deref()
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if low_notice.contains("auth")
                            || low_notice.contains("407")
                            || low_notice.contains("password")
                            || low_notice.contains("unauthorized")
                        {
                            self.proxy_session_passwords.remove(&id);
                        }
                    }
                }
            }
        }

        // Notice bar
        self.sync_notice_to_ui(&w);

        // Direct ZeroNode Servers
        if self.selected_server_id.is_empty() && !snap.servers.is_empty() {
            if let Some(first) = snap.servers.first() {
                self.selected_server_id = first.server_id.clone();
            }
        }
        let now = unix_now();
        let mut srv_items = Vec::with_capacity(snap.servers.len());
        let mut sel_srv_name = String::from(if snap.servers.is_empty() { "No nodes" } else { "Select node" });
        let mut sel_srv_cc = String::new();
        let mut sel_srv_online = false;
        let mut sel_srv_found = false;
        for s in snap.servers.iter() {
            let cd = s
                .cooldown_until_unix
                .filter(|&u| u > now)
                .map(|u| format!("{}s", u - now))
                .unwrap_or_default();
            let sub = format!("{} · {}", s.country_name, s.masked_endpoint);
            if s.server_id == self.selected_server_id {
                sel_srv_name = format!("{} · {}", s.name, s.country_code.to_ascii_uppercase());
                sel_srv_cc = s.country_code.clone();
                sel_srv_online = s.online;
                sel_srv_found = true;
            }
            srv_items.push(ServerOptionItem {
                server_id: s.server_id.clone().into(),
                name: s.name.clone().into(),
                subtitle: sub.into(),
                country_code: s.country_code.clone().into(),
                flag: self.icons.get_flag(&s.country_code),
                has_flag: !s.country_code.is_empty(),
                online: s.online,
                has_password: s.has_password,
                is_active: active.map(|a| a.server_id == s.server_id).unwrap_or(false),
                cooldown: cd.into(),
            });
        }
        w.set_servers(ModelRc::new(VecModel::from(srv_items)));
        w.set_selected_server_id(self.selected_server_id.clone().into());
        w.set_selected_server_name(sel_srv_name.into());
        w.set_selected_server_flag(self.icons.get_flag(&sel_srv_cc));
        w.set_selected_server_has_flag(!sel_srv_cc.is_empty());
        w.set_selected_server_online(sel_srv_online);
        w.set_has_selected_server(sel_srv_found);
        w.set_traffic_dot_count(snap.conn_geo_dots.len() as i32);

        // Settings telemetry & DNS status
        self.sync_dns_provider_details(&w, &snap.dns_provider);
        w.set_dns_encrypted(snap.dns_encrypted);
        w.set_dns_takeover(snap.dns_takeover);
        w.set_dns_takeover_error(snap.dns_takeover_error.clone().into());
        w.set_dns_stats_text(
            format!(
                "{} queries · {} answered · {} failed",
                snap.dns_queries, snap.dns_answered, snap.dns_failed
            )
            .into(),
        );
        w.set_dns_block_secure_dns(snap.dns_block_secure_dns);
        w.set_dns_bypass_blocked_text(
            if snap.dns_bypass_blocked {
                String::from("DoH firewall rules active")
            } else {
                String::from("Blocks browser DoH/TRR")
            }
            .into(),
        );
        w.set_dns_bypass_error(snap.dns_bypass_error.clone().into());
        w.set_browser_policy(snap.browser_policy);
        w.set_browser_policy_note(snap.browser_policy_note.clone().into());

        // Hosting server status
        w.set_local_server_active(snap.local_server_active);
        w.set_local_server_port(snap.local_server_port as i32);
        w.set_local_server_peers(snap.local_server_peers as i32);
        w.set_local_server_pubkey(snap.local_server_public_key.clone().into());
        let mut pub_ips = snap.local_server_selected_ipv4.clone();
        pub_ips.extend(snap.local_server_selected_ipv6.iter().cloned());
        w.set_local_server_ips_summary(
            if pub_ips.is_empty() {
                String::from("Auto public IPs")
            } else {
                pub_ips.join(", ")
            }
            .into(),
        );

        // Offline IPDB status
        if let Some(bytes) = snap.ipdb_installed_bytes {
            w.set_ipdb_installed(true);
            w.set_ipdb_status_text(
                format!("Installed ({:.1} MB)", bytes as f64 / 1_048_576.0).into(),
            );
        } else {
            w.set_ipdb_installed(false);
            w.set_ipdb_status_text("Not installed".into());
        }

        // Connection Map telemetry
        w.set_conn_geo_enabled(snap.conn_geo_enabled);
        w.set_conn_geo_live(snap.conn_geo_live);
        w.set_conn_geo_interval_min(snap.conn_geo_interval_min as i32);
        w.set_auto_ip_enabled(snap.auto_ip_enabled);
        w.set_auto_ip_on_startup(snap.auto_ip_on_startup);
        w.set_auto_ip_interval_min(snap.auto_ip_interval_min as i32);

        let cap = if !snap.conn_dns_active {
            String::from("DNS off")
        } else if snap.conn_sni_active {
            format!("DNS {} · SNI {}", snap.conn_dns_names, snap.conn_sni_count)
        } else {
            format!("DNS {} names", snap.conn_dns_names)
        };
        w.set_capture_status(cap.into());
        w.set_conn_telemetry_summary(
            format!(
                "{} pins · {} flows · {} DNS · {} SNI",
                snap.conn_geo_dots.len(),
                snap.conn_geo_session.len(),
                snap.conn_dns_names,
                snap.conn_sni_count
            )
            .into(),
        );
        if perf_visible() {
            w.set_perf_enabled(true);
            w.set_perf_summary(
                perf_line(
                    snap.conn_geo_session.len(),
                    snap.conn_geo_dots.len(),
                    snap.conn_sni_count,
                )
                .into(),
            );
        }

        // Rebuild Live Connections view model if needed (cached O(N) only on generation/filter change)
        self.rebuild_live_connections_ui(&w);

        // Refresh sticky pin card if open (match by geo key in case scan order shifted)
        if let Some((ref cc, ref cty_name, ref city)) = self.sticky_pin_key.clone() {
            if let Some(idx) = self.snapshot.conn_geo_dots.iter().position(|d| {
                d.country_code == *cc && d.country == *cty_name && d.city == *city
            }) {
                self.sticky_pin_idx = Some(idx);
                self.map.selected_dot = Some(idx);
                self.populate_sticky_card(&w, idx);
            } else {
                self.sticky_pin_idx = None;
                self.sticky_pin_key = None;
                self.map.selected_dot = None;
                w.set_map_sticky_open(false);
            }
        }

        // Sync split-tunneling rules with active tunnel transitions (matches egui pump)
        self.pump_split_tunnel();

        // Elapsed time & progress toast (after snap borrow ends)
        self.update_dynamic_timers(&w);
    }

    fn set_ui_notice(&mut self, msg: impl Into<String>, is_error: bool) {
        self.ui_notice = Some((msg.into(), is_error, unix_now() + 8));
        if let Some(w) = self.win.upgrade() {
            self.sync_notice_to_ui(&w);
        }
    }

    fn sync_notice_to_ui(&self, w: &AppWindow) {
        if let Some((ref msg, is_err, exp)) = self.ui_notice {
            if unix_now() <= exp {
                w.set_notice_text(msg.clone().into());
                w.set_notice_is_error(is_err);
                return;
            }
        }
        if let Some(n) = &self.snapshot.notice {
            // Suppress routine idle boilerplate so the canvas stays clean unless actionable
            let is_boilerplate = n.starts_with("Ready. Discovery runs every");
            if !is_boilerplate && self.dismissed_backend_notice.as_deref() != Some(n.as_str()) {
                let low = n.to_ascii_lowercase();
                let is_err =
                    low.contains("failed") || low.contains("error") || low.contains("refused");
                w.set_notice_text(n.clone().into());
                w.set_notice_is_error(is_err);
                return;
            }
        }
        w.set_notice_text("".into());
    }

    pub fn update_dynamic_timers(&mut self, w: &AppWindow) {
        if let Some((_, _, exp)) = self.ui_notice {
            if unix_now() > exp {
                self.ui_notice = None;
                self.sync_notice_to_ui(w);
            }
        }
        w.set_tor_bridges_saved_hint(unix_now() <= self.tor_bridges_saved_until);

        let snap = &self.snapshot;
        let active = snap.active_connection.as_ref();
        if let Some(c) = active {
            let secs = c
                .connected_at_unix
                .map(|t| unix_now().saturating_sub(t))
                .unwrap_or(0);
            w.set_elapsed_text(format_elapsed(secs).into());
        } else {
            w.set_elapsed_text("00:00:00".into());
        }

        if snap.local_ip_refresh_unix > 0 {
            let ago = short_ago(snap.local_ip_refresh_unix);
            w.set_local_updated_text(ago.clone().into());
            w.set_auto_ip_status_text(format!("Last check {ago}").into());
        } else {
            w.set_local_updated_text("".into());
            w.set_auto_ip_status_text("Pending".into());
        }

        if snap.conn_geo_updated_unix > 0 {
            w.set_live_updated_ago_text(format!("updated {}", short_ago(snap.conn_geo_updated_unix)).into());
        } else {
            w.set_live_updated_ago_text("".into());
        }

        // Floating progress toast (connect or disconnect)
        if let Some(lbl) = &snap.op_progress_label {
            w.set_op_toast_visible(true);
            w.set_op_toast_label(lbl.clone().into());
            w.set_op_toast_progress(snap.op_progress);
            let pct = snap.op_progress_pct.unwrap_or(snap.op_progress * 100.0);
            w.set_op_toast_pct_text(format!("{pct:.0}%").into());
        } else {
            w.set_op_toast_visible(false);
        }

        // IPDB download progress bar
        if self.ipdb_downloading {
            let (done, total) = ipdb_download_progress();
            w.set_ipdb_downloading(true);
            if total > 0 {
                let frac = (done as f32 / total as f32).clamp(0.0, 1.0);
                w.set_ipdb_progress(frac);
                w.set_ipdb_progress_text(
                    format!(
                        "{:.1} / {:.1} MB ({:.0}%)",
                        done as f64 / 1_048_576.0,
                        total as f64 / 1_048_576.0,
                        frac * 100.0
                    )
                    .into(),
                );
            } else {
                w.set_ipdb_progress(0.2);
                w.set_ipdb_progress_text(
                    format!("Downloading {:.1} MB...", done as f64 / 1_048_576.0).into(),
                );
            }
        } else {
            w.set_ipdb_downloading(false);
        }
    }

    /// Drive the Tor 3/4-hop loading pill and the 10-second "how Tor works" note.
    /// Called every UI timer tick; cheap (only sets Slint props).
    pub fn update_tor_flow(&mut self) {
        let Some(w) = self.win.upgrade() else { return };
        let now = std::time::Instant::now();
        let ac = self.snapshot.active_connection.as_ref();
        let is_tor_id = ac.map(|c| c.server_id == "tor_local").unwrap_or(false);
        let tor_route = self.snapshot.tor_system_route_active
            || self.snapshot.tor_trans_active
            || self.snapshot.tor_netns_active;
        let phase = ac.map(|c| c.phase.clone());
        let ui_connecting =
            w.get_is_connecting() && self.selected_protocol == VpnUiProtocol::Tor;
        let connecting = (is_tor_id && phase == Some(ConnectionPhase::Connecting))
            || (ui_connecting && self.selected_protocol == VpnUiProtocol::Tor);
        let connected =
            (is_tor_id && phase == Some(ConnectionPhase::Connected)) || tor_route;

        if connecting {
            if self.tor_connecting_since.is_none() {
                self.tor_connecting_since = Some(now);
            }
        } else {
            self.tor_connecting_since = None;
        }
        if connected && !self.tor_was_connected {
            self.tor_connected_at = Some(now);
            self.tor_guide_until = Some(now + std::time::Duration::from_secs(10));
        }
        if !connected && self.tor_was_connected {
            self.tor_connected_at = None;
        }
        self.tor_was_connected = connected;

        let show_flow = connecting
            || (connected
                && self
                    .tor_connected_at
                    .map(|t| now.duration_since(t) < std::time::Duration::from_secs(8))
                    .unwrap_or(false));
        // While connecting the purple fill eases toward the exit; when connected it is full.
        let progress = if connected {
            1.0
        } else if connecting {
            let e = self
                .tor_connecting_since
                .map(|t| now.duration_since(t).as_secs_f32())
                .unwrap_or(0.0);
            0.04 + 0.90 * (1.0 - (-e / 3.2).exp())
        } else {
            0.0
        };
        let bridges = db::get_tor_bridges_enabled();
        let spin = (now.duration_since(self.tor_anchor).as_secs_f32() * 0.45).fract();
        w.set_tor_flow_visible(show_flow);
        w.set_tor_flow_bridges(bridges);
        w.set_tor_flow_progress(progress.min(1.0));
        w.set_tor_flow_spin(spin);
        w.set_tor_flow_connected(connected && show_flow);
        let guide_visible = self.tor_guide_until.map(|t| now < t).unwrap_or(false);
        if w.get_tor_guide_visible() != guide_visible {
            w.set_tor_guide_visible(guide_visible);
        }
        let text = if bridges {
            "Tor is connected through 4 hops — Bridge \u{2192} Entry \u{2192} Middle \u{2192} Exit. Bridges hide that you use Tor; the exit relay rotates per circuit, so sites may see different IPs."
        } else {
            "Tor is connected through 3 relays — Entry \u{2192} Middle \u{2192} Exit. Each circuit chooses its own exit relay, so different apps can show different IPs. This note hides after 10 seconds."
        };
        if w.get_tor_guide_text() != text {
            w.set_tor_guide_text(text.into());
        }
    }

    pub fn render_map_now(&mut self) -> bool {
        if self.hidden_to_tray {
            return false;
        }
        let Some(w) = self.win.upgrade() else {
            return false;
        };
        let mw = w.get_map_w();
        let mh = w.get_map_h();
        if mw > 20.0 && mh > 20.0 {
            self.map_w = mw;
            self.map_h = mh;
        }
        let scale = w.window().scale_factor().clamp(1.0, 3.0);
        self.last_scale_bits = scale.to_bits();
        let out = self
            .map
            .render(&self.snapshot, self.map_w, self.map_h, scale);
        w.set_map_image(out.image);

        // Show fractional slippy-map zoom level (z2 = world, z19 = street/building detail).
        let zoom_txt = if self.map.is_globe() {
            String::from("3D")
        } else {
            let wp = (self.map_w.max(320.0) as f64) * 0.95 * self.map.zoom;
            format!("z{:.1}", (wp / 256.0).log2().max(0.0))
        };
        if self.last_zoom_text != zoom_txt {
            self.last_zoom_text = zoom_txt.clone();
            w.set_zoom_text(zoom_txt.into());
        }

        let note = self.map_note_for(out.tiles_loading);
        if self.last_map_note != note {
            self.last_map_note = note.clone();
            w.set_map_style_note(note.into());
        }

        if self.last_badges != out.badges {
            let badges: Vec<MapPinBadgeItem> = out
                .badges
                .iter()
                .map(|b| MapPinBadgeItem {
                    dot_idx: b.dot_idx as i32,
                    x: b.x,
                    y: b.y,
                    text: b.text.as_str().into(),
                    selected: b.selected,
                })
                .collect();
            self.last_badges = out.badges;
            w.set_pin_badges(ModelRc::new(VecModel::from(badges)));
        }

        if self.last_beacons != out.beacon_labels {
            let beacons: Vec<MapBeaconLabelItem> = out
                .beacon_labels
                .iter()
                .map(|b| MapBeaconLabelItem {
                    x: b.x,
                    y: b.y,
                    text: b.text.as_str().into(),
                    kind: b.kind as i32,
                })
                .collect();
            self.last_beacons = out.beacon_labels;
            w.set_beacon_labels(ModelRc::new(VecModel::from(beacons)));
        }

        if self.last_countries != out.country_labels {
            let countries: Vec<MapCountryLabelItem> = out
                .country_labels
                .iter()
                .map(|c| MapCountryLabelItem {
                    x: c.x,
                    y: c.y,
                    name: c.name.as_str().into(),
                })
                .collect();
            self.last_countries = out.country_labels;
            w.set_country_labels(ModelRc::new(VecModel::from(countries)));
        }
        out.animating
    }

    pub fn rebuild_live_connections_ui(&mut self, w: &AppWindow) {
        let key = ConnViewKey {
            generation: self.snapshot.conn_geo_generation,
            search: self.live_search.trim().to_lowercase(),
            app_filter: self.live_app_filter.clone(),
            proto: self.live_proto_filter,
            kind: self.live_kind_filter,
            bit: self.live_bittorrent,
            view: self.live_view_mode,
        };
        if !self.conn_cache.valid || self.conn_cache.key != key {
            self.conn_cache.rebuild(&self.snapshot, key);
        }

        w.set_live_count(self.conn_cache.live_count as i32);
        w.set_ended_count(self.conn_cache.ended_count as i32);
        w.set_live_app_count(self.conn_cache.app_count as i32);
        w.set_lan_count(self.conn_cache.lan.len() as i32);
        w.set_secure_dns_hits(self.conn_cache.secure_hits as i32);

        let mut app_opts = vec![SharedString::from("All apps")];
        let mut sel_label = String::from("All apps");
        for (proc_name, label) in &self.conn_cache.app_options {
            app_opts.push(SharedString::from(label.as_str()));
            if *proc_name == self.live_app_filter {
                sel_label = label.clone();
            }
        }
        w.set_live_app_filter_options(ModelRc::new(VecModel::from(app_opts)));
        w.set_live_app_filter_label(sel_label.into());
        w.set_live_view_mode(self.live_view_mode as i32);
        w.set_live_proto_filter(self.live_proto_filter as i32);
        w.set_live_kind_filter(self.live_kind_filter as i32);
        w.set_live_bittorrent_mode(self.live_bittorrent);

        self.rebuild_visible_live_rows();
    }

    pub fn rebuild_visible_live_rows(&mut self) {
        let session = &self.snapshot.conn_geo_session;
        let bit = self.live_bittorrent;
        let mut flat: Vec<LiveRowItem> = Vec::with_capacity(256);

        let push_endpoint = |flat: &mut Vec<LiveRowItem>,
                             eg: &EndpointGroup<'_>,
                             icons: &mut IconCache,
                             expanded: &HashSet<String>,
                             include_app: bool| {
            let c = eg.rep();
            let row_key = eg.key().to_string();
            let is_exp = expanded.contains(&row_key);
            let dom = domain_text(c);
            let addr = format!("{}:{}", c.remote_ip, c.remote_port);
            let asn = if c.asn > 0 && !c.as_org.is_empty() {
                format!("AS{} · {}", c.asn, ellipsize(&c.as_org, 28))
            } else if !c.isp.is_empty() {
                ellipsize(&c.isp, 28)
            } else {
                String::new()
            };
            let title = if include_app {
                let app_lbl = if c.app_name.is_empty() {
                    c.process.as_str()
                } else {
                    c.app_name.as_str()
                };
                format!("{app_lbl} · {dom}")
            } else {
                dom
            };
            let scope_kind = if c.anycast {
                2
            } else if is_lan_conn(c) {
                1
            } else if c.scope.as_str().contains("multicast") {
                4
            } else {
                0
            };

            let app_icon = if include_app {
                icons.get_app_icon(c.icon_path.as_str(), c.process.as_str())
            } else {
                Default::default()
            };
            let has_app_icon = include_app && app_icon.size().width > 0;

            flat.push(LiveRowItem {
                kind: 1,
                row_key: row_key.clone().into(),
                title: title.into(),
                subtitle: String::new().into(),
                address: addr.into(),
                country: c.country.to_string().into(),
                flag: icons.get_flag(c.country_code.as_str()),
                has_flag: !c.country_code.is_empty() && !c.anycast,
                app_icon,
                has_app_icon,
                app_name: c.app_name.to_string().into(),
                proto: c.proto.as_str().into(),
                ip_version: c.ip_version as i32,
                scope_label: conn_type_label(c, bit).into(),
                scope_kind,
                transfer: eg.transfer_compact().into(),
                last_seen: if eg.live() > 0 {
                    "live".into()
                } else {
                    short_ago(eg.last_seen()).into()
                },
                socket_count: eg.sockets() as i32,
                live_count: eg.live() as i32,
                ended_count: (eg.sockets().saturating_sub(eg.live())) as i32,
                is_live: eg.live() > 0,
                is_expanded: is_exp,
                is_secure_dns: c.secure_dns,
                secure_dns_provider: c.secure_dns_provider.to_string().into(),
                asn_label: asn.into(),
            });

            if is_exp {
                for sc in &eg.conns {
                    let s_addr = format!(
                        "{}:{} → {}:{} ({})",
                        sc.local_ip,
                        sc.local_port,
                        sc.remote_ip,
                        sc.remote_port,
                        if sc.active { "live" } else { "ended" }
                    );
                    let s_time = format!(
                        "first {} · last {} ({})",
                        clock_hms(sc.first_seen_unix),
                        clock_hms(sc.last_seen_unix),
                        short_ago(sc.last_seen_unix)
                    );
                    flat.push(LiveRowItem {
                        kind: 2,
                        row_key: row_key.clone().into(),
                        title: "".into(),
                        subtitle: "".into(),
                        address: s_addr.into(),
                        country: "".into(),
                        flag: Default::default(),
                        has_flag: false,
                        app_icon: Default::default(),
                        has_app_icon: false,
                        app_name: "".into(),
                        proto: sc.proto.as_str().into(),
                        ip_version: sc.ip_version as i32,
                        scope_label: "".into(),
                        scope_kind: 0,
                        transfer: transfer_compact(sc).into(),
                        last_seen: s_time.into(),
                        socket_count: 1,
                        live_count: 0,
                        ended_count: 0,
                        is_live: sc.active,
                        is_expanded: false,
                        is_secure_dns: false,
                        secure_dns_provider: "".into(),
                        asn_label: "".into(),
                    });
                }
            }
        };

        if self.live_view_mode == 2 {
            for grp in &self.conn_cache.by_app {
                let gkey = format!("app:{}", grp.process);
                let is_open = !self.collapsed_groups.contains(&gkey);
                let app_ico = self
                    .icons
                    .get_app_icon(&grp.icon_path, &grp.process);
                let mut egs = EndpointGroup::build(&grp.idxs, session);
                egs.sort_by(|a, b| {
                    (b.live() > 0)
                        .cmp(&(a.live() > 0))
                        .then_with(|| b.last_seen().cmp(&a.last_seen()))
                });
                let countries_sub = if grp.codes.is_empty() {
                    String::new()
                } else {
                    grp.codes.iter().take(6).cloned().collect::<Vec<_>>().join(" · ")
                };
                let subtitle = if countries_sub.is_empty() {
                    grp.process.clone()
                } else {
                    format!("{} · {}", grp.process, countries_sub)
                };
                let has_app_icon = app_ico.size().width > 0;
                flat.push(LiveRowItem {
                    kind: 0,
                    row_key: gkey.into(),
                    title: grp.display.clone().into(),
                    subtitle: subtitle.into(),
                    address: "".into(),
                    country: "".into(),
                    flag: Default::default(),
                    has_flag: false,
                    app_icon: app_ico,
                    has_app_icon,
                    app_name: grp.display.clone().into(),
                    proto: "".into(),
                    ip_version: 4,
                    scope_label: "".into(),
                    scope_kind: 0,
                    transfer: "".into(),
                    last_seen: "".into(),
                    socket_count: grp.idxs.len() as i32,
                    live_count: grp.live as i32,
                    ended_count: grp.ended as i32,
                    is_live: grp.live > 0,
                    is_expanded: is_open,
                    is_secure_dns: false,
                    secure_dns_provider: "".into(),
                    asn_label: "".into(),
                });
                if is_open {
                    for eg in &egs {
                        push_endpoint(
                            &mut flat,
                            eg,
                            &mut self.icons,
                            &self.expanded_endpoints,
                            false,
                        );
                    }
                }
            }
        } else if self.live_view_mode == 1 {
            for grp in &self.conn_cache.by_country {
                let gkey = format!("cty:{}:{}", grp.code, grp.country);
                let is_open = !self.collapsed_groups.contains(&gkey);
                let mut egs = EndpointGroup::build(&grp.idxs, session);
                egs.sort_by(|a, b| {
                    (b.live() > 0)
                        .cmp(&(a.live() > 0))
                        .then_with(|| b.last_seen().cmp(&a.last_seen()))
                });
                flat.push(LiveRowItem {
                    kind: 0,
                    row_key: gkey.into(),
                    title: grp.country.clone().into(),
                    subtitle: format!("{} endpoints", egs.len()).into(),
                    address: "".into(),
                    country: grp.country.clone().into(),
                    flag: self.icons.get_flag(&grp.code),
                    has_flag: !grp.code.is_empty() && grp.code != "__",
                    app_icon: Default::default(),
                    has_app_icon: false,
                    app_name: "".into(),
                    proto: "".into(),
                    ip_version: 4,
                    scope_label: "".into(),
                    scope_kind: 0,
                    transfer: "".into(),
                    last_seen: "".into(),
                    socket_count: grp.idxs.len() as i32,
                    live_count: grp.live as i32,
                    ended_count: grp.idxs.len().saturating_sub(grp.live) as i32,
                    is_live: grp.live > 0,
                    is_expanded: is_open,
                    is_secure_dns: false,
                    secure_dns_provider: "".into(),
                    asn_label: "".into(),
                });
                if is_open {
                    for eg in &egs {
                        push_endpoint(
                            &mut flat,
                            eg,
                            &mut self.icons,
                            &self.expanded_endpoints,
                            true,
                        );
                    }
                }
            }
        } else {
            let mut egs = EndpointGroup::build(&self.conn_cache.internet, session);
            egs.sort_by(|a, b| {
                (b.live() > 0)
                    .cmp(&(a.live() > 0))
                    .then_with(|| b.last_seen().cmp(&a.last_seen()))
            });
            for eg in &egs {
                push_endpoint(
                    &mut flat,
                    eg,
                    &mut self.icons,
                    &self.expanded_endpoints,
                    true,
                );
            }
        }

        // Collapsible LAN section footer
        if !self.conn_cache.lan.is_empty() {
            flat.push(LiveRowItem {
                kind: 3,
                row_key: "__lan__".into(),
                title: format!(
                    "Local Network / LAN ({} · {} live)",
                    self.conn_cache.lan.len(),
                    self.conn_cache.lan_live
                )
                .into(),
                subtitle: "".into(),
                address: "".into(),
                country: "".into(),
                flag: Default::default(),
                has_flag: false,
                app_icon: Default::default(),
                has_app_icon: false,
                app_name: "".into(),
                proto: "".into(),
                ip_version: 4,
                scope_label: "".into(),
                scope_kind: 1,
                transfer: "".into(),
                last_seen: "".into(),
                socket_count: self.conn_cache.lan.len() as i32,
                live_count: self.conn_cache.lan_live as i32,
                ended_count: 0,
                is_live: self.conn_cache.lan_live > 0,
                is_expanded: self.lan_expanded,
                is_secure_dns: false,
                secure_dns_provider: "".into(),
                asn_label: "".into(),
            });
            if self.lan_expanded {
                let lan_egs = EndpointGroup::build(&self.conn_cache.lan, session);
                for eg in &lan_egs {
                    push_endpoint(
                        &mut flat,
                        eg,
                        &mut self.icons,
                        &self.expanded_endpoints,
                        true,
                    );
                }
            }
        }

        self.live_rows_model.set_vec(flat);
    }

    fn populate_sticky_card(&mut self, w: &AppWindow, pin_idx: usize) {
        let Some(dot) = self.snapshot.conn_geo_dots.get(pin_idx).cloned() else {
            self.sticky_pin_idx = None;
            w.set_map_sticky_open(false);
            return;
        };
        let title = if dot.city.is_empty() {
            dot.country.clone()
        } else {
            format!("{}, {}", dot.city, dot.country)
        };
        let live = dot.conns.iter().filter(|c| c.active).count();
        self.sticky_pin_filter = if !dot.country.is_empty() {
            dot.country.clone()
        } else {
            dot.country_code.clone()
        };
        let mut lines = Vec::new();
        for c in dot.conns.iter().take(4) {
            let app = if c.app_name.is_empty() {
                c.process.as_str()
            } else {
                c.app_name.as_str()
            };
            let dest = if c.domain.is_empty() {
                c.remote_ip.as_str()
            } else {
                c.domain.as_str()
            };
            lines.push(format!(
                "{} {app} → {dest}:{} ({})",
                if c.active { "●" } else { "○" },
                c.remote_port,
                c.proto
            ));
        }
        if dot.conns.len() > 4 {
            lines.push(format!("...and {} more", dot.conns.len() - 4));
        }
        w.set_map_sticky_open(true);
        w.set_map_sticky_title(title.into());
        w.set_map_sticky_subtitle(conn_geo_summary_text(&dot).into());
        w.set_map_sticky_rows_text(lines.join("\n").into());
        w.set_map_sticky_flag(self.icons.get_flag(&dot.country_code));
        w.set_map_sticky_has_flag(!dot.country_code.is_empty());
        w.set_map_sticky_live_count(live as i32);
        w.set_map_sticky_total_count(dot.count as i32);
    }

    fn populate_split_picker(&mut self, w: &AppWindow) {
        let q = self.split_search.trim().to_ascii_lowercase();
        let mut items: Vec<SplitAppItem> = Vec::new();
        let mut seen = HashSet::new();

        for app in &self.running_apps {
            seen.insert(app.name.clone());
            if !q.is_empty()
                && !app.name.to_ascii_lowercase().contains(&q)
                && !app.friendly.to_ascii_lowercase().contains(&q)
            {
                continue;
            }
            let ico = self.icons.get_app_icon("", &app.name);
            let sel = self.split_apps.iter().any(|s| s == &app.name);
            items.push(SplitAppItem {
                exe: app.name.clone().into(),
                friendly: app.friendly.clone().into(),
                has_icon: ico.size().width > 0,
                icon: ico,
                pid_count: app.pids.len() as i32,
                selected: sel,
                is_browser: app.browser,
            });
        }
        for saved in &self.split_apps {
            if seen.contains(saved) {
                continue;
            }
            if !q.is_empty() && !saved.to_ascii_lowercase().contains(&q) {
                continue;
            }
            let info = vpn_client_backend::app_icons::app_info(saved, "");
            let icon_path_str = info
                .icon_path
                .as_deref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ico = self.icons.get_app_icon(&icon_path_str, saved);
            items.push(SplitAppItem {
                exe: saved.clone().into(),
                friendly: if info.display_name.is_empty() {
                    saved.clone().into()
                } else {
                    info.display_name.into()
                },
                has_icon: ico.size().width > 0,
                icon: ico,
                pid_count: 0,
                selected: true,
                is_browser: false,
            });
        }
        items.sort_by(|a, b| {
            b.selected
                .cmp(&a.selected)
                .then_with(|| b.is_browser.cmp(&a.is_browser))
                .then_with(|| a.friendly.as_str().cmp(b.friendly.as_str()))
        });
        w.set_split_app_rows(ModelRc::new(VecModel::from(items)));
    }

    fn split_tunnel_live(&self) -> bool {
        let tun_up = self
            .snapshot
            .active_connection
            .as_ref()
            .is_some_and(|a| a.phase == ConnectionPhase::Connected);
        tun_up || self.snapshot.tor_system_route_active
    }

    fn split_fingerprint(&self, enabled: bool, mode: &str, apps_in: &[String]) -> String {
        let mut apps = apps_in.to_vec();
        apps.sort();
        format!("{enabled}|{mode}|{}", apps.join(","))
    }

    /// Push edge-triggered split-tunnel rules only when a TUN-based tunnel is live
    /// and not under Tor's transparent/netns isolation data planes.
    fn pump_split_tunnel(&mut self) {
        if self.snapshot.tor_trans_active || self.snapshot.tor_netns_active {
            return;
        }
        let enabled = db::get_split_enabled();
        let mode = db::get_split_mode();
        // ON with no explicit selection routes ALL discovered apps.
        let apps = self.effective_split_apps();
        let want = enabled && !apps.is_empty() && self.split_tunnel_live();
        let fp = self.split_fingerprint(enabled, &mode, &apps);
        if want {
            if self.last_split_sent.as_ref() != Some(&(true, fp.clone())) {
                let _ = self.command_tx.send(ClientCommand::ApplySplitTunnel { mode, apps });
                self.last_split_sent = Some((true, fp));
            }
        } else if self.last_split_sent.is_some() {
            let _ = self.command_tx.send(ClientCommand::ClearSplitTunnel);
            self.last_split_sent = None;
        }
    }

    pub fn enter_eco_mode(&mut self) {
        self.hidden_to_tray = true;
        self.map.release_caches();
        self.icons.trim_for_eco();
        if let Some(w) = self.win.upgrade() {
            w.set_map_image(Default::default());
        }
        #[cfg(target_os = "linux")]
        unsafe {
            libc::malloc_trim(0);
        }
    }

    pub fn leave_eco_mode(&mut self) {
        self.hidden_to_tray = false;
        self.sync_snapshot_to_ui();
        self.render_map_now();
    }

    fn bind_callbacks(ctrl_rc: &Rc<RefCell<Self>>) {
        let Some(w) = ctrl_rc.borrow().win.upgrade() else {
            return;
        };

        macro_rules! on {
            ($cb:ident, |$c:ident $(, $arg:ident)*| $body:block) => {{
                let rc = ctrl_rc.clone();
                w.$cb(move |$($arg),*| {
                    let mut _guard = rc.borrow_mut();
                    #[allow(unused_variables)]
                    let $c = &mut *_guard;
                    $body
                });
            }};
        }

        // Tabs
        on!(on_tab_changed, |c, idx| {
            if idx == 0 {
                c.render_map_now();
            } else if idx == 2 {
                c.sync_interfaces_to_ui();
            }
        });

        // General IP & Clipboard
        on!(on_refresh_local_ip, |c| {
            let _ = c.command_tx.send(ClientCommand::RefreshLocalIp);
            if let Some(win) = c.win.upgrade() {
                win.set_local_ip_refreshing(true);
            }
        });
        on!(on_copy_text, |c, txt| {
            copy_to_clipboard(&txt);
            c.set_ui_notice(format!("Copied: {}", ellipsize(&txt, 48)), false);
        });

        // Split Tunneling
        on!(on_set_split_enabled, |c, on| {
            db::set_split_enabled(on);
            if on {
                // Turning isolation on with nothing selected selects ALL apps.
                c.select_all_split_apps_if_empty();
            }
            c.pump_split_tunnel();
            if let Some(win) = c.win.upgrade() {
                c.sync_split_summary(&win);
            }
        });
        on!(on_set_split_mode, |c, mode| {
            db::set_split_mode(&mode);
            c.pump_split_tunnel();
            if let Some(win) = c.win.upgrade() {
                c.sync_split_summary(&win);
            }
        });
        on!(on_open_split_picker, |c| {
            c.running_apps = scan_running_apps();
            if let Some(win) = c.win.upgrade() {
                c.populate_split_picker(&win);
                win.set_split_modal_open(true);
            }
        });
        on!(on_split_search_changed, |c, txt| {
            c.split_search = txt.to_string();
            if let Some(win) = c.win.upgrade() {
                c.populate_split_picker(&win);
            }
        });
        on!(on_split_toggle_app, |c, exe| {
            let exe_s = canonical_split_name(&exe);
            if let Some(pos) = c.split_apps.iter().position(|x| x == &exe_s) {
                c.split_apps.remove(pos);
            } else {
                c.split_apps.push(exe_s);
            }
            db::set_split_apps(&c.split_apps);
            c.pump_split_tunnel();
            if let Some(win) = c.win.upgrade() {
                c.populate_split_picker(&win);
                c.sync_split_summary(&win);
            }
        });
        on!(on_split_select_all, |c| {
            for a in &c.running_apps {
                if !c.split_apps.contains(&a.name) {
                    c.split_apps.push(a.name.clone());
                }
            }
            db::set_split_apps(&c.split_apps);
            c.pump_split_tunnel();
            if let Some(win) = c.win.upgrade() {
                c.populate_split_picker(&win);
                c.sync_split_summary(&win);
            }
        });
        on!(on_split_deselect_all, |c| {
            c.split_apps.clear();
            db::set_split_apps(&c.split_apps);
            c.pump_split_tunnel();
            if let Some(win) = c.win.upgrade() {
                c.populate_split_picker(&win);
                c.sync_split_summary(&win);
            }
        });
        on!(on_split_rescan, |c| {
            if let Some(win) = c.win.upgrade() {
                win.set_split_scanning(true);
            }
            let tx = c.async_tx.clone();
            std::thread::spawn(move || {
                let apps = scan_running_apps();
                let _ = tx.send(AsyncUiResult::RunningApps(apps));
            });
        });
        on!(on_split_add_manual, |c, raw| {
            let name = canonical_split_name(&raw);
            if !name.is_empty() && !c.split_apps.contains(&name) {
                c.split_apps.push(name);
                db::set_split_apps(&c.split_apps);
                c.pump_split_tunnel();
                if let Some(win) = c.win.upgrade() {
                    c.populate_split_picker(&win);
                    c.sync_split_summary(&win);
                }
            }
        });
        on!(on_split_close, |c| {
            if let Some(win) = c.win.upgrade() {
                win.set_split_modal_open(false);
            }
        });

        // Protocol Selection & Connects
        on!(on_select_protocol, |c, idx| {
            let p = VpnUiProtocol::ALL
                .get(idx as usize)
                .copied()
                .unwrap_or(VpnUiProtocol::Tor);
            c.selected_protocol = p;
            db::set_selected_vpn_protocol(p);
            c.sync_prefs_to_ui();
        });
        on!(on_connect_protocol, |c| {
            match c.selected_protocol {
                VpnUiProtocol::Tor => {
                    let _ = c.command_tx.send(ClientCommand::ConnectTor);
                }
                VpnUiProtocol::WireGuard => {
                    if let Some(id) = db::get_selected_wg_id().or_else(|| c.wg_configs.first().map(|x| x.id)) {
                        let _ = c.command_tx.send(ClientCommand::ConnectWireGuard { id });
                    }
                }
                VpnUiProtocol::OpenVPN => {
                    if let Some(cfg) = db::get_selected_ovpn_id()
                        .and_then(|id| c.ovpn_configs.iter().find(|x| x.id == id))
                        .or_else(|| c.ovpn_configs.first())
                        .cloned()
                    {
                        if needs_auth_user_pass(&cfg.content) {
                            c.pending_ovpn_id = Some(cfg.id);
                            if let Some(win) = c.win.upgrade() {
                                win.set_ovpn_auth_title(format!("Credentials · {}", cfg.name).into());
                                win.set_ovpn_auth_user("".into());
                                win.set_ovpn_auth_pass("".into());
                                win.set_ovpn_auth_open(true);
                            }
                        } else {
                            let _ = c.command_tx.send(ClientCommand::ConnectOvpnFile {
                                id: cfg.id,
                                username: None,
                                password: None,
                            });
                        }
                    }
                }
                VpnUiProtocol::Proxy => {
                    let sys = c
                        .win
                        .upgrade()
                        .map(|win| win.get_proxy_system_wide())
                        .unwrap_or(true);
                    if let Some(cfg) = db::get_selected_proxy_id()
                        .and_then(|id| c.proxy_configs.iter().find(|x| x.id == id))
                        .or_else(|| c.proxy_configs.first())
                        .cloned()
                    {
                        if let Some(pw) = c.proxy_session_passwords.get(&cfg.id).cloned() {
                            let _ = c.command_tx.send(ClientCommand::ConnectProxy {
                                id: cfg.id,
                                system_wide: sys,
                                password: Some(pw),
                            });
                        } else if cfg.username.is_some() {
                            c.pending_password = Some(PendingPasswordAction::Proxy {
                                id: cfg.id,
                                system_wide: sys,
                            });
                            if let Some(win) = c.win.upgrade() {
                                win.set_password_modal_title(format!("Proxy Auth · {}", cfg.name).into());
                                win.set_password_modal_subtitle("Enter proxy password (kept in memory for this session only)".into());
                                win.set_password_modal_input("".into());
                                win.set_password_modal_open(true);
                            }
                        } else {
                            let _ = c.command_tx.send(ClientCommand::ConnectProxy {
                                id: cfg.id,
                                system_wide: sys,
                                password: None,
                            });
                        }
                    }
                }
                VpnUiProtocol::Outline => {
                    let sys = c
                        .win
                        .upgrade()
                        .map(|win| win.get_outline_system_wide())
                        .unwrap_or(true);
                    if let Some(id) = db::get_selected_outline_id().or_else(|| c.outline_configs.first().map(|x| x.id)) {
                        let _ = c.command_tx.send(ClientCommand::ConnectOutline {
                            id,
                            system_wide: sys,
                        });
                    }
                }
                VpnUiProtocol::Pptp => {
                    if let Some(id) = db::get_selected_pptp_id().or_else(|| c.pptp_configs.first().map(|x| x.id)) {
                        let _ = c.command_tx.send(ClientCommand::ConnectPptp { id });
                    }
                }
            }
        });
        on!(on_disconnect_vpn, |c| {
            let _ = c.command_tx.send(ClientCommand::Disconnect);
        });

        // Tor specific callbacks
        on!(on_tor_enable_system_route, |c| {
            let _ = c.command_tx.send(ClientCommand::ApplyTorSystemRoute);
        });
        on!(on_tor_disable_system_route, |c| {
            let _ = c.command_tx.send(ClientCommand::RemoveTorSystemRoute);
        });
        on!(on_tor_select_exit_country, |c, code| {
            db::set_tor_exit_country(&code);
            c.sync_prefs_to_ui();
        });
        on!(on_tor_set_bridges_enabled, |c, on| {
            db::set_tor_bridges_enabled(on);
            if on {
                c.set_ui_notice(
                    "Bridges enabled — expect slower bootstrap. Keep OFF unless Tor is blocked.",
                    false,
                );
            }
        });
        on!(on_tor_set_bridge_kind, |c, kind| {
            db::set_tor_bridge_kind(&kind);
            if let Some(win) = c.win.upgrade() {
                win.set_tor_bridge_kind(kind);
            }
        });
        on!(on_tor_save_obfs4, |c, text| {
            db::set_tor_obfs4_bridges(&text);
            c.tor_bridges_saved_until = unix_now() + 3;
            c.sync_snapshot_to_ui();
        });
        on!(on_tor_open_bridges_bot, |c| {
            copy_to_clipboard("@GetBridgesBot");
            let _ = std::process::Command::new("xdg-open")
                .arg("https://t.me/GetBridgesBot")
                .spawn();
            c.set_ui_notice("Copied @GetBridgesBot and opened Telegram bridge bot.", false);
        });
        on!(on_tor_launch_brave, |c| {
            let _ = c.command_tx.send(ClientCommand::LaunchIsolatedApp {
                app: String::from("brave"),
            });
        });
        on!(on_tor_restart_brave, |c| {
            let _ = c.command_tx.send(ClientCommand::RestartIsolatedApp);
        });

        // WireGuard & OpenVPN non-blocking File Pickers
        on!(on_import_wg_file, |c| {
            let tx = c.async_tx.clone();
            std::thread::spawn(move || {
                let picked = rfd::FileDialog::new()
                    .add_filter("WireGuard Config", &["conf"])
                    .pick_file();
                if let Some(path) = picked {
                    if let Ok(content) = std::fs::read_to_string(&path) {
                        let name = path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("wireguard")
                            .to_string();
                        let sum = parse_wg_summary(&content);
                        let mut cfg = WgConfig::default();
                        cfg.name = name;
                        cfg.content = content;
                        cfg.endpoint = sum.endpoint;
                        cfg.public_key = sum.public_key;
                        cfg.address = sum.address;
                        let id_opt = db::add_wg_config(&cfg).ok();
                        let _ = tx.send(AsyncUiResult::ImportedWg(id_opt));
                    }
                }
            });
        });
        on!(on_save_wg_paste, |c, name, content| {
            let txt = content.to_string();
            if !txt.trim().is_empty() {
                let sum = parse_wg_summary(&txt);
                let mut cfg = WgConfig::default();
                cfg.name = if name.trim().is_empty() {
                    sum.endpoint.clone().unwrap_or_else(|| String::from("WireGuard"))
                } else {
                    name.trim().to_string()
                };
                cfg.content = txt;
                cfg.endpoint = sum.endpoint;
                cfg.public_key = sum.public_key;
                cfg.address = sum.address;
                if let Ok(id) = db::add_wg_config(&cfg) {
                    db::set_selected_wg_id(Some(id));
                    let _ = c.command_tx.send(ClientCommand::EnrichWgProfile(id));
                    if let Some(win) = c.win.upgrade() {
                        win.set_wg_paste_name("".into());
                        win.set_wg_paste_content("".into());
                    }
                }
                c.reload_profiles();
            }
        });
        on!(on_import_ovpn_file, |c| {
            let tx = c.async_tx.clone();
            std::thread::spawn(move || {
                let picked = rfd::FileDialog::new()
                    .add_filter("OpenVPN Profile", &["ovpn", "conf"])
                    .pick_file();
                if let Some(path) = picked {
                    if let Ok(content) = std::fs::read_to_string(&path) {
                        let name = path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("openvpn")
                            .to_string();
                        let parsed = parse_ovpn(&content);
                        let mut cfg = OvpnConfig::default();
                        cfg.name = name;
                        cfg.content = content;
                        cfg.remote_host = (!parsed.remote_host.is_empty()).then_some(parsed.remote_host);
                        cfg.remote_port = (parsed.remote_port > 0).then_some(parsed.remote_port);
                        cfg.proto = (!parsed.proto.is_empty()).then_some(parsed.proto);
                        cfg.cipher = (!parsed.cipher.is_empty()).then_some(parsed.cipher);
                        cfg.auth = (!parsed.auth.is_empty()).then_some(parsed.auth);
                        let id_opt = db::add_ovpn_config_full(&cfg).ok();
                        let _ = tx.send(AsyncUiResult::ImportedOvpn(id_opt));
                    }
                }
            });
        });
        on!(on_select_profile, |c, kind, id| {
            let id = id as i64;
            match kind.as_str() {
                "wg" => db::set_selected_wg_id(Some(id)),
                "ovpn" => db::set_selected_ovpn_id(Some(id)),
                "proxy" => db::set_selected_proxy_id(Some(id)),
                "outline" => db::set_selected_outline_id(Some(id)),
                "pptp" => db::set_selected_pptp_id(Some(id)),
                _ => {}
            }
            c.reload_profiles();
        });
        on!(on_delete_profile, |c, kind, id| {
            let id = id as i64;
            match kind.as_str() {
                "wg" => { let _ = db::delete_wg_config(id); }
                "ovpn" => { let _ = db::delete_ovpn_config(id); }
                "proxy" => { let _ = db::delete_proxy_config(id); }
                "outline" => { let _ = db::delete_outline_config(id); }
                "pptp" => { let _ = db::delete_pptp_config(id); }
                _ => {}
            }
            c.reload_profiles();
        });

        // Proxy / Outline / PPTP add forms
        on!(on_set_proxy_kind, |_c, kind_str| {
            db::set_selected_proxy_kind(ProxyKind::from_pref(&kind_str));
        });
        on!(on_add_proxy, |c, kind_pref, input, name, user, pass| {
            let def_kind = ProxyKind::from_pref(&kind_pref);
            match parse_proxy_input(&input, def_kind) {
                Ok(ep) => {
                    let mut cfg = ProxyConfig::default();
                    cfg.kind = ep.kind.as_pref().to_string();
                    // Never persist password in SQLite address column (kept session-only in memory)
                    let mut ep_clean = ep.clone();
                    ep_clean.password = None;
                    cfg.address = ep_clean.url();
                    cfg.host = Some(ep.host.clone());
                    cfg.port = Some(ep.port);
                    cfg.username = if !user.trim().is_empty() {
                        Some(user.trim().to_string())
                    } else {
                        ep.username.clone()
                    };
                    cfg.name = if !name.trim().is_empty() {
                        name.trim().to_string()
                    } else {
                        ep.name.clone().unwrap_or_else(|| ep.endpoint_label())
                    };
                    let session_pass = if !pass.is_empty() {
                        Some(pass.to_string())
                    } else {
                        ep.password.clone()
                    };
                    if let Ok(id) = db::add_proxy_config(&cfg) {
                        if let Some(pw) = session_pass {
                            c.proxy_session_passwords.insert(id, pw);
                        }
                        db::set_selected_proxy_id(Some(id));
                        let _ = c.command_tx.send(ClientCommand::EnrichProxyProfile(id));
                        if let Some(win) = c.win.upgrade() {
                            win.set_proxy_input("".into());
                            win.set_proxy_name("".into());
                            win.set_proxy_user("".into());
                            win.set_proxy_pass("".into());
                        }
                    }
                    c.reload_profiles();
                }
                Err(e) => {
                    c.set_ui_notice(format!("Invalid proxy: {e}"), true);
                }
            }
        });
        on!(on_add_outline, |c, name, key| {
            match parse_outline_input(&key) {
                Ok(ep) => {
                    let mut cfg = OutlineConfig::default();
                    cfg.access_key = key.to_string();
                    cfg.method = Some(ep.method.clone());
                    cfg.host = Some(ep.host.clone());
                    cfg.port = Some(ep.port);
                    cfg.name = if !name.trim().is_empty() {
                        name.trim().to_string()
                    } else {
                        ep.name.clone().unwrap_or_else(|| ep.endpoint_label())
                    };
                    if let Ok(id) = db::add_outline_config(&cfg) {
                        db::set_selected_outline_id(Some(id));
                        let _ = c.command_tx.send(ClientCommand::EnrichOutlineProfile(id));
                        if let Some(win) = c.win.upgrade() {
                            win.set_outline_name_input("".into());
                            win.set_outline_key_input("".into());
                        }
                    }
                    c.reload_profiles();
                }
                Err(e) => {
                    c.set_ui_notice(format!("Invalid Outline key: {e}"), true);
                }
            }
        });
        on!(on_add_pptp, |c, name, host, user, pass| {
            let h = host.trim().to_string();
            if !h.is_empty() {
                let mut cfg = PptpConfig::default();
                cfg.name = if name.trim().is_empty() { h.clone() } else { name.trim().to_string() };
                cfg.host = h;
                cfg.port = 1723;
                cfg.username = user.to_string();
                cfg.password = pass.to_string();
                if let Ok(id) = db::add_pptp_config(&cfg) {
                    db::set_selected_pptp_id(Some(id));
                    if let Some(win) = c.win.upgrade() {
                        win.set_pptp_name("".into());
                        win.set_pptp_host("".into());
                        win.set_pptp_user("".into());
                        win.set_pptp_pass("".into());
                    }
                }
                c.reload_profiles();
            }
        });

        // Map & Direct Server Quick-Connect
        on!(on_select_server, |c, sid| {
            c.selected_server_id = sid.to_string();
            c.sync_snapshot_to_ui();
        });
        on!(on_connect_selected_server, |c| {
            let sid = c.selected_server_id.clone();
            if let Some(srv) = c.snapshot.servers.iter().find(|s| s.server_id == sid).cloned() {
                c.trigger_server_connect(&srv);
            }
        });
        on!(on_add_manual_host, |c, host| {
            let h = host.trim().to_string();
            if !h.is_empty() {
                let _ = c.command_tx.send(ClientCommand::AddHost(h));
                if let Some(win) = c.win.upgrade() {
                    win.set_manual_host_input("".into());
                }
            }
        });
        on!(on_refresh_servers, |c| {
            let _ = c.command_tx.send(ClientCommand::RefreshNow);
        });
        on!(on_dismiss_notice, |c| {
            c.ui_notice = None;
            c.dismissed_backend_notice = c.snapshot.notice.clone();
            if let Some(win) = c.win.upgrade() {
                win.set_notice_text("".into());
            }
        });
        on!(on_map_resized, |c, w_px, h_px| {
            if w_px > 20.0 && h_px > 20.0 {
                c.map_w = w_px;
                c.map_h = h_px;
                c.render_map_now();
            }
        });
        on!(on_map_pan, |c, dx, dy| {
            let (mw, mh) = (c.map_w, c.map_h);
            c.map.pan_by_pixels(dx, dy, mw, mh);
            c.render_map_now();
        });
        on!(on_map_wheel, |c, delta_y, mx, my| {
            // One wheel notch ≈ 0.85 tile-zoom levels: whole world → street level in ~20 notches.
            let factor = if delta_y > 0.0 { 1.8 } else { 1.0 / 1.8 };
            let (mw, mh) = (c.map_w, c.map_h);
            c.map.zoom_at_pixel(factor, mx, my, mw, mh);
            c.render_map_now();
        });
        on!(on_map_zoom_in, |c| {
            let (mw, mh) = (c.map_w, c.map_h);
            c.map.zoom_at_pixel(1.8, mw * 0.5, mh * 0.5, mw, mh);
            c.render_map_now();
        });
        on!(on_map_zoom_out, |c| {
            let (mw, mh) = (c.map_w, c.map_h);
            c.map.zoom_at_pixel(1.0 / 1.8, mw * 0.5, mh * 0.5, mw, mh);
            c.render_map_now();
        });
        on!(on_map_reset, |c| {
            c.map.reset_view();
            c.render_map_now();
        });
        on!(on_toggle_map_layers, |c| {
            if let Some(win) = c.win.upgrade() {
                c.map.show_servers = win.get_map_show_servers();
                c.map.show_traffic = win.get_map_show_traffic();
                c.map.show_beacon = win.get_map_show_beacon();
                c.map.show_route = win.get_map_show_route();
            }
            c.render_map_now();
        });
        on!(on_map_hover_exit, |c| {
            let had_hover = c.map.hovered_country.is_some()
                || c.map.hovered_dot.is_some()
                || c.map.hovered_server.is_some()
                || c.map.hovered_beacon.is_some();
            c.map.hovered_country = None;
            c.map.hovered_dot = None;
            c.map.hovered_server = None;
            c.map.hovered_beacon = None;
            if let Some(win) = c.win.upgrade() {
                if !win.get_map_hover_title().is_empty() {
                    win.set_map_hover_title("".into());
                    win.set_map_hover_subtitle("".into());
                }
            }
            if had_hover {
                c.render_map_now();
            }
        });
        on!(on_map_hover, |c, mx, my| {
            let prev_state = (
                c.map.hovered_country,
                c.map.hovered_dot,
                c.map.hovered_server,
                c.map.hovered_beacon,
            );
            let hit = c.map.hit_test(&c.snapshot, mx, my, c.map_w, c.map_h);
            let mut title = String::new();
            let mut sub = String::new();
            c.map.hovered_country = None;
            c.map.hovered_dot = None;
            c.map.hovered_server = None;
            c.map.hovered_beacon = None;
            match hit {
                MapHit::ConnDot(idx) => {
                    c.map.hovered_dot = Some(idx);
                    if let Some(dot) = c.snapshot.conn_geo_dots.get(idx) {
                        title = if dot.city.is_empty() { dot.country.clone() } else { format!("{}, {}", dot.city, dot.country) };
                        sub = conn_geo_summary_text(dot);
                    }
                }
                MapHit::Server(sidx) => {
                    c.map.hovered_server = Some(sidx);
                    if let Some(srv) = c.snapshot.servers.get(sidx) {
                        title = srv.name.clone();
                        sub = format!("{} · {}", srv.country_name, if srv.online { "Online" } else { "Offline" });
                    }
                }
                MapHit::Beacon { label, ip, location } => {
                    c.map.hovered_beacon = Some(if label == "Your Real IP" { 0 } else { 1 });
                    title = label;
                    sub = format!("{ip} · {location}");
                }
                MapHit::Country { idx, iso, name } => {
                    c.map.hovered_country = Some(idx);
                    title = format!("{name} ({iso})");
                    let srv_cnt = c.snapshot.servers.iter().filter(|s| s.country_code.eq_ignore_ascii_case(&iso)).count();
                    let pin_cnt: u32 = c.snapshot.conn_geo_dots.iter().filter(|d| d.country_code.eq_ignore_ascii_case(&iso)).map(|d| d.count).sum();
                    if srv_cnt > 0 || pin_cnt > 0 {
                        sub = format!("{srv_cnt} server · {pin_cnt} active");
                    }
                }
                MapHit::None => {}
            }
            let new_state = (
                c.map.hovered_country,
                c.map.hovered_dot,
                c.map.hovered_server,
                c.map.hovered_beacon,
            );
            if let Some(win) = c.win.upgrade() {
                if win.get_map_hover_title().as_str() != title {
                    win.set_map_hover_title(title.into());
                }
                if win.get_map_hover_subtitle().as_str() != sub {
                    win.set_map_hover_subtitle(sub.into());
                }
                win.set_map_hover_x(mx);
                win.set_map_hover_y(my);
            }
            if new_state != prev_state {
                c.render_map_now();
            }
        });
        on!(on_map_click, |c, mx, my| {
            let hit = c.map.hit_test(&c.snapshot, mx, my, c.map_w, c.map_h);
            match hit {
                MapHit::ConnDot(idx) => {
                    c.sticky_pin_idx = Some(idx);
                    c.sticky_pin_key = c.snapshot.conn_geo_dots.get(idx).map(|d| {
                        (d.country_code.clone(), d.country.clone(), d.city.clone())
                    });
                    c.map.selected_dot = Some(idx);
                    if let Some(win) = c.win.upgrade() {
                        c.populate_sticky_card(&win, idx);
                    }
                    c.render_map_now();
                }
                MapHit::Server(sidx) => {
                    if let Some(srv) = c.snapshot.servers.get(sidx).cloned() {
                        c.selected_server_id = srv.server_id.clone();
                        c.trigger_server_connect(&srv);
                        c.sync_snapshot_to_ui();
                    }
                }
                _ => {
                    c.sticky_pin_idx = None;
                    c.sticky_pin_key = None;
                    c.map.selected_dot = None;
                    if let Some(win) = c.win.upgrade() {
                        win.set_map_sticky_open(false);
                    }
                    c.render_map_now();
                }
            }
        });
        on!(on_map_double_click, |c, mx, my| {
            if let MapHit::ConnDot(idx) = c.map.hit_test(&c.snapshot, mx, my, c.map_w, c.map_h) {
                if let Some(dot) = c.snapshot.conn_geo_dots.get(idx).cloned() {
                    let q = if !dot.city.is_empty() { dot.city } else { dot.country };
                    c.open_live_filtered(&q);
                }
            }
        });
        on!(on_sticky_close, |c| {
            c.sticky_pin_idx = None;
            c.sticky_pin_key = None;
            c.map.selected_dot = None;
            if let Some(win) = c.win.upgrade() {
                win.set_map_sticky_open(false);
            }
            c.render_map_now();
        });
        on!(on_sticky_open_live, |c| {
            let q = c.sticky_pin_filter.clone();
            c.open_live_filtered(&q);
        });
        on!(on_sticky_open_details, |c| {
            if let Some(idx) = c.sticky_pin_idx {
                if let Some(dot) = c.snapshot.conn_geo_dots.get(idx).cloned() {
                    let items: Vec<PinConnDetailItem> = dot
                        .conns
                        .iter()
                        .map(|cn| PinConnDetailItem {
                            app_name: if cn.app_name.is_empty() { cn.process.as_str() } else { cn.app_name.as_str() }.into(),
                            domain: domain_text(cn).into(),
                            remote_ip: cn.remote_ip.as_str().into(),
                            port: cn.remote_port as i32,
                            proto: cn.proto.as_str().into(),
                            transfer: transfer_text(cn).into(),
                            last_seen: if cn.active { "live".into() } else { short_ago(cn.last_seen_unix).into() },
                            is_live: cn.active,
                            is_secure_dns: cn.secure_dns,
                            scope_label: conn_type_label(cn, c.live_bittorrent).into(),
                            asn: if cn.asn > 0 { format!("AS{} {}", cn.asn, cn.as_org) } else { String::new() }.into(),
                        })
                        .collect();
                    if let Some(win) = c.win.upgrade() {
                        let title = if dot.city.is_empty() { dot.country.clone() } else { format!("{}, {}", dot.city, dot.country) };
                        win.set_details_title(format!("Connections at {title}").into());
                        win.set_details_subtitle(conn_geo_summary_text(&dot).into());
                        win.set_details_raw_text("".into());
                        win.set_details_items(ModelRc::new(VecModel::from(items)));
                        win.set_details_modal_open(true);
                    }
                }
            }
        });

        // Live Connections View Callbacks
        on!(on_live_search_changed, |c, txt| {
            c.live_search = txt.to_string();
            if let Some(win) = c.win.upgrade() {
                c.rebuild_live_connections_ui(&win);
            }
        });
        on!(on_live_select_app_filter, |c, idx| {
            c.live_app_filter = if idx <= 0 {
                String::new()
            } else {
                c.conn_cache
                    .app_options
                    .get((idx - 1) as usize)
                    .map(|(p, _)| p.clone())
                    .unwrap_or_default()
            };
            if let Some(win) = c.win.upgrade() {
                c.rebuild_live_connections_ui(&win);
            }
        });
        on!(on_live_set_view_mode, |c, mode| {
            c.live_view_mode = mode as usize;
            if let Some(win) = c.win.upgrade() {
                c.rebuild_live_connections_ui(&win);
            }
        });
        on!(on_live_set_proto_filter, |c, pf| {
            c.live_proto_filter = pf as usize;
            if let Some(win) = c.win.upgrade() {
                c.rebuild_live_connections_ui(&win);
            }
        });
        on!(on_live_set_kind_filter, |c, kf| {
            c.live_kind_filter = kf as usize;
            if let Some(win) = c.win.upgrade() {
                c.rebuild_live_connections_ui(&win);
            }
        });
        on!(on_live_toggle_bittorrent, |c| {
            c.live_bittorrent = !c.live_bittorrent;
            if let Some(win) = c.win.upgrade() {
                c.rebuild_live_connections_ui(&win);
            }
        });
        on!(on_live_scan_now, |c| {
            let _ = c.command_tx.send(ClientCommand::RefreshConnGeo);
        });
        on!(on_live_toggle_group, |c, gkey| {
            let k = gkey.to_string();
            if k == "__lan__" {
                c.lan_expanded = !c.lan_expanded;
            } else if c.collapsed_groups.contains(&k) {
                c.collapsed_groups.remove(&k);
            } else {
                c.collapsed_groups.insert(k);
            }
            c.rebuild_visible_live_rows();
        });
        on!(on_live_toggle_expand_row, |c, rkey| {
            let k = rkey.to_string();
            if c.expanded_endpoints.contains(&k) {
                c.expanded_endpoints.remove(&k);
            } else {
                c.expanded_endpoints.insert(k);
            }
            c.rebuild_visible_live_rows();
        });
        on!(on_live_open_row_details, |c, rkey| {
            let detail = c.build_socket_detail_for_key(&rkey);
            if let Some((title, sub, raw)) = detail {
                if let Some(win) = c.win.upgrade() {
                    win.set_details_title(title.into());
                    win.set_details_subtitle(sub.into());
                    win.set_details_raw_text(raw.into());
                    win.set_details_items(ModelRc::default());
                    win.set_details_modal_open(true);
                }
            }
        });

        // Settings callbacks
        on!(on_set_auto_ip_enabled, |c, on| {
            let _ = c.command_tx.send(ClientCommand::SetAutoIpEnabled(on));
        });
        on!(on_set_auto_ip_startup, |c, on| {
            let _ = c.command_tx.send(ClientCommand::SetAutoIpOnStartup(on));
        });
        on!(on_set_auto_ip_interval, |c, mins| {
            let _ = c.command_tx.send(ClientCommand::SetAutoIpIntervalMin(mins.max(1) as u64));
        });
        on!(on_set_conn_geo_enabled, |c, on| {
            let _ = c.command_tx.send(ClientCommand::SetConnGeoEnabled(on));
        });
        on!(on_set_conn_geo_live, |c, live| {
            db::set_conn_geo_live(live);
        });
        on!(on_set_conn_geo_interval, |c, mins| {
            let _ = c.command_tx.send(ClientCommand::SetConnGeoIntervalMin(mins.max(1) as u64));
        });
        on!(on_set_conn_dns_enabled, |c, on| {
            let _ = c.command_tx.send(ClientCommand::SetConnDns(on));
        });
        on!(on_set_map_style, |c, style| {
            let style_s = style.to_string();
            db::set_map_style(&style_s);
            c.map.set_style(MapStyle::from_pref(&style_s));
            if let Some(win) = c.win.upgrade() {
                c.sync_map_style_ui(&win);
            }
            c.render_map_now();
        });
        on!(on_set_theme, |c, name| {
            let name_s = name.to_string();
            db::set_theme(&name_s);
            if let Some(win) = c.win.upgrade() {
                let palette = crate::theme::apply_theme(&win, &name_s);
                c.map.set_palette(palette);
                win.set_ui_theme(name_s.into());
            }
            c.render_map_now();
        });
        on!(on_set_custom_color, |c, slot, hex| {
            let slot_s = slot.to_string();
            let hex_s = hex.to_string();
            db::set_custom_theme_slot(&slot_s, &hex_s);
            db::set_theme("custom");
            if let Some(win) = c.win.upgrade() {
                let custom = db::get_custom_theme();
                win.set_custom_bg(custom[0].as_str().into());
                win.set_custom_surface(custom[1].as_str().into());
                win.set_custom_text(custom[2].as_str().into());
                win.set_custom_accent(custom[3].as_str().into());
                win.set_ui_theme("custom".into());
                let palette = crate::theme::apply_theme(&win, "custom");
                c.map.set_palette(palette);
            }
            c.render_map_now();
        });
        on!(on_dismiss_tor_guide, |c| {
            c.tor_guide_until = None;
            if let Some(win) = c.win.upgrade() {
                win.set_tor_guide_visible(false);
            }
        });
        on!(on_set_cesium_token, |c, key| {
            let key_s = key.trim().to_string();
            db::set_cesium_token(&key_s);
            crate::map2d::set_cesium_token(key_s.clone());
            if let Some(win) = c.win.upgrade() {
                win.set_cesium_token(key_s.into());
                c.sync_map_style_ui(&win);
            }
            c.render_map_now();
        });
        on!(on_open_cesium_console, |c| {
            let _ = std::process::Command::new("xdg-open")
                .arg("https://ion.cesium.com/tokens")
                .spawn();
            c.set_ui_notice(
                "Opened Cesium ion — create/copy your access token and paste it in Settings → Map".to_string(),
                false,
            );
        });
        on!(on_select_dns_provider, |c, prov_id| {
            let p = DnsProvider::from_pref(&prov_id);
            db::set_dns_provider(p.as_str());
            if let Some(win) = c.win.upgrade() {
                c.sync_dns_provider_details(&win, p.as_str());
                c.send_dns_plan(&win);
            }
        });
        on!(on_set_dns_encrypted, |c, enc| {
            db::set_dns_encrypted(enc);
            if let Some(win) = c.win.upgrade() {
                c.send_dns_plan(&win);
            }
        });
        on!(on_apply_dns_plan, |c| {
            if let Some(win) = c.win.upgrade() {
                c.send_dns_plan(&win);
            }
        });
        on!(on_set_dns_takeover, |c, on| {
            db::set_dns_takeover(on);
            if let Some(win) = c.win.upgrade() {
                c.send_dns_plan(&win);
            }
        });
        on!(on_restore_system_dns, |c| {
            db::set_dns_takeover(false);
            let _ = c.command_tx.send(ClientCommand::DnsRestoreSystem);
        });
        on!(on_set_dns_block_secure_dns, |c, on| {
            db::set_dns_block_secure_dns(on);
            if let Some(win) = c.win.upgrade() {
                c.send_dns_plan(&win);
            }
        });
        on!(on_set_browser_policy, |c, on| {
            db::set_browser_policy(on);
            let _ = c.command_tx.send(ClientCommand::SetBrowserPolicy(on));
        });
        on!(on_relaunch_elevated, |c| {
            let _ = c.command_tx.send(ClientCommand::RelaunchElevated);
        });
        on!(on_start_hosting, |c| {
            let _ = c.command_tx.send(ClientCommand::StartLocalServer);
        });
        on!(on_stop_hosting, |c| {
            let _ = c.command_tx.send(ClientCommand::StopLocalServer);
        });
        on!(on_open_server_addrs_modal, |c| {
            c.host_net = HostNetInfo::query();
            let mut v4_all = c.host_net.global_ipv4.clone();
            for l in &c.host_net.local_ipv4 {
                if !v4_all.contains(l) { v4_all.push(l.clone()); }
            }
            let mut v6_all = c.host_net.global_ipv6.clone();
            for l in &c.host_net.local_ipv6 {
                if !v6_all.contains(l) { v6_all.push(l.clone()); }
            }
            c.server_ipv4_choices = v4_all
                .into_iter()
                .map(|ip| {
                    let s = c.snapshot.local_server_selected_ipv4.contains(&ip);
                    (ip, s)
                })
                .collect();
            c.server_ipv6_choices = v6_all
                .into_iter()
                .map(|ip| {
                    let s = c.snapshot.local_server_selected_ipv6.contains(&ip);
                    (ip, s)
                })
                .collect();
            if let Some(win) = c.win.upgrade() {
                c.sync_server_addr_models(&win);
                win.set_server_addr_open(true);
            }
        });
        on!(on_prompt_install_ipdb, |c| {
            if let Some(win) = c.win.upgrade() {
                win.set_ipdb_confirm_open(true);
            }
        });
        on!(on_remove_ipdb, |c| {
            let _ = c.command_tx.send(ClientCommand::IpDbRemoved);
        });

        // Modals submit/cancel
        on!(on_password_cancel, |c| {
            c.pending_password = None;
            if let Some(win) = c.win.upgrade() {
                win.set_password_modal_open(false);
            }
        });
        on!(on_password_submit, |c, pw| {
            if let Some(act) = c.pending_password.take() {
                match act {
                    PendingPasswordAction::Server { server_id, endpoint, server_name } => {
                        let _ = c.command_tx.send(ClientCommand::Connect {
                            server_id,
                            endpoint,
                            server_name,
                            password: Some(pw.to_string()),
                            protocol: VpnProtocol::WireGuard,
                        });
                    }
                    PendingPasswordAction::Proxy { id, system_wide } => {
                        let pw_str = pw.to_string();
                        c.proxy_session_passwords.insert(id, pw_str.clone());
                        let _ = c.command_tx.send(ClientCommand::ConnectProxy {
                            id,
                            system_wide,
                            password: Some(pw_str),
                        });
                    }
                }
            }
            if let Some(win) = c.win.upgrade() {
                win.set_password_modal_open(false);
            }
        });
        on!(on_ovpn_auth_cancel, |c| {
            c.pending_ovpn_id = None;
            if let Some(win) = c.win.upgrade() {
                win.set_ovpn_auth_open(false);
            }
        });
        on!(on_ovpn_auth_submit, |c, user, pass| {
            if let Some(id) = c.pending_ovpn_id.take() {
                let _ = c.command_tx.send(ClientCommand::ConnectOvpnFile {
                    id,
                    username: Some(user.to_string()),
                    password: Some(pass.to_string()),
                });
            }
            if let Some(win) = c.win.upgrade() {
                win.set_ovpn_auth_open(false);
            }
        });
        on!(on_server_toggle_ipv4, |c, idx| {
            if let Some(item) = c.server_ipv4_choices.get_mut(idx as usize) {
                item.1 = !item.1;
            }
            if let Some(win) = c.win.upgrade() {
                c.sync_server_addr_models(&win);
            }
        });
        on!(on_server_toggle_ipv6, |c, idx| {
            if let Some(item) = c.server_ipv6_choices.get_mut(idx as usize) {
                item.1 = !item.1;
            }
            if let Some(win) = c.win.upgrade() {
                c.sync_server_addr_models(&win);
            }
        });
        on!(on_server_addr_cancel, |c| {
            if let Some(win) = c.win.upgrade() {
                win.set_server_addr_open(false);
            }
        });
        on!(on_server_addr_save, |c| {
            let v4 = c.server_ipv4_choices.iter().filter(|x| x.1).map(|x| x.0.clone()).collect();
            let v6 = c.server_ipv6_choices.iter().filter(|x| x.1).map(|x| x.0.clone()).collect();
            let _ = c.command_tx.send(ClientCommand::SaveLocalServerSelection { ipv4: v4, ipv6: v6 });
            if let Some(win) = c.win.upgrade() {
                win.set_server_addr_open(false);
            }
        });
        on!(on_ipdb_confirm_cancel, |c| {
            if let Some(win) = c.win.upgrade() {
                win.set_ipdb_confirm_open(false);
            }
        });
        on!(on_ipdb_confirm_install, |c| {
            if let Some(win) = c.win.upgrade() {
                win.set_ipdb_confirm_open(false);
            }
            if let Ok(paths) = vpn_suite_core::app_paths::client_paths() {
                let geo_dir = paths.base_dir.join("geoip");
                if spawn_ipdb_download(c.command_tx.clone(), geo_dir) {
                    c.ipdb_downloading = true;
                }
            }
        });
        on!(on_details_close, |c| {
            if let Some(win) = c.win.upgrade() {
                win.set_details_modal_open(false);
            }
        });
        on!(on_details_open_in_live, |c| {
            let q = c.sticky_pin_filter.clone();
            if let Some(win) = c.win.upgrade() {
                win.set_details_modal_open(false);
            }
            c.open_live_filtered(&q);
        });
    }

    fn sync_server_addr_models(&self, w: &AppWindow) {
        let v4: Vec<IpSelectItem> = self
            .server_ipv4_choices
            .iter()
            .map(|(ip, sel)| IpSelectItem {
                ip: ip.clone().into(),
                selected: *sel,
            })
            .collect();
        let v6: Vec<IpSelectItem> = self
            .server_ipv6_choices
            .iter()
            .map(|(ip, sel)| IpSelectItem {
                ip: ip.clone().into(),
                selected: *sel,
            })
            .collect();
        w.set_server_ipv4_items(ModelRc::new(VecModel::from(v4)));
        w.set_server_ipv6_items(ModelRc::new(VecModel::from(v6)));
    }

    fn send_dns_plan(&self, w: &AppWindow) {
        let provider = w.get_dns_provider_id().to_string();
        let encrypted = w.get_dns_encrypted();
        let custom = w.get_dns_custom_text().to_string();
        let takeover = w.get_dns_takeover();
        let block_secure_dns = w.get_dns_block_secure_dns();
        db::set_dns_custom(&custom);
        let _ = self.command_tx.send(ClientCommand::SetDnsPlan {
            provider,
            encrypted,
            custom,
            takeover,
            block_secure_dns,
        });
    }

    fn trigger_server_connect(&mut self, srv: &vpn_suite_core::model::ServerSummary) {
        if srv.has_password {
            self.pending_password = Some(PendingPasswordAction::Server {
                server_id: srv.server_id.clone(),
                endpoint: srv.endpoint.clone(),
                server_name: srv.name.clone(),
            });
            if let Some(w) = self.win.upgrade() {
                w.set_password_modal_title(format!("Server Password · {}", srv.name).into());
                w.set_password_modal_subtitle(
                    format!("{} ({}) requires authentication.", srv.name, srv.country_name).into(),
                );
                w.set_password_modal_input("".into());
                w.set_password_modal_open(true);
            }
        } else {
            let _ = self.command_tx.send(ClientCommand::Connect {
                server_id: srv.server_id.clone(),
                endpoint: srv.endpoint.clone(),
                server_name: srv.name.clone(),
                password: None,
                protocol: VpnProtocol::WireGuard,
            });
        }
    }

    fn open_live_filtered(&mut self, query: &str) {
        self.live_search = query.to_string();
        self.live_app_filter.clear();
        if let Some(w) = self.win.upgrade() {
            w.set_live_search_text(query.into());
            w.set_active_tab(1);
            self.rebuild_live_connections_ui(&w);
        }
    }

    fn build_socket_detail_for_key(&self, rkey: &str) -> Option<(String, String, String)> {
        let session = &self.snapshot.conn_geo_session;
        let parts: Vec<&str> = rkey.split('|').collect();
        if parts.len() != 3 {
            return None;
        }
        let matching_idxs: Vec<usize> = session
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                c.process.as_str() == parts[0]
                    && c.remote_ip.as_str() == parts[1]
                    && c.proto.as_str() == parts[2]
            })
            .map(|(i, _)| i)
            .collect();
        if matching_idxs.is_empty() {
            return None;
        }
        let egs = EndpointGroup::build(&matching_idxs, session);
        let eg = egs.first()?;
        let rep = eg.rep();
        let detail = eg.hover_detail(rep, self.live_bittorrent);
        let title = format!("{} · {}", rep.app_name, domain_text(rep));
        let sub = format!(
            "{} · {} ({})",
            rep.remote_ip,
            rep.proto,
            name_source_text(rep)
        );
        Some((title, sub, detail))
    }
}

fn proto_label(p: VpnUiProtocol) -> &'static str {
    match p {
        VpnUiProtocol::Tor => "Tor",
        VpnUiProtocol::WireGuard => "WireGuard",
        VpnUiProtocol::OpenVPN => "OpenVPN",
        VpnUiProtocol::Proxy => "Proxy",
        VpnUiProtocol::Outline => "Outline",
        VpnUiProtocol::Pptp => "PPTP",
    }
}

fn tor_country_label(code: &str) -> String {
    if code.is_empty() {
        return String::from("Worldwide");
    }
    for (c, name) in TOR_EXIT_COUNTRIES {
        if c.eq_ignore_ascii_case(code) {
            return (*name).to_string();
        }
    }
    country_name(code).unwrap_or_else(|| code.to_ascii_uppercase())
}

fn copy_to_clipboard(text: &str) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let is_wayland = !std::env::var("WAYLAND_DISPLAY").unwrap_or_default().is_empty();
    let attempts: &[(&str, &[&str])] = if is_wayland {
        &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ]
    } else {
        &[
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
            ("wl-copy", &[]),
        ]
    };
    for (bin, args) in attempts {
        if let Ok(mut child) = Command::new(bin)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
            return;
        }
    }
}
