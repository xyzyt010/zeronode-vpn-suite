//! UI themes for ZeroNode. Every theme sets the Slint `Theme` global (chrome
//! colours) and returns the matching vector-map palette.
use crate::{map2d::MapPalette, AppWindow, Theme};
use slint::{Color, ComponentHandle};

fn c(hex: u32) -> Color {
    Color::from_rgb_u8((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

#[derive(Clone, Copy)]
struct Chrome {
    bg_root: u32,
    bg_surface: u32,
    bg_header: u32,
    bg_card: u32,
    bg_card_hover: u32,
    bg_active: u32,
    bg_input: u32,
    bg_popup: u32,
    border_subtle: u32,
    border_strong: u32,
    text_primary: u32,
    text_secondary: u32,
    text_muted: u32,
    vpn_green: u32,
    vpn_green_dim: u32,
    tor_purple: u32,
    tor_purple_bright: u32,
    tor_purple_dim: u32,
    warn_amber: u32,
    warn_amber_dim: u32,
    live_red: u32,
    live_red_dim: u32,
    info_cyan: u32,
    lan_teal: u32,
    udp_blue: u32,
    anycast_violet: u32,
    map_label: u32,
    accent: u32,
    on_accent: u32,
}

const EMBER: Chrome = Chrome {
    bg_root: 0x1c1c1c,
    bg_surface: 0x222222,
    bg_header: 0x202020,
    bg_card: 0x262626,
    bg_card_hover: 0x2f2f2f,
    bg_active: 0x363636,
    bg_input: 0x151515,
    bg_popup: 0x242424,
    border_subtle: 0x303030,
    border_strong: 0x464646,
    text_primary: 0xffffff,
    text_secondary: 0xb4b4b4,
    text_muted: 0x787878,
    vpn_green: 0x00ff7f,
    vpn_green_dim: 0x1c3326,
    tor_purple: 0xa855f7,
    tor_purple_bright: 0xc084fc,
    tor_purple_dim: 0x2e1f3d,
    warn_amber: 0xffb43c,
    warn_amber_dim: 0x362814,
    live_red: 0xff5252,
    live_red_dim: 0x3a1b1b,
    info_cyan: 0x60a5fa,
    lan_teal: 0x3cbea8,
    udp_blue: 0x78b4ff,
    anycast_violet: 0xb284ff,
    map_label: 0xb4b4b4,
    accent: 0xe5e5e5,
    on_accent: 0x141414,
};

const MIDNIGHT: Chrome = Chrome {
    bg_root: 0x0b1220,
    bg_surface: 0x101a2e,
    bg_header: 0x0d1628,
    bg_card: 0x131f36,
    bg_card_hover: 0x1b2a47,
    bg_active: 0x223354,
    bg_input: 0x080e19,
    bg_popup: 0x111c32,
    border_subtle: 0x1e2c47,
    border_strong: 0x32486b,
    text_primary: 0xf2f6ff,
    text_secondary: 0xb9c7e0,
    text_muted: 0x7c8db0,
    vpn_green: 0x34d399,
    vpn_green_dim: 0x123a2e,
    tor_purple: 0xa78bfa,
    tor_purple_bright: 0xc4b5fd,
    tor_purple_dim: 0x2b2350,
    warn_amber: 0xfbbf24,
    warn_amber_dim: 0x3a2c10,
    live_red: 0xf87171,
    live_red_dim: 0x3b1a1e,
    info_cyan: 0x60a5fa,
    lan_teal: 0x2dd4bf,
    udp_blue: 0x7dd3fc,
    anycast_violet: 0xc084fc,
    map_label: 0xaebbd4,
    accent: 0x60a5fa,
    on_accent: 0x0b1220,
};

const OLED: Chrome = Chrome {
    bg_root: 0x000000,
    bg_surface: 0x060606,
    bg_header: 0x050505,
    bg_card: 0x0b0b0b,
    bg_card_hover: 0x151515,
    bg_active: 0x1d1d1d,
    bg_input: 0x030303,
    bg_popup: 0x0c0c0c,
    border_subtle: 0x1e1e1e,
    border_strong: 0x3a3a3a,
    text_primary: 0xffffff,
    text_secondary: 0xc0c0c0,
    text_muted: 0x7a7a7a,
    vpn_green: 0x00e676,
    vpn_green_dim: 0x0d2a1d,
    tor_purple: 0xb388ff,
    tor_purple_bright: 0xcfb5ff,
    tor_purple_dim: 0x241a3a,
    warn_amber: 0xffc107,
    warn_amber_dim: 0x2e2308,
    live_red: 0xff5252,
    live_red_dim: 0x2a1010,
    info_cyan: 0x64b5f6,
    lan_teal: 0x26a69a,
    udp_blue: 0x82b1ff,
    anycast_violet: 0xb388ff,
    map_label: 0xb0b0b0,
    accent: 0xe5e7eb,
    on_accent: 0x000000,
};

const NORD: Chrome = Chrome {
    bg_root: 0x2e3440,
    bg_surface: 0x333b4a,
    bg_header: 0x2b313d,
    bg_card: 0x3b4252,
    bg_card_hover: 0x434c5e,
    bg_active: 0x4c566a,
    bg_input: 0x242933,
    bg_popup: 0x363e4d,
    border_subtle: 0x434c5e,
    border_strong: 0x5b677d,
    text_primary: 0xeceff4,
    text_secondary: 0xd8dee9,
    text_muted: 0x8f9bb0,
    vpn_green: 0xa3be8c,
    vpn_green_dim: 0x2f3d33,
    tor_purple: 0xb48ead,
    tor_purple_bright: 0xcba8c6,
    tor_purple_dim: 0x3d3040,
    warn_amber: 0xebcb8b,
    warn_amber_dim: 0x43392a,
    live_red: 0xbf616a,
    live_red_dim: 0x3f282c,
    info_cyan: 0x88c0d0,
    lan_teal: 0x8fbcbb,
    udp_blue: 0x81a1c1,
    anycast_violet: 0xb48ead,
    map_label: 0xc3cddd,
    accent: 0x88c0d0,
    on_accent: 0x242933,
};

const VIOLET: Chrome = Chrome {
    bg_root: 0x15101f,
    bg_surface: 0x1b1429,
    bg_header: 0x181122,
    bg_card: 0x221a33,
    bg_card_hover: 0x2c2142,
    bg_active: 0x372a52,
    bg_input: 0x0f0a17,
    bg_popup: 0x211932,
    border_subtle: 0x32274a,
    border_strong: 0x4c3d6e,
    text_primary: 0xf5f0ff,
    text_secondary: 0xc9bfe0,
    text_muted: 0x8e82a8,
    vpn_green: 0x4ade80,
    vpn_green_dim: 0x1c3a2c,
    tor_purple: 0xc084fc,
    tor_purple_bright: 0xd8b4fe,
    tor_purple_dim: 0x3a2458,
    warn_amber: 0xfbbf24,
    warn_amber_dim: 0x3b2c12,
    live_red: 0xfb7185,
    live_red_dim: 0x3d1a26,
    info_cyan: 0x818cf8,
    lan_teal: 0x2dd4bf,
    udp_blue: 0xa5b4fc,
    anycast_violet: 0xd8b4fe,
    map_label: 0xb9aad6,
    accent: 0xc084fc,
    on_accent: 0x15101f,
};

const DAYLIGHT: Chrome = Chrome {
    bg_root: 0xf3f5f8,
    bg_surface: 0xffffff,
    bg_header: 0xffffff,
    bg_card: 0xffffff,
    bg_card_hover: 0xeef2f7,
    bg_active: 0xe3e9f1,
    bg_input: 0xeef1f5,
    bg_popup: 0xffffff,
    border_subtle: 0xd8dee7,
    border_strong: 0xb3bdcb,
    text_primary: 0x10151d,
    text_secondary: 0x3f4a5a,
    text_muted: 0x74808f,
    vpn_green: 0x0b8a55,
    vpn_green_dim: 0xd6efe3,
    tor_purple: 0x7c3aed,
    tor_purple_bright: 0x8b5cf6,
    tor_purple_dim: 0xe9dcfd,
    warn_amber: 0xb45309,
    warn_amber_dim: 0xfbe8c8,
    live_red: 0xdc2626,
    live_red_dim: 0xf9d8d8,
    info_cyan: 0x2563eb,
    lan_teal: 0x0f766e,
    udp_blue: 0x2563eb,
    anycast_violet: 0x7c3aed,
    map_label: 0x3f4a5a,
    accent: 0x2563eb,
    on_accent: 0xffffff,
};


fn parse_hex(s: &str) -> (u8, u8, u8) {
    let h = s.trim().trim_start_matches('#');
    if h.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&h[0..2], 16),
            u8::from_str_radix(&h[2..4], 16),
            u8::from_str_radix(&h[4..6], 16),
        ) {
            return (r, g, b);
        }
    }
    (28, 28, 28)
}

fn pack((r, g, b): (u8, u8, u8)) -> u32 {
    ((r as u32) << 16) | ((g as u32) << 8) | b as u32
}

/// Mix color `a` toward `b` by `t` (0..=1).
fn mix(a: u32, b: u32, t: f32) -> u32 {
    let t = t.clamp(0.0, 1.0);
    let ar = ((a >> 16) & 255) as f32;
    let ag = ((a >> 8) & 255) as f32;
    let ab = (a & 255) as f32;
    let br = ((b >> 16) & 255) as f32;
    let bg = ((b >> 8) & 255) as f32;
    let bb = (b & 255) as f32;
    let r = (ar + (br - ar) * t).round() as u8;
    let g = (ag + (bg - ag) * t).round() as u8;
    let bl = (ab + (bb - ab) * t).round() as u8;
    ((r as u32) << 16) | ((g as u32) << 8) | bl as u32
}

fn is_light(rgb: u32) -> bool {
    let r = ((rgb >> 16) & 255) as f32 / 255.0;
    let g = ((rgb >> 8) & 255) as f32 / 255.0;
    let b = (rgb & 255) as f32 / 255.0;
    (0.2126 * r + 0.7152 * g + 0.0722 * b) > 0.55
}

fn custom_theme(slots: &[String; 4]) -> (Chrome, MapPalette) {
    let bg = pack(parse_hex(&slots[0]));
    let surface = pack(parse_hex(&slots[1]));
    let text = pack(parse_hex(&slots[2]));
    let accent = pack(parse_hex(&slots[3]));
    let light = is_light(bg);
    let base = if light { DAYLIGHT } else { EMBER };
    let ch = Chrome {
        bg_root: bg,
        bg_surface: mix(bg, surface, 0.5),
        bg_header: mix(bg, surface, 0.4),
        bg_card: surface,
        bg_card_hover: mix(surface, text, 0.07),
        bg_active: mix(surface, text, 0.14),
        bg_input: if light { mix(bg, text, 0.06) } else { mix(bg, 0x000000, 0.25) },
        bg_popup: mix(surface, text, 0.03),
        border_subtle: mix(surface, text, 0.16),
        border_strong: mix(surface, text, 0.34),
        text_primary: text,
        text_secondary: mix(text, bg, 0.24),
        text_muted: mix(text, bg, 0.54),
        vpn_green: base.vpn_green,
        vpn_green_dim: mix(surface, base.vpn_green, 0.22),
        tor_purple: base.tor_purple,
        tor_purple_bright: base.tor_purple_bright,
        tor_purple_dim: mix(surface, base.tor_purple, 0.25),
        warn_amber: base.warn_amber,
        warn_amber_dim: mix(surface, base.warn_amber, 0.22),
        live_red: base.live_red,
        live_red_dim: mix(surface, base.live_red, 0.22),
        info_cyan: accent,
        lan_teal: base.lan_teal,
        udp_blue: accent,
        anycast_violet: base.anycast_violet,
        map_label: mix(text, bg, 0.24),
        accent,
        on_accent: if is_light(accent) { 0x10151d } else { 0xffffff },
    };
    let mut pal = MapPalette::default();
    pal.id = String::from("custom");
    pal.ocean_top = ((mix(bg, accent, 0.05) >> 16) as u8, (mix(bg, accent, 0.05) >> 8) as u8, (mix(bg, accent, 0.05) & 255) as u8);
    let om = mix(bg, accent, 0.09);
    pal.ocean_mid = ((om >> 16) as u8, (om >> 8) as u8, (om & 255) as u8);
    let ob = mix(bg, 0x000000, 0.14);
    pal.ocean_bot = ((ob >> 16) as u8, (ob >> 8) as u8, (ob & 255) as u8);
    let t3 = |v: u32| ((v >> 16) as u8, (v >> 8) as u8, (v & 255) as u8);
    pal.grid = t3(mix(bg, text, 0.10));
    pal.land = t3(mix(surface, text, 0.06));
    pal.home_land = t3(mix(surface, accent, 0.18));
    pal.exit_vpn = t3(mix(surface, base.vpn_green, 0.22));
    pal.exit_tor = t3(mix(surface, base.tor_purple, 0.25));
    pal.hover_land = t3(mix(surface, text, 0.16));
    pal.border = t3(mix(surface, text, 0.22));
    pal.hover_border = t3(text);
    pal.home_dot = t3(if light { text } else { 0xffffff });
    (ch, pal)
}

fn apply_chrome(w: &AppWindow, ch: &Chrome) {
    let t = w.global::<Theme>();
    t.set_bg_root(c(ch.bg_root));
    t.set_bg_surface(c(ch.bg_surface));
    t.set_bg_header(c(ch.bg_header));
    t.set_bg_card(c(ch.bg_card));
    t.set_bg_card_hover(c(ch.bg_card_hover));
    t.set_bg_active(c(ch.bg_active));
    t.set_bg_input(c(ch.bg_input));
    t.set_bg_popup(c(ch.bg_popup));
    t.set_border_subtle(c(ch.border_subtle));
    t.set_border_strong(c(ch.border_strong));
    t.set_text_primary(c(ch.text_primary));
    t.set_text_secondary(c(ch.text_secondary));
    t.set_text_muted(c(ch.text_muted));
    t.set_vpn_green(c(ch.vpn_green));
    t.set_vpn_green_dim(c(ch.vpn_green_dim));
    t.set_tor_purple(c(ch.tor_purple));
    t.set_tor_purple_bright(c(ch.tor_purple_bright));
    t.set_tor_purple_dim(c(ch.tor_purple_dim));
    t.set_warn_amber(c(ch.warn_amber));
    t.set_warn_amber_dim(c(ch.warn_amber_dim));
    t.set_live_red(c(ch.live_red));
    t.set_live_red_dim(c(ch.live_red_dim));
    t.set_info_cyan(c(ch.info_cyan));
    t.set_lan_teal(c(ch.lan_teal));
    t.set_udp_blue(c(ch.udp_blue));
    t.set_anycast_violet(c(ch.anycast_violet));
    t.set_map_label(c(ch.map_label));
    t.set_accent(c(ch.accent));
    t.set_on_accent(c(ch.on_accent));
}

pub fn apply_theme(w: &AppWindow, name: &str) -> MapPalette {
    let mut pal = MapPalette::default();
    match name {
        "custom" => {
            let slots = vpn_client_backend::db::get_custom_theme();
            let (ch, cp) = custom_theme(&slots);
            apply_chrome(w, &ch);
            return cp;
        }
        "midnight" => {
            apply_chrome(w, &MIDNIGHT);
            pal.id = "midnight".into();
            pal.ocean_top = (10, 18, 32);
            pal.ocean_mid = (15, 25, 44);
            pal.ocean_bot = (8, 15, 28);
            pal.grid = (26, 40, 62);
            pal.land = (30, 44, 66);
            pal.home_land = (42, 60, 88);
            pal.exit_vpn = (20, 60, 48);
            pal.exit_tor = (48, 34, 80);
            pal.hover_land = (48, 66, 96);
            pal.border = (52, 72, 100);
            pal.hover_border = (170, 190, 220);
        }
        "oled" => {
            apply_chrome(w, &OLED);
            pal.id = "oled".into();
            pal.ocean_top = (0, 0, 0);
            pal.ocean_mid = (4, 4, 4);
            pal.ocean_bot = (0, 0, 0);
            pal.grid = (18, 18, 18);
            pal.land = (18, 18, 18);
            pal.home_land = (28, 28, 28);
            pal.exit_vpn = (10, 40, 28);
            pal.exit_tor = (36, 22, 58);
            pal.hover_land = (34, 34, 34);
            pal.border = (40, 40, 40);
            pal.hover_border = (150, 150, 150);
        }
        "nord" => {
            apply_chrome(w, &NORD);
            pal.id = "nord".into();
            pal.ocean_top = (46, 52, 64);
            pal.ocean_mid = (59, 66, 82);
            pal.ocean_bot = (43, 49, 61);
            pal.grid = (72, 82, 100);
            pal.land = (76, 86, 106);
            pal.home_land = (94, 108, 130);
            pal.exit_vpn = (70, 102, 84);
            pal.exit_tor = (92, 70, 100);
            pal.hover_land = (104, 118, 140);
            pal.border = (112, 126, 150);
            pal.hover_border = (216, 222, 233);
        }
        "violet" => {
            apply_chrome(w, &VIOLET);
            pal.id = "violet".into();
            pal.ocean_top = (21, 16, 31);
            pal.ocean_mid = (27, 20, 41);
            pal.ocean_bot = (15, 10, 23);
            pal.grid = (48, 38, 70);
            pal.land = (54, 42, 78);
            pal.home_land = (74, 58, 104);
            pal.exit_vpn = (30, 72, 54);
            pal.exit_tor = (76, 48, 118);
            pal.hover_land = (84, 66, 118);
            pal.border = (92, 74, 130);
            pal.hover_border = (210, 190, 240);
        }
        "daylight" => {
            apply_chrome(w, &DAYLIGHT);
            pal.id = "daylight".into();
            pal.ocean_top = (214, 226, 240);
            pal.ocean_mid = (226, 235, 245);
            pal.ocean_bot = (208, 221, 236);
            pal.grid = (190, 204, 220);
            pal.land = (252, 253, 255);
            pal.home_land = (228, 237, 248);
            pal.exit_vpn = (198, 232, 214);
            pal.exit_tor = (228, 212, 250);
            pal.hover_land = (232, 240, 250);
            pal.border = (160, 174, 192);
            pal.hover_border = (70, 84, 104);
            pal.home_dot = (22, 42, 74);
        }
        _ => {
            apply_chrome(w, &EMBER);
        }
    }
    pal
}
