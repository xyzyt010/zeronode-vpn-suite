use image::imageops::FilterType;
use resvg::usvg::TreeParsing;
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
};
use vpn_client_backend::backend::resolve_flag_path;

const MAX_CACHE_ENTRIES: usize = 96;

#[derive(Default)]
pub struct IconCache {
    entries: HashMap<String, Option<Image>>,
    order: VecDeque<String>,
}

impl IconCache {
    pub fn get_flag(&mut self, country_code: &str) -> Image {
        if country_code.is_empty() || country_code == "__" {
            return Image::default();
        }
        let key = format!("flag:{}:48x36", country_code.to_ascii_lowercase());
        if let Some(hit) = self.entries.get(&key) {
            return hit.clone().unwrap_or_default();
        }
        let img = resolve_flag_path(country_code).and_then(|p| decode_scaled(&p, 48, 36));
        self.insert(key, img.clone());
        img.unwrap_or_default()
    }

    pub fn get_app_icon(&mut self, icon_path: &str, exe_name: &str) -> Image {
        let resolved_path: Option<PathBuf> = if !icon_path.is_empty() {
            Some(PathBuf::from(icon_path))
        } else {
            vpn_client_backend::app_icons::app_info(exe_name, "").icon_path
        };
        let Some(path) = resolved_path else {
            return Image::default();
        };
        let key = format!("app:{}:48x48", path.to_string_lossy());
        if let Some(hit) = self.entries.get(&key) {
            return hit.clone().unwrap_or_default();
        }
        let img = decode_scaled(&path, 48, 48);
        self.insert(key, img.clone());
        img.unwrap_or_default()
    }

    pub fn trim_for_eco(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    fn insert(&mut self, key: String, val: Option<Image>) {
        if !self.entries.contains_key(&key) {
            if self.order.len() >= MAX_CACHE_ENTRIES {
                if let Some(old) = self.order.pop_front() {
                    self.entries.remove(&old);
                }
            }
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, val);
    }
}

fn decode_scaled(path: &Path, target_w: u32, target_h: u32) -> Option<Image> {
    if !path.is_file() {
        return None;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext == "svg" || ext == "svgz" {
        return decode_svg(path, target_w, target_h);
    }
    let bytes = std::fs::read(path).ok()?;
    let dyn_img = image::load_from_memory(&bytes).ok()?;
    let rgba = dyn_img.to_rgba8();
    let resized = if rgba.width() == target_w && rgba.height() == target_h {
        rgba
    } else {
        image::imageops::resize(&rgba, target_w, target_h, FilterType::Lanczos3)
    };
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(resized.width(), resized.height());
    buf.make_mut_bytes().copy_from_slice(resized.as_raw());
    Some(Image::from_rgba8(buf))
}

fn decode_svg(path: &Path, target_w: u32, target_h: u32) -> Option<Image> {
    let data = std::fs::read(path).ok()?;
    let opt = resvg::usvg::Options::default();
    let tree = resvg::usvg::Tree::from_data(&data, &opt).ok()?;
    let mut pixmap = tiny_skia::Pixmap::new(target_w, target_h)?;
    let sz = tree.size;
    let sx = target_w as f32 / sz.width().max(1.0);
    let sy = target_h as f32 / sz.height().max(1.0);
    let scale = sx.min(sy);
    let dx = (target_w as f32 - sz.width() * scale) * 0.5;
    let dy = (target_h as f32 - sz.height() * scale) * 0.5;
    let xform = tiny_skia::Transform::from_scale(scale, scale).post_translate(dx, dy);
    let rtree = resvg::Tree::from_usvg(&tree);
    rtree.render(xform, &mut pixmap.as_mut());
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(target_w, target_h);
    // tiny-skia outputs premultiplied RGBA; convert cleanly to straight RGBA for GPU sampling
    let src = pixmap.data();
    let dst = buf.make_mut_bytes();
    for (s, d) in src.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
        let a = s[3];
        if a == 0 {
            d.copy_from_slice(&[0, 0, 0, 0]);
        } else if a == 255 {
            d.copy_from_slice(s);
        } else {
            let af = a as u16;
            d[0] = ((s[0] as u16 * 255) / af).min(255) as u8;
            d[1] = ((s[1] as u16 * 255) / af).min(255) as u8;
            d[2] = ((s[2] as u16 * 255) / af).min(255) as u8;
            d[3] = a;
        }
    }
    Some(Image::from_rgba8(buf))
}
