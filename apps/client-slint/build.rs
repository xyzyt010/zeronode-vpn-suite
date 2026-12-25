use std::{env, f64::consts::PI, fs, io::Write, path::PathBuf};

fn mercator_project(lon: f64, lat: f64) -> (f32, f32) {
    let lon = lon.clamp(-180.0, 180.0);
    let lat = lat.clamp(-84.5, 84.5);
    let mx = (lon + 180.0) / 360.0;
    let rad = lat * PI / 180.0;
    let my = 0.5 - ((rad.tan() + 1.0 / rad.cos()).ln()) / (2.0 * PI);
    (mx as f32, my.clamp(0.0, 1.0) as f32)
}

fn push_f32(out: &mut Vec<u8>, v: f32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_baked_map(out_dir: &PathBuf) {
    let geo_path = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../apps/client/assets/globe/countries_50m.geojson");
    println!("cargo:rerun-if-changed={}", geo_path.display());

    let raw = fs::read_to_string(&geo_path).expect("countries_50m.geojson should exist");
    let root: serde_json::Value =
        serde_json::from_str(&raw).expect("countries_50m.geojson should be valid JSON");
    let features = root["features"]
        .as_array()
        .expect("GeoJSON should have features array");

    let mut records: Vec<Vec<u8>> = Vec::with_capacity(features.len());
    for feat in features {
        let props = &feat["properties"];
        let iso_raw = props["ISO_A2"].as_str().unwrap_or("--");
        let iso_eh = props["ISO_A2_EH"].as_str().unwrap_or("--");
        let iso = if iso_raw == "-99" || iso_raw.len() != 2 {
            if iso_eh.len() == 2 && iso_eh != "-99" {
                iso_eh
            } else {
                "--"
            }
        } else {
            iso_raw
        };
        let iso_bytes = iso.as_bytes();
        let name = props["NAME"].as_str().unwrap_or("");
        let label_x = props["LABEL_X"].as_f64().unwrap_or(0.0);
        let label_y = props["LABEL_Y"].as_f64().unwrap_or(0.0);
        let (label_mx, label_my) = mercator_project(label_x, label_y);
        let min_label = props["MIN_LABEL"].as_f64().unwrap_or(4.0) as f32;
        let label_rank = props["LABELRANK"].as_f64().unwrap_or(4.0) as f32;

        let geom = &feat["geometry"];
        let gtype = geom["type"].as_str().unwrap_or("");
        let mut rings: Vec<Vec<(f32, f32)>> = Vec::new();
        let coords = &geom["coordinates"];

        let mut ingest_polygon = |poly: &serde_json::Value| {
            if let Some(poly_rings) = poly.as_array() {
                if let Some(outer) = poly_rings.first().and_then(|r| r.as_array()) {
                    let mut pts = Vec::with_capacity(outer.len());
                    for pt in outer {
                        if let Some(arr) = pt.as_array() {
                            if arr.len() >= 2 {
                                if let (Some(lon), Some(lat)) = (arr[0].as_f64(), arr[1].as_f64())
                                {
                                    pts.push(mercator_project(lon, lat));
                                }
                            }
                        }
                    }
                    if pts.len() >= 3 {
                        rings.push(pts);
                    }
                }
            }
        };

        if gtype == "Polygon" {
            ingest_polygon(coords);
        } else if gtype == "MultiPolygon" {
            if let Some(polys) = coords.as_array() {
                for poly in polys {
                    ingest_polygon(poly);
                }
            }
        }

        if rings.is_empty() {
            continue;
        }

        let mut min_mx = f32::MAX;
        let mut min_my = f32::MAX;
        let mut max_mx = f32::MIN;
        let mut max_my = f32::MIN;
        for r in &rings {
            for &(mx, my) in r {
                min_mx = min_mx.min(mx);
                min_my = min_my.min(my);
                max_mx = max_mx.max(mx);
                max_my = max_my.max(my);
            }
        }

        let mut rec = Vec::with_capacity(256);
        rec.extend_from_slice(&[
            iso_bytes.first().copied().unwrap_or(b'-'),
            iso_bytes.get(1).copied().unwrap_or(b'-'),
        ]);
        let name_b = name.as_bytes();
        let name_len = name_b.len().min(u16::MAX as usize) as u16;
        push_u16(&mut rec, name_len);
        rec.extend_from_slice(&name_b[..name_len as usize]);
        push_f32(&mut rec, label_x as f32);
        push_f32(&mut rec, label_y as f32);
        push_f32(&mut rec, label_mx);
        push_f32(&mut rec, label_my);
        push_f32(&mut rec, min_label);
        push_f32(&mut rec, label_rank);
        push_f32(&mut rec, min_mx);
        push_f32(&mut rec, min_my);
        push_f32(&mut rec, max_mx);
        push_f32(&mut rec, max_my);
        push_u32(&mut rec, rings.len() as u32);
        for r in &rings {
            push_u32(&mut rec, r.len() as u32);
            for &(mx, my) in r {
                push_f32(&mut rec, mx);
                push_f32(&mut rec, my);
            }
        }
        records.push(rec);
    }

    let mut blob = Vec::with_capacity(1024 * 1024);
    blob.extend_from_slice(b"ZNMAP1\0\0");
    push_u32(&mut blob, records.len() as u32);
    for rec in records {
        blob.extend_from_slice(&rec);
    }

    let bin_path = out_dir.join("countries_50m.bin");
    let mut f = fs::File::create(&bin_path).expect("create countries_50m.bin");
    f.write_all(&blob).expect("write countries_50m.bin");
}

fn copy_dir_files(src: &std::path::Path, dst: &std::path::Path) {
    let Ok(entries) = fs::read_dir(src) else {
        return;
    };
    let _ = fs::create_dir_all(dst);
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name() {
                let _ = fs::copy(&p, dst.join(name));
            }
        }
    }
}

fn rerun_ui_recursive(dir: &std::path::Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            println!("cargo:rerun-if-changed={}", p.display());
            if p.is_dir() {
                rerun_ui_recursive(&p);
            }
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=ui");
    rerun_ui_recursive(std::path::Path::new("ui"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    write_baked_map(&out_dir);

    if let Some(target_profile_dir) = out_dir.ancestors().nth(3) {
        let flags_src = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("../../apps/client/assets/flags");
        if flags_src.is_dir() {
            copy_dir_files(&flags_src, &target_profile_dir.join("assets").join("flags"));
        }
    }

    let cfg = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("ui/app.slint", cfg).expect("Slint compilation failed");
}
