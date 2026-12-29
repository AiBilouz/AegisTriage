use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let ico_path = out_dir.join("app.ico");
    let manifest_path = out_dir.join("app.manifest");
    let rc_path = out_dir.join("app.rc");
    let res_obj_path = out_dir.join("app_res.o");

    let ico_bytes = generate_ico(&[16, 32, 48]);
    fs::write(&ico_path, ico_bytes).expect("failed to write app.ico");

    let manifest = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="2.0.0.0" processorArchitecture="amd64" name="AegisTriage.App" type="win32"/>
  <description>AegisTriage - Standalone Windows DFIR &amp; Security Triage Suite</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"
        processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
"#;
    fs::write(&manifest_path, manifest).expect("failed to write app.manifest");

    let ico_rc = ico_path.to_string_lossy().replace('\\', "/");
    let manifest_rc = manifest_path.to_string_lossy().replace('\\', "/");
    fs::write(&rc_path, format!("1 ICON \"{}\"\n1 24 \"{}\"\n", ico_rc, manifest_rc))
        .expect("failed to write app.rc");

    if let Ok(s) = Command::new("windres")
        .arg(&rc_path)
        .arg("-O")
        .arg("coff")
        .arg("-o")
        .arg(&res_obj_path)
        .status()
    {
        if s.success() {
            println!("cargo:rustc-link-arg={}", res_obj_path.display());
        }
    }
}

fn generate_ico(sizes: &[u32]) -> Vec<u8> {
    let mut images: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &size in sizes {
        images.push((size, render_icon_dib(size)));
    }
    let count = images.len() as u16;
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6u32 + 16u32 * (images.len() as u32);
    for (size, dib) in &images {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += dib.len() as u32;
    }
    for (_, dib) in images {
        out.extend_from_slice(&dib);
    }
    out
}

fn render_icon_dib(size: u32) -> Vec<u8> {
    let w = size as i32;
    let h = size as i32;
    let mut dib = Vec::new();
    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&w.to_le_bytes());
    dib.extend_from_slice(&(h * 2).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&32u16.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&((w * h * 4) as u32).to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());

    let mut pixels = vec![[0u8; 4]; (size * size) as usize];
    for py in 0..size {
        for px in 0..size {
            let mut acc = [0.0f32; 4];
            for sy in 0..4 {
                for sx in 0..4 {
                    let u = (px as f32 + (sx as f32 + 0.5) * 0.25) / size as f32;
                    let v = (py as f32 + (sy as f32 + 0.5) * 0.25) / size as f32;
                    let c = sample_shield_icon(u, v);
                    acc[0] += c[0] * c[3];
                    acc[1] += c[1] * c[3];
                    acc[2] += c[2] * c[3];
                    acc[3] += c[3];
                }
            }
            let a = (acc[3] / 16.0).clamp(0.0, 1.0);
            let (r, g, b) = if a > 1e-4 {
                (
                    (acc[0] / acc[3]).clamp(0.0, 1.0),
                    (acc[1] / acc[3]).clamp(0.0, 1.0),
                    (acc[2] / acc[3]).clamp(0.0, 1.0),
                )
            } else {
                (0.0, 0.0, 0.0)
            };
            pixels[(py * size + px) as usize] = [
                (b * 255.0).round() as u8,
                (g * 255.0).round() as u8,
                (r * 255.0).round() as u8,
                (a * 255.0).round() as u8,
            ];
        }
    }

    for py in (0..size).rev() {
        for px in 0..size {
            dib.extend_from_slice(&pixels[(py * size + px) as usize]);
        }
    }
    let mask_row_bytes = ((size + 31) / 32) * 4;
    for py in (0..size).rev() {
        let mut row = vec![0u8; mask_row_bytes as usize];
        for px in 0..size {
            if pixels[(py * size + px) as usize][3] < 16 {
                row[(px / 8) as usize] |= 1 << (7 - (px % 8));
            }
        }
        dib.extend_from_slice(&row);
    }
    dib
}

fn sdf_round_rect(x: f32, y: f32, cx: f32, cy: f32, hw: f32, hh: f32, r: f32) -> f32 {
    let dx = (x - cx).abs() - hw + r;
    let dy = (y - cy).abs() - hh + r;
    (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() + dx.max(dy).min(0.0) - r
}

fn dist_seg(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let abx = bx - ax;
    let aby = by - ay;
    let l2 = abx * abx + aby * aby;
    let t = if l2 > 1e-6 {
        (((px - ax) * abx + (py - ay) * aby) / l2).clamp(0.0, 1.0)
    } else {
        0.0
    };
    ((px - (ax + abx * t)).powi(2) + (py - (ay + aby * t)).powi(2)).sqrt()
}

/// Renders a glowing indigo/cyan tactical shield badge icon.
fn sample_shield_icon(u: f32, v: f32) -> [f32; 4] {
    let d_bg = sdf_round_rect(u, v, 0.5, 0.5, 0.45, 0.45, 0.20);
    if d_bg > 0.0 {
        return [0.0, 0.0, 0.0, 0.0];
    }

    let mut r = 0.055 + v * 0.03;
    let mut g = 0.075 + v * 0.03;
    let mut b = 0.145 + v * 0.05;
    if d_bg > -0.026 {
        r += 0.16;
        g += 0.22;
        b += 0.42;
    }

    // Shield silhouette: symmetric tapered crest
    let ax = (u - 0.5).abs();
    let in_shield = if v < 0.17 || v > 0.85 {
        false
    } else if v <= 0.52 {
        let top_dip = 0.17 + ax * 0.12;
        v >= top_dip && ax <= 0.30
    } else {
        let t = (v - 0.52) / (0.85 - 0.52);
        let half_w = 0.30 * (1.0 - t * t);
        ax <= half_w
    };

    if in_shield {
        let grad = ((v - 0.17) / 0.68).clamp(0.0, 1.0);
        // Indigo -> electric cyan split shield
        if u < 0.5 {
            r = 0.26 * (1.0 - grad) + 0.14 * grad;
            g = 0.44 * (1.0 - grad) + 0.30 * grad;
            b = 0.94 * (1.0 - grad) + 0.72 * grad;
        } else {
            r = 0.20 * (1.0 - grad) + 0.10 * grad;
            g = 0.72 * (1.0 - grad) + 0.50 * grad;
            b = 0.96 * (1.0 - grad) + 0.84 * grad;
        }
    }

    // Crisp checkmark / scan chevron inside shield
    let d1 = dist_seg(u, v, 0.36, 0.52, 0.46, 0.63);
    let d2 = dist_seg(u, v, 0.46, 0.63, 0.66, 0.40);
    let d_chk = d1.min(d2);
    if d_chk < 0.042 {
        r = 0.96;
        g = 0.99;
        b = 1.0;
    }

    [r.clamp(0.0, 1.0), g.clamp(0.0, 1.0), b.clamp(0.0, 1.0), 1.0]
}
