use anyhow::{anyhow, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use image::{ImageFormat, Rgb, RgbImage};
use std::io::Cursor;
use std::path::{Path, PathBuf};

const MAX_RAW_IMAGE_BYTES: usize = 6 * 1024 * 1024;
const MAX_B64_IMAGE_BYTES: usize = 9 * 1024 * 1024;

pub fn should_cache_media_thumb(safety_rating: &str) -> bool {
    matches!(
        safety_rating,
        "legitimate" | "unrated" | "forum" | "unclassified"
    )
}

pub fn media_thumb_path(data_dir: &Path, media_id: i64) -> PathBuf {
    data_dir.join("media-thumbs").join(format!("{media_id}.png"))
}

pub fn save_thumbnail_from_bytes(
    raw: &[u8],
    dest_path: &Path,
    max_dim: u32,
) -> Result<(u32, u32)> {
    if raw.is_empty() || raw.len() > MAX_RAW_IMAGE_BYTES {
        return Err(anyhow!("image payload empty or exceeds size limit"));
    }

    let img = image::load_from_memory(raw)
        .map_err(|e| anyhow!("could not decode image bytes: {e}"))?;
    let (orig_w, orig_h) = (img.width(), img.height());
    if orig_w == 0 || orig_h == 0 || orig_w > 8192 || orig_h > 8192 {
        return Err(anyhow!("invalid image dimensions: {orig_w}x{orig_h}"));
    }
    if orig_w < 16 || orig_h < 16 {
        return Err(anyhow!("tracking pixel or tiny icon skipped: {orig_w}x{orig_h}"));
    }

    let resized = if orig_w > max_dim || orig_h > max_dim {
        img.thumbnail(max_dim, max_dim)
    } else {
        img
    };

    let mut png_bytes = Vec::new();
    {
        let mut cursor = Cursor::new(&mut png_bytes);
        resized.write_to(&mut cursor, ImageFormat::Png)?;
    }

    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = dest_path.with_extension("png.tmp");
    std::fs::write(&tmp_path, &png_bytes)?;
    std::fs::rename(&tmp_path, dest_path)?;

    Ok((orig_w, orig_h))
}

pub fn save_thumbnail_from_base64(
    b64_input: &str,
    dest_path: &Path,
    max_dim: u32,
) -> Result<(u32, u32)> {
    let trimmed = b64_input.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_B64_IMAGE_BYTES {
        return Err(anyhow!("base64 image empty or exceeds limit"));
    }
    let payload = if let Some(idx) = trimmed.find(";base64,") {
        &trimmed[(idx + 8)..]
    } else {
        trimmed
    };
    let cleaned: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(anyhow!("empty base64 payload"));
    }
    let raw = STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .map_err(|e| anyhow!("invalid base64 image: {e}"))?;

    save_thumbnail_from_bytes(&raw, dest_path, max_dim)
}

pub fn generate_demo_thumb_png(
    dest_path: &Path,
    accent: [u8; 3],
    is_video: bool,
) -> Result<(u32, u32)> {
    let w: u32 = 400;
    let h: u32 = 250;
    let mut img = RgbImage::new(w, h);

    let base_r: f32 = if is_video { 22.0 } else { 28.0 };
    let base_g: f32 = if is_video { 26.0 } else { 33.0 };
    let base_b: f32 = if is_video { 31.0 } else { 38.0 };

    for y in 0..h {
        let fy = y as f32 / h as f32;
        for x in 0..w {
            let fx = x as f32 / w as f32;
            let glow = (1.0 - ((fx - 0.5).powi(2) + (fy - 0.5).powi(2)).sqrt() * 1.35).max(0.0);
            let grid = if x % 40 == 0 || y % 40 == 0 { 8.0 } else { 0.0 };

            let mut r = (base_r + glow * (accent[0] as f32) * 0.42 + grid).min(255.0);
            let mut g = (base_g + glow * (accent[1] as f32) * 0.42 + grid).min(255.0);
            let mut b = (base_b + glow * (accent[2] as f32) * 0.42 + grid).min(255.0);

            // Subtle border frame
            if x < 2 || x >= w - 2 || y < 2 || y >= h - 2 {
                r = accent[0] as f32 * 0.7;
                g = accent[1] as f32 * 0.7;
                b = accent[2] as f32 * 0.7;
            }

            // Geometric center mark (circle/bars for image, film strip bars for video)
            let dx = x as i32 - (w as i32 / 2);
            let dy = y as i32 - (h as i32 / 2);
            let dist2 = dx * dx + dy * dy;
            if is_video {
                // Film strip perforations at top/bottom
                if (y >= 12 && y <= 22) || (y >= h - 22 && y <= h - 12) {
                    if (x % 32) >= 8 && (x % 32) <= 22 {
                        r = accent[0] as f32;
                        g = accent[1] as f32;
                        b = accent[2] as f32;
                    }
                }
            } else if dist2 >= 32 * 32 && dist2 <= 36 * 36 {
                r = accent[0] as f32;
                g = accent[1] as f32;
                b = accent[2] as f32;
            } else if !is_video && (dx + 18 >= 0 && dx <= 18) && (dy >= -12 && dy <= 12) && ((dx + dy).abs() <= 2) {
                r = 235.0;
                g = 232.0;
                b = 224.0;
            }

            img.put_pixel(x, y, Rgb([r as u8, g as u8, b as u8]));
        }
    }

    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = dest_path.with_extension("png.tmp");
    let mut png_bytes = Vec::new();
    {
        let mut cursor = Cursor::new(&mut png_bytes);
        image::DynamicImage::ImageRgb8(img).write_to(&mut cursor, ImageFormat::Png)?;
    }
    std::fs::write(&tmp_path, &png_bytes)?;
    std::fs::rename(&tmp_path, dest_path)?;
    Ok((w, h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_should_cache_media_thumb_safety_gate() {
        assert!(should_cache_media_thumb("legitimate"));
        assert!(should_cache_media_thumb("unrated"));
        assert!(should_cache_media_thumb("forum"));
        assert!(!should_cache_media_thumb("illicit-marketplace"));
        assert!(!should_cache_media_thumb("confirmed-leak"));
        assert!(!should_cache_media_thumb("csam-confirmed"));
    }

    #[test]
    fn test_generate_demo_thumb_and_reencode() {
        let tmp_dir = std::env::temp_dir().join(format!("darknyx_thumb_test_{}", std::process::id()));
        let p = tmp_dir.join("sample.png");
        let (w, h) = generate_demo_thumb_png(&p, [181, 88, 30], false).unwrap();
        assert_eq!((w, h), (400, 250));
        assert!(p.exists());
        let bytes = std::fs::read(&p).unwrap();
        let p2 = tmp_dir.join("reencoded.png");
        let (w2, h2) = save_thumbnail_from_bytes(&bytes, &p2, 200).unwrap();
        assert_eq!((w2, h2), (400, 250));
        let img2 = image::open(&p2).unwrap();
        assert!(img2.width() <= 200 && img2.height() <= 200);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
