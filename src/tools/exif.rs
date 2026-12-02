use anyhow::{anyhow, Result};
use image::ImageFormat;
use img_parts::{DynImage, ImageEXIF, ImageICC};
use std::io::Cursor;

pub struct ScrubbedImage {
    pub bytes: Vec<u8>,
    pub mime_type: &'static str,
    pub had_metadata: bool,
}

fn detect_metadata(raw: &[u8]) -> bool {
    if let Ok(Some(dyn_img)) = DynImage::from_bytes(raw.to_vec().into()) {
        if dyn_img.exif().is_some() || dyn_img.icc_profile().is_some() {
            return true;
        }
        match dyn_img {
            DynImage::Jpeg(jpeg) => {
                // APP1..APP15 (0xE1..=0xEF) excluding JFIF APP0 (0xE0) and COM (0xFE)
                return jpeg
                    .segments()
                    .iter()
                    .any(|s| matches!(s.marker(), 0xE1..=0xEF | 0xFE));
            }
            DynImage::Png(png) => {
                return png.chunks().iter().any(|c| {
                    matches!(
                        &c.kind(),
                        b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"iCCP"
                    )
                });
            }
            DynImage::WebP(webp) => {
                return webp
                    .chunks()
                    .iter()
                    .any(|c| matches!(&c.id(), b"EXIF" | b"XMP " | b"ICCP"));
            }
        }
    }
    false
}

pub fn scrub_image_metadata(raw: &[u8]) -> Result<ScrubbedImage> {
    if raw.is_empty() {
        return Err(anyhow!("empty file"));
    }
    let format = image::guess_format(raw).map_err(|_| anyhow!("unsupported image format"))?;
    let mime_type = match format {
        ImageFormat::Png => "image/png",
        ImageFormat::WebP => "image/webp",
        ImageFormat::Gif => "image/gif",
        ImageFormat::Jpeg => "image/jpeg",
        _ => return Err(anyhow!("unsupported image format")),
    };

    let had_metadata = detect_metadata(raw);
    let img = image::load_from_memory(raw).map_err(|_| anyhow!("could not decode image"))?;

    let mut out = Vec::new();
    let mut cursor = Cursor::new(&mut out);
    match format {
        ImageFormat::Png => img.write_to(&mut cursor, ImageFormat::Png)?,
        ImageFormat::WebP => img.write_to(&mut cursor, ImageFormat::WebP)?,
        ImageFormat::Gif => img.write_to(&mut cursor, ImageFormat::Gif)?,
        _ => img.write_to(&mut cursor, ImageFormat::Jpeg)?,
    }

    Ok(ScrubbedImage {
        bytes: out,
        mime_type,
        had_metadata,
    })
}
