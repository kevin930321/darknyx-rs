use anyhow::{anyhow, Result};

pub fn decode_qr_from_image(raw: &[u8]) -> Result<Vec<String>> {
    if raw.is_empty() {
        return Err(anyhow!("empty image"));
    }
    let img = image::load_from_memory(raw)
        .map_err(|_| anyhow!("could not decode image"))?
        .to_luma8();

    let (w, h) = img.dimensions();
    if w == 0 || h == 0 {
        return Ok(Vec::new());
    }

    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
        img.get_pixel(x as u32, y as u32).0[0]
    });

    let grids = prepared.detect_grids();
    let mut out = Vec::new();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            if !content.is_empty() && !out.contains(&content) {
                out.push(content);
            }
        }
    }
    Ok(out)
}
