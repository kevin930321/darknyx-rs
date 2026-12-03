use crate::db::{Db, RansomwareVictim};
use anyhow::{anyhow, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use image::ImageFormat;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{Duration as StdDuration, SystemTime};
use tracing::warn;
use url::Url;

const MAX_SCREENSHOT_B64_BYTES: usize = 14 * 1024 * 1024;
const MAX_SCREENSHOT_RAW_BYTES: usize = 10 * 1024 * 1024;
const MAX_MIRROR_CACHE_AGE_DAYS: u64 = 14;
const DETAIL_BACKFILL_BATCH: usize = 30;

#[derive(Debug, Clone, Serialize)]
pub struct MirrorInfo {
    pub fqdn: String,
    pub available: bool,
    pub has_chat: bool,
    pub has_admin_panel: bool,
    pub has_file_share: bool,
    pub last_scraped_at: String,
    pub has_preview: bool,
}

#[derive(Clone)]
struct CachedMirrors {
    fetched_at: DateTime<Utc>,
    mirrors: Vec<MirrorInfo>,
}

static GROUP_CACHE: Lazy<RwLock<HashMap<String, CachedMirrors>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));

#[derive(Deserialize)]
struct RansomLookGroupEntry {
    locations: Option<Vec<RansomLookLocation>>,
}

#[derive(Deserialize)]
struct RansomLookLocation {
    fqdn: Option<String>,
    available: Option<bool>,
    chat: Option<bool>,
    admin: Option<bool>,
    fs: Option<bool>,
    lastscrape: Option<String>,
    screen: Option<String>,
}

#[derive(Deserialize)]
struct RansomLookRecentEntry {
    group_name: Option<String>,
    post_title: Option<String>,
    discovered: Option<String>,
    description: Option<String>,
    link: Option<String>,
    magnet: Option<String>,
    screen: Option<String>,
}

#[derive(Deserialize)]
struct RansomLookPostDetail {
    description: Option<String>,
    link: Option<String>,
    magnet: Option<String>,
    screen: Option<String>,
}

pub fn mirror_preview_filename(fqdn: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(fqdn.trim().to_lowercase().as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{}.png", &digest[..24])
}

pub fn mirror_preview_path(data_dir: &Path, fqdn: &str) -> PathBuf {
    data_dir
        .join("mirror-previews")
        .join(mirror_preview_filename(fqdn))
}

pub fn victim_screen_path(data_dir: &Path, victim_id: i64) -> PathBuf {
    data_dir
        .join("ransomware-screens")
        .join(format!("{victim_id}.png"))
}

fn is_file_fresh(path: &Path, max_age_days: u64) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(elapsed) = SystemTime::now().duration_since(modified) else {
        return false;
    };
    elapsed < StdDuration::from_secs(max_age_days * 86_400)
}

pub fn decode_and_save_base64_png(b64_input: &str, dest_path: &Path) -> Result<()> {
    let trimmed = b64_input.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("empty base64 screenshot"));
    }
    if trimmed.len() > MAX_SCREENSHOT_B64_BYTES {
        return Err(anyhow!("base64 screenshot exceeds maximum allowed size"));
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
        .map_err(|e| anyhow!("invalid base64 screenshot: {e}"))?;

    if raw.is_empty() || raw.len() > MAX_SCREENSHOT_RAW_BYTES {
        return Err(anyhow!("decoded screenshot size out of bounds"));
    }

    let img = image::load_from_memory(&raw)
        .map_err(|e| anyhow!("could not decode screenshot image: {e}"))?;
    let (w, h) = (img.width(), img.height());
    if w == 0 || h == 0 || w > 8192 || h > 8192 {
        return Err(anyhow!("invalid screenshot dimensions: {w}x{h}"));
    }

    let normalized = if w > 1600 || h > 1600 {
        img.thumbnail(1600, 1600)
    } else {
        img
    };

    let mut png_bytes = Vec::new();
    {
        let mut cursor = Cursor::new(&mut png_bytes);
        normalized.write_to(&mut cursor, ImageFormat::Png)?;
    }

    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = dest_path.with_extension("png.tmp");
    std::fs::write(&tmp_path, &png_bytes)?;
    std::fs::rename(&tmp_path, dest_path)?;
    Ok(())
}

fn demo_mirrors(group_lower: &str, data_dir: &Path) -> Option<Vec<MirrorInfo>> {
    let mut list = match group_lower {
        "lockbit3" => vec![
            MirrorInfo {
                fqdn: "lockbit7z9x4c2v8b6n1m3k5j7h9g2f4d6s8a1q3w5e7r9t2y4u6i8.onion".into(),
                available: true,
                has_chat: true,
                has_admin_panel: false,
                has_file_share: true,
                last_scraped_at: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                has_preview: false,
            },
            MirrorInfo {
                fqdn: "lockbitbackup3399aabbccddeeff11223344556677889900aabb.onion".into(),
                available: false,
                has_chat: false,
                has_admin_panel: false,
                has_file_share: false,
                last_scraped_at: (Utc::now() - Duration::days(2))
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string(),
                has_preview: false,
            },
        ],
        "akira" => vec![MirrorInfo {
            fqdn: "akiraleakv3m2k8p5r9x1c4v7b2n6m8k3j5h7g9f2d4s6a8q1w3.onion".into(),
            available: true,
            has_chat: true,
            has_admin_panel: false,
            has_file_share: true,
            last_scraped_at: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            has_preview: false,
        }],
        "play" => vec![MirrorInfo {
            fqdn: "playnews7x2c4v6b8n1m3k5j7h9g2f4d6s8a1q3w5e7r9t2y4u6i8.onion".into(),
            available: true,
            has_chat: false,
            has_admin_panel: false,
            has_file_share: true,
            last_scraped_at: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            has_preview: false,
        }],
        "ransomhub" => vec![MirrorInfo {
            fqdn: "rhubblog9a1s3d5f7g9h2j4k6l8z1x3c5v7b9n2m4q6w8e1r3t5.onion".into(),
            available: true,
            has_chat: true,
            has_admin_panel: true,
            has_file_share: true,
            last_scraped_at: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            has_preview: false,
        }],
        _ => return None,
    };

    for m in &mut list {
        m.has_preview = mirror_preview_path(data_dir, &m.fqdn).exists();
    }
    Some(list)
}

pub async fn get_ransomware_group_info(group_name: &str, data_dir: &Path) -> Option<Vec<MirrorInfo>> {
    let clean = group_name.trim().to_lowercase();
    if clean.is_empty() {
        return None;
    }

    if let Some(mut cached) = GROUP_CACHE.read().unwrap().get(&clean).cloned() {
        if Utc::now() - cached.fetched_at < Duration::hours(1) {
            for m in &mut cached.mirrors {
                m.has_preview = mirror_preview_path(data_dir, &m.fqdn).exists();
            }
            return Some(cached.mirrors);
        }
    }

    let mut api_url = Url::parse("https://www.ransomlook.io/api/group").ok()?;
    if let Ok(mut segs) = api_url.path_segments_mut() {
        segs.push(&clean);
    }

    let client = reqwest::Client::builder()
        .timeout(StdDuration::from_secs(6))
        .user_agent("DarkNyx-OSINT")
        .build()
        .ok()?;

    if let Ok(resp) = client.get(api_url).send().await {
        if resp.status().is_success() {
            if let Ok(entries) = resp.json::<Vec<RansomLookGroupEntry>>().await {
                let mut mirrors = Vec::new();
                for entry in entries {
                    for loc in entry.locations.unwrap_or_default() {
                        if let Some(fqdn) = loc.fqdn {
                            let preview_file = mirror_preview_path(data_dir, &fqdn);
                            if let Some(ref screen_b64) = loc.screen {
                                if !screen_b64.trim().is_empty()
                                    && !is_file_fresh(&preview_file, MAX_MIRROR_CACHE_AGE_DAYS)
                                {
                                    if let Err(e) = decode_and_save_base64_png(screen_b64, &preview_file) {
                                        warn!("Failed to decode mirror screenshot for {fqdn}: {e}");
                                    }
                                }
                            }
                            let has_preview = preview_file.exists();
                            mirrors.push(MirrorInfo {
                                fqdn,
                                available: loc.available.unwrap_or(false),
                                has_chat: loc.chat.unwrap_or(false),
                                has_admin_panel: loc.admin.unwrap_or(false),
                                has_file_share: loc.fs.unwrap_or(false),
                                last_scraped_at: loc.lastscrape.unwrap_or_default(),
                                has_preview,
                            });
                        }
                    }
                }
                if !mirrors.is_empty() {
                    GROUP_CACHE.write().unwrap().insert(
                        clean,
                        CachedMirrors {
                            fetched_at: Utc::now(),
                            mirrors: mirrors.clone(),
                        },
                    );
                    return Some(mirrors);
                }
            }
        }
    }

    demo_mirrors(&clean, data_dir)
}

async fn fetch_post_detail(
    client: &reqwest::Client,
    group_name: &str,
    victim_name: &str,
) -> Option<RansomLookPostDetail> {
    let mut url = Url::parse("https://www.ransomlook.io/api/post").ok()?;
    if let Ok(mut segs) = url.path_segments_mut() {
        segs.push(group_name).push(victim_name);
    }
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<RansomLookPostDetail>().await.ok()
}

pub async fn sync_ransomlook_recent(db: &Db, data_dir: &Path) -> Result<usize> {
    let client = reqwest::Client::builder()
        .timeout(StdDuration::from_secs(12))
        .user_agent("DarkNyx-OSINT")
        .build()?;

    let resp = client
        .get("https://www.ransomlook.io/api/recent")
        .send()
        .await?;
    if !resp.status().is_success() {
        return Ok(0);
    }

    let items: Vec<RansomLookRecentEntry> = resp.json().await.unwrap_or_default();
    let mut rows = Vec::new();
    let mut inline_screens: HashMap<(String, String), String> = HashMap::new();
    for item in items {
        let Some(group) = item.group_name else {
            continue;
        };
        let Some(victim) = item.post_title else {
            continue;
        };
        let discovered = item.discovered.unwrap_or_else(|| Utc::now().to_rfc3339());
        let desc = item.description.unwrap_or_default();
        let link = item
            .link
            .unwrap_or_else(|| format!("https://www.ransomlook.io/group/{group}"));
        if let Some(screen) = item.screen.filter(|s| !s.trim().is_empty()) {
            inline_screens.insert((group.clone(), victim.clone()), screen);
        }
        rows.push((group, victim, discovered, desc, link, item.magnet));
    }

    let inserted = db.upsert_ransomware_victims(&rows)?;
    for v in &inserted {
        if let Some(screen_b64) = inline_screens.get(&(v.group_name.clone(), v.victim_name.clone())) {
            let dest = victim_screen_path(data_dir, v.id);
            if decode_and_save_base64_png(screen_b64, &dest).is_ok() {
                let _ = db.update_ransomware_victim_detail(v.id, None, None, None, true);
            }
        }
    }

    if !inserted.is_empty() {
        fire_watchlist_webhooks(db, &client, &inserted).await;
    }

    backfill_victim_details(db, &client, data_dir, DETAIL_BACKFILL_BATCH).await;
    Ok(inserted.len())
}

async fn backfill_victim_details(
    db: &Db,
    client: &reqwest::Client,
    data_dir: &Path,
    limit: usize,
) {
    let Ok(pending) = db.get_victims_needing_detail(limit) else {
        return;
    };
    for (victim_id, group_name, victim_name) in pending {
        let detail = fetch_post_detail(client, &group_name, &victim_name).await;
        match detail {
            Some(d) => {
                let mut has_screenshot = victim_screen_path(data_dir, victim_id).exists();
                if let Some(ref screen_b64) = d.screen {
                    if !screen_b64.trim().is_empty() {
                        let dest = victim_screen_path(data_dir, victim_id);
                        match decode_and_save_base64_png(screen_b64, &dest) {
                            Ok(()) => has_screenshot = true,
                            Err(e) => warn!(
                                "Failed to decode victim screenshot for {group_name}/{victim_name}: {e}"
                            ),
                        }
                    }
                }
                if let Err(e) = db.update_ransomware_victim_detail(
                    victim_id,
                    d.description.as_deref(),
                    d.link.as_deref(),
                    d.magnet.as_deref(),
                    has_screenshot,
                ) {
                    warn!("Failed to update victim detail {victim_id}: {e}");
                }
            }
            None => {
                let has_screenshot = victim_screen_path(data_dir, victim_id).exists();
                let _ = db.update_ransomware_victim_detail(
                    victim_id,
                    None,
                    None,
                    None,
                    has_screenshot,
                );
            }
        }
        tokio::time::sleep(StdDuration::from_millis(400)).await;
    }
}

async fn fire_watchlist_webhooks(db: &Db, client: &reqwest::Client, victims: &[RansomwareVictim]) {
    let Ok(watches) = db.list_watchlists() else {
        return;
    };
    for watch in watches {
        let Ok(re) = Regex::new(&format!("(?i){}", watch.keyword)) else {
            continue;
        };
        for v in victims {
            if re.is_match(&v.victim_name) || re.is_match(&v.description) {
                let payload = json!({
                    "event": "ransomware_victim_match",
                    "keyword": watch.keyword,
                    "group_name": v.group_name,
                    "victim_name": v.victim_name,
                    "discovered_at": v.discovered_at,
                    "link": v.link
                });
                if let Err(e) = client.post(&watch.webhook_url).json(&payload).send().await {
                    warn!("Watchlist webhook failed for {}: {e}", watch.id);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_and_save_base64_png_handles_raw_and_data_uri() {
        // 1x1 transparent PNG
        let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        let tmp_dir = std::env::temp_dir().join(format!("darknyx_test_b64_{}", std::process::id()));
        let out_raw = tmp_dir.join("raw.png");
        let out_uri = tmp_dir.join("uri.png");

        decode_and_save_base64_png(png_b64, &out_raw).unwrap();
        assert!(out_raw.exists());
        let bytes = std::fs::read(&out_raw).unwrap();
        assert_eq!(&bytes[..4], b"\x89PNG");

        let data_uri = format!("data:image/png;base64,{png_b64}");
        decode_and_save_base64_png(&data_uri, &out_uri).unwrap();
        assert!(out_uri.exists());

        assert!(decode_and_save_base64_png("not-valid-base64!!!", &tmp_dir.join("bad.png")).is_err());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_mirror_preview_filename_is_deterministic_and_safe() {
        let a = mirror_preview_filename("ExampleOnion123.onion");
        let b = mirror_preview_filename("exampleonion123.onion");
        assert_eq!(a, b);
        assert_eq!(a.len(), 28); // 24 hex chars + ".png"
        assert!(!a.contains('/') && !a.contains(".."));
    }
}
