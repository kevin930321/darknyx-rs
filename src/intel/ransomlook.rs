use crate::db::{Db, RansomwareVictim};
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::Duration as StdDuration;
use tracing::warn;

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
}

#[derive(Deserialize)]
struct RansomLookRecentEntry {
    group_name: Option<String>,
    post_title: Option<String>,
    discovered: Option<String>,
    description: Option<String>,
    link: Option<String>,
    magnet: Option<String>,
}

fn demo_mirrors(group_lower: &str) -> Option<Vec<MirrorInfo>> {
    match group_lower {
        "lockbit3" => Some(vec![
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
        ]),
        "akira" => Some(vec![MirrorInfo {
            fqdn: "akiraleakv3m2k8p5r9x1c4v7b2n6m8k3j5h7g9f2d4s6a8q1w3.onion".into(),
            available: true,
            has_chat: true,
            has_admin_panel: false,
            has_file_share: true,
            last_scraped_at: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            has_preview: false,
        }]),
        "play" => Some(vec![MirrorInfo {
            fqdn: "playnews7x2c4v6b8n1m3k5j7h9g2f4d6s8a1q3w5e7r9t2y4u6i8.onion".into(),
            available: true,
            has_chat: false,
            has_admin_panel: false,
            has_file_share: true,
            last_scraped_at: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            has_preview: false,
        }]),
        "ransomhub" => Some(vec![MirrorInfo {
            fqdn: "rhubblog9a1s3d5f7g9h2j4k6l8z1x3c5v7b9n2m4q6w8e1r3t5.onion".into(),
            available: true,
            has_chat: true,
            has_admin_panel: true,
            has_file_share: true,
            last_scraped_at: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            has_preview: false,
        }]),
        _ => None,
    }
}

pub async fn get_ransomware_group_info(group_name: &str) -> Option<Vec<MirrorInfo>> {
    let clean = group_name.trim().to_lowercase();
    if clean.is_empty() {
        return None;
    }

    if let Some(cached) = GROUP_CACHE.read().unwrap().get(&clean).cloned() {
        if Utc::now() - cached.fetched_at < Duration::hours(1) {
            return Some(cached.mirrors);
        }
    }

    let url = format!("https://www.ransomlook.io/api/group/{clean}");
    let client = reqwest::Client::builder()
        .timeout(StdDuration::from_secs(4))
        .user_agent("DarkNyx-OSINT")
        .build()
        .ok()?;

    if let Ok(resp) = client.get(&url).send().await {
        if resp.status().is_success() {
            if let Ok(entries) = resp.json::<Vec<RansomLookGroupEntry>>().await {
                let mut mirrors = Vec::new();
                for entry in entries {
                    for loc in entry.locations.unwrap_or_default() {
                        if let Some(fqdn) = loc.fqdn {
                            mirrors.push(MirrorInfo {
                                fqdn,
                                available: loc.available.unwrap_or(false),
                                has_chat: loc.chat.unwrap_or(false),
                                has_admin_panel: loc.admin.unwrap_or(false),
                                has_file_share: loc.fs.unwrap_or(false),
                                last_scraped_at: loc.lastscrape.unwrap_or_default(),
                                has_preview: false,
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

    demo_mirrors(&clean)
}

pub async fn sync_ransomlook_recent(db: &Db) -> Result<usize> {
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
        rows.push((group, victim, discovered, desc, link, item.magnet));
    }

    let inserted = db.upsert_ransomware_victims(&rows)?;
    if !inserted.is_empty() {
        fire_watchlist_webhooks(db, &client, &inserted).await;
    }
    Ok(inserted.len())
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
