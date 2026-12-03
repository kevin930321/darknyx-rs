use crate::db::{Db, UpsertMediaInput};
use crate::tools::thumb::{media_thumb_path, save_thumbnail_from_bytes};
use anyhow::Result;
use chrono::Utc;
use once_cell::sync::Lazy;
use regex::Regex;
use scraper::{Html, Selector};
use std::path::Path;
use std::time::Duration;
use url::Url;

static MSG_SEL: Lazy<Selector> = Lazy::new(|| Selector::parse(".tgme_widget_message").unwrap());
static TEXT_SEL: Lazy<Selector> =
    Lazy::new(|| Selector::parse(".tgme_widget_message_text").unwrap());
static TIME_SEL: Lazy<Selector> =
    Lazy::new(|| Selector::parse(".tgme_widget_message_date time[datetime]").unwrap());
static LINK_SEL: Lazy<Selector> =
    Lazy::new(|| Selector::parse(".tgme_widget_message_date").unwrap());
static PHOTO_SEL: Lazy<Selector> =
    Lazy::new(|| Selector::parse(".tgme_widget_message_photo_wrap").unwrap());
static VIDEO_PLAYER_SEL: Lazy<Selector> =
    Lazy::new(|| Selector::parse(".tgme_widget_message_video_player").unwrap());
static VIDEO_THUMB_SEL: Lazy<Selector> =
    Lazy::new(|| Selector::parse(".tgme_widget_message_video_thumb").unwrap());
static VIDEO_TAG_SEL: Lazy<Selector> = Lazy::new(|| Selector::parse("video").unwrap());
static VIDEO_DUR_SEL: Lazy<Selector> =
    Lazy::new(|| Selector::parse(".message_video_duration").unwrap());
static BG_URL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"background-image\s*:\s*url\(['"]?(https?://[^'")]+)['"]?\)"#).unwrap());
static URL_IN_TEXT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"https?://[^\s<>]+").unwrap());

fn reduce_links_to_domain(text: &str) -> String {
    URL_IN_TEXT_RE
        .replace_all(text, |caps: &regex::Captures| {
            let raw = &caps[0];
            Url::parse(raw)
                .ok()
                .and_then(|u| u.host_str().map(|h| format!("[link: {h}]")))
                .unwrap_or_else(|| "[link]".to_string())
        })
        .into_owned()
}

pub async fn sync_telegram_channels(
    db: &Db,
    channels: &[String],
    data_dir: &Path,
) -> Result<usize> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("Mozilla/5.0 DarkNyx-OSINT")
        .build()?;

    let mut collected = Vec::new();
    let mut media_items: Vec<UpsertMediaInput> = Vec::new();

    for channel in channels {
        let clean = channel.trim().trim_start_matches('@').to_lowercase();
        if clean.is_empty() {
            continue;
        }
        let url = format!("https://t.me/s/{clean}");
        let Ok(resp) = client.get(&url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(html) = resp.text().await else {
            continue;
        };
        let doc = Html::parse_document(&html);
        for msg in doc.select(&MSG_SEL) {
            let post_id = msg
                .value()
                .attr("data-post")
                .map(|s| s.to_string())
                .unwrap_or_default();
            let raw_text = msg
                .select(&TEXT_SEL)
                .next()
                .map(|el| el.text().collect::<Vec<_>>().join(" "))
                .unwrap_or_default();
            let trimmed = raw_text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let snippet_full = reduce_links_to_domain(trimmed);
            let snippet: String = snippet_full.chars().take(420).collect();

            let posted_at = msg
                .select(&TIME_SEL)
                .next()
                .and_then(|el| el.value().attr("datetime"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| Utc::now().to_rfc3339());

            let msg_url = msg
                .select(&LINK_SEL)
                .next()
                .and_then(|el| el.value().attr("href"))
                .map(|s| s.to_string());

            let page_ref = msg_url
                .clone()
                .unwrap_or_else(|| format!("https://t.me/{clean}/{post_id}"));
            let alt_hint: String = snippet.chars().take(140).collect();

            for photo in msg.select(&PHOTO_SEL) {
                if let Some(style) = photo.value().attr("style") {
                    if let Some(caps) = BG_URL_RE.captures(style) {
                        media_items.push(UpsertMediaInput {
                            media_type: "image".to_string(),
                            source_kind: "telegram".to_string(),
                            page_id: None,
                            domain: clean.clone(),
                            page_url: page_ref.clone(),
                            media_url: caps[1].to_string(),
                            poster_url: None,
                            alt_text: alt_hint.clone(),
                            context_text: snippet.clone(),
                            mime_or_ext: "jpg".to_string(),
                            duration_label: None,
                            safety_rating: "unrated".to_string(),
                            content_category: "ransomware".to_string(),
                        });
                    }
                }
            }

            if let Some(vp) = msg.select(&VIDEO_PLAYER_SEL).next() {
                let video_el = vp.select(&VIDEO_TAG_SEL).next();
                let poster_url = vp
                    .select(&VIDEO_THUMB_SEL)
                    .next()
                    .or_else(|| vp.select(&PHOTO_SEL).next())
                    .and_then(|p| p.value().attr("style"))
                    .and_then(|st| BG_URL_RE.captures(st))
                    .map(|c| c[1].to_string())
                    .or_else(|| {
                        video_el
                            .and_then(|v| v.value().attr("poster"))
                            .map(|s| s.to_string())
                    });
                let video_src = video_el
                    .and_then(|v| v.value().attr("src"))
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| page_ref.clone());
                let duration_label = vp
                    .select(&VIDEO_DUR_SEL)
                    .next()
                    .map(|d| d.text().collect::<String>().trim().to_string())
                    .filter(|s| !s.is_empty());

                media_items.push(UpsertMediaInput {
                    media_type: "video".to_string(),
                    source_kind: "telegram".to_string(),
                    page_id: None,
                    domain: clean.clone(),
                    page_url: page_ref.clone(),
                    media_url: video_src,
                    poster_url,
                    alt_text: alt_hint,
                    context_text: snippet.clone(),
                    mime_or_ext: "mp4".to_string(),
                    duration_label,
                    safety_rating: "unrated".to_string(),
                    content_category: "ransomware".to_string(),
                });
            }

            collected.push((clean.clone(), post_id, posted_at, msg_url, snippet));
        }
    }

    let inserted = db.upsert_telegram_posts(&collected)?;
    if !media_items.is_empty() {
        if let Ok(needs_thumb) = db.upsert_media_assets(&media_items) {
            for (media_id, media_type, media_url, poster_url) in needs_thumb.into_iter().take(20) {
                let fetch_url = if media_type == "video" {
                    poster_url
                } else {
                    Some(media_url)
                };
                let Some(u) = fetch_url else {
                    continue;
                };
                if let Ok(resp) = client.get(&u).send().await {
                    if resp.status().is_success() {
                        if let Ok(bytes) = resp.bytes().await {
                            let dest = media_thumb_path(data_dir, media_id);
                            if let Ok((w, h)) = save_thumbnail_from_bytes(&bytes, &dest, 400) {
                                let rel = format!("media-thumbs/{media_id}.png");
                                let _ = db.update_media_thumb(media_id, &rel, Some(w), Some(h));
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = db.purge_old_telegram_posts(30);
    Ok(inserted)
}
