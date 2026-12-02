use crate::db::Db;
use anyhow::Result;
use chrono::Utc;
use once_cell::sync::Lazy;
use regex::Regex;
use scraper::{Html, Selector};
use std::time::Duration;
use url::Url;

static MSG_SEL: Lazy<Selector> = Lazy::new(|| Selector::parse(".tgme_widget_message").unwrap());
static TEXT_SEL: Lazy<Selector> =
    Lazy::new(|| Selector::parse(".tgme_widget_message_text").unwrap());
static TIME_SEL: Lazy<Selector> =
    Lazy::new(|| Selector::parse(".tgme_widget_message_date time[datetime]").unwrap());
static LINK_SEL: Lazy<Selector> =
    Lazy::new(|| Selector::parse(".tgme_widget_message_date").unwrap());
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

pub async fn sync_telegram_channels(db: &Db, channels: &[String]) -> Result<usize> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("Mozilla/5.0 DarkNyx-OSINT")
        .build()?;

    let mut collected = Vec::new();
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

            collected.push((clean.clone(), post_id, posted_at, msg_url, snippet));
        }
    }

    let inserted = db.upsert_telegram_posts(&collected)?;
    let _ = db.purge_old_telegram_posts(30);
    Ok(inserted)
}
