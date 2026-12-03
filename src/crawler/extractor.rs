use crate::db::{UpsertEntity, UpsertPrice};
use crate::safety::classifier::classify_crawled_page;
use crate::safety::redact::hash_email;
use once_cell::sync::Lazy;
use regex::Regex;
use scraper::{Html, Selector};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use url::Url;

static TITLE_SEL: Lazy<Selector> = Lazy::new(|| Selector::parse("title").unwrap());
static HTML_SEL: Lazy<Selector> = Lazy::new(|| Selector::parse("html").unwrap());
static BODY_SEL: Lazy<Selector> = Lazy::new(|| Selector::parse("body").unwrap());
static LINK_SEL: Lazy<Selector> = Lazy::new(|| Selector::parse("a[href]").unwrap());
static IMG_SEL: Lazy<Selector> = Lazy::new(|| Selector::parse("img[src]").unwrap());
static META_IMG_SEL: Lazy<Selector> = Lazy::new(|| {
    Selector::parse(r#"meta[property="og:image"], meta[name="twitter:image"]"#).unwrap()
});
static VIDEO_SEL: Lazy<Selector> = Lazy::new(|| Selector::parse("video").unwrap());
static SOURCE_SEL: Lazy<Selector> = Lazy::new(|| Selector::parse("source[src]").unwrap());
static SCRIPT_STYLE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?is)<script\b[^>]*>[\s\S]*?</script\s*>|<style\b[^>]*>[\s\S]*?</style\s*>|<noscript\b[^>]*>[\s\S]*?</noscript\s*>")
        .unwrap()
});
static WS_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\s+").unwrap());

// Entity extractors (37 dark-web OSINT entity types)
static BTC_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b").unwrap()
});
static ETH_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b0x[a-fA-F0-9]{40}\b").unwrap());
static XMR_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b").unwrap());
static IPV4_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
        .unwrap()
});
static EMAIL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b[a-zA-Z0-9_.+-]{1,64}@[a-zA-Z0-9-]{1,63}(?:\.[a-zA-Z0-9-]{1,63})+\b").unwrap()
});
static CVE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bCVE-\d{4}-\d{4,7}\b").unwrap());
static ONION_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b([a-z2-7]{56}|[a-z2-7]{16})\.onion\b").unwrap());
static API_KEY_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9]{24,}|ghp_[A-Za-z0-9]{36})\b")
        .unwrap()
});
static IBAN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b").unwrap());
static TG_HANDLE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:t\.me/|@)([a-z0-9_]{5,32})\b").unwrap());
static WA_LINK_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)https?://(?:chat\.whatsapp\.com|wa\.me)/[^\s<>\x22']+").unwrap());
static FILE_HASH_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b").unwrap());
static MAC_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b").unwrap());
static PGP_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"-----BEGIN PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----").unwrap());
static PRIV_KEY_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----").unwrap());
static PRICE_USD_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\$\s*(\d{1,6}(?:\.\d{1,2})?)").unwrap());
static PRICE_CRYPTO_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b(\d{1,5}(?:\.\d{1,6})?)\s*(BTC|XMR|ETH|USDT|EUR)\b").unwrap());

#[derive(Debug, Clone)]
pub struct ExtractedMedia {
    pub media_type: String,
    pub media_url: String,
    pub poster_url: Option<String>,
    pub alt_text: String,
    pub context_text: String,
    pub mime_or_ext: String,
    pub duration_label: Option<String>,
}

pub struct ExtractedPage {
    pub title: String,
    pub body_text: String,
    pub language: String,
    pub content_category: String,
    pub safety_rating: String,
    pub dup_group: Option<String>,
    pub keywords: Vec<String>,
    pub entities: Vec<UpsertEntity>,
    pub email_hashes: Vec<String>,
    pub prices: Vec<UpsertPrice>,
    pub outbound_links: Vec<String>,
    pub media: Vec<ExtractedMedia>,
}

fn resolve_media_url(base_url: Option<&Url>, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("data:image/") {
        if trimmed.len() <= 512 * 1024 {
            return Some(trimmed.to_string());
        }
        return None;
    }
    let parsed = if let Some(base) = base_url {
        base.join(trimmed).ok()
    } else {
        Url::parse(trimmed).ok()
    }?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    Some(parsed.to_string())
}

fn guess_ext_from_url(url_str: &str) -> String {
    if let Some(rest) = url_str.strip_prefix("data:image/") {
        let fmt = rest.split([';', ',']).next().unwrap_or("png").to_lowercase();
        return match fmt.as_str() {
            "jpeg" => "jpg".to_string(),
            "svg+xml" => "svg".to_string(),
            other => other.chars().take(8).collect(),
        };
    }
    let clean = url_str.split(['?', '#']).next().unwrap_or(url_str);
    let last_seg = clean.rsplit('/').next().unwrap_or("");
    if let Some((_, ext)) = last_seg.rsplit_once('.') {
        let lower = ext.to_lowercase();
        if lower.len() >= 2 && lower.len() <= 5 && lower.chars().all(|c| c.is_ascii_alphanumeric()) {
            return if lower == "jpeg" { "jpg".to_string() } else { lower };
        }
    }
    String::new()
}

fn is_image_ext(ext: &str) -> bool {
    matches!(ext, "png" | "jpg" | "webp" | "gif" | "bmp")
}

fn is_video_ext(ext: &str) -> bool {
    matches!(ext, "mp4" | "webm" | "mkv" | "avi" | "mov" | "m4v" | "m3u8")
}

fn filename_hint(url_str: &str) -> String {
    if url_str.starts_with("data:") {
        return "embedded image".to_string();
    }
    let clean = url_str.split(['?', '#']).next().unwrap_or(url_str);
    clean
        .rsplit('/')
        .next()
        .unwrap_or("")
        .replace(['_', '-'], " ")
        .trim()
        .chars()
        .take(120)
        .collect()
}

fn compute_dup_group(body: &str) -> Option<String> {
    let norm: String = body
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(512)
        .collect();
    if norm.len() < 48 {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(norm.as_bytes());
    let hex_digest = hex::encode(hasher.finalize());
    Some(hex_digest[..16].to_string())
}

pub fn extract_page(page_url: &str, raw_html: &str) -> ExtractedPage {
    let cleaned_html = SCRIPT_STYLE_RE.replace_all(raw_html, " ");
    let doc = Html::parse_document(&cleaned_html);

    let title = doc
        .select(&TITLE_SEL)
        .next()
        .map(|el| WS_RE.replace_all(&el.text().collect::<String>(), " ").trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| page_url.to_string());

    let language = doc
        .select(&HTML_SEL)
        .next()
        .and_then(|el| el.value().attr("lang"))
        .map(|l| l.split(['-', '_']).next().unwrap_or("en").to_lowercase())
        .filter(|l| !l.is_empty() && l.len() <= 5)
        .unwrap_or_else(|| "en".to_string());

    let raw_body = doc
        .select(&BODY_SEL)
        .next()
        .map(|el| el.text().collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|| doc.root_element().text().collect::<Vec<_>>().join(" "));
    let body_text: String = WS_RE
        .replace_all(&raw_body, " ")
        .trim()
        .chars()
        .take(50_000)
        .collect();

    let (content_category, safety_rating) = classify_crawled_page(&title, &body_text);
    let dup_group = compute_dup_group(&body_text);

    // Outbound links
    let base_url = Url::parse(page_url).ok();
    let mut outbound_links = Vec::new();
    let mut seen_links = HashSet::new();
    for a in doc.select(&LINK_SEL) {
        if let Some(href) = a.value().attr("href") {
            let resolved = if let Some(ref base) = base_url {
                base.join(href).ok()
            } else {
                Url::parse(href).ok()
            };
            if let Some(u) = resolved {
                if let Some(host) = u.host_str() {
                    if host.ends_with(".onion") && matches!(u.scheme(), "http" | "https") {
                        let s = u.to_string();
                        if seen_links.insert(s.clone()) {
                            outbound_links.push(s);
                            if outbound_links.len() >= 100 {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    let full_text = format!("{title}\n{body_text}");
    let mut entities: Vec<UpsertEntity> = Vec::new();
    let mut seen_ent: HashSet<(String, String)> = HashSet::new();
    let mut push_ent = |etype: &str, val: &str| {
        if entities.len() >= 120 {
            return;
        }
        let clean = val.trim();
        if clean.is_empty() || clean.len() > 250 {
            return;
        }
        if seen_ent.insert((etype.to_string(), clean.to_lowercase())) {
            entities.push(UpsertEntity {
                entity_type: etype.to_string(),
                entity_value: clean.to_string(),
            });
        }
    };

    for m in BTC_RE.find_iter(&full_text) {
        push_ent("btc", m.as_str());
    }
    for m in ETH_RE.find_iter(&full_text) {
        push_ent("eth", m.as_str());
    }
    for m in XMR_RE.find_iter(&full_text) {
        push_ent("xmr", m.as_str());
    }
    for m in IPV4_RE.find_iter(&full_text) {
        push_ent("ip", m.as_str());
    }
    for m in CVE_RE.find_iter(&full_text) {
        push_ent("cve", &m.as_str().to_uppercase());
    }
    for m in ONION_RE.find_iter(&full_text) {
        push_ent("onion_link", &m.as_str().to_lowercase());
    }
    for m in API_KEY_RE.find_iter(&full_text) {
        push_ent("api_key", m.as_str());
    }
    for m in IBAN_RE.find_iter(&full_text) {
        push_ent("iban", m.as_str());
    }
    for caps in TG_HANDLE_RE.captures_iter(&full_text) {
        push_ent("telegram_handle", &caps[1]);
    }
    for m in WA_LINK_RE.find_iter(&full_text) {
        push_ent("whatsapp_link", m.as_str());
    }
    for m in FILE_HASH_RE.find_iter(&full_text) {
        push_ent("file_hash", &m.as_str().to_lowercase());
    }
    for m in MAC_RE.find_iter(&full_text) {
        push_ent("mac_address", &m.as_str().to_uppercase());
    }
    if PGP_RE.is_match(&full_text) {
        push_ent("pgp_key", "PGP_KEY_BLOCK");
    }
    if PRIV_KEY_RE.is_match(&full_text) {
        push_ent("private_key", "PRIVATE_KEY_BLOCK");
    }

    let mut email_hashes = Vec::new();
    let mut seen_emails = HashSet::new();
    for m in EMAIL_RE.find_iter(&full_text) {
        let h = hash_email(m.as_str());
        if seen_emails.insert(h.clone()) {
            email_hashes.push(h);
            if email_hashes.len() >= 100 {
                break;
            }
        }
    }

    let mut prices = Vec::new();
    if matches!(
        content_category,
        "marketplace" | "carding" | "hacking-services" | "counterfeits" | "drugs" | "weapons"
    ) {
        for caps in PRICE_USD_RE.captures_iter(&full_text).take(40) {
            if let Ok(amount) = caps[1].parse::<f64>() {
                if amount > 0.0 && amount < 1_000_000.0 {
                    prices.push(UpsertPrice {
                        currency: "USD".to_string(),
                        amount,
                    });
                    push_ent("price", &format!("${}", &caps[1]));
                }
            }
        }
        for caps in PRICE_CRYPTO_RE.captures_iter(&full_text).take(40) {
            if let Ok(amount) = caps[1].parse::<f64>() {
                if amount > 0.0 && amount < 1_000_000.0 {
                    let cur = caps[2].to_uppercase();
                    prices.push(UpsertPrice {
                        currency: cur.clone(),
                        amount,
                    });
                    push_ent("price", &format!("{} {}", &caps[1], cur));
                }
            }
        }
    }

    let keywords: Vec<String> = title
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 3)
        .take(12)
        .map(|s| s.to_string())
        .collect();

    // Extract images and videos for Images / Videos search tabs
    let mut media: Vec<ExtractedMedia> = Vec::new();
    let mut seen_media_urls: HashSet<String> = HashSet::new();
    let page_context: String = format!(
        "{} — {}",
        title.chars().take(120).collect::<String>(),
        body_text.chars().take(180).collect::<String>()
    );

    let mut image_count = 0_usize;
    let mut video_count = 0_usize;

    for meta in doc.select(&META_IMG_SEL) {
        if image_count >= 25 {
            break;
        }
        if let Some(content) = meta.value().attr("content") {
            if let Some(resolved) = resolve_media_url(base_url.as_ref(), content) {
                let ext = guess_ext_from_url(&resolved);
                if ext != "svg" && seen_media_urls.insert(resolved.clone()) {
                    image_count += 1;
                    media.push(ExtractedMedia {
                        media_type: "image".to_string(),
                        media_url: resolved.clone(),
                        poster_url: None,
                        alt_text: title.chars().take(160).collect(),
                        context_text: page_context.clone(),
                        mime_or_ext: if ext.is_empty() { "img".to_string() } else { ext },
                        duration_label: None,
                    });
                }
            }
        }
    }

    for img in doc.select(&IMG_SEL) {
        if image_count >= 25 {
            break;
        }
        let tiny_attr = img
            .value()
            .attr("width")
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|w| w <= 2)
            || img
                .value()
                .attr("height")
                .and_then(|v| v.parse::<u32>().ok())
                .is_some_and(|h| h <= 2);
        if tiny_attr {
            continue;
        }
        if let Some(src) = img.value().attr("src") {
            if let Some(resolved) = resolve_media_url(base_url.as_ref(), src) {
                let ext = guess_ext_from_url(&resolved);
                if ext == "svg" || ext == "ico" {
                    continue;
                }
                if seen_media_urls.insert(resolved.clone()) {
                    let alt_raw = img
                        .value()
                        .attr("alt")
                        .or_else(|| img.value().attr("title"))
                        .unwrap_or("")
                        .trim();
                    let alt_text = if alt_raw.is_empty() {
                        filename_hint(&resolved)
                    } else {
                        WS_RE.replace_all(alt_raw, " ").trim().chars().take(180).collect()
                    };
                    image_count += 1;
                    media.push(ExtractedMedia {
                        media_type: "image".to_string(),
                        media_url: resolved,
                        poster_url: None,
                        alt_text,
                        context_text: page_context.clone(),
                        mime_or_ext: if ext.is_empty() { "img".to_string() } else { ext },
                        duration_label: None,
                    });
                }
            }
        }
    }

    for vid in doc.select(&VIDEO_SEL) {
        if video_count >= 15 {
            break;
        }
        let poster_url = vid
            .value()
            .attr("poster")
            .and_then(|p| resolve_media_url(base_url.as_ref(), p));
        let vid_title = vid
            .value()
            .attr("title")
            .or_else(|| vid.value().attr("aria-label"))
            .unwrap_or("")
            .trim()
            .to_string();

        let mut candidates: Vec<(String, String)> = Vec::new();
        if let Some(src) = vid.value().attr("src") {
            if let Some(resolved) = resolve_media_url(base_url.as_ref(), src) {
                let ext = guess_ext_from_url(&resolved);
                candidates.push((resolved, ext));
            }
        }
        for src_el in vid.select(&SOURCE_SEL) {
            if let Some(src) = src_el.value().attr("src") {
                if let Some(resolved) = resolve_media_url(base_url.as_ref(), src) {
                    let mut ext = guess_ext_from_url(&resolved);
                    if ext.is_empty() {
                        if let Some(mime) = src_el.value().attr("type") {
                            if let Some(sub) = mime.split('/').nth(1) {
                                ext = sub.split(';').next().unwrap_or("").to_lowercase();
                            }
                        }
                    }
                    candidates.push((resolved, ext));
                }
            }
        }

        for (resolved, ext) in candidates {
            if video_count >= 15 {
                break;
            }
            if seen_media_urls.insert(resolved.clone()) {
                let alt_text = if !vid_title.is_empty() {
                    vid_title.chars().take(180).collect()
                } else {
                    filename_hint(&resolved)
                };
                video_count += 1;
                media.push(ExtractedMedia {
                    media_type: "video".to_string(),
                    media_url: resolved,
                    poster_url: poster_url.clone(),
                    alt_text,
                    context_text: page_context.clone(),
                    mime_or_ext: if ext.is_empty() { "mp4".to_string() } else { ext },
                    duration_label: None,
                });
            }
        }
    }

    for a in doc.select(&LINK_SEL) {
        if image_count >= 25 && video_count >= 15 {
            break;
        }
        if let Some(href) = a.value().attr("href") {
            if let Some(resolved) = resolve_media_url(base_url.as_ref(), href) {
                let ext = guess_ext_from_url(&resolved);
                let link_text = WS_RE
                    .replace_all(&a.text().collect::<String>(), " ")
                    .trim()
                    .to_string();
                let alt_text = if link_text.is_empty() {
                    filename_hint(&resolved)
                } else {
                    link_text.chars().take(180).collect()
                };
                if is_image_ext(&ext) && image_count < 25 && seen_media_urls.insert(resolved.clone()) {
                    image_count += 1;
                    media.push(ExtractedMedia {
                        media_type: "image".to_string(),
                        media_url: resolved,
                        poster_url: None,
                        alt_text,
                        context_text: page_context.clone(),
                        mime_or_ext: ext,
                        duration_label: None,
                    });
                } else if is_video_ext(&ext)
                    && video_count < 15
                    && seen_media_urls.insert(resolved.clone())
                {
                    video_count += 1;
                    media.push(ExtractedMedia {
                        media_type: "video".to_string(),
                        media_url: resolved,
                        poster_url: None,
                        alt_text,
                        context_text: page_context.clone(),
                        mime_or_ext: ext,
                        duration_label: None,
                    });
                }
            }
        }
    }

    ExtractedPage {
        title,
        body_text,
        language,
        content_category: content_category.to_string(),
        safety_rating: safety_rating.to_string(),
        dup_group,
        keywords,
        entities,
        email_hashes,
        prices,
        outbound_links,
        media,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_page_strips_scripts_styles_and_noscript() {
        let html = r#"<html><head><title>Test Onion</title><script>alert(1)</script><style>body{color:red}</style></head><body><noscript>Enable JS</noscript><p>Hello darknet</p></body></html>"#;
        let parsed = extract_page("http://example56chars.onion/", html);
        assert_eq!(parsed.title, "Test Onion");
        assert_eq!(parsed.body_text, "Hello darknet");
    }

    #[test]
    fn extract_page_collects_images_and_videos() {
        let html = r#"<html><head><title>Media Index</title><meta property="og:image" content="/banner.webp"></head>
        <body>
          <img src="/shots/diagram.png" alt="Network Diagram">
          <img src="/pixel.gif" width="1" height="1" alt="tracker">
          <video poster="/thumbs/clip1.jpg" title="Lab Briefing">
            <source src="/videos/briefing.mp4" type="video/mp4">
          </video>
          <a href="/archive/demo_walkthrough.webm">Watch walkthrough</a>
        </body></html>"#;
        let parsed = extract_page("http://example56chars.onion/gallery", html);
        let imgs: Vec<_> = parsed.media.iter().filter(|m| m.media_type == "image").collect();
        let vids: Vec<_> = parsed.media.iter().filter(|m| m.media_type == "video").collect();
        assert_eq!(imgs.len(), 2);
        assert!(imgs.iter().any(|m| m.media_url.ends_with("/banner.webp") && m.mime_or_ext == "webp"));
        assert!(imgs.iter().any(|m| m.alt_text == "Network Diagram" && m.mime_or_ext == "png"));
        assert_eq!(vids.len(), 2);
        assert!(vids.iter().any(|m| m.media_url.ends_with("/briefing.mp4") && m.poster_url.as_deref() == Some("http://example56chars.onion/thumbs/clip1.jpg")));
        assert!(vids.iter().any(|m| m.media_url.ends_with("/demo_walkthrough.webm") && m.mime_or_ext == "webm"));
    }
}
