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
}
