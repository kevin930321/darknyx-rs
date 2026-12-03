use crate::db::Db;
use crate::safety::classifier::classify_site_text;
use crate::safety::labels::{public_label, SafetyRatingBadge};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;
use std::time::Duration;
use url::Url;

static SCRIPT_STYLE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?is)<script\b[^>]*>[\s\S]*?</script\s*>|<style\b[^>]*>[\s\S]*?</style\s*>")
        .unwrap()
});
static TAG_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"<[^>]+>").unwrap());
static WS_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\s+").unwrap());

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum UrlCheckResponse {
    Error {
        error: String,
    },
    Indexed {
        host: String,
        source: &'static str,
        safety_rating: SafetyRatingBadge,
        page_count: usize,
    },
    LiveOk {
        host: String,
        source: &'static str,
        reachable: bool,
        http_status: u16,
        category: String,
        confidence: f64,
    },
    LiveErr {
        host: String,
        source: &'static str,
        reachable: bool,
        error: String,
    },
}

pub fn strip_html(html: &str) -> String {
    let no_scripts = SCRIPT_STYLE_RE.replace_all(html, " ");
    let no_tags = TAG_RE.replace_all(&no_scripts, " ");
    WS_RE.replace_all(&no_tags, " ").trim().to_string()
}

pub async fn check_url_safety(
    db: &Db,
    tor_proxy: Option<&str>,
    raw_input: &str,
) -> UrlCheckResponse {
    let raw = raw_input.trim();
    if raw.is_empty() {
        return UrlCheckResponse::Error {
            error: "provide a URL".to_string(),
        };
    }

    let normalized = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };

    let parsed = match Url::parse(&normalized) {
        Ok(u) => u,
        Err(_) => {
            return UrlCheckResponse::Error {
                error: "not a valid URL".to_string(),
            }
        }
    };

    let host = match parsed.host_str() {
        Some(h) if !h.is_empty() => h.to_lowercase(),
        _ => {
            return UrlCheckResponse::Error {
                error: "not a valid URL".to_string(),
            }
        }
    };

    if let Ok(Some(known)) = db.get_domain_raw(&host) {
        return UrlCheckResponse::Indexed {
            host,
            source: "crawled_index",
            safety_rating: public_label(Some(&known.raw_safety_rating)),
            page_count: known.page_count,
        };
    }

    let is_onion = host.ends_with(".onion");
    if is_onion && tor_proxy.is_none() {
        return UrlCheckResponse::LiveErr {
            host,
            source: "live_check",
            reachable: false,
            error: "live .onion checks require TOR_PROXY; address not yet in crawl index".to_string(),
        };
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(if is_onion { 15 } else { 5 }))
        .user_agent("Mozilla/5.0 DarkNyx-Safety-Check");

    if is_onion {
        if let Some(proxy_url) = tor_proxy {
            match reqwest::Proxy::all(proxy_url) {
                Ok(proxy) => {
                    builder = builder.proxy(proxy);
                }
                Err(e) => {
                    return UrlCheckResponse::LiveErr {
                        host,
                        source: "live_check",
                        reachable: false,
                        error: format!("invalid TOR_PROXY: {e}"),
                    };
                }
            }
        }
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return UrlCheckResponse::LiveErr {
                host,
                source: "live_check",
                reachable: false,
                error: e.to_string(),
            };
        }
    };

    match client.get(&normalized).send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            let clipped: String = body.chars().take(500_000).collect();
            let plain = strip_html(&clipped);
            let res = classify_site_text(&plain);
            UrlCheckResponse::LiveOk {
                host,
                source: "live_check",
                reachable: true,
                http_status: status,
                category: res.category,
                confidence: res.confidence,
            }
        }
        Err(err) => UrlCheckResponse::LiveErr {
            host,
            source: "live_check",
            reachable: false,
            error: err.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_html_removes_script_and_style_blocks() {
        let html = "<div>Hello<script>bad()</script><style>p{}</style> World</div>";
        assert_eq!(strip_html(html), "Hello World");
    }
}
