use anyhow::{anyhow, Result};
use reqwest::Client;
use std::time::Duration;

#[derive(Clone)]
pub struct TorClient {
    client: Option<Client>,
}

impl TorClient {
    pub fn new(tor_proxy: Option<&str>, timeout_secs: u64) -> Result<Self> {
        let Some(proxy_str) = tor_proxy.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self { client: None });
        };

        let proxy = reqwest::Proxy::all(proxy_str)
            .map_err(|e| anyhow!("invalid TOR_PROXY '{proxy_str}': {e}"))?;

        let client = Client::builder()
            .proxy(proxy)
            .timeout(Duration::from_secs(timeout_secs))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0")
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()?;

        Ok(Self {
            client: Some(client),
        })
    }

    pub fn is_configured(&self) -> bool {
        self.client.is_some()
    }

    pub async fn fetch_html(&self, url: &str) -> Result<String> {
        let client = self
            .client
            .as_ref()
            .ok_or_else(|| anyhow!("TOR_PROXY is not configured"))?;

        let resp = client.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(anyhow!("HTTP status {status}"));
        }
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("text/html")
            .to_lowercase();
        if !ct.contains("text/") && !ct.contains("html") && !ct.contains("xml") {
            return Err(anyhow!("non-HTML content-type: {ct}"));
        }
        let text = resp.text().await?;
        Ok(text.chars().take(1_500_000).collect())
    }

    pub async fn fetch_bytes(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let client = self
            .client
            .as_ref()
            .ok_or_else(|| anyhow!("TOR_PROXY is not configured"))?;

        let resp = client.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(anyhow!("HTTP status {status}"));
        }
        if let Some(len) = resp.content_length() {
            if len as usize > max_bytes {
                return Err(anyhow!("media exceeds max_bytes ({len})"));
            }
        }
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        if !ct.is_empty() && !ct.starts_with("image/") && !ct.contains("octet-stream") {
            return Err(anyhow!("non-image content-type: {ct}"));
        }
        let bytes = resp.bytes().await?;
        if bytes.len() > max_bytes {
            return Err(anyhow!("downloaded media exceeds max_bytes"));
        }
        Ok(bytes.to_vec())
    }
}
