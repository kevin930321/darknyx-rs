use crate::config::Config;
use crate::crawler::extractor::extract_page;
use crate::crawler::tor::TorClient;
use crate::db::{Db, UpsertMediaInput, UpsertPageInput};
use crate::search::tantivy_store::TantivyStore;
use crate::tools::thumb::{
    media_thumb_path, save_thumbnail_from_base64, save_thumbnail_from_bytes,
};
use anyhow::Result;
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tracing::{info, warn};
use url::Url;

#[derive(Debug, Clone)]
pub struct ImportSeedsStats {
    pub hosts: Vec<String>,
    pub skipped: usize,
}

pub fn parse_seed_host(raw_line: &str) -> Option<String> {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let normalized = if line.contains("://") {
        Url::parse(line)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_lowercase()))
    } else {
        let host_part = line.split('/').next().unwrap_or(line).trim();
        let host_only = host_part.split(':').next().unwrap_or(host_part).trim();
        if host_only.is_empty() {
            None
        } else {
            Some(host_only.to_lowercase())
        }
    };
    normalized.filter(|host| host.ends_with(".onion") && host.len() > 10)
}

pub fn import_seeds_text(db: &Db, content: &str) -> Result<ImportSeedsStats> {
    let mut seen = HashSet::new();
    let mut hosts = Vec::new();
    let mut skipped = 0_usize;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(host) = parse_seed_host(trimmed) {
            if seen.insert(host.clone()) {
                db.register_seed_domain(&host)?;
                hosts.push(host);
            }
        } else {
            skipped += 1;
        }
    }

    Ok(ImportSeedsStats { hosts, skipped })
}

pub fn import_seeds_file(db: &Db, path: &Path) -> Result<usize> {
    let content = std::fs::read_to_string(path)?;
    let stats = import_seeds_text(db, &content)?;
    Ok(stats.hosts.len())
}

pub async fn run_crawl_cycle(
    config: &Config,
    db: &Db,
    tantivy: &TantivyStore,
    max_domains: Option<usize>,
) -> Result<usize> {
    let mut domains = db.list_known_domains()?;
    if let Some(limit) = max_domains {
        domains.truncate(limit);
    }
    crawl_domains_list(config, db, tantivy, domains, true).await
}

pub async fn crawl_domains_list(
    config: &Config,
    db: &Db,
    tantivy: &TantivyStore,
    domains: Vec<String>,
    run_purge: bool,
) -> Result<usize> {
    let tor = TorClient::new(config.tor_proxy.as_deref(), config.crawl_request_timeout_secs)?;
    if !tor.is_configured() {
        warn!("TOR_PROXY not set — skipping live .onion crawl cycle");
        return Ok(0);
    }

    if domains.is_empty() {
        return Ok(0);
    }

    let pending_claims = db.list_pending_verifications()?;
    let semaphore = Arc::new(Semaphore::new(config.crawl_concurrency));
    let mut handles = Vec::new();
    let max_pages = config.crawl_max_pages_per_domain;

    for host in domains {
        let permit = semaphore.clone().acquire_owned().await?;
        let tor_c = tor.clone();
        let db_c = db.clone();
        let data_dir_c: PathBuf = config.data_dir.clone();
        let claims_for_host: Vec<(i64, String)> = pending_claims
            .iter()
            .filter(|c| c.host == host)
            .map(|c| (c.id, c.token.clone()))
            .collect();

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            crawl_single_domain(
                &tor_c,
                &db_c,
                &data_dir_c,
                &host,
                max_pages,
                &claims_for_host,
            )
            .await
        }));
    }

    let mut indexed_docs = Vec::new();
    for handle in handles {
        if let Ok(Ok(docs)) = handle.await {
            indexed_docs.extend(docs);
        }
    }

    let count = indexed_docs.len();
    if !indexed_docs.is_empty() {
        tantivy.upsert_batch(&indexed_docs)?;
    }
    if run_purge {
        let purged = db.purge_dead_domains(tantivy, config.dead_domain_purge_days)?;
        if purged > 0 {
            info!(
                "Purged {purged} dead domain(s) offline for more than {} days",
                config.dead_domain_purge_days
            );
        }
    }
    info!("Crawl cycle completed: {count} pages indexed");
    Ok(count)
}

async fn crawl_single_domain(
    tor: &TorClient,
    db: &Db,
    data_dir: &Path,
    host: &str,
    max_pages: usize,
    pending_claims: &[(i64, String)],
) -> Result<Vec<crate::search::tantivy_store::IndexedPageDoc>> {
    let mut queue = VecDeque::from([format!("http://{host}/")]);
    let mut visited = HashSet::new();
    let mut indexed = Vec::new();
    let mut any_success = false;

    while let Some(url) = queue.pop_front() {
        if visited.len() >= max_pages || !visited.insert(url.clone()) {
            continue;
        }
        let html = match tor.fetch_html(&url).await {
            Ok(h) => {
                any_success = true;
                h
            }
            Err(_) => continue,
        };

        // Check site ownership verification claim token on homepage or crawled pages
        for (claim_id, token) in pending_claims {
            if html.contains(token) {
                let _ = db.mark_verification_verified(*claim_id, host);
            }
        }

        let extracted = extract_page(&url, &html);

        for link in extracted.outbound_links {
            if let Ok(parsed) = Url::parse(&link) {
                if let Some(link_host) = parsed.host_str() {
                    let lh = link_host.to_lowercase();
                    if lh == host {
                        if !visited.contains(&link) && queue.len() < max_pages * 2 {
                            queue.push_back(link);
                        }
                    } else if lh.ends_with(".onion") {
                        let _ = db.register_seed_domain(&lh);
                    }
                }
            }
        }

        let page_safety = extracted.safety_rating.clone();
        let page_cat = extracted.content_category.clone();
        let page_media = extracted.media;

        if let Ok(doc) = db.upsert_crawled_page(UpsertPageInput {
            url: url.clone(),
            domain: host.to_string(),
            title: extracted.title,
            body_text: extracted.body_text,
            content_category: extracted.content_category,
            language: extracted.language,
            safety_rating: extracted.safety_rating,
            dup_group: extracted.dup_group,
            mirrors: Vec::new(),
            keywords: extracted.keywords,
            entities: extracted.entities,
            email_hashes: extracted.email_hashes,
            prices: extracted.prices,
            discovery_status: "verified".to_string(),
        }) {
            if !page_media.is_empty() {
                let media_inputs: Vec<UpsertMediaInput> = page_media
                    .into_iter()
                    .map(|m| UpsertMediaInput {
                        media_type: m.media_type,
                        source_kind: "onion".to_string(),
                        page_id: Some(doc.page_id as i64),
                        domain: host.to_string(),
                        page_url: url.clone(),
                        media_url: m.media_url,
                        poster_url: m.poster_url,
                        alt_text: m.alt_text,
                        context_text: m.context_text,
                        mime_or_ext: m.mime_or_ext,
                        duration_label: m.duration_label,
                        safety_rating: page_safety.clone(),
                        content_category: page_cat.clone(),
                    })
                    .collect();

                if let Ok(needs_thumb) = db.upsert_media_assets(&media_inputs) {
                    for (media_id, media_type, media_url, poster_url) in
                        needs_thumb.into_iter().take(6)
                    {
                        let target_url = if media_type == "video" {
                            poster_url
                        } else {
                            Some(media_url)
                        };
                        let Some(fetch_url) = target_url else {
                            continue;
                        };
                        let dest = media_thumb_path(data_dir, media_id);
                        let saved = if fetch_url.starts_with("data:image/") {
                            save_thumbnail_from_base64(&fetch_url, &dest, 400).ok()
                        } else if let Ok(bytes) = tor.fetch_bytes(&fetch_url, 4 * 1024 * 1024).await
                        {
                            save_thumbnail_from_bytes(&bytes, &dest, 400).ok()
                        } else {
                            None
                        };
                        if let Some((w, h)) = saved {
                            let rel = format!("media-thumbs/{media_id}.png");
                            let _ = db.update_media_thumb(media_id, &rel, Some(w), Some(h));
                        }
                    }
                }
            }
            indexed.push(doc);
        }
    }

    if !any_success {
        let _ = db.mark_domain_up_status(host, false);
    }
    Ok(indexed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_seed_host_handles_urls_bare_hosts_and_rejects_non_onion() {
        assert_eq!(
            parse_seed_host("https://ExampleHost123456.ONION/path?q=1"),
            Some("examplehost123456.onion".to_string())
        );
        assert_eq!(
            parse_seed_host("examplehost123456.onion:8080/foo"),
            Some("examplehost123456.onion".to_string())
        );
        assert_eq!(parse_seed_host("# comment.onion"), None);
        assert_eq!(parse_seed_host("https://example.com"), None);
        assert_eq!(parse_seed_host("abc.onion"), None);
    }

    #[test]
    fn import_seeds_text_deduplicates_and_counts_skipped() {
        let db = Db::open_in_memory().unwrap();
        let input = "\n# header\nhttps://validhost123456.onion/a\nvalidhost123456.onion\nhttps://not-onion.org\nanothervalid7890.onion/\n";
        let stats = import_seeds_text(&db, input).unwrap();
        assert_eq!(stats.hosts.len(), 2);
        assert_eq!(stats.skipped, 1);
    }
}
