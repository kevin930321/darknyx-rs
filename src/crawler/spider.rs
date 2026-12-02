use crate::config::Config;
use crate::crawler::extractor::extract_page;
use crate::crawler::tor::TorClient;
use crate::db::{Db, UpsertPageInput};
use crate::search::tantivy_store::TantivyStore;
use anyhow::Result;
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tracing::{info, warn};
use url::Url;

pub fn import_seeds_file(db: &Db, path: &Path) -> Result<usize> {
    let content = std::fs::read_to_string(path)?;
    let mut imported = 0_usize;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let normalized = if line.contains("://") {
            Url::parse(line)
                .ok()
                .and_then(|u| u.host_str().map(|s| s.to_lowercase()))
        } else {
            Some(line.trim_end_matches('/').to_lowercase())
        };
        if let Some(host) = normalized {
            if host.ends_with(".onion") && host.len() > 10 {
                db.register_seed_domain(&host)?;
                imported += 1;
            }
        }
    }
    Ok(imported)
}

pub async fn run_crawl_cycle(
    config: &Config,
    db: &Db,
    tantivy: &TantivyStore,
    max_domains: Option<usize>,
) -> Result<usize> {
    let tor = TorClient::new(config.tor_proxy.as_deref(), config.crawl_request_timeout_secs)?;
    if !tor.is_configured() {
        warn!("TOR_PROXY not set — skipping live .onion crawl cycle");
        return Ok(0);
    }

    let mut domains = db.list_known_domains()?;
    if let Some(limit) = max_domains {
        domains.truncate(limit);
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
        let claims_for_host: Vec<(i64, String)> = pending_claims
            .iter()
            .filter(|c| c.host == host)
            .map(|c| (c.id, c.token.clone()))
            .collect();

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            crawl_single_domain(&tor_c, &db_c, &host, max_pages, &claims_for_host).await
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
    let purged = db.purge_dead_domains(tantivy, config.dead_domain_purge_days)?;
    if purged > 0 {
        info!(
            "Purged {purged} dead domain(s) offline for more than {} days",
            config.dead_domain_purge_days
        );
    }
    info!("Crawl cycle completed: {count} pages indexed");
    Ok(count)
}

async fn crawl_single_domain(
    tor: &TorClient,
    db: &Db,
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

        if let Ok(doc) = db.upsert_crawled_page(UpsertPageInput {
            url,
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
            indexed.push(doc);
        }
    }

    if !any_success {
        let _ = db.mark_domain_up_status(host, false);
    }
    Ok(indexed)
}
