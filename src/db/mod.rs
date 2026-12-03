use crate::safety::labels::{
    public_label, SafetyRatingBadge, VALID_CATEGORIES, VALID_ENTITY_TYPES,
};
use crate::safety::redact::{hash_email, redact};
use crate::search::semantic::{cosine_similarity, decode_embedding, embed_text, encode_embedding};
use crate::search::tantivy_store::{truncate_snippet, IndexedPageDoc, TantivyStore};
use crate::tools::thumb::{generate_demo_thumb_png, media_thumb_path, should_cache_media_thumb};
use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use once_cell::sync::Lazy;
use rand::RngCore;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

const SCHEMA_SQL: &str = include_str!("schema.sql");

static STRICT_EMAIL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[a-zA-Z0-9_.+-]{1,64}@[a-zA-Z0-9-]{1,63}(\.[a-zA-Z0-9-]{1,63})+$").unwrap()
});
static CLONE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)(?:^|\s)clone:(\S*)").unwrap());
static CLONE_CODE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[0-9a-f]{16}$").unwrap());
static ONION_HOST_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:https?://)?[a-z0-9]{16,64}\.onion").unwrap());

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorLink {
    pub domain: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    pub url: String,
    pub domain: String,
    pub title: String,
    pub snippet: String,
    pub content_category: String,
    pub language: String,
    pub published_at: String,
    pub crawled_at: String,
    pub safety_rating: SafetyRatingBadge,
    pub is_up: bool,
    pub last_seen_at: String,
    pub preview_description: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<MirrorLink>,
}

#[derive(Debug, Clone)]
pub struct DomainRaw {
    pub host: String,
    pub title: String,
    pub raw_safety_rating: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub is_up: bool,
    pub page_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterCategoryCount {
    pub category: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterSummary {
    pub id: String,
    pub pages: usize,
    pub hosts: usize,
    pub title: String,
    pub categories: Vec<ClusterCategoryCount>,
    pub safety: BTreeMap<String, usize>,
    pub last_crawled: String,
    pub language: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RansomwareVictim {
    pub id: i64,
    pub group_name: String,
    pub victim_name: String,
    pub discovered_at: String,
    pub description: String,
    pub link: String,
    pub magnet: Option<String>,
    pub has_screenshot: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupCount {
    pub group_name: String,
    pub victim_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelegramChannelInfo {
    pub channel: String,
    pub post_count: usize,
    pub latest_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelegramPost {
    pub id: i64,
    pub channel: String,
    pub posted_at: String,
    pub older: bool,
    pub url: Option<String>,
    pub snippet: String,
    pub lang: Option<String>,
    pub translation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MarketplaceTrend {
    pub domain: String,
    pub currency: String,
    pub count: usize,
    pub avg_price: f64,
    pub min_price: f64,
    pub max_price: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteReport {
    pub id: i64,
    pub host: String,
    pub reason: String,
    pub status: String,
    pub reported_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WatchlistRow {
    pub id: i64,
    pub keyword: String,
    pub webhook_url: String,
}

#[derive(Debug, Clone)]
pub struct PendingVerification {
    pub id: i64,
    pub host: String,
    pub token: String,
}

#[derive(Debug, Clone)]
pub struct UpsertEntity {
    pub entity_type: String,
    pub entity_value: String,
}

#[derive(Debug, Clone)]
pub struct UpsertPrice {
    pub currency: String,
    pub amount: f64,
}

#[derive(Debug, Clone)]
pub struct UpsertPageInput {
    pub url: String,
    pub domain: String,
    pub title: String,
    pub body_text: String,
    pub content_category: String,
    pub language: String,
    pub safety_rating: String,
    pub dup_group: Option<String>,
    pub mirrors: Vec<MirrorLink>,
    pub keywords: Vec<String>,
    pub entities: Vec<UpsertEntity>,
    pub email_hashes: Vec<String>,
    pub prices: Vec<UpsertPrice>,
    pub discovery_status: String,
}

#[derive(Debug, Clone)]
pub struct UpsertMediaInput {
    pub media_type: String,
    pub source_kind: String,
    pub page_id: Option<i64>,
    pub domain: String,
    pub page_url: String,
    pub media_url: String,
    pub poster_url: Option<String>,
    pub alt_text: String,
    pub context_text: String,
    pub mime_or_ext: String,
    pub duration_label: Option<String>,
    pub safety_rating: String,
    pub content_category: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MediaHit {
    pub id: i64,
    pub media_type: String,
    pub source_kind: String,
    pub domain: String,
    pub page_url: String,
    pub media_url: String,
    pub poster_url: Option<String>,
    pub thumb_url: Option<String>,
    pub alt_text: String,
    pub context_text: String,
    pub mime_or_ext: String,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub duration_label: Option<String>,
    pub safety_rating: SafetyRatingBadge,
    pub content_category: String,
    pub discovered_at: String,
}

fn random_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

fn split_clone_query(q: Option<&str>) -> (Option<String>, String, Option<String>) {
    let Some(raw) = q else {
        return (None, String::new(), None);
    };
    let Some(caps) = CLONE_RE.captures(raw) else {
        return (None, raw.to_string(), None);
    };
    let full = caps.get(0).unwrap();
    let code = caps[1].to_lowercase();
    if !CLONE_CODE_RE.is_match(&code) {
        return (
            None,
            raw.to_string(),
            Some("clone: needs the 16-character code from the Clone clusters list".to_string()),
        );
    }
    let rest = format!("{} {}", &raw[..full.start()], &raw[full.end()..])
        .trim()
        .to_string();
    (Some(code), rest, None)
}

fn highlight_terms(text: &str, terms: &[String]) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(260).collect();
    let snippet = if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    };
    let mut out = redact(&snippet);
    for t in terms {
        if t.len() < 2 {
            continue;
        }
        let escaped = regex::escape(t);
        if let Ok(re) = Regex::new(&format!("(?i)({escaped})")) {
            out = re.replace_all(&out, "<em>$1</em>").into_owned();
        }
    }
    out
}

struct RawPageRow {
    url: String,
    domain: String,
    title: String,
    body_head: String,
    dup_group: Option<String>,
    content_category: String,
    language: String,
    published_at: String,
    crawled_at: String,
    mirrors: Vec<MirrorLink>,
    embedding: Option<Vec<f32>>,
    safety_rating: String,
    is_up: bool,
    last_seen_at: String,
    preview_description: Option<String>,
    snippet_html: String,
}

fn is_homepage_url(url: &str, domain: &str) -> bool {
    let u = url.trim();
    let d = domain.trim();
    u.eq_ignore_ascii_case(&format!("http://{d}/"))
        || u.eq_ignore_ascii_case(&format!("https://{d}/"))
        || u.eq_ignore_ascii_case(&format!("http://{d}"))
        || u.eq_ignore_ascii_case(&format!("https://{d}"))
}

fn normalize_mirror_text(text: &str) -> String {
    let lower = text.to_lowercase();
    let masked = ONION_HOST_RE.replace_all(&lower, " onionhost ");
    masked.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn build_token_hashes(norm_text: &str) -> Vec<u64> {
    let mut hashes: Vec<u64> = norm_text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 2 && *t != "onionhost")
        .take(200)
        .map(|t| {
            let mut h: u64 = 0xcbf29ce484222325;
            for &b in t.as_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            h
        })
        .collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes
}

fn sorted_u64_jaccard(a: &[u64], b: &[u64]) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut i = 0;
    let mut j = 0;
    let mut inter = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f32 / union as f32
    }
}

fn finalize_search_hits(loaded: Vec<RawPageRow>, dedup_mirrors: bool) -> Vec<SearchHit> {
    if dedup_mirrors && loaded.len() > 1 {
        let n = loaded.len();
        let mut parent: Vec<usize> = (0..n).collect();
        fn find(p: &mut [usize], mut x: usize) -> usize {
            while p[x] != x {
                p[x] = p[p[x]];
                x = p[x];
            }
            x
        }
        fn union_keep_lower(p: &mut [usize], a: usize, b: usize) {
            let ra = find(p, a);
            let rb = find(p, b);
            if ra != rb {
                if ra < rb {
                    p[rb] = ra;
                } else {
                    p[ra] = rb;
                }
            }
        }

        let norm_titles: Vec<String> = loaded
            .iter()
            .map(|r| normalize_mirror_text(&r.title))
            .collect();
        let body_sigs: Vec<String> = loaded
            .iter()
            .map(|r| {
                let nb = normalize_mirror_text(&r.body_head);
                nb.chars().take(240).collect()
            })
            .collect();
        let token_sets: Vec<Vec<u64>> = loaded
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let combined = format!("{} {}", norm_titles[i], normalize_mirror_text(&r.body_head));
                build_token_hashes(&combined)
            })
            .collect();

        // Pass 1a: Exact normalized (title, body prefix) signature (O(N))
        {
            let mut exact_sig: HashMap<(&str, &str), usize> = HashMap::new();
            for i in 0..n {
                let title_key = if norm_titles[i].contains("onionhost") {
                    ""
                } else {
                    norm_titles[i].as_str()
                };
                let body_key = body_sigs[i].as_str();
                if title_key.chars().count() < 4 && body_key.chars().count() < 16 {
                    continue;
                }
                if let Some(&prev) = exact_sig.get(&(title_key, body_key)) {
                    if loaded[prev].domain != loaded[i].domain {
                        union_keep_lower(&mut parent, prev, i);
                    }
                } else {
                    exact_sig.insert((title_key, body_key), i);
                }
            }
        }

        // Pass 1b: Exact dup_group buckets (requires matching title or strong content similarity)
        {
            let mut dup_buckets: HashMap<&str, Vec<usize>> = HashMap::new();
            for (i, row) in loaded.iter().enumerate() {
                if let Some(ref dg) = row.dup_group {
                    if !dg.is_empty() {
                        dup_buckets.entry(dg.as_str()).or_default().push(i);
                    }
                }
            }
            for bucket in dup_buckets.values() {
                if bucket.len() < 2 {
                    continue;
                }
                for ii in 0..bucket.len() {
                    let a = bucket[ii];
                    for &b in &bucket[(ii + 1)..] {
                        if loaded[a].domain == loaded[b].domain || find(&mut parent, a) == find(&mut parent, b) {
                            continue;
                        }
                        let emb_ok = match (&loaded[a].embedding, &loaded[b].embedding) {
                            (Some(ea), Some(eb)) => cosine_similarity(ea, eb) >= 0.65,
                            _ => false,
                        };
                        let tok_ok = token_sets[a].len() >= 5
                            && token_sets[b].len() >= 5
                            && sorted_u64_jaccard(&token_sets[a], &token_sets[b]) >= 0.65;
                        let title_ok = !norm_titles[a].is_empty()
                            && !norm_titles[a].contains("onionhost")
                            && norm_titles[a] == norm_titles[b];
                        if title_ok || emb_ok || tok_ok {
                            union_keep_lower(&mut parent, a, b);
                        }
                    }
                }
            }
        }

        // Pass 1c: Same meaningful normalized title buckets
        {
            let mut title_buckets: HashMap<&str, Vec<usize>> = HashMap::new();
            for i in 0..n {
                let t = norm_titles[i].as_str();
                if !t.contains("onionhost") && t.chars().count() >= 8 {
                    title_buckets.entry(t).or_default().push(i);
                }
            }
            for bucket in title_buckets.values() {
                if bucket.len() < 2 {
                    continue;
                }
                for ii in 0..bucket.len() {
                    let a = bucket[ii];
                    if find(&mut parent, a) != a && ii > 0 {
                        continue;
                    }
                    for &b in &bucket[(ii + 1)..] {
                        if loaded[a].domain == loaded[b].domain || find(&mut parent, a) == find(&mut parent, b) {
                            continue;
                        }
                        let emb_ok = match (&loaded[a].embedding, &loaded[b].embedding) {
                            (Some(ea), Some(eb)) => cosine_similarity(ea, eb) >= 0.72,
                            _ => false,
                        };
                        let tok_ok = token_sets[a].len() >= 5
                            && token_sets[b].len() >= 5
                            && sorted_u64_jaccard(&token_sets[a], &token_sets[b]) >= 0.60;
                        let body_ok = !body_sigs[a].is_empty() && body_sigs[a] == body_sigs[b];
                        if body_ok || emb_ok || tok_ok {
                            union_keep_lower(&mut parent, a, b);
                        }
                    }
                }
            }
        }

        // Pass 2: Pairwise embedding (>= 0.88) and masked token Jaccard (>= 0.78) on remaining roots
        let roots: Vec<usize> = (0..n).filter(|&i| find(&mut parent, i) == i).take(600).collect();
        for ii in 0..roots.len() {
            let i = roots[ii];
            for &j in &roots[(ii + 1)..] {
                if loaded[i].domain == loaded[j].domain || find(&mut parent, i) == find(&mut parent, j) {
                    continue;
                }
                let emb_match = match (&loaded[i].embedding, &loaded[j].embedding) {
                    (Some(ref ea), Some(ref eb)) => cosine_similarity(ea, eb) >= 0.88,
                    _ => false,
                };
                let tok_match = !emb_match
                    && token_sets[i].len() >= 8
                    && token_sets[j].len() >= 8
                    && sorted_u64_jaccard(&token_sets[i], &token_sets[j]) >= 0.78;
                if emb_match || tok_match {
                    union_keep_lower(&mut parent, i, j);
                }
            }
        }

        let mut canonical_mirrors: HashMap<usize, Vec<MirrorLink>> = HashMap::new();
        for i in 0..n {
            let root = find(&mut parent, i);
            if root != i {
                let dom = loaded[i].domain.clone();
                let url = loaded[i].url.clone();
                let list = canonical_mirrors.entry(root).or_default();
                if !list.iter().any(|m| m.domain == dom) {
                    list.push(MirrorLink { domain: dom, url });
                }
            }
        }

        loaded
            .into_iter()
            .enumerate()
            .filter(|(i, _)| find(&mut parent, *i) == *i)
            .map(|(i, row)| {
                let mut mirrors = row.mirrors;
                if let Some(extra) = canonical_mirrors.remove(&i) {
                    for m in extra {
                        if !mirrors.iter().any(|ex| ex.domain == m.domain) {
                            mirrors.push(m);
                        }
                    }
                }
                SearchHit {
                    url: row.url,
                    domain: row.domain,
                    title: redact(&row.title),
                    snippet: redact(&row.snippet_html),
                    content_category: row.content_category,
                    language: row.language,
                    published_at: row.published_at,
                    crawled_at: row.crawled_at,
                    safety_rating: public_label(Some(&row.safety_rating)),
                    is_up: row.is_up,
                    last_seen_at: row.last_seen_at,
                    preview_description: row.preview_description,
                    mirrors,
                }
            })
            .collect()
    } else {
        loaded
            .into_iter()
            .map(|row| SearchHit {
                url: row.url,
                domain: row.domain,
                title: redact(&row.title),
                snippet: redact(&row.snippet_html),
                content_category: row.content_category,
                language: row.language,
                published_at: row.published_at,
                crawled_at: row.crawled_at,
                safety_rating: public_label(Some(&row.safety_rating)),
                is_up: row.is_up,
                last_seen_at: row.last_seen_at,
                preview_description: row.preview_description,
                mirrors: row.mirrors,
            })
            .collect()
    }
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open SQLite database at {}", path.display()))?;
        Self::init_conn(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(SCHEMA_SQL)?;
        Self::ensure_column(&conn, "ransomware_victims", "has_screenshot", "INTEGER NOT NULL DEFAULT 0")?;
        Self::ensure_column(&conn, "ransomware_victims", "detail_fetched_at", "TEXT")?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn ensure_column(conn: &Connection, table: &str, column: &str, col_def: &str) -> Result<()> {
        let exists = {
            let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
            let found = stmt
                .query_map([], |r| r.get::<_, String>(1))?
                .filter_map(|r| r.ok())
                .any(|name| name.eq_ignore_ascii_case(column));
            found
        };
        if !exists {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {col_def};"))?;
        }
        Ok(())
    }

    pub fn is_empty(&self) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM domains", [], |r| r.get(0))?;
        Ok(count == 0)
    }

    pub fn rebuild_tantivy_from_db(&self, tantivy: &TantivyStore) -> Result<usize> {
        let docs = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT id, url, domain, title, body_text, content_category, language, dup_group, keywords_json FROM pages",
            )?;
            let rows = stmt.query_map([], |r| {
                let kw_json: String = r.get(8)?;
                let kws: Vec<String> = serde_json::from_str(&kw_json).unwrap_or_default();
                Ok(IndexedPageDoc {
                    page_id: r.get::<_, i64>(0)? as u64,
                    url: r.get(1)?,
                    domain: r.get(2)?,
                    title: r.get(3)?,
                    body_text: r.get(4)?,
                    content_category: r.get(5)?,
                    language: r.get(6)?,
                    dup_group: r.get(7)?,
                    keywords: kws.join(" "),
                })
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let n = docs.len();
        tantivy.upsert_batch(&docs)?;
        Ok(n)
    }

    pub fn get_stats(&self) -> Result<Value> {
        let conn = self.conn.lock().unwrap();
        let mut domain_count = 0_usize;
        let mut rating_counts: HashMap<String, usize> = HashMap::new();
        let mut verified = 0_usize;
        let mut pending = 0_usize;
        let mut dead = 0_usize;

        {
            let mut stmt = conn.prepare("SELECT safety_rating, discovery_status, is_up FROM domains")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (rating, disc, is_up) = row?;
                domain_count += 1;
                *rating_counts.entry(rating).or_insert(0) += 1;
                if is_up == 0 || disc == "dead" {
                    dead += 1;
                } else if disc == "pending" {
                    pending += 1;
                } else {
                    verified += 1;
                }
            }
        }

        let mut page_count = 0_usize;
        let mut category_counts: HashMap<String, usize> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT p.content_category, d.safety_rating FROM pages p JOIN domains d ON d.host = p.domain",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (cat, _rating) = row?;
                page_count += 1;
                if !cat.is_empty() {
                    *category_counts.entry(cat).or_insert(0) += 1;
                }
            }
        }

        let image_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM media_assets WHERE media_type = 'image' AND safety_rating != 'csam-confirmed'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let video_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM media_assets WHERE media_type = 'video' AND safety_rating != 'csam-confirmed'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);

        Ok(json!({
            "domain_count": domain_count,
            "page_count": page_count,
            "image_count": image_count,
            "video_count": video_count,
            "category_counts": category_counts,
            "rating_counts": rating_counts,
            "discovery_counts": {
                "verified": verified,
                "pending": pending,
                "dead": dead
            }
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn search_pages(
        &self,
        tantivy: &TantivyStore,
        q: Option<&str>,
        category: Option<&str>,
        domain: Option<&str>,
        limit: usize,
        offset: usize,
        semantic: bool,
        homepage_only: bool,
    ) -> Result<Value> {
        if let Some(cat) = category {
            if !VALID_CATEGORIES.contains(cat) {
                let mut valid: Vec<&str> = VALID_CATEGORIES.iter().copied().collect();
                valid.sort_unstable();
                return Ok(json!({
                    "error": format!("invalid category, must be one of {}", serde_json::to_string(&valid).unwrap())
                }));
            }
        }

        let (clone, q_text, err) = split_clone_query(q);
        if let Some(e) = err {
            return Ok(json!({ "error": e }));
        }

        if clone.is_some() && semantic {
            return Ok(json!({
                "error": "clone: cannot be combined with similar-meaning search"
            }));
        }
        if semantic && q.unwrap_or("").trim().is_empty() {
            return Ok(json!({
                "error": "semantic search needs a query term q"
            }));
        }

        let empty_suppressed: HashSet<String> = HashSet::new();

        if semantic {
            let query_vec = embed_text(&q_text);
            let terms: Vec<String> = q_text
                .split_whitespace()
                .map(|s| s.to_lowercase())
                .collect();

            struct Cand {
                score: f32,
                raw: RawPageRow,
            }
            let mut candidates: Vec<Cand> = Vec::new();
            {
                let conn = self.conn.lock().unwrap();
                let mut stmt = conn.prepare(
                    "SELECT p.id, p.url, p.domain, p.title, p.body_text, p.content_category, p.language,
                            p.published_at, p.crawled_at, p.mirrors_json, p.embedding_blob,
                            d.safety_rating, d.is_up, d.last_seen_at, d.preview_description, p.dup_group
                     FROM pages p
                     JOIN domains d ON d.host = p.domain",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, Option<Vec<u8>>>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, i64>(12)?,
                        r.get::<_, String>(13)?,
                        r.get::<_, Option<String>>(14)?,
                        r.get::<_, Option<String>>(15)?,
                    ))
                })?;

                for row in rows {
                    let (
                        url,
                        dom,
                        title,
                        body,
                        cat,
                        lang,
                        pub_at,
                        crawled_at,
                        mirrors_json,
                        emb_blob,
                        rating,
                        is_up,
                        last_seen,
                        preview_desc,
                        dup_group,
                    ) = row?;

                    if let Some(c) = category {
                        if cat != c {
                            continue;
                        }
                    }
                    if let Some(d_filter) = domain {
                        if dom != d_filter {
                            continue;
                        }
                    }

                    let doc_vec = emb_blob
                        .as_deref()
                        .and_then(decode_embedding)
                        .unwrap_or_else(|| embed_text(&format!("{title} {body}")));
                    let sim = cosine_similarity(&query_vec, &doc_vec);
                    if sim <= 0.08 {
                        continue;
                    }

                    let mirrors: Vec<MirrorLink> =
                        serde_json::from_str(&mirrors_json).unwrap_or_default();
                    let body_head: String = body.chars().take(1200).collect();
                    let snippet_html = highlight_terms(&body, &terms);
                    candidates.push(Cand {
                        score: sim,
                        raw: RawPageRow {
                            url,
                            domain: dom,
                            title,
                            body_head,
                            dup_group,
                            content_category: cat,
                            language: lang,
                            published_at: pub_at,
                            crawled_at,
                            mirrors,
                            embedding: Some(doc_vec),
                            safety_rating: rating,
                            is_up: is_up != 0,
                            last_seen_at: last_seen,
                            preview_description: preview_desc,
                            snippet_html,
                        },
                    });
                }
            }

            candidates.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
            if homepage_only {
                let mut domain_idx: HashMap<String, usize> = HashMap::new();
                let mut collapsed: Vec<Cand> = Vec::with_capacity(candidates.len());
                for cand in candidates {
                    if let Some(&idx) = domain_idx.get(&cand.raw.domain) {
                        if is_homepage_url(&cand.raw.url, &cand.raw.domain)
                            && !is_homepage_url(&collapsed[idx].raw.url, &collapsed[idx].raw.domain)
                            && (collapsed[idx].score - cand.score) <= 0.02
                        {
                            collapsed[idx].raw = cand.raw;
                        }
                    } else {
                        domain_idx.insert(cand.raw.domain.clone(), collapsed.len());
                        collapsed.push(cand);
                    }
                }
                candidates = collapsed;
            }
            let raws: Vec<RawPageRow> = candidates.into_iter().map(|c| c.raw).collect();
            let deduped = finalize_search_hits(raws, true);
            let total = deduped.len();
            let results: Vec<SearchHit> = deduped.into_iter().skip(offset).take(limit).collect();

            return Ok(json!({
                "query": q.unwrap_or(""),
                "total": total,
                "count": results.len(),
                "results": results
            }));
        }

        if homepage_only && q_text.trim().is_empty() && clone.is_none() {
            let mut best_by_domain: HashMap<String, ((u8, usize, i64), RawPageRow)> = HashMap::new();
            {
                let conn = self.conn.lock().unwrap();
                let mut stmt = conn.prepare(
                    "SELECT p.id, p.url, p.domain, p.title, p.body_text, p.content_category, p.language,
                            p.published_at, p.crawled_at, p.mirrors_json, p.embedding_blob,
                            d.safety_rating, d.is_up, d.last_seen_at, d.preview_description, p.dup_group
                     FROM pages p
                     JOIN domains d ON d.host = p.domain",
                )?;
                let rows = stmt.query_map([], |r| {
                    let mirrors_json: String = r.get(9)?;
                    let emb_blob: Option<Vec<u8>> = r.get(10)?;
                    let body: String = r.get(4)?;
                    let body_head: String = body.chars().take(1200).collect();
                    Ok((
                        r.get::<_, i64>(0)?,
                        RawPageRow {
                            url: r.get(1)?,
                            domain: r.get(2)?,
                            title: r.get(3)?,
                            body_head,
                            dup_group: r.get(15)?,
                            content_category: r.get(5)?,
                            language: r.get(6)?,
                            published_at: r.get(7)?,
                            crawled_at: r.get(8)?,
                            mirrors: serde_json::from_str(&mirrors_json).unwrap_or_default(),
                            embedding: emb_blob.as_deref().and_then(decode_embedding),
                            safety_rating: r.get(11)?,
                            is_up: r.get::<_, i64>(12)? != 0,
                            last_seen_at: r.get(13)?,
                            preview_description: r.get(14)?,
                            snippet_html: truncate_snippet(&body, 260),
                        },
                    ))
                })?;

                for row in rows {
                    let (id, raw) = row?;
                    if let Some(c) = category {
                        if raw.content_category != c {
                            continue;
                        }
                    }
                    if let Some(d_filter) = domain {
                        if raw.domain != d_filter {
                            continue;
                        }
                    }
                    let rank_key = (
                        if is_homepage_url(&raw.url, &raw.domain) { 0u8 } else { 1u8 },
                        raw.url.len(),
                        id,
                    );
                    let replace = match best_by_domain.get(&raw.domain) {
                        None => true,
                        Some((best_key, _)) => rank_key < *best_key,
                    };
                    if replace {
                        best_by_domain.insert(raw.domain.clone(), (rank_key, raw));
                    }
                }
            }

            let mut selected: Vec<RawPageRow> = best_by_domain.into_values().map(|(_, r)| r).collect();
            selected.sort_by(|a, b| {
                b.is_up
                    .cmp(&a.is_up)
                    .then_with(|| b.last_seen_at.cmp(&a.last_seen_at))
                    .then_with(|| a.url.cmp(&b.url))
            });

            let deduped = finalize_search_hits(selected, true);
            let total = deduped.len();
            let results: Vec<SearchHit> = deduped.into_iter().skip(offset).take(limit).collect();

            return Ok(json!({
                "query": q.unwrap_or(""),
                "total": total,
                "count": results.len(),
                "results": results
            }));
        }

        // Standard Tantivy BM25 search
        let collapse_per_domain = homepage_only && clone.is_none();
        let (fetch_limit, fetch_offset) = if collapse_per_domain {
            (1000, 0)
        } else {
            ((limit + 50).min(200), offset)
        };
        let (total, tantivy_hits) = tantivy.search(
            &q_text,
            category,
            domain,
            clone.as_deref(),
            &empty_suppressed,
            fetch_limit,
            fetch_offset,
        )?;

        let mut loaded: Vec<RawPageRow> = Vec::with_capacity(tantivy_hits.len());
        {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT p.url, p.domain, p.title, p.content_category, p.language,
                        p.published_at, p.crawled_at, p.mirrors_json, p.embedding_blob,
                        d.safety_rating, d.is_up, d.last_seen_at, d.preview_description,
                        p.dup_group, substr(p.body_text, 1, 1200)
                 FROM pages p
                 JOIN domains d ON d.host = p.domain
                 WHERE p.id = ?1",
            )?;
            for th in tantivy_hits {
                if let Some(row) = stmt
                    .query_row(params![th.page_id as i64], |r| {
                        let mirrors_json: String = r.get(7)?;
                        let emb_blob: Option<Vec<u8>> = r.get(8)?;
                        Ok(RawPageRow {
                            url: r.get(0)?,
                            domain: r.get(1)?,
                            title: r.get(2)?,
                            body_head: r.get(14)?,
                            dup_group: r.get(13)?,
                            content_category: r.get(3)?,
                            language: r.get(4)?,
                            published_at: r.get(5)?,
                            crawled_at: r.get(6)?,
                            mirrors: serde_json::from_str(&mirrors_json).unwrap_or_default(),
                            embedding: emb_blob.as_deref().and_then(decode_embedding),
                            safety_rating: r.get(9)?,
                            is_up: r.get::<_, i64>(10)? != 0,
                            last_seen_at: r.get(11)?,
                            preview_description: r.get(12)?,
                            snippet_html: th.snippet_html.clone(),
                        })
                    })
                    .optional()?
                {
                    loaded.push(row);
                }
            }
        }

        if collapse_per_domain {
            let mut domain_pos: HashMap<String, usize> = HashMap::new();
            let mut collapsed: Vec<RawPageRow> = Vec::with_capacity(loaded.len());
            for row in loaded {
                if let Some(&idx) = domain_pos.get(&row.domain) {
                    if is_homepage_url(&row.url, &row.domain)
                        && !is_homepage_url(&collapsed[idx].url, &collapsed[idx].domain)
                    {
                        collapsed[idx] = row;
                    }
                } else {
                    domain_pos.insert(row.domain.clone(), collapsed.len());
                    collapsed.push(row);
                }
            }
            let deduped = finalize_search_hits(collapsed, true);
            let collapsed_total = deduped.len();
            let results: Vec<SearchHit> = deduped.into_iter().skip(offset).take(limit).collect();
            return Ok(json!({
                "query": q.unwrap_or(""),
                "total": collapsed_total,
                "count": results.len(),
                "results": results
            }));
        }

        let results: Vec<SearchHit> = finalize_search_hits(loaded, clone.is_none())
            .into_iter()
            .take(limit)
            .collect();

        Ok(json!({
            "query": q.unwrap_or(""),
            "total": total,
            "count": results.len(),
            "results": results
        }))
    }

    pub fn get_clusters(
        &self,
        min_hosts: usize,
        category: Option<&str>,
        sort: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Value> {
        if let Some(cat) = category {
            if !VALID_CATEGORIES.contains(cat) {
                let mut valid: Vec<&str> = VALID_CATEGORIES.iter().copied().collect();
                valid.sort_unstable();
                return Ok(json!({
                    "error": format!("invalid category, must be one of {}", serde_json::to_string(&valid).unwrap())
                }));
            }
        }
        if offset + limit > 500 {
            return Ok(json!({ "error": "clusters are limited to the first 500" }));
        }

        struct GroupRow {
            domain: String,
            title: String,
            category: String,
            language: String,
            crawled_at: String,
            safety_rating: String,
        }
        let mut by_group: HashMap<String, Vec<GroupRow>> = HashMap::new();
        {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT p.dup_group, p.domain, p.title, p.content_category, p.language, p.crawled_at, d.safety_rating
                 FROM pages p
                 JOIN domains d ON d.host = p.domain
                 WHERE p.dup_group IS NOT NULL AND p.dup_group != ''",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    GroupRow {
                        domain: r.get(1)?,
                        title: r.get(2)?,
                        category: r.get(3)?,
                        language: r.get(4)?,
                        crawled_at: r.get(5)?,
                        safety_rating: r.get(6)?,
                    },
                ))
            })?;

            for row in rows {
                let (grp, item) = row?;
                if let Some(c) = category {
                    if item.category != c {
                        continue;
                    }
                }
                by_group.entry(grp).or_default().push(item);
            }
        }

        let mut clusters: Vec<ClusterSummary> = Vec::new();
        for (id, rows) in by_group {
            let hosts: HashSet<&str> = rows.iter().map(|r| r.domain.as_str()).collect();
            if hosts.len() < min_hosts {
                continue;
            }
            let mut cat_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut safety: BTreeMap<String, usize> = BTreeMap::new();
            let mut last_crawled = String::new();
            for r in &rows {
                *cat_counts.entry(r.category.clone()).or_insert(0) += 1;
                let lbl = public_label(Some(&r.safety_rating)).label.to_string();
                *safety.entry(lbl).or_insert(0) += 1;
                if r.crawled_at > last_crawled {
                    last_crawled = r.crawled_at.clone();
                }
            }
            clusters.push(ClusterSummary {
                id,
                pages: rows.len(),
                hosts: hosts.len(),
                title: redact(&rows[0].title),
                categories: cat_counts
                    .into_iter()
                    .map(|(category, count)| ClusterCategoryCount { category, count })
                    .collect(),
                safety,
                last_crawled,
                language: rows[0].language.clone(),
            });
        }

        clusters.sort_by(|a, b| match sort {
            "pages" => b.pages.cmp(&a.pages),
            "recent" => b.last_crawled.cmp(&a.last_crawled),
            _ => b.hosts.cmp(&a.hosts).then_with(|| b.pages.cmp(&a.pages)),
        });

        let total = clusters.len().min(500);
        let capped = clusters.len() >= 500;
        let sliced: Vec<ClusterSummary> = clusters.into_iter().skip(offset).take(limit).collect();

        Ok(json!({
            "count": sliced.len(),
            "total": total,
            "capped": capped,
            "min_hosts": min_hosts,
            "sort": sort,
            "clusters": sliced
        }))
    }

    pub fn search_entities(
        &self,
        entity_type: &str,
        value: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Value> {
        if !VALID_ENTITY_TYPES.contains(entity_type) {
            let mut valid: Vec<&str> = VALID_ENTITY_TYPES.iter().copied().collect();
            valid.sort_unstable();
            return Ok(json!({
                "error": format!("invalid entity type, must be one of {}", serde_json::to_string(&valid).unwrap())
            }));
        }

        let clean = value.trim();
        if entity_type == "email" {
            let h = hash_email(clean);
            let conn = self.conn.lock().unwrap();
            let row: Option<(String, i64)> = conn
                .query_row(
                    "SELECT first_seen_at, sighting_count FROM breach_hashes WHERE email_hash = ?1",
                    params![h],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            return match row {
                None => Ok(json!({
                    "type": "email",
                    "found": false,
                    "first_seen_at": null,
                    "sighting_count": 0
                })),
                Some((first_seen, count)) => Ok(json!({
                    "type": "email",
                    "found": true,
                    "first_seen_at": first_seen,
                    "sighting_count": count
                })),
            };
        }

        let norm = clean.to_lowercase();
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT p.url, p.title, p.content_category, p.published_at,
                    e.domain, e.entity_type, e.entity_value,
                    e.first_seen_at, e.last_seen_at, e.sighting_count, e.still_present,
                    d.safety_rating, d.is_up, d.last_seen_at
             FROM entities e
             JOIN pages p ON p.id = e.page_id
             JOIN domains d ON d.host = e.domain
             WHERE e.entity_type = ?1 AND e.entity_value_lower = ?2",
        )?;
        let rows = stmt.query_map(params![entity_type, norm], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i64>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, i64>(12)?,
                r.get::<_, String>(13)?,
            ))
        })?;

        let mut matched: Vec<Value> = Vec::new();
        for row in rows {
            let (
                url,
                title,
                cat,
                pub_at,
                dom,
                etype,
                eval,
                efirst,
                elast,
                ecount,
                epresent,
                rating,
                is_up,
                d_last,
            ) = row?;
            matched.push(json!({
                "url": url,
                "title": redact(&title),
                "content_category": cat,
                "published_at": pub_at,
                "domain": dom,
                "safety_rating": public_label(Some(&rating)),
                "is_up": is_up != 0,
                "last_seen_at": d_last,
                "snippet": format!("Matched {}: {}", etype, eval),
                "entity_first_seen_at": efirst,
                "entity_last_seen_at": elast,
                "entity_sighting_count": ecount,
                "entity_still_present": epresent != 0
            }));
        }

        let total = matched.len();
        let sliced: Vec<Value> = matched.into_iter().skip(offset).take(limit).collect();

        Ok(json!({
            "type": entity_type,
            "found": total > 0,
            "total": total,
            "count": sliced.len(),
            "results": sliced
        }))
    }

    pub fn get_recent_cves(&self, limit: usize) -> Result<Value> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT e.entity_value, SUM(e.sighting_count) as mentions, MAX(e.last_seen_at) as latest
             FROM entities e
             JOIN domains d ON d.host = e.domain
             WHERE e.entity_type = 'cve'
             GROUP BY e.entity_value
             ORDER BY latest DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(json!({
                "cve_id": r.get::<_, String>(0)?,
                "mentions": r.get::<_, i64>(1)?,
                "last_seen_at": r.get::<_, String>(2)?
            }))
        })?;
        let cves: Vec<Value> = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({
            "count": cves.len(),
            "cves": cves
        }))
    }

    pub fn get_domain_raw(&self, host: &str) -> Result<Option<DomainRaw>> {
        let clean = host.trim().to_lowercase();
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, String, String, String, i64)> = conn
            .query_row(
                "SELECT host, title, safety_rating, first_seen_at, last_seen_at, is_up
                 FROM domains WHERE host = ?1",
                params![clean],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        let Some((host, title, safety_rating, first_seen_at, last_seen_at, is_up)) = row else {
            return Ok(None);
        };
        let page_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pages WHERE domain = ?1",
            params![host],
            |r| r.get(0),
        )?;
        Ok(Some(DomainRaw {
            host,
            title,
            raw_safety_rating: safety_rating,
            first_seen_at,
            last_seen_at,
            is_up: is_up != 0,
            page_count: page_count as usize,
        }))
    }

    pub fn get_domain_summary(&self, host: &str) -> Result<Option<Value>> {
        let Some(d) = self.get_domain_raw(host)? else {
            return Ok(None);
        };
        Ok(Some(json!({
            "host": d.host,
            "safety_rating": public_label(Some(&d.raw_safety_rating)),
            "title": redact(&d.title),
            "first_seen_at": d.first_seen_at,
            "last_seen_at": d.last_seen_at,
            "is_up": d.is_up,
            "page_count": d.page_count
        })))
    }

    pub fn get_ransomware_victims(
        &self,
        group: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Value> {
        let conn = self.conn.lock().unwrap();
        let mut group_stmt = conn.prepare(
            "SELECT group_name, COUNT(*) as cnt
             FROM ransomware_victims
             GROUP BY group_name
             ORDER BY cnt DESC",
        )?;
        let groups: Vec<GroupCount> = group_stmt
            .query_map([], |r| {
                Ok(GroupCount {
                    group_name: r.get(0)?,
                    victim_count: r.get::<_, i64>(1)? as usize,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let (total, victims): (usize, Vec<RansomwareVictim>) = if let Some(g) = group {
            let total: i64 = conn.query_row(
                "SELECT COUNT(*) FROM ransomware_victims WHERE group_name = ?1",
                params![g],
                |r| r.get(0),
            )?;
            let mut stmt = conn.prepare(
                "SELECT id, group_name, victim_name, discovered_at, description, link, magnet, has_screenshot
                 FROM ransomware_victims
                 WHERE group_name = ?1
                 ORDER BY discovered_at DESC
                 LIMIT ?2 OFFSET ?3",
            )?;
            let list = stmt
                .query_map(params![g, limit as i64, offset as i64], |r| {
                    Ok(RansomwareVictim {
                        id: r.get(0)?,
                        group_name: r.get(1)?,
                        victim_name: redact(&r.get::<_, String>(2)?),
                        discovered_at: r.get(3)?,
                        description: redact(&r.get::<_, String>(4)?),
                        link: r.get(5)?,
                        magnet: r.get(6)?,
                        has_screenshot: r.get::<_, i64>(7)? != 0,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            (total as usize, list)
        } else {
            let total: i64 =
                conn.query_row("SELECT COUNT(*) FROM ransomware_victims", [], |r| r.get(0))?;
            let mut stmt = conn.prepare(
                "SELECT id, group_name, victim_name, discovered_at, description, link, magnet, has_screenshot
                 FROM ransomware_victims
                 ORDER BY discovered_at DESC
                 LIMIT ?1 OFFSET ?2",
            )?;
            let list = stmt
                .query_map(params![limit as i64, offset as i64], |r| {
                    Ok(RansomwareVictim {
                        id: r.get(0)?,
                        group_name: r.get(1)?,
                        victim_name: redact(&r.get::<_, String>(2)?),
                        discovered_at: r.get(3)?,
                        description: redact(&r.get::<_, String>(4)?),
                        link: r.get(5)?,
                        magnet: r.get(6)?,
                        has_screenshot: r.get::<_, i64>(7)? != 0,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            (total as usize, list)
        };

        Ok(json!({
            "total": total,
            "count": victims.len(),
            "victims": victims,
            "groups": groups
        }))
    }

    pub fn upsert_ransomware_victims(
        &self,
        items: &[(String, String, String, String, String, Option<String>)],
    ) -> Result<Vec<RansomwareVictim>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let mut inserted = Vec::new();
        for (group_name, victim_name, discovered_at, description, link, magnet) in items {
            let changed = tx.execute(
                "INSERT OR IGNORE INTO ransomware_victims
                 (group_name, victim_name, discovered_at, description, link, magnet)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![group_name, victim_name, discovered_at, description, link, magnet],
            )?;
            if changed > 0 {
                let id = tx.last_insert_rowid();
                inserted.push(RansomwareVictim {
                    id,
                    group_name: group_name.clone(),
                    victim_name: victim_name.clone(),
                    discovered_at: discovered_at.clone(),
                    description: description.clone(),
                    link: link.clone(),
                    magnet: magnet.clone(),
                    has_screenshot: false,
                });
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    pub fn get_victims_needing_detail(&self, limit: usize) -> Result<Vec<(i64, String, String)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, group_name, victim_name
             FROM ransomware_victims
             WHERE detail_fetched_at IS NULL
             ORDER BY discovered_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn update_ransomware_victim_detail(
        &self,
        victim_id: i64,
        description: Option<&str>,
        link: Option<&str>,
        magnet: Option<&str>,
        has_screenshot: bool,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = now_iso();
        let desc_clean = description.map(str::trim).filter(|s| !s.is_empty());
        let link_clean = link.map(str::trim).filter(|s| !s.is_empty());
        let magnet_clean = magnet.map(str::trim).filter(|s| !s.is_empty());
        conn.execute(
            "UPDATE ransomware_victims
             SET description = COALESCE(?1, description),
                 link = COALESCE(?2, link),
                 magnet = COALESCE(?3, magnet),
                 has_screenshot = CASE WHEN ?4 = 1 THEN 1 ELSE has_screenshot END,
                 detail_fetched_at = ?5
             WHERE id = ?6",
            params![
                desc_clean,
                link_clean,
                magnet_clean,
                if has_screenshot { 1i64 } else { 0i64 },
                now,
                victim_id
            ],
        )?;
        Ok(())
    }

    pub fn upsert_media_assets(
        &self,
        items: &[UpsertMediaInput],
    ) -> Result<Vec<(i64, String, String, Option<String>)>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let now = now_iso();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let mut needs_thumb = Vec::new();

        for item in items {
            tx.execute(
                "INSERT INTO media_assets
                 (media_type, source_kind, page_id, domain, page_url, media_url, poster_url, alt_text, context_text, mime_or_ext, duration_label, safety_rating, content_category, discovered_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(page_url, media_url) DO UPDATE SET
                   alt_text = CASE WHEN excluded.alt_text != '' THEN excluded.alt_text ELSE media_assets.alt_text END,
                   context_text = CASE WHEN excluded.context_text != '' THEN excluded.context_text ELSE media_assets.context_text END,
                   poster_url = COALESCE(excluded.poster_url, media_assets.poster_url),
                   duration_label = COALESCE(excluded.duration_label, media_assets.duration_label),
                   safety_rating = excluded.safety_rating,
                   content_category = excluded.content_category",
                params![
                    item.media_type,
                    item.source_kind,
                    item.page_id,
                    item.domain,
                    item.page_url,
                    item.media_url,
                    item.poster_url,
                    item.alt_text,
                    item.context_text,
                    item.mime_or_ext,
                    item.duration_label,
                    item.safety_rating,
                    item.content_category,
                    now
                ],
            )?;

            let row: Option<(i64, Option<String>)> = tx
                .query_row(
                    "SELECT id, thumb_path FROM media_assets WHERE page_url = ?1 AND media_url = ?2",
                    params![item.page_url, item.media_url],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            if let Some((id, thumb_path)) = row {
                if thumb_path.is_none() && should_cache_media_thumb(&item.safety_rating) {
                    needs_thumb.push((
                        id,
                        item.media_type.clone(),
                        item.media_url.clone(),
                        item.poster_url.clone(),
                    ));
                }
            }
        }

        tx.commit()?;
        Ok(needs_thumb)
    }

    pub fn update_media_thumb(
        &self,
        media_id: i64,
        thumb_path: &str,
        width: Option<u32>,
        height: Option<u32>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE media_assets
             SET thumb_path = ?1,
                 width = COALESCE(?2, width),
                 height = COALESCE(?3, height)
             WHERE id = ?4",
            params![
                thumb_path,
                width.map(|v| v as i64),
                height.map(|v| v as i64),
                media_id
            ],
        )?;
        Ok(())
    }

    pub fn get_media_thumb_record(&self, media_id: i64) -> Result<Option<(String, String)>> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(Option<String>, String)> = conn
            .query_row(
                "SELECT m.thumb_path, COALESCE(d.safety_rating, m.safety_rating)
                 FROM media_assets m
                 LEFT JOIN domains d ON d.host = m.domain
                 WHERE m.id = ?1",
                params![media_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(tp, rating)| tp.map(|p| (p, rating))))
    }

    pub fn search_media(
        &self,
        media_type: &str,
        q: Option<&str>,
        format: Option<&str>,
        source: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Value> {
        let mtype = if media_type == "video" { "video" } else { "image" };
        let clean_fmt = format
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let clean_src = source
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let tokens: Vec<String> = q
            .unwrap_or("")
            .trim()
            .to_lowercase()
            .split_whitespace()
            .filter(|t| !t.is_empty())
            .take(8)
            .map(|s| s.to_string())
            .collect();

        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT m.id, m.media_type, m.source_kind, m.domain, m.page_url, m.media_url,
                    m.poster_url, m.thumb_path, m.alt_text, m.context_text, m.mime_or_ext,
                    m.width, m.height, m.duration_label,
                    COALESCE(d.safety_rating, m.safety_rating),
                    m.content_category, m.discovered_at
             FROM media_assets m
             LEFT JOIN domains d ON d.host = m.domain
             WHERE m.media_type = ?1
               AND COALESCE(d.safety_rating, m.safety_rating) != 'csam-confirmed'
             ORDER BY m.discovered_at DESC
             LIMIT 800",
        )?;

        let rows = stmt.query_map(params![mtype], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, Option<i64>>(11)?,
                r.get::<_, Option<i64>>(12)?,
                r.get::<_, Option<String>>(13)?,
                r.get::<_, String>(14)?,
                r.get::<_, String>(15)?,
                r.get::<_, String>(16)?,
            ))
        })?;

        let mut format_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut source_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut scored: Vec<(i32, MediaHit)> = Vec::new();

        for row in rows {
            let (
                id,
                mt,
                sk,
                domain,
                page_url,
                media_url,
                poster_url,
                thumb_path,
                alt_text,
                context_text,
                mime_or_ext,
                width,
                height,
                duration_label,
                raw_rating,
                content_category,
                discovered_at,
            ) = row?;

            let alt_low = alt_text.to_lowercase();
            let ctx_low = context_text.to_lowercase();
            let url_low = media_url.to_lowercase();
            let dom_low = domain.to_lowercase();
            let cat_low = content_category.to_lowercase();
            let fmt_low = mime_or_ext.to_lowercase();

            let mut score = 0_i32;
            if !tokens.is_empty() {
                let mut all_matched = true;
                for tok in &tokens {
                    let mut tok_score = 0_i32;
                    if alt_low.contains(tok) {
                        tok_score += 5;
                    }
                    if url_low.contains(tok) {
                        tok_score += 3;
                    }
                    if ctx_low.contains(tok) {
                        tok_score += 2;
                    }
                    if dom_low.contains(tok) || cat_low.contains(tok) || fmt_low == *tok {
                        tok_score += 1;
                    }
                    if tok_score == 0 {
                        all_matched = false;
                        break;
                    }
                    score += tok_score;
                }
                if !all_matched {
                    continue;
                }
            }

            if !fmt_low.is_empty() {
                *format_counts.entry(fmt_low.clone()).or_insert(0) += 1;
            }
            *source_counts.entry(sk.to_lowercase()).or_insert(0) += 1;

            if let Some(ref f) = clean_fmt {
                if &fmt_low != f {
                    continue;
                }
            }
            if let Some(ref s) = clean_src {
                if sk.to_lowercase() != *s {
                    continue;
                }
            }

            let thumb_url = if thumb_path.is_some() && should_cache_media_thumb(&raw_rating) {
                Some(format!("/api/media/thumb/{id}"))
            } else {
                None
            };

            scored.push((
                score,
                MediaHit {
                    id,
                    media_type: mt,
                    source_kind: sk,
                    domain,
                    page_url,
                    media_url,
                    poster_url,
                    thumb_url,
                    alt_text: redact(&alt_text),
                    context_text: redact(&context_text),
                    mime_or_ext,
                    width,
                    height,
                    duration_label,
                    safety_rating: public_label(Some(&raw_rating)),
                    content_category,
                    discovered_at,
                },
            ));
        }

        if !tokens.is_empty() {
            scored.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| b.1.discovered_at.cmp(&a.1.discovered_at))
            });
        }

        let total = scored.len();
        let results: Vec<MediaHit> = scored
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(_, hit)| hit)
            .collect();

        Ok(json!({
            "media_type": mtype,
            "query": q.unwrap_or(""),
            "total": total,
            "count": results.len(),
            "formats": format_counts,
            "sources": source_counts,
            "results": results
        }))
    }

    pub fn get_telegram_channels(&self) -> Result<Value> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT channel, COUNT(*) as cnt, MAX(posted_at) as latest
             FROM telegram_posts
             GROUP BY channel
             ORDER BY latest DESC",
        )?;
        let channels: Vec<TelegramChannelInfo> = stmt
            .query_map([], |r| {
                Ok(TelegramChannelInfo {
                    channel: r.get(0)?,
                    post_count: r.get::<_, i64>(1)? as usize,
                    latest_at: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({
            "window_days": 7,
            "count": channels.len(),
            "channels": channels
        }))
    }

    pub fn get_telegram_posts(
        &self,
        channel: Option<&str>,
        q: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Value> {
        let clean_channel = channel.map(|s| s.to_lowercase());
        let clean_q = q.map(|s| s.trim().to_lowercase()).unwrap_or_default();
        let cutoff = (Utc::now() - Duration::days(7)).to_rfc3339();

        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, channel, posted_at, url, snippet, lang, translation
             FROM telegram_posts
             ORDER BY posted_at DESC",
        )?;
        let all_rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut filtered: Vec<TelegramPost> = Vec::new();
        for (id, ch, posted_at, url, snippet, lang, translation) in all_rows {
            if let Some(ref c) = clean_channel {
                if &ch != c {
                    continue;
                }
            }
            if !clean_q.is_empty() {
                let hay = format!(
                    "{ch} {snippet} {}",
                    translation.as_deref().unwrap_or("")
                )
                .to_lowercase();
                if !hay.contains(&clean_q) {
                    continue;
                }
            }
            filtered.push(TelegramPost {
                id,
                channel: ch,
                older: posted_at < cutoff,
                posted_at,
                url,
                snippet: redact(&snippet),
                lang,
                translation,
            });
        }

        let total = filtered.len();
        let posts: Vec<TelegramPost> = filtered.into_iter().skip(offset).take(limit).collect();

        Ok(json!({
            "window_days": 7,
            "channel": clean_channel,
            "query": q.map(|s| s.trim()).filter(|s| !s.is_empty()),
            "total": total,
            "count": posts.len(),
            "posts": posts
        }))
    }

    pub fn upsert_telegram_posts(
        &self,
        posts: &[(String, String, String, Option<String>, String)],
    ) -> Result<usize> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let mut count = 0_usize;
        for (channel, external_id, posted_at, url, snippet) in posts {
            let changed = tx.execute(
                "INSERT OR IGNORE INTO telegram_posts
                 (channel, external_id, posted_at, url, snippet)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![channel, external_id, posted_at, url, snippet],
            )?;
            count += changed;
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn purge_old_telegram_posts(&self, max_age_days: i64) -> Result<usize> {
        let cutoff = (Utc::now() - Duration::days(max_age_days)).to_rfc3339();
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute(
            "DELETE FROM telegram_posts WHERE posted_at < ?1",
            params![cutoff],
        )?;
        Ok(deleted)
    }

    pub fn get_marketplace_trends(&self, domain: Option<&str>) -> Result<Value> {
        let conn = self.conn.lock().unwrap();
        let sql = if domain.is_some() {
            "SELECT m.domain, m.currency, COUNT(*), AVG(m.amount), MIN(m.amount), MAX(m.amount)
             FROM marketplace_prices m
             JOIN domains d ON d.host = m.domain
             WHERE m.domain = ?1
             GROUP BY m.domain, m.currency
             ORDER BY COUNT(*) DESC"
        } else {
            "SELECT m.domain, m.currency, COUNT(*), AVG(m.amount), MIN(m.amount), MAX(m.amount)
             FROM marketplace_prices m
             JOIN domains d ON d.host = m.domain
             GROUP BY m.domain, m.currency
             ORDER BY COUNT(*) DESC"
        };
        let mut stmt = conn.prepare(sql)?;
        let trends: Vec<MarketplaceTrend> = if let Some(dom) = domain {
            stmt.query_map(params![dom], |r| {
                Ok(MarketplaceTrend {
                    domain: r.get(0)?,
                    currency: r.get(1)?,
                    count: r.get::<_, i64>(2)? as usize,
                    avg_price: r.get(3)?,
                    min_price: r.get(4)?,
                    max_price: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            stmt.query_map([], |r| {
                Ok(MarketplaceTrend {
                    domain: r.get(0)?,
                    currency: r.get(1)?,
                    count: r.get::<_, i64>(2)? as usize,
                    avg_price: r.get(3)?,
                    min_price: r.get(4)?,
                    max_price: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };

        Ok(json!({
            "count": trends.len(),
            "trends": trends
        }))
    }

    pub fn check_breach(&self, email: &str) -> Result<Value> {
        let clean = email.trim().to_lowercase();
        if clean.is_empty() || !clean.contains('@') {
            return Ok(json!({ "error": "provide a valid email address" }));
        }
        let h = hash_email(&clean);
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, i64)> = conn
            .query_row(
                "SELECT first_seen_at, last_seen_at, sighting_count
                 FROM breach_hashes WHERE email_hash = ?1",
                params![h],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((first_seen_at, last_seen_at, sighting_count)) = row else {
            return Ok(json!({ "found": false, "sighting_count": 0 }));
        };

        let age_days = DateTime::parse_from_rfc3339(&last_seen_at)
            .map(|dt| (Utc::now() - dt.with_timezone(&Utc)).num_days())
            .unwrap_or(999);

        let confidence = if sighting_count >= 3 {
            "High"
        } else if sighting_count >= 2 || age_days <= 30 {
            "Medium"
        } else {
            "Low"
        };

        Ok(json!({
            "found": true,
            "first_seen_at": first_seen_at,
            "last_seen_at": last_seen_at,
            "sighting_count": sighting_count,
            "confidence": confidence
        }))
    }

    pub fn subscribe_digest(&self, email: &str) -> Result<Value> {
        let clean = email.trim().to_lowercase();
        if clean.len() > 254 || !STRICT_EMAIL_RE.is_match(&clean) {
            return Ok(json!({ "error": "provide a valid email address" }));
        }
        let token = random_token(18);
        let now = now_iso();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO digest_subscriptions (email, unsubscribe_token, active, subscribed_at)
             VALUES (?1, ?2, 1, ?3)
             ON CONFLICT(email) DO UPDATE SET unsubscribe_token = excluded.unsubscribe_token, active = 1, subscribed_at = excluded.subscribed_at",
            params![clean, token, now],
        )?;
        Ok(json!({
            "subscribed": true,
            "unsubscribe_token": token
        }))
    }

    pub fn unsubscribe_digest(&self, token: &str) -> Result<Value> {
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE digest_subscriptions SET active = 0 WHERE unsubscribe_token = ?1 AND active = 1",
            params![token],
        )?;
        Ok(json!({ "removed": updated > 0 }))
    }

    pub fn create_watchlist(&self, keyword: &str, webhook_url: &str) -> Result<Value> {
        let clean_kw = keyword.trim();
        let clean_webhook = webhook_url.trim();
        if clean_kw.len() < 2 || clean_kw.len() > 200 {
            return Ok(json!({ "error": "keyword must be 2–200 chars" }));
        }
        if !clean_webhook.starts_with("https://") && !clean_webhook.starts_with("http://") {
            return Ok(json!({ "error": "webhook_url must start with https://" }));
        }
        let re = match Regex::new(&format!("(?i){clean_kw}")) {
            Ok(r) => r,
            Err(_) => return Ok(json!({ "error": "invalid regular expression in keyword" })),
        };

        let token = random_token(18);
        let now = now_iso();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO watchlists (keyword, webhook_url, unsubscribe_token, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![clean_kw, clean_webhook, token, now],
        )?;
        let id = conn.last_insert_rowid();

        let mut stmt = conn.prepare("SELECT victim_name, description FROM ransomware_victims")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut retro_matches = 0_usize;
        for row in rows {
            let (name, desc) = row?;
            if re.is_match(&name) || re.is_match(&desc) {
                retro_matches += 1;
            }
        }

        Ok(json!({
            "id": id,
            "keyword": clean_kw,
            "unsubscribe_token": token,
            "retro_hunt_matches": retro_matches
        }))
    }

    pub fn delete_watchlist(&self, token: &str) -> Result<Value> {
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute(
            "DELETE FROM watchlists WHERE unsubscribe_token = ?1",
            params![token],
        )?;
        Ok(json!({ "removed": deleted > 0 }))
    }

    pub fn list_watchlists(&self) -> Result<Vec<WatchlistRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, keyword, webhook_url FROM watchlists")?;
        let rows = stmt.query_map([], |r| {
            Ok(WatchlistRow {
                id: r.get(0)?,
                keyword: r.get(1)?,
                webhook_url: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn create_report(&self, host: &str, reason: &str) -> Result<Value> {
        let clean_host = host.trim();
        let clean_reason = reason.trim();
        if clean_host.is_empty() || clean_reason.is_empty() || clean_reason.len() > 2000 {
            return Ok(json!({ "error": "provide a host and a reason (max 2000 chars)" }));
        }
        let now = now_iso();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO site_reports (host, reason, status, reported_at)
             VALUES (?1, ?2, 'pending', ?3)",
            params![clean_host, clean_reason, now],
        )?;
        let id = conn.last_insert_rowid();
        Ok(json!({
            "id": id,
            "status": "pending"
        }))
    }

    pub fn get_pending_reports(&self) -> Result<Vec<SiteReport>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, host, reason, status, reported_at, resolved_at, resolution_note
             FROM site_reports
             WHERE status = 'pending'
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(SiteReport {
                id: r.get(0)?,
                host: r.get(1)?,
                reason: r.get(2)?,
                status: r.get(3)?,
                reported_at: r.get(4)?,
                resolved_at: r.get(5)?,
                resolution_note: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn resolve_report(
        &self,
        report_id: i64,
        note: &str,
        override_rating: Option<&str>,
    ) -> Result<Value> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let host: Option<String> = tx
            .query_row(
                "SELECT host FROM site_reports WHERE id = ?1",
                params![report_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(host) = host else {
            return Ok(json!({ "error": "report not found" }));
        };
        let now = now_iso();
        tx.execute(
            "UPDATE site_reports SET status = 'resolved', resolved_at = ?1, resolution_note = ?2 WHERE id = ?3",
            params![now, note, report_id],
        )?;
        if let Some(rating) = override_rating {
            tx.execute(
                "UPDATE domains SET safety_rating = ?1 WHERE host = ?2",
                params![rating, host],
            )?;
        }
        tx.commit()?;
        Ok(json!({ "resolved": true }))
    }

    pub fn create_verification_claim(&self, host: &str) -> Result<Value> {
        let clean_host = host.trim().to_lowercase();
        if !clean_host.ends_with(".onion") {
            return Ok(json!({ "error": "provide a .onion host" }));
        }
        let verify_token = format!("darknyx-verify-{}", random_hex(12));
        let now = now_iso();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO verification_claims (host, token, status, created_at)
             VALUES (?1, ?2, 'pending', ?3)",
            params![clean_host, verify_token, now],
        )?;
        let id = conn.last_insert_rowid();
        Ok(json!({
            "id": id,
            "token": verify_token,
            "instructions": format!(
                "Add the text '{}' anywhere on your site's homepage. It's checked against already-crawled pages on the next scheduled crawl pass (roughly every 12 hours), not instantly.",
                verify_token
            )
        }))
    }

    pub fn get_verification_status(&self, host: &str) -> Result<Option<Value>> {
        let clean_host = host.trim().to_lowercase();
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT host, status, created_at FROM verification_claims
                 WHERE host = ?1 ORDER BY id DESC LIMIT 1",
                params![clean_host],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(row.map(|(host, status, created_at)| {
            json!({
                "host": host,
                "status": status,
                "created_at": created_at
            })
        }))
    }

    pub fn list_pending_verifications(&self) -> Result<Vec<PendingVerification>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, host, token FROM verification_claims WHERE status = 'pending'",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(PendingVerification {
                id: r.get(0)?,
                host: r.get(1)?,
                token: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn mark_verification_verified(&self, claim_id: i64, host: &str) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE verification_claims SET status = 'verified' WHERE id = ?1",
            params![claim_id],
        )?;
        tx.execute(
            "UPDATE domains SET safety_rating = 'legitimate' WHERE host = ?1",
            params![host],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_transparency_stats(&self) -> Result<Value> {
        let conn = self.conn.lock().unwrap();
        let resolved_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM site_reports WHERE status = 'resolved'",
            [],
            |r| r.get(0),
        )?;
        let pending_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM site_reports WHERE status = 'pending'",
            [],
            |r| r.get(0),
        )?;
        let verified_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM verification_claims WHERE status = 'verified'",
            [],
            |r| r.get(0),
        )?;
        let mut stmt = conn.prepare("SELECT safety_rating FROM domains")?;
        let mut rating_breakdown: HashMap<String, usize> = HashMap::new();
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            let rating = row?;
            *rating_breakdown.entry(rating).or_insert(0) += 1;
        }
        Ok(json!({
            "reports_resolved_last_30d": resolved_count,
            "reports_pending": pending_count,
            "verifications_approved": verified_count,
            "rating_breakdown": rating_breakdown
        }))
    }

    pub fn list_known_domains(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT host FROM domains")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn mark_domain_up_status(&self, host: &str, is_up: bool) -> Result<()> {
        let now = now_iso();
        let conn = self.conn.lock().unwrap();
        if is_up {
            conn.execute(
                "UPDATE domains SET is_up = 1, last_seen_at = ?1, discovery_status = 'verified' WHERE host = ?2",
                params![now, host],
            )?;
        } else {
            conn.execute(
                "UPDATE domains SET is_up = 0, discovery_status = 'dead' WHERE host = ?1",
                params![host],
            )?;
        }
        Ok(())
    }

    pub fn purge_dead_domains(&self, tantivy: &TantivyStore, max_offline_days: i64) -> Result<usize> {
        if max_offline_days <= 0 {
            return Ok(0);
        }
        let cutoff = Utc::now() - Duration::days(max_offline_days);

        let hosts_to_delete: Vec<String> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT host, last_seen_at
                 FROM domains
                 WHERE is_up = 0",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut expired = Vec::new();
            for row in rows {
                let (host, last_seen_at) = row?;
                if let Ok(dt) = DateTime::parse_from_rfc3339(&last_seen_at) {
                    if dt.with_timezone(&Utc) < cutoff {
                        expired.push(host);
                    }
                }
            }
            expired
        };

        if hosts_to_delete.is_empty() {
            return Ok(0);
        }

        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;
            for host in &hosts_to_delete {
                tx.execute("DELETE FROM media_assets WHERE domain = ?1", params![host])?;
                tx.execute("DELETE FROM domains WHERE host = ?1", params![host])?;
            }
            tx.commit()?;
        }

        tantivy.delete_domains(&hosts_to_delete)?;
        Ok(hosts_to_delete.len())
    }

    pub fn register_seed_domain(&self, host: &str) -> Result<()> {
        let now = now_iso();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO domains (host, title, safety_rating, first_seen_at, last_seen_at, is_up, discovery_status)
             VALUES (?1, ?1, 'unrated', ?2, ?2, 1, 'pending')",
            params![host, now],
        )?;
        Ok(())
    }

    pub fn upsert_crawled_page(&self, input: UpsertPageInput) -> Result<IndexedPageDoc> {
        let now = now_iso();
        let embedding = embed_text(&format!("{} {}", input.title, input.body_text));
        let emb_blob = encode_embedding(&embedding);
        let mirrors_json = serde_json::to_string(&input.mirrors)?;
        let keywords_json = serde_json::to_string(&input.keywords)?;
        let keywords_joined = input.keywords.join(" ");

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        // Operator-confirmed verified ratings are never overwritten by a later crawl
        tx.execute(
            "INSERT INTO domains (host, title, safety_rating, first_seen_at, last_seen_at, is_up, discovery_status)
             VALUES (?1, ?2, ?3, ?4, ?4, 1, ?5)
             ON CONFLICT(host) DO UPDATE SET
               title = CASE WHEN domains.title = '' OR domains.title = domains.host THEN excluded.title ELSE domains.title END,
               last_seen_at = excluded.last_seen_at,
               is_up = 1,
               discovery_status = 'verified',
               safety_rating = CASE
                 WHEN domains.safety_rating = 'legitimate' THEN domains.safety_rating
                 WHEN domains.safety_rating = 'unrated' THEN excluded.safety_rating
                 ELSE domains.safety_rating
               END",
            params![
                input.domain,
                input.title,
                input.safety_rating,
                now,
                input.discovery_status
            ],
        )?;

        tx.execute(
            "INSERT INTO pages (url, domain, title, body_text, content_category, language, published_at, crawled_at, dup_group, mirrors_json, keywords_json, embedding_blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(url) DO UPDATE SET
               title = excluded.title,
               body_text = excluded.body_text,
               content_category = excluded.content_category,
               language = excluded.language,
               crawled_at = excluded.crawled_at,
               dup_group = excluded.dup_group,
               mirrors_json = excluded.mirrors_json,
               keywords_json = excluded.keywords_json,
               embedding_blob = excluded.embedding_blob",
            params![
                input.url,
                input.domain,
                input.title,
                input.body_text,
                input.content_category,
                input.language,
                now,
                input.dup_group,
                mirrors_json,
                keywords_json,
                emb_blob
            ],
        )?;

        let page_id: i64 =
            tx.query_row("SELECT id FROM pages WHERE url = ?1", params![input.url], |r| {
                r.get(0)
            })?;

        for ent in &input.entities {
            let norm = ent.entity_value.to_lowercase();
            tx.execute(
                "INSERT INTO entities (page_id, domain, entity_type, entity_value, entity_value_lower, first_seen_at, last_seen_at, sighting_count, still_present)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 1, 1)
                 ON CONFLICT(page_id, entity_type, entity_value_lower) DO UPDATE SET
                   last_seen_at = excluded.last_seen_at,
                   sighting_count = entities.sighting_count + 1,
                   still_present = 1",
                params![page_id, input.domain, ent.entity_type, ent.entity_value, norm, now],
            )?;
        }

        for h in &input.email_hashes {
            tx.execute(
                "INSERT INTO breach_hashes (email_hash, first_seen_at, last_seen_at, sighting_count)
                 VALUES (?1, ?2, ?2, 1)
                 ON CONFLICT(email_hash) DO UPDATE SET
                   last_seen_at = excluded.last_seen_at,
                   sighting_count = breach_hashes.sighting_count + 1",
                params![h, now],
            )?;
        }

        if !input.prices.is_empty() {
            tx.execute("DELETE FROM marketplace_prices WHERE page_id = ?1", params![page_id])?;
            for p in &input.prices {
                tx.execute(
                    "INSERT INTO marketplace_prices (page_id, domain, currency, amount, recorded_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![page_id, input.domain, p.currency, p.amount, now],
                )?;
            }
        }

        tx.commit()?;

        Ok(IndexedPageDoc {
            page_id: page_id as u64,
            url: input.url,
            domain: input.domain,
            title: input.title,
            body_text: input.body_text,
            content_category: input.content_category,
            language: input.language,
            dup_group: input.dup_group,
            keywords: keywords_joined,
        })
    }

    pub fn seed_demo(&self, tantivy: &TantivyStore) -> Result<()> {
        let now = Utc::now();
        let hours_ago = |h: i64| (now - Duration::hours(h)).to_rfc3339();
        let days_ago = |d: i64| (now - Duration::days(d)).to_rfc3339();

        let seed_domains = vec![
            ("ddg7wx34l2k6q9z4a2m5r8x7p3n6v2b4c8d9e1f2g3h4j5k6l7m8n9o.onion", "DuckDuckGo Onion Search Mirror", "legitimate", 180, 2, true, "verified", Some("Clean search interface on light canvas with privacy policy link.")),
            ("protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion", "Proton Mail Official Onion Portal", "legitimate", 240, 1, true, "verified", Some("Encrypted email sign-in portal with PGP verification notice.")),
            ("torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion", "Dread Security & OpSec Community Forum", "forum", 120, 4, true, "verified", Some("Threaded discussion board covering Tor hardening, PGP verification, and market advisories.")),
            ("nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "Nexus Digital Goods & Escrow Bazaar", "illicit-marketplace", 65, 6, true, "verified", Some("Multi-vendor marketplace displaying Monero escrow listings and vendor PGP keys.")),
            ("leakvault4p9m2k7r5x8z1c3v6b9n2m4k7j5h8g2f4d6s9a1q3w5e7.onion", "CorpDump Archive — Q3 Credential & Database Leaks", "confirmed-leak", 32, 3, true, "verified", Some("Index of breached corporate SQL dumps, employee directories, and API tokens.")),
            ("lockbit7z9x4c2v8b6n1m3k5j7h9g2f4d6s8a1q3w5e7r9t2y4u6i8.onion", "LockBit Threat Blog & Disclosure Mirrors", "confirmed-leak", 90, 5, true, "verified", Some("Countdown timers and extortion disclosure posts listing victim organizations.")),
            ("cardzone5w8e2r4t6y9u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion", "CardZone Fullz & BIN Verification Shop", "fraud-risk", 45, 11, false, "dead", Some("Automated carding storefront with balance checker and BTC/XMR top-up.")),
            ("xmrswap3q7w9e2r4t6y8u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion", "ZeroTrace Monero & Bitcoin CoinJoin Mixer", "exit-scam-suspect", 28, 14, true, "verified", Some("Non-custodial swap claim page with several unverified clone mirrors.")),
            ("exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion", "ZeroDay Broker — Enterprise RCE & VPN Access", "hacking-services-risk", 50, 8, true, "verified", Some("Listings referencing recent Fortinet, Ivanti, and Exchange CVEs with escrow.")),
            ("breachhub6n2m4k8j1h3g5f7d9s2a4q6w8e1r3t5y7u9i2o4p6a8s1d3.onion", "BreachHub — Threat Intel & Stealer Logs Forum", "confirmed-leak", 41, 7, true, "verified", Some("Forum section sharing RedLine/Lumma stealer log previews and domain lists.")),
            ("clonephish1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4.onion", "Tor Hosting — Default Parked Wallet Kit", "phishing-clone-suspect", 15, 9, true, "verified", Some("Generic cloned webmail/wallet seed login template deployed across multiple hosts.")),
            ("clonephish2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5.onion", "Tor Hosting — Default Parked Wallet Kit", "phishing-clone-suspect", 14, 10, true, "verified", Some("Identical cloned wallet seed phishing page.")),
            ("clonephish3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6.onion", "Tor Hosting — Default Parked Wallet Kit", "phishing-clone-suspect", 12, 12, false, "dead", Some("Identical cloned wallet seed phishing page.")),
            ("propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion", "ProPublica Investigative Journalism Onion", "legitimate", 310, 3, true, "verified", Some("Public-interest newsroom mirror accessible over Tor.")),
            ("parkednode1a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f.onion", "OnionHost v3 — Default Parking Page", "unrated", 20, 4, true, "pending", Some("Standard web server default landing page.")),
            ("parkednode2b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a.onion", "OnionHost v3 — Default Parking Page", "unrated", 19, 6, true, "pending", Some("Standard web server default landing page.")),
            ("parkednode3c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b.onion", "OnionHost v3 — Default Parking Page", "unrated", 18, 8, false, "pending", Some("Standard web server default landing page.")),
            ("csamxample9z9x9c9v9b9n9m9k9j9h9g9f9d9s9a9q9w9e9r9t9ab.onion", "Flagged CSAM Domain Listing", "csam-confirmed", 10, 20, false, "dead", None),
        ];

        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;

            for (host, title, rating, d_ago, h_ago, up, disc, pdesc) in &seed_domains {
                tx.execute(
                    "INSERT OR IGNORE INTO domains (host, title, safety_rating, first_seen_at, last_seen_at, is_up, discovery_status, preview_description)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![host, title, rating, days_ago(*d_ago), hours_ago(*h_ago), if *up { 1 } else { 0 }, disc, pdesc],
                )?;
            }

            let nexus_mirrors = serde_json::to_string(&vec![MirrorLink {
                domain: "nexusmkt2mirror99887766554433221100aabbccddeeff11223344.onion".to_string(),
                url: "http://nexusmkt2mirror99887766554433221100aabbccddeeff11223344.onion/listings/monero-escrow".to_string(),
            }])?;

            let pages: Vec<(&str, &str, &str, &str, &str, i64, i64, Option<&str>, String, Vec<&str>)> = vec![
                ("http://ddg7wx34l2k6q9z4a2m5r8x7p3n6v2b4c8d9e1f2g3h4j5k6l7m8n9o.onion/", "ddg7wx34l2k6q9z4a2m5r8x7p3n6v2b4c8d9e1f2g3h4j5k6l7m8n9o.onion", "DuckDuckGo Onion Search — Privacy Simplified", "DuckDuckGo hidden service search interface over Tor. No tracking, no search history logging, and encrypted connection verification via official onion address.", "legitimate-mirror", 30, 2, None, "[]".into(), vec!["search", "privacy", "tor", "onion", "duckduckgo", "verified"]),
                ("http://protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion/login", "protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion", "Proton Mail — Encrypted Email Onion Service", "Official Proton Mail Tor hidden service for end-to-end encrypted email access, PGP key management, and two-factor hardware key authentication.", "legitimate-mirror", 22, 1, None, "[]".into(), vec!["email", "proton", "pgp", "encryption", "security", "privacy"]),
                ("http://propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion/", "propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion", "ProPublica — Investigative Journalism & SecureDrop", "Independent investigative journalism covering cybersecurity, corporate accountability, and SecureDrop whistleblowing instructions over Tor Browser.", "legitimate-mirror", 10, 3, None, "[]".into(), vec!["news", "journalism", "securedrop", "whistleblower", "research"]),
                ("http://torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion/d/opsec/pgpkey-guide", "torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion", "Dread /d/OpSec — Verifying Onion Mirrors & PGP Signatures", "Community guide explaining how to verify signed mirror lists with GPG, detect exit-scam phishing clones, and configure Tor Browser security level to Safest.", "forum", 5, 4, None, "[]".into(), vec!["opsec", "pgp", "tor", "mirrors", "phishing", "forum", "security"]),
                ("http://nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion/listings/monero-escrow", "nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "Nexus Bazaar — Vendor Directory & Monero Multi-Sig Escrow", "Marketplace index listing digital goods, counterfeit documents, and hardware security keys. Accepts XMR and BTC multisig escrow; active mirror verification required.", "marketplace", 4, 6, Some("a1b2c3d4e5f60718"), nexus_mirrors, vec!["marketplace", "monero", "xmr", "btc", "escrow", "vendor", "counterfeit"]),
                ("http://leakvault4p9m2k7r5x8z1c3v6b9n2m4k7j5h8g2f4d6s9a1q3w5e7.onion/dumps/q3-saas-breach", "leakvault4p9m2k7r5x8z1c3v6b9n2m4k7j5h8g2f4d6s9a1q3w5e7.onion", "CorpDump Archive — Q3 SaaS Customer & Employee Export", "Leaked CSV sample containing corporate contacts such as j.miller@acme-corp.org and support phone +1-415-555-0194 alongside hashed credentials and AWS key fragments.", "leak-dump", 3, 3, None, "[]".into(), vec!["leak", "breach", "credentials", "database", "sql", "dump", "email"]),
                ("http://lockbit7z9x4c2v8b6n1m3k5j7h9g2f4d6s8a1q3w5e7r9t2y4u6i8.onion/posts/meridian-logistics", "lockbit7z9x4c2v8b6n1m3k5j7h9g2f4d6s8a1q3w5e7r9t2y4u6i8.onion", "LockBit Disclosure — Meridian Freight & Logistics (420 GB)", "Ransomware leak post claiming 420 GB of internal finance records, HR payroll spreadsheets, and Active Directory backups exfiltrated prior to encryption.", "ransomware", 2, 5, None, "[]".into(), vec!["ransomware", "lockbit", "extortion", "leak", "victim", "logistics"]),
                ("http://cardzone5w8e2r4t6y9u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion/catalog", "cardzone5w8e2r4t6y9u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion", "CardZone — Automated Fullz, CVV & BIN Storefront", "Automated carding shop advertising high-balance BINs, SSN/DOB records (sample 123-45-6789), and Bitcoin deposit addresses with instant balance check claims.", "carding", 9, 11, None, "[]".into(), vec!["carding", "fraud", "bin", "cvv", "bitcoin", "btc"]),
                ("http://xmrswap3q7w9e2r4t6y8u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion/", "xmrswap3q7w9e2r4t6y8u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion", "ZeroTrace Instant BTC-to-XMR CoinJoin & Mixing Service", "Non-KYC cryptocurrency mixer advertising zero-log Bitcoin tumbling and instant Monero liquidity pools. Multiple community warnings cite withheld withdrawals.", "crypto-services", 6, 14, None, "[]".into(), vec!["crypto", "bitcoin", "btc", "monero", "xmr", "mixer", "swap"]),
                ("http://exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion/threads/cve-2026-21904", "exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion", "ZeroDay Broker — CVE-2026-21904 Edge VPN Pre-Auth RCE", "Threat actor offering proof-of-concept exploit chain targeting CVE-2026-21904 and CVE-2025-48312 SSL VPN appliances for Monero escrow.", "hacking-services", 1, 8, None, "[]".into(), vec!["cve", "exploit", "rce", "vpn", "hacking", "zeroday", "xmr"]),
                ("http://breachhub6n2m4k8j1h3g5f7d9s2a4q6w8e1r3t5y7u9i2o4p6a8s1d3.onion/stealer-logs", "breachhub6n2m4k8j1h3g5f7d9s2a4q6w8e1r3t5y7u9i2o4p6a8s1d3.onion", "BreachHub — Infostealer Session Logs & Corporate SSO Access", "Forum thread indexing fresh LummaC2 and RedLine stealer archives, browser session cookies, and Telegram bot endpoints for distribution.", "breach-forum", 2, 7, None, "[]".into(), vec!["breach", "forum", "stealer", "logs", "cookies", "telegram"]),
                ("http://clonephish1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4.onion/wallet-restore", "clonephish1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4.onion", "Tor Wallet Recovery — Enter 12-Word Mnemonic Seed Phrase", "Urgent wallet verification notice claiming your Electrum or Bitcoin wallet requires immediate seed phrase synchronization to avoid fund lock.", "fraud", 5, 9, Some("f4e3d2c1b0a98765"), "[]".into(), vec!["phishing", "fraud", "wallet", "seed", "bitcoin", "clone"]),
                ("http://clonephish2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5.onion/wallet-restore", "clonephish2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5.onion", "Tor Wallet Recovery — Enter 12-Word Mnemonic Seed Phrase", "Urgent wallet verification notice claiming your Electrum or Bitcoin wallet requires immediate seed phrase synchronization to avoid fund lock.", "fraud", 4, 10, Some("f4e3d2c1b0a98765"), "[]".into(), vec!["phishing", "fraud", "wallet", "seed", "bitcoin", "clone"]),
                ("http://clonephish3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6.onion/wallet-restore", "clonephish3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6.onion", "Tor Wallet Recovery — Enter 12-Word Mnemonic Seed Phrase", "Urgent wallet verification notice claiming your Electrum or Bitcoin wallet requires immediate seed phrase synchronization to avoid fund lock.", "fraud", 3, 12, Some("f4e3d2c1b0a98765"), "[]".into(), vec!["phishing", "fraud", "wallet", "seed", "bitcoin", "clone"]),
                ("http://parkednode1a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f.onion/", "parkednode1a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f.onion", "OnionHost v3 — Default Parking Page", "Welcome to OnionHost v3. This hidden service slot has been provisioned and is awaiting site deployment.", "other", 20, 4, Some("c0ffee1234567890"), "[]".into(), vec!["hosting", "parking", "onionhost"]),
                ("http://parkednode2b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a.onion/", "parkednode2b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a.onion", "OnionHost v3 — Default Parking Page", "Welcome to OnionHost v3. This hidden service slot has been provisioned and is awaiting site deployment.", "other", 19, 6, Some("c0ffee1234567890"), "[]".into(), vec!["hosting", "parking", "onionhost"]),
                ("http://parkednode3c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b.onion/", "parkednode3c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b.onion", "OnionHost v3 — Default Parking Page", "Welcome to OnionHost v3. This hidden service slot has been provisioned and is awaiting site deployment.", "other", 18, 8, Some("c0ffee1234567890"), "[]".into(), vec!["hosting", "parking", "onionhost"]),
                ("http://nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion/listings/counterfeit-docs", "nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "Counterfeit KYC Templates & Scan Packs", "Digital scan packs and high-resolution identity templates sold for cryptocurrency escrow.", "counterfeits", 7, 16, Some("a1b2c3d4e5f60718"), "[]".into(), vec!["counterfeit", "kyc", "marketplace", "documents"]),
                ("http://csamxample9z9x9c9v9b9n9m9k9j9h9g9f9d9s9a9q9w9e9r9t9ab.onion/hidden", "csamxample9z9x9c9v9b9n9m9k9j9h9g9f9d9s9a9q9w9e9r9t9ab.onion", "Flagged Content Entry", "Indexed record flagged under the csam-confirmed safety rating.", "csam", 2, 20, Some("f4e3d2c1b0a98765"), "[]".into(), vec!["csam"]),
            ];

            for (url, dom, title, body, cat, pub_d, crawl_h, dup, mirrors_json, kws) in pages {
                let emb = encode_embedding(&embed_text(&format!("{title} {body}")));
                let kws_json = serde_json::to_string(&kws)?;
                tx.execute(
                    "INSERT OR IGNORE INTO pages (url, domain, title, body_text, content_category, language, published_at, crawled_at, dup_group, mirrors_json, keywords_json, embedding_blob)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'en', ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![url, dom, title, body, cat, days_ago(pub_d), hours_ago(crawl_h), dup, mirrors_json, kws_json, emb],
                )?;
            }

            let entities = vec![
                ("http://cardzone5w8e2r4t6y9u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion/catalog", "cardzone5w8e2r4t6y9u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion", "btc", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", 9, 11, 4),
                ("http://xmrswap3q7w9e2r4t6y8u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion/", "xmrswap3q7w9e2r4t6y8u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion", "btc", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", 6, 14, 2),
                ("http://exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion/threads/cve-2026-21904", "exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion", "cve", "CVE-2026-21904", 1, 2, 5),
                ("http://exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion/threads/cve-2026-21904", "exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion", "cve", "CVE-2025-48312", 4, 8, 3),
                ("http://leakvault4p9m2k7r5x8z1c3v6b9n2m4k7j5h8g2f4d6s9a1q3w5e7.onion/dumps/q3-saas-breach", "leakvault4p9m2k7r5x8z1c3v6b9n2m4k7j5h8g2f4d6s9a1q3w5e7.onion", "ip", "185.220.101.47", 3, 3, 2),
                ("http://nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion/listings/monero-escrow", "nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "xmr", "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A", 4, 6, 3),
            ];
            for (url, dom, etype, eval, fd, lh, scount) in entities {
                let pid: i64 = tx.query_row("SELECT id FROM pages WHERE url = ?1", params![url], |r| r.get(0))?;
                tx.execute(
                    "INSERT OR IGNORE INTO entities (page_id, domain, entity_type, entity_value, entity_value_lower, first_seen_at, last_seen_at, sighting_count, still_present)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
                    params![pid, dom, etype, eval, eval.to_lowercase(), days_ago(fd), hours_ago(lh), scount],
                )?;
            }

            let breaches = vec![
                ("exposed@example.com", 42, 4, 3),
                ("j.miller@acme-corp.org", 19, 3, 2),
                ("admin@meridian-freight.example", 60, 45, 1),
            ];
            for (em, fd, ld, sc) in breaches {
                tx.execute(
                    "INSERT OR IGNORE INTO breach_hashes (email_hash, first_seen_at, last_seen_at, sighting_count) VALUES (?1, ?2, ?3, ?4)",
                    params![hash_email(em), days_ago(fd), days_ago(ld), sc],
                )?;
            }

            let victims = vec![
                ("lockbit3", "Meridian Freight & Logistics Corp", hours_ago(5), "420 GB archive claimed: finance ledgers, customs manifests, and employee HR records.", "https://www.ransomlook.io/group/lockbit3"),
                ("akira", "NorthStar Precision Manufacturing", hours_ago(14), "CAD schematics, vendor contracts, and Active Directory export listed for negotiation.", "https://www.ransomlook.io/group/akira"),
                ("play", "Harborview Regional Health Clinic", days_ago(1), "Patient intake schedules, billing records, and internal compliance documents claimed.", "https://www.ransomlook.io/group/play"),
                ("ransomhub", "Kestrel Cloud Infrastructure Ltd", days_ago(2), "Customer tenant metadata, DevOps runbooks, and internal SSH certificates.", "https://www.ransomlook.io/group/ransomhub"),
                ("lockbit3", "Alderwood Municipal Utilities", days_ago(3), "SCADA maintenance PDFs and procurement bids published after countdown expiry.", "https://www.ransomlook.io/group/lockbit3"),
                ("clop", "Vanguard Financial Advisory Group", days_ago(4), "Managed file transfer appliance exfiltration involving tax filings and audit memos.", "https://www.ransomlook.io/group/clop"),
                ("akira", "Solstice Biotech Labs", days_ago(5), "Research grant proposals and clinical partner contact sheets.", "https://www.ransomlook.io/group/akira"),
                ("blackbasta", "Crestline Automotive Supply", days_ago(6), "ERP exports, supplier banking invoices, and plant network diagrams.", "https://www.ransomlook.io/group/blackbasta"),
            ];
            for (g, v, dt, desc, link) in victims {
                tx.execute(
                    "INSERT OR IGNORE INTO ransomware_victims (group_name, victim_name, discovered_at, description, link, magnet) VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                    params![g, v, dt, desc, link],
                )?;
            }

            let tg_posts = vec![
                ("ransomwatch_feed", "4182", hours_ago(2), "https://t.me/ransomwatch_feed/4182", "New disclosure mirror observed for LockBit listing Meridian Freight & Logistics; secondary file-share node active at [link: lockbit7z9x4c2v8b6n1m3k5j7h9g2f4d6s8a1q3w5e7r9t2y4u6i8.onion]."),
                ("breachalerts_pub", "1904", hours_ago(7), "https://t.me/breachalerts_pub/1904", "Q3 SaaS customer dump reposted across two breach forums; sample contact j******@acme-corp.org masked before indexing."),
                ("cve_chatter_ops", "882", days_ago(1), "https://t.me/cve_chatter_ops/882", "Active scanning chatter for CVE-2026-21904 edge VPN appliances spotted across dark-web broker threads. Patch advisory available via [link: nvd.nist.gov]."),
                ("ransomwatch_feed", "4160", days_ago(2), "https://t.me/ransomwatch_feed/4160", "Akira group added NorthStar Precision Manufacturing to leak portal; countdown set to 96h."),
                ("breachalerts_pub", "1889", days_ago(4), "https://t.me/breachalerts_pub/1889", "LummaC2 infostealer affiliate panel rotated domains; updated C2 IOCs extracted into threat feed."),
                ("cve_chatter_ops", "810", days_ago(11), "https://t.me/cve_chatter_ops/810", "Older discussion thread referencing CVE-2025-48312 SSL VPN pre-auth bypass PoC."),
                ("ransomwatch_feed", "4145", days_ago(3), "https://t.me/ransomwatch_feed/4145", "RansomHub mirror infrastructure rotated to a new v3 onion address with updated PGP contact key."),
            ];
            for (ch, eid, dt, url, snip) in tg_posts {
                tx.execute(
                    "INSERT OR IGNORE INTO telegram_posts (channel, external_id, posted_at, url, snippet) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![ch, eid, dt, url, snip],
                )?;
            }

            let nexus_pid: i64 = tx.query_row(
                "SELECT id FROM pages WHERE url = 'http://nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion/listings/monero-escrow'",
                [],
                |r| r.get(0),
            )?;
            let card_pid: i64 = tx.query_row(
                "SELECT id FROM pages WHERE url = 'http://cardzone5w8e2r4t6y9u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion/catalog'",
                [],
                |r| r.get(0),
            )?;
            let exp_pid: i64 = tx.query_row(
                "SELECT id FROM pages WHERE url = 'http://exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion/threads/cve-2026-21904'",
                [],
                |r| r.get(0),
            )?;

            let prices: Vec<(i64, &str, &str, f64)> = vec![
                (nexus_pid, "nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "USD", 12.0),
                (nexus_pid, "nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "USD", 184.5),
                (nexus_pid, "nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "USD", 2400.0),
                (nexus_pid, "nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "XMR", 0.08),
                (nexus_pid, "nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "XMR", 1.15),
                (nexus_pid, "nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "XMR", 14.2),
                (card_pid, "cardzone5w8e2r4t6y9u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion", "USD", 8.5),
                (card_pid, "cardzone5w8e2r4t6y9u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion", "USD", 42.0),
                (card_pid, "cardzone5w8e2r4t6y9u1i3o5p7a9s2d4f6g8h1j3k5l7z9x2c4v6b8.onion", "USD", 350.0),
                (exp_pid, "exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion", "BTC", 0.05),
                (exp_pid, "exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion", "BTC", 0.42),
                (exp_pid, "exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion", "BTC", 1.85),
            ];
            for (pid, dom, cur, amt) in prices {
                tx.execute(
                    "INSERT INTO marketplace_prices (page_id, domain, currency, amount, recorded_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![pid, dom, cur, amt, hours_ago(6)],
                )?;
            }

            let ddg_pid: i64 = tx.query_row(
                "SELECT id FROM pages WHERE url = 'http://ddg7wx34l2k6q9z4a2m5r8x7p3n6v2b4c8d9e1f2g3h4j5k6l7m8n9o.onion/'",
                [],
                |r| r.get(0),
            )?;
            let proton_pid: i64 = tx.query_row(
                "SELECT id FROM pages WHERE url = 'http://protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion/login'",
                [],
                |r| r.get(0),
            )?;
            let propub_pid: i64 = tx.query_row(
                "SELECT id FROM pages WHERE url = 'http://propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion/'",
                [],
                |r| r.get(0),
            )?;
            let dread_pid: i64 = tx.query_row(
                "SELECT id FROM pages WHERE url = 'http://torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion/d/opsec/pgpkey-guide'",
                [],
                |r| r.get(0),
            )?;

            let demo_media: Vec<(
                &str,
                &str,
                Option<i64>,
                &str,
                &str,
                &str,
                Option<&str>,
                &str,
                &str,
                &str,
                Option<i64>,
                Option<i64>,
                Option<&str>,
                &str,
                &str,
                String,
            )> = vec![
                ("image", "onion", Some(ddg_pid), "ddg7wx34l2k6q9z4a2m5r8x7p3n6v2b4c8d9e1f2g3h4j5k6l7m8n9o.onion", "http://ddg7wx34l2k6q9z4a2m5r8x7p3n6v2b4c8d9e1f2g3h4j5k6l7m8n9o.onion/", "http://ddg7wx34l2k6q9z4a2m5r8x7p3n6v2b4c8d9e1f2g3h4j5k6l7m8n9o.onion/assets/privacy-search-ui.png", None, "DuckDuckGo Onion private search interface screenshot", "Clean search interface with zero tracker headers over Tor.", "png", Some(1280), Some(800), None, "legitimate", "legitimate-mirror", hours_ago(4)),
                ("image", "onion", Some(proton_pid), "protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion", "http://protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion/login", "http://protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion/static/pgp-fingerprint-card.webp", None, "Proton Mail PGP key fingerprint verification banner", "Official onion portal end-to-end encrypted mail key verification.", "webp", Some(960), Some(600), None, "legitimate", "legitimate-mirror", hours_ago(6)),
                ("image", "onion", Some(propub_pid), "propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion", "http://propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion/", "http://propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion/media/tor-newsroom-arch.jpg", None, "Investigative journalism SecureDrop architecture diagram", "Public-interest newsroom mirror explaining encrypted source submission.", "jpg", Some(1200), Some(750), None, "legitimate", "legitimate-mirror", hours_ago(12)),
                ("image", "onion", Some(dread_pid), "torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion", "http://torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion/d/opsec/pgpkey-guide", "http://torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion/uploads/tor-circuit-hardening.png", None, "Tor circuit isolation and Tails OpSec topology chart", "Community forum guide on guard relays, stream isolation, and PGP signing.", "png", Some(1024), Some(640), None, "forum", "forum", hours_ago(8)),
                ("image", "telegram", None, "ransomwatch_feed", "https://t.me/ransomwatch_feed/4182", "https://t.me/s/ransomwatch_feed/4182/photo_mirror_topology.jpg", None, "LockBit disclosure mirror infrastructure timeline graphic", "Telegram OSINT feed snapshot comparing active onion mirror endpoints.", "jpg", Some(800), Some(500), None, "unrated", "ransomware", hours_ago(2)),
                ("image", "telegram", None, "cve_chatter_ops", "https://t.me/cve_chatter_ops/882", "https://t.me/s/cve_chatter_ops/882/vpn_exploit_diagram.png", None, "CVE-2026-21904 SSL VPN pre-auth request flow diagram", "Technical advisory chart posted in threat intelligence channel.", "png", Some(900), Some(560), None, "unrated", "hacking-services", hours_ago(10)),
                ("image", "onion", Some(nexus_pid), "nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion", "http://nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion/listings/monero-escrow", "http://nexusmkt7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f.onion/img/xmr-multisig-flow.png", None, "Monero 2-of-3 multisig escrow verification screenshot", "Suspicious marketplace listing graphic — thumbnail withheld from local cache.", "png", Some(800), Some(500), None, "illicit-marketplace", "marketplace", hours_ago(7)),
                ("image", "onion", Some(exp_pid), "exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion", "http://exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion/threads/cve-2026-21904", "http://exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion/attachments/poc-shell.gif", None, "RCE terminal PoC capture animation", "Dangerous broker attachment — thumbnail not cached on server.", "gif", Some(640), Some(400), None, "hacking-services-risk", "hacking-services", hours_ago(9)),
                ("video", "onion", Some(propub_pid), "propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion", "http://propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion/", "http://propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion/media/securedrop-source-guide.mp4", Some("http://propublica3r6b45q8n9k2m5v7x1c4z8l3j6h9g2f5d8s1a4q7w2e5r8.onion/media/securedrop-poster.png"), "How to verify onion signatures and submit documents over Tor", "Step-by-step SecureDrop walkthrough hosted on verified newsroom onion.", "mp4", Some(1280), Some(720), Some("04:18"), "legitimate", "legitimate-mirror", hours_ago(11)),
                ("video", "onion", Some(dread_pid), "torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion", "http://torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion/d/opsec/pgpkey-guide", "http://torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion/videos/tails-pgp-setup.webm", Some("http://torforumv2x9k4p8m3r7t2w5y8z1c4v6b9n2m5k8j3h6g9f2d5s8a1.onion/thumbs/tails-pgp.png"), "Tails OS & Kleopatra PGP key signing tutorial", "Community video guide covering offline master key backup.", "webm", Some(1280), Some(720), Some("07:42"), "forum", "forum", hours_ago(5)),
                ("video", "telegram", None, "cve_chatter_ops", "https://t.me/cve_chatter_ops/882", "https://t.me/s/cve_chatter_ops/882/vpn_telemetry_clip.mp4", Some("https://t.me/s/cve_chatter_ops/882/vpn_telemetry_poster.jpg"), "Edge VPN appliance honeypot scan telemetry replay", "Short packet-capture replay showing automated CVE-2026-21904 probes.", "mp4", Some(854), Some(480), Some("01:09"), "unrated", "hacking-services", hours_ago(3)),
                ("video", "onion", Some(exp_pid), "exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion", "http://exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion/threads/cve-2026-21904", "http://exploitbay8z1x3c5v7b9n2m4k6j8h1g3f5d7s9a2q4w6e8r1t3y5u7.onion/demos/appliance-bypass-demo.mkv", None, "Vendor appliance lab exploit demonstration recording", "Dangerous listing video link — poster not cached on server.", "mkv", None, None, Some("02:35"), "hacking-services-risk", "hacking-services", hours_ago(14)),
            ];

            for (
                mtype,
                skind,
                pid,
                dom,
                purl,
                murl,
                poster,
                alt,
                ctx,
                ext,
                w,
                h,
                dur,
                rating,
                cat,
                disc,
            ) in demo_media
            {
                tx.execute(
                    "INSERT OR IGNORE INTO media_assets
                     (media_type, source_kind, page_id, domain, page_url, media_url, poster_url, alt_text, context_text, mime_or_ext, width, height, duration_label, safety_rating, content_category, discovered_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                    params![mtype, skind, pid, dom, purl, murl, poster, alt, ctx, ext, w, h, dur, rating, cat, disc],
                )?;
            }

            tx.commit()?;
        }

        self.rebuild_tantivy_from_db(tantivy)?;
        Ok(())
    }

    pub fn seed_demo_media_thumbs(&self, data_dir: &Path) -> Result<()> {
        let rows: Vec<(i64, String, String)> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT id, media_type, safety_rating
                 FROM media_assets
                 WHERE thumb_path IS NULL",
            )?;
            let mapped = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            mapped.collect::<rusqlite::Result<Vec<_>>>()?
        };

        let palette: [[u8; 3]; 4] = [
            [51, 99, 95],   // teal
            [181, 88, 30],  // amber/rust
            [61, 122, 78],  // sage green
            [79, 131, 214], // slate blue
        ];

        for (idx, (id, media_type, rating)) in rows.into_iter().enumerate() {
            if !should_cache_media_thumb(&rating) {
                continue;
            }
            let dest = media_thumb_path(data_dir, id);
            if !dest.exists() {
                let accent = palette[idx % palette.len()];
                let _ = generate_demo_thumb_png(&dest, accent, media_type == "video")?;
            }
            let rel = format!("media-thumbs/{id}.png");
            self.update_media_thumb(id, &rel, None, None)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_db_seed_search_and_tools() {
        let db = Db::open_in_memory().unwrap();
        let tantivy = TantivyStore::open_in_ram().unwrap();
        db.seed_demo(&tantivy).unwrap();

        let stats = db.get_stats().unwrap();
        assert_eq!(stats["domain_count"].as_u64().unwrap(), 18);

        // Every rated domain is publicly searchable and attributable, with no hidden tier
        let flagged = db
            .search_pages(&tantivy, Some("Flagged Content Entry"), None, None, 20, 0, false, false)
            .unwrap();
        assert_eq!(flagged["total"].as_u64().unwrap(), 1);
        assert!(db
            .get_domain_summary("csamxample9z9x9c9v9b9n9m9k9j9h9g9f9d9s9a9q9w9e9r9t9ab.onion")
            .unwrap()
            .is_some());

        let browse_all = db
            .search_pages(&tantivy, None, None, None, 20, 0, false, false)
            .unwrap();
        assert!(browse_all["total"].as_u64().unwrap() >= 18);
        assert!(browse_all["count"].as_u64().unwrap() > 0);

        // PII redaction in search snippets
        let res = db
            .search_pages(&tantivy, Some("SaaS"), None, None, 20, 0, false, false)
            .unwrap();
        assert_eq!(res["count"].as_u64().unwrap(), 1);
        let snippet = res["results"][0]["snippet"].as_str().unwrap();
        assert!(!snippet.contains("j.miller@acme-corp.org"));
        assert!(!snippet.contains("415-555-0194"));

        // Clone cluster + clone: query
        let clusters = db.get_clusters(3, None, "hosts", 30, 0).unwrap();
        assert!(clusters["total"].as_u64().unwrap() >= 2);

        let clone_res = db
            .search_pages(&tantivy, Some("clone:f4e3d2c1b0a98765"), None, None, 20, 0, false, false)
            .unwrap();
        assert_eq!(clone_res["total"].as_u64().unwrap(), 4);

        // Breach check & entity email
        let hit = db.check_breach("exposed@example.com").unwrap();
        assert_eq!(hit["found"], json!(true));
        let clean = db.check_breach("nobody@example.org").unwrap();
        assert_eq!(clean["found"], json!(false));

        // Watchlist retro-hunt
        let w = db.create_watchlist("Meridian", "https://example.com/hook").unwrap();
        assert!(w["retro_hunt_matches"].as_u64().unwrap() >= 1);
        assert_eq!(
            db.delete_watchlist(w["unsubscribe_token"].as_str().unwrap()).unwrap()["removed"],
            json!(true)
        );
    }

    #[test]
    fn test_purge_dead_domains_respects_30_day_cutoff_and_cascades() {
        let db = Db::open_in_memory().unwrap();
        let tantivy = TantivyStore::open_in_ram().unwrap();

        let insert_site = |host: &str, title: &str, rating: &str| {
            let doc = db
                .upsert_crawled_page(UpsertPageInput {
                    url: format!("http://{host}/"),
                    domain: host.to_string(),
                    title: title.to_string(),
                    body_text: format!("searchable marker {title}"),
                    content_category: "other".to_string(),
                    language: "en".to_string(),
                    safety_rating: rating.to_string(),
                    dup_group: None,
                    mirrors: Vec::new(),
                    keywords: vec!["marker".to_string()],
                    entities: vec![UpsertEntity {
                        entity_type: "cve".to_string(),
                        entity_value: "CVE-2026-99999".to_string(),
                    }],
                    email_hashes: Vec::new(),
                    prices: vec![UpsertPrice {
                        currency: "USD".to_string(),
                        amount: 10.0,
                    }],
                    discovery_status: "verified".to_string(),
                })
                .unwrap();
            tantivy.upsert_batch(&[doc]).unwrap();
        };

        let old_dead = "olddead1111111111111111111111111111111111111111111111111.onion";
        let recent_dead = "recentdead2222222222222222222222222222222222222222222222.onion";
        let old_alive = "oldalive333333333333333333333333333333333333333333333333.onion";
        let old_suppressed = "oldsuppressed44444444444444444444444444444444444444444444.onion";

        insert_site(old_dead, "OldDeadSite", "unrated");
        insert_site(recent_dead, "RecentDeadSite", "unrated");
        insert_site(old_alive, "OldAliveSite", "unrated");
        insert_site(old_suppressed, "OldSuppressedSite", "csam-confirmed");

        let days_31 = (Utc::now() - Duration::days(31)).to_rfc3339();
        let days_10 = (Utc::now() - Duration::days(10)).to_rfc3339();
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "UPDATE domains SET is_up = 0, discovery_status = 'dead', last_seen_at = ?1 WHERE host = ?2",
                params![days_31, old_dead],
            )
            .unwrap();
            conn.execute(
                "UPDATE domains SET is_up = 0, discovery_status = 'dead', last_seen_at = ?1 WHERE host = ?2",
                params![days_10, recent_dead],
            )
            .unwrap();
            conn.execute(
                "UPDATE domains SET is_up = 1, last_seen_at = ?1 WHERE host = ?2",
                params![days_31, old_alive],
            )
            .unwrap();
            conn.execute(
                "UPDATE domains SET is_up = 0, discovery_status = 'dead', last_seen_at = ?1 WHERE host = ?2",
                params![days_31, old_suppressed],
            )
            .unwrap();
        }

        let purged = db.purge_dead_domains(&tantivy, 30).unwrap();
        assert_eq!(purged, 2);

        // Dead > 30d site removed from SQLite and Tantivy
        assert!(db.get_domain_raw(old_dead).unwrap().is_none());
        let search_old = db
            .search_pages(&tantivy, Some("OldDeadSite"), None, None, 10, 0, false, false)
            .unwrap();
        assert_eq!(search_old["total"].as_u64().unwrap(), 0);

        // Dead < 30d and still-up domains preserved
        assert!(db.get_domain_raw(recent_dead).unwrap().is_some());
        assert!(db.get_domain_raw(old_alive).unwrap().is_some());
        let search_recent = db
            .search_pages(&tantivy, Some("RecentDeadSite"), None, None, 10, 0, false, false)
            .unwrap();
        assert_eq!(search_recent["total"].as_u64().unwrap(), 1);

        // A flagged domain is treated on the same terms as any other: it is purged
        // after the same offline window, with no permanent tombstone.
        assert!(db.get_domain_raw(old_suppressed).unwrap().is_none());
    }

    #[test]
    fn test_homepage_only_collapses_subpages_and_prefers_root() {
        let db = Db::open_in_memory().unwrap();
        let tantivy = TantivyStore::open_in_ram().unwrap();

        let host1 = "wikihost111111111111111111111111111111111111111111111111.onion";
        let host2 = "portalhost2222222222222222222222222222222222222222222222.onion";

        let pages = vec![
            (
                format!("http://{host1}/about"),
                host1,
                "Wiki About",
                "onionwiki documentation about page details",
            ),
            (
                format!("http://{host1}/page/2"),
                host1,
                "Wiki Page 2",
                "onionwiki archive directory listing page two",
            ),
            (
                format!("http://{host1}/"),
                host1,
                "Wiki Home",
                "onionwiki main portal landing directory",
            ),
            (
                format!("http://{host2}/"),
                host2,
                "Portal Home",
                "onionwiki independent mirror service index",
            ),
        ];

        for (url, dom, title, body) in pages {
            let doc = db
                .upsert_crawled_page(UpsertPageInput {
                    url,
                    domain: dom.to_string(),
                    title: title.to_string(),
                    body_text: body.to_string(),
                    content_category: "other".to_string(),
                    language: "en".to_string(),
                    safety_rating: "unrated".to_string(),
                    dup_group: None,
                    mirrors: Vec::new(),
                    keywords: vec!["onionwiki".to_string()],
                    entities: Vec::new(),
                    email_hashes: Vec::new(),
                    prices: Vec::new(),
                    discovery_status: "verified".to_string(),
                })
                .unwrap();
            tantivy.upsert_batch(&[doc]).unwrap();
        }

        let browse_all = db
            .search_pages(&tantivy, None, None, None, 20, 0, false, false)
            .unwrap();
        assert_eq!(browse_all["total"].as_u64().unwrap(), 4);

        let browse_home = db
            .search_pages(&tantivy, None, None, None, 20, 0, false, true)
            .unwrap();
        assert_eq!(browse_home["total"].as_u64().unwrap(), 2);
        let browse_urls: Vec<&str> = browse_home["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["url"].as_str().unwrap())
            .collect();
        assert!(browse_urls.contains(&format!("http://{host1}/").as_str()));
        assert!(browse_urls.contains(&format!("http://{host2}/").as_str()));

        let kw_all = db
            .search_pages(&tantivy, Some("onionwiki"), None, None, 20, 0, false, false)
            .unwrap();
        assert_eq!(kw_all["total"].as_u64().unwrap(), 4);

        let kw_home = db
            .search_pages(&tantivy, Some("onionwiki"), None, None, 20, 0, false, true)
            .unwrap();
        assert_eq!(kw_home["total"].as_u64().unwrap(), 2);
        let kw_urls: Vec<&str> = kw_home["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["url"].as_str().unwrap())
            .collect();
        assert!(kw_urls.contains(&format!("http://{host1}/").as_str()));
        assert!(kw_urls.contains(&format!("http://{host2}/").as_str()));

        let sem_home = db
            .search_pages(&tantivy, Some("onionwiki"), None, None, 20, 0, true, true)
            .unwrap();
        assert_eq!(sem_home["total"].as_u64().unwrap(), 2);
    }

    #[test]
    fn test_cross_domain_mirror_dedup_masks_onion_hosts_and_merges_clones() {
        let db = Db::open_in_memory().unwrap();
        let tantivy = TantivyStore::open_in_ram().unwrap();

        let m1 = "mirroroneaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
        let m2 = "mirrortwobbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion";
        let distinct = "othernewsccccccccccccccccccccccccccccccccccccccccccccccc.onion";

        let pages = vec![
            (
                format!("http://{m1}/"),
                m1,
                "Shadow Bazaar Official",
                format!("Welcome to Shadow Bazaar. Bookmark our official link http://{m1}/ for escrow listings and vendor PGP verification."),
            ),
            (
                format!("http://{m2}/"),
                m2,
                "Shadow Bazaar Official",
                format!("Welcome to Shadow Bazaar. Bookmark our official link http://{m2}/ for escrow listings and vendor PGP verification. Mirror #2."),
            ),
            (
                format!("http://{distinct}/"),
                distinct,
                "Independent Tech Gazette",
                "Weekly cryptography updates, Linux kernel patches, and open-source security advisories.".to_string(),
            ),
        ];

        for (url, dom, title, body) in pages {
            let doc = db
                .upsert_crawled_page(UpsertPageInput {
                    url,
                    domain: dom.to_string(),
                    title: title.to_string(),
                    body_text: body,
                    content_category: "marketplace".to_string(),
                    language: "en".to_string(),
                    safety_rating: "unrated".to_string(),
                    dup_group: None,
                    mirrors: Vec::new(),
                    keywords: vec!["shadow".to_string()],
                    entities: Vec::new(),
                    email_hashes: Vec::new(),
                    prices: Vec::new(),
                    discovery_status: "verified".to_string(),
                })
                .unwrap();
            tantivy.upsert_batch(&[doc]).unwrap();
        }

        let browse = db
            .search_pages(&tantivy, None, None, None, 20, 0, false, true)
            .unwrap();
        assert_eq!(browse["total"].as_u64().unwrap(), 2);

        let kw = db
            .search_pages(&tantivy, Some("Shadow Bazaar"), None, None, 20, 0, false, true)
            .unwrap();
        assert_eq!(kw["total"].as_u64().unwrap(), 1);
        assert_eq!(kw["results"][0]["mirrors"].as_array().unwrap().len(), 1);

        let sem = db
            .search_pages(&tantivy, Some("Shadow Bazaar"), None, None, 20, 0, true, true)
            .unwrap();
        assert_eq!(sem["total"].as_u64().unwrap(), 1);
    }

    #[test]
    fn test_ransomware_victim_detail_and_screenshot_flag() {
        let db = Db::open_in_memory().unwrap();
        let inserted = db
            .upsert_ransomware_victims(&[(
                "lockbit3".to_string(),
                "Example Corp".to_string(),
                "2026-12-01T00:00:00Z".to_string(),
                String::new(),
                "https://www.ransomlook.io/group/lockbit3".to_string(),
                None,
            )])
            .unwrap();
        assert_eq!(inserted.len(), 1);
        assert!(!inserted[0].has_screenshot);

        let pending = db.get_victims_needing_detail(10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, inserted[0].id);

        db.update_ransomware_victim_detail(
            inserted[0].id,
            Some("Updated description"),
            None,
            Some("magnet:?xt=urn:btih:123456"),
            true,
        )
        .unwrap();

        let after_pending = db.get_victims_needing_detail(10).unwrap();
        assert!(after_pending.is_empty());

        let feed = db.get_ransomware_victims(Some("lockbit3"), 10, 0).unwrap();
        let v = &feed["victims"].as_array().unwrap()[0];
        assert_eq!(v["has_screenshot"].as_bool().unwrap(), true);
        assert_eq!(v["description"].as_str().unwrap(), "Updated description");
        assert_eq!(
            v["magnet"].as_str().unwrap(),
            "magnet:?xt=urn:btih:123456"
        );
    }

    #[test]
    fn test_media_search_filters_and_excludes_csam_thumbs() {
        let db = Db::open_in_memory().unwrap();
        let tantivy = TantivyStore::open_in_ram().unwrap();
        db.seed_demo(&tantivy).unwrap();

        let imgs = db
            .search_media("image", None, None, None, 30, 0)
            .unwrap();
        assert!(imgs["total"].as_u64().unwrap() >= 6);

        let pngs = db
            .search_media("image", Some("PGP"), Some("webp"), None, 30, 0)
            .unwrap();
        assert_eq!(pngs["total"].as_u64().unwrap(), 1);

        let vids = db
            .search_media("video", Some("SecureDrop"), None, None, 30, 0)
            .unwrap();
        assert_eq!(vids["total"].as_u64().unwrap(), 1);
        assert_eq!(
            vids["results"][0]["duration_label"].as_str().unwrap(),
            "04:18"
        );

        let inserted = db
            .upsert_media_assets(&[UpsertMediaInput {
                media_type: "image".to_string(),
                source_kind: "onion".to_string(),
                page_id: None,
                domain: "csamxample9z9x9c9v9b9n9m9k9j9h9g9f9d9s9a9q9w9e9r9t9ab.onion".to_string(),
                page_url: "http://csamxample9z9x9c9v9b9n9m9k9j9h9g9f9d9s9a9q9w9e9r9t9ab.onion/".to_string(),
                media_url: "http://csamxample9z9x9c9v9b9n9m9k9j9h9g9f9d9s9a9q9w9e9r9t9ab.onion/bad.png".to_string(),
                poster_url: None,
                alt_text: "csam-marker-excluded".to_string(),
                context_text: "".to_string(),
                mime_or_ext: "png".to_string(),
                duration_label: None,
                safety_rating: "csam-confirmed".to_string(),
                content_category: "csam".to_string(),
            }])
            .unwrap();
        assert!(inserted.is_empty());
        let hidden = db
            .search_media("image", Some("csam-marker-excluded"), None, None, 30, 0)
            .unwrap();
        assert_eq!(hidden["total"].as_u64().unwrap(), 0);
    }
}
