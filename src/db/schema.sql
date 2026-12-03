CREATE TABLE IF NOT EXISTS domains (
    host TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    safety_rating TEXT NOT NULL DEFAULT 'unrated',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    is_up INTEGER NOT NULL DEFAULT 1,
    discovery_status TEXT NOT NULL DEFAULT 'verified',
    preview_description TEXT
);

CREATE TABLE IF NOT EXISTS pages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL UNIQUE,
    domain TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    body_text TEXT NOT NULL DEFAULT '',
    content_category TEXT NOT NULL DEFAULT 'other',
    language TEXT NOT NULL DEFAULT 'en',
    published_at TEXT NOT NULL,
    crawled_at TEXT NOT NULL,
    dup_group TEXT,
    mirrors_json TEXT NOT NULL DEFAULT '[]',
    keywords_json TEXT NOT NULL DEFAULT '[]',
    embedding_blob BLOB,
    FOREIGN KEY (domain) REFERENCES domains(host) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_pages_domain ON pages(domain);
CREATE INDEX IF NOT EXISTS idx_pages_category ON pages(content_category);
CREATE INDEX IF NOT EXISTS idx_pages_dup_group ON pages(dup_group);
CREATE INDEX IF NOT EXISTS idx_pages_crawled_at ON pages(crawled_at DESC);

CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    page_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_value TEXT NOT NULL,
    entity_value_lower TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    sighting_count INTEGER NOT NULL DEFAULT 1,
    still_present INTEGER NOT NULL DEFAULT 1,
    UNIQUE(page_id, entity_type, entity_value_lower),
    FOREIGN KEY (page_id) REFERENCES pages(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_entities_type_val ON entities(entity_type, entity_value_lower);
CREATE INDEX IF NOT EXISTS idx_entities_cve ON entities(entity_type, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS breach_hashes (
    email_hash TEXT PRIMARY KEY,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    sighting_count INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS ransomware_victims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_name TEXT NOT NULL,
    victim_name TEXT NOT NULL,
    discovered_at TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    link TEXT NOT NULL DEFAULT '',
    magnet TEXT,
    has_screenshot INTEGER NOT NULL DEFAULT 0,
    detail_fetched_at TEXT,
    UNIQUE(group_name, victim_name)
);

CREATE INDEX IF NOT EXISTS idx_ransom_group ON ransomware_victims(group_name);
CREATE INDEX IF NOT EXISTS idx_ransom_discovered ON ransomware_victims(discovered_at DESC);

CREATE TABLE IF NOT EXISTS telegram_posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel TEXT NOT NULL,
    external_id TEXT NOT NULL DEFAULT '',
    posted_at TEXT NOT NULL,
    url TEXT,
    snippet TEXT NOT NULL,
    lang TEXT,
    translation TEXT,
    UNIQUE(channel, external_id, snippet)
);

CREATE INDEX IF NOT EXISTS idx_tg_channel_posted ON telegram_posts(channel, posted_at DESC);
CREATE INDEX IF NOT EXISTS idx_tg_posted ON telegram_posts(posted_at DESC);

CREATE TABLE IF NOT EXISTS marketplace_prices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    page_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    currency TEXT NOT NULL,
    amount REAL NOT NULL,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (page_id) REFERENCES pages(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_mkt_domain ON marketplace_prices(domain, currency);

CREATE TABLE IF NOT EXISTS watchlists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    keyword TEXT NOT NULL,
    webhook_url TEXT NOT NULL,
    unsubscribe_token TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS site_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    reported_at TEXT NOT NULL,
    resolved_at TEXT,
    resolution_note TEXT
);

CREATE TABLE IF NOT EXISTS verification_claims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    token TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS digest_subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    unsubscribe_token TEXT NOT NULL UNIQUE,
    active INTEGER NOT NULL DEFAULT 1,
    subscribed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS media_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    media_type TEXT NOT NULL,
    source_kind TEXT NOT NULL DEFAULT 'onion',
    page_id INTEGER,
    domain TEXT NOT NULL,
    page_url TEXT NOT NULL,
    media_url TEXT NOT NULL,
    poster_url TEXT,
    thumb_path TEXT,
    alt_text TEXT NOT NULL DEFAULT '',
    context_text TEXT NOT NULL DEFAULT '',
    mime_or_ext TEXT NOT NULL DEFAULT '',
    width INTEGER,
    height INTEGER,
    duration_label TEXT,
    safety_rating TEXT NOT NULL DEFAULT 'unrated',
    content_category TEXT NOT NULL DEFAULT 'other',
    discovered_at TEXT NOT NULL,
    UNIQUE(page_url, media_url),
    FOREIGN KEY (page_id) REFERENCES pages(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_media_type_discovered ON media_assets(media_type, discovered_at DESC);
CREATE INDEX IF NOT EXISTS idx_media_domain ON media_assets(domain);

