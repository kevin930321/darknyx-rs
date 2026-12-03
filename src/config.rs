use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub index_dir: PathBuf,
    pub admin_token: String,
    pub tor_proxy: Option<String>,
    pub crawl_concurrency: usize,
    pub crawl_max_pages_per_domain: usize,
    pub crawl_request_timeout_secs: u64,
    pub crawl_interval_hours: u64,
    pub intel_interval_minutes: u64,
    pub telegram_channels: Vec<String>,
    pub rate_limit_per_minute: usize,
    pub rate_limit_daily_search: usize,
    pub seed_demo_if_empty: bool,
    pub dead_domain_purge_days: i64,
}

impl Config {
    pub fn from_env() -> Self {
        let host = env::var("DARKNYX_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
        let port = env::var("DARKNYX_PORT")
            .or_else(|_| env::var("PORT"))
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(3000);

        let data_dir = env::var("DARKNYX_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./data"));

        let db_path = env::var("DARKNYX_DB_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| data_dir.join("darknyx.db"));

        let index_dir = env::var("DARKNYX_INDEX_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| data_dir.join("tantivy_index"));

        let admin_token = env::var("ADMIN_TOKEN").unwrap_or_default();

        let tor_proxy = env::var("TOR_PROXY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let crawl_concurrency = env::var("CRAWL_CONCURRENCY")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(6)
            .clamp(1, 64);

        let crawl_max_pages_per_domain = env::var("CRAWL_MAX_PAGES_PER_DOMAIN")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(30)
            .clamp(1, 500);

        let crawl_request_timeout_secs = env::var("CRAWL_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(20)
            .clamp(3, 120);

        let crawl_interval_hours = env::var("CRAWL_INTERVAL_HOURS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(12);

        let intel_interval_minutes = env::var("INTEL_INTERVAL_MINUTES")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(60);

        let telegram_channels = env::var("TELEGRAM_CHANNELS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().trim_start_matches('@').to_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                vec![
                    "ransomwatch_feed".to_string(),
                    "breachalerts_pub".to_string(),
                    "cve_chatter_ops".to_string(),
                ]
            });

        let rate_limit_per_minute = env::var("RATE_LIMIT_PER_MINUTE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(120);

        let rate_limit_daily_search = env::var("RATE_LIMIT_DAILY_SEARCH")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(500);

        let seed_demo_if_empty = env::var("DARKNYX_SEED_DEMO")
            .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(true);

        let dead_domain_purge_days = env::var("DEAD_DOMAIN_PURGE_DAYS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(30)
            .max(0);

        Self {
            host,
            port,
            data_dir,
            db_path,
            index_dir,
            admin_token,
            tor_proxy,
            crawl_concurrency,
            crawl_max_pages_per_domain,
            crawl_request_timeout_secs,
            crawl_interval_hours,
            intel_interval_minutes,
            telegram_channels,
            rate_limit_per_minute,
            rate_limit_daily_search,
            seed_demo_if_empty,
            dead_domain_purge_days,
        }
    }
}
