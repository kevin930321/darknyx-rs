mod config;
mod crawler;
mod db;
mod intel;
mod safety;
mod search;
mod tools;
mod web;

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::Config;
use crawler::spider::{import_seeds_file, run_crawl_cycle};
use db::Db;
use intel::ransomlook::sync_ransomlook_recent;
use intel::telegram::sync_telegram_channels;
use search::tantivy_store::TantivyStore;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};
use web::rate_limit::RateLimiter;
use web::{build_router, AppState};

#[derive(Parser)]
#[command(name = "darknyx", about = "DarkNyx — Standalone Pure-Rust Dark Web Search Engine & Threat Intelligence")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the DarkNyx HTTP server and background scheduler (default)
    Serve {
        /// Disable background intel/crawl scheduler tasks
        #[arg(long)]
        no_scheduler: bool,
    },
    /// Populate SQLite + Tantivy with built-in demo threat intel & onion sites
    SeedDemo,
    /// Import .onion seed hosts from a text file (one host or URL per line)
    ImportSeeds {
        path: PathBuf,
    },
    /// Run a one-shot Tor crawl cycle over known .onion domains (requires TOR_PROXY)
    Crawl {
        #[arg(long)]
        max_domains: Option<usize>,
    },
    /// Fetch latest RansomLook victims and public Telegram posts
    SyncIntel,
    /// Delete domains (and their indexed pages) that have been offline longer than N days (default: DEAD_DOMAIN_PURGE_DAYS / 30)
    PurgeDead {
        #[arg(long)]
        days: Option<i64>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,tantivy=warn")),
        )
        .init();

    let cli = Cli::parse();
    let config = Config::from_env();
    let db = Db::open(&config.db_path)?;
    let tantivy = Arc::new(TantivyStore::open_or_create(&config.index_dir)?);

    match cli.command.unwrap_or(Commands::Serve { no_scheduler: false }) {
        Commands::SeedDemo => {
            db.seed_demo(&tantivy)?;
            db.seed_demo_media_thumbs(&config.data_dir)?;
            info!("Demo dataset seeded cleanly.");
        }
        Commands::ImportSeeds { path } => {
            let count = import_seeds_file(&db, &path)?;
            info!("Imported {count} .onion seed domains from {}", path.display());
        }
        Commands::Crawl { max_domains } => {
            let count = run_crawl_cycle(&config, &db, &tantivy, max_domains).await?;
            info!("Crawled and indexed {count} pages.");
        }
        Commands::SyncIntel => {
            let victims = sync_ransomlook_recent(&db, &config.data_dir)
                .await
                .unwrap_or_else(|e| {
                    warn!("RansomLook sync error: {e}");
                    0
                });
            let tg = sync_telegram_channels(&db, &config.telegram_channels, &config.data_dir)
                .await
                .unwrap_or_else(|e| {
                    warn!("Telegram sync error: {e}");
                    0
                });
            info!("Intel sync complete: {victims} new ransomware victims, {tg} new Telegram posts.");
        }
        Commands::PurgeDead { days } => {
            let max_days = days.unwrap_or(config.dead_domain_purge_days);
            let purged = db.purge_dead_domains(&tantivy, max_days)?;
            info!("Purged {purged} dead domain(s) offline for more than {max_days} days.");
        }
        Commands::Serve { no_scheduler } => {
            if config.seed_demo_if_empty && db.is_empty()? {
                info!("Database is empty and DARKNYX_SEED_DEMO=true — seeding demo data...");
                db.seed_demo(&tantivy)?;
                db.seed_demo_media_thumbs(&config.data_dir)?;
            } else {
                if tantivy.num_docs() == 0 {
                    let rebuilt = db.rebuild_tantivy_from_db(&tantivy)?;
                    if rebuilt > 0 {
                        info!("Rebuilt Tantivy index with {rebuilt} pages from SQLite.");
                    }
                }
                if config.seed_demo_if_empty {
                    let _ = db.seed_demo_media_thumbs(&config.data_dir);
                }
            }

            if !no_scheduler {
                spawn_scheduler(config.clone(), db.clone(), tantivy.clone());
            }

            let limiter = Arc::new(RateLimiter::new(
                config.rate_limit_per_minute,
                config.rate_limit_daily_search,
            ));
            let state = AppState {
                config: config.clone(),
                db,
                tantivy,
                limiter,
            };

            let app = build_router(state);
            let addr = format!("{}:{}", config.host, config.port);
            let listener = tokio::net::TcpListener::bind(&addr).await?;
            info!("DarkNyx pure-Rust server listening on http://{addr}");
            axum::serve(listener, app).await?;
        }
    }

    Ok(())
}

fn spawn_scheduler(config: Config, db: Db, tantivy: Arc<TantivyStore>) {
    if config.intel_interval_minutes > 0 {
        let db_intel = db.clone();
        let data_dir_intel = config.data_dir.clone();
        let channels = config.telegram_channels.clone();
        let interval_mins = config.intel_interval_minutes;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_mins * 60));
            // Skip immediate boot spike; first run after 15 seconds
            ticker.tick().await;
            tokio::time::sleep(Duration::from_secs(15)).await;
            loop {
                match sync_ransomlook_recent(&db_intel, &data_dir_intel).await {
                    Ok(n) if n > 0 => info!("Scheduler: synced {n} new RansomLook victims"),
                    Err(e) => warn!("Scheduler RansomLook sync skipped/failed: {e}"),
                    _ => {}
                }
                match sync_telegram_channels(&db_intel, &channels, &data_dir_intel).await {
                    Ok(n) if n > 0 => info!("Scheduler: synced {n} new Telegram posts"),
                    Err(e) => warn!("Scheduler Telegram sync skipped/failed: {e}"),
                    _ => {}
                }
                ticker.tick().await;
            }
        });
    }

    if config.crawl_interval_hours > 0 && config.tor_proxy.is_some() {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(config.crawl_interval_hours * 3600));
            ticker.tick().await;
            loop {
                if let Err(e) = run_crawl_cycle(&config, &db, &tantivy, None).await {
                    warn!("Scheduler crawl cycle failed: {e}");
                }
                ticker.tick().await;
            }
        });
    }
}
