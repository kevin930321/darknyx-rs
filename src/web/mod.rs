pub mod rate_limit;

use crate::config::Config;
use crate::crawler::spider::{crawl_domains_list, import_seeds_text};
use crate::db::Db;
use crate::intel::ransomlook::{
    get_ransomware_group_info, mirror_preview_path, victim_screen_path,
};
use crate::safety::classifier::{classify_scam_text, extract_urls};
use crate::search::tantivy_store::TantivyStore;
use crate::tools::exif::scrub_image_metadata;
use crate::tools::qr::decode_qr_from_image;
use crate::tools::thumb::{media_thumb_path, should_cache_media_thumb};
use crate::tools::url_check::check_url_safety;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use once_cell::sync::Lazy;
use rate_limit::RateLimiter;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

const INDEX_HTML: &str = include_str!("../../assets/index.html");
const ROBOTS_TXT: &str = include_str!("../../assets/robots.txt");

static TG_CHANNEL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[a-zA-Z0-9_]{3,32}$").unwrap());

#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub db: Db,
    pub tantivy: Arc<TantivyStore>,
    pub limiter: Arc<RateLimiter>,
}

fn client_ip(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = real_ip.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "local".to_string()
}

fn check_admin(headers: &HeaderMap, expected: &str) -> Result<(), (StatusCode, Json<Value>)> {
    let provided = headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if expected.is_empty() || provided != expected {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "detail": "invalid or missing admin token" })),
        ));
    }
    Ok(())
}

pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/stats", get(stats))
        .route("/search", get(search))
        .route("/media/search", get(media_search))
        .route("/media/thumb/:id", get(media_thumb))
        .route("/clusters", get(clusters))
        .route("/entities/search", get(entities_search))
        .route("/cves/recent", get(cves_recent))
        .route("/telegram/channels", get(telegram_channels))
        .route("/telegram/posts", get(telegram_posts))
        .route("/transparency", get(transparency))
        .route("/digest/subscribe", post(digest_subscribe))
        .route("/digest/unsubscribe/:token", delete(digest_unsubscribe))
        .route("/domains/:host", get(domain_summary))
        .route("/ransomware/victims", get(ransomware_victims))
        .route("/ransomware/group-info", get(ransomware_group_info))
        .route("/ransomware/mirror-preview/:fqdn", get(ransomware_mirror_preview))
        .route("/marketplace/trends", get(marketplace_trends))
        .route("/tools/check-breach", post(tool_check_breach))
        .route("/tools/scrub-image", post(tool_scrub_image))
        .route("/tools/check-url", post(tool_check_url))
        .route("/tools/check-scam-text", post(tool_check_scam_text))
        .route("/tools/check-email", post(tool_check_email))
        .route("/tools/check-qr", post(tool_check_qr))
        .route("/watchlist", post(watchlist_create))
        .route("/watchlist/:token", delete(watchlist_delete))
        .route("/reports", post(report_create))
        .route("/admin/reports", get(admin_reports))
        .route("/admin/reports/:id/resolve", post(admin_resolve_report))
        .route("/admin/seeds", post(admin_import_seeds))
        .route("/verify/claim", post(verify_claim))
        .route("/verify/status/:host", get(verify_status))
        .layer(DefaultBodyLimit::max(12 * 1024 * 1024));

    Router::new()
        .route("/", get(serve_index))
        .route("/robots.txt", get(serve_robots))
        .route("/ransomware-screens/:file", get(ransomware_victim_screen))
        .nest("/api", api)
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_robots() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], ROBOTS_TXT)
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn stats(State(state): State<AppState>) -> Response {
    match state.db.get_stats() {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct SearchParams {
    q: Option<String>,
    category: Option<String>,
    domain: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
    semantic: Option<String>,
    homepage_only: Option<String>,
}

async fn search(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<SearchParams>,
) -> Response {
    let ip = client_ip(&headers);
    if !state.limiter.allow_minute(&ip) || !state.limiter.allow_daily_search(&ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "detail": "Daily search limit reached. Try again tomorrow." })),
        )
            .into_response();
    }

    let q_clipped = params.q.as_deref().map(|s| s.chars().take(200).collect::<String>());
    let category = params.category.as_deref().filter(|s| !s.is_empty());
    let domain = params.domain.as_deref().filter(|s| !s.is_empty());
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let offset = params.offset.unwrap_or(0);
    let semantic = params.semantic.as_deref() == Some("true");
    let homepage_only = params.homepage_only.as_deref() == Some("true");

    match state.db.search_pages(
        &state.tantivy,
        q_clipped.as_deref(),
        category,
        domain,
        limit,
        offset,
        semantic,
        homepage_only,
    ) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct MediaSearchParams {
    #[serde(rename = "type")]
    media_type: Option<String>,
    q: Option<String>,
    format: Option<String>,
    source: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn media_search(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<MediaSearchParams>,
) -> Response {
    let ip = client_ip(&headers);
    if !state.limiter.allow_minute(&ip) || !state.limiter.allow_daily_search(&ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "detail": "Daily search limit reached. Try again tomorrow." })),
        )
            .into_response();
    }

    let mtype = match params.media_type.as_deref() {
        Some("video") => "video",
        _ => "image",
    };
    let q_clipped = params
        .q
        .as_deref()
        .map(|s| s.chars().take(200).collect::<String>());
    let format = params.format.as_deref().filter(|s| !s.is_empty());
    let source = params.source.as_deref().filter(|s| !s.is_empty());
    let limit = params.limit.unwrap_or(24).clamp(1, 60);
    let offset = params.offset.unwrap_or(0).min(2000);

    match state
        .db
        .search_media(mtype, q_clipped.as_deref(), format, source, limit, offset)
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn media_thumb(State(state): State<AppState>, Path(raw): Path<String>) -> Response {
    let clean = raw.strip_suffix(".png").unwrap_or(&raw);
    let Ok(media_id) = clean.parse::<i64>() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if media_id <= 0 {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(Some((_rel_path, rating))) = state.db.get_media_thumb_record(media_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if rating == "csam-confirmed" || !should_cache_media_thumb(&rating) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = media_thumb_path(&state.config.data_dir, media_id);
    let Ok(bytes) = tokio::fs::read(&path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    (StatusCode::OK, headers, bytes).into_response()
}

#[derive(Deserialize)]
struct ClusterParams {
    min_hosts: Option<usize>,
    category: Option<String>,
    sort: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn clusters(State(state): State<AppState>, Query(params): Query<ClusterParams>) -> Response {
    let min_hosts = params.min_hosts.unwrap_or(3).clamp(2, 1000);
    let category = params.category.as_deref().filter(|s| !s.is_empty());
    let sort = match params.sort.as_deref() {
        Some("pages") => "pages",
        Some("recent") => "recent",
        _ => "hosts",
    };
    let limit = params.limit.unwrap_or(30).clamp(1, 100);
    let offset = params.offset.unwrap_or(0);

    match state.db.get_clusters(min_hosts, category, sort, limit, offset) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct EntityParams {
    #[serde(rename = "type")]
    entity_type: Option<String>,
    value: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn entities_search(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<EntityParams>,
) -> Response {
    let ip = client_ip(&headers);
    if !state.limiter.allow_minute(&ip) || !state.limiter.allow_daily_search(&ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "detail": "Daily search limit reached. Try again tomorrow." })),
        )
            .into_response();
    }

    let etype = params.entity_type.unwrap_or_default();
    let val = params.value.unwrap_or_default();
    if etype.len() < 2 || etype.len() > 30 || val.len() < 3 || val.len() > 254 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "provide valid entity type and value (3–254 chars)" })),
        )
            .into_response();
    }
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let offset = params.offset.unwrap_or(0);

    match state.db.search_entities(&etype, &val, limit, offset) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct LimitParam {
    limit: Option<usize>,
}

async fn cves_recent(State(state): State<AppState>, Query(params): Query<LimitParam>) -> Response {
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    match state.db.get_recent_cves(limit) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn telegram_channels(State(state): State<AppState>) -> Response {
    match state.db.get_telegram_channels() {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct TgPostParams {
    channel: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn telegram_posts(State(state): State<AppState>, Query(params): Query<TgPostParams>) -> Response {
    let channel = params.channel.as_deref().filter(|s| !s.is_empty());
    if let Some(ch) = channel {
        if !TG_CHANNEL_RE.is_match(ch) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "channel must be a Telegram channel handle" })),
            )
                .into_response();
        }
    }
    let q = params.q.as_deref().filter(|s| !s.is_empty());
    let limit = params.limit.unwrap_or(20).clamp(1, 50);
    let offset = params.offset.unwrap_or(0).min(1000);
    match state.db.get_telegram_posts(channel, q, limit, offset) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn transparency(State(state): State<AppState>) -> Response {
    match state.db.get_transparency_stats() {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct EmailBody {
    email: Option<String>,
}

async fn digest_subscribe(State(state): State<AppState>, Json(body): Json<EmailBody>) -> Response {
    let email = body.email.unwrap_or_default();
    match state.db.subscribe_digest(&email) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn digest_unsubscribe(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    match state.db.unsubscribe_digest(&token) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn domain_summary(State(state): State<AppState>, Path(host): Path<String>) -> Response {
    match state.db.get_domain_summary(&host) {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => Json(json!({ "error": "domain not found" })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct VictimsParams {
    group: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn ransomware_victims(
    State(state): State<AppState>,
    Query(params): Query<VictimsParams>,
) -> Response {
    let group = params.group.as_deref().filter(|s| !s.is_empty());
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let offset = params.offset.unwrap_or(0);
    match state.db.get_ransomware_victims(group, limit, offset) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct GroupInfoParams {
    group: Option<String>,
}

async fn ransomware_group_info(
    State(state): State<AppState>,
    Query(params): Query<GroupInfoParams>,
) -> Response {
    let group = params.group.unwrap_or_default().trim().to_string();
    if group.is_empty() || group.len() > 100 {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "provide group name" }))).into_response();
    }
    let mirrors = get_ransomware_group_info(&group, &state.config.data_dir).await;
    Json(json!({ "group": group, "mirrors": mirrors })).into_response()
}

async fn ransomware_mirror_preview(
    State(state): State<AppState>,
    Path(fqdn): Path<String>,
) -> Response {
    let clean = fqdn.trim();
    if clean.is_empty() || clean.len() > 255 {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = mirror_preview_path(&state.config.data_dir, clean);
    let Ok(bytes) = tokio::fs::read(&path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, headers, bytes).into_response()
}

async fn ransomware_victim_screen(
    State(state): State<AppState>,
    Path(file): Path<String>,
) -> Response {
    let raw_id = file.strip_suffix(".png").unwrap_or(&file);
    let Ok(victim_id) = raw_id.parse::<i64>() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if victim_id <= 0 {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = victim_screen_path(&state.config.data_dir, victim_id);
    let Ok(bytes) = tokio::fs::read(&path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    (StatusCode::OK, headers, bytes).into_response()
}

#[derive(Deserialize)]
struct DomainParam {
    domain: Option<String>,
}

async fn marketplace_trends(
    State(state): State<AppState>,
    Query(params): Query<DomainParam>,
) -> Response {
    let domain = params.domain.as_deref().filter(|s| !s.is_empty());
    match state.db.get_marketplace_trends(domain) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn tool_check_breach(State(state): State<AppState>, Json(body): Json<EmailBody>) -> Response {
    let email = body.email.unwrap_or_default();
    match state.db.check_breach(&email) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn read_uploaded_file(mut multipart: Multipart, max_bytes: usize) -> Option<Vec<u8>> {
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("");
        if name == "file" {
            if let Ok(bytes) = field.bytes().await {
                if bytes.len() <= max_bytes {
                    return Some(bytes.to_vec());
                }
                return None;
            }
        }
    }
    None
}

async fn tool_scrub_image(multipart: Multipart) -> Response {
    let Some(bytes) = read_uploaded_file(multipart, 10 * 1024 * 1024).await else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "choose an image file first" })),
        )
            .into_response();
    };

    match scrub_image_metadata(&bytes) {
        Ok(scrubbed) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(scrubbed.mime_type),
            );
            headers.insert(
                header::HeaderName::from_static("x-metadata-found"),
                HeaderValue::from_static(if scrubbed.had_metadata { "true" } else { "false" }),
            );
            (StatusCode::OK, headers, scrubbed.bytes).into_response()
        }
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "could not process image" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct UrlBody {
    url: Option<String>,
}

async fn tool_check_url(State(state): State<AppState>, Json(body): Json<UrlBody>) -> Response {
    let url = body.url.unwrap_or_default();
    let res = check_url_safety(&state.db, state.config.tor_proxy.as_deref(), &url).await;
    Json(res).into_response()
}

#[derive(Deserialize)]
struct TextBody {
    text: Option<String>,
}

async fn tool_check_scam_text(Json(body): Json<TextBody>) -> Response {
    let text = body.text.unwrap_or_default().trim().to_string();
    if text.is_empty() {
        return Json(json!({ "error": "paste some text to check" })).into_response();
    }
    let clipped: String = text.chars().take(8000).collect();
    Json(classify_scam_text(&clipped)).into_response()
}

async fn tool_check_email(State(state): State<AppState>, Json(body): Json<TextBody>) -> Response {
    let text = body.text.unwrap_or_default().trim().to_string();
    if text.is_empty() {
        return Json(json!({ "error": "paste the email content to check" })).into_response();
    }
    let clipped: String = text.chars().take(8000).collect();
    let verdict = classify_scam_text(&clipped);
    let urls = extract_urls(&clipped, 3);
    let mut links_checked = Vec::new();
    for u in urls {
        let check = check_url_safety(&state.db, state.config.tor_proxy.as_deref(), &u).await;
        let mut obj = serde_json::to_value(check).unwrap_or_else(|_| json!({}));
        if let Some(map) = obj.as_object_mut() {
            map.insert("url".to_string(), json!(u));
        }
        links_checked.push(obj);
    }
    Json(json!({
        "verdict": verdict,
        "links_checked": links_checked
    }))
    .into_response()
}

async fn tool_check_qr(State(state): State<AppState>, multipart: Multipart) -> Response {
    let Some(bytes) = read_uploaded_file(multipart, 5 * 1024 * 1024).await else {
        return Json(json!({ "error": "choose an image first" })).into_response();
    };
    let Ok(decoded) = decode_qr_from_image(&bytes) else {
        return Json(json!({ "error": "could not read this image" })).into_response();
    };
    let Some(value) = decoded.into_iter().next() else {
        return Json(json!({ "error": "no QR code found in this image" })).into_response();
    };
    if value.starts_with("http://") || value.starts_with("https://") || value.contains(".onion") {
        let check = check_url_safety(&state.db, state.config.tor_proxy.as_deref(), &value).await;
        return Json(json!({
            "decoded": value,
            "is_url": true,
            "check": check
        }))
        .into_response();
    }
    Json(json!({
        "decoded": value,
        "is_url": false
    }))
    .into_response()
}

#[derive(Deserialize)]
struct WatchlistBody {
    keyword: Option<String>,
    webhook_url: Option<String>,
}

async fn watchlist_create(
    State(state): State<AppState>,
    Json(body): Json<WatchlistBody>,
) -> Response {
    let kw = body.keyword.unwrap_or_default();
    let webhook = body.webhook_url.unwrap_or_default();
    match state.db.create_watchlist(&kw, &webhook) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn watchlist_delete(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    match state.db.delete_watchlist(&token) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct ReportBody {
    host: Option<String>,
    reason: Option<String>,
}

async fn report_create(State(state): State<AppState>, Json(body): Json<ReportBody>) -> Response {
    let host = body.host.unwrap_or_default();
    let reason = body.reason.unwrap_or_default();
    match state.db.create_report(&host, &reason) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn admin_reports(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(err_resp) = check_admin(&headers, &state.config.admin_token) {
        return err_resp.into_response();
    }
    match state.db.get_pending_reports() {
        Ok(reports) => Json(json!({ "count": reports.len(), "reports": reports })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct ResolveBody {
    note: Option<String>,
    override_rating: Option<String>,
}

async fn admin_resolve_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<ResolveBody>,
) -> Response {
    if let Err(err_resp) = check_admin(&headers, &state.config.admin_token) {
        return err_resp.into_response();
    }
    let note = body.note.unwrap_or_default();
    match state
        .db
        .resolve_report(id, &note, body.override_rating.as_deref())
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct AdminSeedsBody {
    seeds: Option<String>,
    crawl_now: Option<bool>,
}

async fn admin_import_seeds(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AdminSeedsBody>,
) -> Response {
    if let Err(err_resp) = check_admin(&headers, &state.config.admin_token) {
        return err_resp.into_response();
    }
    let raw_seeds = body.seeds.unwrap_or_default();
    if raw_seeds.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "provide at least one .onion URL or hostname" })),
        )
            .into_response();
    }

    let stats = match import_seeds_text(&state.db, &raw_seeds) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };

    let tor_configured = state.config.tor_proxy.is_some();
    let crawl_now = body.crawl_now.unwrap_or(false);
    let mut crawl_started = false;

    if crawl_now && tor_configured && !stats.hosts.is_empty() {
        let cfg = state.config.clone();
        let db = state.db.clone();
        let tantivy = state.tantivy.clone();
        let hosts = stats.hosts.clone();
        tokio::spawn(async move {
            if let Err(e) = crawl_domains_list(&cfg, &db, &tantivy, hosts, false).await {
                tracing::warn!("Admin seed import crawl failed: {e}");
            }
        });
        crawl_started = true;
    }

    Json(json!({
        "imported": stats.hosts.len(),
        "skipped": stats.skipped,
        "crawl_started": crawl_started,
        "tor_configured": tor_configured
    }))
    .into_response()
}

#[derive(Deserialize)]
struct VerifyBody {
    host: Option<String>,
}

async fn verify_claim(State(state): State<AppState>, Json(body): Json<VerifyBody>) -> Response {
    let host = body.host.unwrap_or_default();
    match state.db.create_verification_claim(&host) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn verify_status(State(state): State<AppState>, Path(host): Path<String>) -> Response {
    match state.db.get_verification_status(&host) {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => Json(json!({ "error": "no verification claim found for this host" })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}
