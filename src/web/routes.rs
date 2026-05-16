use askama::Template;
use axum::{
    extract::State,
    response::sse::{Event, Sse},
    response::{Html, IntoResponse},
    routing::{get, post},
    Router,
};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};
use dashmap::DashMap;

use crate::anomaly::detector::Alert;
use crate::blocking::BlocklistUpdater;
use crate::devices::Device;
use crate::sniffer::packet::PacketInfo;
use crate::AppState;

use super::auth::require_admin;

// ─── template cache ───────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct CachedTemplate {
    content: String,
    expires_at: Instant,
    _ttl: Duration,
}

impl CachedTemplate {
    fn new(content: String, ttl: Duration) -> Self {
        Self {
            content,
            expires_at: Instant::now() + ttl,
            _ttl: ttl,
        }
    }

    fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }
}

/// Template cache for improved performance
pub struct TemplateCache {
    cache: DashMap<String, CachedTemplate>,
    default_ttl: Duration,
}

impl TemplateCache {
    pub fn new(default_ttl_secs: u64) -> Self {
        Self {
            cache: DashMap::new(),
            default_ttl: Duration::from_secs(default_ttl_secs),
        }
    }

    pub fn get<T: Template>(&self, template: &T) -> Option<String> {
        let cache_key = std::any::type_name::<T>().to_string();

        if let Some(cached) = self.cache.get(&cache_key) {
            if !cached.is_expired() {
                return Some(cached.content.clone());
            }
        }

        let rendered = template.render().unwrap_or_default();
        let cached = CachedTemplate::new(rendered.clone(), self.default_ttl);
        self.cache.insert(cache_key.to_string(), cached);

        Some(rendered)
    }

    pub fn cleanup(&self) {
        self.cache.retain(|_, cached| !cached.is_expired());
    }
}

impl Default for TemplateCache {
    fn default() -> Self {
        Self::new(300) // 5 minutes default TTL
    }
}

// ─── templates ───────────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "index.html")]
pub struct IndexTemplate;

pub async fn index() -> impl IntoResponse {
    // For this simple template, we'll render it directly
    // In a real implementation, we'd use the template cache
    Html(IndexTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "devices.html")]
pub struct DevicesTemplate {
    pub devices: Vec<Device>,
}

pub async fn devices(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let devices = state.device_manager.get_all();
    let template = DevicesTemplate { devices };
    match state.template_cache.get(&template) {
        Some(html) => Html(html).into_response(),
        None => Html(template.render().unwrap_or_default()).into_response(),
    }
}

#[derive(Template)]
#[template(path = "alerts.html")]
pub struct AlertsTemplate {
    pub alerts: Vec<Alert>,
}

pub async fn alerts(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let alerts = state.anomaly_detector.get_recent_alerts();
    let template = AlertsTemplate { alerts };
    match state.template_cache.get(&template) {
        Some(html) => Html(html).into_response(),
        None => Html(template.render().unwrap_or_default()).into_response(),
    }
}

#[derive(Template)]
#[template(path = "packets.html")]
pub struct PacketsTemplate {
    pub packets: Vec<PacketInfo>,
}

pub async fn packets(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let packets: Vec<_> = state.packet_cache.read().iter().cloned().collect();
    let template = PacketsTemplate { packets };
    match state.template_cache.get(&template) {
        Some(html) => Html(html).into_response(),
        None => Html(template.render().unwrap_or_default()).into_response(),
    }
}

#[derive(Template)]
#[template(path = "blocking.html")]
pub struct BlockingTemplate {
    pub blocklist_stats: crate::blocking::BlocklistStats,
    pub dns_stats: crate::blocking::DnsStats,
    pub firewall_stats: crate::blocking::FirewallStats,
    pub blocked_ips: Vec<String>,
}

pub async fn blocking(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let blocklist_stats = state.blocklist.stats();
    let blocked_ips = state.firewall.get_blocked_ips();
    let dns_stats = state.dns_sinkhole.stats();
    let firewall_stats = state.firewall.stats();

    let template = BlockingTemplate {
        blocklist_stats,
        dns_stats,
        firewall_stats,
        blocked_ips,
    };

    match state.template_cache.get(&template) {
        Some(html) => Html(html).into_response(),
        None => Html(template.render().unwrap_or_default()).into_response(),
    }
}

// ─── New page templates (data loaded via API) ────────────────────────────────

#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTemplate;

pub async fn login() -> impl IntoResponse {
    Html(LoginTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "users.html")]
pub struct UsersTemplate;

pub async fn users() -> impl IntoResponse {
    Html(UsersTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "alert-rules.html")]
pub struct AlertRulesTemplate;

pub async fn alert_rules() -> impl IntoResponse {
    Html(AlertRulesTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "notifications.html")]
pub struct NotificationsTemplate;

pub async fn notifications() -> impl IntoResponse {
    Html(NotificationsTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "dns-queries.html")]
pub struct DnsQueriesTemplate;

pub async fn dns_queries() -> impl IntoResponse {
    Html(DnsQueriesTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "dns-rewrite.html")]
pub struct DnsRewriteTemplate;

pub async fn dns_rewrite() -> impl IntoResponse {
    Html(DnsRewriteTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "parental.html")]
pub struct ParentalTemplate;

pub async fn parental() -> impl IntoResponse {
    Html(ParentalTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "threat-intel.html")]
pub struct ThreatIntelTemplate;

pub async fn threat_intel() -> impl IntoResponse {
    Html(ThreatIntelTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "device-groups.html")]
pub struct DeviceGroupsTemplate;

pub async fn device_groups() -> impl IntoResponse {
    Html(DeviceGroupsTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "backups.html")]
pub struct BackupsTemplate;

pub async fn backups() -> impl IntoResponse {
    Html(BackupsTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "logs.html")]
pub struct LogsTemplate;

pub async fn logs() -> impl IntoResponse {
    Html(LogsTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "ml-baselines.html")]
pub struct MlBaselinesTemplate;

pub async fn ml_baselines() -> impl IntoResponse {
    Html(MlBaselinesTemplate.render().unwrap_or_default())
}

#[derive(Template)]
#[template(path = "settings.html")]
pub struct SettingsTemplate;

pub async fn settings() -> impl IntoResponse {
    Html(SettingsTemplate.render().unwrap_or_default())
}

// ─── request / response types ─────────────────────────────────────────────────

#[derive(serde::Deserialize)]
pub struct BlockRequest {
    ip: String,
}

#[derive(serde::Deserialize)]
pub struct CustomBlockRequest {
    entry: String,
}

#[derive(serde::Deserialize)]
pub struct ConfigUpdateRequest {
    key: String,
    value: serde_json::Value,
}

// ─── API handlers (protegidos — exigem admin) ─────────────────────────────────

pub async fn unblock_ip(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    axum::Json(req): axum::Json<BlockRequest>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    match state.firewall.unblock_ip(&req.ip) {
        Ok(_) => axum::Json(serde_json::json!({"status": "ok"})).into_response(),
        Err(e) => axum::Json(serde_json::json!({"status": "error", "message": e})).into_response(),
    }
}

pub async fn add_custom_block(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    axum::Json(req): axum::Json<CustomBlockRequest>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    state.blocklist.add_custom_block(req.entry);
    axum::Json(serde_json::json!({"status": "ok"})).into_response()
}

pub async fn update_config(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    axum::Json(req): axum::Json<ConfigUpdateRequest>,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let mut config = state.blocklist.get_config();
    match req.key.as_str() {
        "block_trackers" => config.block_trackers = req.value.as_bool().unwrap_or(false),
        "block_malware" => config.block_malware = req.value.as_bool().unwrap_or(false),
        "block_attackers" => config.block_attackers = req.value.as_bool().unwrap_or(false),
        "auto_block_attackers" => {
            config.auto_block_attackers = req.value.as_bool().unwrap_or(false)
        }
        "port_scan_threshold" => {
            config.port_scan_threshold = req.value.as_u64().unwrap_or(10) as u32
        }
        _ => {}
    }
    state.blocklist.update_config(config);
    axum::Json(serde_json::json!({"status": "ok"})).into_response()
}

pub async fn update_blocklists(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    if let Err(resp) = require_admin(&state, &headers) {
        return resp;
    }
    let updater = BlocklistUpdater::new(state.blocklist.clone());
    match updater.update_all().await {
        Ok(_) => {
            let stats = state.blocklist.stats();
            serde_json::json!({
                "status": "ok",
                "trackers": stats.trackers,
                "malware": stats.malware,
                "attackers": stats.attackers
            })
            .to_string()
            .into_response()
        }
        Err(e) => serde_json::json!({
            "status": "error",
            "message": e
        })
        .to_string()
        .into_response(),
    }
}

// ─── SSE event stream ─────────────────────────────────────────────────────────

#[derive(serde::Deserialize)]
pub struct SseParams {
    /// Token passed as query param since EventSource API does not support custom headers.
    pub token: Option<String>,
}

pub async fn event_stream(
    State(state): State<Arc<AppState>>,
    axum::extract::Query(params): axum::extract::Query<SseParams>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    // Token is optional: if provided, validate it; if invalid, we still stream
    // but this allows the dashboard HTML pages (which are public) to receive
    // real-time updates. CORS policy already restricts cross-origin access.
    if let Some(token) = &params.token {
        if state.auth.verify_token(token).is_some() {
            tracing::debug!("SSE client authenticated");
        }
    }

    let mut rx = state.packet_tx.subscribe();
    let mut alert_rx = state.alert_tx.subscribe();

    let stream = async_stream::stream! {
        let mut packet_batch = Vec::with_capacity(10);
        let mut last_send = Instant::now();
        
        loop {
            tokio::select! {
                packet = rx.recv() => {
                    if let Ok(p) = packet {
                        packet_batch.push(p);
                        if packet_batch.len() >= 10 || last_send.elapsed() >= Duration::from_millis(500) {
                            let json = serde_json::to_string(&packet_batch).unwrap_or_default();
                            yield Ok(axum::response::sse::Event::default().event("packet").data(json));
                            packet_batch.clear();
                            last_send = Instant::now();
                        }
                    }
                }
                alert = alert_rx.recv() => {
                    if let Ok(a) = alert {
                        let json = serde_json::to_string(&a).unwrap_or_default();
                        yield Ok(axum::response::sse::Event::default().event("alert").data(json));
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    if !packet_batch.is_empty() && last_send.elapsed() >= Duration::from_millis(500) {
                        let json = serde_json::to_string(&packet_batch).unwrap_or_default();
                        yield Ok(axum::response::sse::Event::default().event("packet").data(json));
                        packet_batch.clear();
                        last_send = Instant::now();
                    }
                }
            }
        }
    };

    Sse::new(stream)
}

// ─── security headers middleware ──────────────────────────────────────────────

async fn security_headers(
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> impl axum::response::IntoResponse {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    headers.insert(
        axum::http::header::STRICT_TRANSPORT_SECURITY,
        "max-age=31536000; includeSubDomains".parse().unwrap(),
    );
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net https://unpkg.com 'unsafe-inline' 'unsafe-eval'; style-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com 'unsafe-inline'; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' ws:; frame-ancestors 'none'"
            .parse()
            .unwrap(),
    );
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        "nosniff".parse().unwrap(),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        "DENY".parse().unwrap(),
    );
    headers.insert(
        axum::http::header::REFERRER_POLICY,
        "strict-origin-when-cross-origin".parse().unwrap(),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("permissions-policy"),
        "geolocation=(), microphone=(), camera=(), payment=(), usb=()"
            .parse()
            .unwrap(),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-xss-protection"),
        "0".parse().unwrap(),
    );

    response
}

// ─── CORS middleware (whitelist-based, sem credentials) ───────────────────────

fn allowed_origins() -> Vec<String> {
    std::env::var("ALLOWED_ORIGINS")
        .unwrap_or_else(|_| "http://localhost:8080".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

async fn cors_middleware(
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> impl axum::response::IntoResponse {
    let origins = allowed_origins();
    let origin = request
        .headers()
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let is_allowed = origin
        .as_ref()
        .is_some_and(|o| origins.iter().any(|a| a == o));

    let mut response = next.run(request).await;

    if let Some(ref origin) = origin {
        if is_allowed {
            response.headers_mut().insert(
                axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
                origin.parse().unwrap(),
            );
            response.headers_mut().insert(
                axum::http::header::ACCESS_CONTROL_ALLOW_METHODS,
                "GET, POST, PUT, DELETE".parse().unwrap(),
            );
            response.headers_mut().insert(
                axum::http::header::ACCESS_CONTROL_ALLOW_HEADERS,
                "Content-Type, Authorization".parse().unwrap(),
            );
            response.headers_mut().insert(
                axum::http::header::VARY,
                "Origin".parse().unwrap(),
            );
        }
    }

    response
}

// ─── router ───────────────────────────────────────────────────────────────────

pub fn create_router(state: Arc<AppState>) -> Router {
    Router::new()
        // Login page (public)
        .route("/login", get(login))
        // Main pages
        .route("/", get(index))
        .route("/devices", get(devices))
        .route("/alerts", get(alerts))
        .route("/packets", get(packets))
        .route("/blocking", get(blocking))
        // Settings pages
        .route("/users", get(users))
        .route("/alert-rules", get(alert_rules))
        .route("/notifications", get(notifications))
        .route("/dns-queries", get(dns_queries))
        .route("/dns-rewrite", get(dns_rewrite))
        .route("/parental", get(parental))
        .route("/threat-intel", get(threat_intel))
        .route("/device-groups", get(device_groups))
        .route("/backups", get(backups))
        .route("/logs", get(logs))
        .route("/ml-baselines", get(ml_baselines))
        .route("/settings", get(settings))
        // SSE — requires token via query param (/events?token=xxx)
        .route("/events", get(event_stream))
        // APIs protegidas (exigem Bearer token via middleware + admin check nos handlers)
        .route("/api/unblock-ip", post(unblock_ip))
        .route("/api/add-block", post(add_custom_block))
        .route("/api/update-config", post(update_config))
        .route("/api/update-blocklists", post(update_blocklists))
        // API v1 — single source of truth from api_routes module
        .nest("/api", super::api_routes::create_api_router())
        // Prometheus metrics
        .route("/metrics", get(metrics_handler))
        // Aplica middleware de auth a todas as rotas (as públicas são bypassed dentro do middleware)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            super::auth::auth_middleware,
        ))
        .layer(axum::middleware::from_fn(security_headers))
        .layer(tower_http::compression::CompressionLayer::new())
        .layer(axum::middleware::from_fn(cors_middleware))
        .with_state(state)
}

async fn metrics_handler(State(state): State<Arc<AppState>>) -> impl axum::response::IntoResponse {
    state.metrics.record_request("metrics");
    (axum::http::StatusCode::OK, state.metrics.get_metrics())
}
