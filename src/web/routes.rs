use axum::{
    extract::{Path, State},
    http::{header, HeaderName, HeaderValue, StatusCode},
    response::sse::{Event, KeepAlive, Sse},
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;

use super::auth::{cookie_secure, extract_token};
use crate::AppState;

// The interface travels inside the binary: no CDN, no files to go missing, and
// the content policy below can refuse everything that is not ours.
const APP_HTML: &str = include_str!("../../static/app.html");
const LOGIN_HTML: &str = include_str!("../../static/login.html");

macro_rules! assets {
    ($($name:literal => $mime:literal),* $(,)?) => {
        fn asset(name: &str) -> Option<(&'static str, &'static [u8])> {
            match name {
                $($name => Some(($mime, include_bytes!(concat!("../../static/", $name)))),)*
                _ => None,
            }
        }
    };
}

const JS: &str = "text/javascript; charset=utf-8";

assets! {
    "app.css" => "text/css; charset=utf-8",
    "icon.svg" => "image/svg+xml",
    "js/core.js" => "text/javascript; charset=utf-8",
    "js/app.js" => "text/javascript; charset=utf-8",
    "js/login.js" => "text/javascript; charset=utf-8",
    "js/overview.js" => "text/javascript; charset=utf-8",
    "js/network.js" => "text/javascript; charset=utf-8",
    "js/protection.js" => "text/javascript; charset=utf-8",
    "js/admin.js" => "text/javascript; charset=utf-8",
    "fonts/schibsted-grotesk.woff2" => "font/woff2",
}

async fn static_file(Path(name): Path<String>) -> Response {
    let Some((mime, body)) = asset(&name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let cache = if mime == JS || name.ends_with(".css") {
        "no-cache"
    } else {
        "public, max-age=604800"
    };
    (
        [(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, cache)],
        body,
    )
        .into_response()
}

async fn app_page() -> Html<&'static str> {
    Html(APP_HTML)
}

async fn login_page() -> Html<&'static str> {
    Html(LOGIN_HTML)
}

/// Every screen of the interface. They share one document; the script picks
/// the content by the address.
pub const PAGES: &[&str] = &[
    "/",
    "/honeypot",
    "/devices",
    "/alerts",
    "/packets",
    "/blocking",
    "/users",
    "/alert-rules",
    "/notifications",
    "/dns-queries",
    "/dns-rewrite",
    "/parental",
    "/threat-intel",
    "/device-groups",
    "/backups",
    "/logs",
    "/ml-baselines",
    "/settings",
];

// ─── SSE event stream ─────────────────────────────────────────────────────────

/// Live trap events, alerts and packets. The session is checked again on every
/// beat, so signing out or losing access also closes the stream.
async fn event_stream(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let token = extract_token(&headers).unwrap_or_default();
    let mut packets = state.packet_tx.subscribe();
    let mut alerts = state.live_alert_tx.subscribe();
    let mut traps = state.honeypot.subscribe();

    let event = |name: &str, json: serde_json::Result<String>| {
        Ok(Event::default().event(name).data(json.unwrap_or_default()))
    };
    let stream = async_stream::stream! {
        const MAX_BATCH: usize = 50;
        let mut batch = Vec::new();
        let mut beat = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                r = packets.recv() => match r {
                    // Past the limit the screen could not show them anyway.
                    Ok(p) => if batch.len() < MAX_BATCH { batch.push(p) },
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                },
                r = alerts.recv() => match r {
                    Ok(a) => yield event("alert", serde_json::to_string(&a)),
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                },
                r = traps.recv() => match r {
                    Ok(t) => yield event("trap", serde_json::to_string(&t)),
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                },
                _ = beat.tick() => {
                    if state.auth.verify_token(&token).is_none() {
                        break;
                    }
                    if !batch.is_empty() {
                        yield event("packet", serde_json::to_string(&batch));
                        batch.clear();
                    }
                }
            }
        }
    };
    Sse::new(stream).keep_alive(KeepAlive::default())
}

// ─── security headers middleware ──────────────────────────────────────────────

async fn security_headers(
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let fixed = [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            HeaderName::from_static("permissions-policy"),
            "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
        ),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
    ];
    for (name, value) in fixed {
        headers.insert(name, HeaderValue::from_static(value));
    }
    // Network data must not stay in the browser or in a proxy after sign-out.
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    // Over plain HTTP this header would lock the user out of the panel.
    if cookie_secure() {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    response
}

// ─── router ───────────────────────────────────────────────────────────────────

pub fn create_router(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        .route("/login", get(login_page))
        .route("/static/{*name}", get(static_file))
        .route("/events", get(event_stream))
        .route("/metrics", get(metrics_handler))
        .nest("/api", super::api_routes::create_api_router());
    for page in PAGES {
        router = router.route(page, get(app_page));
    }
    router
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            super::auth::auth_middleware,
        ))
        .layer(axum::middleware::from_fn(security_headers))
        .layer(tower_http::compression::CompressionLayer::new())
        .with_state(state)
}

async fn metrics_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.metrics.record_request("metrics");
    state.metrics.get_metrics()
}
