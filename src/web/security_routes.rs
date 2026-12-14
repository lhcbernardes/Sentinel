//! Traps, trusted addresses, blocked addresses and machine status.
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{delete, get, put},
    Router,
};
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::honeypot::IpsPolicy;
use crate::web::api::ApiResponse;
use crate::web::auth::{client_ip, require_admin};
use crate::AppState;

type S = State<Arc<AppState>>;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/honeypot/overview", get(overview))
        .route("/v1/honeypot/events", get(events))
        .route("/v1/honeypot/policy", put(set_policy))
        .route("/v1/trusted", get(trusted_list).post(trusted_add))
        .route("/v1/trusted/{ip}", delete(trusted_remove))
        .route("/v1/blocklist/ips", get(blocked_list).post(block))
        .route("/v1/blocklist/ips/{ip}", delete(unblock))
        .route("/v1/system", get(system))
}

pub fn fail(status: StatusCode, message: String) -> Response {
    (status, Json(ApiResponse::<()>::err(message))).into_response()
}

fn bad(message: impl Into<String>) -> Response {
    fail(StatusCode::BAD_REQUEST, message.into())
}

fn reply<T: serde::Serialize>(result: Result<T, String>) -> Response {
    match result {
        Ok(data) => Json(ApiResponse::ok(data)).into_response(),
        Err(e) => {
            tracing::error!("Request failed: {e}");
            fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Falha ao consultar os dados".to_string(),
            )
        }
    }
}

/// Database and firewall calls block, so they leave the async threads free.
pub async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
}

pub fn normalize(ip: &str) -> Result<String, String> {
    ip.trim()
        .parse::<IpAddr>()
        .map(|ip| ip.to_canonical().to_string())
        .map_err(|_| "Endereço IP inválido".to_string())
}

async fn overview(State(state): S) -> Response {
    reply(blocking(move || state.honeypot.overview()).await)
}

#[derive(Deserialize)]
struct EventQuery {
    page: Option<usize>,
    limit: Option<usize>,
    ip: Option<String>,
}

async fn events(State(state): S, Query(q): Query<EventQuery>) -> Response {
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q
        .page
        .unwrap_or(1)
        .saturating_sub(1)
        .saturating_mul(limit)
        .min(1_000_000);
    let ip = match q.ip.filter(|s| !s.trim().is_empty()).map(|s| normalize(&s)) {
        Some(Err(e)) => return bad(e),
        Some(Ok(ip)) => Some(ip),
        None => None,
    };
    reply(blocking(move || state.database.trap_events(limit, offset, ip.as_deref())).await)
}

async fn set_policy(
    State(state): S,
    headers: HeaderMap,
    Json(policy): Json<IpsPolicy>,
) -> Response {
    let user = match require_admin(&state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let s = state.clone();
    if let Err(e) = blocking(move || s.honeypot.set_policy(policy)).await {
        return bad(e);
    }
    state.logs.warning(
        "ips",
        &format!(
            "{} set automatic blocking to {:?}, {} hits per hour",
            user.sub, policy.mode, policy.threshold
        ),
    );
    Json(ApiResponse::ok(policy)).into_response()
}

async fn trusted_list(State(state): S) -> Response {
    reply(blocking(move || state.database.trusted_ips()).await)
}

#[derive(Deserialize)]
struct TrustRequest {
    ip: String,
    #[serde(default)]
    reason: String,
}

async fn trusted_add(
    State(state): S,
    headers: HeaderMap,
    Json(req): Json<TrustRequest>,
) -> Response {
    let user = match require_admin(&state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = match normalize(&req.ip) {
        Ok(ip) => ip,
        Err(e) => return bad(e),
    };
    let reason: String = req.reason.trim().chars().take(120).collect();
    let (s, addr) = (state.clone(), ip.clone());
    let result = blocking(move || {
        s.database.add_trusted_ip(&addr, &reason)?;
        s.firewall.set_trusted(&addr, true);
        // Trusting someone who is blocked means letting them back in.
        s.firewall.unblock_ip(&addr)?;
        s.database.remove_blocked_ip(&addr)
    })
    .await;
    if result.is_ok() {
        state
            .logs
            .info("ips", &format!("{} marked {ip} as trusted", user.sub));
    }
    reply(result)
}

async fn trusted_remove(State(state): S, headers: HeaderMap, Path(ip): Path<String>) -> Response {
    let user = match require_admin(&state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = match normalize(&ip) {
        Ok(ip) => ip,
        Err(e) => return bad(e),
    };
    let (s, addr) = (state.clone(), ip.clone());
    let result = blocking(move || {
        let removed = s.database.remove_trusted_ip(&addr)?;
        if removed {
            s.firewall.set_trusted(&addr, false);
        }
        Ok(removed)
    })
    .await;
    match result {
        Ok(true) => {
            state
                .logs
                .info("ips", &format!("{} removed the trust in {ip}", user.sub));
            Json(ApiResponse::ok(())).into_response()
        }
        Ok(false) => fail(
            StatusCode::NOT_FOUND,
            "Este IP não está na lista".to_string(),
        ),
        Err(e) => reply::<()>(Err(e)),
    }
}

async fn blocked_list(State(state): S) -> Response {
    reply(blocking(move || state.database.blocked_ips()).await)
}

#[derive(Deserialize)]
struct BlockRequest {
    ip: String,
}

async fn block(
    State(state): S,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<BlockRequest>,
) -> Response {
    let user = match require_admin(&state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = match normalize(&req.ip) {
        Ok(ip) => ip,
        Err(e) => return bad(e),
    };
    if ip == client_ip(peer, &headers).to_string() {
        return bad("Este é o endereço que você está usando agora");
    }
    let (s, addr) = (state.clone(), ip.clone());
    let result = blocking(move || {
        s.firewall.block_ip(&addr)?;
        s.database.save_blocked_ip(&addr, "manual")
    })
    .await;
    match result {
        Ok(()) => {
            state.stats.record_blocked_ip();
            state
                .logs
                .warning("ips", &format!("{} blocked {ip}", user.sub));
            Json(ApiResponse::ok(())).into_response()
        }
        Err(e) => bad(e),
    }
}

async fn unblock(State(state): S, headers: HeaderMap, Path(ip): Path<String>) -> Response {
    let user = match require_admin(&state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = match normalize(&ip) {
        Ok(ip) => ip,
        Err(e) => return bad(e),
    };
    let (s, addr) = (state.clone(), ip.clone());
    let result = blocking(move || {
        s.firewall.unblock_ip(&addr)?;
        s.database.remove_blocked_ip(&addr)
    })
    .await;
    match result {
        Ok(()) => {
            state
                .logs
                .info("ips", &format!("{} unblocked {ip}", user.sub));
            Json(ApiResponse::ok(())).into_response()
        }
        Err(e) => bad(e),
    }
}

async fn system(State(state): S) -> Response {
    reply(
        blocking(move || {
            let usage = state.system.sample();
            let db = state.database.get_stats();
            Ok(serde_json::json!({
                "usage": usage,
                "database": db,
                "uptime_seconds": state.started_at.elapsed().as_secs(),
                "firewall": state.firewall.stats(),
                "geoip_loaded": state.firewall.get_geoip().is_loaded(),
            }))
        })
        .await,
    )
}
