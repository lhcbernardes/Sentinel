use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::auth::JwtPayload;
use crate::AppState;

const COOKIE: &str = "sentinel_session";
const COOKIE_MAX_AGE: u32 = 86_400;

/// Everything not listed here needs a session: a new route is born protected.
fn is_public(path: &str) -> bool {
    matches!(path, "/login" | "/api/v1/login" | "/api/v1/health") || path.starts_with("/static/")
}

/// Changes a regular user may make. All the others are for administrators,
/// whatever the handler itself checks.
fn viewer_may_write(path: &str, user: &str) -> bool {
    matches!(
        path,
        "/api/v1/logout" | "/api/v1/refresh" | "/api/v1/threatintel/lookup" | "/api/v1/dpi/inspect"
    ) || path == format!("/api/v1/users/{user}/password")
}

pub async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let headers = request.headers();
    let writes = !matches!(*request.method(), Method::GET | Method::HEAD);

    // A browser always sends Origin on these requests. Programs that send a
    // Bearer token are not exposed to cross-site requests.
    if writes && bearer(headers).is_none() && !same_origin(headers) {
        return forbidden("Requisição recusada: origem diferente");
    }
    if is_public(path) {
        return next.run(request).await;
    }
    if path == "/metrics" && has_metrics_token(headers) {
        return next.run(request).await;
    }

    let Some(user) = extract_token(headers).and_then(|t| state.auth.verify_token(&t)) else {
        return if path.starts_with("/api/") || matches!(path, "/events" | "/metrics") {
            unauthorized("Autenticação obrigatória")
        } else {
            Redirect::to("/login").into_response()
        };
    };
    if writes && user.role != "admin" && !viewer_may_write(path, &user.sub) {
        return forbidden("Acesso restrito a administradores");
    }
    next.run(request).await
}

/// `ALLOWED_ORIGINS` is only needed behind a proxy that rewrites Host.
fn same_origin(headers: &HeaderMap) -> bool {
    let text = |name: header::HeaderName| headers.get(name).and_then(|v| v.to_str().ok());
    let Some(origin) = text(header::ORIGIN) else {
        // No Origin and no cookie: not a browser acting for a signed-in user.
        return !headers.contains_key(header::COOKIE);
    };
    let host = origin.split_once("://").map(|(_, h)| h);
    host.is_some() && host == text(header::HOST)
        || std::env::var("ALLOWED_ORIGINS")
            .is_ok_and(|list| list.split(',').any(|o| o.trim() == origin))
}

/// Lets Prometheus in with its own token, which opens nothing else.
fn has_metrics_token(headers: &HeaderMap) -> bool {
    let Ok(expected) = std::env::var("SENTINEL_METRICS_TOKEN") else {
        return false;
    };
    let given = bearer(headers).unwrap_or_default();
    expected.len() >= 16
        && expected.len() == given.len()
        && expected
            .bytes()
            .zip(given.bytes())
            .fold(0, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// The reverse proxy in front of the panel, when there is one.
pub fn trusted_proxy() -> Option<IpAddr> {
    let ip: IpAddr = std::env::var("TRUSTED_PROXY").ok()?.trim().parse().ok()?;
    Some(ip.to_canonical())
}

/// Who is really asking. `X-Forwarded-For` only counts when the connection
/// comes from the configured proxy: anyone else could write what they like.
pub fn client_ip(peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    forwarded_ip(peer.ip().to_canonical(), trusted_proxy(), headers)
}

fn forwarded_ip(peer: IpAddr, proxy: Option<IpAddr>, headers: &HeaderMap) -> IpAddr {
    if proxy != Some(peer) {
        return peer;
    }
    // The proxy adds its entry at the end; the ones before came from outside.
    headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .map_or(peer, |ip| ip.to_canonical())
}

pub fn cookie_secure() -> bool {
    std::env::var("COOKIE_SECURE").is_ok_and(|v| v == "true")
}

/// Session cookie for `token`, or the one that erases it when `None`.
pub fn session_cookie(token: Option<&str>) -> HeaderValue {
    let secure = if cookie_secure() { "; Secure" } else { "" };
    let (value, age) = match token {
        Some(t) => (t, COOKIE_MAX_AGE),
        None => ("", 0),
    };
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}"
    ))
    .expect("a JWT only has header-safe characters")
}

// ─── helpers de autorização (usados pelos handlers) ─────────────────────────

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|t| !t.is_empty())
}

/// Token do header `Authorization` (programas) ou do cookie (navegador).
pub fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(token) = bearer(headers) {
        return Some(token.to_string());
    }
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, value)| *name == COOKIE && !value.is_empty())
        .map(|(_, value)| value.to_string())
}

/// Verifica presença e validade do token. Retorna o payload ou uma `Response`
/// 401 pronta para retornar do handler.
#[allow(clippy::result_large_err)]
pub fn require_auth(state: &AppState, headers: &HeaderMap) -> Result<JwtPayload, Response> {
    extract_token(headers)
        .and_then(|t| state.auth.verify_token(&t))
        .ok_or_else(|| unauthorized("Autenticação obrigatória"))
}

/// Igual a `require_auth`, mas exige role `admin`.
#[allow(clippy::result_large_err)]
pub fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<JwtPayload, Response> {
    let payload = require_auth(state, headers)?;
    if payload.role != "admin" {
        return Err(forbidden("Acesso restrito a administradores"));
    }
    Ok(payload)
}

// ─── respostas de erro ───────────────────────────────────────────────────────

fn refuse(status: StatusCode, msg: &str) -> Response {
    let body = serde_json::json!({"success": false, "error": msg, "code": status.as_u16()});
    (status, axum::Json(body)).into_response()
}

fn unauthorized(msg: &str) -> Response {
    refuse(StatusCode::UNAUTHORIZED, msg)
}

fn forbidden(msg: &str) -> Response {
    refuse(StatusCode::FORBIDDEN, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_address_is_believed_only_from_the_proxy() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (proxy, client) = (ip("192.0.2.1"), ip("198.51.100.7"));
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.9, 198.51.100.7"),
        );
        assert_eq!(forwarded_ip(proxy, Some(proxy), &headers), client);
        assert_eq!(forwarded_ip(proxy, None, &headers), proxy);
        let stranger = ip("192.0.2.66");
        assert_eq!(forwarded_ip(stranger, Some(proxy), &headers), stranger);
        assert_eq!(forwarded_ip(proxy, Some(proxy), &HeaderMap::new()), proxy);
    }
}
