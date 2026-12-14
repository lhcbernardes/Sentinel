//! Exercises the real router the way a browser, a program or an intruder would.
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{header, Request, Response, StatusCode};
use axum::Router;
use sentinel_rs::auth::UserRole;
use sentinel_rs::honeypot::{HoneypotConfig, HoneypotManager};
use sentinel_rs::{anomaly, blocking, db, devices, threatintel, web, AppState, Components};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::broadcast;
use tower::ServiceExt;

const PASSWORD: &str = "Correct#Horse9";
const HOST: &str = "sentinel.lan:8080";
const PEER: &str = "192.0.2.50";

struct App {
    router: Router,
    state: Arc<AppState>,
    _dir: tempfile::TempDir,
}

fn app() -> App {
    let dir = tempfile::tempdir().unwrap();
    let database = Arc::new(db::Database::new(&dir.path().join("t.db")).unwrap());
    let (alert_tx, _) = broadcast::channel(16);
    let blocklist = Arc::new(blocking::Blocklist::new());
    let dns_rewrite = Arc::new(blocking::DnsRewriteManager::new());
    let firewall = Arc::new(blocking::FirewallManager::simulated(blocklist.clone()));
    let threat_intel = Arc::new(threatintel::ThreatIntelligence::new());
    let config = HoneypotConfig {
        enabled: false,
        bind: [127, 0, 0, 1].into(),
        ports: vec![],
        http_port: None,
    };
    let honeypot = Arc::new(HoneypotManager::new(
        config,
        database.clone(),
        firewall.clone(),
        threat_intel.clone(),
        alert_tx.clone(),
    ));
    let state = Arc::new(
        AppState::new(Components {
            device_manager: Arc::new(devices::DeviceManager::new(alert_tx.clone())),
            anomaly_detector: Arc::new(anomaly::AnomalyDetector::new(alert_tx)),
            dns_sinkhole: Arc::new(blocking::DnsSinkhole::new(
                blocklist.clone(),
                dns_rewrite.clone(),
                "127.0.0.1:1".parse().unwrap(),
            )),
            database,
            blocklist,
            firewall,
            dns_rewrite,
            threat_intel,
            honeypot,
            dns_enabled: false,
            interface: String::new(),
        })
        .unwrap(),
    );
    state.auth.change_password("admin", PASSWORD).unwrap();
    state
        .auth
        .add_user("maria".into(), PASSWORD.into(), UserRole::Viewer)
        .unwrap();
    let peer = SocketAddr::new(PEER.parse().unwrap(), 50000);
    App {
        router: web::create_router(state.clone()).layer(MockConnectInfo(peer)),
        state,
        _dir: dir,
    }
}

impl App {
    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Response<Body> {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, HOST)
            .header(header::CONTENT_TYPE, "application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        self.router
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap()
    }

    /// Signs in as a browser does and returns the cookie.
    async fn cookie(&self, user: &str) -> String {
        let body = format!(r#"{{"username":"{user}","password":"{PASSWORD}"}}"#);
        let r = self.send("POST", "/api/v1/login", &[], &body).await;
        assert_eq!(r.status(), StatusCode::OK);
        let cookie = r.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        cookie.split(';').next().unwrap().to_string()
    }
}

async fn text(r: Response<Body>) -> String {
    let bytes = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn nothing_is_visible_without_a_session() {
    let app = app();
    for page in web::routes::PAGES {
        let r = app.send("GET", page, &[], "").await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER, "{page}");
        assert_eq!(r.headers()[header::LOCATION], "/login");
    }
    for path in [
        "/events",
        "/metrics",
        "/api/v1/status",
        "/api/v1/devices",
        "/api/v1/packets",
        "/api/v1/honeypot/overview",
        "/api/v1/honeypot/events",
        "/api/v1/blocklist/ips",
        "/api/v1/system",
        "/api/v1/backups/sentinel-backup-1.json",
    ] {
        let r = app.send("GET", path, &[], "").await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
    let r = app
        .send(
            "GET",
            "/api/v1/me",
            &[("cookie", "sentinel_session=forged")],
            "",
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    for path in ["/login", "/api/v1/health", "/static/app.css"] {
        let r = app.send("GET", path, &[], "").await;
        assert_eq!(r.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn cookie_session_works_and_ends_on_logout() {
    let app = app();
    let cookie = app.cookie("admin").await;
    let auth = [
        ("cookie", cookie.as_str()),
        ("origin", "http://sentinel.lan:8080"),
    ];
    for path in [
        "/",
        "/api/v1/honeypot/overview",
        "/api/v1/system",
        "/metrics",
    ] {
        let r = app.send("GET", path, &auth, "").await;
        assert_eq!(r.status(), StatusCode::OK, "{path}");
    }
    let r = app.send("POST", "/api/v1/logout", &auth, "").await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = app.send("GET", "/api/v1/me", &auth, "").await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn another_site_cannot_act_for_the_user() {
    let app = app();
    let cookie = app.cookie("admin").await;
    let body = r#"{"ip":"203.0.113.9"}"#;
    for headers in [
        vec![
            ("cookie", cookie.as_str()),
            ("origin", "https://evil.example"),
        ],
        vec![("cookie", cookie.as_str()), ("origin", "null")],
        vec![("cookie", cookie.as_str())],
    ] {
        let r = app
            .send("POST", "/api/v1/blocklist/ips", &headers, body)
            .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }
    assert!(app.state.firewall.get_blocked_ips().is_empty());
}

#[tokio::test]
async fn viewer_can_look_but_not_change() {
    let app = app();
    let cookie = app.cookie("maria").await;
    let auth = [
        ("cookie", cookie.as_str()),
        ("origin", "http://sentinel.lan:8080"),
    ];
    let r = app
        .send("GET", "/api/v1/honeypot/overview", &auth, "")
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    for (method, path, body) in [
        ("POST", "/api/v1/blocklist/ips", r#"{"ip":"203.0.113.9"}"#),
        (
            "PUT",
            "/api/v1/honeypot/policy",
            r#"{"mode":"auto","threshold":5}"#,
        ),
        ("POST", "/api/v1/trusted", r#"{"ip":"203.0.113.9"}"#),
        ("PUT", "/api/v1/users/maria", r#"{"role":"admin"}"#),
        (
            "PUT",
            "/api/v1/users/admin/password",
            r#"{"new_password":"Stolen#Pass1"}"#,
        ),
        ("POST", "/api/v1/backups", ""),
        ("POST", "/api/v1/netflow/collect", "{}"),
    ] {
        let r = app.send(method, path, &auth, body).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
}

#[tokio::test]
async fn block_trust_and_unblock() {
    let app = app();
    let cookie = app.cookie("admin").await;
    let auth = [
        ("cookie", cookie.as_str()),
        ("origin", "http://sentinel.lan:8080"),
    ];
    let block = |ip: &str| format!(r#"{{"ip":"{ip}"}}"#);
    for (ip, expected) in [
        ("203.0.113.9", StatusCode::OK),
        (PEER, StatusCode::BAD_REQUEST),
        ("127.0.0.1", StatusCode::BAD_REQUEST),
        ("not-an-ip", StatusCode::BAD_REQUEST),
    ] {
        let r = app
            .send("POST", "/api/v1/blocklist/ips", &auth, &block(ip))
            .await;
        assert_eq!(r.status(), expected, "{ip}");
    }
    assert_eq!(app.state.database.blocked_ips().unwrap().len(), 1);
    let r = app
        .send("POST", "/api/v1/trusted", &auth, &block("203.0.113.9"))
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(!app.state.firewall.is_ip_blocked("203.0.113.9"));
    assert!(app.state.database.blocked_ips().unwrap().is_empty());
    let r = app
        .send(
            "POST",
            "/api/v1/blocklist/ips",
            &auth,
            &block("203.0.113.9"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn stored_secrets_are_never_sent_back() {
    let app = app();
    let cookie = app.cookie("admin").await;
    let auth = [
        ("cookie", cookie.as_str()),
        ("origin", "http://sentinel.lan:8080"),
    ];
    let path = "/api/v1/notifications/config";
    let mut config: serde_json::Value =
        serde_json::from_str(&text(app.send("GET", path, &auth, "").await).await).unwrap();
    config["data"]["webhook"] =
        serde_json::json!({"enabled": true, "url": "https://example.com/hook/s3cret"});
    let r = app
        .send("PUT", path, &auth, &config["data"].to_string())
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    let shown = text(app.send("GET", path, &auth, "").await).await;
    assert!(!shown.contains("s3cret"));
    // Saving the masked form again keeps the stored value.
    let shown: serde_json::Value = serde_json::from_str(&shown).unwrap();
    app.send("PUT", path, &auth, &shown["data"].to_string())
        .await;
    let stored = app.state.notifications.get_config().webhook.unwrap();
    assert_eq!(stored.url, "https://example.com/hook/s3cret");
}

#[tokio::test]
async fn backup_names_cannot_reach_other_files() {
    let app = app();
    let cookie = app.cookie("admin").await;
    let auth = [
        ("cookie", cookie.as_str()),
        ("origin", "http://sentinel.lan:8080"),
    ];
    for (method, path) in [
        ("GET", "/api/v1/backups/..%2F..%2FCargo.toml"),
        ("DELETE", "/api/v1/backups/..%2F..%2FCargo.toml"),
        ("POST", "/api/v1/backups/..%2F..%2FCargo.toml/restore"),
    ] {
        let r = app.send(method, path, &auth, "").await;
        assert!(r.status().is_client_error() || r.status().is_server_error());
    }
    assert!(std::path::Path::new("Cargo.toml").exists());
}

#[tokio::test]
async fn policy_refuses_inline_and_foreign_code() {
    let app = app();
    let r = app.send("GET", "/login", &[], "").await;
    let csp = r.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("script-src 'self';") && !csp.contains("unsafe"));
    assert!(!r.headers().contains_key(header::STRICT_TRANSPORT_SECURITY));
    // With that policy an inline script or handler would silently not run.
    for html in [
        text(r).await,
        include_str!("../static/app.html").to_string(),
    ] {
        assert!(
            !html.contains("<script>") && !html.contains(" onclick=") && !html.contains(" style=")
        );
    }
}

#[tokio::test]
async fn restoring_a_backup_follows_the_rules_of_a_manual_change() {
    let app = app();
    let cookie = app.cookie("admin").await;
    let origin = format!("http://{HOST}");
    let auth = [("cookie", cookie.as_str()), ("origin", origin.as_str())];
    app.state.firewall.block_ip("203.0.113.9").unwrap();
    app.state
        .database
        .save_blocked_ip("203.0.113.9", "ips")
        .unwrap();

    let mut data = serde_json::json!({
        "version": "1.0.0", "timestamp": 0, "database": null, "blocklist": null,
        "custom_rules": [],
        "blocked_ips": [PEER, "2001:DB8::1"],
        "trusted_ips": [["203.0.113.9", "mine"]],
    });
    data["config"] = serde_json::to_value(app.state.backup.get_config()).unwrap();
    let r = app
        .send("POST", "/api/v1/backups/restore", &auth, &data.to_string())
        .await;
    assert_eq!(r.status(), StatusCode::OK);

    // Not the address of who asked, not the trusted one, and in the usual form.
    assert_eq!(app.state.firewall.get_blocked_ips(), ["2001:db8::1"]);
    assert_eq!(app.state.backup_content().blocked_ips, ["2001:db8::1"]);
}
