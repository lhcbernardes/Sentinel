use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tracing::{error, info, warn, Level};
use tracing_subscriber::FmtSubscriber;

use sentinel_rs::devices::oui;
use sentinel_rs::honeypot::{HoneypotConfig, HoneypotManager};
use sentinel_rs::sniffer::{list_interfaces, Sniffer};
use sentinel_rs::threatintel::ThreatIntelligence;
use sentinel_rs::{alerts, anomaly, blocking, db, devices, web, AppState, Components};

fn setup_logging() {
    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .with_target(false)
        .with_thread_ids(false)
        .with_file(true)
        .with_line_number(true)
        .finish();

    if let Err(e) = tracing::subscriber::set_global_default(subscriber) {
        eprintln!("Failed to set tracing subscriber: {}", e);
    }
}

/// Ctrl+C, or the SIGTERM that systemd and Docker send. Without the second one
/// the firewall rules would be left behind when the service stops.
async fn wait_for_shutdown() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = ctrl_c => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = ctrl_c.await;
}

fn get_oui_path() -> PathBuf {
    std::env::var("OUI_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("data/oui.txt"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    setup_logging();

    info!("Starting Sentinel-RS - Network Security Monitor with Blocking");

    let interfaces = list_interfaces();
    if interfaces.is_empty() {
        warn!("No network interface available for capture. Traps and the dashboard still work.");
    }
    info!("Available interfaces: {:?}", interfaces);
    let interface = std::env::var("INTERFACE").unwrap_or_default();

    // Initialize database path first
    let db_path = std::env::var("DB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("data/sentinel.db"));

    if let Some(parent) = db_path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            warn!("Failed to create data directory {:?}: {}", parent, e);
        }
    }

    // Initialize OUI database as a tokio task (non-blocking)
    let oui_path = get_oui_path();
    tokio::spawn(async move {
        if oui_path.exists() {
            match oui::load_oui_database(&oui_path) {
                Ok(()) => info!("OUI database loaded from {:?}", oui_path),
                Err(e) => info!("OUI database error: {}", e),
            }
        } else {
            info!(
                "OUI file not found at {:?} - skipping manufacturer lookup",
                oui_path
            );
        }
    });

    // Initialize database (can run in parallel with OUI loading)
    let database =
        Arc::new(db::Database::new(&db_path).map_err(|e| format!("Database error: {}", e))?);
    info!("Database initialized at {:?}", db_path);

    // Initialize managers
    let (alert_tx, _) = broadcast::channel(1000);
    let device_manager = Arc::new(devices::DeviceManager::new(alert_tx.clone()));
    match database.get_devices() {
        Ok(known) => device_manager.load_known(known),
        Err(e) => tracing::warn!("Known devices not loaded: {e}"),
    }
    let anomaly_detector = Arc::new(anomaly::AnomalyDetector::new(alert_tx.clone()));

    // Initialize blocking components
    let blocklist = Arc::new(blocking::Blocklist::new());
    let dns_rewrite = Arc::new(blocking::DnsRewriteManager::new());

    // Load blocklists as a tokio task
    let blocklist_clone = blocklist.clone();
    tokio::spawn(async move {
        blocklist_clone.load_default_lists();
        let blocklists_dir = PathBuf::from("data/blocklists");
        if blocklists_dir.exists() {
            if let Ok(count) = blocklist_clone.load_from_file(
                &blocklists_dir.join("trackers.txt"),
                blocking::BlockType::Tracker,
            ) {
                info!("Loaded {} tracker domains", count);
            }
            if let Ok(count) = blocklist_clone.load_from_file(
                &blocklists_dir.join("malware.txt"),
                blocking::BlockType::Malware,
            ) {
                info!("Loaded {} malware domains", count);
            }
        }
    });

    let dns_sinkhole_enabled = std::env::var("DNS_ENABLED")
        .map(|v| v == "true")
        .unwrap_or(false);

    let dns_upstream = match std::env::var("DNS_UPSTREAM") {
        Ok(v) if !v.trim().is_empty() => v
            .trim()
            .parse()
            .or_else(|_| v.trim().parse().map(|ip| std::net::SocketAddr::new(ip, 53)))
            .map_err(|_| format!("DNS_UPSTREAM is not an IP address: {v}"))?,
        _ => std::net::SocketAddr::from(([1, 1, 1, 1], 53)),
    };
    let dns_sinkhole = Arc::new(blocking::DnsSinkhole::new(
        blocklist.clone(),
        dns_rewrite.clone(),
        dns_upstream,
    ));

    let firewall_enabled = std::env::var("FIREWALL_ENABLED")
        .map(|v| v == "true")
        .unwrap_or(true);

    let firewall = Arc::new(blocking::FirewallManager::new(
        blocklist.clone(),
        "SENTINEL-RS",
    ));

    // Wait for blocklist loading to complete
    // OUI loading is running in background, don't wait for it

    // Trusted addresses come first, so a restored block can never hit one.
    for t in database.trusted_ips()? {
        firewall.set_trusted(&t.ip, true);
    }
    if firewall_enabled {
        match firewall.init() {
            Ok(()) => {
                info!("Firewall manager initialized");
                for b in database.blocked_ips()? {
                    if let Err(e) = firewall.block_ip(&b.ip) {
                        warn!("Saved block of {} not applied: {}", b.ip, e);
                    }
                }
            }
            Err(e) => error!("Firewall inactive, nothing will be blocked: {}", e),
        }
    }

    let geoip = firewall.get_geoip();
    anomaly_detector.set_geoip(geoip.clone(), firewall.get_blocked_countries_set());
    if let Ok(path) = std::env::var("GEOIP_DB_PATH") {
        let _ = geoip.load_database(path);
    }

    let threat_intel = Arc::new(ThreatIntelligence::new());
    let honeypot = Arc::new(HoneypotManager::new(
        HoneypotConfig::from_env(),
        database.clone(),
        firewall.clone(),
        threat_intel.clone(),
        alert_tx.clone(),
    ));

    let app_state = Arc::new(AppState::new(Components {
        device_manager: device_manager.clone(),
        anomaly_detector: anomaly_detector.clone(),
        database: database.clone(),
        blocklist: blocklist.clone(),
        dns_sinkhole: dns_sinkhole.clone(),
        firewall: firewall.clone(),
        dns_rewrite: dns_rewrite.clone(),
        threat_intel: threat_intel.clone(),
        honeypot: honeypot.clone(),
        dns_enabled: dns_sinkhole_enabled,
        interface: interface.clone(),
    })?);
    app_state.restore_settings();

    tokio::spawn(alerts::dispatcher::run(
        app_state.clone(),
        alert_tx.subscribe(),
    ));
    let state_for_packets = app_state.clone();
    let mut packet_rx = app_state.packet_tx.subscribe();
    tokio::spawn(async move {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            match packet_rx.recv().await {
                Ok(packet) => state_for_packets.record_packet(packet),
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => break,
            }
        }
    });
    // The panel takes its port before the traps do: a trap configured on the
    // same port must lose the dispute, not lock the administrator out.
    let addr = std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let listener = tokio::net::TcpListener::bind(&addr).await.map_err(|e| {
        error!("Failed to bind to {}: {}", addr, e);
        format!("Failed to bind to {}: {}", addr, e)
    })?;
    info!("Web server listening on http://{}", addr);

    honeypot.start().await;

    if std::env::var("THREAT_FEEDS_ENABLED").map_or(true, |v| v != "false") {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
            loop {
                interval.tick().await;
                if let Err(e) = threat_intel.update_all().await {
                    warn!("Threat feeds unavailable: {}", e);
                }
            }
        });
    }

    let state_for_backup = app_state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            if state_for_backup.backup.should_auto_backup() {
                let content = state_for_backup.backup_content();
                if let Err(e) = state_for_backup.backup.create_backup(content) {
                    warn!("Automatic backup failed: {}", e);
                }
            }
        }
    });

    // Shared shutdown flag for sniffer thread
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    // Start sniffer (skip if no permissions)
    let sniffer_enabled = std::env::var("SNIFFER_ENABLED")
        .map(|v| v != "false")
        .unwrap_or(true);

    if sniffer_enabled {
        let sniffer = Sniffer::new(interface);

        // Start background tasks for managers
        device_manager.clone().start_sync_task(database.clone());

        let ad_cleanup = anomaly_detector.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                ad_cleanup.cleanup();
            }
        });

        sniffer.start(
            app_state.packet_tx.clone(),
            device_manager,
            anomaly_detector,
            database.clone(),
            shutdown_flag.clone(),
        );
        info!("Sniffer and background managers started");
    }

    // Start web server and async tasks on a single tokio runtime
    let router = web::create_router(app_state.clone());
    // Start DNS sinkhole as a tokio task (not a separate runtime)
    if dns_sinkhole_enabled {
        let dns_port: u16 = std::env::var("DNS_PORT")
            .map(|p| p.parse().unwrap_or(53))
            .unwrap_or(53);

        let dns = dns_sinkhole.clone();
        tokio::spawn(async move {
            if let Err(e) = dns.start(dns_port).await {
                tracing::error!("DNS filter not started: {}", e);
            }
        });
    }

    // Start periodic session cleanup task
    let auth_for_cleanup = app_state.auth.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300)); // every 5 min
        loop {
            interval.tick().await;
            auth_for_cleanup.cleanup_expired();
            tracing::debug!("Cleaned up expired sessions and login attempts");
        }
    });

    // Start periodic database cleanup task
    let db_for_cleanup = database.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600)); // every hour
        interval.tick().await; // skip the first immediate tick
        loop {
            interval.tick().await;
            if let Err(e) = db_for_cleanup.cleanup_trap_events(30) {
                tracing::warn!("Trap cleanup failed: {}", e);
            }
            match db_for_cleanup.cleanup_old_logs(30) {
                Ok(count) => {
                    if count > 0 {
                        tracing::info!("Periodic cleanup removed {} old records", count);
                    }
                }
                Err(e) => tracing::warn!("Periodic cleanup failed: {}", e),
            }
        }
    });

    // Open dashboards hold a live connection that never ends by itself, so the
    // drain has a limit: past it the process leaves and frees its ports.
    const DRAIN_LIMIT: std::time::Duration = std::time::Duration::from_secs(3);
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let shutdown_flag_for_signal = shutdown_flag.clone();
    let firewall_for_cleanup = firewall.clone();
    tokio::spawn(async move {
        wait_for_shutdown().await;
        info!("Shutdown signal received — draining connections...");
        shutdown_flag_for_signal.store(true, Ordering::SeqCst);
        firewall_for_cleanup.cleanup();
        let _ = stop_tx.send(true);
    });
    let mut drain_rx = stop_rx.clone();
    let service = router.into_make_service_with_connect_info::<std::net::SocketAddr>();
    // `tap_io` is what lets axum hand the visitor's address to the handlers.
    let listener = axum::serve::ListenerExt::tap_io(
        web::listener::LimitedListener::new(listener, web::auth::trusted_proxy()),
        |_| {},
    );
    let server = axum::serve(listener, service).with_graceful_shutdown(async move {
        let _ = drain_rx.wait_for(|stop| *stop).await;
    });
    tokio::select! {
        result = async { server.await } => result.map_err(|e| {
            error!("Web server error: {}", e);
            format!("Web server error: {}", e)
        })?,
        _ = async {
            let _ = stop_rx.wait_for(|stop| *stop).await;
            tokio::time::sleep(DRAIN_LIMIT).await;
        } => info!("Closing the dashboards still open"),
    }

    info!("Sentinel-RS shut down gracefully");
    Ok(())
}
