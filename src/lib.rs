pub mod alerts;
pub mod anomaly;
pub mod auth;
pub mod backup;
pub mod blocking;
pub mod db;
pub mod devices;
pub mod error;
pub mod history;
pub mod honeypot;
pub mod logs;
pub mod metrics;
pub mod network;
pub mod notifications;
pub mod sniffer;
pub mod stats;
pub mod system;
pub mod threatintel;
pub mod utils;
pub mod web;

use parking_lot::RwLock;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::broadcast;

pub use alerts::{AlertConfig, AlertManager, AlertRule, AlertRuleEngine};
pub use anomaly::detector::Alert;
pub use auth::AuthManager;
pub use backup::{BackupConfig, BackupManager, BackupMetadata};
pub use blocking::blocklist::{BlockType, Blocklist, BlocklistConfig};
pub use devices::device::{Device, RiskLevel};
pub use history::{CurrentStats, HistoryManager, TrafficSample};
pub use logs::{LogEntry, LogLevel, LogManager};
pub use metrics::{MetricsExporter, PrometheusServer};
pub use network::{DhcpMonitor, NetworkScanner, VpnManager};
pub use notifications::NotificationManager;
pub use sniffer::dpi::DpiEngine;
pub use sniffer::netflow::NetFlowRecord;
pub use sniffer::packet::PacketInfo;
pub use sniffer::{PacketPool, PooledPacketInfo};
pub use stats::{NetworkStats, StatsManager};
pub use threatintel::ThreatIntelligence;
pub use utils::{LruCache, WorkStealingQueue};

/// Maximum number of packets to keep in the in-memory cache.
const PACKET_CACHE_SIZE: usize = 1000;

/// Everything built before the state, because other parts depend on it.
pub struct Components {
    pub device_manager: Arc<crate::devices::DeviceManager>,
    pub anomaly_detector: Arc<crate::anomaly::AnomalyDetector>,
    pub database: Arc<crate::db::Database>,
    pub blocklist: Arc<crate::blocking::Blocklist>,
    pub dns_sinkhole: Arc<crate::blocking::DnsSinkhole>,
    pub firewall: Arc<crate::blocking::FirewallManager>,
    pub dns_rewrite: Arc<crate::blocking::DnsRewriteManager>,
    pub threat_intel: Arc<crate::threatintel::ThreatIntelligence>,
    pub honeypot: Arc<crate::honeypot::HoneypotManager>,
    pub dns_enabled: bool,
    pub interface: String,
}

#[derive(Clone)]
pub struct AppState {
    pub started_at: std::time::Instant,
    pub interface: String,
    pub dns_enabled: bool,
    pub packet_tx: broadcast::Sender<PacketInfo>,
    /// Alerts after the repeats were removed: what the interface listens to.
    pub live_alert_tx: broadcast::Sender<Alert>,
    pub packet_cache: Arc<RwLock<VecDeque<PacketInfo>>>,
    pub device_manager: Arc<crate::devices::DeviceManager>,
    pub anomaly_detector: Arc<crate::anomaly::AnomalyDetector>,
    pub database: Arc<crate::db::Database>,
    pub blocklist: Arc<crate::blocking::Blocklist>,
    pub dns_sinkhole: Arc<crate::blocking::DnsSinkhole>,
    pub firewall: Arc<crate::blocking::FirewallManager>,
    pub honeypot: Arc<crate::honeypot::HoneypotManager>,
    pub system: Arc<crate::system::SystemMonitor>,
    pub auth: Arc<AuthManager>,
    /// Password hashing is heavy on purpose; this bounds how many run at once.
    pub login_slots: Arc<tokio::sync::Semaphore>,
    pub logs: Arc<LogManager>,
    pub alerts: Arc<AlertManager>,
    pub history: Arc<HistoryManager>,
    pub network_scanner: Arc<crate::network::NetworkScanner>,
    pub dhcp_monitor: Arc<DhcpMonitor>,
    pub vpn_manager: Arc<VpnManager>,
    pub stats: Arc<StatsManager>,
    pub backup: Arc<BackupManager>,
    pub netflow_collector: Arc<RwLock<VecDeque<NetFlowRecord>>>,
    pub dpi_engine: Arc<DpiEngine>,
    pub metrics: Arc<MetricsExporter>,
    pub parental_control: Arc<crate::blocking::ParentalControl>,
    pub alert_rules: Arc<crate::alerts::AlertRuleEngine>,
    pub notifications: Arc<crate::notifications::NotificationManager>,
    pub threat_intel: Arc<crate::threatintel::ThreatIntelligence>,
    pub ml_detector: Arc<RwLock<crate::anomaly::MlDetector>>,
    pub client_manager: Arc<crate::blocking::ClientManager>,
    pub dns_rewrite: Arc<crate::blocking::DnsRewriteManager>,
}

impl AppState {
    pub fn new(c: Components) -> Result<Self, String> {
        let (packet_tx, _) = broadcast::channel(10000);
        let (live_alert_tx, _) = broadcast::channel(1000);

        Ok(Self {
            started_at: std::time::Instant::now(),
            interface: c.interface,
            dns_enabled: c.dns_enabled,
            packet_tx,
            live_alert_tx,
            packet_cache: Arc::new(RwLock::new(VecDeque::with_capacity(PACKET_CACHE_SIZE))),
            auth: Arc::new(AuthManager::new(c.database.clone())?),
            login_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            device_manager: c.device_manager,
            anomaly_detector: c.anomaly_detector,
            database: c.database,
            blocklist: c.blocklist,
            dns_sinkhole: c.dns_sinkhole,
            firewall: c.firewall,
            honeypot: c.honeypot,
            system: Arc::new(crate::system::SystemMonitor::default()),
            logs: Arc::new(LogManager::new(10000)),
            alerts: Arc::new(AlertManager::new()),
            history: Arc::new(HistoryManager::new()),
            network_scanner: Arc::new(NetworkScanner::new()),
            dhcp_monitor: Arc::new(DhcpMonitor::new()),
            vpn_manager: Arc::new(VpnManager::new()),
            stats: Arc::new(StatsManager::new()),
            backup: Arc::new(BackupManager::new()),
            netflow_collector: Arc::new(RwLock::new(VecDeque::new())),
            dpi_engine: Arc::new(DpiEngine::new()),
            metrics: Arc::new(MetricsExporter::new()),
            parental_control: Arc::new(crate::blocking::ParentalControl::new()),
            alert_rules: Arc::new(crate::alerts::AlertRuleEngine::new()),
            notifications: Arc::new(crate::notifications::NotificationManager::new()),
            threat_intel: c.threat_intel,
            ml_detector: Arc::new(RwLock::new(crate::anomaly::MlDetector::new())),
            client_manager: Arc::new(crate::blocking::ClientManager::new()),
            dns_rewrite: c.dns_rewrite,
        })
    }

    /// Counts a captured packet and keeps it for the live view.
    pub fn record_packet(&self, packet: PacketInfo) {
        self.stats.record_packet(packet.size);
        self.metrics.increment_packets();
        self.metrics.add_bytes(packet.size as u64);
        let mut cache = self.packet_cache.write();
        while cache.len() >= PACKET_CACHE_SIZE {
            cache.pop_front();
        }
        cache.push_back(packet);
    }

    // ── settings kept between restarts ─────────────────────────────────────

    /// Saves a setting, reporting a failure in the log rather than losing it
    /// silently: the change is already active for this run.
    pub fn persist<T: serde::Serialize>(&self, key: &str, value: &T) {
        let saved = serde_json::to_string(value)
            .map_err(|e| e.to_string())
            .and_then(|json| self.database.set_setting(key, &json));
        if let Err(e) = saved {
            tracing::error!("Failed to save setting {key}: {e}");
        }
    }

    fn saved<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        let json = self.database.get_setting(key).ok().flatten()?;
        serde_json::from_str(&json)
            .inspect_err(|e| tracing::warn!("Ignoring saved setting {key}: {e}"))
            .ok()
    }

    pub fn restore_settings(&self) {
        if let Some(c) = self.saved("notifications") {
            if let Err(e) = self.notifications.configure(c) {
                tracing::warn!("Saved notification settings ignored: {e}");
            }
        } else if let Some(url) = std::env::var("SENTINEL_WEBHOOK_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            let config = crate::notifications::NotificationConfig {
                webhook: Some(crate::notifications::WebhookConfig { enabled: true, url }),
                ..Default::default()
            };
            if let Err(e) = self.notifications.configure(config) {
                tracing::warn!("SENTINEL_WEBHOOK_URL ignored: {e}");
            }
        }
        if let Some(c) = self.saved("alerts") {
            self.alerts.update_config(c);
        }
        if let Some(c) = self.saved("blocklist") {
            self.blocklist.update_config(c);
        }
        if let Some(c) = self.saved("backup") {
            let _ = self.backup.configure(c);
        }
        if let Some(c) = self.saved("parental") {
            self.parental_control.update_config(c);
        }
        for domain in self
            .saved::<Vec<String>>("custom_domains")
            .unwrap_or_default()
        {
            self.blocklist.add_custom_block(domain);
        }
        for code in self
            .saved::<Vec<String>>("blocked_countries")
            .unwrap_or_default()
        {
            self.firewall.block_country(&code);
        }
        for r in self
            .saved::<Vec<crate::blocking::LocalDnsRecord>>("dns_rewrite")
            .unwrap_or_default()
        {
            self.dns_rewrite
                .add_record(r.domain, r.ip, r.ttl, r.enabled, r.description);
        }
    }

    pub fn backup_content(&self) -> crate::backup::BackupContent {
        crate::backup::BackupContent {
            custom_domains: self.blocklist.custom_blocks(),
            // From the database: the firewall's own list is empty while it is inactive.
            blocked_ips: self
                .database
                .blocked_ips()
                .unwrap_or_default()
                .into_iter()
                .map(|b| b.ip)
                .collect(),
            trusted_ips: self
                .database
                .trusted_ips()
                .unwrap_or_default()
                .into_iter()
                .map(|t| (t.ip, t.reason))
                .collect(),
        }
    }
}

// NOTE: Default is intentionally not implemented for AppState.
// AppState must be constructed via AppState::new() with its required dependencies.
