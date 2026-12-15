use crate::anomaly::bruteforce::{BruteForceAlert, BruteForceDetector};
use crate::anomaly::portscan::{PortScanAlert, PortScanDetector};
use crate::blocking::geoip::GeoIPService;
use crate::sniffer::packet::PacketInfo;
use chrono::Utc;
use parking_lot::RwLock;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing::info;

const MAX_ALERTS: usize = 100;

/// Two alerts in the same millisecond must not overwrite each other.
fn new_alert_id() -> String {
    format!(
        "{}-{:08x}",
        Utc::now().timestamp_millis(),
        rand::random::<u32>()
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub timestamp: i64,
    pub alert_type: AlertType,
    pub source_ip: String,
    pub target_ip: Option<String>,
    pub message: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AlertType {
    NewDevice,
    PortScan,
    BruteForce,
    SuspiciousTraffic,
    BlockedCountry,
    Honeypot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Alert {
    pub fn new_device(mac: String) -> Self {
        Self {
            id: new_alert_id(),
            timestamp: Utc::now().timestamp_millis(),
            alert_type: AlertType::NewDevice,
            source_ip: mac.clone(),
            target_ip: None,
            message: format!("New device detected on network: {}", mac),
            severity: Severity::Info,
        }
    }

    pub fn port_scan(alert: PortScanAlert) -> Self {
        Self {
            id: new_alert_id(),
            timestamp: Utc::now().timestamp_millis(),
            alert_type: AlertType::PortScan,
            source_ip: alert.source_ip.clone(),
            target_ip: None,
            message: format!(
                "Port scan detected from {} - {} ports scanned",
                alert.source_ip, alert.port_count
            ),
            severity: Severity::Warning,
        }
    }

    pub fn brute_force(alert: BruteForceAlert) -> Self {
        Self {
            id: new_alert_id(),
            timestamp: Utc::now().timestamp_millis(),
            alert_type: AlertType::BruteForce,
            source_ip: alert.source_ip.clone(),
            target_ip: None,
            message: format!(
                "Brute force attempt detected from {} on port {} ({} attempts)",
                alert.source_ip, alert.target_port, alert.attempt_count
            ),
            severity: Severity::Critical,
        }
    }

    pub fn blocked_country(source_ip: String, country: String) -> Self {
        Self {
            id: new_alert_id(),
            timestamp: Utc::now().timestamp_millis(),
            alert_type: AlertType::BlockedCountry,
            source_ip: source_ip.clone(),
            target_ip: None,
            message: format!(
                "Traffic detected from blocked country {} (IP: {})",
                country, source_ip
            ),
            severity: Severity::Critical,
        }
    }

    /// Someone touched a trap. Inside the network this usually means an
    /// infected device, so it is always critical.
    pub fn honeypot(source_ip: &str, port: u16, service: &str, known_threat: bool) -> Self {
        let internal = source_ip
            .parse()
            .is_ok_and(|ip| !crate::honeypot::is_public(ip));
        Self {
            id: new_alert_id(),
            timestamp: Utc::now().timestamp_millis(),
            alert_type: AlertType::Honeypot,
            source_ip: source_ip.to_string(),
            target_ip: None,
            message: format!("{source_ip} touched the {service} trap on port {port}"),
            severity: if known_threat || internal {
                Severity::Critical
            } else {
                Severity::Warning
            },
        }
    }
}

impl std::fmt::Display for AlertType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AlertType::NewDevice => write!(f, "New Device"),
            AlertType::PortScan => write!(f, "Port Scan"),
            AlertType::BruteForce => write!(f, "Brute Force"),
            AlertType::BlockedCountry => write!(f, "Blocked Country"),
            AlertType::Honeypot => write!(f, "Honeypot"),
            AlertType::SuspiciousTraffic => write!(f, "Suspicious Traffic"),
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Info => write!(f, "Info"),
            Severity::Warning => write!(f, "Warning"),
            Severity::Critical => write!(f, "Critical"),
        }
    }
}

/// One alert per type and source in this window.
const THROTTLE_WINDOW_MS: i64 = 60_000;
const MAX_THROTTLED: usize = 20_000;

pub struct AnomalyDetector {
    port_scan_detector: RwLock<PortScanDetector>,
    brute_force_detector: RwLock<BruteForceDetector>,
    recent_alerts: RwLock<VecDeque<Alert>>,
    /// Last alert of each (type, source): a flood from one source must not push
    /// the alerts of the others out of the channel.
    last_sent: parking_lot::Mutex<std::collections::HashMap<(String, String), i64>>,
    alert_tx: broadcast::Sender<Alert>,
    packet_batch_size: usize,
    geoip: RwLock<Option<Arc<GeoIPService>>>,
    blocked_countries: RwLock<Option<Arc<RwLock<std::collections::HashSet<String>>>>>,
}

impl AnomalyDetector {
    pub fn new(alert_tx: broadcast::Sender<Alert>) -> Self {
        Self {
            port_scan_detector: RwLock::new(PortScanDetector::new()),
            brute_force_detector: RwLock::new(BruteForceDetector::new()),
            recent_alerts: RwLock::new(VecDeque::with_capacity(MAX_ALERTS)),
            last_sent: Default::default(),
            alert_tx,
            packet_batch_size: 128, // Process 128 packets at once
            geoip: RwLock::new(None),
            blocked_countries: RwLock::new(None),
        }
    }

    pub fn set_geoip(
        &self,
        geoip: Arc<GeoIPService>,
        blocked_countries: Arc<RwLock<std::collections::HashSet<String>>>,
    ) {
        *self.geoip.write() = Some(geoip);
        *self.blocked_countries.write() = Some(blocked_countries);
    }

    /// Create a new anomaly detector with custom batch settings
    pub fn with_batch_settings(
        alert_tx: broadcast::Sender<Alert>,
        packet_batch_size: usize,
        _max_batch_delay_ms: u64,
    ) -> Self {
        Self {
            port_scan_detector: RwLock::new(PortScanDetector::new()),
            brute_force_detector: RwLock::new(BruteForceDetector::new()),
            recent_alerts: RwLock::new(VecDeque::with_capacity(MAX_ALERTS)),
            last_sent: Default::default(),
            alert_tx,
            packet_batch_size,
            geoip: RwLock::new(None),
            blocked_countries: RwLock::new(None),
        }
    }

    pub fn analyze(&self, packet: &PacketInfo) {
        // Check for blocked countries
        if let Some(geoip) = self.geoip.read().as_ref() {
            let ip_str = packet.src_ip.to_string();
            if let Some(country) = geoip.lookup_country(packet.src_ip) {
                if let Some(blocked_set) = self.blocked_countries.read().as_ref() {
                    if blocked_set.read().contains(&country) {
                        let alert = Alert::blocked_country(ip_str.clone(), country);
                        self.process_alert(alert);
                    }
                }
            }
        }

        if packet.opens_connection {
            if let Some(dst_port) = packet.dst_port {
                let scan_alert = {
                    let detector = self.port_scan_detector.read();
                    detector.check(
                        &packet.src_ip.to_string(),
                        &packet.dst_ip.to_string(),
                        dst_port,
                    )
                };

                if let Some(scan_alert) = scan_alert {
                    let alert = Alert::port_scan(scan_alert);
                    self.process_alert(alert);
                }

                let bf_alert = {
                    let detector = self.brute_force_detector.write();
                    detector.check(
                        &packet.src_ip.to_string(),
                        &packet.dst_ip.to_string(),
                        dst_port,
                    )
                };

                if let Some(bf_alert) = bf_alert {
                    let alert = Alert::brute_force(bf_alert);
                    self.process_alert(alert);
                }
            }
        }
    }

    fn process_alert(&self, alert: Alert) {
        if !self.first_in_window(&alert) {
            return;
        }
        info!("{}", alert.message);
        let mut alerts = self.recent_alerts.write();
        if alerts.len() >= MAX_ALERTS {
            alerts.pop_front();
        }
        alerts.push_back(alert.clone());
        let _ = self.alert_tx.send(alert);
    }

    /// Batch analyze packets with Rayon parallelization
    pub fn batch_analyze(&self, packets: &[PacketInfo]) -> Vec<Alert> {
        let alerts: Vec<Alert> = packets
            .par_iter()
            .filter_map(|packet| {
                // Check local copy/reference for blocked country
                if let Some(geoip) = self.geoip.read().as_ref() {
                    if let Some(country) = geoip.lookup_country(packet.src_ip) {
                        if let Some(blocked_set) = self.blocked_countries.read().as_ref() {
                            if blocked_set.read().contains(&country) {
                                return Some(Alert::blocked_country(
                                    packet.src_ip.to_string(),
                                    country,
                                ));
                            }
                        }
                    }
                }

                if packet.opens_connection {
                    if let Some(dst_port) = packet.dst_port {
                        // Check for Port Scans
                        let scan_alert = self.port_scan_detector.read().check(
                            &packet.src_ip.to_string(),
                            &packet.dst_ip.to_string(),
                            dst_port,
                        );
                        if let Some(scan_alert) = scan_alert {
                            return Some(Alert::port_scan(scan_alert));
                        }

                        // Check for Brute Force
                        let bf_alert = self.brute_force_detector.read().check(
                            &packet.src_ip.to_string(),
                            &packet.dst_ip.to_string(),
                            dst_port,
                        );
                        if let Some(bf_alert) = bf_alert {
                            return Some(Alert::brute_force(bf_alert));
                        }
                    }
                }
                None
            })
            .collect();

        // Add alerts to recent alerts and broadcast
        for alert in &alerts {
            self.process_alert(alert.clone());
        }

        alerts
    }

    /// Process packets in batches with parallel analysis
    pub fn process_packets_parallel(&self, packets: Vec<PacketInfo>) -> Vec<Alert> {
        if packets.len() <= self.packet_batch_size {
            self.batch_analyze(&packets)
        } else {
            // Process in batches to avoid memory issues with large datasets
            packets
                .chunks(self.packet_batch_size)
                .flat_map(|chunk| self.batch_analyze(chunk))
                .collect()
        }
    }

    pub fn cleanup(&self) {
        self.port_scan_detector.read().cleanup();
        self.brute_force_detector.write().cleanup();
    }

    /// True for the first alert of its type and source in the window.
    fn first_in_window(&self, alert: &Alert) -> bool {
        let now = alert.timestamp;
        let mut last = self.last_sent.lock();
        if last.len() >= MAX_THROTTLED {
            last.retain(|_, t| now - *t < THROTTLE_WINDOW_MS);
            if last.len() >= MAX_THROTTLED {
                return false;
            }
        }
        let key = (format!("{:?}", alert.alert_type), alert.source_ip.clone());
        match last.get(&key) {
            Some(t) if now - *t < THROTTLE_WINDOW_MS => false,
            _ => {
                last.insert(key, now);
                true
            }
        }
    }

    pub fn get_recent_alerts(&self) -> Vec<Alert> {
        self.recent_alerts.read().iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sniffer::packet::Protocol;

    fn packet(src: &str, dst: &str, port: u16, opens_connection: bool) -> PacketInfo {
        PacketInfo {
            timestamp: 0,
            src_ip: src.parse().unwrap(),
            dst_ip: dst.parse().unwrap(),
            src_port: Some(443),
            dst_port: Some(port),
            protocol: Protocol::Tcp,
            size: 60,
            src_mac: None,
            dst_mac: None,
            opens_connection,
        }
    }

    fn alerts(packets: impl Iterator<Item = PacketInfo>) -> Vec<AlertType> {
        let detector = AnomalyDetector::new(broadcast::channel(16).0);
        packets.for_each(|p| detector.analyze(&p));
        let found = detector.get_recent_alerts();
        found.into_iter().map(|a| a.alert_type).collect()
    }

    #[test]
    fn ordinary_browsing_raises_nothing() {
        let (pc, site) = ("192.168.0.2", "203.0.113.5");
        // A site answering many connections, each on its own local port.
        assert!(alerts((50_000..50_200).map(|p| packet(site, pc, p, false))).is_empty());
        // Many connections to sites.
        assert!(alerts((0..200).map(|_| packet(pc, site, 443, true))).is_empty());
        // A long remote session.
        assert!(alerts((0..500).map(|_| packet(pc, site, 22, false))).is_empty());
    }

    #[test]
    fn scans_and_repeated_sign_ins_are_reported() {
        let (a, b) = ("203.0.113.5", "192.168.0.2");
        assert_eq!(
            alerts((100..110).map(|p| packet(a, b, p, true))),
            [AlertType::PortScan]
        );
        assert_eq!(
            alerts((0..15).map(|_| packet(a, b, 22, true))),
            [AlertType::BruteForce]
        );
    }
}
