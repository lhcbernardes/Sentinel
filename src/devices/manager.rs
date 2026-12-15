use crate::devices::device::{Device, RiskLevel};
use crate::devices::oui::lookup_manufacturer;
use dashmap::DashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

use crate::sniffer::PacketInfo;

/// Limit against a flood of forged addresses.
const MAX_KNOWN: usize = 20_000;

pub struct DeviceManager {
    /// Seen in the last minutes.
    devices: DashMap<String, Device>,
    /// Seen before and quiet now: coming back does not make them new.
    known: DashMap<String, Device>,
    dirty: DashMap<String, bool>,
    alert_tx: broadcast::Sender<crate::anomaly::Alert>,
}

impl DeviceManager {
    pub fn new(alert_tx: broadcast::Sender<crate::anomaly::Alert>) -> Self {
        Self {
            devices: DashMap::with_capacity(256),
            known: DashMap::new(),
            dirty: DashMap::with_capacity(256),
            alert_tx,
        }
    }

    /// Devices recorded before the service started.
    pub fn load_known(&self, devices: Vec<Device>) {
        for device in devices.into_iter().take(MAX_KNOWN) {
            self.known.insert(device.mac_address.clone(), device);
        }
    }

    pub fn process_packet(&self, packet: &PacketInfo) {
        if let Some(ref src_mac) = packet.src_mac {
            self.update_device(src_mac, packet, packet.src_ip);
        }

        if let Some(ref dst_mac) = packet.dst_mac {
            self.update_device(dst_mac, packet, packet.dst_ip);
        }
    }

    fn update_device(&self, mac: &str, packet: &PacketInfo, ip: std::net::IpAddr) {
        // Broadcast and multicast destinations are not devices.
        if u8::from_str_radix(mac.get(..2).unwrap_or(""), 16).is_ok_and(|b| b & 1 == 1) {
            return;
        }
        let mac_key = if mac.bytes().all(|b| b.is_ascii_lowercase() || b == b':') {
            mac.to_string()
        } else {
            mac.to_lowercase()
        };

        // A flood of forged addresses must not exhaust memory.
        if self.devices.len() >= MAX_KNOWN
            && !self.devices.contains_key(&mac_key)
            && !self.known.contains_key(&mac_key)
        {
            return;
        }
        let mut device = self.devices.entry(mac_key.clone()).or_insert_with(|| {
            if let Some((_, known)) = self.known.remove(&mac_key) {
                return known;
            }
            let mut d = Device::new(mac_key.clone());
            d.manufacturer = lookup_manufacturer(&mac_key);

            let is_local = is_local_mac(&mac_key);
            d.is_local = is_local;

            if !is_local {
                let alert = crate::anomaly::Alert::new_device(mac_key.clone());
                let _ = self.alert_tx.send(alert);
            }

            info!("New device detected: {}", mac_key);
            d
        });

        // Mutate the device in-place
        device.update(packet, ip);
        device.risk_level = RiskLevel::from_open_ports(device.open_ports.len());

        // Mark as dirty for sync
        self.dirty.insert(mac_key, true);
    }

    pub fn start_sync_task(self: Arc<Self>, database: Arc<crate::db::Database>) {
        let manager = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            const TTL: i64 = 300_000; // 5 minutes in milliseconds

            loop {
                interval.tick().await;
                let now = chrono::Utc::now().timestamp_millis();

                // 1. Sync dirty devices to DB
                let mut dirty_macs = Vec::new();
                for r in manager.dirty.iter() {
                    if *r.value() {
                        dirty_macs.push(r.key().clone());
                    }
                }
                manager.dirty.clear();

                if !dirty_macs.is_empty() {
                    let mut devices_to_sync = Vec::with_capacity(dirty_macs.len());
                    for mac in &dirty_macs {
                        if let Some(device) = manager.devices.get(mac) {
                            devices_to_sync.push(device.clone());
                        }
                    }

                    if !devices_to_sync.is_empty() {
                        if let Err(e) = database.save_devices_batch(&devices_to_sync) {
                            warn!("Failed to sync devices to database: {}", e);
                            // Re-mark as dirty if failed
                            for mac in dirty_macs {
                                manager.dirty.insert(mac, true);
                            }
                        } else {
                            debug!("Synced {} dirty devices to database", devices_to_sync.len());
                        }
                    }
                }

                // 2. Cache eviction (TTL)
                let mut to_evict = Vec::new();
                for r in manager.devices.iter() {
                    if now - r.value().last_seen > TTL {
                        to_evict.push(r.key().clone());
                    }
                }

                for mac in to_evict {
                    debug!("Evicting inactive device from cache: {}", mac);
                    if let Some((mac, device)) = manager.devices.remove(&mac) {
                        if manager.known.len() < MAX_KNOWN {
                            manager.known.insert(mac, device);
                        }
                    }
                }
            }
        });
    }

    pub fn get_all(&self) -> Vec<Device> {
        self.devices.iter().map(|r| r.value().clone()).collect()
    }

    pub fn get_by_mac(&self, mac: &str) -> Option<Device> {
        self.devices.get(mac).map(|r| r.value().clone())
    }

    pub fn add_open_port(&self, mac: &str, port: u16) {
        if let Some(mut device) = self.devices.get_mut(mac) {
            if !device.open_ports.contains(&port) {
                device.open_ports.push(port);
                device.risk_level = RiskLevel::from_open_ports(device.open_ports.len());
                self.dirty.insert(mac.to_string(), true);
            }
        }
    }

    pub fn get_stats(&self) -> DeviceStats {
        let total = self.devices.len();
        let local_count = self.devices.iter().filter(|r| r.value().is_local).count();
        let high_risk = self
            .devices
            .iter()
            .filter(|r| {
                r.value().risk_level == RiskLevel::High
                    || r.value().risk_level == RiskLevel::Critical
            })
            .count();

        DeviceStats {
            total_devices: total,
            local_devices: local_count,
            remote_devices: total.saturating_sub(local_count),
            high_risk_count: high_risk,
        }
    }
}

fn is_local_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() < 2 {
        return false;
    }

    let first = u8::from_str_radix(parts[0], 16).unwrap_or(0);
    (first & 0x02) != 0
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceStats {
    pub total_devices: usize,
    pub local_devices: usize,
    pub remote_devices: usize,
    pub high_risk_count: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_seen_before_is_not_new() {
        let (tx, mut rx) = broadcast::channel(8);
        let manager = DeviceManager::new(tx);
        manager.load_known(vec![Device::new("00:1b:a9:00:00:01".to_string())]);
        let from = |mac: &'static str| PacketInfo {
            timestamp: 1,
            src_ip: "192.168.0.9".parse().unwrap(),
            dst_ip: "192.168.0.1".parse().unwrap(),
            src_port: None,
            dst_port: None,
            protocol: crate::sniffer::packet::Protocol::Udp,
            size: 60,
            src_mac: Some(mac.into()),
            dst_mac: None,
            opens_connection: false,
        };
        manager.process_packet(&from("00:1b:a9:00:00:01"));
        assert!(rx.try_recv().is_err());
        assert_eq!(manager.get_all().len(), 1);
        manager.process_packet(&from("00:1b:a9:00:00:02"));
        assert_eq!(rx.try_recv().unwrap().source_ip, "00:1b:a9:00:00:02");
    }
}
