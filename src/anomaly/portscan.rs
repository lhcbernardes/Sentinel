use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const WINDOW_MS: i64 = 5_000;
/// Different ports tried on the same machine within the window.
const PORT_THRESHOLD: usize = 10;

/// Looks for one address trying many doors of the same machine.
///
/// Only new connections count, and only different ports: a busy site, or many
/// connections to the same service, is not a scan.
#[derive(Default)]
pub struct PortScanDetector {
    /// (source, target) -> port -> last attempt
    attempts: RwLock<HashMap<(String, String), HashMap<u16, i64>>>,
}

impl PortScanDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Call once per new connection.
    pub fn check(&self, src_ip: &str, dst_ip: &str, port: u16) -> Option<PortScanAlert> {
        let now = chrono::Utc::now().timestamp_millis();
        let mut attempts = self.attempts.write();
        let ports = attempts
            .entry((src_ip.to_string(), dst_ip.to_string()))
            .or_default();
        ports.insert(port, now);
        ports.retain(|_, t| now - *t < WINDOW_MS);
        if ports.len() < PORT_THRESHOLD {
            return None;
        }
        let ports: Vec<u16> = std::mem::take(ports).into_keys().collect();
        Some(PortScanAlert {
            source_ip: src_ip.to_string(),
            port_count: ports.len(),
            ports,
        })
    }

    pub fn cleanup(&self) {
        let now = chrono::Utc::now().timestamp_millis();
        self.attempts.write().retain(|_, ports| {
            ports.retain(|_, t| now - *t < WINDOW_MS);
            !ports.is_empty()
        });
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanAlert {
    pub source_ip: String,
    pub port_count: usize,
    pub ports: Vec<u16>,
}
