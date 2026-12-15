use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const WINDOW_MS: i64 = 5_000;
/// Different ports tried on the same machine within the window.
const PORT_THRESHOLD: usize = 10;
/// Pairs followed at once: a flood of forged addresses must not exhaust memory.
const MAX_PAIRS: usize = 50_000;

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
        let key = (src_ip.to_string(), dst_ip.to_string());
        if attempts.len() >= MAX_PAIRS && !attempts.contains_key(&key) {
            prune(&mut attempts, now);
            if attempts.len() >= MAX_PAIRS {
                return None;
            }
        }
        let ports = attempts.entry(key).or_default();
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
        prune(&mut self.attempts.write(), now);
    }
}

type Attempts = HashMap<(String, String), HashMap<u16, i64>>;

fn prune(attempts: &mut Attempts, now: i64) {
    attempts.retain(|_, ports| {
        ports.retain(|_, t| now - *t < WINDOW_MS);
        !ports.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forged_pairs_do_not_grow_the_map_without_limit() {
        let detector = PortScanDetector::new();
        for i in 0..MAX_PAIRS + 100 {
            detector.check(
                &format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255),
                "10.0.0.1",
                22,
            );
        }
        assert_eq!(detector.attempts.read().len(), MAX_PAIRS);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanAlert {
    pub source_ip: String,
    pub port_count: usize,
    pub ports: Vec<u16>,
}
