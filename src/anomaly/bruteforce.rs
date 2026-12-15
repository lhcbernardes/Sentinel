use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const NUM_SHARDS: usize = 16;
/// Entries per shard: a flood of forged addresses must not exhaust memory.
const MAX_PER_SHARD: usize = 5_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BruteForceAlert {
    pub source_ip: String,
    pub target_port: u16,
    pub attempt_count: u32,
    pub timestamp: i64,
}

struct Shard {
    /// tracks attempts: (source, target, port) -> (Last Attempt Time, Count)
    attempts: HashMap<(String, String, u16), (DateTime<Utc>, u32)>,
    threshold: u32,
    window_secs: i64,
}

impl Shard {
    fn new() -> Self {
        Self {
            attempts: HashMap::new(),
            threshold: 15, // Lowered threshold slightly for home networks
            window_secs: 60,
        }
    }

    fn check(
        &mut self,
        source_ip: &str,
        target_ip: &str,
        target_port: u16,
    ) -> Option<BruteForceAlert> {
        let now = Utc::now();
        let key = (source_ip.to_string(), target_ip.to_string(), target_port);
        if self.attempts.len() >= MAX_PER_SHARD && !self.attempts.contains_key(&key) {
            self.cleanup();
            if self.attempts.len() >= MAX_PER_SHARD {
                return None;
            }
        }
        let entry = self.attempts.entry(key).or_insert((now, 0));

        if (now - entry.0).num_seconds() > self.window_secs {
            entry.0 = now;
            entry.1 = 1;
        } else {
            entry.1 += 1;
        }

        if entry.1 >= self.threshold {
            let count = entry.1;
            entry.1 = 0; // Reset

            Some(BruteForceAlert {
                source_ip: source_ip.to_string(),
                target_port,
                attempt_count: count,
                timestamp: now.timestamp_millis(),
            })
        } else {
            None
        }
    }

    fn cleanup(&mut self) {
        let now = Utc::now();
        let window_secs = self.window_secs;
        self.attempts
            .retain(|_, (last_time, _)| (now - *last_time).num_seconds() < window_secs * 2);
    }
}

pub struct BruteForceDetector {
    shards: Vec<RwLock<Shard>>,
}

impl BruteForceDetector {
    pub fn new() -> Self {
        let shards = (0..NUM_SHARDS).map(|_| RwLock::new(Shard::new())).collect();
        Self { shards }
    }

    fn get_shard_index(ip: &str) -> usize {
        ip.bytes()
            .fold(0usize, |acc, b| acc.wrapping_add(b as usize))
            % NUM_SHARDS
    }

    /// Call once per new connection. Only services where each connection is a
    /// sign-in: opening a site many times says nothing about passwords.
    pub fn check(
        &self,
        source_ip: &str,
        target_ip: &str,
        target_port: u16,
    ) -> Option<BruteForceAlert> {
        match target_port {
            21 | 22 | 23 | 445 | 3389 | 5900 => (),
            _ => return None,
        }

        let shard_idx = Self::get_shard_index(source_ip);
        self.shards[shard_idx]
            .write()
            .check(source_ip, target_ip, target_port)
    }

    pub fn cleanup(&self) {
        for shard in &self.shards {
            shard.write().cleanup();
        }
    }
}

impl Default for BruteForceDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forged_sources_do_not_grow_a_shard_without_limit() {
        let detector = BruteForceDetector::new();
        for i in 0..NUM_SHARDS * MAX_PER_SHARD * 2 {
            detector.check(
                &format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255),
                "10.0.0.1",
                22,
            );
        }
        for shard in &detector.shards {
            assert!(shard.read().attempts.len() <= MAX_PER_SHARD);
        }
    }
}
