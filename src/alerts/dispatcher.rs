//! Takes every alert raised by the detectors and the traps, keeps it, shows it
//! and sends it out, once per source and type within a window.
use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::broadcast::{error::RecvError, Receiver};

use super::{AlertConfig, AlertSeverity};
use crate::anomaly::detector::{Alert, AlertType, Severity};
use crate::notifications::{NotificationMessage, NotificationSeverity};
use crate::AppState;

const REPEAT_WINDOW_MS: i64 = 5 * 60 * 1000;
const MAX_TRACKED: usize = 10_000;
/// Across all sources, per minute: forged addresses must not flood the owner.
const MAX_STORED_PER_MINUTE: u32 = 600;
const MAX_NOTIFIED_PER_MINUTE: u32 = 20;

/// Counts the events of the current minute.
#[derive(Default)]
struct PerMinute {
    minute: i64,
    count: u32,
    held: u32,
}

impl PerMinute {
    /// `Some(n)` when allowed, where `n` events were held back in the minute
    /// before; `None` when this minute is already full.
    fn allow(&mut self, now_ms: i64, limit: u32) -> Option<u32> {
        let minute = now_ms / 60_000;
        let mut held_before = 0;
        if minute != self.minute {
            held_before = std::mem::take(&mut self.held);
            self.minute = minute;
            self.count = 0;
        }
        if self.count >= limit {
            self.held += 1;
            return None;
        }
        self.count += 1;
        Some(held_before)
    }
}

#[derive(Default)]
struct Dedupe {
    seen: HashMap<(String, String), i64>,
}

impl Dedupe {
    fn is_new(&mut self, alert: &Alert) -> bool {
        let now = alert.timestamp;
        if self.seen.len() >= MAX_TRACKED {
            self.seen.retain(|_, t| now - *t < REPEAT_WINDOW_MS);
            if self.seen.len() >= MAX_TRACKED {
                self.seen.clear();
            }
        }
        let key = (format!("{:?}", alert.alert_type), alert.source_ip.clone());
        match self.seen.get(&key) {
            Some(t) if now - t < REPEAT_WINDOW_MS => false,
            _ => {
                self.seen.insert(key, now);
                true
            }
        }
    }
}

fn should_notify(config: &AlertConfig, alert: &Alert) -> bool {
    if alert.severity == Severity::Critical && config.notify_critical {
        return true;
    }
    let wanted = match alert.alert_type {
        AlertType::NewDevice => return config.notify_new_device,
        AlertType::PortScan => config.notify_port_scan,
        _ => true,
    };
    let severity = match alert.severity {
        Severity::Info => AlertSeverity::Info,
        Severity::Warning => AlertSeverity::Warning,
        Severity::Critical => AlertSeverity::Critical,
    };
    wanted && severity >= config.min_severity
}

pub async fn run(state: Arc<AppState>, mut rx: Receiver<Alert>) {
    let mut dedupe = Dedupe::default();
    let mut stored = PerMinute::default();
    let mut notified = PerMinute::default();
    loop {
        let alert = match rx.recv().await {
            Ok(a) => a,
            Err(RecvError::Lagged(n)) => {
                tracing::warn!("{n} alerts dropped under load");
                continue;
            }
            Err(RecvError::Closed) => return,
        };
        if !dedupe.is_new(&alert) {
            continue;
        }
        let now = chrono::Utc::now().timestamp_millis();
        match stored.allow(now, MAX_STORED_PER_MINUTE) {
            None => continue,
            Some(0) => {}
            Some(n) => tracing::warn!("{n} alerts were not stored: too many in one minute"),
        }
        state.metrics.increment_alerts();
        if let Err(e) = state.database.save_alert(&alert) {
            tracing::error!("Failed to store alert: {e}");
        }
        let _ = state.live_alert_tx.send(alert.clone());

        let held = should_notify(&state.alerts.get_config(), &alert)
            .then(|| notified.allow(now, MAX_NOTIFIED_PER_MINUTE))
            .flatten();
        if let Some(held) = held {
            let mut alert = alert;
            if held > 0 {
                alert.message = format!(
                    "{}\n({held} more alerts were not sent in the minute before.)",
                    alert.message
                );
            }
            let state = state.clone();
            tokio::spawn(async move {
                state
                    .notifications
                    .send(NotificationMessage {
                        title: alert.alert_type.to_string(),
                        message: alert.message,
                        severity: match alert.severity {
                            Severity::Info => NotificationSeverity::Info,
                            Severity::Warning => NotificationSeverity::Warning,
                            Severity::Critical => NotificationSeverity::Critical,
                        },
                        timestamp: alert.timestamp / 1000,
                        source: "Sentinel-RS".to_string(),
                    })
                    .await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_minute_holds_back_and_reports_the_count() {
        let mut m = PerMinute::default();
        assert_eq!(m.allow(60_000, 2), Some(0));
        assert_eq!(m.allow(60_001, 2), Some(0));
        assert_eq!(m.allow(60_002, 2), None);
        assert_eq!(m.allow(120_000, 2), Some(1));
    }

    #[test]
    fn repeats_are_held_back_per_source() {
        let mut d = Dedupe::default();
        let a = Alert::honeypot("203.0.113.1", 22, "SSH", false);
        let mut later = a.clone();
        later.timestamp += REPEAT_WINDOW_MS;
        assert!(d.is_new(&a));
        assert!(!d.is_new(&a));
        assert!(d.is_new(&Alert::honeypot("203.0.113.2", 22, "SSH", false)));
        assert!(d.is_new(&later));
    }

    #[test]
    fn notification_filters_are_respected() {
        let mut config = AlertConfig {
            notify_critical: false,
            min_severity: AlertSeverity::Critical,
            ..Default::default()
        };
        let warning = Alert::honeypot("203.0.113.1", 22, "SSH", false);
        assert!(!should_notify(&config, &warning));
        config.min_severity = AlertSeverity::Warning;
        assert!(should_notify(&config, &warning));
    }
}
