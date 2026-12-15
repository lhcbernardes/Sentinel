//! Traps for intruders (absorbed from BlackHole Sentinel).
//!
//! No legitimate client has a reason to talk to these ports, so every contact
//! is evidence. Everything read from a socket here is hostile input: it is size
//! capped, time capped, stripped of control characters and never interpreted.

use dashmap::DashMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Semaphore};

use crate::anomaly::Alert;
use crate::blocking::FirewallManager;
use crate::db::{Database, Offender, TrapEvent};
use crate::threatintel::ThreatIntelligence;

const MAX_CONNECTIONS: usize = 256;
const MAX_CONNECTIONS_PER_IP: usize = 8;
const MAX_EVENTS_PER_MINUTE: u32 = 30;
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PAYLOAD: usize = 1024;
const MAX_HTTP_REQUEST: usize = 8 * 1024;
const MAX_DETAIL_CHARS: usize = 200;
const HOUR_MS: i64 = 3_600_000;

const FAKE_LOGIN: &str = "<!DOCTYPE html><html><head><title>Admin Login</title></head><body>\
<h2>System Administration</h2><form action=\"/login\" method=\"post\">\
<p>Username <input name=\"username\"></p><p>Password <input type=\"password\" name=\"password\"></p>\
<button>Login</button></form></body></html>";
const FAKE_DENIED: &str = "<p>Invalid credentials. Access denied.</p>";

#[derive(Debug, Clone)]
pub struct HoneypotConfig {
    pub enabled: bool,
    pub bind: IpAddr,
    pub ports: Vec<u16>,
    pub http_port: Option<u16>,
}

impl HoneypotConfig {
    pub fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let ports = match var("HONEYPOT_PORTS") {
            Some(v) => v.split(',').filter_map(|p| p.trim().parse().ok()).collect(),
            None => vec![22, 23, 445, 3389],
        };
        Self {
            enabled: var("HONEYPOT_ENABLED").is_none_or(|v| v != "false"),
            bind: var("HONEYPOT_BIND")
                .and_then(|v| v.parse().ok())
                .unwrap_or(IpAddr::from([0, 0, 0, 0])),
            ports,
            // "0" turns the HTTP trap off.
            http_port: var("HONEYPOT_HTTP_PORT")
                .map_or(Some(80), |v| v.parse().ok())
                .filter(|p| *p != 0),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpsMode {
    /// Only report who would be blocked.
    Observe,
    /// Block public addresses that reach the threshold.
    Auto,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct IpsPolicy {
    pub mode: IpsMode,
    /// Trap hits within one hour.
    pub threshold: i64,
}

impl Default for IpsPolicy {
    fn default() -> Self {
        Self {
            mode: IpsMode::Observe,
            threshold: 5,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TrapStatus {
    pub port: u16,
    pub service: String,
    pub listening: bool,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct TrapActivity {
    #[serde(flatten)]
    pub status: TrapStatus,
    pub hits: i64,
    pub hourly: [i64; 24],
}

#[derive(Serialize)]
pub struct Overview {
    pub enabled: bool,
    pub policy: IpsPolicy,
    pub since: i64,
    pub total: i64,
    pub unique_ips: i64,
    pub traps: Vec<TrapActivity>,
    /// Reached the threshold and is neither trusted nor blocked.
    pub candidates: Vec<Offender>,
    pub top: Vec<Offender>,
    pub countries: Vec<(String, i64)>,
}

pub struct HoneypotManager {
    config: HoneypotConfig,
    db: Arc<Database>,
    firewall: Arc<FirewallManager>,
    intel: Arc<ThreatIntelligence>,
    alert_tx: broadcast::Sender<Alert>,
    event_tx: broadcast::Sender<TrapEvent>,
    policy: RwLock<IpsPolicy>,
    status: RwLock<Vec<TrapStatus>>,
    per_ip: DashMap<IpAddr, AtomicUsize>,
    recorded: DashMap<IpAddr, (i64, u32)>,
}

/// Key of the per-source limits. In IPv6 one client usually holds a whole /64,
/// so it counts as one source, as at the panel.
fn trap_source(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !((1u128 << 64) - 1)).into()),
        v4 => v4,
    }
}

/// Gives the per-address connection slot back however the handler ends.
struct IpSlot {
    manager: Arc<HoneypotManager>,
    ip: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        self.manager.per_ip.remove_if_mut(&self.ip, |_, n| {
            let n = n.get_mut();
            *n = n.saturating_sub(1);
            *n == 0
        });
    }
}

impl HoneypotManager {
    pub fn new(
        config: HoneypotConfig,
        db: Arc<Database>,
        firewall: Arc<FirewallManager>,
        intel: Arc<ThreatIntelligence>,
        alert_tx: broadcast::Sender<Alert>,
    ) -> Self {
        let policy = db
            .get_setting("ips_policy")
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let (event_tx, _) = broadcast::channel(256);
        Self {
            config,
            db,
            firewall,
            intel,
            alert_tx,
            event_tx,
            policy: RwLock::new(policy),
            status: RwLock::new(Vec::new()),
            per_ip: DashMap::new(),
            recorded: DashMap::new(),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TrapEvent> {
        self.event_tx.subscribe()
    }

    pub fn policy(&self) -> IpsPolicy {
        *self.policy.read()
    }

    pub fn set_policy(&self, policy: IpsPolicy) -> Result<(), String> {
        if !(1..=1000).contains(&policy.threshold) {
            return Err("O limite deve ficar entre 1 e 1000".to_string());
        }
        let json = serde_json::to_string(&policy).map_err(|e| e.to_string())?;
        self.db.set_setting("ips_policy", &json)?;
        *self.policy.write() = policy;
        if policy.mode == IpsMode::Auto {
            for c in self.candidates()? {
                self.auto_block(&c.ip, c.hits);
            }
        }
        Ok(())
    }

    /// Opens every trap. A port already taken (a real SSH server, for example)
    /// is reported in the dashboard and does not stop the others.
    pub async fn start(self: &Arc<Self>) {
        if !self.config.enabled {
            tracing::info!("Honeypots disabled (HONEYPOT_ENABLED=false)");
            return;
        }
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut traps: Vec<(u16, bool)> = self.config.ports.iter().map(|p| (*p, false)).collect();
        traps.extend(self.config.http_port.map(|p| (p, true)));

        for (port, http) in traps {
            let service = if http { "HTTP" } else { service_name(port) };
            let bound = TcpListener::bind(SocketAddr::new(self.config.bind, port)).await;
            let error = bound.as_ref().err().map(|e| match e.kind() {
                std::io::ErrorKind::AddrInUse => "in_use".to_string(),
                std::io::ErrorKind::PermissionDenied => "permission".to_string(),
                _ => e.to_string(),
            });
            match &error {
                None => tracing::info!("Honeypot {service} listening on port {port}"),
                Some(e) => tracing::warn!("Honeypot {service} on port {port} not started: {e}"),
            }
            self.status.write().push(TrapStatus {
                port,
                service: service.to_string(),
                listening: error.is_none(),
                error,
            });
            if let Ok(listener) = bound {
                tokio::spawn(
                    self.clone()
                        .accept_loop(listener, port, service, slots.clone()),
                );
            }
        }

        let manager = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                let minute = chrono::Utc::now().timestamp() / 60;
                manager.recorded.retain(|_, (m, _)| *m >= minute);
            }
        });
    }

    async fn accept_loop(
        self: Arc<Self>,
        listener: TcpListener,
        port: u16,
        service: &'static str,
        slots: Arc<Semaphore>,
    ) {
        loop {
            let (socket, addr) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("Honeypot {port} accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            // Over either limit the connection is simply dropped.
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let ip = addr.ip().to_canonical();
            let source = trap_source(ip);
            let taken = self
                .per_ip
                .entry(source)
                .or_insert_with(|| AtomicUsize::new(0))
                .fetch_add(1, Ordering::Relaxed);
            let slot = IpSlot {
                manager: self.clone(),
                ip: source,
            };
            if taken >= MAX_CONNECTIONS_PER_IP {
                continue;
            }
            let manager = self.clone();
            tokio::spawn(async move {
                let _guards = (permit, slot);
                let detail = if service == "HTTP" {
                    serve_http(socket).await
                } else {
                    read_payload(socket).await
                };
                // Writes to the database and may run the firewall command.
                let _ = tokio::task::spawn_blocking(move || {
                    manager.record(ip, port, service, detail);
                })
                .await;
            });
        }
    }

    /// Stores the contact, tells the dashboard, and applies the IPS policy.
    pub fn record(&self, ip: IpAddr, port: u16, service: &str, detail: String) {
        let now = chrono::Utc::now();
        {
            let minute = now.timestamp() / 60;
            let mut seen = self.recorded.entry(trap_source(ip)).or_insert((minute, 0));
            if seen.0 != minute {
                *seen = (minute, 0);
            }
            seen.1 += 1;
            if seen.1 > MAX_EVENTS_PER_MINUTE {
                return;
            }
        }

        let source_ip = ip.to_string();
        let mut event = TrapEvent {
            id: 0,
            timestamp: now.timestamp_millis(),
            country: self.firewall.get_geoip().lookup_country(ip),
            is_threat: self.intel.check_ip(&source_ip).is_some(),
            source_ip,
            port,
            service: service.to_string(),
            detail,
        };
        match self.db.insert_trap_event(&event) {
            Ok(id) => event.id = id,
            Err(e) => {
                tracing::error!("Failed to store trap event: {e}");
                return;
            }
        }
        let _ = self.alert_tx.send(Alert::honeypot(
            &event.source_ip,
            port,
            service,
            event.is_threat,
        ));
        let source_ip = event.source_ip.clone();
        let _ = self.event_tx.send(event);

        let policy = self.policy();
        if policy.mode == IpsMode::Auto {
            match self
                .db
                .trap_hits(&source_ip, now.timestamp_millis() - HOUR_MS)
            {
                Ok(hits) if hits >= policy.threshold => self.auto_block(&source_ip, hits),
                Ok(_) => {}
                Err(e) => tracing::error!("IPS check failed: {e}"),
            }
        }
    }

    /// Automatic blocks only ever touch public addresses. A device inside the
    /// network that hits a trap raises an alert, and a person decides.
    fn auto_block(&self, ip: &str, hits: i64) {
        let Ok(addr) = ip.parse::<IpAddr>() else {
            return;
        };
        if !is_public(addr) || self.firewall.is_ip_blocked(ip) || self.firewall.is_trusted(ip) {
            return;
        }
        match self.firewall.block_ip(ip) {
            Ok(()) => {
                tracing::warn!("IPS blocked {ip} after {hits} trap hits in one hour");
                if let Err(e) = self.db.save_blocked_ip(ip, "ips") {
                    tracing::error!("Failed to persist block of {ip}: {e}");
                }
            }
            Err(e) => tracing::error!("IPS could not block {ip}: {e}"),
        }
    }

    fn candidates(&self) -> Result<Vec<Offender>, String> {
        let since = chrono::Utc::now().timestamp_millis() - HOUR_MS;
        let mut list = self.db.trap_offenders(since, self.policy().threshold, 50)?;
        list.retain(|o| !self.firewall.is_ip_blocked(&o.ip) && !self.firewall.is_trusted(&o.ip));
        Ok(list)
    }

    pub fn overview(&self) -> Result<Overview, String> {
        let since = chrono::Utc::now().timestamp_millis() - 24 * HOUR_MS;
        let activity = self.db.trap_activity(since)?;
        let traps = self
            .status
            .read()
            .iter()
            .map(|status| {
                let mut hourly = [0i64; 24];
                for (port, bucket, n) in &activity {
                    if *port == status.port {
                        hourly[(*bucket).clamp(0, 23) as usize] += n;
                    }
                }
                TrapActivity {
                    status: status.clone(),
                    hits: hourly.iter().sum(),
                    hourly,
                }
            })
            .collect();
        Ok(Overview {
            enabled: self.config.enabled,
            policy: self.policy(),
            since,
            total: activity.iter().map(|a| a.2).sum(),
            unique_ips: self.db.trap_unique_ips(since)?,
            traps,
            candidates: self.candidates()?,
            top: self.db.trap_offenders(since, 1, 8)?,
            countries: self.db.trap_countries(since)?,
        })
    }
}

fn service_name(port: u16) -> &'static str {
    match port {
        22 | 2222 => "SSH",
        23 | 2323 => "Telnet",
        445 | 4450 => "SMB",
        3389 | 33890 => "RDP",
        21 => "FTP",
        3306 => "MySQL",
        5900 => "VNC",
        _ => "TCP",
    }
}

/// True only for addresses routable on the internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (a == 100 && (64..128).contains(&b)))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80)
        }
    }
}

/// Printable, single-line, bounded version of whatever an intruder sent.
fn sanitize(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in String::from_utf8_lossy(bytes)
        .trim()
        .chars()
        .take(MAX_DETAIL_CHARS)
    {
        out.push(if c.is_control() || c == char::REPLACEMENT_CHARACTER {
            '·'
        } else {
            c
        });
    }
    out
}

async fn read_payload(mut socket: TcpStream) -> String {
    let mut buf = [0u8; MAX_PAYLOAD];
    match tokio::time::timeout(READ_TIMEOUT, socket.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => sanitize(&buf[..n]),
        _ => String::new(),
    }
}

/// Minimal HTTP trap. The username is recorded; the password never is.
async fn serve_http(mut socket: TcpStream) -> String {
    let mut req = Vec::with_capacity(1024);
    let read = async {
        let mut chunk = [0u8; 1024];
        while req.len() < MAX_HTTP_REQUEST {
            match socket.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => req.extend_from_slice(&chunk[..n]),
            }
            if http_complete(&req) {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(READ_TIMEOUT, read).await;
    if req.is_empty() {
        return String::new();
    }
    let (detail, status, body) = match http_username(&req) {
        Some(user) => (
            format!("login: {}", sanitize(user.as_bytes())),
            "401 Unauthorized",
            FAKE_DENIED,
        ),
        None => (request_line(&req), "200 OK", FAKE_LOGIN),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tokio::time::timeout(READ_TIMEOUT, socket.write_all(response.as_bytes())).await;
    detail
}

fn split_http(req: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = req.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((&req[..at], &req[at + 4..]))
}

fn http_complete(req: &[u8]) -> bool {
    let Some((head, body)) = split_http(req) else {
        return false;
    };
    let expected = String::from_utf8_lossy(head)
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    body.len() >= expected
}

/// Method and path only: query strings can carry someone's password.
fn request_line(req: &[u8]) -> String {
    let line = req
        .split(|b| *b == b'\r' || *b == b'\n')
        .next()
        .unwrap_or(&[]);
    let line = String::from_utf8_lossy(line);
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
    sanitize(format!("{method} {path}").as_bytes())
}

fn http_username(req: &[u8]) -> Option<String> {
    let (head, body) = split_http(req)?;
    if !head.starts_with(b"POST ") {
        return None;
    }
    url::form_urlencoded::parse(body)
        .find(|(k, _)| k == "username")
        .map(|(_, v)| v.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_ipv6_network_is_one_trap_source() {
        let a = trap_source("2001:db8:1:2:aaaa::1".parse().unwrap());
        assert_eq!(a, trap_source("2001:db8:1:2:bbbb::9".parse().unwrap()));
        assert_ne!(a, trap_source("2001:db8:1:3::1".parse().unwrap()));
        let v4: IpAddr = "203.0.113.1".parse().unwrap();
        assert_eq!(trap_source(v4), v4);
    }
    use crate::blocking::Blocklist;

    fn manager(mode: IpsMode) -> (Arc<HoneypotManager>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::new(&dir.path().join("t.db")).unwrap());
        let firewall = Arc::new(FirewallManager::simulated(Arc::new(Blocklist::new())));
        let (alert_tx, _) = broadcast::channel(64);
        let config = HoneypotConfig {
            enabled: true,
            bind: IpAddr::from([127, 0, 0, 1]),
            ports: vec![],
            http_port: None,
        };
        let m = HoneypotManager::new(
            config,
            db,
            firewall,
            Arc::new(ThreatIntelligence::new()),
            alert_tx,
        );
        m.set_policy(IpsPolicy { mode, threshold: 3 }).unwrap();
        (Arc::new(m), dir)
    }

    fn hit(m: &HoneypotManager, ip: &str, times: usize) {
        for _ in 0..times {
            m.record(ip.parse().unwrap(), 22, "SSH", "x".into());
        }
    }

    #[test]
    fn observe_mode_lists_candidates_without_blocking() {
        let (m, _d) = manager(IpsMode::Observe);
        hit(&m, "203.0.113.9", 3);
        assert!(!m.firewall.is_ip_blocked("203.0.113.9"));
        assert_eq!(m.overview().unwrap().candidates[0].ip, "203.0.113.9");
    }

    #[test]
    fn auto_mode_blocks_at_threshold_and_persists() {
        let (m, _d) = manager(IpsMode::Auto);
        hit(&m, "203.0.113.9", 2);
        assert!(!m.firewall.is_ip_blocked("203.0.113.9"));
        hit(&m, "203.0.113.9", 1);
        assert!(m.firewall.is_ip_blocked("203.0.113.9"));
        assert_eq!(m.db.blocked_ips().unwrap().len(), 1);
    }

    #[test]
    fn auto_mode_spares_lan_and_trusted_addresses() {
        let (m, _d) = manager(IpsMode::Auto);
        m.firewall.set_trusted("203.0.113.10", true);
        hit(&m, "192.168.1.20", 5);
        hit(&m, "203.0.113.10", 5);
        assert!(m.firewall.get_blocked_ips().is_empty());
    }

    #[test]
    fn flood_from_one_address_is_capped() {
        let (m, _d) = manager(IpsMode::Observe);
        hit(&m, "203.0.113.9", 500);
        // The minute may roll over once while the loop runs.
        assert!(m.overview().unwrap().total <= 2 * MAX_EVENTS_PER_MINUTE as i64);
    }

    #[test]
    fn policy_survives_restart() {
        let (m, dir) = manager(IpsMode::Auto);
        let db = Arc::new(Database::new(&dir.path().join("t.db")).unwrap());
        let again = HoneypotManager::new(
            m.config.clone(),
            db,
            m.firewall.clone(),
            m.intel.clone(),
            m.alert_tx.clone(),
        );
        assert_eq!(again.policy().mode, IpsMode::Auto);
    }

    #[test]
    fn payload_is_made_harmless() {
        let s = sanitize(b"\x1b[31mhi\r\n\x00there");
        assert!(!s.chars().any(char::is_control));
        assert_eq!(sanitize(&[b'a'; 5000]).len(), MAX_DETAIL_CHARS);
    }

    #[tokio::test]
    async fn http_trap_records_user_but_not_password() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server =
            tokio::spawn(async move { serve_http(listener.accept().await.unwrap().0).await });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let body = "username=root%3Cb%3E&password=hunter2";
        c.write_all(
            format!(
                "POST /login HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut reply = String::new();
        c.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 401"));
        assert_eq!(server.await.unwrap(), "login: root<b>");
    }

    #[test]
    fn query_string_is_not_recorded() {
        assert_eq!(
            request_line(b"GET /login?password=abc HTTP/1.1\r\n\r\n"),
            "GET /login"
        );
    }

    #[test]
    fn only_routable_addresses_are_public() {
        for ip in [
            "10.0.0.1",
            "192.168.0.2",
            "127.0.0.1",
            "100.64.0.1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        assert!(is_public("8.8.8.8".parse().unwrap()));
    }
}
