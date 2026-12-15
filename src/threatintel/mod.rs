use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Duration;

#[allow(dead_code)]
const ABUSEIPDB_API: &str = "https://api.abuseipdb.com/api/v2/check";
/// Mirror of URLhaus: the original hosts file was discontinued (410 Gone).
const URLHAUS_URL: &str =
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt";
/// Command-and-control servers of active botnets (from BlackHole Sentinel).
const FEODO_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.json";
const MAX_FEED_BYTES: usize = 50 * 1024 * 1024;
const EMERGING_THREATS_URL: &str = "https://v.firebog.net/hosts/Prigent-Malware.txt";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatConfig {
    pub enabled: bool,
    pub update_interval_hours: u32,
    pub check_on_query: bool,
    pub abuseipdb_api_key: Option<String>,
}

impl Default for ThreatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            update_interval_hours: 6,
            check_on_query: false,
            abuseipdb_api_key: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatEntry {
    pub indicator: String,
    pub threat_type: ThreatType,
    pub source: String,
    pub confidence: u8,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThreatType {
    Malware,
    Phishing,
    Scanner,
    Botnet,
    Spam,
    Proxy,
    VPN,
    Suspicious,
}

impl ThreatEntry {
    pub fn is_malicious(&self) -> bool {
        matches!(
            self.threat_type,
            ThreatType::Malware | ThreatType::Phishing | ThreatType::Botnet
        )
    }
}

pub struct ThreatIntelligence {
    blocked_ips: RwLock<HashSet<String>>,
    /// Added by hand.
    blocked_domains: RwLock<HashSet<String>>,
    /// One set per feed, replaced at each refresh: a delisted domain leaves.
    feed_domains: RwLock<std::collections::HashMap<&'static str, HashSet<String>>>,
    suspicious_ips: RwLock<HashSet<String>>,
    last_update: RwLock<i64>,
    config: RwLock<ThreatConfig>,
}

impl ThreatIntelligence {
    pub fn new() -> Self {
        Self {
            blocked_ips: RwLock::new(HashSet::new()),
            blocked_domains: RwLock::new(HashSet::new()),
            feed_domains: RwLock::default(),
            suspicious_ips: RwLock::new(HashSet::new()),
            last_update: RwLock::new(0),
            config: RwLock::new(ThreatConfig::default()),
        }
    }

    /// Refreshes every feed. One source being offline does not stop the others;
    /// it only fails when none of them answered.
    pub async fn update_all(&self) -> Result<(), String> {
        let results = [
            ("URLhaus", self.update_domains(URLHAUS_URL).await),
            (
                "Prigent Malware",
                self.update_domains(EMERGING_THREATS_URL).await,
            ),
            ("Feodo Tracker", self.update_feodo().await),
        ];
        let mut errors = Vec::new();
        for (name, result) in &results {
            match result {
                Ok(n) => tracing::info!("Loaded {n} indicators from {name}"),
                Err(e) => {
                    tracing::warn!("Threat feed {name} failed: {e}");
                    errors.push(format!("{name}: {e}"));
                }
            }
        }
        if errors.len() == results.len() {
            return Err(errors.join("; "));
        }
        *self.last_update.write() = chrono::Utc::now().timestamp();
        Ok(())
    }

    async fn fetch(url: &str) -> Result<String, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| e.to_string())?;
        let mut response = client
            .get(url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
            if body.len() + chunk.len() > MAX_FEED_BYTES {
                return Err("feed too large".to_string());
            }
            body.extend_from_slice(&chunk);
        }
        String::from_utf8(body).map_err(|e| e.to_string())
    }

    async fn update_domains(&self, url: &'static str) -> Result<usize, String> {
        let domains = parse_domains(&Self::fetch(url).await?);
        let count = domains.len();
        self.feed_domains.write().insert(url, domains);
        Ok(count)
    }

    async fn update_feodo(&self) -> Result<usize, String> {
        let ips = parse_feodo(&Self::fetch(FEODO_URL).await?)?;
        let count = ips.len();
        // Replaced, not merged: a cleaned server has to leave the list.
        *self.blocked_ips.write() = ips;
        Ok(count)
    }

    pub fn check_ip(&self, ip: &str) -> Option<ThreatEntry> {
        let blocked = self.blocked_ips.read();
        if blocked.contains(ip) {
            return Some(ThreatEntry {
                indicator: ip.to_string(),
                threat_type: ThreatType::Botnet,
                source: "Feodo Tracker".to_string(),
                confidence: 95,
                last_seen: chrono::Utc::now().timestamp(),
            });
        }

        let suspicious = self.suspicious_ips.read();
        if suspicious.contains(ip) {
            return Some(ThreatEntry {
                indicator: ip.to_string(),
                threat_type: ThreatType::Suspicious,
                source: "Blocklist".to_string(),
                confidence: 50,
                last_seen: chrono::Utc::now().timestamp(),
            });
        }

        None
    }

    pub fn check_domain(&self, domain: &str) -> Option<ThreatEntry> {
        let blocked = self.blocked_domains.read();
        let feeds = self.feed_domains.read();

        // The domain itself, then each parent: "a.evil.com" → "evil.com" → "com".
        let domain_lower = domain.trim_end_matches('.').to_lowercase();
        let mut candidate = Some(domain_lower.as_str());
        while let Some(name) = candidate {
            if blocked.contains(name) || feeds.values().any(|f| f.contains(name)) {
                return Some(ThreatEntry {
                    indicator: domain.to_string(),
                    threat_type: ThreatType::Malware,
                    source: "Blocklist".to_string(),
                    confidence: 90,
                    last_seen: chrono::Utc::now().timestamp(),
                });
            }
            candidate = name.split_once('.').map(|(_, parent)| parent);
        }

        None
    }

    pub fn add_blocked_ip(&self, ip: String) {
        self.blocked_ips.write().insert(ip);
    }

    pub fn add_blocked_domain(&self, domain: String) {
        self.blocked_domains.write().insert(domain);
    }

    pub fn get_stats(&self) -> ThreatStats {
        ThreatStats {
            blocked_ips: self.blocked_ips.read().len(),
            blocked_domains: self.blocked_domains.read().len()
                + self
                    .feed_domains
                    .read()
                    .values()
                    .map(HashSet::len)
                    .sum::<usize>(),
            suspicious_ips: self.suspicious_ips.read().len(),
            last_update: *self.last_update.read(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.read().enabled
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.config.write().enabled = enabled;
    }

    pub fn set_api_key(&self, key: String) {
        self.config.write().abuseipdb_api_key = Some(key);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatStats {
    pub blocked_ips: usize,
    pub blocked_domains: usize,
    pub suspicious_ips: usize,
    pub last_update: i64,
}

impl Default for ThreatIntelligence {
    fn default() -> Self {
        Self::new()
    }
}

/// Domains of a hosts file or a plain list, one per line.
fn parse_domains(content: &str) -> HashSet<String> {
    let mut domains = HashSet::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let domain = if line.starts_with("0.0.0.0 ") || line.starts_with("127.0.0.1 ") {
            line.split_whitespace().nth(1).unwrap_or(line)
        } else {
            line
        };
        if !domain.is_empty() && domain.contains('.') {
            domains.insert(domain.to_lowercase());
        }
    }
    domains
}

fn parse_feodo(json: &str) -> Result<HashSet<String>, String> {
    #[derive(Deserialize)]
    struct Entry {
        ip_address: std::net::IpAddr,
    }
    let entries: Vec<Entry> = serde_json::from_str(json).map_err(|e| e.to_string())?;
    Ok(entries
        .into_iter()
        .map(|e| e.ip_address.to_string())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_subdomains_but_not_lookalikes() {
        let intel = ThreatIntelligence::new();
        intel.add_blocked_domain("evil.com".into());
        assert!(intel.check_domain("evil.com").is_some());
        assert!(intel.check_domain("CDN.Evil.com.").is_some());
        assert!(intel.check_domain("notevil.com").is_none());
        assert!(intel.check_domain("evil.com.br").is_none());
    }

    #[test]
    fn a_refreshed_feed_replaces_the_old_one() {
        let intel = ThreatIntelligence::new();
        let mut feeds = intel.feed_domains.write();
        feeds.insert("feed", parse_domains("0.0.0.0 old.example\n"));
        feeds.insert("feed", parse_domains("new.example\n# comment\n"));
        drop(feeds);
        assert!(intel.check_domain("old.example").is_none());
        assert!(intel.check_domain("a.new.example").is_some());
        assert_eq!(intel.get_stats().blocked_domains, 1);
    }

    #[test]
    fn feodo_addresses_are_malicious() {
        let intel = ThreatIntelligence::new();
        let feed = r#"[{"ip_address":"203.0.113.5","port":443,"malware":"Dridex"}]"#;
        *intel.blocked_ips.write() = parse_feodo(feed).unwrap();
        assert!(intel.check_ip("203.0.113.5").unwrap().is_malicious());
        assert!(intel.check_ip("203.0.113.6").is_none());
    }
}
