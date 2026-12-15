use ahash::RandomState;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockType {
    Tracker,
    Malware,
    Attacker,
    Custom,
}

impl std::fmt::Display for BlockType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlockType::Tracker => write!(f, "tracker"),
            BlockType::Malware => write!(f, "malware"),
            BlockType::Attacker => write!(f, "attacker"),
            BlockType::Custom => write!(f, "custom"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocklistConfig {
    pub enabled: bool,
    pub block_trackers: bool,
    pub block_malware: bool,
    pub block_attackers: bool,
    pub auto_block_attackers: bool,
    pub port_scan_threshold: u32,
}

impl Default for BlocklistConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_trackers: true,
            block_malware: true,
            block_attackers: true,
            auto_block_attackers: true,
            port_scan_threshold: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocklistStats {
    pub trackers: usize,
    pub malware: usize,
    pub attackers: usize,
    pub custom: usize,
    pub config: BlocklistConfig,
}

type AHashSet<T> = HashSet<T, RandomState>;

struct BlocklistSets {
    trackers: AHashSet<String>,
    malware: AHashSet<String>,
    attackers: AHashSet<String>,
    custom: AHashSet<String>,
}

impl BlocklistSets {
    fn new() -> Self {
        let hasher = RandomState::new();
        Self {
            trackers: HashSet::with_capacity_and_hasher(50_000, hasher.clone()),
            malware: HashSet::with_capacity_and_hasher(50_000, hasher.clone()),
            attackers: HashSet::with_capacity_and_hasher(10_000, hasher.clone()),
            custom: HashSet::with_capacity_and_hasher(1_000, hasher),
        }
    }
}

pub struct Blocklist {
    sets: RwLock<BlocklistSets>,
    config: RwLock<BlocklistConfig>,
}

impl Blocklist {
    pub fn new() -> Self {
        Self {
            sets: RwLock::new(BlocklistSets::new()),
            config: RwLock::new(BlocklistConfig::default()),
        }
    }

    pub fn load_default_lists(&self) {
        let default_trackers = vec![
            "google-analytics.com",
            "googletagmanager.com",
            "facebook.net",
            "doubleclick.net",
            "adservice.google.com",
            "pagead2.googlesyndication.com",
            "ads.facebook.com",
            "pixel.facebook.com",
            "connect.facebook.net",
            "analytics.twitter.com",
            "ads.twitter.com",
            "bat.bing.com",
            "ads.linkedin.com",
            "pixel.adsafeprotected.com",
            "sb.scorecardresearch.com",
            "quantserve.com",
            "adnxs.com",
            "rubiconproject.com",
            "pubmatic.com",
            "openx.net",
            "casalemedia.com",
            "taboola.com",
            "outbrain.com",
            "criteo.com",
            "amazon-adsystem.com",
        ];

        let mut sets = self.sets.write();
        for domain in default_trackers {
            sets.trackers.insert(domain.to_string());
        }

        let default_malware = vec![
            "malware-domain.com",
            "phishing-site.net",
            "cryptominer.xyz",
            "exploit-kit.org",
        ];

        for domain in default_malware {
            sets.malware.insert(domain.to_string());
        }

        tracing::info!(
            "Loaded default blocklists: {} trackers, {} malware",
            sets.trackers.len(),
            sets.malware.len()
        );
    }

    pub fn load_from_file(&self, path: &Path, block_type: BlockType) -> Result<usize, String> {
        if !path.exists() {
            return Err(format!("Blocklist file not found: {:?}", path));
        }

        let content =
            fs::read_to_string(path).map_err(|e| format!("Failed to read blocklist: {}", e))?;

        let count = match block_type {
            BlockType::Tracker => {
                let mut sets = self.sets.write();
                for line in content.lines() {
                    let line = line.trim();
                    if !line.is_empty() && !line.starts_with('#') {
                        sets.trackers.insert(line.to_string());
                    }
                }
                sets.trackers.len()
            }
            BlockType::Malware => {
                let mut sets = self.sets.write();
                for line in content.lines() {
                    let line = line.trim();
                    if !line.is_empty() && !line.starts_with('#') {
                        sets.malware.insert(line.to_string());
                    }
                }
                sets.malware.len()
            }
            BlockType::Attacker => {
                let mut sets = self.sets.write();
                for line in content.lines() {
                    let line = line.trim();
                    if !line.is_empty() && !line.starts_with('#') {
                        sets.attackers.insert(line.to_string());
                    }
                }
                sets.attackers.len()
            }
            BlockType::Custom => {
                let mut sets = self.sets.write();
                for line in content.lines() {
                    let line = line.trim();
                    if !line.is_empty() && !line.starts_with('#') {
                        sets.custom.insert(line.to_string());
                    }
                }
                sets.custom.len()
            }
        };

        tracing::info!("Loaded {} {} entries from {:?}", count, block_type, path);
        Ok(count)
    }

    /// Maximum allowed blocklist download size (50 MB).
    const MAX_BLOCKLIST_DOWNLOAD_BYTES: u64 = 50 * 1024 * 1024;

    pub async fn load_from_url(&self, url: &str, block_type: BlockType) -> Result<usize, String> {
        // Validate URL to prevent SSRF attacks
        let parsed_url = url::Url::parse(url).map_err(|_| "Invalid URL format".to_string())?;

        // Only allow HTTP and HTTPS
        if parsed_url.scheme() != "http" && parsed_url.scheme() != "https" {
            return Err("Only HTTP and HTTPS URLs are allowed".to_string());
        }

        // Block private/internal IPs — comprehensive check
        let host = parsed_url.host_str().ok_or("Invalid URL: no host")?;

        if Self::is_private_host(host) {
            return Err("Private/internal URLs are not allowed".to_string());
        }

        let client = public_client(Duration::from_secs(30))?;

        let response = client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("Failed to fetch blocklist: {}", e))?;

        // Check Content-Length before downloading to prevent OOM
        if let Some(content_length) = response.content_length() {
            if content_length > Self::MAX_BLOCKLIST_DOWNLOAD_BYTES {
                return Err(format!(
                    "Blocklist too large: {} bytes (max {} MB)",
                    content_length,
                    Self::MAX_BLOCKLIST_DOWNLOAD_BYTES / (1024 * 1024)
                ));
            }
        }

        let content = read_limited(response, Self::MAX_BLOCKLIST_DOWNLOAD_BYTES as usize).await?;

        let domains = Self::parse_blocklist(&content);

        match block_type {
            BlockType::Tracker => {
                let mut sets = self.sets.write();
                for domain in domains {
                    sets.trackers.insert(domain);
                }
                Ok(sets.trackers.len())
            }
            BlockType::Malware => {
                let mut sets = self.sets.write();
                for domain in domains {
                    sets.malware.insert(domain);
                }
                Ok(sets.malware.len())
            }
            BlockType::Attacker => {
                let mut sets = self.sets.write();
                for domain in domains {
                    sets.attackers.insert(domain);
                }
                Ok(sets.attackers.len())
            }
            BlockType::Custom => {
                let mut sets = self.sets.write();
                for domain in domains {
                    sets.custom.insert(domain);
                }
                Ok(sets.custom.len())
            }
        }
    }

    fn parse_blocklist(content: &str) -> Vec<String> {
        let lines: Vec<&str> = content.lines().collect();
        let count = lines.len();

        // Use parallel processing for large blocklists (>10k lines)
        if count > 10_000 {
            use rayon::prelude::*;

            lines
                .par_iter()
                .filter_map(|line| {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        return None;
                    }

                    let domain = if line.starts_with("0.0.0.0 ") || line.starts_with("127.0.0.1 ") {
                        line.split_whitespace().nth(1).unwrap_or(line)
                    } else if line.contains('/') {
                        line.split('/').next().unwrap_or(line)
                    } else {
                        line
                    };

                    let domain = domain.trim();
                    if !domain.is_empty() && domain.contains('.') {
                        Some(domain.to_lowercase())
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            // Sequential processing for smaller blocklists
            let mut domains = Vec::new();
            for line in lines {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }

                let domain = if line.starts_with("0.0.0.0 ") || line.starts_with("127.0.0.1 ") {
                    line.split_whitespace().nth(1).unwrap_or(line)
                } else if line.contains('/') {
                    line.split('/').next().unwrap_or(line)
                } else {
                    line
                };

                let domain = domain.trim();
                if !domain.is_empty() && domain.contains('.') {
                    domains.push(domain.to_lowercase());
                }
            }
            domains
        }
    }

    /// A listed domain also covers its subdomains: whoever blocks
    /// `example.com` does not expect `www.example.com` to get through.
    pub fn is_blocked(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_lowercase();
        let sets = self.sets.read();
        let config = self.config.read();

        // Addresses have no parent: 1.2.3.4 is not "under" 3.4.
        let parents = !domain.contains(':') && domain.parse::<std::net::Ipv4Addr>().is_err();
        let mut name = domain.as_str();
        loop {
            if (config.block_trackers && sets.trackers.contains(name))
                || (config.block_malware && sets.malware.contains(name))
                || (config.block_attackers && sets.attackers.contains(name))
                || sets.custom.contains(name)
            {
                return true;
            }
            match name.split_once('.') {
                Some((_, parent)) if parents => name = parent,
                _ => return false,
            }
        }
    }

    pub fn add_custom_block(&self, entry: String) {
        let mut sets = self.sets.write();
        sets.custom.insert(entry);
    }

    pub fn remove_custom_block(&self, entry: &str) {
        let mut sets = self.sets.write();
        sets.custom.remove(entry);
    }

    pub fn custom_blocks(&self) -> Vec<String> {
        let mut list: Vec<_> = self.sets.read().custom.iter().cloned().collect();
        list.sort();
        list
    }

    pub fn add_attacker(&self, entry: String) {
        let mut sets = self.sets.write();
        sets.attackers.insert(entry);
    }

    pub fn remove_attacker(&self, entry: &str) {
        self.sets.write().attackers.remove(entry);
    }

    pub fn stats(&self) -> BlocklistStats {
        let sets = self.sets.read();
        BlocklistStats {
            trackers: sets.trackers.len(),
            malware: sets.malware.len(),
            attackers: sets.attackers.len(),
            custom: sets.custom.len(),
            config: self.config.read().clone(),
        }
    }

    pub fn get_config(&self) -> BlocklistConfig {
        self.config.read().clone()
    }

    pub fn update_config(&self, config: BlocklistConfig) {
        *self.config.write() = config;
    }
}

impl Blocklist {
    /// Check if a hostname resolves to or represents a private/internal address.
    /// Covers IPv4 private ranges, IPv6 private ranges, localhost, and local domains.
    fn is_private_host(host: &str) -> bool {
        use std::net::IpAddr;

        // Check well-known private hostnames
        if host == "localhost"
            || host == "[::1]"
            || host.ends_with(".local")
            || host.ends_with(".internal")
            || host.ends_with(".localhost")
        {
            return true;
        }

        // Try to parse as IP address for comprehensive range checking
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(is_private_ip)
    }
}

/// Addresses a download must never reach: this machine and the networks around it.
pub(crate) fn is_private_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10, shared by carriers
                || o[0] == 0
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10
        }
    }
}

/// Resolves names and refuses any that points inside the network, also after
/// a redirect and when the name changes its answer between two lookups.
struct PublicResolver;

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addrs.is_empty() || addrs.iter().any(|a| is_private_ip(a.ip())) {
                return Err(format!("{host} points to a private address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// HTTP client for lists from the internet: public addresses only.
pub(crate) fn public_client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .dns_resolver(std::sync::Arc::new(PublicResolver))
        // The resolver does not see an address written in the URL: check it here.
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let private = attempt
                .url()
                .host_str()
                .is_none_or(Blocklist::is_private_host);
            if private || attempt.previous().len() >= 5 {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .build()
        .map_err(|e| format!("Failed to create HTTP client: {}", e))
}

/// Reads the body up to `max` bytes; a longer or endless body is refused.
pub(crate) async fn read_limited(
    mut response: reqwest::Response,
    max: usize,
) -> Result<String, String> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("Failed to read response: {}", e))?
    {
        if body.len() + chunk.len() > max {
            return Err("Response body exceeds maximum allowed size".to_string());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

impl Default for Blocklist {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod subdomain_tests {
    use super::*;

    #[test]
    fn blocking_a_domain_covers_its_subdomains_only() {
        let list = Blocklist::new();
        list.add_custom_block("example.com".to_string());
        list.add_custom_block("3.4".to_string());
        for blocked in ["example.com", "www.example.com", "a.b.EXAMPLE.com."] {
            assert!(list.is_blocked(blocked), "{blocked}");
        }
        for allowed in ["notexample.com", "example.com.br", "1.2.3.4"] {
            assert!(!list.is_blocked(allowed), "{allowed}");
        }
    }
}
