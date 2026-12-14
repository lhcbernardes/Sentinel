use parking_lot::{Mutex, RwLock};
use std::collections::HashSet;
use std::net::IpAddr;
use std::process::Command;
use std::sync::Arc;

use crate::blocking::blocklist::Blocklist;
use crate::blocking::geoip::GeoIPService;

/// Table name used by pf. `com.apple/*` is the anchor wildcard that the stock
/// macOS ruleset already evaluates, so the system configuration is not edited.
const PF_ANCHOR: &str = "com.apple/sentinel";
const PF_TABLE: &str = "sentinel_blocked";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallBackend {
    Iptables,
    Pf,
    /// Keeps the list without touching the system (tests, demos, development).
    Simulated,
}

impl FirewallBackend {
    fn detect() -> Self {
        if std::env::var("FIREWALL_BACKEND").is_ok_and(|v| v == "simulated") {
            return Self::Simulated;
        }
        match std::env::consts::OS {
            "linux" => Self::Iptables,
            "macos" => Self::Pf,
            _ => Self::Simulated,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Iptables => "iptables",
            Self::Pf => "pf",
            Self::Simulated => "simulated",
        }
    }
}

pub struct FirewallManager {
    blocklist: Arc<Blocklist>,
    blocked_ips: RwLock<HashSet<IpAddr>>,
    trusted: RwLock<HashSet<IpAddr>>,
    /// Addresses of this machine and its gateway: blocking them cuts the network.
    protected: RwLock<HashSet<IpAddr>>,
    chain_name: String,
    enabled: RwLock<bool>,
    backend: FirewallBackend,
    /// One rule change at a time, so the list and the system never diverge.
    change: Mutex<()>,
    geoip: Arc<GeoIPService>,
    blocked_countries: Arc<RwLock<HashSet<String>>>,
}

fn parse_ip(ip: &str) -> Result<IpAddr, String> {
    ip.trim()
        .parse::<IpAddr>()
        .map(|a| a.to_canonical())
        .map_err(|_| format!("Endereço IP inválido: '{}'", ip.trim()))
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("Não foi possível executar {program}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    Err(format!(
        "{program} falhou: {}",
        stderr.lines().next().unwrap_or("sem detalhes")
    ))
}

fn iptables_for(ip: IpAddr) -> &'static str {
    if ip.is_ipv6() {
        "ip6tables"
    } else {
        "iptables"
    }
}

/// `action` is `-A`, `-D` or `-C`. Adding and removing must describe exactly
/// the same rule, otherwise iptables does not find it and the block stays.
fn rule_args<'a>(action: &'a str, chain: &'a str, ip: &'a str) -> [&'a str; 12] {
    [
        "-w",
        "2",
        action,
        chain,
        "-s",
        ip,
        "-m",
        "comment",
        "--comment",
        "sentinel",
        "-j",
        "DROP",
    ]
}

impl FirewallManager {
    pub fn new(blocklist: Arc<Blocklist>, chain_name: &str) -> Self {
        Self::with_backend(blocklist, chain_name, FirewallBackend::detect())
    }

    /// Active manager that never touches the operating system.
    pub fn simulated(blocklist: Arc<Blocklist>) -> Self {
        let fw = Self::with_backend(blocklist, "SENTINEL-RS", FirewallBackend::Simulated);
        *fw.enabled.write() = true;
        fw
    }

    fn with_backend(blocklist: Arc<Blocklist>, chain_name: &str, backend: FirewallBackend) -> Self {
        Self {
            blocklist,
            blocked_ips: RwLock::new(HashSet::new()),
            trusted: RwLock::new(HashSet::new()),
            protected: RwLock::new(HashSet::new()),
            chain_name: chain_name.to_string(),
            enabled: RwLock::new(false),
            backend,
            change: Mutex::new(()),
            geoip: Arc::new(GeoIPService::new()),
            blocked_countries: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    pub fn init(&self) -> Result<(), String> {
        *self.protected.write() = local_addresses();
        match self.backend {
            FirewallBackend::Iptables => {
                self.init_iptables("iptables")?;
                // Hosts without IPv6 support have no usable ip6tables.
                if let Err(e) = self.init_iptables("ip6tables") {
                    tracing::warn!("IPv6 blocking unavailable: {e}");
                }
            }
            FirewallBackend::Pf => {
                // Enabling pf is the administrator's call, so only check it.
                run("pfctl", &["-s", "info"])?;
                self.pf_load()?;
            }
            FirewallBackend::Simulated => {
                tracing::warn!("Firewall in simulated mode: no address is really blocked");
            }
        }
        *self.enabled.write() = true;
        Ok(())
    }

    fn init_iptables(&self, program: &str) -> Result<(), String> {
        let chain = self.chain_name.as_str();
        if run(program, &["-w", "2", "-n", "-L", chain]).is_ok() {
            run(program, &["-w", "2", "-F", chain])?;
        } else {
            run(program, &["-w", "2", "-N", chain])?;
        }
        // INPUT covers this machine, FORWARD covers the ones behind it.
        for hook in ["INPUT", "FORWARD"] {
            if run(program, &["-w", "2", "-C", hook, "-j", chain]).is_err() {
                run(program, &["-w", "2", "-I", hook, "-j", chain])?;
            }
        }
        Ok(())
    }

    fn pf_load(&self) -> Result<(), String> {
        use std::io::Write;
        let mut child = Command::new("pfctl")
            .args(["-a", PF_ANCHOR, "-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("Não foi possível executar pfctl: {e}"))?;
        let rules = format!("table <{PF_TABLE}> persist\nblock drop quick from <{PF_TABLE}>\n");
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(rules.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        match child.wait() {
            Ok(s) if s.success() => Ok(()),
            _ => Err("pfctl não carregou as regras (precisa de root)".to_string()),
        }
    }

    fn apply(&self, ip: IpAddr, block: bool) -> Result<(), String> {
        let addr = ip.to_string();
        match self.backend {
            FirewallBackend::Iptables => {
                let action = if block { "-A" } else { "-D" };
                run(
                    iptables_for(ip),
                    &rule_args(action, &self.chain_name, &addr),
                )
            }
            FirewallBackend::Pf => {
                let verb = if block { "add" } else { "delete" };
                run(
                    "pfctl",
                    &["-a", PF_ANCHOR, "-t", PF_TABLE, "-T", verb, &addr],
                )?;
                if block {
                    // Connections already open survive a new rule; drop them too.
                    let _ = run("pfctl", &["-k", &addr]);
                }
                Ok(())
            }
            FirewallBackend::Simulated => Ok(()),
        }
    }

    /// Blocks an address. Returns only after the system accepted the rule, so
    /// an `Ok` means the address really is blocked. Runs external commands:
    /// call it through `spawn_blocking` from async code.
    pub fn block_ip(&self, ip: &str) -> Result<(), String> {
        let ip = parse_ip(ip)?;
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return Err("Este endereço não pode ser bloqueado".to_string());
        }
        if self.protected.read().contains(&ip) {
            return Err("Este é o endereço deste servidor ou do roteador da rede".to_string());
        }
        // Taken before looking at the trusted list: trust given while this call
        // waits for its turn must still count.
        let _guard = self.change.lock();
        if self.trusted.read().contains(&ip) {
            return Err("Este IP está na lista de confiáveis".to_string());
        }
        if !self.is_enabled() {
            return Err("O firewall está inativo. Inicie o Sentinel com permissão de administrador e FIREWALL_ENABLED=true".to_string());
        }
        if self.blocked_ips.read().contains(&ip) {
            return Ok(());
        }
        self.apply(ip, true)?;
        self.blocked_ips.write().insert(ip);
        self.blocklist.add_attacker(ip.to_string());
        tracing::info!("Blocked IP: {ip}");
        Ok(())
    }

    pub fn unblock_ip(&self, ip: &str) -> Result<(), String> {
        let ip = parse_ip(ip)?;
        let _guard = self.change.lock();
        if !self.blocked_ips.read().contains(&ip) {
            return Ok(());
        }
        self.apply(ip, false)?;
        self.blocked_ips.write().remove(&ip);
        self.blocklist.remove_attacker(&ip.to_string());
        tracing::info!("Unblocked IP: {ip}");
        Ok(())
    }

    pub fn is_ip_blocked(&self, ip: &str) -> bool {
        parse_ip(ip).is_ok_and(|ip| self.blocked_ips.read().contains(&ip))
    }

    pub fn get_blocked_ips(&self) -> Vec<String> {
        self.blocked_ips
            .read()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Waits for a block in progress: from async code, use `spawn_blocking`.
    pub fn set_trusted(&self, ip: &str, trusted: bool) {
        if let Ok(ip) = parse_ip(ip) {
            let _guard = self.change.lock();
            if trusted {
                self.trusted.write().insert(ip);
            } else {
                self.trusted.write().remove(&ip);
            }
        }
    }

    pub fn is_trusted(&self, ip: &str) -> bool {
        parse_ip(ip).is_ok_and(|ip| {
            self.trusted.read().contains(&ip) || self.protected.read().contains(&ip)
        })
    }

    pub fn block_country(&self, country_code: &str) {
        self.blocked_countries
            .write()
            .insert(country_code.to_uppercase());
    }

    pub fn unblock_country(&self, country_code: &str) {
        self.blocked_countries
            .write()
            .remove(&country_code.to_uppercase());
    }

    pub fn is_country_blocked(&self, country_code: &str) -> bool {
        self.blocked_countries
            .read()
            .contains(&country_code.to_uppercase())
    }

    pub fn get_geoip(&self) -> Arc<GeoIPService> {
        self.geoip.clone()
    }

    pub fn get_blocked_countries(&self) -> Vec<String> {
        let mut list: Vec<_> = self.blocked_countries.read().iter().cloned().collect();
        list.sort();
        list
    }

    pub fn get_blocked_countries_set(&self) -> Arc<RwLock<HashSet<String>>> {
        self.blocked_countries.clone()
    }

    pub fn is_enabled(&self) -> bool {
        *self.enabled.read()
    }

    pub fn stats(&self) -> FirewallStats {
        FirewallStats {
            enabled: self.is_enabled(),
            blocked_count: self.blocked_ips.read().len(),
            chain_name: self.chain_name.clone(),
            backend: self.backend.as_str().to_string(),
        }
    }

    /// Removes every rule this process created. The list itself lives in the
    /// database and is applied again on the next start.
    pub fn cleanup(&self) {
        if !std::mem::replace(&mut *self.enabled.write(), false) {
            return;
        }
        let chain = self.chain_name.as_str();
        match self.backend {
            FirewallBackend::Iptables => {
                for program in ["iptables", "ip6tables"] {
                    for args in [
                        &["-w", "2", "-D", "INPUT", "-j", chain][..],
                        &["-w", "2", "-D", "FORWARD", "-j", chain],
                        &["-w", "2", "-F", chain],
                        &["-w", "2", "-X", chain],
                    ] {
                        let _ = run(program, args);
                    }
                }
            }
            FirewallBackend::Pf => {
                let _ = run("pfctl", &["-a", PF_ANCHOR, "-F", "all"]);
            }
            FirewallBackend::Simulated => {}
        }
        tracing::info!("Firewall rules removed");
    }
}

impl Drop for FirewallManager {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// This machine's own addresses plus, on Linux, its default gateway.
fn local_addresses() -> HashSet<IpAddr> {
    let mut set: HashSet<IpAddr> = pcap::Device::list()
        .unwrap_or_default()
        .into_iter()
        .flat_map(|d| d.addresses)
        .map(|a| a.addr.to_canonical())
        .collect();
    if let Ok(routes) = std::fs::read_to_string("/proc/net/route") {
        set.extend(default_gateways(&routes));
    }
    set
}

fn default_gateways(routes: &str) -> Vec<IpAddr> {
    routes
        .lines()
        .skip(1)
        .filter_map(|l| {
            let mut f = l.split_whitespace().skip(1);
            let (dest, gw) = (f.next()?, f.next()?);
            // The kernel prints the address as a native-endian hex word.
            let gw = u32::from_str_radix(gw, 16).ok().filter(|g| *g != 0)?;
            (dest == "00000000").then(|| IpAddr::from(gw.to_ne_bytes()))
        })
        .collect()
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FirewallStats {
    pub enabled: bool,
    pub blocked_count: usize,
    pub chain_name: String,
    pub backend: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fw() -> FirewallManager {
        FirewallManager::simulated(Arc::new(Blocklist::new()))
    }

    #[test]
    fn removing_describes_the_same_rule_as_adding() {
        let add = rule_args("-A", "C", "203.0.113.1");
        let del = rule_args("-D", "C", "203.0.113.1");
        let differ: Vec<_> = add.iter().zip(&del).filter(|(a, b)| a != b).collect();
        assert_eq!(differ, vec![(&"-A", &"-D")]);
    }

    #[test]
    fn ipv6_uses_its_own_command() {
        assert_eq!(iptables_for("2001:db8::1".parse().unwrap()), "ip6tables");
        assert_eq!(iptables_for("203.0.113.1".parse().unwrap()), "iptables");
    }

    #[test]
    fn refuses_addresses_that_would_cut_the_network() {
        let fw = fw();
        fw.protected.write().insert("192.168.0.1".parse().unwrap());
        fw.set_trusted("203.0.113.7", true);
        for ip in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "224.0.0.1",
            "192.168.0.1",
            "203.0.113.7",
            "::ffff:127.0.0.1",
            "1.2.3.4; reboot",
            "-F",
        ] {
            assert!(fw.block_ip(ip).is_err(), "{ip}");
        }
        assert!(fw.get_blocked_ips().is_empty());
    }

    #[test]
    fn block_then_unblock() {
        let fw = fw();
        fw.block_ip(" 203.0.113.1 ").unwrap();
        assert!(fw.is_ip_blocked("203.0.113.1"));
        fw.unblock_ip("203.0.113.1").unwrap();
        assert!(!fw.is_ip_blocked("203.0.113.1"));
    }

    #[test]
    fn inactive_firewall_reports_the_error() {
        let fw = fw();
        *fw.enabled.write() = false;
        assert!(fw.block_ip("203.0.113.1").is_err());
    }

    #[test]
    fn reads_the_gateway_from_the_route_table() {
        let word = u32::from_ne_bytes([192, 168, 0, 1]);
        let table = format!("Iface Destination Gateway Flags\neth0 00000000 {word:08X} 0003\neth0 0000A8C0 00000000 0001\n");
        assert_eq!(
            default_gateways(&table),
            vec!["192.168.0.1".parse::<IpAddr>().unwrap()]
        );
    }
}
