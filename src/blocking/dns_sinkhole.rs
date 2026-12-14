use parking_lot::RwLock;
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

use crate::blocking::blocklist::Blocklist;
use crate::blocking::dns_rewrite::DnsRewriteManager;

const MAX_IN_FLIGHT: usize = 512;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
const QUERY_LOG_LIMIT: usize = 1000;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// DNS filter: answers blocked and local names itself and passes every other
/// question, untouched, to the upstream resolver.
pub struct DnsSinkhole {
    blocklist: Arc<Blocklist>,
    rewrite_manager: Arc<DnsRewriteManager>,
    upstream: SocketAddr,
    blocked_count: AtomicU64,
    query_count: AtomicU64,
    query_log: RwLock<VecDeque<DnsQueryRecord>>,
}

enum Decision {
    Answer(Vec<u8>),
    Forward,
    Ignore,
}

impl DnsSinkhole {
    pub fn new(
        blocklist: Arc<Blocklist>,
        rewrite_manager: Arc<DnsRewriteManager>,
        upstream: SocketAddr,
    ) -> Self {
        Self {
            blocklist,
            rewrite_manager,
            upstream,
            blocked_count: AtomicU64::new(0),
            query_count: AtomicU64::new(0),
            query_log: RwLock::new(VecDeque::new()),
        }
    }

    pub async fn start(self: Arc<Self>, port: u16) -> Result<(), String> {
        let socket = UdpSocket::bind(("0.0.0.0", port))
            .await
            .map_err(|e| format!("Failed to bind UDP port {port}: {e}"))?;
        tracing::info!("DNS filter on UDP port {port}, upstream {}", self.upstream);
        self.serve(Arc::new(socket)).await;
        Ok(())
    }

    async fn serve(self: Arc<Self>, socket: Arc<UdpSocket>) {
        let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
        let mut buf = [0u8; 4096];
        loop {
            let (len, client) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("DNS recv error: {e}");
                    continue;
                }
            };
            // Answering the internet would make this an open resolver, usable
            // to amplify attacks on others.
            if crate::honeypot::is_public(client.ip()) {
                continue;
            }
            match self.decide(&buf[..len], client.ip()) {
                Decision::Ignore => {}
                Decision::Answer(reply) => {
                    let _ = socket.send_to(&reply, client).await;
                }
                Decision::Forward => {
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        continue;
                    };
                    let (dns, socket, query) = (self.clone(), socket.clone(), buf[..len].to_vec());
                    tokio::spawn(async move {
                        let _slot = slot;
                        let reply = match dns.forward(&query).await {
                            Ok(reply) => reply,
                            Err(e) => {
                                tracing::debug!("DNS upstream failed: {e}");
                                header(&query, SERVFAIL, 0, dns.extract_question_section(&query))
                            }
                        };
                        let _ = socket.send_to(&reply, client).await;
                    });
                }
            }
        }
    }

    async fn forward(&self, query: &[u8]) -> std::io::Result<Vec<u8>> {
        let local: SocketAddr = if self.upstream.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        // A fresh connected socket per question: random source port, and the
        // system drops replies that do not come from the upstream.
        let socket = UdpSocket::bind(local).await?;
        socket.connect(self.upstream).await?;
        socket.send(query).await?;
        let mut buf = vec![0u8; 4096];
        let len = tokio::time::timeout(UPSTREAM_TIMEOUT, async {
            loop {
                let len = socket.recv(&mut buf).await?;
                if len >= 12 && buf[..2] == query[..2] {
                    return Ok::<_, std::io::Error>(len);
                }
            }
        })
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        buf.truncate(len);
        Ok(buf)
    }

    fn decide(&self, packet: &[u8], client: IpAddr) -> Decision {
        // Too short, or an answer instead of a question.
        if packet.len() < 12 || packet[2] & 0x80 != 0 {
            return Decision::Ignore;
        }
        let Some(domain) = self.extract_domain(packet).map(|d| d.to_lowercase()) else {
            return Decision::Forward;
        };
        self.query_count.fetch_add(1, Ordering::Relaxed);

        let rewrite = self
            .rewrite_manager
            .is_enabled()
            .then(|| self.rewrite_manager.lookup(&domain))
            .flatten();
        let blocked = rewrite.is_none() && self.blocklist.is_blocked(&domain);
        {
            let mut log = self.query_log.write();
            if log.len() >= QUERY_LOG_LIMIT {
                log.pop_front();
            }
            log.push_back(DnsQueryRecord {
                timestamp: chrono::Utc::now().timestamp_millis(),
                client_ip: client.to_string(),
                domain,
                blocked,
                block_type: blocked.then(|| "blocklist".to_string()),
            });
        }

        let question = self.extract_question_section(packet);
        if let Some(r) = rewrite {
            return Decision::Answer(address_reply(packet, question, r.ip, r.ttl));
        }
        if blocked {
            self.blocked_count.fetch_add(1, Ordering::Relaxed);
            return Decision::Answer(header(packet, NXDOMAIN, 0, question));
        }
        Decision::Forward
    }

    fn extract_domain(&self, packet: &[u8]) -> Option<String> {
        let mut domain = String::new();
        let mut pos = 12;

        while pos < packet.len() {
            let len = packet[pos] as usize;

            // Check for DNS compression pointer (top 2 bits set)
            if len & 0xC0 == 0xC0 {
                // Compression pointer — skip it (2 bytes) and stop
                break;
            }

            if len == 0 {
                break;
            }

            if pos + len + 1 > packet.len() {
                return None;
            }

            if !domain.is_empty() {
                domain.push('.');
            }

            domain.push_str(&String::from_utf8_lossy(&packet[pos + 1..pos + 1 + len]));
            pos += len + 1;
        }

        if domain.is_empty() {
            None
        } else {
            Some(domain)
        }
    }

    /// Extract the raw question section bytes from a DNS packet (everything from
    /// byte 12 to the end of the first question: name + QTYPE(2) + QCLASS(2)).
    fn extract_question_section(&self, packet: &[u8]) -> Vec<u8> {
        let mut pos = 12;
        while pos < packet.len() {
            let len = packet[pos] as usize;
            if len == 0 {
                pos += 1; // skip the null terminator
                break;
            }
            if len & 0xC0 == 0xC0 {
                pos += 2; // skip compression pointer
                break;
            }
            pos += len + 1;
        }
        // Include QTYPE (2 bytes) + QCLASS (2 bytes)
        let end = (pos + 4).min(packet.len());
        packet[12..end].to_vec()
    }

    pub fn stats(&self) -> DnsStats {
        DnsStats {
            queries: self.query_count.load(Ordering::Relaxed),
            blocked: self.blocked_count.load(Ordering::Relaxed),
        }
    }

    pub fn get_recent_queries(&self) -> Vec<DnsQueryRecord> {
        self.query_log.read().iter().rev().cloned().collect()
    }
}

const NOERROR: u8 = 0;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;

/// Reply header plus the question echoed back.
fn header(query: &[u8], rcode: u8, answers: u8, question: Vec<u8>) -> Vec<u8> {
    let mut reply = vec![
        query[0],
        query[1],
        0x81,
        0x80 | rcode,
        0,
        1,
        0,
        answers,
        0,
        0,
        0,
        0,
    ];
    reply.extend(question);
    reply
}

/// Answers only the record type that was asked: an IPv4 name asked for IPv6
/// exists but has no such address.
fn address_reply(query: &[u8], question: Vec<u8>, ip: IpAddr, ttl: u32) -> Vec<u8> {
    let asked = question
        .len()
        .checked_sub(4)
        .map(|i| u16::from_be_bytes([question[i], question[i + 1]]));
    let (kind, data) = match ip {
        IpAddr::V4(v4) => (TYPE_A, v4.octets().to_vec()),
        IpAddr::V6(v6) => (TYPE_AAAA, v6.octets().to_vec()),
    };
    if asked != Some(kind) {
        return header(query, NOERROR, 0, question);
    }
    let mut reply = header(query, NOERROR, 1, question);
    reply.extend([0xC0, 0x0C]); // name: the one in the question
    reply.extend(kind.to_be_bytes());
    reply.extend([0, 1]); // class IN
    reply.extend(ttl.to_be_bytes());
    reply.extend((data.len() as u16).to_be_bytes());
    reply.extend(data);
    reply
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DnsStats {
    pub queries: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DnsQueryRecord {
    pub timestamp: i64,
    pub client_ip: String,
    pub domain: String,
    pub blocked: bool,
    pub block_type: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(id: u16, name: &str, kind: u16) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend(label.as_bytes());
        }
        q.extend([0]);
        q.extend(kind.to_be_bytes());
        q.extend([0, 1]);
        q
    }

    #[tokio::test]
    async fn blocks_listed_names_and_forwards_the_rest() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = upstream.recv_from(&mut buf).await {
                let q = buf[..len].to_vec();
                let question = q[12..].to_vec();
                let reply = address_reply(&q, question, "192.0.2.7".parse().unwrap(), 300);
                upstream.send_to(&reply, from).await.unwrap();
            }
        });

        let blocklist = Arc::new(Blocklist::new());
        blocklist.add_custom_block("blocked.example".to_string());
        let dns = Arc::new(DnsSinkhole::new(
            blocklist,
            Arc::new(DnsRewriteManager::new()),
            upstream_addr,
        ));
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server.local_addr().unwrap();
        tokio::spawn(dns.clone().serve(server));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server_addr).await.unwrap();
        let ask = async |id: u16, name: &str| {
            client.send(&query(id, name, TYPE_A)).await.unwrap();
            let mut buf = [0u8; 512];
            let len = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
                .await
                .expect("no answer")
                .unwrap();
            buf[..len].to_vec()
        };
        // Twice each: the second answer must carry the second question's id.
        for id in [10, 11] {
            let blocked = ask(id, "blocked.example").await;
            assert_eq!((blocked[1], blocked[3] & 0x0F), (id as u8, NXDOMAIN));
            let allowed = ask(id, "allowed.example").await;
            assert_eq!((allowed[1], allowed[3] & 0x0F), (id as u8, NOERROR));
            assert!(allowed.ends_with(&[192, 0, 2, 7]));
        }
        let stats = dns.stats();
        assert_eq!((stats.queries, stats.blocked), (4, 2));
    }

    #[test]
    fn local_name_is_answered_with_its_own_lifetime() {
        let names = Arc::new(DnsRewriteManager::new());
        let ip = "192.168.0.2".parse().unwrap();
        names.add_record("nas.casa".into(), ip, 10, true, None);
        let upstream = "127.0.0.1:1".parse().unwrap();
        let dns = DnsSinkhole::new(Arc::new(Blocklist::new()), names, upstream);
        let Decision::Answer(reply) = dns.decide(&query(1, "nas.casa", TYPE_A), ip) else {
            panic!("not answered");
        };
        // Lifetime (4 bytes), length (2) and the address (4) end the reply.
        assert!(reply.ends_with(&[0, 0, 0, 10, 0, 4, 192, 168, 0, 2]));
    }

    #[test]
    fn ipv4_name_asked_for_ipv6_has_no_answer() {
        let q = query(1, "nas.casa", TYPE_AAAA);
        let reply = address_reply(&q, q[12..].to_vec(), "192.168.0.2".parse().unwrap(), 300);
        assert_eq!((reply[3] & 0x0F, reply[7]), (NOERROR, 0));
    }
}
