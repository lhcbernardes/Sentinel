# Architecture

## Overview

Sentinel-RS is a high-performance network security monitor written in Rust. It provides real-time packet capture, device discovery, anomaly detection, and integrated blocking capabilities.

## System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         Sentinel-RS                              │
├─────────────────────────────────────────────────────────────────┤
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────────────┐│
│  │ Sniffer │  │ Devices  │  │ Anomaly  │  │    Blocking       ││
│  │  Module │  │ Manager  │  │ Detector │  │ (DNS + Firewall)  ││
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────────┬─────────┘│
│       │             │             │                  │          │
│       └─────────────┴─────────────┴──────────────────┘          │
│                            │                                     │
│                    ┌───────┴───────┐                            │
│                    │   State Mgr   │                            │
│                    │  (ParkingLot) │                            │
│                    └───────┬───────┘                            │
│                            │                                     │
│       ┌────────────────────┼────────────────────┐               │
│       │                    │                    │               │
│  ┌────┴────┐         ┌─────┴─────┐        ┌─────┴─────┐        │
│  │   DB    │         │  Web API  │        │  Metrics  │        │
│  │SQLite   │         │   Axum    │        │Prometheus│        │
│  └─────────┘         └───────────┘        └───────────┘        │
└─────────────────────────────────────────────────────────────────┘
```

## Core Modules

### 1. Sniffer Module (`src/sniffer/`)

Responsible for packet capture and analysis.

**Components:**
- `capture.rs` - PCAP capture setup and management
- `packet.rs` - Packet parsing (Ethernet, IP, TCP, UDP, ICMP)
- `netflow.rs` - NetFlow/IPFIX collection
- `dpi.rs` - Deep Packet Inspection

**Key Types:**
```rust
pub struct PacketInfo {
    pub timestamp: i64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Protocol,
    pub size: u32,
}
```

### 2. Devices Module (`src/devices/`)

Network device discovery and management.

**Components:**
- `device.rs` - Device representation with MAC, IP, vendor info
- `manager.rs` - Device tracking and state management
- `oui.rs` - OUI vendor database lookup

**Features:**
- Automatic device discovery via ARP/DHCP
- OUI-based vendor identification
- Device activity tracking

### 3. Anomaly Detection (`src/anomaly/`)

Real-time security threat detection.

**Components:**
- `detector.rs` - Main anomaly detection coordinator
- `portscan.rs` - Port scan detection algorithm
- `ml_detector.rs` - ML-based traffic anomaly detection
- `ransomware.rs` - Ransomware behavior detection

**Detection Types:**
- Port scanning (threshold-based)
- Traffic anomalies (statistical baseline)
- Ransomware indicators (entropy, behavioral)

### 4. Blocking System (`src/blocking/`)

Network blocking via DNS sinkhole and firewall.

**Components:**
- `dns_sinkhole.rs` - DNS server for blocking domains
- `firewall.rs` - Firewall integration (iptables/pf)
- `blocklist.rs` - Blocklist management
- `dns_over_https.rs` - DoH client for secure DNS
- `dns_over_tls.rs` - DoT client

**Blocklist Sources:**
- fabriziosalmi/blacklists (60+ lists)
- StevenBlack Hosts
- Firebog lists

- Blocked addresses are applied to INPUT and FORWARD, for IPv4 and IPv6. The result reported is the result of the command.

### 5. Traps (`src/honeypot/`)

Fake services. Each contact becomes a record (`trap_events`), an alert and a live event. Over the hourly limit the address becomes a candidate, and is blocked only if the policy is automatic and the address is public and not trusted.

### 6. Web Server (`src/web/`)

REST API and dashboard server.

- `routes.rs` - pages, files, live events (`/events`) and security headers
- `auth.rs` - access control; every route is closed unless listed as public
- `security_routes.rs` - traps, trusted and blocked addresses
- `api_routes.rs` - the rest of `/api/v1`

The interface lives in `static/` and is compiled into the binary. One shell (`app.html`) serves every page; `js/app.js` picks the screen from the address and `js/core.js` holds the shared pieces, including the three languages. Text always enters the page as text nodes, never as HTML.

### 7. Metrics (`src/metrics/`)

Prometheus metrics export.

**Metrics:**
- `sentinel_packets_total` - Total packets captured
- `sentinel_devices_active` - Active device count
- `sentinel_blocked_total` - Total blocked items
- `sentinel_alerts_total` - Alert count by type

## Data Flow

```
Packet Capture → Parse → Analyze → Store/Alert/Block
     ↓              ↓        ↓        ↓
   PCAP        PacketInfo  Anomaly  SQLite
                           Detection  Alert
                                     Firewall
```

## Concurrency Model

- **Tokio** async runtime for I/O operations
- **ParkingLot** mutexes for internal state
- **Broadcast channels** for event distribution

```rust
// Event distribution example
let (alert_tx, _) = broadcast::channel(100);
sniffer.set_alert_sender(alert_tx);
```

## Database Schema

**Tables:**
- `devices` - Network devices
- `packets` - Captured packet metadata
- `alerts` - Security alerts
- `trap_events` - Contacts with the traps (30 days)
- `trusted_ips`, `blocked_ips` - Address lists
- `users` - Accounts (Argon2 hashes)
- `settings` - Choices made in the panel

## Configuration

See the table in [README.md](README.md#configuration).

## Security Considerations

See [SECURITY.md](SECURITY.md).

## Performance

- **Packet Processing**: ~100k packets/second
- **Memory Usage**: ~50MB baseline
- **Database**: SQLite with WAL mode
- **Concurrency**: Parallel processing per CPU core

## Extension Points

1. **Custom Analyzers** - Implement `Analyzer` trait
2. **Blocklist Sources** - Implement `BlocklistSource` trait
3. **Notification Handlers** - Implement `Notifier` trait

## Dependencies

| Crate | Purpose |
|-------|---------|
| tokio | Async runtime |
| axum | Web framework |
| pcap | Packet capture |
| etherparse | Packet parsing |
| rusqlite | Database |
| argon2, jsonwebtoken | Passwords and sessions |