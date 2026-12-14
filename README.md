<div align="center">
  <h1>Sentinel-RS</h1>
  <p><strong>Local network monitor, firewall, DNS filter and honeypots in a single Rust binary.</strong></p>
  <p>
    <a href="https://github.com/lhcbernardes/Sentinel/actions"><img src="https://img.shields.io/github/actions/workflow/status/lhcbernardes/Sentinel/ci.yml?style=for-the-badge&logo=github-actions" alt="CI status" /></a>
    <a href="https://github.com/lhcbernardes/Sentinel/blob/main/LICENSE"><img src="https://img.shields.io/github/license/lhcbernardes/Sentinel?style=for-the-badge" alt="License" /></a>
  </p>
</div>

![Overview screen with sample data: one insistent address waiting for a decision](docs/dashboard.png)

## What it does

Sentinel-RS runs on a Linux machine that stays on (server, mini PC, Raspberry Pi) and answers one question: is my network fine, and if not, what do I do now? It merges the former Sentinel (monitor) and BlackHole Sentinel (honeypots) projects.

| Area | What you get |
|------|--------------|
| **Traps** | Fake SSH, Telnet, SMB, RDP and web login. Whoever touches them is recorded with country and what they tried. |
| **Blocking** | Addresses blocked in `iptables`/`ip6tables` (Linux) or `pf` (macOS), by hand or automatically. Survives restarts. |
| **Monitor** | Devices, live packets, protocols, port scans and password attempts. |
| **DNS filter** | Blocks ads, trackers and malware for devices that use this server as DNS. Local names such as `printer.home`. |
| **Threat lists** | Feodo Tracker, URLhaus and Prigent Malware, refreshed every 6 hours. |
| **Warnings** | Telegram, Slack, Discord or any webhook. |
| **Administration** | Admin and view-only users, backups, log, SIEM export, Prometheus metrics. English, Portuguese and Spanish. |

Automatic blocking ships **off**: the panel shows who went over the limit and you decide. Devices on your own network, the router and trusted addresses are never blocked automatically.

### Not working yet

These screens save your choices but do not act on the network, and say so: parental control, device groups, alert rules and usage patterns. Country watch raises alerts, it does not block. E-mail warnings are not available. The DNS filter answers over UDP only.

## Install

### Docker (recommended)

```bash
cp .env.example .env
```

Fill in `SENTINEL_JWT_SECRET`, `SENTINEL_METRICS_TOKEN` and `GF_ADMIN_PASSWORD`, then:

```bash
docker compose up -d
```

To run only Sentinel, without Prometheus and Grafana: `docker compose up -d sentinel-rs`. The container uses the host network, otherwise it could not see your network nor block anything on it, and drops every privilege it does not need.

### From source

Needs Rust 1.85+, `libpcap` (`sudo apt install libpcap-dev`) and administrator permission for capture, firewall and traps.

```bash
./run.sh
```

To keep it running as a service on Linux, starting with the machine:

```bash
cargo build --release && sudo ./scripts/install-service.sh
```

Settings go to `/etc/sentinel/sentinel.env` and data to `/var/lib/sentinel`. Run it again to update.

### First sign-in

Open `http://SERVER:8080` and sign in as `admin`. If you did not set `SENTINEL_ADMIN_PASSWORD`, a random password was written to `data/senha-inicial-admin.txt`:

```bash
docker exec sentinel-rs cat /app/data/senha-inicial-admin.txt
```

There is no default password. `Sentinel@2024`, published in earlier versions, is refused.

## Configuration

Set in `.env`; every option is explained in [.env.example](.env.example).

| Variable | Default | Purpose |
|----------|---------|---------|
| `SENTINEL_JWT_SECRET` | random at each start | Signs sessions (32+ characters) |
| `SENTINEL_ADMIN_PASSWORD` | random, saved to file | First password of `admin` |
| `SENTINEL_ADMIN_PASSWORD_RESET` | `false` | Applies the password above again |
| `COOKIE_SECURE` | `false` | Turn on behind HTTPS |
| `ALLOWED_ORIGINS` | empty | Panel addresses behind a reverse proxy |
| `INTERFACE` | first available | Interface to capture |
| `LISTEN_ADDR` | `0.0.0.0:8080` | Panel address |
| `SNIFFER_ENABLED` | `true` | Packet capture |
| `FIREWALL_ENABLED` | `true` | Firewall rules |
| `FIREWALL_BACKEND` | `auto` | `simulated` shows blocks without applying them |
| `HONEYPOT_ENABLED` | `true` | Traps |
| `HONEYPOT_PORTS` | `22,23,445,3389` | Trap ports; busy ones are skipped |
| `HONEYPOT_HTTP_PORT` | `80` | Fake login page, `0` turns it off |
| `HONEYPOT_BIND` | `0.0.0.0` | Address the traps listen on |
| `DNS_ENABLED` | `false` | DNS filter |
| `DNS_PORT` / `DNS_UPSTREAM` | `53` / `1.1.1.1` | DNS port and the resolver for allowed names |
| `GEOIP_DB_PATH` | `data/GeoLite2-Country.mmdb` | Country database (`scripts/setup_geoip.sh`) |
| `THREAT_FEEDS_ENABLED` | `true` | Download threat lists |
| `SENTINEL_WEBHOOK_URL` | empty | Discord or other webhook |
| `SENTINEL_METRICS_TOKEN` | empty | Lets Prometheus read `/metrics` (16+ characters) |

### Coming from BlackHole Sentinel

Traps, scoring, trusted addresses, automatic blocking and Discord warnings are all here. Blocking works on the same rule, hits per hour. The old database is not imported: add your trusted addresses again in **Traps**.

## Development

```bash
cargo test --all-features
```

The interface is plain HTML, CSS and JavaScript in `static/`, compiled into the binary. To try it without touching your firewall, use `FIREWALL_BACKEND=simulated` and high ports in `HONEYPOT_PORTS`.

See [ARCHITECTURE.md](ARCHITECTURE.md), [DESIGN.md](DESIGN.md) and [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
