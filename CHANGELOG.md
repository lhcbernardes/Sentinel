# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Pages, live events and `/metrics` were readable without signing in. Everything now requires a session
- Removed the published default password; the first one is random unless you set it
- Users, trusted and blocked addresses are stored in the database and survive restarts
- Sign-in limits per user and address, sessions ended on password or role change, requests from other origins refused
- Strict content policy with no CDN; container with minimal privileges and a read-only file system

### Added
- `scripts/install-service.sh`: installs Sentinel as a systemd service with minimal privileges
- BlackHole Sentinel merged: traps (SSH, Telnet, SMB, RDP, web login), trusted addresses, automatic blocking (off by default) and webhook warnings
- IPv6 firewall rules, `FIREWALL_BACKEND=simulated`, `DNS_UPSTREAM`
- Deep Packet Inspection (DPI) module
- NetFlow/IPFIX collector
- SIEM export (syslog, CEF, JSON)
- Prometheus metrics endpoint (`/metrics`)
- Alertmanager integration
- Docker Compose with Prometheus, Grafana, Alertmanager
- Ransomware detection (entropy analysis, behavioral monitoring)
- Grafana dashboards and datasources provisioning

### Changed
- New interface for every screen, compiled into the binary; Askama, Tailwind, HTMX and Chart.js removed
- Screens whose options do not act on the network yet now say so
- Migrated to Askama 0.12 (breaking API changes)
- Updated to Axum 0.8
- Improved i18n support (EN/PT/ES)
- Refactored blocking system with cross-platform support

### Fixed
- Security: a sign-in or renewal under way could survive a password change, a demotion or the removal of the user
- Security: the installer opened firewall ports without checking that they belonged to Sentinel, and left them open after removal
- Security: the panel limits connections in total and per address, and closes silent ones
- Security: refused sign-ins can no longer push other records out of the log, which now also goes to the service log
- Security: confirming the current password has an attempt limit
- Security: `TRUSTED_PROXY` gives each visitor behind a reverse proxy their own sign-in limit
- Known devices were announced as new after a restart or five quiet minutes
- Ordinary browsing was reported as port scan and password attempts; only new connections count now
- DNS filter left allowed names unanswered; it now forwards them, and blocks subdomains too
- Firewall reported success when `iptables` failed
- Shutdown hung while a panel was open, holding the ports
- URLhaus list moved to a live address
- Protocol Distribution chart dimension issue
- Various Rust 1.70+ compatibility issues
- Clippy warnings resolved

## [0.1.0] - 2024-XX-XX

### Added
- Real-time packet sniffer (pcap)
- Device discovery and management
- OUI vendor identification
- Port scan detection
- DNS Sinkhole (with blocklists)
- Firewall integration (iptables/pf)
- Web dashboard (HTMX + TailwindCSS)
- REST API v1
- Server-Sent Events for real-time updates
- SQLite persistence
- JWT authentication
- Blocklist management (60+ sources)
- Parental controls
- DHCP monitoring
- VPN detection
- Backup/restore system
- Notification system

[Unreleased]: https://github.com/sentinel-rs/sentinel-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/sentinel-rs/sentinel-rs/releases/tag/v0.1.0