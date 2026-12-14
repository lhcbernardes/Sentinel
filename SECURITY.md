# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability, please send an email to:
- security@sentinel-rs.io

Please include:
1. Description of the vulnerability
2. Steps to reproduce
3. Potential impact
4. Any possible fixes

We aim to respond within 48 hours.

## How the panel is protected

- Every page, API route, live event and metric requires signing in. Only the sign-in page, its files and `/api/v1/health` are public.
- No default password. Passwords are stored with Argon2; changing a password or role ends that user's sessions.
- Sign-in attempts are limited per user and per address.
- View-only users cannot change anything; the check is in the server, not only on screen.
- Session cookie is `HttpOnly` and `SameSite=Strict`, and requests from other origins are refused.
- The content policy allows only files from the program itself: no CDN, no inline script, no framing.
- Everything an intruder sends to a trap is stored and shown as plain text. Passwords typed into the fake login are never stored.
- Database, backups and the initial password file are readable only by the owner.

## Blocking safety

- Automatic blocking ships off and only ever applies to internet addresses.
- The server itself, the router and trusted addresses cannot be blocked.
- Firewall rules are removed when the service stops and applied again when it starts.

## Privileges

Needs administrator permission for capture (libpcap), firewall rules and ports below 1024. The Docker setup drops every other capability and runs with a read-only file system.

## Recommendations

1. Do not expose the panel to the internet. Use a VPN, or a reverse proxy with HTTPS plus `COOKIE_SECURE=true`.
2. Set `SENTINEL_JWT_SECRET` and `SENTINEL_METRICS_TOKEN` with random values.
3. Delete `senha-inicial-admin.txt` after the first sign-in, if it is still there.
4. Add the machine you administer the server from to the trusted addresses.

## Known limitations

- The panel serves plain HTTP; HTTPS comes from a reverse proxy.
- The database is not encrypted.
- Single server only.

## Dependency Security

We use `cargo-audit` to check for vulnerable dependencies:

```bash
cargo audit
```

## Security Updates

Security updates will be released as patch versions and announced via:
- GitHub Security Advisories
- Release notes

## Third-Party Libraries

All dependencies are audited regularly. Key dependencies:
- tokio - Async runtime (MPL 2.0)
- axum - Web framework (MIT)
- rusqlite - Database (MIT)
- pcap - Packet capture (BSD)