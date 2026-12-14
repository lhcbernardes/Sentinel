//! Persistence for trap events, blocks, trusted addresses, users and settings.
use rusqlite::{params, OptionalExtension};
use serde::Serialize;

use super::Database;

/// Hard ceiling for stored trap events, so a flood cannot fill the disk.
const MAX_EVENTS: i64 = 100_000;

#[derive(Debug, Clone, Serialize)]
pub struct TrapEvent {
    pub id: i64,
    pub timestamp: i64,
    pub source_ip: String,
    pub port: u16,
    pub service: String,
    pub detail: String,
    pub country: Option<String>,
    pub is_threat: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Offender {
    pub ip: String,
    pub hits: i64,
    pub last_seen: i64,
    pub country: Option<String>,
    pub is_threat: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrustedIp {
    pub ip: String,
    pub reason: String,
    pub added_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockedIp {
    pub ip: String,
    pub reason: String,
    pub blocked_at: i64,
}

#[derive(Debug, Clone)]
pub struct StoredUser {
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub created_at: i64,
}

fn err(e: rusqlite::Error) -> String {
    format!("Database error: {e}")
}

impl Database {
    pub(super) fn init_security_schema(&self) -> Result<(), String> {
        self.conn
            .lock()
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS trap_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp INTEGER NOT NULL,
                    source_ip TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    service TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    country TEXT,
                    is_threat INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_trap_time ON trap_events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_trap_ip ON trap_events(source_ip, timestamp);
                CREATE TABLE IF NOT EXISTS trusted_ips (
                    ip TEXT PRIMARY KEY, reason TEXT NOT NULL, added_at INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY, reason TEXT NOT NULL, blocked_at INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
                    role TEXT NOT NULL, created_at INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
            )
            .map_err(err)
    }

    pub fn insert_trap_event(&self, e: &TrapEvent) -> Result<i64, String> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO trap_events (timestamp, source_ip, port, service, detail, country, is_threat)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![e.timestamp, e.source_ip, e.port, e.service, e.detail, e.country, e.is_threat],
        )
        .map_err(err)?;
        let id = conn.last_insert_rowid();
        if id % 1000 == 0 {
            conn.execute("DELETE FROM trap_events WHERE id <= ?1", [id - MAX_EVENTS])
                .map_err(err)?;
        }
        Ok(id)
    }

    pub fn trap_events(
        &self,
        limit: usize,
        offset: usize,
        ip: Option<&str>,
    ) -> Result<Vec<TrapEvent>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT id, timestamp, source_ip, port, service, detail, country, is_threat
                 FROM trap_events WHERE ?1 IS NULL OR source_ip = ?1
                 ORDER BY id DESC LIMIT ?2 OFFSET ?3",
            )
            .map_err(err)?;
        let rows = stmt
            .query_map(params![ip, limit as i64, offset as i64], |r| {
                Ok(TrapEvent {
                    id: r.get(0)?,
                    timestamp: r.get(1)?,
                    source_ip: r.get(2)?,
                    port: r.get(3)?,
                    service: r.get(4)?,
                    detail: r.get(5)?,
                    country: r.get(6)?,
                    is_threat: r.get(7)?,
                })
            })
            .map_err(err)?;
        rows.collect::<Result<_, _>>().map_err(err)
    }

    pub fn trap_hits(&self, ip: &str, since: i64) -> Result<i64, String> {
        self.conn
            .lock()
            .query_row(
                "SELECT COUNT(*) FROM trap_events WHERE source_ip = ?1 AND timestamp > ?2",
                params![ip, since],
                |r| r.get(0),
            )
            .map_err(err)
    }

    /// Sources with at least `min_hits` since `since`, most active first.
    pub fn trap_offenders(
        &self,
        since: i64,
        min_hits: i64,
        limit: usize,
    ) -> Result<Vec<Offender>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT source_ip, COUNT(*) AS hits, MAX(timestamp), MAX(country), MAX(is_threat)
                 FROM trap_events WHERE timestamp > ?1
                 GROUP BY source_ip HAVING hits >= ?2 ORDER BY hits DESC LIMIT ?3",
            )
            .map_err(err)?;
        let rows = stmt
            .query_map(params![since, min_hits, limit as i64], |r| {
                Ok(Offender {
                    ip: r.get(0)?,
                    hits: r.get(1)?,
                    last_seen: r.get(2)?,
                    country: r.get(3)?,
                    is_threat: r.get(4)?,
                })
            })
            .map_err(err)?;
        rows.collect::<Result<_, _>>().map_err(err)
    }

    /// Rows of (port, bucket index, hits), one bucket per hour counted from `since`.
    pub fn trap_activity(&self, since: i64) -> Result<Vec<(u16, i64, i64)>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT port, (timestamp - ?1) / 3600000 AS bucket, COUNT(*)
                 FROM trap_events WHERE timestamp > ?1 GROUP BY port, bucket",
            )
            .map_err(err)?;
        let rows = stmt
            .query_map([since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(err)?;
        rows.collect::<Result<_, _>>().map_err(err)
    }

    pub fn trap_countries(&self, since: i64) -> Result<Vec<(String, i64)>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT country, COUNT(*) AS n FROM trap_events
                 WHERE timestamp > ?1 AND country IS NOT NULL
                 GROUP BY country ORDER BY n DESC LIMIT 10",
            )
            .map_err(err)?;
        let rows = stmt
            .query_map([since], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(err)?;
        rows.collect::<Result<_, _>>().map_err(err)
    }

    pub fn trap_unique_ips(&self, since: i64) -> Result<i64, String> {
        self.conn
            .lock()
            .query_row(
                "SELECT COUNT(DISTINCT source_ip) FROM trap_events WHERE timestamp > ?1",
                [since],
                |r| r.get(0),
            )
            .map_err(err)
    }

    pub fn cleanup_trap_events(&self, max_age_days: i64) -> Result<usize, String> {
        let cutoff = chrono::Utc::now().timestamp_millis() - max_age_days * 86_400_000;
        self.conn
            .lock()
            .execute("DELETE FROM trap_events WHERE timestamp < ?1", [cutoff])
            .map_err(err)
    }

    // ── trusted and blocked addresses ──────────────────────────────────────

    pub fn trusted_ips(&self) -> Result<Vec<TrustedIp>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT ip, reason, added_at FROM trusted_ips ORDER BY added_at DESC")
            .map_err(err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(TrustedIp {
                    ip: r.get(0)?,
                    reason: r.get(1)?,
                    added_at: r.get(2)?,
                })
            })
            .map_err(err)?;
        rows.collect::<Result<_, _>>().map_err(err)
    }

    pub fn add_trusted_ip(&self, ip: &str, reason: &str) -> Result<(), String> {
        self.conn
            .lock()
            .execute(
                "INSERT INTO trusted_ips (ip, reason, added_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason",
                params![ip, reason, chrono::Utc::now().timestamp_millis()],
            )
            .map(|_| ())
            .map_err(err)
    }

    pub fn remove_trusted_ip(&self, ip: &str) -> Result<bool, String> {
        self.conn
            .lock()
            .execute("DELETE FROM trusted_ips WHERE ip = ?1", [ip])
            .map(|n| n > 0)
            .map_err(err)
    }

    pub fn blocked_ips(&self) -> Result<Vec<BlockedIp>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT ip, reason, blocked_at FROM blocked_ips ORDER BY blocked_at DESC")
            .map_err(err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(BlockedIp {
                    ip: r.get(0)?,
                    reason: r.get(1)?,
                    blocked_at: r.get(2)?,
                })
            })
            .map_err(err)?;
        rows.collect::<Result<_, _>>().map_err(err)
    }

    pub fn save_blocked_ip(&self, ip: &str, reason: &str) -> Result<(), String> {
        self.conn
            .lock()
            .execute(
                "INSERT INTO blocked_ips (ip, reason, blocked_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(ip) DO NOTHING",
                params![ip, reason, chrono::Utc::now().timestamp_millis()],
            )
            .map(|_| ())
            .map_err(err)
    }

    pub fn remove_blocked_ip(&self, ip: &str) -> Result<(), String> {
        self.conn
            .lock()
            .execute("DELETE FROM blocked_ips WHERE ip = ?1", [ip])
            .map(|_| ())
            .map_err(err)
    }

    // ── settings ───────────────────────────────────────────────────────────

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        self.conn
            .lock()
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(err)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn
            .lock()
            .execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map(|_| ())
            .map_err(err)
    }

    // ── users ──────────────────────────────────────────────────────────────

    pub fn load_users(&self) -> Result<Vec<StoredUser>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT username, password_hash, role, created_at FROM users")
            .map_err(err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(StoredUser {
                    username: r.get(0)?,
                    password_hash: r.get(1)?,
                    role: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })
            .map_err(err)?;
        rows.collect::<Result<_, _>>().map_err(err)
    }

    pub fn save_user(&self, u: &StoredUser) -> Result<(), String> {
        self.conn
            .lock()
            .execute(
                "INSERT INTO users (username, password_hash, role, created_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(username) DO UPDATE SET
                    password_hash = excluded.password_hash, role = excluded.role",
                params![u.username, u.password_hash, u.role, u.created_at],
            )
            .map(|_| ())
            .map_err(err)
    }

    pub fn delete_stored_user(&self, username: &str) -> Result<(), String> {
        self.conn
            .lock()
            .execute("DELETE FROM users WHERE username = ?1", [username])
            .map(|_| ())
            .map_err(err)
    }
}
