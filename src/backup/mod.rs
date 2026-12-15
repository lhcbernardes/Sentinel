use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    pub auto_backup: bool,
    pub backup_interval_hours: u32,
    pub max_backups: u32,
    pub backup_path: String,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            auto_backup: true,
            backup_interval_hours: 24,
            max_backups: 7,
            backup_path: "data/backups".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupMetadata {
    pub filename: String,
    pub timestamp: i64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupData {
    pub version: String,
    pub timestamp: i64,
    pub database: Option<Vec<u8>>,
    pub config: BackupConfig,
    pub blocklist: Option<Vec<String>>,
    pub blocked_ips: Vec<String>,
    pub custom_rules: Vec<String>,
    #[serde(default)]
    pub trusted_ips: Vec<(String, String)>,
}

/// What goes into a backup besides its own configuration. Users, passwords
/// and notification tokens stay out: a backup file is easy to misplace.
#[derive(Debug, Clone, Default)]
pub struct BackupContent {
    pub custom_domains: Vec<String>,
    pub blocked_ips: Vec<String>,
    pub trusted_ips: Vec<(String, String)>,
}

pub struct BackupManager {
    config: RwLock<BackupConfig>,
    last_backup: RwLock<Option<i64>>,
}

impl BackupManager {
    pub fn new() -> Self {
        Self {
            config: RwLock::new(BackupConfig::default()),
            last_backup: RwLock::new(None),
        }
    }

    /// The folder cannot be changed from the interface, otherwise anyone with
    /// an administrator session could write and delete files elsewhere.
    pub fn configure(&self, config: BackupConfig) -> Result<(), String> {
        if !(1..=365).contains(&config.max_backups)
            || !(1..=8760).contains(&config.backup_interval_hours)
        {
            return Err("Use de 1 a 365 cópias e um intervalo de 1 a 8760 horas".to_string());
        }
        let mut current = self.config.write();
        *current = BackupConfig {
            backup_path: current.backup_path.clone(),
            ..config
        };
        Ok(())
    }

    /// Only names this module generates, so a request can never leave the folder.
    pub fn file_path(&self, filename: &str) -> Result<PathBuf, String> {
        let digits = filename
            .strip_prefix("sentinel-backup-")
            .and_then(|s| s.strip_suffix(".json"))
            .unwrap_or("");
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Nome de backup inválido".to_string());
        }
        Ok(PathBuf::from(&self.config.read().backup_path).join(filename))
    }

    pub fn get_config(&self) -> BackupConfig {
        self.config.read().clone()
    }

    pub fn create_backup(&self, content: BackupContent) -> Result<BackupMetadata, String> {
        let config = self.config.read().clone();

        let backup_dir = PathBuf::from(&config.backup_path);
        std::fs::create_dir_all(&backup_dir)
            .map_err(|e| format!("Failed to create backup directory: {}", e))?;
        // Blocked and trusted addresses: only the owner reads them.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&backup_dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("Failed to protect backup directory: {}", e))?;
        }

        let timestamp = chrono::Utc::now().timestamp();
        let filename = format!("sentinel-backup-{}.json", timestamp);
        let filepath = backup_dir.join(&filename);

        let backup_data = BackupData {
            version: "1.0.0".to_string(),
            timestamp,
            database: None,
            config: config.clone(),
            blocklist: Some(content.custom_domains),
            blocked_ips: content.blocked_ips,
            custom_rules: vec![],
            trusted_ips: content.trusted_ips,
        };

        let json = serde_json::to_string_pretty(&backup_data)
            .map_err(|e| format!("Failed to serialize backup: {}", e))?;

        write_private(&filepath, json.as_bytes())
            .map_err(|e| format!("Failed to write backup file: {}", e))?;

        let size_bytes = json.len() as u64;
        // Clean old backups
        self.clean_old_backups()?;

        *self.last_backup.write() = Some(timestamp);

        Ok(BackupMetadata {
            filename,
            timestamp,
            size_bytes,
        })
    }

    pub fn restore_backup(&self, filename: &str) -> Result<BackupData, String> {
        let filepath = self.file_path(filename)?;

        let content = std::fs::read_to_string(&filepath)
            .map_err(|e| format!("Failed to read backup file: {}", e))?;

        let backup_data: BackupData =
            serde_json::from_str(&content).map_err(|e| format!("Failed to parse backup: {}", e))?;

        Ok(backup_data)
    }

    pub fn list_backups(&self) -> Vec<BackupMetadata> {
        let config = self.config.read().clone();
        let backup_dir = PathBuf::from(&config.backup_path);

        if !backup_dir.exists() {
            return vec![];
        }

        let mut backups = vec![];

        if let Ok(entries) = std::fs::read_dir(&backup_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Some(ext) = path.extension() {
                    if ext == "json" {
                        if let Ok(metadata) = std::fs::metadata(&path) {
                            let filename = path
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_default();

                            // Try to parse timestamp from filename
                            let timestamp = filename
                                .strip_prefix("sentinel-backup-")
                                .and_then(|s| s.strip_suffix(".json"))
                                .and_then(|s| s.parse::<i64>().ok())
                                .unwrap_or(0);

                            backups.push(BackupMetadata {
                                filename,
                                timestamp,
                                size_bytes: metadata.len(),
                            });
                        }
                    }
                }
            }
        }

        backups.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        backups
    }

    pub fn delete_backup(&self, filename: &str) -> Result<(), String> {
        let filepath = self.file_path(filename)?;

        std::fs::remove_file(&filepath).map_err(|e| format!("Failed to delete backup: {}", e))
    }

    fn clean_old_backups(&self) -> Result<(), String> {
        let config = self.config.read().clone();
        let backups = self.list_backups();

        if backups.len() > config.max_backups as usize {
            for backup in backups.iter().skip(config.max_backups as usize) {
                self.delete_backup(&backup.filename)?;
            }
        }

        Ok(())
    }

    pub fn get_last_backup_time(&self) -> Option<i64> {
        *self.last_backup.read()
    }

    pub fn should_auto_backup(&self) -> bool {
        let config = self.config.read().clone();

        if !config.auto_backup {
            return false;
        }

        if let Some(last) = *self.last_backup.read() {
            let hours_since = (chrono::Utc::now().timestamp() - last) / 3600;
            return hours_since >= config.backup_interval_hours as i64;
        }
        // After a restart the newest file tells when the last one was made.
        match self.list_backups().first() {
            Some(newest) => {
                *self.last_backup.write() = Some(newest.timestamp);
                self.should_auto_backup()
            }
            None => true,
        }
    }
}

impl Default for BackupManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Writes a new file that only the owner can read.
fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_leave_the_backup_folder() {
        let m = BackupManager::new();
        for name in [
            "../sentinel.db",
            "sentinel-backup-../../etc/passwd.json",
            "sentinel-backup-.json",
            "/etc/passwd",
            "",
        ] {
            assert!(m.file_path(name).is_err(), "{name}");
        }
        assert!(m.file_path("sentinel-backup-1700000000.json").is_ok());
    }

    #[test]
    fn folder_is_not_configurable() {
        let m = BackupManager::new();
        m.configure(BackupConfig {
            backup_path: "/etc".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(m.get_config().backup_path, "data/backups");
    }
}
