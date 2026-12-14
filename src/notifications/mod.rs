use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotificationConfig {
    pub telegram: Option<TelegramConfig>,
    pub slack: Option<SlackConfig>,
    pub email: Option<EmailConfig>,
    /// Discord-compatible webhook (the one BlackHole Sentinel used).
    #[serde(default)]
    pub webhook: Option<WebhookConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub enabled: bool,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramConfig {
    pub enabled: bool,
    pub bot_token: String,
    pub chat_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlackConfig {
    pub enabled: bool,
    pub webhook_url: String,
    pub channel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailConfig {
    pub enabled: bool,
    pub smtp_server: String,
    pub smtp_port: u16,
    pub username: String,
    pub password: String,
    pub from_email: String,
    pub to_emails: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationMessage {
    pub title: String,
    pub message: String,
    pub severity: NotificationSeverity,
    pub timestamp: i64,
    pub source: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum NotificationSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

impl std::fmt::Display for NotificationSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Per-channel send timeout.
const CHANNEL_TIMEOUT: Duration = Duration::from_secs(10);

pub struct NotificationManager {
    config: parking_lot::RwLock<NotificationConfig>,
    client: reqwest::Client,
}

fn check_url(url: &str) -> Result<(), String> {
    match url::Url::parse(url) {
        Ok(u) if matches!(u.scheme(), "https" | "http") && u.host().is_some() => Ok(()),
        _ => Err("O endereço do webhook precisa começar com https://".to_string()),
    }
}

/// Errors from reqwest print the full URL, and here the URL is the secret.
async fn deliver(request: reqwest::RequestBuilder) -> Result<(), String> {
    let response = request
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("o serviço respondeu {}", response.status()))
    }
}

impl NotificationManager {
    pub fn new() -> Self {
        Self {
            config: parking_lot::RwLock::new(NotificationConfig::default()),
            client: reqwest::Client::builder()
                .timeout(CHANNEL_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        }
    }

    /// Checks only the channels that are switched on, then replaces the whole
    /// configuration.
    pub fn configure(&self, config: NotificationConfig) -> Result<(), String> {
        if let Some(t) = config.telegram.as_ref().filter(|c| c.enabled) {
            let valid_token = t
                .bot_token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-'));
            if t.bot_token.is_empty() || !valid_token {
                return Err("Token do Telegram inválido".to_string());
            }
            if t.chat_ids.iter().all(|c| c.is_empty()) {
                return Err("Informe o chat do Telegram".to_string());
            }
        }
        if let Some(c) = config.slack.as_ref().filter(|c| c.enabled) {
            check_url(&c.webhook_url)?;
        }
        if let Some(c) = config.webhook.as_ref().filter(|c| c.enabled) {
            check_url(&c.url)?;
        }
        *self.config.write() = config;
        Ok(())
    }

    /// Send notification to all configured and enabled channels in parallel.
    /// Returns a list of errors for channels that failed.
    pub async fn send(&self, notification: NotificationMessage) -> Vec<String> {
        let config = self.config.read().clone();
        let (telegram, slack, webhook) = tokio::join!(
            self.send_telegram(&config.telegram, &notification),
            self.send_slack(&config.slack, &notification),
            self.send_webhook(&config.webhook, &notification),
        );
        let errors: Vec<String> = [
            ("Telegram", telegram),
            ("Slack", slack),
            ("Webhook", webhook),
        ]
        .into_iter()
        .filter_map(|(name, r)| r.err().map(|e| format!("{name}: {e}")))
        .collect();

        if !errors.is_empty() {
            tracing::warn!("Notification errors: {:?}", errors);
        }

        errors
    }

    async fn send_telegram(
        &self,
        config: &Option<TelegramConfig>,
        n: &NotificationMessage,
    ) -> Result<(), String> {
        let Some(config) = config.as_ref().filter(|c| c.enabled) else {
            return Ok(());
        };
        let url = format!(
            "https://api.telegram.org/bot{}/sendMessage",
            config.bot_token
        );
        // Plain text on purpose: names seen on the network could carry markup.
        let text = format!("[{}] {}\n{}", n.severity, n.title, n.message);
        for chat_id in config.chat_ids.iter().filter(|c| !c.is_empty()) {
            let body = serde_json::json!({ "chat_id": chat_id, "text": text });
            deliver(self.client.post(&url).json(&body)).await?;
        }
        Ok(())
    }

    async fn send_slack(
        &self,
        config: &Option<SlackConfig>,
        n: &NotificationMessage,
    ) -> Result<(), String> {
        let Some(config) = config.as_ref().filter(|c| c.enabled) else {
            return Ok(());
        };
        let color = match n.severity {
            NotificationSeverity::Info => "#36a64f",
            NotificationSeverity::Warning => "#ff9800",
            NotificationSeverity::Error => "#f44336",
            NotificationSeverity::Critical => "#b71c1c",
        };
        let body = serde_json::json!({
            "attachments": [{
                "color": color,
                "title": n.title,
                "text": n.message,
                "mrkdwn_in": [],
                "footer": n.source,
                "ts": n.timestamp
            }]
        });
        deliver(self.client.post(&config.webhook_url).json(&body)).await
    }

    async fn send_webhook(
        &self,
        config: &Option<WebhookConfig>,
        n: &NotificationMessage,
    ) -> Result<(), String> {
        let Some(config) = config.as_ref().filter(|c| c.enabled) else {
            return Ok(());
        };
        let body = serde_json::json!({
            "content": format!("[{}] {}\n{}", n.severity, n.title, n.message),
            "allowed_mentions": { "parse": [] }
        });
        deliver(self.client.post(&config.url).json(&body)).await
    }

    pub fn get_config(&self) -> NotificationConfig {
        self.config.read().clone()
    }
}

impl Default for NotificationManager {
    fn default() -> Self {
        Self::new()
    }
}
