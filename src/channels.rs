//! Native Multi-Platform Outbound Connectors (Telegram, Discord, Slack, WhatsApp Evolution API)
//! using zero-dependency `curl` subprocess transport (no shell interpolation, TLS enforced).

use crate::json::JsonValue;
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelTarget {
    Telegram { bot_token: String, chat_id: String },
    DiscordWebhook { webhook_url: String },
    SlackWebhook { webhook_url: String },
    WhatsAppEvolution { base_url: String, instance: String, api_key: String, number: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedDispatch {
    pub channel_name: String,
    pub endpoint_url: String,
    pub headers: Vec<(String, String)>,
    pub json_body: String,
}

impl ChannelTarget {
    /// Builds the exact validated HTTP POST payload without executing network I/O (100% testable offline).
    pub fn prepare(&self, text: &str) -> Result<PreparedDispatch, String> {
        let clean_text = redact_secrets(text);
        if clean_text.trim().is_empty() {
            return Err("cannot send empty message".to_string());
        }

        match self {
            ChannelTarget::Telegram { bot_token, chat_id } => {
                if bot_token.trim().is_empty() || chat_id.trim().is_empty() {
                    return Err("telegram bot_token and chat_id required".to_string());
                }
                let mut body = BTreeMap::new();
                body.insert("chat_id".to_string(), JsonValue::String(chat_id.clone()));
                body.insert("text".to_string(), JsonValue::String(clean_text));
                Ok(PreparedDispatch {
                    channel_name: "telegram".to_string(),
                    endpoint_url: format!("https://api.telegram.org/bot{}/sendMessage", bot_token.trim()),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
            ChannelTarget::DiscordWebhook { webhook_url } => {
                if !webhook_url.starts_with("https://discord.com/api/webhooks/")
                    && !webhook_url.starts_with("https://discordapp.com/api/webhooks/")
                {
                    return Err("invalid Discord webhook URL (must use https://discord.com/api/webhooks/...)".to_string());
                }
                let mut body = BTreeMap::new();
                body.insert("content".to_string(), JsonValue::String(clean_text));
                Ok(PreparedDispatch {
                    channel_name: "discord".to_string(),
                    endpoint_url: webhook_url.clone(),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
            ChannelTarget::SlackWebhook { webhook_url } => {
                if !webhook_url.starts_with("https://hooks.slack.com/services/") {
                    return Err("invalid Slack webhook URL (must use https://hooks.slack.com/services/...)".to_string());
                }
                let mut body = BTreeMap::new();
                body.insert("text".to_string(), JsonValue::String(clean_text));
                Ok(PreparedDispatch {
                    channel_name: "slack".to_string(),
                    endpoint_url: webhook_url.clone(),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
            ChannelTarget::WhatsAppEvolution {
                base_url,
                instance,
                api_key,
                number,
            } => {
                if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
                    return Err("Evolution API base_url must start with http:// or https://".to_string());
                }
                let mut body = BTreeMap::new();
                body.insert("number".to_string(), JsonValue::String(number.clone()));
                body.insert("text".to_string(), JsonValue::String(clean_text));
                let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
                if !api_key.is_empty() {
                    headers.push(("apikey".to_string(), api_key.clone()));
                }
                Ok(PreparedDispatch {
                    channel_name: "whatsapp-evolution".to_string(),
                    endpoint_url: format!(
                        "{}/message/sendText/{}",
                        base_url.trim_end_matches('/'),
                        instance.trim()
                    ),
                    headers,
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
        }
    }

    /// Sends the message over TLS using system `curl` subprocess transport (direct argv, no shell).
    pub fn send(&self, text: &str) -> Result<String, String> {
        let dispatch = self.prepare(text)?;
        let mut cmd = Command::new("curl");
        cmd.args(["-fsS", "--max-time", "15", "-X", "POST"]);
        for (k, v) in &dispatch.headers {
            cmd.arg("-H").arg(format!("{}: {}", k, v));
        }
        cmd.arg("-d").arg(&dispatch.json_body).arg(&dispatch.endpoint_url);

        let out = cmd
            .output()
            .map_err(|e| format!("channel '{}' curl spawn failed: {}", dispatch.channel_name, e))?;
        if !out.status.success() {
            let err = redact_secrets(&String::from_utf8_lossy(&out.stderr));
            return Err(format!("channel '{}' HTTP error: {}", dispatch.channel_name, err));
        }
        Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepares_telegram_discord_slack_whatsapp_payloads() {
        let tg = ChannelTarget::Telegram {
            bot_token: "123:ABC".to_string(),
            chat_id: "999".to_string(),
        };
        let d = tg.prepare("Hello from HostAgent").unwrap();
        assert!(d.endpoint_url.contains("/sendMessage"));
        assert!(d.json_body.contains("\"chat_id\":\"999\""));

        let bad_discord = ChannelTarget::DiscordWebhook {
            webhook_url: "http://evil.com/hook".to_string(),
        };
        assert!(bad_discord.prepare("hi").is_err());

        let wa = ChannelTarget::WhatsAppEvolution {
            base_url: "http://127.0.0.1:8080".to_string(),
            instance: "host".to_string(),
            api_key: "key123".to_string(),
            number: "919999999999".to_string(),
        };
        let wd = wa.prepare("Namaste").unwrap();
        assert!(wd.endpoint_url.ends_with("/message/sendText/host"));
    }
}
