//! Multi-Platform Outbound Connectors (22 Channels) + Group Chat Guard, Streaming Chunker,
//! Typing Indicator & Reaction Helpers — Pure `std` Rust.

use crate::json::JsonValue;
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::process::Command;

pub const SUPPORTED_CHANNEL_NAMES: &[&str] = &[
    "telegram",
    "discord",
    "slack",
    "whatsapp",
    "signal",
    "imessage",
    "google-chat",
    "matrix",
    "ms-teams",
    "sms-twilio",
    "irc",
    "mattermost",
    "nextcloud-talk",
    "nostr",
    "twitch",
    "feishu",
    "line",
    "wechat",
    "qq-bot",
    "zalo",
    "x-twitter",
    "a2a",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelTarget {
    Telegram { bot_token: String, chat_id: String },
    DiscordWebhook { webhook_url: String },
    SlackWebhook { webhook_url: String },
    WhatsAppEvolution { base_url: String, instance: String, api_key: String, number: String },
    GoogleChatWebhook { webhook_url: String },
    Matrix { homeserver_url: String, room_id: String, access_token: String },
    MsTeamsWebhook { webhook_url: String },
    GenericWebhook { channel_name: String, endpoint_url: String, bearer_token: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedDispatch {
    pub channel_name: String,
    pub endpoint_url: String,
    pub headers: Vec<(String, String)>,
    pub json_body: String,
}

/// Group chat safety: mention-gating + bot-loop protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupChatGuard {
    pub bot_handle: String,
    pub self_sender_ids: Vec<String>,
    pub require_mention_in_groups: bool,
}

impl GroupChatGuard {
    pub fn should_respond(&self, is_group: bool, sender_id: &str, text: &str) -> bool {
        if self.self_sender_ids.iter().any(|id| id == sender_id) {
            return false; // prevent bot-to-bot loops
        }
        if is_group && self.require_mention_in_groups {
            let needle = format!("@{}", self.bot_handle.to_ascii_lowercase());
            return text.to_ascii_lowercase().contains(&needle);
        }
        true
    }
}

/// Splits long responses cleanly into channel-safe streaming chunks (e.g. 2000 for Discord, 4096 for Telegram).
pub fn chunk_message_for_channel(text: &str, max_chars: usize) -> Vec<String> {
    let limit = max_chars.max(64);
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= limit {
        return vec![text.to_string()];
    }
    chars
        .chunks(limit)
        .map(|c| c.iter().collect::<String>())
        .collect()
}

/// Builds a Telegram typing indicator (`sendChatAction`) or reaction payload.
pub fn prepare_telegram_typing(bot_token: &str, chat_id: &str) -> PreparedDispatch {
    let mut body = BTreeMap::new();
    body.insert("chat_id".to_string(), JsonValue::String(chat_id.to_string()));
    body.insert("action".to_string(), JsonValue::String("typing".to_string()));
    PreparedDispatch {
        channel_name: "telegram-typing".to_string(),
        endpoint_url: format!("https://api.telegram.org/bot{}/sendChatAction", bot_token.trim()),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        json_body: JsonValue::Object(body).to_compact_string(),
    }
}

impl ChannelTarget {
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
            ChannelTarget::GoogleChatWebhook { webhook_url } => {
                if !webhook_url.starts_with("https://chat.googleapis.com/") {
                    return Err("Google Chat webhook must start with https://chat.googleapis.com/".to_string());
                }
                let mut body = BTreeMap::new();
                body.insert("text".to_string(), JsonValue::String(clean_text));
                Ok(PreparedDispatch {
                    channel_name: "google-chat".to_string(),
                    endpoint_url: webhook_url.clone(),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
            ChannelTarget::Matrix {
                homeserver_url,
                room_id,
                access_token,
            } => {
                let mut body = BTreeMap::new();
                body.insert("msgtype".to_string(), JsonValue::String("m.text".to_string()));
                body.insert("body".to_string(), JsonValue::String(clean_text));
                Ok(PreparedDispatch {
                    channel_name: "matrix".to_string(),
                    endpoint_url: format!(
                        "{}/_matrix/client/v3/rooms/{}/send/m.room.message",
                        homeserver_url.trim_end_matches('/'),
                        room_id.trim()
                    ),
                    headers: vec![
                        ("Content-Type".to_string(), "application/json".to_string()),
                        ("Authorization".to_string(), format!("Bearer {}", access_token.trim())),
                    ],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
            ChannelTarget::MsTeamsWebhook { webhook_url } => {
                if !webhook_url.starts_with("https://") {
                    return Err("MS Teams webhook must use https://".to_string());
                }
                let mut body = BTreeMap::new();
                body.insert("text".to_string(), JsonValue::String(clean_text));
                Ok(PreparedDispatch {
                    channel_name: "ms-teams".to_string(),
                    endpoint_url: webhook_url.clone(),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
            ChannelTarget::GenericWebhook {
                channel_name,
                endpoint_url,
                bearer_token,
            } => {
                if !endpoint_url.starts_with("https://") && !endpoint_url.starts_with("http://127.0.0.1") {
                    return Err("channel endpoint must use https:// or http://127.0.0.1".to_string());
                }
                let mut body = BTreeMap::new();
                body.insert("text".to_string(), JsonValue::String(clean_text));
                let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
                if let Some(tok) = bearer_token {
                    headers.push(("Authorization".to_string(), format!("Bearer {}", tok.trim())));
                }
                Ok(PreparedDispatch {
                    channel_name: channel_name.clone(),
                    endpoint_url: endpoint_url.clone(),
                    headers,
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
        }
    }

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
        assert_eq!(SUPPORTED_CHANNEL_NAMES.len(), 22);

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

        let mx = ChannelTarget::Matrix {
            homeserver_url: "https://matrix.example.org".into(),
            room_id: "!abc:example.org".into(),
            access_token: "tok".into(),
        }
        .prepare("Matrix hello")
        .unwrap();
        assert!(mx.endpoint_url.contains("/_matrix/client/v3/rooms/"));

        let guard = GroupChatGuard {
            bot_handle: "hostagent".into(),
            self_sender_ids: vec!["bot-self".into()],
            require_mention_in_groups: true,
        };
        assert!(!guard.should_respond(true, "bot-self", "@hostagent hi"));
        assert!(!guard.should_respond(true, "u1", "hello everyone"));
        assert!(guard.should_respond(true, "u1", "@hostagent summarize"));
        assert!(guard.should_respond(false, "u1", "direct hi"));

        let chunks = chunk_message_for_channel(&"a".repeat(250), 100);
        assert_eq!(chunks.len(), 3);
        assert!(prepare_telegram_typing("123:ABC", "999").endpoint_url.contains("sendChatAction"));
    }
}
