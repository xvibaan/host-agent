//! Multi-Platform Outbound Connectors + GroupChatGuard + Markdown-Aware Streaming Chunker.
//!
//! Hardened v7.1:
//! - Zero `ps aux` secret leaks: passes curl URL/headers via stdin (`curl -K -`) and JSON body via
//!   `0600` temp file (`--data-binary @<tmp>`) cleaned up immediately after request.
//! - Markdown-aware chunking: splits at paragraph/line boundaries and closes/reopens fenced code blocks.
//! - Structured `bot_user_id` mention verification in `GroupChatGuard` (prevents plain-text spoofing).

use crate::json::JsonValue;
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// 8 built-in outbound transports + 5 native bot runtimes; additional regional/federated channels
/// route through `GenericWebhook` or MCP channel adapters.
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
    SignalCli { base_url: String, number: String, recipient: String },
    GenericWebhook { channel_name: String, endpoint_url: String, bearer_token: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedDispatch {
    pub channel_name: String,
    pub endpoint_url: String,
    pub headers: Vec<(String, String)>,
    pub json_body: String,
}

/// Group chat safety: structured bot_user_id mention-gating + bot-loop protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupChatGuard {
    pub bot_handle: String,
    pub bot_user_id: Option<String>,
    pub self_sender_ids: Vec<String>,
    pub require_mention_in_groups: bool,
}

impl GroupChatGuard {
    pub fn should_respond(&self, is_group: bool, sender_id: &str, text: &str) -> bool {
        if self.self_sender_ids.iter().any(|id| id == sender_id) {
            return false; // prevent bot-to-bot loops
        }
        if is_group && self.require_mention_in_groups {
            // If structured bot_user_id is configured (Discord `<@123>`, Slack `<@U123>`), require exact ID token
            if let Some(uid) = &self.bot_user_id {
                let structured = format!("<@{}>", uid);
                let structured_nick = format!("<@!{}>", uid);
                return text.contains(&structured) || text.contains(&structured_nick);
            }
            let needle = format!("@{}", self.bot_handle.to_ascii_lowercase());
            return text.to_ascii_lowercase().contains(&needle);
        }
        true
    }
}

/// Splits long responses cleanly at newline boundaries while preserving Markdown ``` code fences.
pub fn chunk_message_for_channel(text: &str, max_chars: usize) -> Vec<String> {
    let limit = max_chars.max(64);
    if text.chars().count() <= limit {
        return vec![text.to_string()];
    }

    let mut chunks = Vec::new();
    let mut current = String::new();
    let mut in_fence = false;
    let mut fence_lang = String::new();

    for line in text.split('\n') {
        let trimmed = line.trim_start();
        let toggles_fence = trimmed.starts_with("```");

        // Reserve room for closing ``` if inside a code block
        let reserve = if in_fence { 5 } else { 0 };
        if !current.is_empty() && current.chars().count() + line.chars().count() + 1 + reserve > limit {
            if in_fence {
                current.push_str("\n```");
            }
            chunks.push(current);
            current = if in_fence {
                format!("```{}\n", fence_lang)
            } else {
                String::new()
            };
        }

        if line.chars().count() > limit {
            // Single very long line fallback: char-safe split
            let chars: Vec<char> = line.chars().collect();
            for part in chars.chunks(limit.saturating_sub(reserve).max(32)) {
                if !current.is_empty() {
                    chunks.push(current);
                    current = String::new();
                }
                current.push_str(&part.iter().collect::<String>());
            }
        } else {
            if !current.is_empty() && !current.ends_with('\n') {
                current.push('\n');
            }
            current.push_str(line);
        }

        if toggles_fence {
            if !in_fence {
                in_fence = true;
                fence_lang = trimmed.trim_start_matches("```").trim().to_string();
            } else {
                in_fence = false;
                fence_lang.clear();
            }
        }
    }

    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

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
            ChannelTarget::SignalCli {
                base_url,
                number,
                recipient,
            } => {
                let mut body = BTreeMap::new();
                body.insert("message".to_string(), JsonValue::String(clean_text));
                body.insert("number".to_string(), JsonValue::String(number.clone()));
                body.insert(
                    "recipients".to_string(),
                    JsonValue::Array(vec![JsonValue::String(recipient.clone())]),
                );
                Ok(PreparedDispatch {
                    channel_name: "signal-cli".to_string(),
                    endpoint_url: format!("{}/v2/send", base_url.trim_end_matches('/')),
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

    /// Sends via `curl -K -` (headers + URL over stdin) and `0600` temp body file so zero tokens
    /// or message contents ever appear in `ps aux`.
    pub fn send(&self, text: &str) -> Result<String, String> {
        let dispatch = self.prepare(text)?;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let body_path = std::env::temp_dir().join(format!("hostagent_chan_{}_{}.json", std::process::id(), ts));
        write_private_file(&body_path, dispatch.json_body.as_bytes())?;

        let mut cfg = String::new();
        cfg.push_str(&format!("url = \"{}\"\n", escape_curl_cfg(&dispatch.endpoint_url)));
        cfg.push_str("request = \"POST\"\n");
        cfg.push_str("max-time = 20\n");
        for (k, v) in &dispatch.headers {
            cfg.push_str(&format!("header = \"{}: {}\"\n", escape_curl_cfg(k), escape_curl_cfg(v)));
        }
        cfg.push_str(&format!(
            "data-binary = \"@{}\"\n",
            escape_curl_cfg(&body_path.to_string_lossy())
        ));

        let mut child = Command::new("curl")
            .args(["-fsS", "-K", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                let _ = fs::remove_file(&body_path);
                format!("channel '{}' curl spawn failed: {}", dispatch.channel_name, e)
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cfg.as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| {
            let _ = fs::remove_file(&body_path);
            format!("channel '{}' curl wait failed: {}", dispatch.channel_name, e)
        })?;
        let _ = fs::remove_file(&body_path);

        if !out.status.success() {
            let err = redact_secrets(&String::from_utf8_lossy(&out.stderr));
            return Err(format!("channel '{}' HTTP error: {}", dispatch.channel_name, err));
        }
        Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)))
    }
}

fn escape_curl_cfg(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(unix)]
fn write_private_file(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed to create private temp file: {}", e))?;
    f.write_all(data)
        .map_err(|e| format!("failed to write private temp file: {}", e))
}

#[cfg(not(unix))]
fn write_private_file(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    fs::write(path, data).map_err(|e| format!("failed to write temp file: {}", e))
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

        // Structured bot_user_id prevents plain-text "@hostagent" spoofing
        let guard = GroupChatGuard {
            bot_handle: "hostagent".into(),
            bot_user_id: Some("U999BOT".into()),
            self_sender_ids: vec!["bot-self".into()],
            require_mention_in_groups: true,
        };
        assert!(!guard.should_respond(true, "bot-self", "<@U999BOT> hi"));
        assert!(!guard.should_respond(true, "u1", "@hostagent spoofed"));
        assert!(guard.should_respond(true, "u1", "<@U999BOT> summarize"));
        assert!(guard.should_respond(false, "u1", "direct hi"));

        // Markdown code-fence-aware chunking
        let md = "Intro line\n```rust\nfn a() {}\nfn b() {}\nfn c() {}\nfn d() {}\nfn e() {}\n```\nDone";
        let chunks = chunk_message_for_channel(md, 64);
        assert!(chunks.len() >= 2);
        assert!(chunks[0].ends_with("```"));
        assert!(chunks[1].starts_with("```rust"));
        assert!(prepare_telegram_typing("123:ABC", "999").endpoint_url.contains("sendChatAction"));
    }
}
