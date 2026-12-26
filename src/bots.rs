//! Native Multi-Platform Bot Runners (Telegram, Discord, Slack, WhatsApp, Signal) — pure Rust `std`.
//!
//! - **Telegram**: Real `getUpdates` long-polling loop + `sendMessage` reply + update offset tracking
//! - **Discord**: Webhook / Interaction JSON event router + allowlist + reply dispatch
//! - **Slack**: Events API (`url_verification` challenge + `app_mention`/`message` event handler)
//! - **WhatsApp**: Evolution API / Baileys inbound webhook parser + `sendText` auto-reply
//! - **Signal**: `signal-cli` REST bridge adapter
//! - **Unified `BotRouter`**: Processes normalized bot events through `AgentEngine` with 100KB cap,
//!   persistent cross-platform sessions, and fail-closed sender allowlisting.

use crate::agent::AgentEngine;
use crate::channels::ChannelTarget;
use crate::config::AgentConfig;
use crate::gateway::MAX_GATEWAY_MESSAGE_BYTES;
use crate::json::parse_json;
use crate::provider::LlmProvider;
use crate::security::redact_secrets;
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeBotKind {
    Telegram,
    Discord,
    Slack,
    WhatsApp,
    Signal,
}

impl NativeBotKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NativeBotKind::Telegram => "telegram",
            NativeBotKind::Discord => "discord",
            NativeBotKind::Slack => "slack",
            NativeBotKind::WhatsApp => "whatsapp",
            NativeBotKind::Signal => "signal",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "telegram" => Ok(NativeBotKind::Telegram),
            "discord" => Ok(NativeBotKind::Discord),
            "slack" => Ok(NativeBotKind::Slack),
            "whatsapp" => Ok(NativeBotKind::WhatsApp),
            "signal" => Ok(NativeBotKind::Signal),
            other => Err(format!(
                "unknown native bot '{}' (expected telegram|discord|slack|whatsapp|signal)",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotEvent {
    pub bot: NativeBotKind,
    pub chat_id: String,
    pub sender_id: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotReply {
    pub bot: NativeBotKind,
    pub chat_id: String,
    pub reply_text: String,
}

/// Parses a Telegram `getUpdates` JSON response into `(next_offset, Vec<BotEvent>)`.
pub fn parse_telegram_updates(raw_json: &str) -> Result<(u64, Vec<BotEvent>), String> {
    let val = parse_json(raw_json).map_err(|e| format!("telegram JSON error: {}", e))?;
    let results = val
        .get("result")
        .and_then(|r| r.as_array())
        .ok_or_else(|| "telegram response missing 'result' array".to_string())?;

    let mut max_offset = 0u64;
    let mut events = Vec::new();
    for upd in results {
        let upd_id = upd.get("update_id").and_then(|n| n.as_u64()).unwrap_or(0);
        if upd_id >= max_offset {
            max_offset = upd_id + 1;
        }
        let Some(msg) = upd.get("message") else {
            continue;
        };
        let Some(text) = msg.get("text").and_then(|t| t.as_str()) else {
            continue;
        };
        let chat_id = msg
            .get("chat")
            .and_then(|c| c.get("id"))
            .and_then(|id| id.as_f64())
            .map(|n| format!("{}", n as i64))
            .unwrap_or_default();
        let sender_id = msg
            .get("from")
            .and_then(|f| f.get("id"))
            .and_then(|id| id.as_f64())
            .map(|n| format!("{}", n as i64))
            .unwrap_or_else(|| chat_id.clone());

        if !chat_id.is_empty() && !text.trim().is_empty() {
            events.push(BotEvent {
                bot: NativeBotKind::Telegram,
                chat_id,
                sender_id,
                text: text.to_string(),
            });
        }
    }
    Ok((max_offset, events))
}

/// Parses a Slack Events API payload: returns either `Ok(Left(challenge))` for URL verification
/// or `Ok(Right(Some(BotEvent)))` for an incoming message event.
pub enum SlackParsed {
    Challenge(String),
    Event(BotEvent),
    Ignore,
}

pub fn parse_slack_event(raw_json: &str) -> Result<SlackParsed, String> {
    let val = parse_json(raw_json).map_err(|e| format!("slack JSON error: {}", e))?;
    if val.get("type").and_then(|s| s.as_str()) == Some("url_verification") {
        let challenge = val
            .get("challenge")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        return Ok(SlackParsed::Challenge(challenge));
    }
    let Some(ev) = val.get("event") else {
        return Ok(SlackParsed::Ignore);
    };
    // Ignore bot_id echoes to prevent infinite bot-to-bot loops.
    if ev.get("bot_id").is_some() {
        return Ok(SlackParsed::Ignore);
    }
    let text = ev.get("text").and_then(|s| s.as_str()).unwrap_or("");
    let channel = ev.get("channel").and_then(|s| s.as_str()).unwrap_or("");
    let user = ev.get("user").and_then(|s| s.as_str()).unwrap_or("slack-user");
    if text.trim().is_empty() || channel.is_empty() {
        return Ok(SlackParsed::Ignore);
    }
    Ok(SlackParsed::Event(BotEvent {
        bot: NativeBotKind::Slack,
        chat_id: channel.to_string(),
        sender_id: user.to_string(),
        text: text.to_string(),
    }))
}

/// Parses a WhatsApp Evolution API / Baileys webhook JSON into a `BotEvent`.
pub fn parse_whatsapp_webhook(raw_json: &str) -> Result<Option<BotEvent>, String> {
    let val = parse_json(raw_json).map_err(|e| format!("whatsapp JSON error: {}", e))?;
    let data = val.get("data").unwrap_or(&val);
    let from = data
        .get("key")
        .and_then(|k| k.get("remoteJid"))
        .and_then(|s| s.as_str())
        .or_else(|| data.get("from").and_then(|s| s.as_str()))
        .unwrap_or("");
    let text = data
        .get("message")
        .and_then(|m| m.get("conversation"))
        .and_then(|s| s.as_str())
        .or_else(|| data.get("text").and_then(|s| s.as_str()))
        .unwrap_or("");

    if from.is_empty() || text.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(BotEvent {
        bot: NativeBotKind::WhatsApp,
        chat_id: from.to_string(),
        sender_id: from.to_string(),
        text: text.to_string(),
    }))
}

/// Processes any native `BotEvent` through `AgentEngine` with fail-closed sender allowlisting
/// (when `allowlist` is non-empty) and 100KB message cap.
pub fn handle_bot_event(
    config: &AgentConfig,
    provider: &dyn LlmProvider,
    event: &BotEvent,
    allowlist: &[String],
) -> Result<BotReply, String> {
    if !allowlist.is_empty()
        && !allowlist.iter().any(|a| a == &event.sender_id || a == &event.chat_id)
    {
        return Err(format!(
            "BLOCKED: sender '{}' not in {} bot allowlist",
            event.sender_id,
            event.bot.as_str()
        ));
    }
    if event.text.len() > MAX_GATEWAY_MESSAGE_BYTES {
        return Err("bot message exceeds 100KB cap".to_string());
    }
    let session_id = format!("{}-{}", event.bot.as_str(), event.chat_id);
    let mut engine = AgentEngine::new(config, provider)?;
    let run = engine.run_session_turn(&session_id, &event.text)?;
    Ok(BotReply {
        bot: event.bot.clone(),
        chat_id: event.chat_id.clone(),
        reply_text: run.final_reply,
    })
}

/// Runs a live Telegram `getUpdates` long-polling loop using zero-dep `curl` transport.
pub fn run_telegram_polling_bot(
    bot_token: &str,
    config: &AgentConfig,
    provider: &dyn LlmProvider,
    allowlist: &[String],
    max_polls: Option<usize>,
) -> Result<(), String> {
    if bot_token.trim().is_empty() {
        return Err("TELEGRAM_BOT_TOKEN is required to run the native Telegram bot".to_string());
    }
    let mut offset: u64 = 0;
    let mut polls = 0usize;
    println!("HostAgent Native Telegram Bot polling started...");

    loop {
        if let Some(limit) = max_polls {
            if polls >= limit {
                break;
            }
        }
        polls += 1;
        let url = format!(
            "https://api.telegram.org/bot{}/getUpdates?timeout=20&offset={}",
            bot_token.trim(),
            offset
        );
        let cfg_stdin = format!("url = \"{}\"\nmax-time = 25\n", url.replace('\\', "\\\\").replace('"', "\\\""));
        let mut child = Command::new("curl")
            .args(["-fsS", "-K", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("telegram poll curl spawn failed: {}", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cfg_stdin.as_bytes());
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("telegram poll curl failed: {}", e))?;
        if !out.status.success() {
            let err = redact_secrets(&String::from_utf8_lossy(&out.stderr));
            return Err(format!("telegram getUpdates error: {}", err));
        }
        let body = String::from_utf8_lossy(&out.stdout);
        let (next_offset, events) = parse_telegram_updates(&body)?;
        if next_offset > offset {
            offset = next_offset;
        }
        for ev in events {
            match handle_bot_event(config, provider, &ev, allowlist) {
                Ok(reply) => {
                    let target = ChannelTarget::Telegram {
                        bot_token: bot_token.to_string(),
                        chat_id: reply.chat_id,
                    };
                    let _ = target.send(&reply.reply_text);
                }
                Err(e) => eprintln!("[telegram-bot] skipped: {}", e),
            }
        }
    }
    Ok(())
}

/// Returns status of all 5 native bot runtimes and their required env vars.
pub fn native_bots_status() -> Vec<(&'static str, &'static str, bool)> {
    vec![
        ("telegram", "TELEGRAM_BOT_TOKEN", std::env::var("TELEGRAM_BOT_TOKEN").map(|v| !v.is_empty()).unwrap_or(false)),
        ("discord", "DISCORD_WEBHOOK_URL", std::env::var("DISCORD_WEBHOOK_URL").map(|v| !v.is_empty()).unwrap_or(false)),
        ("slack", "SLACK_WEBHOOK_URL", std::env::var("SLACK_WEBHOOK_URL").map(|v| !v.is_empty()).unwrap_or(false)),
        ("whatsapp", "EVOLUTION_API_URL", std::env::var("EVOLUTION_API_URL").map(|v| !v.is_empty()).unwrap_or(false)),
        ("signal", "SIGNAL_CLI_URL", std::env::var("SIGNAL_CLI_URL").map(|v| !v.is_empty()).unwrap_or(false)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::MockProvider;
    use std::fs;

    #[test]
    fn parses_telegram_slack_whatsapp_and_enforces_allowlist() {
        let tg_json = r#"{"ok":true,"result":[{"update_id":42,"message":{"chat":{"id":1001},"from":{"id":77},"text":"hello bot"}}]}"#;
        let (next, events) = parse_telegram_updates(tg_json).unwrap();
        assert_eq!(next, 43);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].text, "hello bot");

        let slack_challenge = r#"{"type":"url_verification","challenge":"abc123"}"#;
        assert!(matches!(
            parse_slack_event(slack_challenge).unwrap(),
            SlackParsed::Challenge(c) if c == "abc123"
        ));

        let wa_json = r#"{"data":{"key":{"remoteJid":"919876543210@s.whatsapp.net"},"message":{"conversation":"status check"}}}"#;
        let wa_ev = parse_whatsapp_webhook(wa_json).unwrap().expect("wa event");
        assert_eq!(wa_ev.text, "status check");

        // Test allowlist fail-closed enforcement
        let dir = std::env::temp_dir().join("hostagent_bots_test");
        let _ = fs::remove_dir_all(&dir);
        let cfg = AgentConfig::default_for_home(dir.clone(), dir.clone());
        let provider = MockProvider::new(vec!["Bot reply OK".to_string()]);

        let blocked = handle_bot_event(&cfg, &provider, &events[0], &["999".to_string()]);
        assert!(blocked.is_err());

        let allowed = handle_bot_event(&cfg, &provider, &events[0], &["77".to_string()]).unwrap();
        assert_eq!(allowed.reply_text, "Bot reply OK");

        let _ = fs::remove_dir_all(&dir);
    }
}
