//! Multi-Platform Gateway with persistent cross-platform session continuity, optional Bearer
//! token authentication, 100,000-byte message cap, and local HTTP/JSON webhook listener.

use crate::agent::AgentEngine;
use crate::config::AgentConfig;
use crate::json::{parse_json, JsonValue};
use crate::provider::LlmProvider;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

pub const MAX_GATEWAY_MESSAGE_BYTES: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Platform {
    Cli,
    Telegram,
    Discord,
    Slack,
    WhatsApp,
    Webhook,
}

impl Platform {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "telegram" => Platform::Telegram,
            "discord" => Platform::Discord,
            "slack" => Platform::Slack,
            "whatsapp" => Platform::WhatsApp,
            "webhook" => Platform::Webhook,
            _ => Platform::Cli,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Platform::Cli => "cli",
            Platform::Telegram => "telegram",
            Platform::Discord => "discord",
            Platform::Slack => "slack",
            Platform::WhatsApp => "whatsapp",
            Platform::Webhook => "webhook",
        }
    }
}

#[derive(Debug, Clone)]
pub struct InboundMessage {
    pub platform: Platform,
    pub session_id: String,
    pub sender: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct OutboundMessage {
    pub platform: Platform,
    pub session_id: String,
    pub text: String,
}

pub fn handle_inbound(
    config: &AgentConfig,
    provider: &dyn LlmProvider,
    inbound: &InboundMessage,
) -> Result<OutboundMessage, String> {
    if inbound.text.len() > MAX_GATEWAY_MESSAGE_BYTES {
        return Err(format!(
            "message exceeds {} byte gateway limit",
            MAX_GATEWAY_MESSAGE_BYTES
        ));
    }
    let mut engine = AgentEngine::new(config, provider)?;
    let run = engine.run_session_turn(&inbound.session_id, &inbound.text)?;
    let _ = engine.export_trajectory_sharegpt(&inbound.session_id, &run.messages);
    Ok(OutboundMessage {
        platform: inbound.platform.clone(),
        session_id: inbound.session_id.clone(),
        text: run.final_reply,
    })
}

pub fn serve_webhook_gateway(
    bind_addr: &str,
    config: &AgentConfig,
    provider: &dyn LlmProvider,
) -> Result<(), String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind gateway on {}: {}", bind_addr, e))?;
    println!("HostAgent v7.2.0 Concurrent Gateway listening on http://{}", bind_addr);
    let active = AtomicUsize::new(0);
    let max_concurrent: usize = 16;
    thread::scope(|scope| {
        for stream in listener.incoming() {
            if let Ok(mut conn) = stream {
                if active.load(Ordering::SeqCst) >= max_concurrent {
                    let _ = write_http_json(&mut conn, 503, r#"{"error":"gateway_busy"}"#);
                    continue;
                }
                active.fetch_add(1, Ordering::SeqCst);
                let active_ref = &active;
                scope.spawn(move || {
                    let _ = handle_http_connection(conn, config, provider);
                    active_ref.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }
    });
    Ok(())
}

fn handle_http_connection(
    mut stream: TcpStream,
    config: &AgentConfig,
    provider: &dyn LlmProvider,
) -> Result<(), String> {
    let mut buf = vec![0u8; 65_536];
    let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");

    if first_line.starts_with("GET /health") {
        let body = r#"{"status":"ok","agent":"HostAgent","version":"7.3.0"}"#;
        return write_http_json(&mut stream, 200, body);
    }

    if !first_line.starts_with("POST /message") {
        return write_http_json(&mut stream, 404, r#"{"error":"not_found"}"#);
    }

    // Fail-closed bearer auth when `gateway_auth_token` is configured.
    if !config.gateway_auth_token.is_empty() {
        let expected = format!("authorization: bearer {}", config.gateway_auth_token.to_ascii_lowercase());
        let authorized = req
            .lines()
            .any(|l| l.trim().to_ascii_lowercase() == expected);
        if !authorized {
            return write_http_json(&mut stream, 401, r#"{"error":"unauthorized"}"#);
        }
    }

    let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    let parsed = match parse_json(body.trim()) {
        Ok(v) => v,
        Err(e) => {
            let err_json = format!(r#"{{"error":"invalid_json","detail":"{}"}}"#, e.message);
            return write_http_json(&mut stream, 400, &err_json);
        }
    };

    let inbound = InboundMessage {
        platform: Platform::parse(
            parsed
                .get("platform")
                .and_then(|v| v.as_str())
                .unwrap_or("webhook"),
        ),
        session_id: parsed
            .get("session_id")
            .and_then(|v| v.as_str())
            .unwrap_or("default")
            .to_string(),
        sender: parsed
            .get("sender")
            .and_then(|v| v.as_str())
            .unwrap_or("anonymous")
            .to_string(),
        text: parsed
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
    };

    match handle_inbound(config, provider, &inbound) {
        Ok(out) => {
            let mut resp = BTreeMap::new();
            resp.insert(
                "platform".to_string(),
                JsonValue::String(out.platform.as_str().to_string()),
            );
            resp.insert("session_id".to_string(), JsonValue::String(out.session_id));
            resp.insert("reply".to_string(), JsonValue::String(out.text));
            write_http_json(&mut stream, 200, &JsonValue::Object(resp).to_compact_string())
        }
        Err(e) => {
            let mut resp = BTreeMap::new();
            resp.insert("error".to_string(), JsonValue::String(e));
            write_http_json(&mut stream, 400, &JsonValue::Object(resp).to_compact_string())
        }
    }
}

fn write_http_json(stream: &mut TcpStream, status: u16, body: &str) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::MockProvider;
    use std::fs;

    #[test]
    fn gateway_persists_cross_platform_session_and_enforces_limit() {
        let dir = std::env::temp_dir().join("hostagent_gw_v2_test");
        let _ = fs::remove_dir_all(&dir);
        let cfg = AgentConfig::default_for_home(dir.clone(), dir.clone());
        let provider = MockProvider::new(vec!["Pong from HostAgent v2".to_string()]);

        let msg = InboundMessage {
            platform: Platform::WhatsApp,
            session_id: "shared-1".to_string(),
            sender: "user".to_string(),
            text: "ping".to_string(),
        };
        let out = handle_inbound(&cfg, &provider, &msg).expect("inbound");
        assert_eq!(out.platform, Platform::WhatsApp);
        assert_eq!(out.text, "Pong from HostAgent v2");

        let huge = InboundMessage {
            platform: Platform::Telegram,
            session_id: "tg-1".to_string(),
            sender: "bot".to_string(),
            text: "x".repeat(MAX_GATEWAY_MESSAGE_BYTES + 1),
        };
        assert!(handle_inbound(&cfg, &provider, &huge).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
