//! LLM Provider abstraction with zero-dependency OpenAI-compatible HTTP/1.1 client
//! (for local Ollama / vLLM / LM Studio) + cooldown/expiry tracking + offline MockProvider.

use crate::json::{parse_json, JsonValue};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::System => "system",
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: Role,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedToolCall {
    pub name: String,
    pub args: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ProviderResponse {
    pub content: String,
    pub tool_calls: Vec<ParsedToolCall>,
}

pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;
    fn complete(&self, messages: &[ChatMessage]) -> Result<ProviderResponse, String>;
}

/// Wall-clock cooldown tracker (survives system suspend unlike pure monotonic timers).
#[derive(Debug, Clone, Default)]
pub struct CooldownTracker {
    until_unix_secs: u64,
}

impl CooldownTracker {
    pub fn set_cooldown(&mut self, seconds: u64) {
        self.until_unix_secs = now_unix().saturating_add(seconds);
    }

    pub fn is_active(&self) -> bool {
        now_unix() < self.until_unix_secs
    }

    pub fn remaining_secs(&self) -> u64 {
        self.until_unix_secs.saturating_sub(now_unix())
    }
}

/// Zero-dependency HTTP/1.1 client for local OpenAI-compatible endpoints (Ollama, vLLM, LM Studio).
/// Note: Uses plain `std::net::TcpStream` (HTTP). For HTTPS remote APIs, point at a local TLS
/// proxy or run Ollama/vLLM locally on `http://127.0.0.1:11434/v1`.
#[derive(Debug, Clone)]
pub struct OpenAiCompatProvider {
    pub base_url: String,
    pub model: String,
    pub api_key: String,
    pub timeout_secs: u64,
}

impl OpenAiCompatProvider {
    pub fn new(base_url: String, model: String, api_key: String) -> Self {
        Self {
            base_url,
            model,
            api_key,
            timeout_secs: 30,
        }
    }
}

impl LlmProvider for OpenAiCompatProvider {
    fn name(&self) -> &str {
        "openai-compat-http"
    }

    fn complete(&self, messages: &[ChatMessage]) -> Result<ProviderResponse, String> {
        let (host_port, base_path) = parse_http_url(&self.base_url)?;
        let path = format!("{}/chat/completions", base_path.trim_end_matches('/'));

        let json_msgs: Vec<JsonValue> = messages
            .iter()
            .map(|m| {
                let mut obj = BTreeMap::new();
                obj.insert(
                    "role".to_string(),
                    JsonValue::String(m.role.as_str().to_string()),
                );
                obj.insert("content".to_string(), JsonValue::String(m.content.clone()));
                JsonValue::Object(obj)
            })
            .collect();

        let mut payload = BTreeMap::new();
        payload.insert("model".to_string(), JsonValue::String(self.model.clone()));
        payload.insert("messages".to_string(), JsonValue::Array(json_msgs));
        payload.insert("temperature".to_string(), JsonValue::Number(0.2));
        let body = JsonValue::Object(payload).to_compact_string();

        let mut req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            path,
            host_port,
            body.len()
        );
        if !self.api_key.is_empty() {
            req.push_str(&format!("Authorization: Bearer {}\r\n", self.api_key));
        }
        req.push_str("\r\n");
        req.push_str(&body);

        let mut stream = TcpStream::connect(&host_port)
            .map_err(|e| format!("failed to connect to {}: {}", host_port, e))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(self.timeout_secs)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(self.timeout_secs)));
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("HTTP write error: {}", e))?;

        let mut raw_resp = String::new();
        stream
            .read_to_string(&mut raw_resp)
            .map_err(|e| format!("HTTP read error: {}", e))?;

        let (_, resp_body) = raw_resp
            .split_once("\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response".to_string())?;

        let parsed = parse_json(resp_body.trim())
            .map_err(|e| format!("provider JSON parse error: {}", e))?;
        let content = parsed
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
            .and_then(|first| first.get("message"))
            .and_then(|msg| msg.get("content"))
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();

        let tool_calls = extract_inline_tool_calls(&content);
        Ok(ProviderResponse {
            content,
            tool_calls,
        })
    }
}

/// Deterministic offline provider for zero-network tests and local CLI smoke runs.
#[derive(Debug, Clone)]
pub struct MockProvider {
    pub scripted_replies: Vec<String>,
    cursor: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl MockProvider {
    pub fn new(scripted_replies: Vec<String>) -> Self {
        Self {
            scripted_replies,
            cursor: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }
}

impl LlmProvider for MockProvider {
    fn name(&self) -> &str {
        "mock-offline"
    }

    fn complete(&self, messages: &[ChatMessage]) -> Result<ProviderResponse, String> {
        let idx = self
            .cursor
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let content = if let Some(reply) = self.scripted_replies.get(idx) {
            reply.clone()
        } else {
            let last_user = messages
                .iter()
                .rev()
                .find(|m| m.role == Role::User)
                .map(|m| m.content.as_str())
                .unwrap_or("ready");
            format!("[HostAgent offline] Acknowledged: {}", last_user)
        };
        let tool_calls = extract_inline_tool_calls(&content);
        Ok(ProviderResponse {
            content,
            tool_calls,
        })
    }
}

/// Parses structured tool call blocks of the form:
/// `<tool_call>{"name":"memory_write","args":{"key":"k","content":"v"}}</tool_call>`
pub fn extract_inline_tool_calls(text: &str) -> Vec<ParsedToolCall> {
    let mut calls = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<tool_call>") {
        let after = &rest[start + "<tool_call>".len()..];
        let Some(end) = after.find("</tool_call>") else {
            break;
        };
        let json_slice = after[..end].trim();
        if let Ok(val) = parse_json(json_slice) {
            if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                let mut args = BTreeMap::new();
                if let Some(obj) = val.get("args").and_then(|v| v.as_object()) {
                    for (k, v) in obj {
                        let s = match v {
                            JsonValue::String(st) => st.clone(),
                            other => other.to_compact_string(),
                        };
                        args.insert(k.clone(), s);
                    }
                }
                calls.push(ParsedToolCall {
                    name: name.to_string(),
                    args,
                });
            }
        }
        rest = &after[end + "</tool_call>".len()..];
    }
    calls
}

fn parse_http_url(url: &str) -> Result<(String, String), String> {
    if url.starts_with("https://") {
        return Err(
            "HTTPS requires an external TLS proxy in zero-dep std mode; use local http://127.0.0.1:11434/v1 (Ollama/vLLM) or a local TLS tunnel"
                .to_string(),
        );
    }
    let stripped = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL scheme: {}", url))?;
    match stripped.split_once('/') {
        Some((hp, path)) => Ok((hp.to_string(), format!("/{}", path))),
        None => Ok((stripped.to_string(), "/".to_string())),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_tool_calls() {
        let text = r#"Checking memory <tool_call>{"name":"memory_read","args":{"query":"rust"}}</tool_call> done."#;
        let calls = extract_inline_tool_calls(text);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "memory_read");
        assert_eq!(calls[0].args.get("query").map(|s| s.as_str()), Some("rust"));
    }

    #[test]
    fn cooldown_tracker_works() {
        let mut cd = CooldownTracker::default();
        assert!(!cd.is_active());
        cd.set_cooldown(60);
        assert!(cd.is_active());
        assert!(cd.remaining_secs() <= 60);
    }
}
