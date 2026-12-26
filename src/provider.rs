//! LLM Provider abstraction (Hardened v7.1):
//! - Configurable `timeout_secs` (default 300s for local 35B MoE CPU prompt processing)
//! - Zero `ps aux` secret leaks: HTTPS `curl` receives URL/headers via stdin (`-K -`) and body via
//!   `0600` temp file (`--data-binary @<tmp>`).
//! - Native OpenAI `choices[0].message.tool_calls` parsing (Qwen3.6 `--jinja` compatible) PLUS
//!   inline `<tool_call>` fallback.

use crate::json::{parse_json, JsonValue};
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::Mutex;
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
    pub provider_used: String,
}

pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;
    fn complete(&self, messages: &[ChatMessage]) -> Result<ProviderResponse, String>;
}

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

#[derive(Debug, Clone)]
pub struct OpenAiCompatProvider {
    pub label: String,
    pub base_url: String,
    pub model: String,
    pub api_key: String,
    pub timeout_secs: u64,
}

impl OpenAiCompatProvider {
    pub fn new(base_url: String, model: String, api_key: String) -> Self {
        let is_https = base_url.starts_with("https://");
        let label = if is_https {
            format!("openai-https({})", model)
        } else {
            format!("openai-local-http({})", model)
        };
        Self {
            label,
            base_url,
            model,
            api_key,
            // 300s default for local CPU/MoE prompt processing, 60s for cloud HTTPS
            timeout_secs: if is_https { 60 } else { 300 },
        }
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.max(5);
        self
    }

    fn build_request_body(&self, messages: &[ChatMessage]) -> String {
        let json_msgs: Vec<JsonValue> = messages
            .iter()
            .map(|m| {
                let mut obj = BTreeMap::new();
                // Map Role::Tool to OpenAI-compatible user/tool content safely without missing tool_call_id errors
                let role_str = match m.role {
                    Role::Tool => "user",
                    _ => m.role.as_str(),
                };
                obj.insert("role".to_string(), JsonValue::String(role_str.to_string()));
                obj.insert("content".to_string(), JsonValue::String(m.content.clone()));
                JsonValue::Object(obj)
            })
            .collect();

        let mut payload = BTreeMap::new();
        payload.insert("model".to_string(), JsonValue::String(self.model.clone()));
        payload.insert("messages".to_string(), JsonValue::Array(json_msgs));
        payload.insert("temperature".to_string(), JsonValue::Number(0.2));
        payload.insert("tools".to_string(), JsonValue::Array(default_openai_tools_schema()));
        JsonValue::Object(payload).to_compact_string()
    }

    /// Sends HTTPS request via `curl -K -` (headers/URL over stdin) + `0600` temp body file so
    /// API keys and conversation contents NEVER appear in `ps aux`.
    fn complete_https_curl(&self, body: &str) -> Result<ProviderResponse, String> {
        let endpoint = format!("{}/chat/completions", self.base_url.trim_end_matches('/'));
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let body_path = std::env::temp_dir().join(format!("hostagent_llm_{}_{}.json", std::process::id(), ts));
        write_private_file(&body_path, body.as_bytes())?;

        let mut cfg = String::new();
        cfg.push_str(&format!("url = \"{}\"\n", escape_curl_cfg(&endpoint)));
        cfg.push_str("request = \"POST\"\n");
        cfg.push_str("proto = \"=https\"\n");
        cfg.push_str(&format!("max-time = {}\n", self.timeout_secs));
        cfg.push_str("header = \"Content-Type: application/json\"\n");
        if !self.api_key.is_empty() {
            cfg.push_str(&format!(
                "header = \"Authorization: Bearer {}\"\n",
                escape_curl_cfg(&self.api_key)
            ));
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
                format!("HTTPS curl transport failed: {}", e)
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cfg.as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| {
            let _ = fs::remove_file(&body_path);
            format!("HTTPS curl wait failed: {}", e)
        })?;
        let _ = fs::remove_file(&body_path);

        if !out.status.success() {
            let err = redact_secrets(&String::from_utf8_lossy(&out.stderr));
            return Err(format!("HTTPS provider error: {}", err));
        }
        let resp_text = String::from_utf8_lossy(&out.stdout);
        parse_openai_response(&resp_text, &self.label)
    }

    fn complete_http_tcp(&self, body: &str) -> Result<ProviderResponse, String> {
        let (host_port, base_path) = parse_http_url(&self.base_url)?;
        let path = format!("{}/chat/completions", base_path.trim_end_matches('/'));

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
        req.push_str(body);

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

        parse_openai_response(resp_body.trim(), &self.label)
    }
}

impl LlmProvider for OpenAiCompatProvider {
    fn name(&self) -> &str {
        &self.label
    }

    fn complete(&self, messages: &[ChatMessage]) -> Result<ProviderResponse, String> {
        let body = self.build_request_body(messages);
        if self.base_url.starts_with("https://") {
            self.complete_https_curl(&body)
        } else {
            self.complete_http_tcp(&body)
        }
    }
}

pub struct FailoverRouter {
    providers: Vec<Box<dyn LlmProvider>>,
    cooldowns: Mutex<Vec<CooldownTracker>>,
    cooldown_secs: u64,
}

impl FailoverRouter {
    pub fn new(providers: Vec<Box<dyn LlmProvider>>, cooldown_secs: u64) -> Self {
        let count = providers.len();
        Self {
            providers,
            cooldowns: Mutex::new(vec![CooldownTracker::default(); count]),
            cooldown_secs,
        }
    }
}

impl LlmProvider for FailoverRouter {
    fn name(&self) -> &str {
        "failover-router"
    }

    fn complete(&self, messages: &[ChatMessage]) -> Result<ProviderResponse, String> {
        let mut errors = Vec::new();
        for (idx, provider) in self.providers.iter().enumerate() {
            let cooling = self
                .cooldowns
                .lock()
                .ok()
                .and_then(|cds| cds.get(idx).map(|c| c.is_active()))
                .unwrap_or(false);
            if cooling {
                errors.push(format!("{}: in cooldown", provider.name()));
                continue;
            }
            match provider.complete(messages) {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    if let Ok(mut cds) = self.cooldowns.lock() {
                        if let Some(cd) = cds.get_mut(idx) {
                            cd.set_cooldown(self.cooldown_secs);
                        }
                    }
                    errors.push(format!("{}: {}", provider.name(), e));
                }
            }
        }
        Err(format!("all providers failed: {}", errors.join(" | ")))
    }
}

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
            format!("[HostAgent v7.1 offline] Acknowledged: {}", last_user)
        };
        let tool_calls = extract_inline_tool_calls(&content);
        Ok(ProviderResponse {
            content,
            tool_calls,
            provider_used: "mock-offline".to_string(),
        })
    }
}

pub struct FailingProvider;

impl LlmProvider for FailingProvider {
    fn name(&self) -> &str {
        "failing-stub"
    }
    fn complete(&self, _messages: &[ChatMessage]) -> Result<ProviderResponse, String> {
        Err("simulated upstream 503".to_string())
    }
}

/// Parses BOTH native OpenAI `choices[0].message.tool_calls` (including Qwen3.6 `--jinja`)
/// AND inline `<tool_call>{...}</tool_call>` blocks inside `message.content`.
pub fn parse_openai_response(resp_body: &str, provider_label: &str) -> Result<ProviderResponse, String> {
    let parsed = parse_json(resp_body)
        .map_err(|e| format!("provider JSON parse error: {}", e))?;
    let msg = parsed
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .and_then(|first| first.get("message"));

    let content = msg
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();

    let mut tool_calls = Vec::new();

    // 1. Native OpenAI `message.tool_calls` array
    if let Some(native_calls) = msg.and_then(|m| m.get("tool_calls")).and_then(|t| t.as_array()) {
        for tc in native_calls {
            let func = tc.get("function").unwrap_or(tc);
            let Some(name) = func.get("name").and_then(|n| n.as_str()) else {
                continue;
            };
            let mut args = BTreeMap::new();
            if let Some(raw_args) = func.get("arguments") {
                let parsed_args = match raw_args {
                    JsonValue::String(s) => parse_json(s).ok(),
                    JsonValue::Object(_) => Some(raw_args.clone()),
                    _ => None,
                };
                if let Some(JsonValue::Object(obj)) = parsed_args {
                    for (k, v) in obj {
                        let s = match v {
                            JsonValue::String(st) => st,
                            other => other.to_compact_string(),
                        };
                        args.insert(k, s);
                    }
                }
            }
            tool_calls.push(ParsedToolCall {
                name: name.to_string(),
                args,
            });
        }
    }

    // 2. Fallback / supplement: inline `<tool_call>` blocks in `content`
    if tool_calls.is_empty() {
        tool_calls = extract_inline_tool_calls(&content);
    }

    Ok(ProviderResponse {
        content,
        tool_calls,
        provider_used: provider_label.to_string(),
    })
}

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
    let stripped = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL scheme: {}", url))?;
    match stripped.split_once('/') {
        Some((hp, path)) => Ok((hp.to_string(), format!("/{}", path))),
        None => Ok((stripped.to_string(), "/".to_string())),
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

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}


fn default_openai_tools_schema() -> Vec<JsonValue> {
    let specs = [
        ("shell_exec", "Run a SecurityGate-validated command inside the OS sandbox", "command"),
        ("file_read", "Read a file inside the confined workspace", "path"),
        ("file_write", "Write a file atomically inside the confined workspace", "path"),
        ("web_search", "Search the live internet (DuckDuckGo/SearXNG/Brave/Tavily)", "query"),
        ("browser_open", "Open a public URL in HostNavik/Playwright (SSRF-safe)", "url"),
        ("browser_extract", "Extract live text content from a public URL", "url"),
        ("memory_write", "Persist a note into atomic long-term memory", "content"),
        ("memory_read", "Search atomic long-term memory", "query"),
    ];
    specs
        .iter()
        .map(|(name, desc, req_arg)| {
            let mut arg_prop = BTreeMap::new();
            arg_prop.insert("type".to_string(), JsonValue::String("string".to_string()));
            let mut props = BTreeMap::new();
            props.insert((*req_arg).to_string(), JsonValue::Object(arg_prop));
            let mut params = BTreeMap::new();
            params.insert("type".to_string(), JsonValue::String("object".to_string()));
            params.insert("properties".to_string(), JsonValue::Object(props));
            params.insert(
                "required".to_string(),
                JsonValue::Array(vec![JsonValue::String((*req_arg).to_string())]),
            );
            let mut func = BTreeMap::new();
            func.insert("name".to_string(), JsonValue::String((*name).to_string()));
            func.insert("description".to_string(), JsonValue::String((*desc).to_string()));
            func.insert("parameters".to_string(), JsonValue::Object(params));
            let mut tool = BTreeMap::new();
            tool.insert("type".to_string(), JsonValue::String("function".to_string()));
            tool.insert("function".to_string(), JsonValue::Object(func));
            JsonValue::Object(tool)
        })
        .collect()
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
    }

    #[test]
    fn parses_native_openai_tool_calls_and_respects_timeout() {
        let raw = r#"{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"shell_exec","arguments":"{\"command\":\"git status\"}"}}]}}]}"#;
        let resp = parse_openai_response(raw, "qwen3.6-local").unwrap();
        assert_eq!(resp.tool_calls.len(), 1);
        assert_eq!(resp.tool_calls[0].name, "shell_exec");
        assert_eq!(
            resp.tool_calls[0].args.get("command").map(|s| s.as_str()),
            Some("git status")
        );

        let local = OpenAiCompatProvider::new("http://127.0.0.1:8080/v1".into(), "qwen3.6-35b".into(), "".into());
        assert_eq!(local.timeout_secs, 300);
        let custom = local.with_timeout(600);
        assert_eq!(custom.timeout_secs, 600);
    }

    #[test]
    fn failover_router_falls_back_on_primary_error() {
        let router = FailoverRouter::new(
            vec![
                Box::new(FailingProvider),
                Box::new(MockProvider::new(vec!["Fallback succeeded".to_string()])),
            ],
            30,
        );
        let resp = router
            .complete(&[ChatMessage {
                role: Role::User,
                content: "ping".to_string(),
            }])
            .expect("should fail over");
        assert_eq!(resp.content, "Fallback succeeded");
        assert_eq!(resp.provider_used, "mock-offline");
    }

    #[test]
    fn openai_tool_schema_matches_runtime_tool_names() {
        let names: Vec<String> = default_openai_tools_schema()
            .into_iter()
            .filter_map(|t| t.get("function").and_then(|f| f.get("name")).and_then(|n| n.as_str()).map(|s| s.to_string()))
            .collect();
        for expected in ["shell_exec", "file_read", "file_write", "web_search", "browser_open", "browser_extract", "memory_write", "memory_read"] {
            assert!(names.contains(&expected.to_string()), "missing tool schema: {}", expected);
        }
    }
}
