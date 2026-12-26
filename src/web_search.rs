//! Multi-Engine Web Search (10 Engines) & Inbound Email Triggers (Gmail PubSub + IMAP).
//!
//! Supported Search Engines:
//! Brave, DuckDuckGo, Exa, Firecrawl, Tavily, Perplexity, SearXNG, Gemini, Grok, OllamaWebSearch.

use crate::json::{parse_json, JsonValue};
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchEngine {
    Brave { api_key: String },
    DuckDuckGo,
    Exa { api_key: String },
    Firecrawl { api_key: String },
    Tavily { api_key: String },
    Perplexity { api_key: String },
    SearXng { base_url: String },
    Gemini { api_key: String },
    Grok { api_key: String },
    OllamaWebSearch { base_url: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHttpPlan {
    pub engine_name: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

impl SearchEngine {
    pub fn plan(&self, query: &str, max_results: u8) -> Result<SearchHttpPlan, String> {
        let q = query.trim();
        if q.is_empty() {
            return Err("search query cannot be empty".to_string());
        }
        let encoded = url_encode(q);
        let limit = max_results.clamp(1, 20);

        match self {
            SearchEngine::Brave { api_key } => Ok(SearchHttpPlan {
                engine_name: "brave".to_string(),
                method: "GET".to_string(),
                url: format!("https://api.search.brave.com/res/v1/web/search?q={}&count={}", encoded, limit),
                headers: vec![
                    ("Accept".to_string(), "application/json".to_string()),
                    ("X-Subscription-Token".to_string(), api_key.trim().to_string()),
                ],
                body: None,
            }),
            SearchEngine::DuckDuckGo => Ok(SearchHttpPlan {
                engine_name: "duckduckgo".to_string(),
                method: "GET".to_string(),
                url: format!("https://api.duckduckgo.com/?q={}&format=json&no_html=1", encoded),
                headers: vec![("Accept".to_string(), "application/json".to_string())],
                body: None,
            }),
            SearchEngine::Exa { api_key } => {
                let mut m = BTreeMap::new();
                m.insert("query".to_string(), JsonValue::String(q.to_string()));
                m.insert("numResults".to_string(), JsonValue::Number(limit as f64));
                Ok(SearchHttpPlan {
                    engine_name: "exa".to_string(),
                    method: "POST".to_string(),
                    url: "https://api.exa.ai/search".to_string(),
                    headers: vec![
                        ("Content-Type".to_string(), "application/json".to_string()),
                        ("x-api-key".to_string(), api_key.trim().to_string()),
                    ],
                    body: Some(JsonValue::Object(m).to_compact_string()),
                })
            }
            SearchEngine::Firecrawl { api_key } => {
                let mut m = BTreeMap::new();
                m.insert("query".to_string(), JsonValue::String(q.to_string()));
                m.insert("limit".to_string(), JsonValue::Number(limit as f64));
                Ok(SearchHttpPlan {
                    engine_name: "firecrawl".to_string(),
                    method: "POST".to_string(),
                    url: "https://api.firecrawl.dev/v1/search".to_string(),
                    headers: vec![
                        ("Content-Type".to_string(), "application/json".to_string()),
                        ("Authorization".to_string(), format!("Bearer {}", api_key.trim())),
                    ],
                    body: Some(JsonValue::Object(m).to_compact_string()),
                })
            }
            SearchEngine::Tavily { api_key } => {
                let mut m = BTreeMap::new();
                m.insert("api_key".to_string(), JsonValue::String(api_key.trim().to_string()));
                m.insert("query".to_string(), JsonValue::String(q.to_string()));
                m.insert("max_results".to_string(), JsonValue::Number(limit as f64));
                Ok(SearchHttpPlan {
                    engine_name: "tavily".to_string(),
                    method: "POST".to_string(),
                    url: "https://api.tavily.com/search".to_string(),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    body: Some(JsonValue::Object(m).to_compact_string()),
                })
            }
            SearchEngine::Perplexity { api_key } => {
                let mut m = BTreeMap::new();
                m.insert("model".to_string(), JsonValue::String("sonar".to_string()));
                m.insert("query".to_string(), JsonValue::String(q.to_string()));
                Ok(SearchHttpPlan {
                    engine_name: "perplexity".to_string(),
                    method: "POST".to_string(),
                    url: "https://api.perplexity.ai/chat/completions".to_string(),
                    headers: vec![
                        ("Content-Type".to_string(), "application/json".to_string()),
                        ("Authorization".to_string(), format!("Bearer {}", api_key.trim())),
                    ],
                    body: Some(JsonValue::Object(m).to_compact_string()),
                })
            }
            SearchEngine::SearXng { base_url } => Ok(SearchHttpPlan {
                engine_name: "searxng".to_string(),
                method: "GET".to_string(),
                url: format!("{}/search?q={}&format=json", base_url.trim_end_matches('/'), encoded),
                headers: vec![("Accept".to_string(), "application/json".to_string())],
                body: None,
            }),
            SearchEngine::Gemini { api_key } => Ok(SearchHttpPlan {
                engine_name: "gemini-search".to_string(),
                method: "POST".to_string(),
                url: format!(
                    "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={}",
                    api_key.trim()
                ),
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: Some(format!(r#"{{"contents":[{{"parts":[{{"text":"{}"}}]}}]}}"#, q.replace('"', "\\\""))),
            }),
            SearchEngine::Grok { api_key } => Ok(SearchHttpPlan {
                engine_name: "grok-search".to_string(),
                method: "POST".to_string(),
                url: "https://api.x.ai/v1/chat/completions".to_string(),
                headers: vec![
                    ("Content-Type".to_string(), "application/json".to_string()),
                    ("Authorization".to_string(), format!("Bearer {}", api_key.trim())),
                ],
                body: Some(format!(r#"{{"model":"grok-3-mini","messages":[{{"role":"user","content":"{}"}}]}}"#, q.replace('"', "\\\""))),
            }),
            SearchEngine::OllamaWebSearch { base_url } => Ok(SearchHttpPlan {
                engine_name: "ollama-web-search".to_string(),
                method: "POST".to_string(),
                url: format!("{}/api/web_search", base_url.trim_end_matches('/')),
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: Some(format!(r#"{{"query":"{}","max_results":{}}}"#, q.replace('"', "\\\""), limit)),
            }),
        }
    }

    /// Selects the best configured search engine from env vars, falling back to free DuckDuckGo.
    pub fn from_env() -> Self {
        if let Ok(u) = std::env::var("SEARXNG_URL") {
            if !u.trim().is_empty() {
                return SearchEngine::SearXng { base_url: u };
            }
        }
        if let Ok(k) = std::env::var("BRAVE_API_KEY") {
            if !k.trim().is_empty() {
                return SearchEngine::Brave { api_key: k };
            }
        }
        if let Ok(k) = std::env::var("TAVILY_API_KEY") {
            if !k.trim().is_empty() {
                return SearchEngine::Tavily { api_key: k };
            }
        }
        if let Ok(k) = std::env::var("PERPLEXITY_API_KEY") {
            if !k.trim().is_empty() {
                return SearchEngine::Perplexity { api_key: k };
            }
        }
        SearchEngine::DuckDuckGo
    }

    /// Executes the search via `curl -K -` (URL, headers, and body passed over stdin so API keys
    /// never appear in `ps aux`).
    pub fn execute(&self, query: &str, max_results: u8) -> Result<String, String> {
        let plan = self.plan(query, max_results)?;
        let esc = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"");
        let mut cfg = String::new();
        cfg.push_str(&format!("url = \"{}\"\n", esc(&plan.url)));
        cfg.push_str(&format!("request = \"{}\"\n", esc(&plan.method)));
        cfg.push_str("max-time = 20\n");
        for (k, v) in &plan.headers {
            cfg.push_str(&format!("header = \"{}: {}\"\n", esc(k), esc(v)));
        }
        if let Some(body) = &plan.body {
            cfg.push_str(&format!("data-raw = \"{}\"\n", esc(body)));
        }

        let mut child = Command::new("curl")
            .args(["-fsS", "-K", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("search '{}' curl spawn failed: {}", plan.engine_name, e))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cfg.as_bytes());
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("search '{}' curl failed: {}", plan.engine_name, e))?;
        if !out.status.success() {
            return Err(format!(
                "search '{}' HTTP error: {}",
                plan.engine_name,
                redact_secrets(&String::from_utf8_lossy(&out.stderr))
            ));
        }
        Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)))
    }
}

/// Gmail PubSub push notification envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GmailPubSubTrigger {
    pub subscription: String,
    pub message_id: String,
    pub data_base64: String,
}

pub fn parse_gmail_pubsub_webhook(raw_json: &str) -> Result<GmailPubSubTrigger, String> {
    let val = parse_json(raw_json).map_err(|e| format!("pubsub JSON error: {}", e))?;
    let subscription = val
        .get("subscription")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let msg = val
        .get("message")
        .ok_or_else(|| "pubsub payload missing 'message' object".to_string())?;
    let message_id = msg
        .get("messageId")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let data_base64 = msg
        .get("data")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    if message_id.is_empty() {
        return Err("pubsub message missing messageId".to_string());
    }
    Ok(GmailPubSubTrigger {
        subscription,
        message_id,
        data_base64,
    })
}

/// IMAP polling trigger configuration (e.g. `imaps://imap.gmail.com:993`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapTriggerConfig {
    pub host: String,
    pub port: u16,
    pub mailbox: String,
    pub poll_interval_secs: u64,
    pub subject_filter: Option<String>,
}

impl ImapTriggerConfig {
    pub fn curl_list_url(&self) -> String {
        format!("imaps://{}:{}/{}/", self.host.trim(), self.port, self.mailbox.trim())
    }
}

fn url_encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_all_10_search_plans_and_parses_email_triggers() {
        let engines = vec![
            SearchEngine::Brave { api_key: "k".into() },
            SearchEngine::DuckDuckGo,
            SearchEngine::Exa { api_key: "k".into() },
            SearchEngine::Firecrawl { api_key: "k".into() },
            SearchEngine::Tavily { api_key: "k".into() },
            SearchEngine::Perplexity { api_key: "k".into() },
            SearchEngine::SearXng { base_url: "http://127.0.0.1:8080".into() },
            SearchEngine::Gemini { api_key: "k".into() },
            SearchEngine::Grok { api_key: "k".into() },
            SearchEngine::OllamaWebSearch { base_url: "http://127.0.0.1:11434".into() },
        ];
        assert_eq!(engines.len(), 10);
        for eng in engines {
            let plan = eng.plan("rust agent", 5).unwrap();
            assert!(!plan.url.is_empty());
        }

        let ps = parse_gmail_pubsub_webhook(
            r#"{"subscription":"projects/p/subscriptions/gmail","message":{"messageId":"m-1","data":"eyJoaXN0b3J5SWQiOjEyM30="}}"#,
        )
        .unwrap();
        assert_eq!(ps.message_id, "m-1");

        let imap = ImapTriggerConfig {
            host: "imap.gmail.com".into(),
            port: 993,
            mailbox: "INBOX".into(),
            poll_interval_secs: 60,
            subject_filter: Some("Invoice".into()),
        };
        assert_eq!(imap.curl_list_url(), "imaps://imap.gmail.com:993/INBOX/");
    }
}
