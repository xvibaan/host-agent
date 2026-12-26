//! Built-in First-Party Integrations (zero external crates, direct `curl` argv transport).
//!
//! Includes ready-to-use adapters matching Hermes's official plugin ecosystem:
//! - GitHub REST API (issues, PRs, repo status)
//! - Home Assistant REST API (states & service calls)
//! - Spotify Web API (playback state / control)
//! - n8n Webhook Trigger (for WhatsApp / automation pipelines)
//! - Free Crypto/Market Quote Fetcher (Binance public ticker API)

use crate::json::JsonValue;
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedHttpCall {
    pub integration: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

/// Lists all built-in first-party integrations shipped inside the single HostAgent binary.
pub fn builtin_integrations() -> Vec<(&'static str, &'static str)> {
    vec![
        ("github", "GitHub Issues, PRs & repo automation (REST API / gh)"),
        ("home-assistant", "Home Assistant smart-home states & services"),
        ("spotify", "Spotify Web API playback & track control"),
        ("n8n-webhook", "Trigger self-hosted or cloud n8n automation workflows"),
        ("market-quote", "Free public crypto/market ticker quotes (Binance API)"),
        ("hostnavik", "Native xvibaan/hostnavik pure-Rust browser automation"),
    ]
}

pub fn prepare_github_issues(owner: &str, repo: &str, token: &str) -> Result<PreparedHttpCall, String> {
    if owner.trim().is_empty() || repo.trim().is_empty() {
        return Err("owner and repo are required".to_string());
    }
    let mut headers = vec![
        ("Accept".to_string(), "application/vnd.github+json".to_string()),
        ("User-Agent".to_string(), "HostAgent/3.0".to_string()),
    ];
    if !token.is_empty() {
        headers.push(("Authorization".to_string(), format!("Bearer {}", token)));
    }
    Ok(PreparedHttpCall {
        integration: "github".to_string(),
        method: "GET".to_string(),
        url: format!("https://api.github.com/repos/{}/{}/issues?state=open&per_page=10", owner.trim(), repo.trim()),
        headers,
        body: None,
    })
}

pub fn prepare_home_assistant_service(
    base_url: &str,
    token: &str,
    domain: &str,
    service: &str,
    entity_id: &str,
) -> Result<PreparedHttpCall, String> {
    if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
        return Err("Home Assistant base_url must start with http:// or https://".to_string());
    }
    if token.trim().is_empty() {
        return Err("Home Assistant long-lived access token required".to_string());
    }
    let mut body = BTreeMap::new();
    body.insert("entity_id".to_string(), JsonValue::String(entity_id.to_string()));
    Ok(PreparedHttpCall {
        integration: "home-assistant".to_string(),
        method: "POST".to_string(),
        url: format!(
            "{}/api/services/{}/{}",
            base_url.trim_end_matches('/'),
            domain.trim(),
            service.trim()
        ),
        headers: vec![
            ("Authorization".to_string(), format!("Bearer {}", token.trim())),
            ("Content-Type".to_string(), "application/json".to_string()),
        ],
        body: Some(JsonValue::Object(body).to_compact_string()),
    })
}

pub fn prepare_spotify_currently_playing(access_token: &str) -> Result<PreparedHttpCall, String> {
    if access_token.trim().is_empty() {
        return Err("Spotify OAuth access token required".to_string());
    }
    Ok(PreparedHttpCall {
        integration: "spotify".to_string(),
        method: "GET".to_string(),
        url: "https://api.spotify.com/v1/me/player/currently-playing".to_string(),
        headers: vec![("Authorization".to_string(), format!("Bearer {}", access_token.trim()))],
        body: None,
    })
}

pub fn prepare_n8n_webhook(webhook_url: &str, event: &str, payload: &str) -> Result<PreparedHttpCall, String> {
    if !webhook_url.starts_with("http://") && !webhook_url.starts_with("https://") {
        return Err("n8n webhook URL must start with http:// or https://".to_string());
    }
    let mut body = BTreeMap::new();
    body.insert("event".to_string(), JsonValue::String(event.to_string()));
    body.insert("payload".to_string(), JsonValue::String(redact_secrets(payload)));
    Ok(PreparedHttpCall {
        integration: "n8n-webhook".to_string(),
        method: "POST".to_string(),
        url: webhook_url.trim().to_string(),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: Some(JsonValue::Object(body).to_compact_string()),
    })
}

pub fn prepare_market_quote(symbol: &str) -> Result<PreparedHttpCall, String> {
    let clean: String = symbol
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if clean.len() < 4 || clean.len() > 16 {
        return Err("invalid market symbol (example: BTCUSDT, XAUUSDT)".to_string());
    }
    Ok(PreparedHttpCall {
        integration: "market-quote".to_string(),
        method: "GET".to_string(),
        url: format!("https://api.binance.com/api/v3/ticker/price?symbol={}", clean),
        headers: vec![("Accept".to_string(), "application/json".to_string())],
        body: None,
    })
}

pub fn execute_http_call(call: &PreparedHttpCall) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    cmd.args(["-fsS", "--max-time", "15", "-X", &call.method]);
    for (k, v) in &call.headers {
        cmd.arg("-H").arg(format!("{}: {}", k, v));
    }
    if let Some(body) = &call.body {
        cmd.arg("-d").arg(body);
    }
    cmd.arg(&call.url);

    let out = cmd
        .output()
        .map_err(|e| format!("integration '{}' curl failed: {}", call.integration, e))?;
    if !out.status.success() {
        return Err(format!(
            "integration '{}' HTTP error: {}",
            call.integration,
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepares_all_first_party_integrations() {
        let gh = prepare_github_issues("xvibaan", "hostnavik", "").unwrap();
        assert!(gh.url.contains("/repos/xvibaan/hostnavik/issues"));

        let ha = prepare_home_assistant_service(
            "http://192.168.1.50:8123",
            "tok",
            "light",
            "turn_on",
            "light.desk",
        )
        .unwrap();
        assert!(ha.url.ends_with("/api/services/light/turn_on"));

        let sp = prepare_spotify_currently_playing("tok").unwrap();
        assert!(sp.url.contains("spotify.com"));

        let n8n = prepare_n8n_webhook("http://127.0.0.1:5678/webhook/host", "ping", "ok").unwrap();
        assert_eq!(n8n.method, "POST");

        let q = prepare_market_quote("BTCUSDT").unwrap();
        assert!(q.url.contains("symbol=BTCUSDT"));
    }
}
