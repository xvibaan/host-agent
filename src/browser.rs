//! Multi-Engine Browser & Web Automation Router:
//! 1. `xvibaan/hostnavik` (MCP JSON-RPC `HOSTNAVIK_MCP_URL` or CLI `HOSTNAVIK_BIN` / `hostnavik`) — #1 default
//! 2. **Playwright** (`PLAYWRIGHT_BIN` / `playwright` / `npx playwright`) — Chromium/Firefox/WebKit automation
//! 3. SSRF-hardened read-only `curl` fetch fallback
//!
//! Every engine is protected by the exact same fail-closed SSRF URL validator.

use crate::json::JsonValue;
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

pub const HOSTNAVIK_REPO: &str = "https://github.com/xvibaan/hostnavik";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserBackend {
    HostNavikMcp(String),
    HostNavikCli(PathBuf),
    PlaywrightCli(PathBuf),
    PlaywrightNpx(PathBuf),
    CurlReadOnly,
}

impl BrowserBackend {
    pub fn label(&self) -> String {
        match self {
            BrowserBackend::HostNavikMcp(url) => format!("xvibaan/hostnavik MCP ({})", url),
            BrowserBackend::HostNavikCli(p) => format!("xvibaan/hostnavik CLI ({})", p.display()),
            BrowserBackend::PlaywrightCli(p) => format!("Playwright CLI ({})", p.display()),
            BrowserBackend::PlaywrightNpx(p) => format!("Playwright via npx ({})", p.display()),
            BrowserBackend::CurlReadOnly => format!(
                "curl-readonly-fallback (install {} or Playwright)",
                HOSTNAVIK_REPO
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BrowserEngine {
    pub backend: BrowserBackend,
}

impl BrowserEngine {
    /// Auto-discovers in priority order: `xvibaan/hostnavik` -> `Playwright` -> read-only `curl`.
    pub fn discover() -> Self {
        if let Some(b) = Self::discover_hostnavik() {
            return Self { backend: b };
        }
        if let Some(b) = Self::discover_playwright() {
            return Self { backend: b };
        }
        Self {
            backend: BrowserBackend::CurlReadOnly,
        }
    }

    /// Explicitly selects an engine: `"auto"`, `"hostnavik"`, `"playwright"`, or `"curl"`.
    pub fn select(engine_name: &str) -> Result<Self, String> {
        match engine_name.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(Self::discover()),
            "hostnavik" => Self::discover_hostnavik()
                .map(|b| Self { backend: b })
                .ok_or_else(|| {
                    format!(
                        "HostNavik not found on PATH (set HOSTNAVIK_BIN or HOSTNAVIK_MCP_URL; repo: {})",
                        HOSTNAVIK_REPO
                    )
                }),
            "playwright" => Self::discover_playwright()
                .map(|b| Self { backend: b })
                .ok_or_else(|| {
                    "Playwright not found on PATH (install `playwright` or Node `npx playwright`, or set PLAYWRIGHT_BIN)"
                        .to_string()
                }),
            "curl" => Ok(Self {
                backend: BrowserBackend::CurlReadOnly,
            }),
            other => Err(format!(
                "unknown browser engine '{}' (expected auto|hostnavik|playwright|curl)",
                other
            )),
        }
    }

    pub fn discover_hostnavik() -> Option<BrowserBackend> {
        if let Ok(mcp_url) = std::env::var("HOSTNAVIK_MCP_URL") {
            let trimmed = mcp_url.trim();
            if !trimmed.is_empty()
                && (trimmed.starts_with("http://127.0.0.1")
                    || trimmed.starts_with("http://localhost"))
            {
                return Some(BrowserBackend::HostNavikMcp(trimmed.to_string()));
            }
        }
        find_binary("HOSTNAVIK_BIN", "hostnavik").map(BrowserBackend::HostNavikCli)
    }

    pub fn discover_playwright() -> Option<BrowserBackend> {
        if let Some(p) = find_binary("PLAYWRIGHT_BIN", "playwright") {
            return Some(BrowserBackend::PlaywrightCli(p));
        }
        find_binary("NPX_BIN", "npx").map(BrowserBackend::PlaywrightNpx)
    }

    pub fn with_backend(backend: BrowserBackend) -> Self {
        Self { backend }
    }

    /// Lists status of all supported browser engines.
    pub fn all_engines_status() -> Vec<(&'static str, String)> {
        vec![
            (
                "hostnavik",
                Self::discover_hostnavik()
                    .map(|b| format!("READY ({})", b.label()))
                    .unwrap_or_else(|| format!("NOT INSTALLED ({})", HOSTNAVIK_REPO)),
            ),
            (
                "playwright",
                Self::discover_playwright()
                    .map(|b| format!("READY ({})", b.label()))
                    .unwrap_or_else(|| "NOT INSTALLED (`npm i -D playwright` / `pip install playwright`)".to_string()),
            ),
            ("curl", "READY (SSRF-guarded read-only fallback)".to_string()),
        ]
    }

    /// Strict SSRF URL guard: allows only public `http://` or `https://` targets.
    pub fn validate_url(raw_url: &str) -> Result<String, String> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() || trimmed.len() > 2048 {
            return Err("URL empty or exceeds 2048 bytes".to_string());
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("URL contains whitespace or control characters".to_string());
        }
        let lower = trimmed.to_ascii_lowercase();
        let rest = if let Some(r) = lower.strip_prefix("https://") {
            r
        } else if let Some(r) = lower.strip_prefix("http://") {
            r
        } else {
            return Err(format!("blocked non-HTTP(S) scheme in URL: '{}'", trimmed));
        };

        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return Err("blocked embedded credentials in URL authority".to_string());
        }
        let host = if authority.starts_with('[') {
            authority
                .split(']')
                .next()
                .unwrap_or("")
                .trim_start_matches('[')
        } else {
            authority.split(':').next().unwrap_or("")
        };

        if host.is_empty() {
            return Err("URL missing host".to_string());
        }

        if is_ssrf_blocked_host(host) {
            return Err(format!(
                "SSRF guard blocked private/loopback/metadata host: '{}'",
                host
            ));
        }
        Ok(trimmed.to_string())
    }

    /// Builds a JSON-RPC 2.0 MCP tool call payload for HostNavik's MCP server.
    pub fn build_hostnavik_mcp_payload(action: &str, url: &str) -> String {
        let mut args = BTreeMap::new();
        args.insert("url".to_string(), JsonValue::String(url.to_string()));
        let mut params = BTreeMap::new();
        params.insert(
            "name".to_string(),
            JsonValue::String(format!("hostnavik_{}", action)),
        );
        params.insert("arguments".to_string(), JsonValue::Object(args));

        let mut rpc = BTreeMap::new();
        rpc.insert("jsonrpc".to_string(), JsonValue::String("2.0".to_string()));
        rpc.insert("id".to_string(), JsonValue::Number(1.0));
        rpc.insert(
            "method".to_string(),
            JsonValue::String("tools/call".to_string()),
        );
        rpc.insert("params".to_string(), JsonValue::Object(params));
        JsonValue::Object(rpc).to_compact_string()
    }

    /// Builds deterministic Playwright CLI argv for `screenshot`, `pdf`, `open`, or `extract`.
    pub fn build_playwright_args(action: &str, url: &str) -> Result<Vec<String>, String> {
        let clean_url = Self::validate_url(url)?;
        match action {
            "screenshot" => Ok(vec![
                "screenshot".to_string(),
                "--browser=chromium".to_string(),
                clean_url,
                "hostagent_screenshot.png".to_string(),
            ]),
            "pdf" => Ok(vec![
                "pdf".to_string(),
                "--browser=chromium".to_string(),
                clean_url,
                "hostagent_page.pdf".to_string(),
            ]),
            "open" | "verify" => Ok(vec![
                "open".to_string(),
                "--browser=chromium".to_string(),
                clean_url,
            ]),
            other => Err(format!(
                "Playwright CLI supports open|verify|screenshot|pdf (got '{}')",
                other
            )),
        }
    }

    /// Executes a browser action via `xvibaan/hostnavik`, `Playwright`, or read-only `curl`.
    pub fn browse(&self, action: &str, raw_url: &str) -> Result<String, String> {
        let url = Self::validate_url(raw_url)?;
        match &self.backend {
            BrowserBackend::HostNavikMcp(mcp_url) => {
                let body = Self::build_hostnavik_mcp_payload(action, &url);
                let out = Command::new("curl")
                    .args([
                        "-fsS",
                        "--max-time",
                        "20",
                        "-X",
                        "POST",
                        "-H",
                        "Content-Type: application/json",
                        "-d",
                        &body,
                        mcp_url,
                    ])
                    .output()
                    .map_err(|e| format!("HostNavik MCP call failed: {}", e))?;
                format_cmd_output("xvibaan/hostnavik-mcp", out)
            }
            BrowserBackend::HostNavikCli(bin) => {
                let out = Command::new(bin)
                    .args([action, &url])
                    .output()
                    .map_err(|e| {
                        format!(
                            "failed to invoke xvibaan/hostnavik ({}): {}",
                            HOSTNAVIK_REPO, e
                        )
                    })?;
                format_cmd_output("xvibaan/hostnavik", out)
            }
            BrowserBackend::PlaywrightCli(bin) => {
                let pw_args = Self::build_playwright_args(action, &url)?;
                let out = Command::new(bin)
                    .args(&pw_args)
                    .output()
                    .map_err(|e| format!("failed to invoke Playwright CLI: {}", e))?;
                format_cmd_output("playwright-cli", out)
            }
            BrowserBackend::PlaywrightNpx(npx_bin) => {
                let mut pw_args = vec!["--no-install".to_string(), "playwright".to_string()];
                pw_args.extend(Self::build_playwright_args(action, &url)?);
                let out = Command::new(npx_bin)
                    .args(&pw_args)
                    .output()
                    .map_err(|e| format!("failed to invoke Playwright via npx: {}", e))?;
                format_cmd_output("playwright-npx", out)
            }
            BrowserBackend::CurlReadOnly => {
                if !matches!(action, "open" | "extract" | "fetch" | "verify") {
                    return Err(format!(
                        "action '{}' requires xvibaan/hostnavik ({}) or Playwright on PATH",
                        action, HOSTNAVIK_REPO
                    ));
                }
                let out = Command::new("curl")
                    .args([
                        "-fsSL",
                        "--max-time",
                        "15",
                        "--max-filesize",
                        "524288",
                        "--proto",
                        "=http,https",
                        &url,
                    ])
                    .output()
                    .map_err(|e| format!("curl fetch failed: {}", e))?;
                format_cmd_output("curl-readonly", out)
            }
        }
    }
}

fn format_cmd_output(source: &str, out: std::process::Output) -> Result<String, String> {
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{} exited with error: {}", source, redact_secrets(&err)));
    }
    if text.len() > 16_384 {
        truncate_utf8_bytes(&mut text, 16_384);
        text.push_str("\n...[truncated]");
    }
    Ok(redact_secrets(&text))
}

fn find_binary(env_var: &str, bin_name: &str) -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var(env_var) {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return Some(p);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
        let exe_candidate = dir.join(format!("{}.exe", bin_name));
        if exe_candidate.is_file() {
            return Some(exe_candidate);
        }
    }
    None
}

fn is_ssrf_blocked_host(host: &str) -> bool {
    if matches!(
        host,
        "localhost"
            | "localhost.localdomain"
            | "0.0.0.0"
            | "::1"
            | "::"
            | "metadata.google.internal"
    ) || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return true;
    }

    let octets: Vec<u8> = host.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if octets.len() == 4 {
        let [a, b, _, _] = [octets[0], octets[1], octets[2], octets[3]];
        if a == 0
            || a == 10
            || a == 127
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || (a == 100 && (64..=127).contains(&b))
        {
            return true;
        }
    }

    if host.starts_with("fc") || host.starts_with("fd") || host.starts_with("fe80") {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard_blocks_private_and_metadata_urls() {
        assert!(BrowserEngine::validate_url("https://github.com/xvibaan/hostnavik").is_ok());
        assert!(BrowserEngine::validate_url("http://127.0.0.1:8080/admin").is_err());
        assert!(BrowserEngine::validate_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(BrowserEngine::validate_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn builds_hostnavik_mcp_and_playwright_args() {
        let payload = BrowserEngine::build_hostnavik_mcp_payload(
            "extract",
            "https://github.com/xvibaan/hostnavik",
        );
        assert!(payload.contains("\"hostnavik_extract\""));

        let pw = BrowserEngine::build_playwright_args(
            "screenshot",
            "https://example.com",
        )
        .expect("playwright args");
        assert_eq!(pw[0], "screenshot");
        assert!(BrowserEngine::build_playwright_args("screenshot", "http://127.0.0.1").is_err());
    }
}

fn truncate_utf8_bytes(s: &mut String, max_bytes: usize) {
    if s.len() > max_bytes {
        let mut idx = max_bytes;
        while idx > 0 && !s.is_char_boundary(idx) {
            idx -= 1;
        }
        s.truncate(idx);
    }
}
