//! Browser & Web Automation Engine wired to `xvibaan/hostnavik` (HostNavik pure-Rust browser).
//!
//! Routing priority:
//! 1. `xvibaan/hostnavik` MCP HTTP endpoint (`HOSTNAVIK_MCP_URL`, e.g. `http://127.0.0.1:9222/mcp`)
//!    — invokes HostNavik's 20-tool MCP server directly over JSON-RPC.
//! 2. `xvibaan/hostnavik` local binary (`HOSTNAVIK_BIN` env or `hostnavik` on PATH)
//!    — delegates `open`, `extract`, `verify`, `screenshot`, `click`, `type` directly to HostNavik.
//! 3. SSRF-hardened read-only `curl` fetch fallback (when HostNavik is not installed yet).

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
    CurlReadOnly,
}

impl BrowserBackend {
    pub fn label(&self) -> String {
        match self {
            BrowserBackend::HostNavikMcp(url) => format!("xvibaan/hostnavik MCP ({})", url),
            BrowserBackend::HostNavikCli(p) => format!("xvibaan/hostnavik CLI ({})", p.display()),
            BrowserBackend::CurlReadOnly => {
                format!("curl-readonly-fallback (install {} for full HostNavik)", HOSTNAVIK_REPO)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct BrowserEngine {
    pub backend: BrowserBackend,
}

impl BrowserEngine {
    /// Auto-discovers `xvibaan/hostnavik` (MCP server first, then CLI binary), falling back
    /// to SSRF-hardened read-only `curl`.
    pub fn discover() -> Self {
        if let Ok(mcp_url) = std::env::var("HOSTNAVIK_MCP_URL") {
            let trimmed = mcp_url.trim();
            if !trimmed.is_empty()
                && (trimmed.starts_with("http://127.0.0.1")
                    || trimmed.starts_with("http://localhost"))
            {
                return Self {
                    backend: BrowserBackend::HostNavikMcp(trimmed.to_string()),
                };
            }
        }
        if let Some(p) = find_binary("HOSTNAVIK_BIN", "hostnavik") {
            return Self {
                backend: BrowserBackend::HostNavikCli(p),
            };
        }
        Self {
            backend: BrowserBackend::CurlReadOnly,
        }
    }

    pub fn with_backend(backend: BrowserBackend) -> Self {
        Self { backend }
    }

    /// Strict SSRF URL guard: allows only public `http://` or `https://` targets.
    /// Blocks `file://`, `gopher://`, `javascript:`, loopback, RFC-1918 private nets,
    /// and cloud metadata endpoints (`169.254.169.254`).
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

    /// Runs a browser action (`open`, `extract`, `verify`, `screenshot`, etc.) via `xvibaan/hostnavik`.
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
            BrowserBackend::CurlReadOnly => {
                if !matches!(action, "open" | "extract" | "fetch" | "verify") {
                    return Err(format!(
                        "action '{}' requires xvibaan/hostnavik ({}) binary on PATH or HOSTNAVIK_MCP_URL",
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
        text.truncate(16_384);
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
        assert!(BrowserEngine::validate_url("http://192.168.1.1/").is_err());
        assert!(BrowserEngine::validate_url("http://[::1]/").is_err());
        assert!(BrowserEngine::validate_url("file:///etc/passwd").is_err());
        assert!(BrowserEngine::validate_url("javascript:alert(1)").is_err());
        assert!(BrowserEngine::validate_url("https://user:pass@example.com").is_err());
    }

    #[test]
    fn builds_valid_hostnavik_mcp_jsonrpc() {
        let payload = BrowserEngine::build_hostnavik_mcp_payload(
            "extract",
            "https://github.com/xvibaan/hostnavik",
        );
        assert!(payload.contains("\"jsonrpc\":\"2.0\""));
        assert!(payload.contains("\"hostnavik_extract\""));
    }
}
