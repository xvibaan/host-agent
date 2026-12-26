//! Generic Model Context Protocol (MCP) Client Manager (P1).
//!
//! Manages up to `MAX_MCP_SERVERS` (6) configured MCP servers (GitHub, Fetch, Filesystem,
//! SQLite, HostNavik, Custom) over both Stdio and HTTP JSON-RPC 2.0 transports.

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub const MAX_MCP_SERVERS: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpTransport {
    Stdio { command: String, args: Vec<String> },
    Http { url: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerSpec {
    pub name: String,
    pub transport: McpTransport,
}

#[derive(Debug, Clone)]
pub struct McpRegistry {
    path: PathBuf,
    servers: BTreeMap<String, McpServerSpec>,
}

impl McpRegistry {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let mut servers = BTreeMap::new();
        if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            for line in raw.lines() {
                if let Ok(v) = parse_json(line.trim()) {
                    if let Some(spec) = spec_from_json(&v) {
                        servers.insert(spec.name.clone(), spec);
                    }
                }
            }
        }
        Ok(Self { path, servers })
    }

    pub fn register(&mut self, spec: McpServerSpec) -> Result<(), String> {
        if !self.servers.contains_key(&spec.name) && self.servers.len() >= MAX_MCP_SERVERS {
            return Err(format!(
                "MCP server limit reached (max {} active servers to keep RAM bounded)",
                MAX_MCP_SERVERS
            ));
        }
        if spec.name.trim().is_empty() {
            return Err("MCP server name cannot be empty".to_string());
        }
        self.servers.insert(spec.name.clone(), spec);
        self.flush()
    }

    pub fn list(&self) -> Vec<&McpServerSpec> {
        self.servers.values().collect()
    }

    pub fn get(&self, name: &str) -> Option<&McpServerSpec> {
        self.servers.get(name)
    }

    /// Calls an MCP tool (`tools/call`) on a registered server via Stdio or HTTP JSON-RPC 2.0.
    pub fn call_tool(
        &self,
        server_name: &str,
        tool_name: &str,
        arguments: BTreeMap<String, String>,
    ) -> Result<String, String> {
        let spec = self
            .servers
            .get(server_name)
            .ok_or_else(|| format!("MCP server '{}' not registered", server_name))?;
        let rpc_body = build_mcp_call_json(tool_name, &arguments);

        match &spec.transport {
            McpTransport::Http { url } => {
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
                        &rpc_body,
                        url,
                    ])
                    .output()
                    .map_err(|e| format!("MCP HTTP curl failed: {}", e))?;
                if !out.status.success() {
                    return Err(format!(
                        "MCP HTTP error: {}",
                        redact_secrets(&String::from_utf8_lossy(&out.stderr))
                    ));
                }
                Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)))
            }
            McpTransport::Stdio { command, args } => {
                let mut child = Command::new(command)
                    .args(args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("MCP stdio spawn '{}' failed: {}", command, e))?;
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(format!("{}\n", rpc_body).as_bytes());
                }
                let out = child
                    .wait_with_output()
                    .map_err(|e| format!("MCP stdio wait failed: {}", e))?;
                if !out.status.success() {
                    return Err(format!(
                        "MCP stdio error: {}",
                        redact_secrets(&String::from_utf8_lossy(&out.stderr))
                    ));
                }
                Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)))
            }
        }
    }

    fn flush(&self) -> Result<(), String> {
        let mut buf = String::new();
        for s in self.servers.values() {
            buf.push_str(&spec_to_json(s).to_compact_string());
            buf.push('\n');
        }
        atomic_write(&self.path, buf.as_bytes())
    }
}

pub fn build_mcp_call_json(tool_name: &str, arguments: &BTreeMap<String, String>) -> String {
    let mut arg_map = BTreeMap::new();
    for (k, v) in arguments {
        arg_map.insert(k.clone(), JsonValue::String(v.clone()));
    }
    let mut params = BTreeMap::new();
    params.insert("name".to_string(), JsonValue::String(tool_name.to_string()));
    params.insert("arguments".to_string(), JsonValue::Object(arg_map));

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

/// Default 5 starter MCP presets (GitHub, Fetch, Filesystem, SQLite, HostNavik).
pub fn default_mcp_presets() -> Vec<McpServerSpec> {
    vec![
        McpServerSpec {
            name: "hostnavik".to_string(),
            transport: McpTransport::Http {
                url: "http://127.0.0.1:9222/mcp".to_string(),
            },
        },
        McpServerSpec {
            name: "filesystem".to_string(),
            transport: McpTransport::Stdio {
                command: "npx".to_string(),
                args: vec!["-y".to_string(), "@modelcontextprotocol/server-filesystem".to_string(), ".".to_string()],
            },
        },
        McpServerSpec {
            name: "github".to_string(),
            transport: McpTransport::Stdio {
                command: "npx".to_string(),
                args: vec!["-y".to_string(), "@modelcontextprotocol/server-github".to_string()],
            },
        },
        McpServerSpec {
            name: "fetch".to_string(),
            transport: McpTransport::Stdio {
                command: "uvx".to_string(),
                args: vec!["mcp-server-fetch".to_string()],
            },
        },
        McpServerSpec {
            name: "sqlite".to_string(),
            transport: McpTransport::Stdio {
                command: "uvx".to_string(),
                args: vec!["mcp-server-sqlite".to_string()],
            },
        },
    ]
}

fn spec_to_json(s: &McpServerSpec) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("name".to_string(), JsonValue::String(s.name.clone()));
    match &s.transport {
        McpTransport::Http { url } => {
            m.insert("kind".to_string(), JsonValue::String("http".to_string()));
            m.insert("url".to_string(), JsonValue::String(url.clone()));
        }
        McpTransport::Stdio { command, args } => {
            m.insert("kind".to_string(), JsonValue::String("stdio".to_string()));
            m.insert("command".to_string(), JsonValue::String(command.clone()));
            m.insert(
                "args".to_string(),
                JsonValue::Array(args.iter().map(|a| JsonValue::String(a.clone())).collect()),
            );
        }
    }
    JsonValue::Object(m)
}

fn spec_from_json(v: &JsonValue) -> Option<McpServerSpec> {
    let name = v.get("name")?.as_str()?.to_string();
    let kind = v.get("kind")?.as_str()?;
    let transport = match kind {
        "http" => McpTransport::Http {
            url: v.get("url")?.as_str()?.to_string(),
        },
        "stdio" => McpTransport::Stdio {
            command: v.get("command")?.as_str()?.to_string(),
            args: v
                .get("args")
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default(),
        },
        _ => return None,
    };
    Some(McpServerSpec { name, transport })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_registry_enforces_max_6_servers() {
        let path = std::env::temp_dir().join("hostagent_mcp_test.jsonl");
        let _ = fs::remove_file(&path);
        let mut reg = McpRegistry::open(path.clone()).unwrap();
        for preset in default_mcp_presets() {
            reg.register(preset).unwrap();
        }
        assert_eq!(reg.list().len(), 5);
        reg.register(McpServerSpec {
            name: "s6".to_string(),
            transport: McpTransport::Http {
                url: "http://127.0.0.1:9999/mcp".to_string(),
            },
        })
        .unwrap();
        // 7th server rejected to bound RAM
        assert!(reg
            .register(McpServerSpec {
                name: "s7".to_string(),
                transport: McpTransport::Http {
                    url: "http://127.0.0.1:9998/mcp".to_string(),
                },
            })
            .is_err());

        let _ = fs::remove_file(&path);
    }
}
