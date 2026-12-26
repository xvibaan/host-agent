//! Generic Model Context Protocol (MCP) Client Manager (P1 — Hardened v7.1).
//!
//! Fixes:
//! - Proper JSON-RPC 2.0 `initialize` + `notifications/initialized` handshake before `tools/call`
//! - Line-based `BufReader::read_line` over stdio (never hangs via `wait_with_output()` on long-running MCP servers)
//! - Preserves typed JSON arguments (`BTreeMap<String, JsonValue>`) instead of forcing strings
//! - Correct `hostnavik` preset (`hostnavik mcp` over Stdio)

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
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

    /// Calls an MCP tool (`tools/call`) with typed JSON arguments (`JsonValue`), performing
    /// `initialize` + `notifications/initialized` handshake and line-based reads over Stdio
    /// so long-running MCP servers never hang.
    pub fn call_tool(
        &self,
        server_name: &str,
        tool_name: &str,
        arguments: BTreeMap<String, JsonValue>,
    ) -> Result<String, String> {
        let spec = self
            .servers
            .get(server_name)
            .ok_or_else(|| format!("MCP server '{}' not registered", server_name))?;
        let rpc_body = build_mcp_call_json(2, tool_name, &arguments);

        match &spec.transport {
            McpTransport::Http { url } => {
                let mut child = Command::new("curl")
                    .args(["-fsS", "--max-time", "30", "-X", "POST", "-H", "Content-Type: application/json", "--data-binary", "@-", url])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("MCP HTTP curl spawn failed: {}", e))?;
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(rpc_body.as_bytes());
                }
                let out = child
                    .wait_with_output()
                    .map_err(|e| format!("MCP HTTP curl wait failed: {}", e))?;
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
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| format!("MCP stdio spawn '{}' failed: {}", command, e))?;

                let mut stdin = child
                    .stdin
                    .take()
                    .ok_or_else(|| "MCP stdio failed to capture stdin".to_string())?;
                let stdout = child
                    .stdout
                    .take()
                    .ok_or_else(|| "MCP stdio failed to capture stdout".to_string())?;
                let mut reader = BufReader::new(stdout);

                // Step 1: MCP JSON-RPC `initialize` handshake
                let init_req = build_mcp_initialize_json(1);
                writeln!(stdin, "{}", init_req).map_err(|e| format!("MCP init write failed: {}", e))?;
                let _ = stdin.flush();

                let mut init_resp = String::new();
                let n1 = reader
                    .read_line(&mut init_resp)
                    .map_err(|e| format!("MCP init read failed: {}", e))?;
                if n1 == 0 {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("MCP stdio server closed before responding to initialize".to_string());
                }

                // Step 2: `notifications/initialized`
                let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#;
                writeln!(stdin, "{}", notif).map_err(|e| format!("MCP initialized notif failed: {}", e))?;

                // Step 3: `tools/call`
                writeln!(stdin, "{}", rpc_body).map_err(|e| format!("MCP tools/call write failed: {}", e))?;
                let _ = stdin.flush();

                // Read single JSON-RPC response line (never wait for long-running server to exit)
                let mut call_resp = String::new();
                let n2 = reader
                    .read_line(&mut call_resp)
                    .map_err(|e| format!("MCP tools/call read failed: {}", e))?;

                drop(stdin);
                let _ = child.kill();
                let _ = child.wait();

                if n2 == 0 {
                    return Err("MCP stdio server closed before returning tools/call response".to_string());
                }
                Ok(redact_secrets(call_resp.trim()))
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

pub fn build_mcp_initialize_json(id: i64) -> String {
    let mut client = BTreeMap::new();
    client.insert("name".to_string(), JsonValue::String("hostagent".to_string()));
    client.insert("version".to_string(), JsonValue::String("7.1.0".to_string()));
    let mut params = BTreeMap::new();
    params.insert("protocolVersion".to_string(), JsonValue::String("2025-03-26".to_string()));
    params.insert("capabilities".to_string(), JsonValue::Object(BTreeMap::new()));
    params.insert("clientInfo".to_string(), JsonValue::Object(client));
    let mut rpc = BTreeMap::new();
    rpc.insert("jsonrpc".to_string(), JsonValue::String("2.0".to_string()));
    rpc.insert("id".to_string(), JsonValue::Int(id));
    rpc.insert("method".to_string(), JsonValue::String("initialize".to_string()));
    rpc.insert("params".to_string(), JsonValue::Object(params));
    JsonValue::Object(rpc).to_compact_string()
}

pub fn build_mcp_call_json(
    id: i64,
    tool_name: &str,
    arguments: &BTreeMap<String, JsonValue>,
) -> String {
    let mut params = BTreeMap::new();
    params.insert("name".to_string(), JsonValue::String(tool_name.to_string()));
    params.insert("arguments".to_string(), JsonValue::Object(arguments.clone()));

    let mut rpc = BTreeMap::new();
    rpc.insert("jsonrpc".to_string(), JsonValue::String("2.0".to_string()));
    rpc.insert("id".to_string(), JsonValue::Int(id));
    rpc.insert(
        "method".to_string(),
        JsonValue::String("tools/call".to_string()),
    );
    rpc.insert("params".to_string(), JsonValue::Object(params));
    JsonValue::Object(rpc).to_compact_string()
}

/// Default 5 starter MCP presets (HostNavik stdio, Filesystem, GitHub, Fetch, SQLite).
pub fn default_mcp_presets() -> Vec<McpServerSpec> {
    vec![
        McpServerSpec {
            name: "hostnavik".to_string(),
            transport: McpTransport::Stdio {
                command: "hostnavik".to_string(),
                args: vec!["mcp".to_string()],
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
        "stdio" => {
            let command = v.get("command")?.as_str()?.to_string();
            let args = v
                .get("args")
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            McpTransport::Stdio { command, args }
        }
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
        let presets = default_mcp_presets();
        assert_eq!(
            presets[0].transport,
            McpTransport::Stdio {
                command: "hostnavik".to_string(),
                args: vec!["mcp".to_string()]
            }
        );
        for p in presets {
            reg.register(p).unwrap();
        }
        reg.register(McpServerSpec {
            name: "custom6".to_string(),
            transport: McpTransport::Http {
                url: "http://127.0.0.1:9999/mcp".to_string(),
            },
        })
        .unwrap();
        assert!(reg
            .register(McpServerSpec {
                name: "overflow7".to_string(),
                transport: McpTransport::Http {
                    url: "http://127.0.0.1:9998/mcp".to_string(),
                },
            })
            .is_err());

        let mut args = BTreeMap::new();
        args.insert("limit".to_string(), JsonValue::Int(10));
        args.insert("strict".to_string(), JsonValue::Bool(true));
        let json = build_mcp_call_json(2, "list_items", &args);
        assert!(json.contains("\"limit\":10"));
        assert!(json.contains("\"strict\":true"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn mcp_stdio_completes_handshake_without_hanging_on_long_running_server() {
        let path = std::env::temp_dir().join("hostagent_mcp_stdio_test.jsonl");
        let _ = fs::remove_file(&path);
        let mut reg = McpRegistry::open(path.clone()).unwrap();
        // Python one-liner mimicking a real long-running MCP stdio server (never exits on its own)
        reg.register(McpServerSpec {
            name: "mock-long-running".to_string(),
            transport: McpTransport::Stdio {
                command: "python3".to_string(),
                args: vec![
                    "-u".to_string(),
                    "-c".to_string(),
                    "import sys,json\nfor line in sys.stdin:\n  m=json.loads(line)\n  if m.get('method')=='initialize':\n    print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'ok':True}}),flush=True)\n  elif m.get('method')=='tools/call':\n    print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'limit':m['params']['arguments']['limit']}}),flush=True)\n".to_string(),
                ],
            },
        })
        .unwrap();

        let mut args = BTreeMap::new();
        args.insert("limit".to_string(), JsonValue::Int(42));
        let resp = reg.call_tool("mock-long-running", "demo", args).unwrap();
        assert!(resp.contains("\"limit\": 42") || resp.contains("\"limit\":42"));
        let _ = fs::remove_file(&path);
    }
}
