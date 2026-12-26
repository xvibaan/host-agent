//! Reverse MCP Server (`hostagent mcp-serve`) + A2A (Agent-to-Agent) & ACP Protocol.

use crate::config::AgentConfig;
use crate::json::{parse_json, JsonValue};
use crate::memory::MemoryStore;
use crate::skills::SkillRegistry;
use crate::vector_rag::{local_embed, VectorStore, DEFAULT_EMBED_DIM};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

pub fn handle_mcp_server_request(raw_json: &str, config: &AgentConfig) -> String {
    let Ok(req) = parse_json(raw_json) else {
        return jsonrpc_error(JsonValue::Null, -32700, "Parse error");
    };
    let id = req.get("id").cloned().unwrap_or(JsonValue::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

    match method {
        "initialize" => {
            let mut info = BTreeMap::new();
            info.insert("name".to_string(), JsonValue::String("hostagent-mcp-server".to_string()));
            info.insert("version".to_string(), JsonValue::String("6.0.0".to_string()));
            let mut caps = BTreeMap::new();
            caps.insert("tools".to_string(), JsonValue::Object(BTreeMap::new()));
            let mut res = BTreeMap::new();
            res.insert("protocolVersion".to_string(), JsonValue::String("2025-03-26".to_string()));
            res.insert("serverInfo".to_string(), JsonValue::Object(info));
            res.insert("capabilities".to_string(), JsonValue::Object(caps));
            jsonrpc_ok(id, JsonValue::Object(res))
        }
        "tools/list" => {
            let tools = vec![
                mcp_tool_def("hostagent_memory_search", "Search HostAgent persistent atomic memory"),
                mcp_tool_def("hostagent_rag_search", "Semantic cosine vector search in HostAgent RAG store"),
                mcp_tool_def("hostagent_skills_list", "List installed SKILL.md skills"),
                mcp_tool_def("hostagent_a2a_card", "Return HostAgent A2A /.well-known/agent.json card"),
            ];
            let mut res = BTreeMap::new();
            res.insert("tools".to_string(), JsonValue::Array(tools));
            jsonrpc_ok(id, JsonValue::Object(res))
        }
        "tools/call" => {
            let params = req.get("params");
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("");
            let args = params.and_then(|p| p.get("arguments"));
            let text_out = match name {
                "hostagent_memory_search" => {
                    let q = args.and_then(|a| a.get("query")).and_then(|s| s.as_str()).unwrap_or("");
                    match MemoryStore::open(config.memory_path()) {
                        Ok(store) => {
                            let hits = store.search(q, 5);
                            if hits.is_empty() {
                                "No memory matches.".to_string()
                            } else {
                                hits.iter()
                                    .map(|e| format!("[{}] {}", e.key, e.content))
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            }
                        }
                        Err(e) => format!("memory error: {}", e),
                    }
                }
                "hostagent_rag_search" => {
                    let q = args.and_then(|a| a.get("query")).and_then(|s| s.as_str()).unwrap_or("");
                    match VectorStore::open(config.home_dir.join("vectors").join("index.jsonl")) {
                        Ok(vs) => {
                            let qv = local_embed(q, DEFAULT_EMBED_DIM);
                            let hits = vs.search(&qv, 5);
                            if hits.is_empty() {
                                "No RAG matches.".to_string()
                            } else {
                                hits.iter()
                                    .map(|h| format!("[{}] ({:.3}) {}", h.id, h.score, h.text))
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            }
                        }
                        Err(e) => format!("rag error: {}", e),
                    }
                }
                "hostagent_skills_list" => match SkillRegistry::load(config.skills_dir()) {
                    Ok(reg) => reg
                        .list()
                        .iter()
                        .map(|s| format!("{}: {}", s.name, s.description))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    Err(e) => format!("skills error: {}", e),
                },
                "hostagent_a2a_card" => build_a2a_agent_card(config, "http://127.0.0.1:8788"),
                other => return jsonrpc_error(id, -32601, &format!("Unknown tool '{}'", other)),
            };

            let mut item = BTreeMap::new();
            item.insert("type".to_string(), JsonValue::String("text".to_string()));
            item.insert("text".to_string(), JsonValue::String(text_out));
            let mut res = BTreeMap::new();
            res.insert("content".to_string(), JsonValue::Array(vec![JsonValue::Object(item)]));
            jsonrpc_ok(id, JsonValue::Object(res))
        }
        "tasks/send" | "tasks/get" | "tasks/cancel" => {
            let task_id = req
                .get("params")
                .and_then(|p| p.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("task-default");
            let state = match method {
                "tasks/cancel" => "canceled",
                "tasks/get" => "completed",
                _ => "submitted",
            };
            let mut res = BTreeMap::new();
            res.insert("id".to_string(), JsonValue::String(task_id.to_string()));
            res.insert("status".to_string(), JsonValue::String(state.to_string()));
            res.insert("agent".to_string(), JsonValue::String(config.agent_name.clone()));
            jsonrpc_ok(id, JsonValue::Object(res))
        }
        _ => jsonrpc_error(id, -32601, &format!("Method not found: {}", method)),
    }
}

pub fn serve_mcp_stdio(config: &AgentConfig) -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| format!("mcp stdio read error: {}", e))?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = handle_mcp_server_request(&line, config);
        writeln!(stdout, "{}", resp).map_err(|e| format!("mcp stdio write error: {}", e))?;
        let _ = stdout.flush();
    }
    Ok(())
}

pub fn build_a2a_agent_card(config: &AgentConfig, base_url: &str) -> String {
    let mut card = BTreeMap::new();
    card.insert("name".to_string(), JsonValue::String(config.agent_name.clone()));
    card.insert("version".to_string(), JsonValue::String("6.0.0".to_string()));
    card.insert("protocol".to_string(), JsonValue::String("a2a/0.2+acp/1.0+mcp/2025-03-26".to_string()));
    card.insert("url".to_string(), JsonValue::String(base_url.to_string()));
    card.insert("provider".to_string(), JsonValue::String("HOST (ViBAAN / xvibaan)".to_string()));
    card.insert(
        "capabilities".to_string(),
        JsonValue::Array(vec![
            JsonValue::String("mcp-server".to_string()),
            JsonValue::String("a2a-tasks".to_string()),
            JsonValue::String("computer-use".to_string()),
            JsonValue::String("rag-vector-search".to_string()),
            JsonValue::String("hostnavik-browser".to_string()),
        ]),
    );
    JsonValue::Object(card).to_compact_string()
}

fn mcp_tool_def(name: &str, desc: &str) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("name".to_string(), JsonValue::String(name.to_string()));
    m.insert("description".to_string(), JsonValue::String(desc.to_string()));
    JsonValue::Object(m)
}

fn jsonrpc_ok(id: JsonValue, result: JsonValue) -> String {
    let mut m = BTreeMap::new();
    m.insert("jsonrpc".to_string(), JsonValue::String("2.0".to_string()));
    m.insert("id".to_string(), id);
    m.insert("result".to_string(), result);
    JsonValue::Object(m).to_compact_string()
}

fn jsonrpc_error(id: JsonValue, code: i32, msg: &str) -> String {
    let mut err = BTreeMap::new();
    err.insert("code".to_string(), JsonValue::Number(code as f64));
    err.insert("message".to_string(), JsonValue::String(msg.to_string()));
    let mut m = BTreeMap::new();
    m.insert("jsonrpc".to_string(), JsonValue::String("2.0".to_string()));
    m.insert("id".to_string(), id);
    m.insert("error".to_string(), JsonValue::Object(err));
    JsonValue::Object(m).to_compact_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_mcp_handles_initialize_tools_list_and_a2a_tasks() {
        let dir = std::env::temp_dir().join("hostagent_v6_rmcp");
        let cfg = AgentConfig::default_for_home(dir.clone(), dir);
        let init = handle_mcp_server_request(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#, &cfg);
        assert!(init.contains("hostagent-mcp-server"));

        let list = handle_mcp_server_request(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, &cfg);
        assert!(list.contains("hostagent_rag_search"));

        let a2a = handle_mcp_server_request(
            r#"{"jsonrpc":"2.0","id":3,"method":"tasks/send","params":{"id":"t-42"}}"#,
            &cfg,
        );
        assert!(a2a.contains("\"status\":\"submitted\""));

        let card = build_a2a_agent_card(&cfg, "http://127.0.0.1:8788");
        assert!(card.contains("a2a/0.2"));
    }
}
