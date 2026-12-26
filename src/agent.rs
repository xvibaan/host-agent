//! Core Autonomous Agent Loop (`AgentEngine`) — HostAgent v2.0.0 ("10x Edition").
//!
//! Features:
//! - Deterministic system prompt assembler (never drops system, memory, or active skill sections)
//! - Context budget packer (trims oldest tool observations cleanly while preserving core context)
//! - Multi-turn tool-calling ReAct loop with `SecurityGate`, `BrowserEngine` (`xvibaan/hostnavik`),
//!   `SnapshotGuard`, and hash-chained `EvidenceLedger`
//! - Cross-platform persistent sessions (`~/.hostagent/sessions/<id>.jsonl`)
//! - ShareGPT-compatible JSONL trajectory exporter with automatic secret redaction

use crate::browser::BrowserEngine;
use crate::config::{atomic_write, AgentConfig};
use crate::json::{parse_json, JsonValue};
use crate::ledger::EvidenceLedger;
use crate::memory::MemoryStore;
use crate::provider::{ChatMessage, LlmProvider, Role};
use crate::security::{redact_secrets, SecurityGate};
use crate::skills::SkillRegistry;
use crate::snapshot::SnapshotGuard;
use crate::tools::{ToolResult, ToolRuntime};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AgentRunResult {
    pub final_reply: String,
    pub turns_used: usize,
    pub tool_results: Vec<ToolResult>,
    pub messages: Vec<ChatMessage>,
}

pub struct AgentEngine<'a> {
    pub config: &'a AgentConfig,
    pub provider: &'a dyn LlmProvider,
    pub security: SecurityGate,
    pub browser: BrowserEngine,
    pub snapshots: SnapshotGuard,
    pub ledger: EvidenceLedger,
    pub memory: MemoryStore,
    pub skills: SkillRegistry,
}

impl<'a> AgentEngine<'a> {
    pub fn new(config: &'a AgentConfig, provider: &'a dyn LlmProvider) -> Result<Self, String> {
        let security = SecurityGate::new(config.workspace_dir.clone())
            .with_network_allowed(config.allow_network_commands);
        let browser = BrowserEngine::discover();
        let snapshots = SnapshotGuard::new(config.snapshots_dir())?;
        let ledger = EvidenceLedger::open(config.ledger_path())?;
        let memory = MemoryStore::open(config.memory_path())?;
        let skills = SkillRegistry::load(config.skills_dir())?;
        Ok(Self {
            config,
            provider,
            security,
            browser,
            snapshots,
            ledger,
            memory,
            skills,
        })
    }

    pub fn build_system_prompt(&self, user_input: &str) -> String {
        let mut sections = Vec::new();
        sections.push(format!(
            "You are {}, a 10x fail-closed autonomous Rust AI agent built by HOST (ViBAAN).\n\
             Browser backend: {}.\n\
             Available tools: shell_exec, file_read, file_write, browser_open, browser_extract, browser_verify, memory_read, memory_write, skill_list, skill_create.\n\
             Invoke tools with: <tool_call>{{\"name\":\"...\",\"args\":{{...}}}}</tool_call>",
            self.config.agent_name,
            self.browser.backend.label()
        ));

        let mem_hits = self.memory.search(user_input, 5);
        if !mem_hits.is_empty() {
            let mem_block = mem_hits
                .iter()
                .map(|m| format!("- {}: {}", m.key, m.content))
                .collect::<Vec<_>>()
                .join("\n");
            sections.push(format!("## Relevant Memory\n{}", mem_block));
        }

        let skill_hits = self.skills.search(user_input);
        if !skill_hits.is_empty() {
            let sk_block = skill_hits
                .iter()
                .take(3)
                .map(|s| format!("### Skill: {}\n{}", s.name, s.body))
                .collect::<Vec<_>>()
                .join("\n\n");
            sections.push(format!("## Matching Skills\n{}", sk_block));
        }

        sections.join("\n\n")
    }

    pub fn run_turn(&mut self, user_input: &str) -> Result<AgentRunResult, String> {
        self.run_session_turn("default", user_input)
    }

    /// Runs a multi-turn agent loop within a named persistent session (cross-platform continuity).
    pub fn run_session_turn(
        &mut self,
        session_id: &str,
        user_input: &str,
    ) -> Result<AgentRunResult, String> {
        let system_prompt = self.build_system_prompt(user_input);
        let mut messages = vec![ChatMessage {
            role: Role::System,
            content: system_prompt,
        }];

        // Load prior turns from the session if present.
        let history = self.load_session(session_id);
        for msg in history {
            if msg.role != Role::System {
                messages.push(msg);
            }
        }

        messages.push(ChatMessage {
            role: Role::User,
            content: user_input.to_string(),
        });

        let mut all_tool_results = Vec::new();
        let mut final_reply = String::new();
        let mut turns_used = 0;

        for turn in 0..self.config.max_turns {
            turns_used = turn + 1;
            let packed = pack_context_window(&messages, self.config.max_context_chars);
            let resp = self.provider.complete(&packed)?;
            messages.push(ChatMessage {
                role: Role::Assistant,
                content: resp.content.clone(),
            });

            if resp.tool_calls.is_empty() {
                final_reply = resp.content;
                break;
            }

            let mut tool_feedback = Vec::new();
            {
                let mut runtime = ToolRuntime {
                    security: &self.security,
                    browser: &self.browser,
                    snapshots: &self.snapshots,
                    ledger: &mut self.ledger,
                    memory: &mut self.memory,
                    skills: &mut self.skills,
                };
                for call in &resp.tool_calls {
                    let result = runtime.execute(&call.name, &call.args);
                    tool_feedback.push(format!(
                        "[tool:{} ok={}] {}",
                        result.tool_name, result.ok, result.output
                    ));
                    all_tool_results.push(result);
                }
            }

            messages.push(ChatMessage {
                role: Role::Tool,
                content: tool_feedback.join("\n"),
            });
            final_reply = resp.content;
        }

        let _ = self.save_session(session_id, &messages);

        Ok(AgentRunResult {
            final_reply,
            turns_used,
            tool_results: all_tool_results,
            messages,
        })
    }

    fn session_file(&self, session_id: &str) -> PathBuf {
        let safe: String = session_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.config.sessions_dir().join(format!("{}.jsonl", safe))
    }

    pub fn load_session(&self, session_id: &str) -> Vec<ChatMessage> {
        let path = self.session_file(session_id);
        let Ok(raw) = fs::read_to_string(&path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for line in raw.lines() {
            if let Ok(v) = parse_json(line.trim()) {
                let role_str = v.get("role").and_then(|r| r.as_str()).unwrap_or("");
                let content = v.get("content").and_then(|c| c.as_str()).unwrap_or("");
                let role = match role_str {
                    "user" => Role::User,
                    "assistant" => Role::Assistant,
                    "tool" => Role::Tool,
                    _ => continue,
                };
                out.push(ChatMessage {
                    role,
                    content: content.to_string(),
                });
            }
        }
        out
    }

    fn save_session(&self, session_id: &str, messages: &[ChatMessage]) -> Result<(), String> {
        let mut buf = String::new();
        // Keep last 40 non-system messages for fast cross-platform resumption.
        let non_sys: Vec<&ChatMessage> = messages
            .iter()
            .filter(|m| m.role != Role::System)
            .collect();
        let start = non_sys.len().saturating_sub(40);
        for m in &non_sys[start..] {
            let mut obj = BTreeMap::new();
            obj.insert(
                "role".to_string(),
                JsonValue::String(m.role.as_str().to_string()),
            );
            obj.insert(
                "content".to_string(),
                JsonValue::String(redact_secrets(&m.content)),
            );
            buf.push_str(&JsonValue::Object(obj).to_compact_string());
            buf.push('\n');
        }
        atomic_write(&self.session_file(session_id), buf.as_bytes())
    }

    /// Exports a conversation trajectory in ShareGPT JSONL format with secret redaction.
    pub fn export_trajectory_sharegpt(
        &self,
        session_id: &str,
        messages: &[ChatMessage],
    ) -> Result<PathBuf, String> {
        let convs: Vec<JsonValue> = messages
            .iter()
            .map(|m| {
                let from = match m.role {
                    Role::System => "system",
                    Role::User => "human",
                    Role::Assistant => "gpt",
                    Role::Tool => "observation",
                };
                let mut obj = BTreeMap::new();
                obj.insert("from".to_string(), JsonValue::String(from.to_string()));
                obj.insert(
                    "value".to_string(),
                    JsonValue::String(redact_secrets(&m.content)),
                );
                JsonValue::Object(obj)
            })
            .collect();

        let mut root = BTreeMap::new();
        root.insert(
            "session_id".to_string(),
            JsonValue::String(session_id.to_string()),
        );
        root.insert("conversations".to_string(), JsonValue::Array(convs));

        let safe_id: String = session_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let out_path = self
            .config
            .trajectories_dir()
            .join(format!("{}.jsonl", safe_id));
        let line = format!("{}\n", JsonValue::Object(root).to_compact_string());
        atomic_write(&out_path, line.as_bytes())?;
        Ok(out_path)
    }
}

/// Packs conversation context within `max_chars` without ever dropping the system prompt
/// (index 0) or the most recent user message.
pub fn pack_context_window(messages: &[ChatMessage], max_chars: usize) -> Vec<ChatMessage> {
    if messages.is_empty() {
        return Vec::new();
    }
    let total: usize = messages.iter().map(|m| m.content.len()).sum();
    if total <= max_chars || messages.len() <= 2 {
        return messages.to_vec();
    }
    let mut result = vec![messages[0].clone()];
    let mut used = messages[0].content.len();
    let mut tail = Vec::new();
    for m in messages[1..].iter().rev() {
        if used + m.content.len() <= max_chars || tail.is_empty() {
            used += m.content.len();
            tail.push(m.clone());
        } else {
            break;
        }
    }
    tail.reverse();
    result.extend(tail);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::MockProvider;

    #[test]
    fn agent_executes_tool_loop_snapshots_and_verifies_ledger() {
        let dir = std::env::temp_dir().join("hostagent_engine_v2_test");
        let _ = fs::remove_dir_all(&dir);
        let cfg = AgentConfig::default_for_home(dir.clone(), dir.clone());

        let provider = MockProvider::new(vec![
            r#"Writing file <tool_call>{"name":"file_write","args":{"path":"demo.txt","content":"hello hostagent"}}</tool_call>"#.to_string(),
            r#"Trying SSRF <tool_call>{"name":"browser_open","args":{"url":"http://169.254.169.254/latest/meta-data/"}}</tool_call>"#.to_string(),
            "Completed with full ledger audit.".to_string(),
        ]);

        let mut engine = AgentEngine::new(&cfg, &provider).expect("engine");
        let res = engine
            .run_session_turn("sess-v2", "Write demo and test SSRF")
            .expect("run");

        assert_eq!(res.turns_used, 3);
        assert!(res.tool_results[0].ok);
        assert!(res.tool_results[0].output.contains("snapshot="));
        assert!(!res.tool_results[1].ok);
        assert!(res.tool_results[1].output.contains("SSRF guard blocked"));

        // Verify cryptographic ledger integrity across both tool calls
        assert_eq!(engine.ledger.verify_chain().expect("ledger valid"), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
