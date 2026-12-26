//! Core Autonomous Agent Loop (`AgentEngine`).
//!
//! Features:
//! - Deterministic system prompt assembler (never drops sections silently)
//! - Multi-turn tool-calling ReAct loop bounded by `max_turns`
//! - ShareGPT-compatible JSONL trajectory exporter with automatic secret redaction

use crate::config::{atomic_write, AgentConfig};
use crate::json::JsonValue;
use crate::memory::MemoryStore;
use crate::provider::{ChatMessage, LlmProvider, Role};
use crate::security::{redact_secrets, SecurityGate};
use crate::skills::SkillRegistry;
use crate::tools::{ToolResult, ToolRuntime};
use std::collections::BTreeMap;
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
    pub memory: MemoryStore,
    pub skills: SkillRegistry,
}

impl<'a> AgentEngine<'a> {
    pub fn new(config: &'a AgentConfig, provider: &'a dyn LlmProvider) -> Result<Self, String> {
        let security = SecurityGate::new(config.workspace_dir.clone())
            .with_network_allowed(config.allow_network_commands);
        let memory = MemoryStore::open(config.memory_path())?;
        let skills = SkillRegistry::load(config.skills_dir())?;
        Ok(Self {
            config,
            provider,
            security,
            memory,
            skills,
        })
    }

    /// Assembles the full system prompt without silently dropping memory or skill sections.
    pub fn build_system_prompt(&self, user_input: &str) -> String {
        let mut sections = Vec::new();
        sections.push(format!(
            "You are {}, a fail-closed autonomous Rust AI agent built by HOST.\n\
             Available tools: shell_exec, file_read, file_write, memory_read, memory_write, skill_list, skill_create.\n\
             Invoke tools with: <tool_call>{{\"name\":\"...\",\"args\":{{...}}}}</tool_call>",
            self.config.agent_name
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
        let system_prompt = self.build_system_prompt(user_input);
        let mut messages = vec![
            ChatMessage {
                role: Role::System,
                content: system_prompt,
            },
            ChatMessage {
                role: Role::User,
                content: user_input.to_string(),
            },
        ];

        let mut all_tool_results = Vec::new();
        let mut final_reply = String::new();
        let mut turns_used = 0;

        for turn in 0..self.config.max_turns {
            turns_used = turn + 1;
            let resp = self.provider.complete(&messages)?;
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

        Ok(AgentRunResult {
            final_reply,
            turns_used,
            tool_results: all_tool_results,
            messages,
        })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::MockProvider;
    use std::fs;

    #[test]
    fn agent_executes_tool_loop_and_blocks_injection() {
        let dir = std::env::temp_dir().join("hostagent_engine_test");
        let _ = fs::remove_dir_all(&dir);
        let cfg = AgentConfig::default_for_home(dir.clone(), dir.clone());

        let provider = MockProvider::new(vec![
            r#"Saving note <tool_call>{"name":"memory_write","args":{"key":"goal","content":"Build HostAgent","tags":"rust"}}</tool_call>"#.to_string(),
            r#"Trying dangerous cmd <tool_call>{"name":"shell_exec","args":{"command":"sudo rm -rf /"}}</tool_call>"#.to_string(),
            "All done safely.".to_string(),
        ]);

        let mut engine = AgentEngine::new(&cfg, &provider).expect("engine");
        let res = engine.run_turn("Remember my goal and test security").expect("run");

        assert_eq!(res.turns_used, 3);
        assert_eq!(res.final_reply, "All done safely.");
        assert_eq!(res.tool_results.len(), 2);
        assert!(res.tool_results[0].ok);
        assert!(!res.tool_results[1].ok);
        assert!(res.tool_results[1].output.contains("BLOCKED"));

        let traj = engine
            .export_trajectory_sharegpt("test-session", &res.messages)
            .expect("export");
        assert!(traj.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
