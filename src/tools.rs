//! Extensible Tool Runtime with fail-closed security gating, workspace path confinement,
//! memory tools, and self-improving skill tools.

use crate::memory::MemoryStore;
use crate::security::{redact_secrets, Decision, SecurityGate};
use crate::skills::SkillRegistry;
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

pub const MAX_TOOL_OUTPUT_BYTES: usize = 32_768;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResult {
    pub tool_name: String,
    pub ok: bool,
    pub output: String,
}

pub struct ToolRuntime<'a> {
    pub security: &'a SecurityGate,
    pub memory: &'a mut MemoryStore,
    pub skills: &'a mut SkillRegistry,
}

impl<'a> ToolRuntime<'a> {
    pub fn execute(&mut self, name: &str, args: &BTreeMap<String, String>) -> ToolResult {
        match name {
            "shell_exec" => self.run_shell(args),
            "file_read" => self.run_file_read(args),
            "file_write" => self.run_file_write(args),
            "memory_write" => self.run_memory_write(args),
            "memory_read" => self.run_memory_read(args),
            "skill_list" => self.run_skill_list(),
            "skill_create" => self.run_skill_create(args),
            other => ToolResult {
                tool_name: other.to_string(),
                ok: false,
                output: format!("unknown tool '{}'", other),
            },
        }
    }

    fn run_shell(&self, args: &BTreeMap<String, String>) -> ToolResult {
        let Some(cmd) = args.get("command") else {
            return ToolResult {
                tool_name: "shell_exec".to_string(),
                ok: false,
                output: "missing required argument 'command'".to_string(),
            };
        };

        let validated = match self.security.validate_for_exec(cmd) {
            Ok(v) => v,
            Err(Decision::Block(reason)) => {
                return ToolResult {
                    tool_name: "shell_exec".to_string(),
                    ok: false,
                    output: format!("BLOCKED by HostAgent SecurityGate: {}", reason),
                }
            }
            Err(Decision::Hold(reason)) => {
                return ToolResult {
                    tool_name: "shell_exec".to_string(),
                    ok: false,
                    output: format!("HOLD (approval required): {}", reason),
                }
            }
            Err(Decision::Allow) => unreachable!(),
        };

        match Command::new(&validated.program).args(&validated.args).output() {
            Ok(out) => {
                let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
                if !out.stderr.is_empty() {
                    combined.push_str("\n[stderr]\n");
                    combined.push_str(&String::from_utf8_lossy(&out.stderr));
                }
                if combined.len() > MAX_TOOL_OUTPUT_BYTES {
                    combined.truncate(MAX_TOOL_OUTPUT_BYTES);
                    combined.push_str("\n...[truncated]");
                }
                ToolResult {
                    tool_name: "shell_exec".to_string(),
                    ok: out.status.success(),
                    output: redact_secrets(&combined),
                }
            }
            Err(e) => ToolResult {
                tool_name: "shell_exec".to_string(),
                ok: false,
                output: format!("exec error: {}", e),
            },
        }
    }

    fn run_file_read(&self, args: &BTreeMap<String, String>) -> ToolResult {
        let Some(raw_path) = args.get("path") else {
            return ToolResult {
                tool_name: "file_read".to_string(),
                ok: false,
                output: "missing required argument 'path'".to_string(),
            };
        };
        let path = match self.security.confine_path(raw_path) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    tool_name: "file_read".to_string(),
                    ok: false,
                    output: format!("BLOCKED path escape: {}", e),
                }
            }
        };
        match fs::read_to_string(&path) {
            Ok(mut text) => {
                if text.len() > MAX_TOOL_OUTPUT_BYTES {
                    text.truncate(MAX_TOOL_OUTPUT_BYTES);
                    text.push_str("\n...[truncated]");
                }
                ToolResult {
                    tool_name: "file_read".to_string(),
                    ok: true,
                    output: redact_secrets(&text),
                }
            }
            Err(e) => ToolResult {
                tool_name: "file_read".to_string(),
                ok: false,
                output: format!("read error: {}", e),
            },
        }
    }

    fn run_file_write(&self, args: &BTreeMap<String, String>) -> ToolResult {
        let (Some(raw_path), Some(content)) = (args.get("path"), args.get("content")) else {
            return ToolResult {
                tool_name: "file_write".to_string(),
                ok: false,
                output: "missing required arguments 'path' and 'content'".to_string(),
            };
        };
        let path = match self.security.confine_path(raw_path) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    tool_name: "file_write".to_string(),
                    ok: false,
                    output: format!("BLOCKED path escape: {}", e),
                }
            }
        };
        match crate::config::atomic_write(&path, content.as_bytes()) {
            Ok(()) => ToolResult {
                tool_name: "file_write".to_string(),
                ok: true,
                output: format!("wrote {} bytes to {}", content.len(), path.display()),
            },
            Err(e) => ToolResult {
                tool_name: "file_write".to_string(),
                ok: false,
                output: format!("write error: {}", e),
            },
        }
    }

    fn run_memory_write(&mut self, args: &BTreeMap<String, String>) -> ToolResult {
        let (Some(key), Some(content)) = (args.get("key"), args.get("content")) else {
            return ToolResult {
                tool_name: "memory_write".to_string(),
                ok: false,
                output: "missing 'key' or 'content'".to_string(),
            };
        };
        let tags = args
            .get("tags")
            .map(|t| t.split(',').map(|s| s.trim().to_string()).collect())
            .unwrap_or_default();
        match self.memory.upsert(key, content, tags) {
            Ok(e) => ToolResult {
                tool_name: "memory_write".to_string(),
                ok: true,
                output: format!("saved memory '{}'", e.key),
            },
            Err(e) => ToolResult {
                tool_name: "memory_write".to_string(),
                ok: false,
                output: e,
            },
        }
    }

    fn run_memory_read(&self, args: &BTreeMap<String, String>) -> ToolResult {
        let query = args.get("query").map(|s| s.as_str()).unwrap_or("");
        let hits = self.memory.search(query, 8);
        if hits.is_empty() {
            return ToolResult {
                tool_name: "memory_read".to_string(),
                ok: true,
                output: "no matching memory entries".to_string(),
            };
        }
        let lines: Vec<String> = hits
            .into_iter()
            .map(|e| format!("- [{}] ({}): {}", e.key, e.tags.join(","), e.content))
            .collect();
        ToolResult {
            tool_name: "memory_read".to_string(),
            ok: true,
            output: lines.join("\n"),
        }
    }

    fn run_skill_list(&self) -> ToolResult {
        let list = self.skills.list();
        if list.is_empty() {
            return ToolResult {
                tool_name: "skill_list".to_string(),
                ok: true,
                output: "no skills installed".to_string(),
            };
        }
        let lines: Vec<String> = list
            .into_iter()
            .map(|s| format!("- {} (v{}): {}", s.name, s.version, s.description))
            .collect();
        ToolResult {
            tool_name: "skill_list".to_string(),
            ok: true,
            output: lines.join("\n"),
        }
    }

    fn run_skill_create(&mut self, args: &BTreeMap<String, String>) -> ToolResult {
        let (Some(name), Some(desc), Some(body)) = (
            args.get("name"),
            args.get("description"),
            args.get("body"),
        ) else {
            return ToolResult {
                tool_name: "skill_create".to_string(),
                ok: false,
                output: "missing 'name', 'description', or 'body'".to_string(),
            };
        };
        let tags = args
            .get("tags")
            .map(|t| t.split(',').map(|s| s.trim().to_string()).collect())
            .unwrap_or_default();
        match self.skills.create_skill(name, desc, tags, body, false) {
            Ok(s) => ToolResult {
                tool_name: "skill_create".to_string(),
                ok: true,
                output: format!("created skill '{}'", s.name),
            },
            Err(e) => ToolResult {
                tool_name: "skill_create".to_string(),
                ok: false,
                output: e,
            },
        }
    }
}
