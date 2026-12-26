//! Extensible Tool Runtime (HostAgent v5.0 Omni Edition):
//! - Fail-closed `SecurityGate` + OS-level `OsSandbox` (`bwrap` / `firejail`)
//! - Automatic SHA-256 `SnapshotGuard` before every `file_write`
//! - Dual `BrowserEngine` (`xvibaan/hostnavik` + Playwright + SSRF guard)
//! - On-demand OCR (`tesseract`), PDF (`pdftotext`), `ntfy` alerts, and `EvidenceLedger` audit

use crate::browser::BrowserEngine;
use crate::docs_ocr::{extract_pdf_text, ocr_image};
use crate::infra::send_ntfy_alert;
use crate::ledger::EvidenceLedger;
use crate::memory::MemoryStore;
use crate::sandbox::OsSandbox;
use crate::security::{redact_secrets, Decision, SecurityGate};
use crate::skills::SkillRegistry;
use crate::web_search::SearchEngine;
use crate::snapshot::SnapshotGuard;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const MAX_TOOL_OUTPUT_BYTES: usize = 32_768;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResult {
    pub tool_name: String,
    pub ok: bool,
    pub output: String,
}

pub struct ToolRuntime<'a> {
    pub workspace_dir: &'a Path,
    pub security: &'a SecurityGate,
    pub sandbox: &'a OsSandbox,
    pub browser: &'a BrowserEngine,
    pub snapshots: &'a SnapshotGuard,
    pub ledger: &'a mut EvidenceLedger,
    pub memory: &'a mut MemoryStore,
    pub skills: &'a mut SkillRegistry,
}

impl<'a> ToolRuntime<'a> {
    pub fn execute(&mut self, name: &str, args: &BTreeMap<String, String>) -> ToolResult {
        let res = match name {
            "shell_exec" => self.run_shell(args),
            "file_read" => self.run_file_read(args),
            "file_write" => self.run_file_write(args),
            "browser_open" => self.run_browser("open", args),
            "browser_extract" => self.run_browser("extract", args),
            "browser_verify" => self.run_browser("verify", args),
            "web_search" => self.run_web_search(args),
            "ocr_image" => self.run_ocr(args),
            "pdf_extract" => self.run_pdf(args),
            "ntfy_alert" => self.run_ntfy(args),
            "memory_write" => self.run_memory_write(args),
            "memory_read" => self.run_memory_read(args),
            "skill_list" => self.run_skill_list(),
            "skill_create" => self.run_skill_create(args),
            other => ToolResult {
                tool_name: other.to_string(),
                ok: false,
                output: format!("unknown tool '{}'", other),
            },
        };

        let _ = self.ledger.append(
            "tool",
            name,
            &format!("ok={} {}", res.ok, res.output.chars().take(120).collect::<String>()),
        );
        res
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

        match self.sandbox.run(&validated, self.workspace_dir) {
            Ok(out) => {
                let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
                if !out.stderr.is_empty() {
                    combined.push_str("\n[stderr]\n");
                    combined.push_str(&String::from_utf8_lossy(&out.stderr));
                }
                if combined.len() > MAX_TOOL_OUTPUT_BYTES {
                    truncate_utf8_bytes(&mut combined, MAX_TOOL_OUTPUT_BYTES);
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
                output: e,
            },
        }
    }

    fn run_web_search(&self, args: &BTreeMap<String, String>) -> ToolResult {
        let query = match args.get("query") {
            Some(q) if !q.trim().is_empty() => q.trim(),
            _ => {
                return ToolResult {
                    tool_name: "web_search".to_string(),
                    ok: false,
                    output: "missing 'query' argument".to_string(),
                }
            }
        };
        let max_results = args
            .get("max_results")
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(5);
        let engine = SearchEngine::from_env();
        match engine.execute(query, max_results) {
            Ok(mut raw) => {
                truncate_utf8_bytes(&mut raw, 6_000);
                ToolResult {
                    tool_name: "web_search".to_string(),
                    ok: true,
                    output: raw,
                }
            }
            Err(e) => ToolResult {
                tool_name: "web_search".to_string(),
                ok: false,
                output: e,
            },
        }
    }

    fn run_ocr(&self, args: &BTreeMap<String, String>) -> ToolResult {
        let Some(path) = args.get("path") else {
            return ToolResult {
                tool_name: "ocr_image".to_string(),
                ok: false,
                output: "missing 'path'".to_string(),
            };
        };
        let lang = args.get("lang").map(|s| s.as_str()).unwrap_or("eng");
        match ocr_image(self.security, path, lang) {
            Ok(text) => ToolResult {
                tool_name: "ocr_image".to_string(),
                ok: true,
                output: text,
            },
            Err(e) => ToolResult {
                tool_name: "ocr_image".to_string(),
                ok: false,
                output: e,
            },
        }
    }

    fn run_pdf(&self, args: &BTreeMap<String, String>) -> ToolResult {
        let Some(path) = args.get("path") else {
            return ToolResult {
                tool_name: "pdf_extract".to_string(),
                ok: false,
                output: "missing 'path'".to_string(),
            };
        };
        match extract_pdf_text(self.security, path) {
            Ok(text) => ToolResult {
                tool_name: "pdf_extract".to_string(),
                ok: true,
                output: text,
            },
            Err(e) => ToolResult {
                tool_name: "pdf_extract".to_string(),
                ok: false,
                output: e,
            },
        }
    }

    fn run_ntfy(&self, args: &BTreeMap<String, String>) -> ToolResult {
        let server = args
            .get("server")
            .map(|s| s.as_str())
            .unwrap_or("https://ntfy.sh");
        let (Some(topic), Some(message)) = (args.get("topic"), args.get("message")) else {
            return ToolResult {
                tool_name: "ntfy_alert".to_string(),
                ok: false,
                output: "missing 'topic' or 'message'".to_string(),
            };
        };
        let title = args.get("title").map(|s| s.as_str()).unwrap_or("HostAgent Alert");
        match send_ntfy_alert(server, topic, title, message, "high") {
            Ok(msg) => ToolResult {
                tool_name: "ntfy_alert".to_string(),
                ok: true,
                output: msg,
            },
            Err(e) => ToolResult {
                tool_name: "ntfy_alert".to_string(),
                ok: false,
                output: e,
            },
        }
    }

    fn run_browser(&self, action: &str, args: &BTreeMap<String, String>) -> ToolResult {
        let tool_name = format!("browser_{}", action);
        let Some(url) = args.get("url") else {
            return ToolResult {
                tool_name,
                ok: false,
                output: "missing required argument 'url'".to_string(),
            };
        };
        match self.browser.browse(action, url) {
            Ok(body) => ToolResult {
                tool_name,
                ok: true,
                output: body,
            },
            Err(e) => ToolResult {
                tool_name,
                ok: false,
                output: e,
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
                    truncate_utf8_bytes(&mut text, MAX_TOOL_OUTPUT_BYTES);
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

        let snap = match self.snapshots.capture(&path) {
            Ok(s) => s,
            Err(e) => {
                return ToolResult {
                    tool_name: "file_write".to_string(),
                    ok: false,
                    output: format!("BLOCKED (snapshot guard failed): {}", e),
                }
            }
        };

        match crate::config::atomic_write(&path, content.as_bytes()) {
            Ok(()) => ToolResult {
                tool_name: "file_write".to_string(),
                ok: true,
                output: format!(
                    "wrote {} bytes to {} (snapshot={})",
                    content.len(),
                    path.display(),
                    snap.id
                ),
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

fn truncate_utf8_bytes(s: &mut String, max_bytes: usize) {
    if s.len() > max_bytes {
        let mut idx = max_bytes;
        while idx > 0 && !s.is_char_boundary(idx) {
            idx -= 1;
        }
        s.truncate(idx);
    }
}

#[cfg(test)]
mod utf8_tests {
    use super::*;

    #[test]
    fn utf8_truncation_never_panics_on_hindi_or_emoji() {
        let mut s = "नमस्ते 🚀 ".repeat(50);
        let preview: String = s.chars().take(120).collect();
        assert!(!preview.is_empty());
        truncate_utf8_bytes(&mut s, 120);
        assert!(s.len() <= 120);
        assert!(std::str::from_utf8(s.as_bytes()).is_ok());
    }
}
