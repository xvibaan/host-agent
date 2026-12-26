//! Lifecycle Hooks, Lobster-Style Workflow Pipelines, `SOUL.md` Persona Templates,
//! and Active Memory Compaction.

use crate::memory::MemoryStore;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_SOUL_MD: &str = "# SOUL.md — HostAgent Identity\n\
- Name: HostAgent (by HOST / ViBAAN)\n\
- Voice: Direct, pragmatic, zero fluff, fail-closed on security.\n\
- Privacy: Zero telemetry; local-first.\n";

pub const DEFAULT_AGENTS_MD: &str = "# AGENTS.md — Workspace Operating Rules\n\
- Always verify tests with `RUSTFLAGS=\"-D warnings\" cargo test`.\n\
- Never leak secrets or bypass SecurityGate.\n";

pub const DEFAULT_USER_MD: &str = "# USER.md — Operator Preferences\n\
- Preferred browser: xvibaan/hostnavik\n\
- Keep outputs concise and verifiable.\n";

pub fn ensure_default_persona_files(home_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(home_dir).map_err(|e| format!("mkdir home_dir failed: {}", e))?;
    for (name, body) in [
        ("SOUL.md", DEFAULT_SOUL_MD),
        ("AGENTS.md", DEFAULT_AGENTS_MD),
        ("USER.md", DEFAULT_USER_MD),
    ] {
        let p = home_dir.join(name);
        if !p.exists() {
            fs::write(&p, body).map_err(|e| format!("write {} failed: {}", name, e))?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookEvent {
    PreToolCall,
    PostToolCall,
    OnMessage,
    OnSessionStart,
    OnCompaction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookSpec {
    pub name: String,
    pub event: HookEvent,
    pub action: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct HookRegistry {
    pub hooks: Vec<HookSpec>,
}

impl HookRegistry {
    pub fn register(&mut self, hook: HookSpec) {
        self.hooks.push(hook);
    }

    pub fn trigger(&self, event: &HookEvent, payload: &str) -> Vec<String> {
        self.hooks
            .iter()
            .filter(|h| h.enabled && &h.event == event)
            .map(|h| format!("hook[{}]:{} <- {}", h.name, h.action, payload))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowStep {
    pub id: String,
    pub tool: String,
    pub input_template: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowPipeline {
    pub name: String,
    pub steps: Vec<WorkflowStep>,
}

impl WorkflowPipeline {
    pub fn run_with<F>(&self, initial_vars: &BTreeMap<String, String>, mut runner: F) -> Result<Vec<(String, String)>, String>
    where
        F: FnMut(&str, &str) -> Result<String, String>,
    {
        let mut vars = initial_vars.clone();
        let mut prev = String::new();
        let mut outputs = Vec::new();
        for step in &self.steps {
            let mut resolved = step.input_template.replace("{{prev}}", &prev);
            for (k, v) in &vars {
                resolved = resolved.replace(&format!("{{{{{}}}}}", k), v);
            }
            let out = runner(&step.tool, &resolved)?;
            vars.insert(step.id.clone(), out.clone());
            prev = out.clone();
            outputs.push((step.id.clone(), out));
        }
        Ok(outputs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionResult {
    pub original_messages: usize,
    pub retained_messages: usize,
    pub flushed_summary: String,
}

pub fn compact_session_and_flush(
    messages: &mut Vec<String>,
    max_tokens: usize,
    keep_recent: usize,
    memory: Option<&mut MemoryStore>,
    session_id: &str,
) -> Result<Option<CompactionResult>, String> {
    let est_tokens: usize = messages.iter().map(|m| m.len() / 4 + 1).sum();
    if est_tokens <= max_tokens || messages.len() <= keep_recent {
        return Ok(None);
    }
    let original_messages = messages.len();
    let split_at = messages.len().saturating_sub(keep_recent);
    let older: Vec<String> = messages.drain(0..split_at).collect();
    let flushed_summary = format!(
        "Compacted {} turns from session '{}': {}",
        older.len(),
        session_id,
        older
            .iter()
            .map(|s| s.chars().take(60).collect::<String>())
            .collect::<Vec<_>>()
            .join(" | ")
    );
    if let Some(store) = memory {
        let _ = store.upsert(
            &format!("compaction:{}", session_id),
            &flushed_summary,
            vec!["compaction".to_string(), "active-memory".to_string()],
        );
    }
    messages.insert(0, format!("[COMPACTED_SUMMARY] {}", flushed_summary));
    Ok(Some(CompactionResult {
        original_messages,
        retained_messages: messages.len(),
        flushed_summary,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_workflow_pipeline_persona_and_compaction_work() {
        let dir = std::env::temp_dir().join("hostagent_v6_persona_test");
        ensure_default_persona_files(&dir).unwrap();
        assert!(dir.join("SOUL.md").exists());

        let mut hooks = HookRegistry::default();
        hooks.register(HookSpec {
            name: "audit".into(),
            event: HookEvent::PreToolCall,
            action: "log".into(),
            enabled: true,
        });
        let fired = hooks.trigger(&HookEvent::PreToolCall, "shell:ls");
        assert_eq!(fired.len(), 1);

        let pipe = WorkflowPipeline {
            name: "briefing".into(),
            steps: vec![
                WorkflowStep {
                    id: "fetch".into(),
                    tool: "search".into(),
                    input_template: "news for {{topic}}".into(),
                },
                WorkflowStep {
                    id: "summarize".into(),
                    tool: "llm".into(),
                    input_template: "summarize: {{prev}}".into(),
                },
            ],
        };
        let mut vars = BTreeMap::new();
        vars.insert("topic".into(), "rust".into());
        let res = pipe
            .run_with(&vars, |tool, inp| Ok(format!("{}({})", tool, inp)))
            .unwrap();
        assert_eq!(res.len(), 2);
        assert!(res[1].1.contains("search(news for rust)"));

        let mut msgs: Vec<String> = (0..10).map(|i| format!("Message {} with plenty of tokens here", i)).collect();
        let comp = compact_session_and_flush(&mut msgs, 20, 3, None, "sess-1")
            .unwrap()
            .unwrap();
        assert_eq!(comp.original_messages, 10);
        assert_eq!(comp.retained_messages, 4);
        let _ = fs::remove_dir_all(&dir);
    }
}
