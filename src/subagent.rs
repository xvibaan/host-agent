//! Parallel Sub-Agent Orchestrator (`std::thread::scope`, zero external crates).
//!
//! Spawns isolated sub-agents for independent workstreams so multi-angle tasks run in parallel
//! without polluting the parent conversation context.

use crate::agent::AgentEngine;
use crate::config::AgentConfig;
use crate::provider::LlmProvider;

#[derive(Debug, Clone)]
pub struct SubAgentTask {
    pub id: String,
    pub prompt: String,
}

#[derive(Debug, Clone)]
pub struct SubAgentOutcome {
    pub id: String,
    pub ok: bool,
    pub reply: String,
    pub turns_used: usize,
}

/// Runs multiple independent sub-agent tasks concurrently using scoped OS threads.
pub fn run_parallel_subagents<P: LlmProvider + Sync>(
    config: &AgentConfig,
    provider: &P,
    tasks: &[SubAgentTask],
) -> Vec<SubAgentOutcome> {
    std::thread::scope(|s| {
        let handles: Vec<_> = tasks
            .iter()
            .map(|task| {
                s.spawn(move || match AgentEngine::new(config, provider) {
                    Ok(mut engine) => match engine.run_turn(&task.prompt) {
                        Ok(res) => SubAgentOutcome {
                            id: task.id.clone(),
                            ok: true,
                            reply: res.final_reply,
                            turns_used: res.turns_used,
                        },
                        Err(e) => SubAgentOutcome {
                            id: task.id.clone(),
                            ok: false,
                            reply: format!("subagent error: {}", e),
                            turns_used: 0,
                        },
                    },
                    Err(e) => SubAgentOutcome {
                        id: task.id.clone(),
                        ok: false,
                        reply: format!("subagent init error: {}", e),
                        turns_used: 0,
                    },
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| SubAgentOutcome {
                    id: "unknown".to_string(),
                    ok: false,
                    reply: "subagent thread panicked".to_string(),
                    turns_used: 0,
                })
            })
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::MockProvider;
    use std::fs;

    #[test]
    fn runs_multiple_subagents_in_parallel() {
        let dir = std::env::temp_dir().join("hostagent_subagent_test");
        let _ = fs::remove_dir_all(&dir);
        let cfg = AgentConfig::default_for_home(dir.clone(), dir.clone());
        let provider = MockProvider::new(vec![]);

        let tasks = vec![
            SubAgentTask {
                id: "audit-1".to_string(),
                prompt: "Check memory safety".to_string(),
            },
            SubAgentTask {
                id: "audit-2".to_string(),
                prompt: "Check dependency tree".to_string(),
            },
        ];

        let outcomes = run_parallel_subagents(&cfg, &provider, &tasks);
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.iter().all(|o| o.ok));
        let _ = fs::remove_dir_all(&dir);
    }
}
