//! Parallel Batch Trajectory Runner & RL/DPO Training Exporter (upgrades Hermes Atropos/Batch).
//!
//! Features:
//! - Multi-threaded (`std::thread::scope`) parallel trajectory generation
//! - Crash-resumable JSONL checkpointing (`checkpoint.jsonl`)
//! - Token/character budget trajectory compression (preserves system + user + final answer)
//! - Automated reward scoring + export in ShareGPT and DPO (`prompt` / `chosen` / `rejected`) JSONL

use crate::agent::AgentEngine;
use crate::config::{atomic_write, AgentConfig};
use crate::json::{parse_json, JsonValue};
use crate::provider::{ChatMessage, LlmProvider, Role};
use crate::security::redact_secrets;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct BatchTask {
    pub id: String,
    pub prompt: String,
    pub expected_keyword: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BatchTrajectory {
    pub id: String,
    pub prompt: String,
    pub reply: String,
    pub reward: f64,
    pub turns_used: usize,
    pub messages: Vec<ChatMessage>,
}

/// Runs a batch of prompts in parallel with automatic checkpointing so completed task IDs are
/// skipped on resume.
pub fn run_batch_with_checkpoint<P: LlmProvider + Sync>(
    config: &AgentConfig,
    provider: &P,
    tasks: &[BatchTask],
    checkpoint_path: &Path,
    max_traj_chars: usize,
) -> Result<Vec<BatchTrajectory>, String> {
    let mut completed_ids = BTreeSet::new();
    let mut existing_lines = Vec::new();
    if checkpoint_path.exists() {
        let raw = fs::read_to_string(checkpoint_path).map_err(|e| e.to_string())?;
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if let Ok(v) = parse_json(t) {
                if let Some(id) = v.get("id").and_then(|s| s.as_str()) {
                    completed_ids.insert(id.to_string());
                    existing_lines.push(t.to_string());
                }
            }
        }
    }

    let pending: Vec<&BatchTask> = tasks
        .iter()
        .filter(|t| !completed_ids.contains(&t.id))
        .collect();

    let new_results: Vec<BatchTrajectory> = std::thread::scope(|s| {
        let handles: Vec<_> = pending
            .into_iter()
            .map(|task| {
                s.spawn(move || {
                    let mut engine = match AgentEngine::new(config, provider) {
                        Ok(e) => e,
                        Err(e) => {
                            return BatchTrajectory {
                                id: task.id.clone(),
                                prompt: task.prompt.clone(),
                                reply: format!("init error: {}", e),
                                reward: 0.0,
                                turns_used: 0,
                                messages: vec![],
                            }
                        }
                    };
                    match engine.run_session_turn(&format!("batch-{}", task.id), &task.prompt) {
                        Ok(res) => {
                            let compressed = compress_trajectory(&res.messages, max_traj_chars);
                            let reward = score_trajectory(&res.final_reply, task.expected_keyword.as_deref());
                            BatchTrajectory {
                                id: task.id.clone(),
                                prompt: task.prompt.clone(),
                                reply: res.final_reply,
                                reward,
                                turns_used: res.turns_used,
                                messages: compressed,
                            }
                        }
                        Err(e) => BatchTrajectory {
                            id: task.id.clone(),
                            prompt: task.prompt.clone(),
                            reply: format!("run error: {}", e),
                            reward: 0.0,
                            turns_used: 0,
                            messages: vec![],
                        },
                    }
                })
            })
            .collect();

        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    // Persist checkpoint atomically.
    let mut all_lines = existing_lines;
    for traj in &new_results {
        let mut obj = BTreeMap::new();
        obj.insert("id".to_string(), JsonValue::String(traj.id.clone()));
        obj.insert(
            "prompt".to_string(),
            JsonValue::String(redact_secrets(&traj.prompt)),
        );
        obj.insert(
            "reply".to_string(),
            JsonValue::String(redact_secrets(&traj.reply)),
        );
        obj.insert("reward".to_string(), JsonValue::Number(traj.reward));
        obj.insert(
            "turns_used".to_string(),
            JsonValue::Number(traj.turns_used as f64),
        );
        all_lines.push(JsonValue::Object(obj).to_compact_string());
    }
    let body = if all_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", all_lines.join("\n"))
    };
    atomic_write(checkpoint_path, body.as_bytes())?;

    Ok(new_results)
}

/// Compresses a trajectory to fit within `max_chars` while always preserving system, user,
/// and final assistant messages.
pub fn compress_trajectory(messages: &[ChatMessage], max_chars: usize) -> Vec<ChatMessage> {
    let total: usize = messages.iter().map(|m| m.content.len()).sum();
    if total <= max_chars || messages.len() <= 3 {
        return messages.to_vec();
    }
    let mut out = Vec::new();
    for (idx, m) in messages.iter().enumerate() {
        let keep_verbatim = idx == 0 || idx + 1 == messages.len() || m.role == Role::User;
        if keep_verbatim {
            out.push(m.clone());
        } else {
            let mut short = m.content.clone();
            if short.len() > 256 {
                truncate_utf8_bytes(&mut short, 256);
                short.push_str("...[compressed]");
            }
            out.push(ChatMessage {
                role: m.role.clone(),
                content: short,
            });
        }
    }
    out
}

/// Exports DPO / RLHF preference pairs (`prompt`, `chosen`, `rejected`) as JSONL.
pub fn export_dpo_pairs(
    out_path: &Path,
    pairs: &[(String, String, String)],
) -> Result<usize, String> {
    let mut buf = String::new();
    for (prompt, chosen, rejected) in pairs {
        let mut obj = BTreeMap::new();
        obj.insert(
            "prompt".to_string(),
            JsonValue::String(redact_secrets(prompt)),
        );
        obj.insert(
            "chosen".to_string(),
            JsonValue::String(redact_secrets(chosen)),
        );
        obj.insert(
            "rejected".to_string(),
            JsonValue::String(redact_secrets(rejected)),
        );
        buf.push_str(&JsonValue::Object(obj).to_compact_string());
        buf.push('\n');
    }
    atomic_write(out_path, buf.as_bytes())?;
    Ok(pairs.len())
}

fn score_trajectory(reply: &str, expected: Option<&str>) -> f64 {
    if reply.trim().is_empty() || reply.starts_with("run error:") || reply.starts_with("init error:") {
        return 0.0;
    }
    match expected {
        Some(kw) => {
            if reply.to_ascii_lowercase().contains(&kw.to_ascii_lowercase()) {
                1.0
            } else {
                0.25
            }
        }
        None => 1.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::MockProvider;

    #[test]
    fn batch_runner_checkpoints_and_exports_dpo() {
        let dir = std::env::temp_dir().join("hostagent_rl_batch_test");
        let _ = fs::remove_dir_all(&dir);
        let cfg = AgentConfig::default_for_home(dir.clone(), dir.clone());
        let provider = MockProvider::new(vec![]);

        let tasks = vec![
            BatchTask {
                id: "t1".to_string(),
                prompt: "explain rust ownership".to_string(),
                expected_keyword: Some("ownership".to_string()),
            },
            BatchTask {
                id: "t2".to_string(),
                prompt: "explain fail-closed security".to_string(),
                expected_keyword: Some("security".to_string()),
            },
        ];

        let ckpt = dir.join("checkpoint.jsonl");
        let first = run_batch_with_checkpoint(&cfg, &provider, &tasks, &ckpt, 4096).unwrap();
        assert_eq!(first.len(), 2);
        assert!(first.iter().all(|t| t.reward == 1.0));

        // Second run skips already-checkpointed IDs
        let second = run_batch_with_checkpoint(&cfg, &provider, &tasks, &ckpt, 4096).unwrap();
        assert_eq!(second.len(), 0);

        let dpo_path = dir.join("dpo.jsonl");
        let count = export_dpo_pairs(
            &dpo_path,
            &[(
                "check cmd".to_string(),
                "BLOCKED by SecurityGate".to_string(),
                "running sudo rm -rf /".to_string(),
            )],
        )
        .unwrap();
        assert_eq!(count, 1);
        assert!(dpo_path.exists());

        let _ = fs::remove_dir_all(&dir);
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
