//! Autonomous Self-Learning Engine (`HostAgent v7.0.0 Autonome Edition`) — Pure `std` Rust.
//!
//! Three tightly integrated autonomous capabilities:
//! 1. **Galti Se Seekhna (`MistakeJournal`)**: Captures failures, error signatures, root causes,
//!    and verified fixes into `mistakes.jsonl`, and recalls relevant lessons before future tasks.
//! 2. **Khud Seekhkar Skill Banana (`AutoSkillSynthesizer`)**: Automatically extracts verified
//!    multi-step solutions into reusable `SKILL.md` files, validated fail-closed via `SecurityGate`.
//! 3. **Bina Ruke Poora Kaam Khud Khatam Karna (`AutonomousGoalRunner`)**: Decomposes a goal,
//!    checkpoints every step atomically (`goals/<id>.json`), self-heals on step failures using
//!    `MistakeJournal` reflection, continues until all steps finish, and crystallizes a new skill.

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::security::redact_secrets;
use crate::skills::{Skill, SkillRegistry};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 1. Galti Se Seekhna — Persistent Mistake & Reflection Journal
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MistakeLesson {
    pub id: String,
    pub task_context: String,
    pub error_signature: String,
    pub verified_fix: String,
    pub hits: u32,
    pub updated_at: u64,
}

pub struct MistakeJournal {
    path: PathBuf,
    lessons: Vec<MistakeLesson>,
}

impl MistakeJournal {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let mut lessons = Vec::new();
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read mistakes journal: {}", e))?;
            for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(v) = parse_json(line) {
                    let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let task_context = v.get("task_context").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let error_signature = v.get("error_signature").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let verified_fix = v.get("verified_fix").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let hits = v.get("hits").and_then(|x| x.as_u64()).unwrap_or(1) as u32;
                    let updated_at = v.get("updated_at").and_then(|x| x.as_u64()).unwrap_or(0);
                    if !id.is_empty() {
                        lessons.push(MistakeLesson {
                            id,
                            task_context,
                            error_signature,
                            verified_fix,
                            hits,
                            updated_at,
                        });
                    }
                }
            }
        }
        Ok(Self { path, lessons })
    }

    pub fn record(
        &mut self,
        task_context: &str,
        error_signature: &str,
        verified_fix: &str,
    ) -> Result<MistakeLesson, String> {
        let ctx = redact_secrets(task_context.trim());
        let err = redact_secrets(error_signature.trim());
        let fix = redact_secrets(verified_fix.trim());
        if err.is_empty() || fix.is_empty() {
            return Err("error_signature and verified_fix must be non-empty".to_string());
        }

        if let Some(existing) = self
            .lessons
            .iter_mut()
            .find(|l| l.error_signature.eq_ignore_ascii_case(&err))
        {
            existing.hits = existing.hits.saturating_add(1);
            existing.verified_fix = fix;
            existing.updated_at = now_epoch();
            let cloned = existing.clone();
            self.flush()?;
            return Ok(cloned);
        }

        let lesson = MistakeLesson {
            id: format!("lesson-{}-{}", self.lessons.len() + 1, now_epoch()),
            task_context: ctx,
            error_signature: err,
            verified_fix: fix,
            hits: 1,
            updated_at: now_epoch(),
        };
        self.lessons.push(lesson.clone());
        self.flush()?;
        Ok(lesson)
    }

    pub fn list(&self) -> &[MistakeLesson] {
        &self.lessons
    }

    /// Recalls top matching past lessons by keyword overlap on context + error signature.
    pub fn recall(&self, query: &str, limit: usize) -> Vec<&MistakeLesson> {
        let tokens: Vec<String> = query
            .to_ascii_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| t.len() >= 2)
            .map(String::from)
            .collect();
        let mut scored: Vec<(usize, &MistakeLesson)> = self
            .lessons
            .iter()
            .filter_map(|l| {
                let hay = format!("{} {} {}", l.task_context, l.error_signature, l.verified_fix)
                    .to_ascii_lowercase();
                let score = if tokens.is_empty() {
                    1
                } else {
                    tokens.iter().filter(|t| hay.contains(t.as_str())).count()
                };
                if score > 0 {
                    Some((score, l))
                } else {
                    None
                }
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.hits.cmp(&a.1.hits)));
        scored.into_iter().take(limit.max(1)).map(|(_, l)| l).collect()
    }

    pub fn format_prompt_guardrails(&self, query: &str, limit: usize) -> String {
        let hits = self.recall(query, limit);
        if hits.is_empty() {
            return String::new();
        }
        let mut out = String::from("Past Mistakes & Verified Fixes (DO NOT REPEAT):\n");
        for l in hits {
            out.push_str(&format!(
                "- Error: {} => Fix: {} (seen {}x)\n",
                l.error_signature, l.verified_fix, l.hits
            ));
        }
        out
    }

    fn flush(&self) -> Result<(), String> {
        if let Some(parent) = Path::new(&self.path).parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir mistakes dir failed: {}", e))?;
        }
        let mut buf = String::new();
        for l in &self.lessons {
            let mut m = BTreeMap::new();
            m.insert("id".to_string(), JsonValue::String(l.id.clone()));
            m.insert("task_context".to_string(), JsonValue::String(l.task_context.clone()));
            m.insert("error_signature".to_string(), JsonValue::String(l.error_signature.clone()));
            m.insert("verified_fix".to_string(), JsonValue::String(l.verified_fix.clone()));
            m.insert("hits".to_string(), JsonValue::Number(l.hits as f64));
            m.insert("updated_at".to_string(), JsonValue::Number(l.updated_at as f64));
            buf.push_str(&JsonValue::Object(m).to_compact_string());
            buf.push('\n');
        }
        atomic_write(&self.path, buf.as_bytes())
    }
}

// ---------------------------------------------------------------------------
// 2. Khud Seekhkar Skill Banana — Autonomous SKILL.md Synthesizer
// ---------------------------------------------------------------------------

pub fn slugify_skill_name(raw: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "auto-learned-skill".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

/// Synthesizes a reusable `SKILL.md` from a completed autonomous run and registers it in `SkillRegistry`.
pub fn synthesize_and_save_skill(
    skills_dir: PathBuf,
    raw_name: &str,
    objective: &str,
    verified_steps: &[String],
    pitfalls_avoided: &[String],
) -> Result<Skill, String> {
    if verified_steps.is_empty() {
        return Err("cannot synthesize skill without at least one verified step".to_string());
    }
    let name = slugify_skill_name(raw_name);
    let desc = format!(
        "Auto-learned procedure for: {}",
        redact_secrets(objective).chars().take(120).collect::<String>()
    );
    let mut body = format!("# {}\n\n## Objective\n{}\n\n## Verified Steps\n", name, redact_secrets(objective));
    for (i, step) in verified_steps.iter().enumerate() {
        body.push_str(&format!("{}. {}\n", i + 1, redact_secrets(step)));
    }
    if !pitfalls_avoided.is_empty() {
        body.push_str("\n## Pitfalls Learned & Avoided\n");
        for p in pitfalls_avoided {
            body.push_str(&format!("- {}\n", redact_secrets(p)));
        }
    }

    let mut reg = SkillRegistry::load(skills_dir)?;
    reg.create_skill(
        &name,
        &desc,
        vec!["auto-learned".to_string(), "self-synthesized".to_string()],
        &body,
        false,
    )
}

// ---------------------------------------------------------------------------
// 3. Bina Ruke Poora Kaam Khud Khatam Karna — Unstoppable Checkpointed Goal Runner
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepStatus {
    Pending,
    Done,
    Failed,
}

impl StepStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            StepStatus::Pending => "pending",
            StepStatus::Done => "done",
            StepStatus::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalStep {
    pub index: usize,
    pub description: String,
    pub status: StepStatus,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub output: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalRunReport {
    pub goal_id: String,
    pub objective: String,
    pub completed: bool,
    pub steps_done: usize,
    pub steps_total: usize,
    pub total_retries: u32,
    pub lessons_learned: Vec<String>,
    pub synthesized_skill: Option<String>,
    pub checkpoint_path: PathBuf,
}

pub struct AutonomousGoalRunner {
    pub home_dir: PathBuf,
    pub max_retries_per_step: u32,
    pub auto_learn_skill: bool,
}

impl AutonomousGoalRunner {
    pub fn new(home_dir: PathBuf, max_retries_per_step: u32, auto_learn_skill: bool) -> Self {
        Self {
            home_dir,
            max_retries_per_step: max_retries_per_step.clamp(1, 10),
            auto_learn_skill,
        }
    }

    /// Decomposes a high-level objective into concrete steps when explicit steps are not supplied.
    pub fn decompose_goal(objective: &str) -> Vec<String> {
        let trimmed = objective.trim();
        if trimmed.contains('|') {
            return trimmed
                .split('|')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        vec![
            format!("Analyze requirements & recall past lessons for: {}", trimmed),
            format!("Execute core implementation for: {}", trimmed),
            format!("Verify output, edge cases & finalize: {}", trimmed),
        ]
    }

    /// Runs every step to completion without stopping prematurely:
    /// - Recalls relevant past mistakes before each step
    /// - Retries failed steps automatically with error-reflection feedback
    /// - Records newly solved errors into `MistakeJournal`
    /// - Saves an atomic checkpoint JSON after every step
    /// - Synthesizes a reusable `SKILL.md` automatically once all steps succeed
    pub fn run_until_complete<F>(
        &self,
        goal_id: &str,
        objective: &str,
        step_descriptions: Vec<String>,
        mut executor: F,
    ) -> Result<GoalRunReport, String>
    where
        F: FnMut(&str, u32, &str) -> Result<String, String>,
    {
        if step_descriptions.is_empty() {
            return Err("goal must have at least one step".to_string());
        }

        let mut journal = MistakeJournal::open(self.home_dir.join("mistakes.jsonl"))?;
        let checkpoint_path = self
            .home_dir
            .join("goals")
            .join(format!("{}.json", slugify_skill_name(goal_id)));

        let mut steps: Vec<GoalStep> = step_descriptions
            .into_iter()
            .enumerate()
            .map(|(i, desc)| GoalStep {
                index: i + 1,
                description: desc,
                status: StepStatus::Pending,
                attempts: 0,
                last_error: None,
                output: None,
            })
            .collect();

        let mut total_retries = 0u32;
        let mut lessons_learned = Vec::new();

        for idx in 0..steps.len() {
            let mut prior_errors_for_step: Vec<String> = Vec::new();
            let mut succeeded = false;
            let step_desc = steps[idx].description.clone();

            for attempt in 1..=self.max_retries_per_step {
                steps[idx].attempts = attempt;
                let mut reflection_ctx = journal.format_prompt_guardrails(&step_desc, 3);
                if !prior_errors_for_step.is_empty() {
                    reflection_ctx.push_str("Previous failed attempts on this step (change strategy!):\n");
                    for pe in &prior_errors_for_step {
                        reflection_ctx.push_str(&format!("- {}\n", pe));
                    }
                }

                match executor(&step_desc, attempt, &reflection_ctx) {
                    Ok(out) => {
                        steps[idx].status = StepStatus::Done;
                        steps[idx].output = Some(redact_secrets(&out));
                        if let Some(first_err) = prior_errors_for_step.first() {
                            let fix_summary = format!(
                                "Recovered on attempt {} for '{}': {}",
                                attempt,
                                step_desc,
                                out.chars().take(120).collect::<String>()
                            );
                            if let Ok(lesson) = journal.record(&step_desc, first_err, &fix_summary) {
                                lessons_learned.push(format!("{} => {}", lesson.error_signature, lesson.verified_fix));
                            }
                        }
                        succeeded = true;
                        break;
                    }
                    Err(err) => {
                        let clean_err = redact_secrets(&err);
                        steps[idx].last_error = Some(clean_err.clone());
                        prior_errors_for_step.push(clean_err);
                        if attempt < self.max_retries_per_step {
                            total_retries += 1;
                        }
                    }
                }
            }

            if !succeeded {
                steps[idx].status = StepStatus::Failed;
            }
            self.save_checkpoint(&checkpoint_path, goal_id, objective, &steps)?;
            if !succeeded {
                break;
            }
        }

        let steps_done = steps.iter().filter(|s| s.status == StepStatus::Done).count();
        let completed = steps_done == steps.len();

        let synthesized_skill = if completed && self.auto_learn_skill {
            let verified_steps: Vec<String> = steps
                .iter()
                .map(|s| {
                    format!(
                        "{} -> {}",
                        s.description,
                        s.output.as_deref().unwrap_or("done")
                    )
                })
                .collect();
            let skill = synthesize_and_save_skill(
                self.home_dir.join("skills"),
                goal_id,
                objective,
                &verified_steps,
                &lessons_learned,
            )?;
            Some(skill.name)
        } else {
            None
        };

        Ok(GoalRunReport {
            goal_id: goal_id.to_string(),
            objective: objective.to_string(),
            completed,
            steps_done,
            steps_total: steps.len(),
            total_retries,
            lessons_learned,
            synthesized_skill,
            checkpoint_path,
        })
    }

    fn save_checkpoint(
        &self,
        path: &Path,
        goal_id: &str,
        objective: &str,
        steps: &[GoalStep],
    ) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir goals dir failed: {}", e))?;
        }
        let step_vals: Vec<JsonValue> = steps
            .iter()
            .map(|s| {
                let mut m = BTreeMap::new();
                m.insert("index".to_string(), JsonValue::Number(s.index as f64));
                m.insert("description".to_string(), JsonValue::String(s.description.clone()));
                m.insert("status".to_string(), JsonValue::String(s.status.as_str().to_string()));
                m.insert("attempts".to_string(), JsonValue::Number(s.attempts as f64));
                if let Some(e) = &s.last_error {
                    m.insert("last_error".to_string(), JsonValue::String(e.clone()));
                }
                if let Some(o) = &s.output {
                    m.insert("output".to_string(), JsonValue::String(o.clone()));
                }
                JsonValue::Object(m)
            })
            .collect();
        let mut root = BTreeMap::new();
        root.insert("goal_id".to_string(), JsonValue::String(goal_id.to_string()));
        root.insert("objective".to_string(), JsonValue::String(objective.to_string()));
        root.insert("updated_at".to_string(), JsonValue::Number(now_epoch() as f64));
        root.insert("steps".to_string(), JsonValue::Array(step_vals));
        atomic_write(path, JsonValue::Object(root).to_compact_string().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autonomous_runner_learns_from_mistake_finishes_goal_and_synthesizes_skill() {
        let dir = std::env::temp_dir().join("hostagent_v7_autonomy_test");
        let _ = fs::remove_dir_all(&dir);

        let runner = AutonomousGoalRunner::new(dir.clone(), 3, true);
        let steps = vec![
            "Fetch repo status".to_string(),
            "Run build and fix missing flag".to_string(),
            "Package release artifact".to_string(),
        ];

        // Simulate step 2 failing on attempt 1, then self-healing on attempt 2 using reflection context!
        let report = runner
            .run_until_complete("deploy-rust-service", "Build and package Rust service", steps, |step, attempt, ctx| {
                if step.contains("missing flag") && attempt == 1 {
                    return Err("cargo error: missing --release flag".to_string());
                }
                if step.contains("missing flag") && attempt == 2 {
                    assert!(ctx.contains("missing --release flag"));
                    return Ok("compiled cleanly with --release".to_string());
                }
                Ok(format!("completed '{}'", step))
            })
            .unwrap();

        assert!(report.completed);
        assert_eq!(report.steps_done, 3);
        assert_eq!(report.total_retries, 1);
        assert_eq!(report.lessons_learned.len(), 1);
        assert!(report.checkpoint_path.exists());
        assert_eq!(report.synthesized_skill.as_deref(), Some("deploy-rust-service"));

        // Verify MistakeJournal persisted the lesson and recalls it for future runs
        let journal = MistakeJournal::open(dir.join("mistakes.jsonl")).unwrap();
        assert_eq!(journal.list().len(), 1);
        let recalled = journal.recall("cargo release flag", 3);
        assert_eq!(recalled.len(), 1);
        assert!(recalled[0].verified_fix.contains("--release"));

        // Verify AutoSkillSynthesizer registered the SKILL.md into SkillRegistry
        let skills = SkillRegistry::load(dir.join("skills")).unwrap();
        assert!(skills.list().iter().any(|s| s.name == "deploy-rust-service"));

        let _ = fs::remove_dir_all(&dir);
    }
}
