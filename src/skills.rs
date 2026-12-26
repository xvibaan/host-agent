//! Open-standard `SKILL.md` engine (`agentskills.io`-compatible).
//!
//! Features:
//! - YAML frontmatter parser (`name`, `description`, `version`, `tags`)
//! - Staged preview approval decision separated from warning text
//! - Revocation registry (`revoked_skills.json`) so compromised or retired skills fail closed
//! - Auto-creation of reusable skills from solved agent tasks

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skill {
    pub name: String,
    pub description: String,
    pub version: String,
    pub tags: Vec<String>,
    pub body: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillStageDecision {
    Ready,
    NeedsReview(String),
    RejectedRevoked(String),
}

#[derive(Debug, Clone)]
pub struct SkillRegistry {
    skills_dir: PathBuf,
    revoked: BTreeSet<String>,
    skills: BTreeMap<String, Skill>,
}

impl SkillRegistry {
    pub fn load(skills_dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&skills_dir).map_err(|e| e.to_string())?;
        let revoked = load_revoked(&skills_dir.join("revoked_skills.json"));
        let mut skills = BTreeMap::new();

        if let Ok(entries) = fs::read_dir(&skills_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let skill_file = if p.is_dir() {
                    p.join("SKILL.md")
                } else if p.extension().and_then(|s| s.to_str()) == Some("md") {
                    p
                } else {
                    continue;
                };
                if skill_file.exists() {
                    if let Ok(raw) = fs::read_to_string(&skill_file) {
                        if let Ok(skill) = parse_skill_md(&raw, skill_file) {
                            if !revoked.contains(&skill.name) {
                                skills.insert(skill.name.clone(), skill);
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            skills_dir,
            revoked,
            skills,
        })
    }

    pub fn stage_preview(&self, name: &str, body: &str) -> SkillStageDecision {
        let clean = sanitize_skill_name(name);
        if self.revoked.contains(&clean) {
            return SkillStageDecision::RejectedRevoked(format!(
                "skill '{}' is in revoked_skills.json",
                clean
            ));
        }
        if body.len() > 32_768 || body.contains("curl ") || body.contains("sudo ") {
            return SkillStageDecision::NeedsReview(
                "skill contains shell/network patterns or large payload; manual review required"
                    .to_string(),
            );
        }
        SkillStageDecision::Ready
    }

    pub fn create_skill(
        &mut self,
        name: &str,
        description: &str,
        tags: Vec<String>,
        body: &str,
        approved_override: bool,
    ) -> Result<Skill, String> {
        let clean = sanitize_skill_name(name);
        if clean.is_empty() {
            return Err("invalid skill name".to_string());
        }
        match self.stage_preview(&clean, body) {
            SkillStageDecision::RejectedRevoked(reason) => return Err(reason),
            SkillStageDecision::NeedsReview(reason) if !approved_override => {
                return Err(format!("staged preview hold: {}", reason));
            }
            _ => {}
        }

        let dir = self.skills_dir.join(&clean);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let file = dir.join("SKILL.md");

        let tags_line = tags.join(", ");
        let md = format!(
            "---\nname: {}\ndescription: {}\nversion: 1.0.0\ntags: [{}]\n---\n\n{}\n",
            clean,
            description.replace('\n', " "),
            tags_line,
            body.trim()
        );
        atomic_write(&file, md.as_bytes())?;

        let skill = Skill {
            name: clean.clone(),
            description: description.to_string(),
            version: "1.0.0".to_string(),
            tags,
            body: body.trim().to_string(),
            path: file,
        };
        self.skills.insert(clean, skill.clone());
        Ok(skill)
    }

    pub fn revoke_skill(&mut self, name: &str) -> Result<(), String> {
        let clean = sanitize_skill_name(name);
        self.revoked.insert(clean.clone());
        self.skills.remove(&clean);
        let arr = JsonValue::Array(
            self.revoked
                .iter()
                .map(|s| JsonValue::String(s.clone()))
                .collect(),
        );
        atomic_write(
            &self.skills_dir.join("revoked_skills.json"),
            arr.to_compact_string().as_bytes(),
        )
    }

    pub fn list(&self) -> Vec<&Skill> {
        self.skills.values().collect()
    }

    pub fn get(&self, name: &str) -> Option<&Skill> {
        self.skills.get(&sanitize_skill_name(name))
    }

    pub fn search(&self, query: &str) -> Vec<&Skill> {
        let q = query.to_ascii_lowercase();
        self.skills
            .values()
            .filter(|s| {
                s.name.to_ascii_lowercase().contains(&q)
                    || s.description.to_ascii_lowercase().contains(&q)
                    || s.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }
}

pub fn parse_skill_md(raw: &str, path: PathBuf) -> Result<Skill, String> {
    let trimmed = raw.trim_start();
    if !trimmed.starts_with("---") {
        return Err("missing YAML frontmatter".to_string());
    }
    let after_first = &trimmed[3..];
    let end_idx = after_first
        .find("\n---")
        .ok_or_else(|| "unterminated YAML frontmatter".to_string())?;
    let header = &after_first[..end_idx];
    let body = after_first[end_idx + 4..].trim().to_string();

    let mut name = String::new();
    let mut description = String::new();
    let mut version = "1.0.0".to_string();
    let mut tags = Vec::new();

    for line in header.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            match key {
                "name" => name = sanitize_skill_name(val),
                "description" => description = val.to_string(),
                "version" => version = val.to_string(),
                "tags" => {
                    let inner = val.trim_start_matches('[').trim_end_matches(']');
                    tags = inner
                        .split(',')
                        .map(|t| t.trim().trim_matches('"').to_string())
                        .filter(|t| !t.is_empty())
                        .collect();
                }
                _ => {}
            }
        }
    }

    if name.is_empty() {
        return Err("SKILL.md missing required 'name' field".to_string());
    }

    Ok(Skill {
        name,
        description,
        version,
        tags,
        body,
        path,
    })
}

fn sanitize_skill_name(name: &str) -> String {
    name.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

fn load_revoked(path: &PathBuf) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(JsonValue::Array(items)) = parse_json(&raw) {
            for item in items {
                if let Some(s) = item.as_str() {
                    set.insert(s.to_string());
                }
            }
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_create_search_and_revoke() {
        let dir = std::env::temp_dir().join("hostagent_skills_test");
        let _ = fs::remove_dir_all(&dir);

        let mut reg = SkillRegistry::load(dir.clone()).expect("load");
        reg.create_skill(
            "rust-audit",
            "Audits Rust crates for unsafe blocks",
            vec!["rust".to_string(), "security".to_string()],
            "# Steps\n1. Run cargo check\n2. Inspect unsafe blocks.",
            false,
        )
        .expect("create");
        assert_eq!(reg.search("security").len(), 1);

        reg.revoke_skill("rust-audit").expect("revoke");
        assert!(reg.get("rust-audit").is_none());
        assert!(reg
            .create_skill("rust-audit", "retry", vec![], "body", true)
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
