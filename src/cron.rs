//! Built-in 5-field Cron Scheduler (`min hour dom month dow`) with persistent job storage.

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronTime {
    pub minute: u8, // 0..=59
    pub hour: u8,   // 0..=23
    pub dom: u8,    // 1..=31
    pub month: u8,  // 1..=12
    pub dow: u8,    // 0..=6 (0 = Sunday)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronJob {
    pub id: String,
    pub schedule: String,
    pub prompt: String,
    pub target_channel: String,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct CronScheduler {
    path: PathBuf,
    jobs: BTreeMap<String, CronJob>,
}

impl CronScheduler {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let mut jobs = BTreeMap::new();
        if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = parse_json(trimmed) {
                    if let Some(job) = job_from_json(&val) {
                        jobs.insert(job.id.clone(), job);
                    }
                }
            }
        }
        Ok(Self { path, jobs })
    }

    pub fn add_job(
        &mut self,
        id: &str,
        schedule: &str,
        prompt: &str,
        target_channel: &str,
    ) -> Result<CronJob, String> {
        validate_cron_expr(schedule)?;
        let job = CronJob {
            id: id.trim().to_string(),
            schedule: schedule.trim().to_string(),
            prompt: prompt.trim().to_string(),
            target_channel: target_channel.trim().to_string(),
            enabled: true,
        };
        if job.id.is_empty() || job.prompt.is_empty() {
            return Err("cron job id and prompt cannot be empty".to_string());
        }
        self.jobs.insert(job.id.clone(), job.clone());
        self.flush()?;
        Ok(job)
    }

    pub fn list(&self) -> Vec<&CronJob> {
        self.jobs.values().collect()
    }

    pub fn due_jobs(&self, now: &CronTime) -> Vec<&CronJob> {
        self.jobs
            .values()
            .filter(|j| j.enabled && cron_matches(&j.schedule, now).unwrap_or(false))
            .collect()
    }

    pub fn flush(&self) -> Result<(), String> {
        let mut buf = String::new();
        for job in self.jobs.values() {
            buf.push_str(&job_to_json(job).to_compact_string());
            buf.push('\n');
        }
        atomic_write(&self.path, buf.as_bytes())
    }
}

pub fn validate_cron_expr(expr: &str) -> Result<(), String> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(format!(
            "cron expression must have 5 fields (min hour dom month dow), got {}",
            parts.len()
        ));
    }
    let bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 6)];
    for (part, (min, max)) in parts.iter().zip(bounds.iter()) {
        let _ = field_matches(part, *min, *min, *max)?;
    }
    Ok(())
}

pub fn cron_matches(expr: &str, time: &CronTime) -> Result<bool, String> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return Err("invalid 5-field cron expression".to_string());
    }
    Ok(field_matches(parts[0], time.minute, 0, 59)?
        && field_matches(parts[1], time.hour, 0, 23)?
        && field_matches(parts[2], time.dom, 1, 31)?
        && field_matches(parts[3], time.month, 1, 12)?
        && field_matches(parts[4], time.dow, 0, 6)?)
}

fn field_matches(field: &str, value: u8, min: u8, max: u8) -> Result<bool, String> {
    for segment in field.split(',') {
        let seg = segment.trim();
        if seg == "*" {
            return Ok(true);
        }
        if let Some(step_str) = seg.strip_prefix("*/") {
            let step: u8 = step_str
                .parse()
                .map_err(|_| format!("invalid cron step '{}'", seg))?;
            if step == 0 {
                return Err("cron step cannot be 0".to_string());
            }
            if (value.saturating_sub(min)) % step == 0 {
                return Ok(true);
            }
            continue;
        }
        if let Some((a_str, b_str)) = seg.split_once('-') {
            let a: u8 = a_str
                .parse()
                .map_err(|_| format!("invalid cron range start '{}'", seg))?;
            let b: u8 = b_str
                .parse()
                .map_err(|_| format!("invalid cron range end '{}'", seg))?;
            if a < min || b > max || a > b {
                return Err(format!("cron range '{}' out of bounds {}..={}", seg, min, max));
            }
            if value >= a && value <= b {
                return Ok(true);
            }
            continue;
        }
        let exact: u8 = seg
            .parse()
            .map_err(|_| format!("invalid cron value '{}'", seg))?;
        if exact < min || exact > max {
            return Err(format!("cron value '{}' out of bounds {}..={}", seg, min, max));
        }
        if value == exact {
            return Ok(true);
        }
    }
    Ok(false)
}

fn job_to_json(j: &CronJob) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("id".to_string(), JsonValue::String(j.id.clone()));
    map.insert("schedule".to_string(), JsonValue::String(j.schedule.clone()));
    map.insert("prompt".to_string(), JsonValue::String(j.prompt.clone()));
    map.insert(
        "target_channel".to_string(),
        JsonValue::String(j.target_channel.clone()),
    );
    map.insert("enabled".to_string(), JsonValue::Bool(j.enabled));
    JsonValue::Object(map)
}

fn job_from_json(v: &JsonValue) -> Option<CronJob> {
    Some(CronJob {
        id: v.get("id")?.as_str()?.to_string(),
        schedule: v.get("schedule")?.as_str()?.to_string(),
        prompt: v.get("prompt")?.as_str()?.to_string(),
        target_channel: v.get("target_channel")?.as_str()?.to_string(),
        enabled: v.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_cron_schedules() {
        let t = CronTime {
            minute: 15,
            hour: 9,
            dom: 1,
            month: 6,
            dow: 1,
        };
        assert!(cron_matches("*/15 9 * * 1-5", &t).unwrap());
        assert!(!cron_matches("0 10 * * *", &t).unwrap());
        assert!(validate_cron_expr("99 * * * *").is_err());
    }
}
