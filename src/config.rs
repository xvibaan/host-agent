//! Configuration management for HostAgent v2.0 (`~/.hostagent/config.toml`).
//! Zero telemetry by default, multi-provider failover (cloud HTTPS -> local Ollama),
//! and `xvibaan/hostcode` browser integration.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentConfig {
    pub agent_name: String,
    pub home_dir: PathBuf,
    pub workspace_dir: PathBuf,
    pub provider_base_url: String,
    pub model: String,
    pub api_key: String,
    pub fallback_base_url: String,
    pub fallback_model: String,
    pub max_turns: usize,
    pub max_context_chars: usize,
    pub timeout_secs: u64,
    pub require_sandbox: bool,
    pub auto_approve_commands: Vec<String>,
    pub telemetry_enabled: bool,
    pub allow_network_commands: bool,
    pub gateway_bind: String,
    pub gateway_auth_token: String,
}

impl AgentConfig {
    pub fn default_for_home(home_dir: PathBuf, workspace_dir: PathBuf) -> Self {
        Self {
            agent_name: "HostAgent".to_string(),
            home_dir,
            workspace_dir,
            provider_base_url: "http://127.0.0.1:11434/v1".to_string(),
            model: "phi3:mini".to_string(),
            api_key: String::new(),
            fallback_base_url: "http://127.0.0.1:11434/v1".to_string(),
            fallback_model: "phi3:mini".to_string(),
            max_turns: 16,
            max_context_chars: 180_000,
            timeout_secs: 300,
            require_sandbox: true,
            auto_approve_commands: vec![
                "git", "python3", "python", "node", "npm", "npx", "pip", "uv",
                "mkdir", "cp", "mv", "tar", "zip", "unzip", "grep", "find", "sed", "awk", "rg", "jq",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            telemetry_enabled: false,
            allow_network_commands: false,
            gateway_bind: "127.0.0.1:8787".to_string(),
            gateway_auth_token: String::new(),
        }
    }

    pub fn resolve_default() -> Self {
        let base_home = std::env::var("HOSTAGENT_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let user_home = std::env::var("HOME")
                    .or_else(|_| std::env::var("USERPROFILE"))
                    .unwrap_or_else(|_| ".".to_string());
                PathBuf::from(user_home).join(".hostagent")
            });
        let workspace = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut cfg = Self::default_for_home(base_home.clone(), workspace);

        let cfg_file = base_home.join("config.toml");
        if cfg_file.exists() {
            if let Ok(loaded) = Self::load_from_file(&cfg_file, cfg.clone()) {
                cfg = loaded;
            }
        }
        cfg.apply_env_overrides();
        cfg
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("HOSTAGENT_BASE_URL") {
            if !v.trim().is_empty() {
                self.provider_base_url = v;
            }
        }
        if let Ok(v) = std::env::var("HOSTAGENT_MODEL") {
            if !v.trim().is_empty() {
                self.model = v;
            }
        }
        if let Ok(v) = std::env::var("HOSTAGENT_API_KEY") {
            self.api_key = v;
        }
        if let Ok(v) = std::env::var("HOSTAGENT_GATEWAY_TOKEN") {
            self.gateway_auth_token = v;
        }
        if let Ok(v) = std::env::var("HOSTAGENT_TIMEOUT_SECS") {
            if let Ok(n) = v.trim().parse::<u64>() {
                self.timeout_secs = n.clamp(5, 3600);
            }
        }
        if let Ok(v) = std::env::var("HOSTAGENT_MAX_CONTEXT_CHARS") {
            if let Ok(n) = v.trim().parse::<usize>() {
                self.max_context_chars = n.clamp(8_000, 1_000_000);
            }
        }
        if let Ok(v) = std::env::var("HOSTAGENT_REQUIRE_SANDBOX") {
            self.require_sandbox = !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no");
        }
        if let Ok(v) = std::env::var("HOSTAGENT_AUTO_APPROVE_COMMANDS") {
            self.auto_approve_commands = v
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }

    pub fn load_from_file(path: &Path, mut base: Self) -> Result<Self, String> {
        let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let map = parse_simple_toml(&content);
        if let Some(v) = map.get("agent_name") {
            base.agent_name = v.clone();
        }
        if let Some(v) = map.get("provider_base_url") {
            base.provider_base_url = v.clone();
        }
        if let Some(v) = map.get("model") {
            base.model = v.clone();
        }
        if let Some(v) = map.get("api_key") {
            base.api_key = v.clone();
        }
        if let Some(v) = map.get("fallback_base_url") {
            base.fallback_base_url = v.clone();
        }
        if let Some(v) = map.get("fallback_model") {
            base.fallback_model = v.clone();
        }
        if let Some(v) = map.get("max_turns") {
            if let Ok(n) = v.parse::<usize>() {
                base.max_turns = n.clamp(1, 64);
            }
        }
        if let Some(v) = map.get("allow_network_commands") {
            base.allow_network_commands = v == "true";
        }
        if let Some(v) = map.get("timeout_secs") {
            if let Ok(n) = v.parse::<u64>() {
                base.timeout_secs = n.clamp(5, 3600);
            }
        }
        if let Some(v) = map.get("max_context_chars") {
            if let Ok(n) = v.parse::<usize>() {
                base.max_context_chars = n.clamp(8_000, 1_000_000);
            }
        }
        if let Some(v) = map.get("require_sandbox") {
            base.require_sandbox = v != "false";
        }
        if let Some(v) = map.get("auto_approve_commands") {
            base.auto_approve_commands = v
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(v) = map.get("gateway_bind") {
            base.gateway_bind = v.clone();
        }
        if let Some(v) = map.get("gateway_auth_token") {
            base.gateway_auth_token = v.clone();
        }
        base.telemetry_enabled = false;
        Ok(base)
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = format!(
            "# HostAgent v2.0 Configuration (by HOST / ViBAAN)\n\
             agent_name = \"{}\"\n\
             provider_base_url = \"{}\"\n\
             model = \"{}\"\n\
             api_key = \"{}\"\n\
             fallback_base_url = \"{}\"\n\
             fallback_model = \"{}\"\n\
             max_turns = {}\n\
             max_context_chars = {}\n\
             timeout_secs = {}\n\
             require_sandbox = {}\n\
             auto_approve_commands = \"{}\"\n\
             telemetry_enabled = false\n\
             allow_network_commands = {}\n\
             gateway_bind = \"{}\"\n\
             gateway_auth_token = \"{}\"\n",
            escape_toml(&self.agent_name),
            escape_toml(&self.provider_base_url),
            escape_toml(&self.model),
            escape_toml(&self.api_key),
            escape_toml(&self.fallback_base_url),
            escape_toml(&self.fallback_model),
            self.max_turns,
            self.max_context_chars,
            self.timeout_secs,
            self.require_sandbox,
            escape_toml(&self.auto_approve_commands.join(",")),
            self.allow_network_commands,
            escape_toml(&self.gateway_bind),
            escape_toml(&self.gateway_auth_token),
        );
        atomic_write(path, body.as_bytes())
    }

    pub fn memory_path(&self) -> PathBuf {
        self.home_dir.join("memory").join("notes.jsonl")
    }

    pub fn skills_dir(&self) -> PathBuf {
        self.home_dir.join("skills")
    }

    pub fn cron_path(&self) -> PathBuf {
        self.home_dir.join("cron").join("jobs.jsonl")
    }

    pub fn trajectories_dir(&self) -> PathBuf {
        self.home_dir.join("trajectories")
    }

    pub fn ledger_path(&self) -> PathBuf {
        self.home_dir.join("ledger").join("evidence.jsonl")
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.home_dir.join("snapshots")
    }

    pub fn plugins_dir(&self) -> PathBuf {
        self.home_dir.join("plugins")
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.home_dir.join("sessions")
    }
}

/// Disk-full resilient atomic write: writes to `.tmp`, flushes, syncs, then renames.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {}", e))?;
    }
    let tmp_path = path.with_extension("tmp.hostagent");
    let mut file = fs::File::create(&tmp_path).map_err(|e| format!("create tmp failed: {}", e))?;
    if let Err(e) = file.write_all(data) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write failed (possible disk full): {}", e));
    }
    if let Err(e) = file.sync_all() {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("sync failed: {}", e));
    }
    drop(file);
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("atomic rename failed: {}", e)
    })
}

fn escape_toml(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn parse_simple_toml(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_string();
            let mut val = v.trim().to_string();
            if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
                val = val[1..val.len() - 1]
                    .replace("\\\"", "\"")
                    .replace("\\\\", "\\");
            }
            map.insert(key, val);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trip() {
        let dir = std::env::temp_dir().join("hostagent_cfg_v2_test");
        let _ = fs::remove_dir_all(&dir);
        let cfg = AgentConfig::default_for_home(dir.clone(), dir.clone());
        let file = dir.join("config.toml");
        cfg.save_to_file(&file).expect("save");
        let loaded = AgentConfig::load_from_file(&file, cfg.clone()).expect("load");
        assert_eq!(loaded.agent_name, "HostAgent");
        assert!(!loaded.telemetry_enabled);
        let _ = fs::remove_dir_all(&dir);
    }
}
