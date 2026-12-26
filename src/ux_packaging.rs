//! Interactive Onboarding Wizard (`hostagent onboard`), Zero-Dep ANSI TUI (`hostagent tui`),
//! Native Package Generators (`.deb`, `AppImage`, `systemd`, `install.sh`, `install.ps1`),
//! and SHA-256 Verified Auto-Updater.

use crate::agent::AgentEngine;
use crate::browser::BrowserEngine;
use crate::config::AgentConfig;
use crate::ledger::sha256_hex;
use crate::provider::LlmProvider;
use crate::workflows::ensure_default_persona_files;
use std::io::{self, BufRead, Write};

pub fn run_onboarding_wizard(config: &mut AgentConfig) -> Result<(), String> {
    println!("=== HostAgent v6.0.0 (Titan Edition) Onboarding Wizard ===");
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    let model = prompt_line(&stdin, &mut stdout, &format!("Primary LLM model [{}]: ", config.model))?;
    if !model.is_empty() {
        config.model = model;
    }
    let url = prompt_line(
        &stdin,
        &mut stdout,
        &format!("Provider base URL [{}]: ", config.provider_base_url),
    )?;
    if !url.is_empty() {
        config.provider_base_url = url;
    }

    let cfg_path = config.home_dir.join("config.toml");
    config.save_to_file(&cfg_path)?;
    ensure_default_persona_files(&config.home_dir)?;
    println!("Saved config to {}", cfg_path.display());
    println!("Initialized SOUL.md, AGENTS.md, USER.md in {}", config.home_dir.display());
    println!("Active browser engine: {}", BrowserEngine::discover().backend.label());
    Ok(())
}

pub fn run_tui(config: &AgentConfig, provider: &dyn LlmProvider) -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let _ = write!(stdout, "\x1b[2J\x1b[H");
    println!("\x1b[1;36m╔════════════════════════════════════════════════════════════════╗\x1b[0m");
    println!("\x1b[1;36m║  HostAgent v6.0.0 TITAN TUI  •  Pure Rust  •  Zero Telemetry  ║\x1b[0m");
    println!("\x1b[1;36m╚════════════════════════════════════════════════════════════════╝\x1b[0m");
    println!("Model: {} | Browser: {}", config.model, BrowserEngine::discover().backend.label());
    println!("Commands: /status  /soul  /clear  /quit\n");

    let mut engine = AgentEngine::new(config, provider)?;
    loop {
        let line = prompt_line(&stdin, &mut stdout, "\x1b[1;32myou>\x1b[0m ")?;
        if line.is_empty() {
            continue;
        }
        match line.as_str() {
            "/quit" | "/exit" => {
                println!("Bye.");
                break;
            }
            "/clear" => {
                let _ = write!(stdout, "\x1b[2J\x1b[H");
                let _ = stdout.flush();
            }
            "/status" => {
                println!("Agent: {} | Model: {} | Telemetry: OFF", config.agent_name, config.model);
            }
            "/soul" => {
                let soul = std::fs::read_to_string(config.home_dir.join("SOUL.md"))
                    .unwrap_or_else(|_| "(SOUL.md not initialized yet; run `hostagent onboard`)".into());
                println!("{}", soul);
            }
            _ => match engine.run_session_turn("tui", &line) {
                Ok(res) => println!("\x1b[1;34mhostagent>\x1b[0m {}\n", res.final_reply),
                Err(e) => println!("\x1b[1;31merror>\x1b[0m {}\n", e),
            },
        }
    }
    Ok(())
}

pub fn generate_installer_bundle(kind: &str, version: &str) -> Result<String, String> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "install.sh" | "linux" | "macos" => Ok(format!(
            "#!/usr/bin/env bash\nset -euo pipefail\necho 'Installing HostAgent v{} (by HOST)...'\ncargo install --path .\nhostagent onboard\n",
            version
        )),
        "install.ps1" | "windows" => Ok(format!(
            "$ErrorActionPreference = 'Stop'\nWrite-Host 'Installing HostAgent v{} (by HOST)...'\ncargo install --path .\nhostagent.exe onboard\n",
            version
        )),
        "deb" => Ok(format!(
            "Package: hostagent\nVersion: {}\nSection: utils\nPriority: optional\nArchitecture: amd64\nMaintainer: ViBAAN (xvibaan) <host@vibaan.local>\nDescription: HostAgent Titan Edition — Pure Rust Zero-Dependency Autonomous AI Agent\n",
            version
        )),
        "appimage" => Ok(format!(
            "#!/usr/bin/env bash\n# AppImage recipe for HostAgent v{}\nmkdir -p AppDir/usr/bin\ncp target/release/hostagent AppDir/usr/bin/hostagent\n",
            version
        )),
        "systemd" => Ok(
            "[Unit]\nDescription=HostAgent v6.0.0 Titan Gateway & Desktop UI\nAfter=network.target\n\n[Service]\nExecStart=%h/.cargo/bin/hostagent desktop --bind 127.0.0.1:8788\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n".to_string()
        ),
        other => Err(format!(
            "unknown installer target '{}' (expected install.sh|install.ps1|deb|appimage|systemd)",
            other
        )),
    }
}

pub fn verify_update_checksum(payload: &[u8], expected_sha256: &str) -> Result<(), String> {
    let actual = sha256_hex(payload);
    if actual != expected_sha256.trim().to_ascii_lowercase() {
        return Err(format!(
            "BLOCKED: auto-update SHA-256 mismatch (expected {}, got {})",
            expected_sha256, actual
        ));
    }
    Ok(())
}

fn prompt_line(stdin: &io::Stdin, stdout: &mut io::Stdout, label: &str) -> Result<String, String> {
    write!(stdout, "{}", label).map_err(|e| e.to_string())?;
    stdout.flush().map_err(|e| e.to_string())?;
    let mut buf = String::new();
    let n = stdin.lock().read_line(&mut buf).map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok("/quit".to_string());
    }
    Ok(buf.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_native_installers_and_verifies_update_checksum() {
        let deb = generate_installer_bundle("deb", "6.0.0").unwrap();
        assert!(deb.contains("Package: hostagent"));
        assert!(deb.contains("Version: 6.0.0"));

        let sh = generate_installer_bundle("install.sh", "6.0.0").unwrap();
        assert!(sh.contains("hostagent onboard"));

        let unit = generate_installer_bundle("systemd", "6.0.0").unwrap();
        assert!(unit.contains("ExecStart="));

        let payload = b"hostagent-release-binary-v6";
        let digest = sha256_hex(payload);
        assert!(verify_update_checksum(payload, &digest).is_ok());
        assert!(verify_update_checksum(payload, "deadbeef").is_err());
    }
}
