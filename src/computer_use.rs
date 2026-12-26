//! OS-Level Computer Use (Desktop Screenshot + Mouse/Keyboard Automation) — Pure `std` Rust.
//!
//! Fail-closed by default:
//! - Requires explicit `ComputerUsePolicy::enabled = true`
//! - Enforces screen coordinate bounds (`max_x`, `max_y`)
//! - Blocks dangerous OS key combos (`ctrl+alt+del`, `ctrl+alt+backspace`, `alt+f4`, `super+l`)
//! - Builds direct argv commands (`xdotool`, `ydotool`, `scrot`, `grim`, `screencapture`)
//!   with zero shell interpolation and workspace path confinement via `SecurityGate`.

use crate::security::SecurityGate;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputerUsePolicy {
    pub enabled: bool,
    pub max_x: u32,
    pub max_y: u32,
    pub max_type_chars: usize,
    pub blocked_combos: Vec<String>,
}

impl Default for ComputerUsePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_x: 3840,
            max_y: 2160,
            max_type_chars: 500,
            blocked_combos: vec![
                "ctrl+alt+del".to_string(),
                "ctrl+alt+delete".to_string(),
                "ctrl+alt+backspace".to_string(),
                "alt+f4".to_string(),
                "super+l".to_string(),
                "cmd+q".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
}

impl MouseButton {
    pub fn x11_code(&self) -> &'static str {
        match self {
            MouseButton::Left => "1",
            MouseButton::Middle => "2",
            MouseButton::Right => "3",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopAction {
    Screenshot { output_rel_path: String },
    MouseMove { x: u32, y: u32 },
    MouseClick { x: u32, y: u32, button: MouseButton },
    KeyType { text: String },
    KeyCombo { combo: String },
    Scroll { delta_y: i32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopCommandPlan {
    pub program: String,
    pub args: Vec<String>,
    pub description: String,
}

pub struct ComputerUseController {
    pub policy: ComputerUsePolicy,
    pub gate: SecurityGate,
}

impl ComputerUseController {
    pub fn new(policy: ComputerUsePolicy, workspace: PathBuf) -> Self {
        Self {
            policy,
            gate: SecurityGate::new(workspace),
        }
    }

    pub fn plan(&self, action: &DesktopAction) -> Result<DesktopCommandPlan, String> {
        if !self.policy.enabled {
            return Err("BLOCKED: OS Computer Use is disabled by default (enable ComputerUsePolicy explicitly)".to_string());
        }

        match action {
            DesktopAction::Screenshot { output_rel_path } => {
                let out_path = self.gate.confine_path(output_rel_path)?;
                let out_str = out_path.to_string_lossy().to_string();
                let (prog, args) = if cfg!(target_os = "macos") {
                    ("screencapture".to_string(), vec!["-x".to_string(), out_str])
                } else if find_bin("grim").is_some() {
                    ("grim".to_string(), vec![out_str])
                } else {
                    ("scrot".to_string(), vec![out_str])
                };
                Ok(DesktopCommandPlan {
                    program: prog,
                    args,
                    description: format!("capture desktop screenshot to {}", output_rel_path),
                })
            }
            DesktopAction::MouseMove { x, y } => {
                self.check_bounds(*x, *y)?;
                Ok(DesktopCommandPlan {
                    program: "xdotool".to_string(),
                    args: vec!["mousemove".to_string(), x.to_string(), y.to_string()],
                    description: format!("move mouse to ({}, {})", x, y),
                })
            }
            DesktopAction::MouseClick { x, y, button } => {
                self.check_bounds(*x, *y)?;
                Ok(DesktopCommandPlan {
                    program: "xdotool".to_string(),
                    args: vec![
                        "mousemove".to_string(),
                        x.to_string(),
                        y.to_string(),
                        "click".to_string(),
                        button.x11_code().to_string(),
                    ],
                    description: format!("click {:?} at ({}, {})", button, x, y),
                })
            }
            DesktopAction::KeyType { text } => {
                if text.is_empty() || text.len() > self.policy.max_type_chars {
                    return Err(format!(
                        "BLOCKED: key_type length {} out of bounds (1..={})",
                        text.len(),
                        self.policy.max_type_chars
                    ));
                }
                if text.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                    return Err("BLOCKED: control characters not allowed in KeyType".to_string());
                }
                Ok(DesktopCommandPlan {
                    program: "xdotool".to_string(),
                    args: vec![
                        "type".to_string(),
                        "--clearmodifiers".to_string(),
                        "--".to_string(),
                        text.clone(),
                    ],
                    description: format!("type {} chars into focused window", text.len()),
                })
            }
            DesktopAction::KeyCombo { combo } => {
                let norm = combo.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    return Err("key combo cannot be empty".to_string());
                }
                if self.policy.blocked_combos.iter().any(|b| b == &norm) {
                    return Err(format!("BLOCKED: dangerous key combo '{}'", combo));
                }
                Ok(DesktopCommandPlan {
                    program: "xdotool".to_string(),
                    args: vec!["key".to_string(), "--clearmodifiers".to_string(), combo.trim().to_string()],
                    description: format!("press key combo '{}'", combo.trim()),
                })
            }
            DesktopAction::Scroll { delta_y } => {
                let btn = if *delta_y >= 0 { "4" } else { "5" };
                let repeat = delta_y.unsigned_abs().clamp(1, 20).to_string();
                Ok(DesktopCommandPlan {
                    program: "xdotool".to_string(),
                    args: vec![
                        "click".to_string(),
                        "--repeat".to_string(),
                        repeat,
                        btn.to_string(),
                    ],
                    description: format!("scroll delta_y={}", delta_y),
                })
            }
        }
    }

    pub fn execute(&self, action: &DesktopAction) -> Result<String, String> {
        let plan = self.plan(action)?;
        let out = Command::new(&plan.program)
            .args(&plan.args)
            .output()
            .map_err(|e| format!("computer_use '{}' spawn failed: {}", plan.program, e))?;
        if !out.status.success() {
            return Err(format!(
                "computer_use '{}' failed: {}",
                plan.program,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(format!("OK: {}", plan.description))
    }

    fn check_bounds(&self, x: u32, y: u32) -> Result<(), String> {
        if x > self.policy.max_x || y > self.policy.max_y {
            return Err(format!(
                "BLOCKED: coordinates ({}, {}) exceed display bounds ({}, {})",
                x, y, self.policy.max_x, self.policy.max_y
            ));
        }
        Ok(())
    }
}

pub fn probe_desktop_tools() -> Vec<(&'static str, bool)> {
    vec![
        ("xdotool", find_bin("xdotool").is_some()),
        ("ydotool", find_bin("ydotool").is_some()),
        ("scrot", find_bin("scrot").is_some()),
        ("grim", find_bin("grim").is_some()),
    ]
}

fn find_bin(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let p = dir.join(name);
        if Path::new(&p).is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computer_use_enforces_opt_in_bounds_and_blocked_combos() {
        let ws = std::env::temp_dir();
        let disabled = ComputerUseController::new(ComputerUsePolicy::default(), ws.clone());
        assert!(disabled
            .plan(&DesktopAction::MouseMove { x: 100, y: 100 })
            .is_err());

        let mut policy = ComputerUsePolicy::default();
        policy.enabled = true;
        let ctrl = ComputerUseController::new(policy, ws);

        let click = ctrl
            .plan(&DesktopAction::MouseClick {
                x: 200,
                y: 300,
                button: MouseButton::Left,
            })
            .unwrap();
        assert_eq!(click.program, "xdotool");
        assert!(click.args.contains(&"200".to_string()));

        assert!(ctrl
            .plan(&DesktopAction::MouseMove { x: 9999, y: 100 })
            .is_err());
        assert!(ctrl
            .plan(&DesktopAction::KeyCombo {
                combo: "Ctrl+Alt+Del".to_string()
            })
            .is_err());
        assert!(ctrl
            .plan(&DesktopAction::Screenshot {
                output_rel_path: "../../etc/evil.png".to_string()
            })
            .is_err());
    }
}
