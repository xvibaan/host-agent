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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayBackend {
    LinuxX11,
    LinuxWayland,
    MacOs,
    Windows,
}

impl DisplayBackend {
    pub fn detect() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else if std::env::var("WAYLAND_DISPLAY").map(|v| !v.is_empty()).unwrap_or(false)
            && find_bin("ydotool").is_some()
        {
            Self::LinuxWayland
        } else {
            Self::LinuxX11
        }
    }
}

impl ComputerUseController {
    pub fn new(policy: ComputerUsePolicy, workspace: PathBuf) -> Self {
        Self {
            policy,
            gate: SecurityGate::new(workspace),
        }
    }

    pub fn plan(&self, action: &DesktopAction) -> Result<DesktopCommandPlan, String> {
        self.plan_for_backend(action, DisplayBackend::detect())
    }

    pub fn plan_for_backend(
        &self,
        action: &DesktopAction,
        backend: DisplayBackend,
    ) -> Result<DesktopCommandPlan, String> {
        if !self.policy.enabled {
            return Err("BLOCKED: OS Computer Use is disabled by default (enable ComputerUsePolicy explicitly)".to_string());
        }

        match action {
            DesktopAction::Screenshot { output_rel_path } => {
                let out_path = self.gate.confine_path(output_rel_path)?;
                let out_str = out_path.to_string_lossy().to_string();
                let (prog, args) = match backend {
                    DisplayBackend::MacOs => ("screencapture".to_string(), vec!["-x".to_string(), out_str]),
                    DisplayBackend::LinuxWayland => ("grim".to_string(), vec![out_str]),
                    DisplayBackend::Windows => (
                        "powershell.exe".to_string(),
                        vec![
                            "-NoProfile".to_string(),
                            "-NonInteractive".to_string(),
                            "-Command".to_string(),
                            format!(
                                "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $bmp=New-Object System.Drawing.Bitmap($b.Width,$b.Height); $g=[System.Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size); $bmp.Save('{}')",
                                out_str.replace('\'', "''")
                            ),
                        ],
                    ),
                    DisplayBackend::LinuxX11 => {
                        if find_bin("grim").is_some() {
                            ("grim".to_string(), vec![out_str])
                        } else {
                            ("scrot".to_string(), vec![out_str])
                        }
                    }
                };
                Ok(DesktopCommandPlan {
                    program: prog,
                    args,
                    description: format!("capture desktop screenshot to {}", output_rel_path),
                })
            }
            DesktopAction::MouseMove { x, y } => {
                self.check_bounds(*x, *y)?;
                let (prog, args) = match backend {
                    DisplayBackend::LinuxX11 => (
                        "xdotool".to_string(),
                        vec!["mousemove".to_string(), x.to_string(), y.to_string()],
                    ),
                    DisplayBackend::LinuxWayland => (
                        "ydotool".to_string(),
                        vec!["mousemove".to_string(), "--absolute".to_string(), "-x".to_string(), x.to_string(), "-y".to_string(), y.to_string()],
                    ),
                    DisplayBackend::MacOs => (
                        "cliclick".to_string(),
                        vec![format!("m:{},{}", x, y)],
                    ),
                    DisplayBackend::Windows => (
                        "powershell.exe".to_string(),
                        vec![
                            "-NoProfile".to_string(),
                            "-NonInteractive".to_string(),
                            "-Command".to_string(),
                            format!("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({}, {})", x, y),
                        ],
                    ),
                };
                Ok(DesktopCommandPlan {
                    program: prog,
                    args,
                    description: format!("move mouse to ({}, {})", x, y),
                })
            }
            DesktopAction::MouseClick { x, y, button } => {
                self.check_bounds(*x, *y)?;
                let (prog, args) = match backend {
                    DisplayBackend::LinuxX11 => (
                        "xdotool".to_string(),
                        vec![
                            "mousemove".to_string(),
                            x.to_string(),
                            y.to_string(),
                            "click".to_string(),
                            button.x11_code().to_string(),
                        ],
                    ),
                    DisplayBackend::LinuxWayland => {
                        let code = match button {
                            MouseButton::Left => "0xC0",
                            MouseButton::Right => "0xC1",
                            MouseButton::Middle => "0xC2",
                        };
                        (
                            "ydotool".to_string(),
                            vec!["mousemove".to_string(), "--absolute".to_string(), "-x".to_string(), x.to_string(), "-y".to_string(), y.to_string(), "click".to_string(), code.to_string()],
                        )
                    }
                    DisplayBackend::MacOs => {
                        let cmd = match button {
                            MouseButton::Left => format!("c:{},{}", x, y),
                            MouseButton::Right => format!("rc:{},{}", x, y),
                            MouseButton::Middle => format!("c:{},{}", x, y),
                        };
                        ("cliclick".to_string(), vec![cmd])
                    }
                    DisplayBackend::Windows => (
                        "powershell.exe".to_string(),
                        vec![
                            "-NoProfile".to_string(),
                            "-NonInteractive".to_string(),
                            "-Command".to_string(),
                            format!("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({}, {})", x, y),
                        ],
                    ),
                };
                Ok(DesktopCommandPlan {
                    program: prog,
                    args,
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
                let (prog, args) = match backend {
                    DisplayBackend::LinuxX11 => (
                        "xdotool".to_string(),
                        vec!["type".to_string(), "--clearmodifiers".to_string(), "--".to_string(), text.clone()],
                    ),
                    DisplayBackend::LinuxWayland => (
                        "ydotool".to_string(),
                        vec!["type".to_string(), "--".to_string(), text.clone()],
                    ),
                    DisplayBackend::MacOs => (
                        "osascript".to_string(),
                        vec!["-e".to_string(), format!("tell application \"System Events\" to keystroke \"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))],
                    ),
                    DisplayBackend::Windows => (
                        "powershell.exe".to_string(),
                        vec![
                            "-NoProfile".to_string(),
                            "-NonInteractive".to_string(),
                            "-Command".to_string(),
                            format!("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('{}')", text.replace('\'', "''")),
                        ],
                    ),
                };
                Ok(DesktopCommandPlan {
                    program: prog,
                    args,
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
                let (prog, args) = match backend {
                    DisplayBackend::LinuxX11 => (
                        "xdotool".to_string(),
                        vec!["key".to_string(), "--clearmodifiers".to_string(), combo.trim().to_string()],
                    ),
                    DisplayBackend::LinuxWayland => (
                        "ydotool".to_string(),
                        vec!["key".to_string(), combo.trim().to_string()],
                    ),
                    DisplayBackend::MacOs => (
                        "osascript".to_string(),
                        vec!["-e".to_string(), format!("tell application \"System Events\" to keystroke \"{}\"", combo.trim().replace('"', ""))],
                    ),
                    DisplayBackend::Windows => (
                        "powershell.exe".to_string(),
                        vec![
                            "-NoProfile".to_string(),
                            "-NonInteractive".to_string(),
                            "-Command".to_string(),
                            format!("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('{}')", combo.trim().replace('\'', "''")),
                        ],
                    ),
                };
                Ok(DesktopCommandPlan {
                    program: prog,
                    args,
                    description: format!("press key combo '{}'", combo.trim()),
                })
            }
            DesktopAction::Scroll { delta_y } => {
                let btn = if *delta_y >= 0 { "4" } else { "5" };
                let repeat = delta_y.unsigned_abs().clamp(1, 20).to_string();
                let (prog, args) = match backend {
                    DisplayBackend::LinuxX11 => (
                        "xdotool".to_string(),
                        vec!["click".to_string(), "--repeat".to_string(), repeat, btn.to_string()],
                    ),
                    DisplayBackend::LinuxWayland => (
                        "ydotool".to_string(),
                        vec!["mousemove".to_string(), "-w".to_string(), "-y".to_string(), delta_y.to_string()],
                    ),
                    DisplayBackend::MacOs => (
                        "cliclick".to_string(),
                        vec![format!("kp:{}", if *delta_y >= 0 { "arrow-up" } else { "arrow-down" })],
                    ),
                    DisplayBackend::Windows => (
                        "powershell.exe".to_string(),
                        vec!["-NoProfile".to_string(), "-NonInteractive".to_string(), "-Command".to_string(), "Add-Type -AssemblyName System.Windows.Forms".to_string()],
                    ),
                };
                Ok(DesktopCommandPlan {
                    program: prog,
                    args,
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
        let exe = dir.join(format!("{}.exe", name));
        if Path::new(&exe).is_file() {
            return Some(exe);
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

    #[test]
    fn computer_use_plans_wayland_macos_and_windows_backends() {
        let ws = std::env::temp_dir();
        let mut policy = ComputerUsePolicy::default();
        policy.enabled = true;
        let ctrl = ComputerUseController::new(policy, ws);

        let wl = ctrl.plan_for_backend(&DesktopAction::MouseMove { x: 10, y: 20 }, DisplayBackend::LinuxWayland).unwrap();
        assert_eq!(wl.program, "ydotool");

        let mac = ctrl.plan_for_backend(&DesktopAction::KeyType { text: "hi".to_string() }, DisplayBackend::MacOs).unwrap();
        assert_eq!(mac.program, "osascript");

        let win = ctrl.plan_for_backend(&DesktopAction::MouseMove { x: 10, y: 20 }, DisplayBackend::Windows).unwrap();
        assert_eq!(win.program, "powershell.exe");
    }
}
