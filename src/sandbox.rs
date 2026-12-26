//! OS-Level Shell & Code Sandbox (`bwrap` / `firejail`) wrapping `SecurityGate::ValidatedCommand`.
//!
//! Idle RAM: 0 MB (invoked only per command execution).
//! Priority: `bwrap` (bubblewrap) -> `firejail` -> direct `ValidatedCommand` (unless `require_sandbox` is set).

use crate::security::ValidatedCommand;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxKind {
    Bubblewrap(PathBuf),
    Firejail(PathBuf),
    None,
}

impl SandboxKind {
    pub fn label(&self) -> String {
        match self {
            SandboxKind::Bubblewrap(p) => format!("bwrap ({})", p.display()),
            SandboxKind::Firejail(p) => format!("firejail ({})", p.display()),
            SandboxKind::None => "none (SecurityGate AST-only; install bwrap or firejail)".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OsSandbox {
    pub kind: SandboxKind,
    pub allow_network: bool,
    pub require_sandbox: bool,
}

impl OsSandbox {
    pub fn discover(allow_network: bool, require_sandbox: bool) -> Self {
        let kind = if let Some(p) = find_bin("bwrap") {
            SandboxKind::Bubblewrap(p)
        } else if let Some(p) = find_bin("firejail") {
            SandboxKind::Firejail(p)
        } else {
            SandboxKind::None
        };
        Self {
            kind,
            allow_network,
            require_sandbox,
        }
    }

    /// Wraps a `ValidatedCommand` into the exact sandboxed `(program, argv)` without shell interpolation.
    pub fn wrap_command(
        &self,
        cmd: &ValidatedCommand,
        workspace: &Path,
    ) -> Result<(String, Vec<String>), String> {
        let ws = workspace.to_string_lossy().to_string();
        match &self.kind {
            SandboxKind::Bubblewrap(bin) => {
                let mut args = vec![
                    "--die-with-parent".to_string(),
                    "--unshare-pid".to_string(),
                    "--unshare-ipc".to_string(),
                    "--unshare-uts".to_string(),
                    "--ro-bind".to_string(),
                    "/usr".to_string(),
                    "/usr".to_string(),
                    "--ro-bind".to_string(),
                    "/bin".to_string(),
                    "/bin".to_string(),
                    "--ro-bind".to_string(),
                    "/lib".to_string(),
                    "/lib".to_string(),
                    "--proc".to_string(),
                    "/proc".to_string(),
                    "--dev".to_string(),
                    "/dev".to_string(),
                    "--tmpfs".to_string(),
                    "/tmp".to_string(),
                    "--bind".to_string(),
                    ws.clone(),
                    ws.clone(),
                    "--chdir".to_string(),
                    ws,
                ];
                if !self.allow_network {
                    args.push("--unshare-net".to_string());
                }
                args.push("--".to_string());
                args.push(cmd.program.clone());
                args.extend(cmd.args.clone());
                Ok((bin.to_string_lossy().to_string(), args))
            }
            SandboxKind::Firejail(bin) => {
                let mut args = vec![
                    "--quiet".to_string(),
                    "--noprofile".to_string(),
                    format!("--whitelist={}", ws),
                    "--caps.drop=all".to_string(),
                    "--nonewprivs".to_string(),
                ];
                if !self.allow_network {
                    args.push("--net=none".to_string());
                }
                args.push("--".to_string());
                args.push(cmd.program.clone());
                args.extend(cmd.args.clone());
                Ok((bin.to_string_lossy().to_string(), args))
            }
            SandboxKind::None => {
                if self.require_sandbox {
                    return Err(
                        "BLOCKED: strict OS sandbox required, but neither `bwrap` nor `firejail` is installed"
                            .to_string(),
                    );
                }
                Ok((cmd.program.clone(), cmd.args.clone()))
            }
        }
    }

    pub fn run(&self, cmd: &ValidatedCommand, workspace: &Path) -> Result<std::process::Output, String> {
        let (prog, argv) = self.wrap_command(cmd, workspace)?;
        Command::new(&prog)
            .args(&argv)
            .output()
            .map_err(|e| format!("sandbox exec '{}' failed: {}", prog, e))
    }
}

fn find_bin(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwrap_and_firejail_wrap_command_fail_closed() {
        let cmd = ValidatedCommand {
            program: "ls".to_string(),
            args: vec!["-la".to_string()],
        };
        let ws = PathBuf::from("/tmp/ws");

        let bw = OsSandbox {
            kind: SandboxKind::Bubblewrap(PathBuf::from("/usr/bin/bwrap")),
            allow_network: false,
            require_sandbox: true,
        };
        let (prog, args) = bw.wrap_command(&cmd, &ws).unwrap();
        assert_eq!(prog, "/usr/bin/bwrap");
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.ends_with(&["--".to_string(), "ls".to_string(), "-la".to_string()]));

        let fj = OsSandbox {
            kind: SandboxKind::Firejail(PathBuf::from("/usr/bin/firejail")),
            allow_network: false,
            require_sandbox: true,
        };
        let (fprog, fargs) = fj.wrap_command(&cmd, &ws).unwrap();
        assert_eq!(fprog, "/usr/bin/firejail");
        assert!(fargs.contains(&"--net=none".to_string()));

        let strict_none = OsSandbox {
            kind: SandboxKind::None,
            allow_network: false,
            require_sandbox: true,
        };
        assert!(strict_none.wrap_command(&cmd, &ws).is_err());
    }
}
