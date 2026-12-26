//! OS-Level Shell & Code Sandbox (`bwrap`, `firejail`, `sandbox-exec`, `docker`, `podman`, `ssh`, `windows-container`)
//! wrapping `SecurityGate::ValidatedCommand` with hard execution timeouts.

use crate::security::ValidatedCommand;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxKind {
    Bubblewrap(PathBuf),
    Firejail(PathBuf),
    MacOsSeatbelt(PathBuf),
    Docker { bin: PathBuf, image: String },
    Podman { bin: PathBuf, image: String },
    SshRemote { target: String, port: u16 },
    WindowsContainer { image: String },
    None,
}

impl SandboxKind {
    pub fn label(&self) -> String {
        match self {
            SandboxKind::Bubblewrap(p) => format!("bwrap ({})", p.display()),
            SandboxKind::Firejail(p) => format!("firejail ({})", p.display()),
            SandboxKind::MacOsSeatbelt(p) => format!("sandbox-exec ({})", p.display()),
            SandboxKind::Docker { image, .. } => format!("docker ({})", image),
            SandboxKind::Podman { image, .. } => format!("podman ({})", image),
            SandboxKind::SshRemote { target, port } => format!("ssh ({}:{})", target, port),
            SandboxKind::WindowsContainer { image } => format!("windows-container ({})", image),
            SandboxKind::None => "none (SecurityGate AST-only; install bwrap/firejail/docker/podman)".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OsSandbox {
    pub kind: SandboxKind,
    pub allow_network: bool,
    pub require_sandbox: bool,
    pub timeout_secs: u64,
}

impl OsSandbox {
    pub fn discover(allow_network: bool, require_sandbox: bool) -> Self {
        let kind = if let Some(p) = find_bin("bwrap") {
            SandboxKind::Bubblewrap(p)
        } else if let Some(p) = find_bin("firejail") {
            SandboxKind::Firejail(p)
        } else if cfg!(target_os = "macos") {
            if let Some(p) = find_bin("sandbox-exec") {
                SandboxKind::MacOsSeatbelt(p)
            } else if let Some(p) = find_bin("podman") {
                SandboxKind::Podman { bin: p, image: "alpine:3.20".to_string() }
            } else if let Some(p) = find_bin("docker") {
                SandboxKind::Docker { bin: p, image: "alpine:3.20".to_string() }
            } else {
                SandboxKind::None
            }
        } else if let Some(p) = find_bin("podman") {
            SandboxKind::Podman {
                bin: p,
                image: "alpine:3.20".to_string(),
            }
        } else if let Some(p) = find_bin("docker") {
            SandboxKind::Docker {
                bin: p,
                image: "alpine:3.20".to_string(),
            }
        } else {
            SandboxKind::None
        };
        Self {
            kind,
            allow_network,
            require_sandbox,
            timeout_secs: 120,
        }
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.max(1);
        self
    }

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
            SandboxKind::MacOsSeatbelt(bin) => {
                let net_rule = if self.allow_network { "" } else { "(deny network*)" };
                let profile = format!(
                    "(version 1)(allow default)(deny file-write* (subpath \"/System\"))(deny file-write* (subpath \"/Library\"))(deny file-write* (subpath \"/usr\")){}",
                    net_rule
                );
                let mut args = vec!["-p".to_string(), profile, cmd.program.clone()];
                args.extend(cmd.args.clone());
                Ok((bin.to_string_lossy().to_string(), args))
            }
            SandboxKind::Docker { bin, image } | SandboxKind::Podman { bin, image } => {
                let mut args = vec![
                    "run".to_string(),
                    "--rm".to_string(),
                    "--cap-drop=ALL".to_string(),
                    "--security-opt=no-new-privileges".to_string(),
                    "-v".to_string(),
                    format!("{}:/workspace:rw", ws),
                    "-w".to_string(),
                    "/workspace".to_string(),
                ];
                if !self.allow_network {
                    args.push("--network=none".to_string());
                }
                args.push(image.clone());
                args.push(cmd.program.clone());
                args.extend(cmd.args.clone());
                Ok((bin.to_string_lossy().to_string(), args))
            }
            SandboxKind::SshRemote { target, port } => {
                let mut args = vec![
                    "-o".to_string(),
                    "BatchMode=yes".to_string(),
                    "-p".to_string(),
                    port.to_string(),
                    target.clone(),
                    "--".to_string(),
                    cmd.program.clone(),
                ];
                args.extend(cmd.args.clone());
                Ok(("ssh".to_string(), args))
            }
            SandboxKind::WindowsContainer { image } => {
                let mut args = vec![
                    "run".to_string(),
                    "--rm".to_string(),
                    "--isolation=process".to_string(),
                    "-v".to_string(),
                    format!("{}:C:\\workspace", ws),
                    "-w".to_string(),
                    "C:\\workspace".to_string(),
                ];
                if !self.allow_network {
                    args.push("--network=none".to_string());
                }
                args.push(image.clone());
                args.push(cmd.program.clone());
                args.extend(cmd.args.clone());
                Ok(("docker".to_string(), args))
            }
            SandboxKind::None => {
                if self.require_sandbox {
                    return Err(
                        "BLOCKED: strict OS sandbox required, but no sandbox backend is available"
                            .to_string(),
                    );
                }
                Ok((cmd.program.clone(), cmd.args.clone()))
            }
        }
    }

    pub fn run(&self, cmd: &ValidatedCommand, workspace: &Path) -> Result<Output, String> {
        let (prog, argv) = self.wrap_command(cmd, workspace)?;
        let mut child = Command::new(&prog)
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("sandbox exec '{}' failed: {}", prog, e))?;

        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        let out_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(ref mut r) = stdout_pipe {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        });
        let err_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(ref mut r) = stderr_pipe {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        });

        let deadline = Instant::now() + Duration::from_secs(self.timeout_secs.max(1));
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let stdout = out_handle.join().unwrap_or_default();
                    let stderr = err_handle.join().unwrap_or_default();
                    return Ok(Output {
                        status,
                        stdout,
                        stderr,
                    });
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = out_handle.join();
                        let _ = err_handle.join();
                        return Err(format!(
                            "BLOCKED: sandbox command '{}' timed out after {}s",
                            prog, self.timeout_secs
                        ));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("sandbox wait '{}' failed: {}", prog, e));
                }
            }
        }
    }
}

fn find_bin(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
        let exe = dir.join(format!("{}.exe", name));
        if exe.is_file() {
            return Some(exe);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwrap_firejail_seatbelt_and_docker_wrap_command_fail_closed() {
        let cmd = ValidatedCommand {
            program: "ls".to_string(),
            args: vec!["-la".to_string()],
        };
        let ws = PathBuf::from("/tmp/ws");

        let bw = OsSandbox {
            kind: SandboxKind::Bubblewrap(PathBuf::from("/usr/bin/bwrap")),
            allow_network: false,
            require_sandbox: true,
            timeout_secs: 120,
        };
        let (prog, args) = bw.wrap_command(&cmd, &ws).unwrap();
        assert_eq!(prog, "/usr/bin/bwrap");
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.ends_with(&["--".to_string(), "ls".to_string(), "-la".to_string()]));

        let fj = OsSandbox {
            kind: SandboxKind::Firejail(PathBuf::from("/usr/bin/firejail")),
            allow_network: false,
            require_sandbox: true,
            timeout_secs: 120,
        };
        let (fprog, fargs) = fj.wrap_command(&cmd, &ws).unwrap();
        assert_eq!(fprog, "/usr/bin/firejail");
        assert!(fargs.contains(&"--net=none".to_string()));

        let mac = OsSandbox {
            kind: SandboxKind::MacOsSeatbelt(PathBuf::from("/usr/bin/sandbox-exec")),
            allow_network: false,
            require_sandbox: true,
            timeout_secs: 120,
        };
        let (mprog, margs) = mac.wrap_command(&cmd, &ws).unwrap();
        assert_eq!(mprog, "/usr/bin/sandbox-exec");
        assert_eq!(margs[0], "-p");
        assert!(margs[1].contains("(deny network*)"));

        let dk = OsSandbox {
            kind: SandboxKind::Docker {
                bin: PathBuf::from("/usr/bin/docker"),
                image: "alpine:3.20".to_string(),
            },
            allow_network: false,
            require_sandbox: true,
            timeout_secs: 120,
        };
        let (dprog, dargs) = dk.wrap_command(&cmd, &ws).unwrap();
        assert_eq!(dprog, "/usr/bin/docker");
        assert!(dargs.contains(&"--network=none".to_string()));
        assert!(dargs.contains(&"--cap-drop=ALL".to_string()));

        let ssh = OsSandbox {
            kind: SandboxKind::SshRemote {
                target: "user@box".to_string(),
                port: 2222,
            },
            allow_network: true,
            require_sandbox: true,
            timeout_secs: 120,
        };
        let (sprog, sargs) = ssh.wrap_command(&cmd, &ws).unwrap();
        assert_eq!(sprog, "ssh");
        assert!(sargs.contains(&"2222".to_string()));

        let strict_none = OsSandbox {
            kind: SandboxKind::None,
            allow_network: false,
            require_sandbox: true,
            timeout_secs: 120,
        };
        assert!(strict_none.wrap_command(&cmd, &ws).is_err());
    }

    #[test]
    fn sandbox_enforces_command_timeout_on_hanging_process() {
        let sb = OsSandbox {
            kind: SandboxKind::None,
            allow_network: false,
            require_sandbox: false,
            timeout_secs: 1,
        };
        let cmd = ValidatedCommand {
            program: "python3".to_string(),
            args: vec!["-c".to_string(), "import time; time.sleep(5)".to_string()],
        };
        let err = sb.run(&cmd, &std::env::temp_dir()).unwrap_err();
        assert!(err.contains("timed out"), "unexpected err: {}", err);
    }
}
