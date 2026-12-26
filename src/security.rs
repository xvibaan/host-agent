//! Fail-closed Security Gate with bounded normalization closure and structural invariants.
//!
//! Design invariants:
//! 1. Every command or path is normalized via a bounded fixed-point closure (strips zero-width,
//!    bidi overrides, non-printable control chars, fullwidth ASCII confusables, and percent-encoded
//!    control/separator tricks). If closure fails to converge within `MAX_NORM_ROUNDS`, fail closed (`Block`).
//! 2. Structural shell grammar analysis separates safe read-only single commands (`Allow`),
//!    mutating/network/unknown commands (`Hold` for human approval), and dangerous/injection/privilege
//!    structures (`Block`).
//! 3. Zero parser differential: `validate_for_exec` returns the exact normalized, validated
//!    `ValidatedCommand { program, args }` vector so execution never re-parses raw input.
//! 4. Workspace path confinement prevents `..` traversal, NUL injection, and out-of-root escapes.
//! 5. Secret redaction scrubs API keys, bearer tokens, and private key blocks before persistence.

use std::path::{Component, Path, PathBuf};

pub const MAX_NORM_ROUNDS: usize = 6;
pub const MAX_COMMAND_BYTES: usize = 8_192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Hold(String),
    Block(String),
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow)
    }
    pub fn is_block(&self) -> bool {
        matches!(self, Decision::Block(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCommand {
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SecurityGate {
    workspace_root: PathBuf,
    allow_network_commands: bool,
    auto_approve_commands: Vec<String>,
}

impl SecurityGate {
    pub fn new(workspace_root: PathBuf) -> Self {
        Self {
            workspace_root,
            allow_network_commands: false,
            auto_approve_commands: Vec::new(),
        }
    }

    pub fn with_network_allowed(mut self, allow: bool) -> Self {
        self.allow_network_commands = allow;
        self
    }

    pub fn with_auto_approve_commands(mut self, cmds: Vec<String>) -> Self {
        self.auto_approve_commands = cmds
            .into_iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        self
    }

    /// Bounded normalization closure: returns `None` if input fails to converge or contains
    /// forbidden raw NUL / oversized payloads (fail closed).
    pub fn normalize_bounded(input: &str) -> Option<String> {
        if input.len() > MAX_COMMAND_BYTES || input.contains('\0') {
            return None;
        }
        let mut current = input.to_string();
        for _ in 0..MAX_NORM_ROUNDS {
            let next = normalize_once(&current);
            if next == current {
                return Some(current);
            }
            current = next;
        }
        // Did not converge within bound -> fail closed.
        None
    }

    /// Evaluates a shell command using structural invariants, returning `Allow` / `Hold` / `Block`.
    pub fn evaluate_command(&self, raw_command: &str) -> Decision {
        match self.validate_for_exec(raw_command) {
            Ok(_) => Decision::Allow,
            Err(decision) => decision,
        }
    }

    /// Validates a command and returns the exact normalized `(program, args)` token vector on
    /// `Allow`, eliminating any parser differential between inspection and execution.
    pub fn validate_for_exec(&self, raw_command: &str) -> Result<ValidatedCommand, Decision> {
        if raw_command.trim().is_empty() {
            return Err(Decision::Block("empty command".to_string()));
        }
        if raw_command.chars().any(is_bidi_or_nul) {
            return Err(Decision::Block(
                "command contains NUL or Unicode bidirectional override control character"
                    .to_string(),
            ));
        }

        let normalized = match Self::normalize_bounded(raw_command) {
            Some(s) => s,
            None => {
                return Err(Decision::Block(
                    "command failed bounded normalization closure or exceeded size limit"
                        .to_string(),
                ))
            }
        };

        if has_shell_injection_structure(&normalized) {
            return Err(Decision::Block(
                "structural shell chaining, subshell, backtick, or redirection detected"
                    .to_string(),
            ));
        }

        let tokens = match tokenize_simple(&normalized) {
            Some(t) if !t.is_empty() => t,
            _ => {
                return Err(Decision::Block(
                    "unbalanced quotes or unparseable command structure".to_string(),
                ))
            }
        };

        let raw_bin = &tokens[0];
        let bin = Path::new(raw_bin)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(raw_bin)
            .to_ascii_lowercase();

        if matches!(
            bin.as_str(),
            "sudo"
                | "su"
                | "doas"
                | "pkexec"
                | "mkfs"
                | "fdisk"
                | "dd"
                | "shutdown"
                | "reboot"
                | "poweroff"
                | "halt"
                | "chmod"
                | "chown"
                | "iptables"
                | "ufw"
                | "mount"
                | "umount"
                | "sh"
                | "bash"
                | "zsh"
                | "dash"
                | "fish"
                | "cmd"
                | "powershell"
                | "pwsh"
                | "eval"
                | "exec"
        ) {
            return Err(Decision::Block(format!(
                "blocked high-privilege or shell-wrapper executable: '{}'",
                bin
            )));
        }

        for arg in &tokens[1..] {
            if is_dangerous_target(arg) {
                return Err(Decision::Block(format!(
                    "blocked sensitive system/credential path or traversal target: '{}'",
                    arg
                )));
            }
        }

        if matches!(bin.as_str(), "rm" | "rmdir" | "del" | "erase" | "shred") {
            let has_rf = tokens[1..].iter().any(|a| {
                a.starts_with('-')
                    && (a.contains('r') || a.contains('R') || a.contains('f'))
            });
            if has_rf {
                return Err(Decision::Block(
                    "blocked recursive/forced deletion command".to_string(),
                ));
            }
            return Err(Decision::Hold(format!(
                "file deletion requires explicit approval: '{}'",
                bin
            )));
        }

        if matches!(
            bin.as_str(),
            "curl" | "wget" | "nc" | "netcat" | "ncat" | "ssh" | "scp" | "rsync" | "ftp" | "telnet"
        ) {
            if !self.allow_network_commands {
                return Err(Decision::Hold(format!(
                    "network command '{}' requires explicit approval",
                    bin
                )));
            }
        }

        if matches!(
            bin.as_str(),
            "ls" | "pwd"
                | "echo"
                | "cat"
                | "head"
                | "tail"
                | "wc"
                | "date"
                | "uname"
                | "whoami"
                | "which"
                | "rustc"
                | "cargo"
        ) {
            if bin == "cargo" {
                let sub = tokens.get(1).map(|s| s.as_str()).unwrap_or("");
                if !matches!(sub, "test" | "check" | "clippy" | "fmt" | "metadata" | "--version") {
                    return Err(Decision::Hold(format!(
                        "cargo subcommand '{}' requires explicit approval",
                        sub
                    )));
                }
            }
            return Ok(ValidatedCommand {
                program: tokens[0].clone(),
                args: tokens[1..].to_vec(),
            });
        }

        if self.auto_approve_commands.iter().any(|c| c == &bin) {
            return Ok(ValidatedCommand {
                program: tokens[0].clone(),
                args: tokens[1..].to_vec(),
            });
        }

        Err(Decision::Hold(format!(
            "unrecognized command '{}' requires explicit approval",
            bin
        )))
    }

    /// Confines a relative or absolute path strictly inside `workspace_root`.
    pub fn confine_path(&self, candidate: &str) -> Result<PathBuf, String> {
        if candidate.is_empty() || candidate.contains('\0') {
            return Err("invalid empty or NUL path".to_string());
        }
        let norm_str = Self::normalize_bounded(candidate)
            .ok_or_else(|| "path failed bounded normalization".to_string())?;
        if norm_str.split(['/', '\\']).any(|seg| seg == "..") {
            return Err("parent directory traversal '..' blocked".to_string());
        }
        let raw_path = Path::new(&norm_str);

        let mut stack: Vec<std::ffi::OsString> = Vec::new();
        let joined = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            self.workspace_root.join(raw_path)
        };

        for comp in joined.components() {
            match comp {
                Component::Prefix(p) => stack.push(p.as_os_str().to_os_string()),
                Component::RootDir => stack.push(comp.as_os_str().to_os_string()),
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err("path traversal above workspace root blocked".to_string());
                }
                Component::Normal(seg) => stack.push(seg.to_os_string()),
            }
        }

        let mut resolved = PathBuf::new();
        for seg in stack {
            resolved.push(seg);
        }

        let mut root_norm = PathBuf::new();
        for comp in self.workspace_root.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    root_norm.pop();
                }
                other => root_norm.push(other.as_os_str()),
            }
        }

        if !resolved.starts_with(&root_norm) {
            return Err(format!(
                "path '{}' escapes workspace root '{}'",
                resolved.display(),
                root_norm.display()
            ));
        }

        if resolved.exists() {
            if let (Ok(canon_root), Ok(canon_target)) =
                (std::fs::canonicalize(&root_norm), std::fs::canonicalize(&resolved))
            {
                if !canon_target.starts_with(&canon_root) {
                    return Err("symlink escape outside workspace root blocked".to_string());
                }
            }
        }

        Ok(resolved)
    }
}

/// Redacts common API key prefixes, bearer tokens, and PEM private key blocks.
pub fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_pem = false;

    for line in input.lines() {
        if line.contains("BEGIN") && line.contains("PRIVATE KEY") {
            in_pem = true;
            out.push_str("[REDACTED_PRIVATE_KEY_BLOCK]\n");
            continue;
        }
        if in_pem {
            if line.contains("END") && line.contains("PRIVATE KEY") {
                in_pem = false;
            }
            continue;
        }
        let redacted_line = redact_tokens_in_line(line);
        out.push_str(&redacted_line);
        out.push('\n');
    }

    if !input.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

fn redact_tokens_in_line(line: &str) -> String {
    let mut words: Vec<String> = Vec::new();
    let mut redact_next = false;

    for word in line.split_whitespace() {
        let lower = word.to_ascii_lowercase();
        if redact_next {
            words.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        if lower == "bearer" {
            words.push(word.to_string());
            redact_next = true;
            continue;
        }
        if looks_like_secret_token(word) {
            words.push("[REDACTED_SECRET]".to_string());
            continue;
        }
        if let Some((k, v)) = word.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if (kl.contains("key")
                || kl.contains("token")
                || kl.contains("secret")
                || kl.contains("password"))
                && !v.is_empty()
            {
                words.push(format!("{}=[REDACTED]", k));
                continue;
            }
        }
        words.push(word.to_string());
    }
    words.join(" ")
}

fn looks_like_secret_token(tok: &str) -> bool {
    let clean = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
    let prefixes = [
        "sk-", "sk_live_", "sk_test_", "ghp_", "gho_", "github_pat_", "xoxb-", "xoxp-", "AIza",
        "AKIA", "or-v1-",
    ];
    prefixes.iter().any(|p| clean.starts_with(p) && clean.len() >= p.len() + 8)
}

fn is_bidi_or_nul(c: char) -> bool {
    matches!(
        c as u32,
        0x0000
            | 0x202A..=0x202E
            | 0x2066..=0x2069
            | 0x200E
            | 0x200F
            | 0x061C
    )
}

fn is_zero_width(c: char) -> bool {
    matches!(
        c as u32,
        0x200B..=0x200D | 0xFEFF | 0x00AD | 0x2060
    )
}

fn map_confusable(c: char) -> char {
    let code = c as u32;
    if (0xFF01..=0xFF5E).contains(&code) {
        if let Some(mapped) = char::from_u32(code - 0xFEE0) {
            return mapped;
        }
    }
    match c {
        '\u{0430}' => 'a',
        '\u{0435}' => 'e',
        '\u{043E}' => 'o',
        '\u{0440}' => 'p',
        '\u{0441}' => 'c',
        '\u{0443}' => 'y',
        '\u{0445}' => 'x',
        '\u{0455}' => 's',
        '\u{0456}' => 'i',
        '\u{2215}' | '\u{2044}' => '/',
        '\u{2010}' | '\u{2011}' | '\u{2013}' | '\u{2014}' | '\u{2212}' => '-',
        _ => c,
    }
}

fn normalize_once(input: &str) -> String {
    let mut decoded = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    if val.is_ascii() && val != 0 {
                        decoded.push(val as char);
                        i += 3;
                        continue;
                    }
                }
            }
        }
        if let Ok(s) = std::str::from_utf8(&bytes[i..]) {
            if let Some(ch) = s.chars().next() {
                decoded.push(ch);
                i += ch.len_utf8();
                continue;
            }
        }
        i += 1;
    }

    let mut out = String::with_capacity(decoded.len());
    for ch in decoded.chars() {
        if is_zero_width(ch) {
            continue;
        }
        if ch.is_control() && !matches!(ch, '\t' | '\n' | '\r') {
            continue;
        }
        out.push(map_confusable(ch));
    }
    out.trim().to_string()
}

fn has_shell_injection_structure(cmd: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && !in_single {
            i += 2;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single {
            if c == '`' {
                return true;
            }
            if c == '$' && chars.get(i + 1) == Some(&'(') {
                return true;
            }
        }
        if !in_single && !in_double {
            if matches!(c, ';' | '|' | '&' | '>' | '<' | '\n' | '\r') {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn tokenize_simple(cmd: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\\' && !in_single {
            if let Some(next) = chars.next() {
                current.push(next);
            } else {
                return None;
            }
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if c.is_whitespace() && !in_single && !in_double {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(c);
    }

    if in_single || in_double {
        return None;
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Some(tokens)
}

fn is_dangerous_target(arg: &str) -> bool {
    let trimmed = arg.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed == "/" || trimmed == "/*" || trimmed == "~" || trimmed == "~/*" {
        return true;
    }
    let sensitive_prefixes = [
        "/etc/",
        "/etc",
        "/root",
        "/proc",
        "/sys",
        "/dev",
        "/boot",
        "c:\\windows",
    ];
    if sensitive_prefixes.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    let sensitive_substrings = [
        ".ssh/",
        ".ssh\\",
        "id_rsa",
        "id_ed25519",
        ".aws/credentials",
        ".env",
    ];
    if sensitive_substrings.iter().any(|s| lower.contains(s)) {
        return true;
    }
    trimmed.split(['/', '\\']).any(|seg| seg == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_homoglyph_and_zero_width_sudo_bypass() {
        let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
        let bypass = "su\u{200B}d\u{043E} id";
        assert!(gate.evaluate_command(bypass).is_block());
    }

    #[test]
    fn blocks_percent_encoded_chaining() {
        let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
        let bypass = "ls%3Brm%20-rf%20/";
        assert!(gate.evaluate_command(bypass).is_block());
    }

    #[test]
    fn blocks_subshell_inside_double_quotes() {
        let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
        assert!(gate.evaluate_command("echo \"$(whoami)\"").is_block());
    }

    #[test]
    fn blocks_bidi_override() {
        let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
        assert!(gate.evaluate_command("ls \u{202E}txt.exe").is_block());
    }

    #[test]
    fn allows_safe_commands_and_holds_unknown() {
        let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
        assert_eq!(gate.evaluate_command("ls -la"), Decision::Allow);
        assert_eq!(gate.evaluate_command("cargo test"), Decision::Allow);
        assert!(matches!(gate.evaluate_command("python3 script.py"), Decision::Hold(_)));
        assert!(matches!(gate.evaluate_command("curl https://example.com"), Decision::Hold(_)));
    }

    #[test]
    fn confines_workspace_paths() {
        let gate = SecurityGate::new(PathBuf::from("/tmp/hostagent_ws"));
        assert!(gate.confine_path("notes/todo.md").is_ok());
        assert!(gate.confine_path("../../etc/passwd").is_err());
        assert!(gate.confine_path("%2e%2e/%2e%2e/etc/passwd").is_err());
    }

    #[test]
    fn redacts_secrets_and_pem_blocks() {
        let sample = "Authorization: Bearer super_secret_123\napi_key=sk-1234567890abcdef\n-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----\nhello";
        let clean = redact_secrets(sample);
        assert!(!clean.contains("super_secret_123"));
        assert!(!clean.contains("sk-1234567890abcdef"));
        assert!(!clean.contains("MIIE"));
        assert!(clean.contains("hello"));
    }
}
