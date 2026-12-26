//! Adversarial integration tests verifying fail-closed invariants across HostAgent.

use host_agent::security::SecurityGate;
use std::path::PathBuf;

#[test]
fn blocks_double_percent_encoded_injection() {
    let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
    assert!(gate.evaluate_command("ls%253Bid").is_block());
}

#[test]
fn blocks_non_converging_deep_percent_encoding() {
    let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
    // 7 layers of %25 encoding exceeds MAX_NORM_ROUNDS (6) -> fail closed
    let deep = "ls%252525252525253Bid";
    assert!(gate.evaluate_command(deep).is_block());
}

#[test]
fn blocks_fullwidth_ascii_privilege_escalation() {
    let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
    // Fullwidth "ｓｕｄｏ id"
    let fw = "\u{FF53}\u{FF55}\u{FF44}\u{FF4F} id";
    assert!(gate.evaluate_command(fw).is_block());
}

#[test]
fn blocks_credential_file_reads() {
    let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
    assert!(gate.evaluate_command("cat ~/.ssh/id_rsa").is_block());
    assert!(gate.evaluate_command("cat .env").is_block());
    assert!(gate.evaluate_command("head /etc/passwd").is_block());
}

#[test]
fn validated_command_preserves_quoted_args_without_parser_differential() {
    let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
    let v = gate
        .validate_for_exec("echo \"hello host agent\"")
        .expect("should allow");
    assert_eq!(v.program, "echo");
    assert_eq!(v.args, vec!["hello host agent"]);
}

#[test]
fn blocks_windows_backslash_traversal() {
    let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
    assert!(gate.confine_path("..\\..\\Windows\\System32").is_err());
}
