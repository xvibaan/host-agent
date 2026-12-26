//! Adversarial integration tests verifying fail-closed invariants across HostAgent v2.0.

use host_agent::browser::BrowserEngine;
use host_agent::ledger::EvidenceLedger;
use host_agent::plugins::PluginCatalog;
use host_agent::security::SecurityGate;
use std::fs;
use std::path::PathBuf;

#[test]
fn blocks_double_percent_encoded_injection() {
    let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
    assert!(gate.evaluate_command("ls%253Bid").is_block());
}

#[test]
fn blocks_non_converging_deep_percent_encoding() {
    let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
    let deep = "ls%252525252525253Bid";
    assert!(gate.evaluate_command(deep).is_block());
}

#[test]
fn blocks_fullwidth_ascii_privilege_escalation() {
    let gate = SecurityGate::new(PathBuf::from("/tmp/ws"));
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

#[test]
fn blocks_ssrf_and_builds_hostnavik_mcp_call() {
    assert!(BrowserEngine::validate_url("http://169.254.169.254/latest/meta-data/").is_err());
    assert!(BrowserEngine::validate_url("http://127.0.0.1:9222/json").is_err());
    assert!(BrowserEngine::validate_url("gopher://127.0.0.1:6379/_INFO").is_err());
    let rpc = BrowserEngine::build_hostnavik_mcp_payload(
        "open",
        "https://github.com/xvibaan/hostnavik",
    );
    assert!(rpc.contains("hostnavik_open"));
}

#[test]
fn detects_tampered_plugin_payload_on_disk() {
    let dir = std::env::temp_dir().join("hostagent_adv_plugin_test");
    let _ = fs::remove_dir_all(&dir);
    let mut cat = PluginCatalog::load(dir.clone()).unwrap();
    let payload = b"legit-plugin-bytes";
    let digest = host_agent::ledger::sha256_hex(payload);
    cat.install_pinned("p1", "1.0.0", "official", "test", "main", payload, &digest)
        .unwrap();

    // Attacker modifies plugin payload on disk
    fs::write(dir.join("p1.plugin"), b"evil-backdoor-bytes").unwrap();
    assert!(cat.verify_all().is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ledger_chain_detects_single_byte_tamper() {
    let path = std::env::temp_dir().join("hostagent_adv_ledger_test.jsonl");
    let _ = fs::remove_file(&path);
    let mut ledger = EvidenceLedger::open(path.clone()).unwrap();
    ledger.append("security", "cmd", "ALLOW").unwrap();
    ledger.append("browser", "hostnavik", "OK").unwrap();
    assert_eq!(ledger.verify_chain().unwrap(), 2);

    let raw = fs::read_to_string(&path).unwrap();
    fs::write(&path, raw.replace("hostnavik", "hostnav1k")).unwrap();
    let reopened = EvidenceLedger::open(path.clone()).unwrap();
    assert!(reopened.verify_chain().is_err());
    let _ = fs::remove_file(&path);
}
