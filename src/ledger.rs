//! Pure-Rust SHA-256 + Tamper-Evident Hash-Chained `EvidenceLedger` (zero external crates).
//!
//! Every security decision, tool execution, browser navigation, snapshot, and skill mutation
//! is cryptographically chained (`prev_hash` -> `entry_hash`) in `~/.hostagent/ledger/evidence.jsonl`.

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub seq: u64,
    pub timestamp: u64,
    pub category: String,
    pub action: String,
    pub outcome: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone)]
pub struct EvidenceLedger {
    path: PathBuf,
    entries: Vec<LedgerEntry>,
}

impl EvidenceLedger {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let mut entries = Vec::new();
        if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val = parse_json(trimmed)
                    .map_err(|e| format!("corrupt ledger JSON line: {}", e))?;
                let entry = entry_from_json(&val)
                    .ok_or_else(|| "corrupt ledger entry schema".to_string())?;
                entries.push(entry);
            }
        }
        Ok(Self { path, entries })
    }

    pub fn append(
        &mut self,
        category: &str,
        action: &str,
        outcome: &str,
    ) -> Result<LedgerEntry, String> {
        let seq = self.entries.len() as u64 + 1;
        let timestamp = now_unix();
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        let clean_action = redact_secrets(action);
        let clean_outcome = redact_secrets(outcome);
        let entry_hash = compute_entry_hash(
            seq,
            timestamp,
            category,
            &clean_action,
            &clean_outcome,
            &prev_hash,
        );

        let entry = LedgerEntry {
            seq,
            timestamp,
            category: category.to_string(),
            action: clean_action,
            outcome: clean_outcome,
            prev_hash,
            entry_hash,
        };
        self.entries.push(entry.clone());
        self.flush()?;
        Ok(entry)
    }

    /// Cryptographically verifies the entire hash chain from genesis to head.
    pub fn verify_chain(&self) -> Result<usize, String> {
        let mut expected_prev = GENESIS_HASH.to_string();
        for (idx, e) in self.entries.iter().enumerate() {
            let expected_seq = idx as u64 + 1;
            if e.seq != expected_seq {
                return Err(format!(
                    "sequence mismatch at index {}: expected {}, got {}",
                    idx, expected_seq, e.seq
                ));
            }
            if e.prev_hash != expected_prev {
                return Err(format!(
                    "broken prev_hash link at seq {}: expected {}, got {}",
                    e.seq, expected_prev, e.prev_hash
                ));
            }
            let recomputed = compute_entry_hash(
                e.seq,
                e.timestamp,
                &e.category,
                &e.action,
                &e.outcome,
                &e.prev_hash,
            );
            if e.entry_hash != recomputed {
                return Err(format!(
                    "tampered entry detected at seq {}: expected hash {}, got {}",
                    e.seq, recomputed, e.entry_hash
                ));
            }
            expected_prev = e.entry_hash.clone();
        }
        Ok(self.entries.len())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    fn flush(&self) -> Result<(), String> {
        let mut buf = String::new();
        for e in &self.entries {
            buf.push_str(&entry_to_json(e).to_compact_string());
            buf.push('\n');
        }
        atomic_write(&self.path, buf.as_bytes())
    }
}

fn compute_entry_hash(
    seq: u64,
    timestamp: u64,
    category: &str,
    action: &str,
    outcome: &str,
    prev_hash: &str,
) -> String {
    let payload = format!(
        "{}|{}|{}|{}|{}|{}",
        seq, timestamp, category, action, outcome, prev_hash
    );
    sha256_hex(payload.as_bytes())
}

fn entry_to_json(e: &LedgerEntry) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("seq".to_string(), JsonValue::Number(e.seq as f64));
    map.insert(
        "timestamp".to_string(),
        JsonValue::Number(e.timestamp as f64),
    );
    map.insert(
        "category".to_string(),
        JsonValue::String(e.category.clone()),
    );
    map.insert("action".to_string(), JsonValue::String(e.action.clone()));
    map.insert("outcome".to_string(), JsonValue::String(e.outcome.clone()));
    map.insert(
        "prev_hash".to_string(),
        JsonValue::String(e.prev_hash.clone()),
    );
    map.insert(
        "entry_hash".to_string(),
        JsonValue::String(e.entry_hash.clone()),
    );
    JsonValue::Object(map)
}

fn entry_from_json(v: &JsonValue) -> Option<LedgerEntry> {
    Some(LedgerEntry {
        seq: v.get("seq")?.as_u64()?,
        timestamp: v.get("timestamp")?.as_u64()?,
        category: v.get("category")?.as_str()?.to_string(),
        action: v.get("action")?.as_str()?.to_string(),
        outcome: v.get("outcome")?.as_str()?.to_string(),
        prev_hash: v.get("prev_hash")?.as_str()?.to_string(),
        entry_hash: v.get("entry_hash")?.as_str()?.to_string(),
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// FIPS 180-4 compliant pure-Rust SHA-256 (zero external dependencies).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in &h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn ledger_detects_tampering() {
        let path = std::env::temp_dir().join("hostagent_ledger_test.jsonl");
        let _ = fs::remove_file(&path);

        let mut ledger = EvidenceLedger::open(path.clone()).expect("open");
        ledger.append("security", "shell_exec ls", "ALLOW").expect("a1");
        ledger.append("tool", "file_write notes.md", "OK").expect("a2");
        assert_eq!(ledger.verify_chain().expect("valid"), 2);

        // Tamper with the file on disk
        let raw = fs::read_to_string(&path).expect("read");
        let tampered = raw.replace("ALLOW", "BLOCK");
        fs::write(&path, tampered).expect("write");

        let reopened = EvidenceLedger::open(path.clone()).expect("reopen");
        assert!(reopened.verify_chain().is_err());

        let _ = fs::remove_file(&path);
    }
}
