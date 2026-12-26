//! Pinned Plugin Catalog & Revocation Registry (`~/.hostagent/plugins/`).
//!
//! Every installed plugin is pinned by SHA-256 digest and checked against `revoked_plugins.json`
//! before activation (fail-closed on hash mismatch or revocation).

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::ledger::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginManifest {
    pub id: String,
    pub version: String,
    pub tier: String, // "official" | "community"
    pub description: String,
    pub pinned_sha256: String,
    pub entrypoint: String,
}

#[derive(Debug, Clone)]
pub struct PluginCatalog {
    dir: PathBuf,
    plugins: BTreeMap<String, PluginManifest>,
    revoked: BTreeSet<String>,
}

impl PluginCatalog {
    pub fn load(dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let mut plugins = BTreeMap::new();
        let mut revoked = BTreeSet::new();

        let rev_path = dir.join("revoked_plugins.json");
        if let Ok(raw) = fs::read_to_string(&rev_path) {
            if let Ok(JsonValue::Array(items)) = parse_json(&raw) {
                for item in items {
                    if let Some(s) = item.as_str() {
                        revoked.insert(s.to_string());
                    }
                }
            }
        }

        let cat_path = dir.join("catalog.jsonl");
        if let Ok(raw) = fs::read_to_string(&cat_path) {
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                if let Ok(v) = parse_json(t) {
                    if let Some(m) = manifest_from_json(&v) {
                        if !revoked.contains(&m.id) {
                            plugins.insert(m.id.clone(), m);
                        }
                    }
                }
            }
        }

        Ok(Self {
            dir,
            plugins,
            revoked,
        })
    }

    /// Registers a plugin only if its ID is not revoked and its payload matches `expected_sha256`.
    pub fn install_pinned(
        &mut self,
        id: &str,
        version: &str,
        tier: &str,
        description: &str,
        entrypoint: &str,
        payload_bytes: &[u8],
        expected_sha256: &str,
    ) -> Result<PluginManifest, String> {
        let clean_id = id.trim().to_ascii_lowercase();
        if clean_id.is_empty() {
            return Err("plugin id cannot be empty".to_string());
        }
        if self.revoked.contains(&clean_id) {
            return Err(format!("plugin '{}' is revoked and blocked", clean_id));
        }
        let actual = sha256_hex(payload_bytes);
        if actual != expected_sha256.trim().to_ascii_lowercase() {
            return Err(format!(
                "SHA-256 pin mismatch for plugin '{}': expected {}, got {}",
                clean_id, expected_sha256, actual
            ));
        }

        let manifest = PluginManifest {
            id: clean_id.clone(),
            version: version.to_string(),
            tier: tier.to_string(),
            description: description.to_string(),
            pinned_sha256: actual,
            entrypoint: entrypoint.to_string(),
        };
        let payload_path = self.dir.join(format!("{}.plugin", clean_id));
        atomic_write(&payload_path, payload_bytes)?;
        self.plugins.insert(clean_id, manifest.clone());
        self.flush()?;
        Ok(manifest)
    }

    /// Verifies every installed plugin payload on disk against its pinned SHA-256.
    pub fn verify_all(&self) -> Result<usize, String> {
        for (id, manifest) in &self.plugins {
            if self.revoked.contains(id) {
                return Err(format!("revoked plugin '{}' still present", id));
            }
            let payload_path = self.dir.join(format!("{}.plugin", id));
            let bytes = fs::read(&payload_path)
                .map_err(|_| format!("missing payload for plugin '{}'", id))?;
            let actual = sha256_hex(&bytes);
            if actual != manifest.pinned_sha256 {
                return Err(format!(
                    "tampered plugin '{}' detected: expected {}, got {}",
                    id, manifest.pinned_sha256, actual
                ));
            }
        }
        Ok(self.plugins.len())
    }

    pub fn revoke(&mut self, id: &str) -> Result<(), String> {
        let clean_id = id.trim().to_ascii_lowercase();
        self.revoked.insert(clean_id.clone());
        self.plugins.remove(&clean_id);
        let _ = fs::remove_file(self.dir.join(format!("{}.plugin", clean_id)));
        let arr = JsonValue::Array(
            self.revoked
                .iter()
                .map(|s| JsonValue::String(s.clone()))
                .collect(),
        );
        atomic_write(
            &self.dir.join("revoked_plugins.json"),
            arr.to_compact_string().as_bytes(),
        )?;
        self.flush()
    }

    pub fn list(&self) -> Vec<&PluginManifest> {
        self.plugins.values().collect()
    }

    fn flush(&self) -> Result<(), String> {
        let mut buf = String::new();
        for m in self.plugins.values() {
            buf.push_str(&manifest_to_json(m).to_compact_string());
            buf.push('\n');
        }
        atomic_write(&self.dir.join("catalog.jsonl"), buf.as_bytes())
    }
}

fn manifest_to_json(m: &PluginManifest) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("id".to_string(), JsonValue::String(m.id.clone()));
    map.insert("version".to_string(), JsonValue::String(m.version.clone()));
    map.insert("tier".to_string(), JsonValue::String(m.tier.clone()));
    map.insert(
        "description".to_string(),
        JsonValue::String(m.description.clone()),
    );
    map.insert(
        "pinned_sha256".to_string(),
        JsonValue::String(m.pinned_sha256.clone()),
    );
    map.insert(
        "entrypoint".to_string(),
        JsonValue::String(m.entrypoint.clone()),
    );
    JsonValue::Object(map)
}

fn manifest_from_json(v: &JsonValue) -> Option<PluginManifest> {
    Some(PluginManifest {
        id: v.get("id")?.as_str()?.to_string(),
        version: v.get("version")?.as_str()?.to_string(),
        tier: v.get("tier")?.as_str()?.to_string(),
        description: v.get("description")?.as_str()?.to_string(),
        pinned_sha256: v.get("pinned_sha256")?.as_str()?.to_string(),
        entrypoint: v.get("entrypoint")?.as_str()?.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_pin_verification_and_revocation() {
        let dir = std::env::temp_dir().join("hostagent_plugins_test");
        let _ = fs::remove_dir_all(&dir);
        let mut cat = PluginCatalog::load(dir.clone()).unwrap();

        let payload = b"hostcode-bridge-v1";
        let digest = sha256_hex(payload);

        // Wrong hash fails closed
        assert!(cat
            .install_pinned("hostcode-bridge", "1.0.0", "official", "Bridge", "run", payload, "0000")
            .is_err());

        // Exact pin succeeds & verifies
        cat.install_pinned("hostcode-bridge", "1.0.0", "official", "Bridge", "run", payload, &digest)
            .unwrap();
        assert_eq!(cat.verify_all().unwrap(), 1);

        // Revocation removes & blocks reinstall
        cat.revoke("hostcode-bridge").unwrap();
        assert!(cat
            .install_pinned("hostcode-bridge", "1.0.0", "official", "Bridge", "run", payload, &digest)
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
