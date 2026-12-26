//! Fail-Closed Workspace `SnapshotGuard` — SHA-256 backup & instant rollback before any file edit.

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::ledger::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub id: String,
    pub target_path: PathBuf,
    pub existed: bool,
    pub sha256: String,
    pub created_at: u64,
}

#[derive(Debug, Clone)]
pub struct SnapshotGuard {
    snapshots_dir: PathBuf,
}

impl SnapshotGuard {
    pub fn new(snapshots_dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&snapshots_dir).map_err(|e| e.to_string())?;
        Ok(Self { snapshots_dir })
    }

    /// Takes a fail-closed snapshot of `target_path` before modification.
    pub fn capture(&self, target_path: &Path) -> Result<SnapshotRecord, String> {
        let now = now_unix();
        let existed = target_path.exists();
        let bytes = if existed {
            fs::read(target_path).map_err(|e| format!("snapshot read failed: {}", e))?
        } else {
            Vec::new()
        };
        let hash = sha256_hex(&bytes);
        let id = format!("snap_{}_{}", now, &hash[..12]);

        let snap_dir = self.snapshots_dir.join(&id);
        fs::create_dir_all(&snap_dir).map_err(|e| e.to_string())?;
        if existed {
            atomic_write(&snap_dir.join("payload.bin"), &bytes)?;
        }

        let record = SnapshotRecord {
            id: id.clone(),
            target_path: target_path.to_path_buf(),
            existed,
            sha256: hash,
            created_at: now,
        };

        let mut meta = BTreeMap::new();
        meta.insert("id".to_string(), JsonValue::String(record.id.clone()));
        meta.insert(
            "target_path".to_string(),
            JsonValue::String(record.target_path.to_string_lossy().to_string()),
        );
        meta.insert("existed".to_string(), JsonValue::Bool(record.existed));
        meta.insert(
            "sha256".to_string(),
            JsonValue::String(record.sha256.clone()),
        );
        meta.insert(
            "created_at".to_string(),
            JsonValue::Number(record.created_at as f64),
        );
        atomic_write(
            &snap_dir.join("meta.json"),
            JsonValue::Object(meta).to_compact_string().as_bytes(),
        )?;

        Ok(record)
    }

    pub fn list(&self) -> Vec<SnapshotRecord> {
        let mut out = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.snapshots_dir) {
            for e in entries.flatten() {
                let meta_path = e.path().join("meta.json");
                if let Ok(raw) = fs::read_to_string(&meta_path) {
                    if let Ok(v) = parse_json(&raw) {
                        if let Some(rec) = record_from_json(&v) {
                            out.push(rec);
                        }
                    }
                }
            }
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        out
    }

    /// Restores the exact pre-edit state of a snapshot (verified against recorded SHA-256).
    pub fn rollback(&self, snapshot_id: &str) -> Result<PathBuf, String> {
        let snap_dir = self.snapshots_dir.join(snapshot_id);
        let meta_raw = fs::read_to_string(snap_dir.join("meta.json"))
            .map_err(|_| format!("snapshot '{}' not found", snapshot_id))?;
        let val = parse_json(&meta_raw).map_err(|e| e.to_string())?;
        let rec = record_from_json(&val).ok_or_else(|| "invalid snapshot metadata".to_string())?;

        if !rec.existed {
            if rec.target_path.exists() {
                fs::remove_file(&rec.target_path).map_err(|e| e.to_string())?;
            }
            return Ok(rec.target_path);
        }

        let payload = fs::read(snap_dir.join("payload.bin"))
            .map_err(|e| format!("missing snapshot payload: {}", e))?;
        let actual_hash = sha256_hex(&payload);
        if actual_hash != rec.sha256 {
            return Err("snapshot integrity check failed (SHA-256 mismatch)".to_string());
        }
        atomic_write(&rec.target_path, &payload)?;
        Ok(rec.target_path)
    }
}

fn record_from_json(v: &JsonValue) -> Option<SnapshotRecord> {
    Some(SnapshotRecord {
        id: v.get("id")?.as_str()?.to_string(),
        target_path: PathBuf::from(v.get("target_path")?.as_str()?),
        existed: v.get("existed")?.as_bool()?,
        sha256: v.get("sha256")?.as_str()?.to_string(),
        created_at: v.get("created_at")?.as_u64()?,
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_capture_and_rollback() {
        let dir = std::env::temp_dir().join("hostagent_snap_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("code.rs");
        fs::write(&target, b"fn main() { /* v1 */ }").unwrap();

        let guard = SnapshotGuard::new(dir.join("snaps")).unwrap();
        let rec = guard.capture(&target).unwrap();
        fs::write(&target, b"fn main() { /* broken */ }").unwrap();

        guard.rollback(&rec.id).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "fn main() { /* v1 */ }");
        let _ = fs::remove_dir_all(&dir);
    }
}
