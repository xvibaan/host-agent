//! Persistent local memory store (`~/.hostagent/memory/notes.jsonl`).
//!
//! Features:
//! - Atomic write-temp-rename persistence (survives crashes / disk full without corrupting existing notes)
//! - Bounded per-note size cap (`MAX_NOTE_BYTES`), with reviewed-edit replacement allowing an
//!   oversized legacy note to be cleanly replaced by a smaller reviewed edit
//! - Tag + keyword relevance scoring for fast context retrieval
//! - Automatic secret redaction before saving

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_NOTE_BYTES: usize = 8_192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryEntry {
    pub key: String,
    pub content: String,
    pub tags: Vec<String>,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct MemoryStore {
    path: PathBuf,
    entries: BTreeMap<String, MemoryEntry>,
}

impl MemoryStore {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let mut entries = BTreeMap::new();
        if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = parse_json(trimmed) {
                    if let Some(entry) = entry_from_json(&val) {
                        entries.insert(entry.key.clone(), entry);
                    }
                }
            }
        }
        Ok(Self { path, entries })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Inserts or updates a memory entry. Automatically redacts secrets and enforces size bounds.
    /// If an existing note was somehow over the limit, a reviewed edit within `MAX_NOTE_BYTES`
    /// is always permitted to replace it.
    pub fn upsert(
        &mut self,
        key: &str,
        content: &str,
        tags: Vec<String>,
    ) -> Result<MemoryEntry, String> {
        let clean_key = key.trim();
        if clean_key.is_empty() || clean_key.len() > 128 {
            return Err("memory key must be 1..=128 characters".to_string());
        }
        let redacted = redact_secrets(content.trim());
        if redacted.len() > MAX_NOTE_BYTES {
            return Err(format!(
                "memory note exceeds {} byte limit (got {} bytes)",
                MAX_NOTE_BYTES,
                redacted.len()
            ));
        }

        let clean_tags: Vec<String> = tags
            .into_iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();

        let entry = MemoryEntry {
            key: clean_key.to_string(),
            content: redacted,
            tags: clean_tags,
            updated_at: now_unix(),
        };
        self.entries.insert(entry.key.clone(), entry.clone());
        self.flush()?;
        Ok(entry)
    }

    pub fn get(&self, key: &str) -> Option<&MemoryEntry> {
        self.entries.get(key)
    }

    pub fn delete(&mut self, key: &str) -> Result<bool, String> {
        let removed = self.entries.remove(key).is_some();
        if removed {
            self.flush()?;
        }
        Ok(removed)
    }

    pub fn list(&self) -> Vec<&MemoryEntry> {
        self.entries.values().collect()
    }

    /// Searches memory entries by keyword/tag overlap, returning top `limit` ranked matches.
    pub fn search(&self, query: &str, limit: usize) -> Vec<&MemoryEntry> {
        let terms: Vec<String> = query
            .split_whitespace()
            .map(|t| t.to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if terms.is_empty() {
            return self.entries.values().take(limit).collect();
        }

        let mut scored: Vec<(usize, &MemoryEntry)> = self
            .entries
            .values()
            .filter_map(|e| {
                let kl = e.key.to_ascii_lowercase();
                let cl = e.content.to_ascii_lowercase();
                let mut score = 0usize;
                for t in &terms {
                    if kl.contains(t) {
                        score += 4;
                    }
                    if e.tags.iter().any(|tag| tag == t || tag.contains(t)) {
                        score += 3;
                    }
                    if cl.contains(t) {
                        score += 2;
                    }
                }
                if score > 0 {
                    Some((score, e))
                } else {
                    None
                }
            })
            .collect();

        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.updated_at.cmp(&a.1.updated_at)));
        scored.into_iter().take(limit).map(|(_, e)| e).collect()
    }

    pub fn flush(&self) -> Result<(), String> {
        let mut buf = String::new();
        for entry in self.entries.values() {
            buf.push_str(&entry_to_json(entry).to_compact_string());
            buf.push('\n');
        }
        atomic_write(&self.path, buf.as_bytes())
    }
}

fn entry_to_json(e: &MemoryEntry) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("key".to_string(), JsonValue::String(e.key.clone()));
    map.insert("content".to_string(), JsonValue::String(e.content.clone()));
    map.insert(
        "tags".to_string(),
        JsonValue::Array(e.tags.iter().map(|t| JsonValue::String(t.clone())).collect()),
    );
    map.insert(
        "updated_at".to_string(),
        JsonValue::Number(e.updated_at as f64),
    );
    JsonValue::Object(map)
}

fn entry_from_json(v: &JsonValue) -> Option<MemoryEntry> {
    let key = v.get("key")?.as_str()?.to_string();
    let content = v.get("content")?.as_str()?.to_string();
    let updated_at = v.get("updated_at").and_then(|n| n.as_u64()).unwrap_or(0);
    let tags = v
        .get("tags")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    Some(MemoryEntry {
        key,
        content,
        tags,
        updated_at,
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
    fn memory_persist_search_and_redact() {
        let path = std::env::temp_dir().join("hostagent_mem_test.jsonl");
        let _ = fs::remove_file(&path);

        let mut store = MemoryStore::open(path.clone()).expect("open");
        store
            .upsert(
                "rust_build",
                "Zero-dep Rust agent with token sk-1234567890abcdef",
                vec!["rust".to_string(), "host".to_string()],
            )
            .expect("upsert");

        let reloaded = MemoryStore::open(path.clone()).expect("reopen");
        let hits = reloaded.search("rust", 5);
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].content.contains("sk-1234567890abcdef"));
        let _ = fs::remove_file(&path);
    }
}
