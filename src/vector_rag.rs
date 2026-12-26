//! Semantic RAG, Embedding Client (`Qwen3-Embedding-0.6B`), Vector Store (`sqlite-vec` + pure-Rust
//! cosine index), and Long-Term Memory Bridge (`mem0` / OpenMemory / ContextLattice).

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

pub const DEFAULT_EMBED_DIM: usize = 64;

#[derive(Debug, Clone)]
pub struct VectorRecord {
    pub id: String,
    pub source: String,
    pub text: String,
    pub vector: Vec<f32>,
}

#[derive(Debug, Clone)]
pub struct VectorSearchHit {
    pub id: String,
    pub source: String,
    pub text: String,
    pub score: f32,
}

/// Calls an OpenAI-compatible `/v1/embeddings` server (e.g. local `Qwen3-Embedding-0.6B` on
/// `http://127.0.0.1:8081/v1` via `llama-server` or Ollama).
pub fn fetch_remote_embedding(
    base_url: &str,
    model: &str,
    text: &str,
    api_key: &str,
) -> Result<Vec<f32>, String> {
    let endpoint = format!("{}/embeddings", base_url.trim_end_matches('/'));
    let mut payload = BTreeMap::new();
    payload.insert("model".to_string(), JsonValue::String(model.to_string()));
    payload.insert("input".to_string(), JsonValue::String(text.to_string()));
    let body = JsonValue::Object(payload).to_compact_string();

    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsS",
        "--max-time",
        "15",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
    ]);
    if !api_key.is_empty() {
        cmd.arg("-H")
            .arg(format!("Authorization: Bearer {}", api_key));
    }
    cmd.arg("-d").arg(&body).arg(&endpoint);

    let out = cmd
        .output()
        .map_err(|e| format!("embedding server curl failed: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "embedding server error: {}",
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    let val = parse_json(String::from_utf8_lossy(&out.stdout).trim())
        .map_err(|e| format!("embedding JSON parse error: {}", e))?;
    let arr = val
        .get("data")
        .and_then(|d| d.as_array())
        .and_then(|a| a.first())
        .and_then(|o| o.get("embedding"))
        .and_then(|e| e.as_array())
        .ok_or_else(|| "embedding response missing data[0].embedding".to_string())?;
    let vec: Vec<f32> = arr
        .iter()
        .filter_map(|v| v.as_f64().map(|n| n as f32))
        .collect();
    if vec.is_empty() {
        return Err("empty embedding vector returned".to_string());
    }
    Ok(vec)
}

/// Deterministic offline local feature-hashed n-gram embedder (zero external model required,
/// L2-normalized) used when the local `Qwen3-Embedding-0.6B` server is offline.
pub fn local_embed(text: &str, dim: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; dim.max(8)];
    let lower = text.to_ascii_lowercase();
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.len() < 2 {
            continue;
        }
        let h = fnv1a_64(token.as_bytes());
        let idx = (h as usize) % v.len();
        let sign = if (h >> 63) == 0 { 1.0 } else { -1.0 };
        v[idx] += sign;
    }
    let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in &mut v {
            *x /= norm;
        }
    }
    v
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        dot / denom
    }
}

/// Splits long documents into overlapping RAG chunks.
pub fn chunk_text(text: &str, chunk_chars: usize, overlap_chars: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return Vec::new();
    }
    let size = chunk_chars.max(64);
    let step = size.saturating_sub(overlap_chars.min(size / 2)).max(1);
    let mut chunks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let end = (i + size).min(chars.len());
        chunks.push(chars[i..end].iter().collect());
        if end == chars.len() {
            break;
        }
        i += step;
    }
    chunks
}

/// Persistent local vector index (`~/.hostagent/vectors/index.jsonl`) + `sqlite-vec` DDL export.
#[derive(Debug, Clone)]
pub struct VectorStore {
    path: PathBuf,
    records: Vec<VectorRecord>,
}

impl VectorStore {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let mut records = Vec::new();
        if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            for line in raw.lines() {
                if let Ok(v) = parse_json(line.trim()) {
                    if let (Some(id), Some(source), Some(text), Some(arr)) = (
                        v.get("id").and_then(|s| s.as_str()),
                        v.get("source").and_then(|s| s.as_str()),
                        v.get("text").and_then(|s| s.as_str()),
                        v.get("vector").and_then(|a| a.as_array()),
                    ) {
                        let vector: Vec<f32> = arr
                            .iter()
                            .filter_map(|x| x.as_f64().map(|n| n as f32))
                            .collect();
                        records.push(VectorRecord {
                            id: id.to_string(),
                            source: source.to_string(),
                            text: text.to_string(),
                            vector,
                        });
                    }
                }
            }
        }
        Ok(Self { path, records })
    }

    pub fn upsert(
        &mut self,
        id: &str,
        source: &str,
        text: &str,
        vector: Vec<f32>,
    ) -> Result<(), String> {
        let clean = redact_secrets(text);
        self.records.retain(|r| r.id != id);
        self.records.push(VectorRecord {
            id: id.to_string(),
            source: source.to_string(),
            text: clean,
            vector,
        });
        self.flush()
    }

    pub fn search(&self, query_vec: &[f32], top_k: usize) -> Vec<VectorSearchHit> {
        let mut scored: Vec<VectorSearchHit> = self
            .records
            .iter()
            .map(|r| VectorSearchHit {
                id: r.id.clone(),
                source: r.source.clone(),
                text: r.text.clone(),
                score: cosine_similarity(query_vec, &r.vector),
            })
            .collect();
        scored.sort_by(|a, b| b.score.total_cmp(&a.score));
        scored.into_iter().take(top_k).collect()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Generates `sqlite-vec` virtual table schema SQL for external `sqlite3` + `vec0` indexing.
    pub fn sqlite_vec_schema(dim: usize) -> String {
        format!(
            "CREATE VIRTUAL TABLE IF NOT EXISTS hostagent_vec USING vec0(id TEXT PRIMARY KEY, source TEXT, content TEXT, embedding float[{}]);",
            dim
        )
    }

    fn flush(&self) -> Result<(), String> {
        let mut buf = String::new();
        for r in &self.records {
            let mut m = BTreeMap::new();
            m.insert("id".to_string(), JsonValue::String(r.id.clone()));
            m.insert("source".to_string(), JsonValue::String(r.source.clone()));
            m.insert("text".to_string(), JsonValue::String(r.text.clone()));
            m.insert(
                "vector".to_string(),
                JsonValue::Array(r.vector.iter().map(|&f| JsonValue::Number(f as f64)).collect()),
            );
            buf.push_str(&JsonValue::Object(m).to_compact_string());
            buf.push('\n');
        }
        atomic_write(&self.path, buf.as_bytes())
    }
}

/// Long-Term Semantic Memory Bridge for `mem0`, `OpenMemory`, or `ContextLattice` HTTP servers.
pub fn mem0_add_memory(
    base_url: &str,
    user_id: &str,
    text: &str,
    api_key: &str,
) -> Result<String, String> {
    let endpoint = format!("{}/v1/memories/", base_url.trim_end_matches('/'));
    let mut msg = BTreeMap::new();
    msg.insert("role".to_string(), JsonValue::String("user".to_string()));
    msg.insert(
        "content".to_string(),
        JsonValue::String(redact_secrets(text)),
    );
    let mut payload = BTreeMap::new();
    payload.insert(
        "messages".to_string(),
        JsonValue::Array(vec![JsonValue::Object(msg)]),
    );
    payload.insert("user_id".to_string(), JsonValue::String(user_id.to_string()));
    let body = JsonValue::Object(payload).to_compact_string();

    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsS",
        "--max-time",
        "15",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
    ]);
    if !api_key.is_empty() {
        cmd.arg("-H")
            .arg(format!("Authorization: Token {}", api_key));
    }
    cmd.arg("-d").arg(&body).arg(&endpoint);

    let out = cmd.output().map_err(|e| format!("mem0 curl failed: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "mem0 server error: {}",
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)))
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_store_indexes_and_retrieves_semantic_match() {
        let path = std::env::temp_dir().join("hostagent_vec_test.jsonl");
        let _ = fs::remove_file(&path);

        let mut store = VectorStore::open(path.clone()).unwrap();
        let v1 = local_embed("Rust zero dependency fail closed security gate", DEFAULT_EMBED_DIM);
        let v2 = local_embed("Banana mango smoothie kitchen recipe", DEFAULT_EMBED_DIM);
        store.upsert("doc1", "sec.md", "Rust fail closed security gate", v1).unwrap();
        store.upsert("doc2", "food.md", "Banana mango smoothie", v2).unwrap();

        let q = local_embed("Rust security gate", DEFAULT_EMBED_DIM);
        let hits = store.search(&q, 2);
        assert_eq!(hits[0].id, "doc1");
        assert!(hits[0].score > hits[1].score);
        assert!(VectorStore::sqlite_vec_schema(1024).contains("vec0"));

        let _ = fs::remove_file(&path);
    }
}
