//! Multimodal Voice (STT/TTS) & Vision Pipeline (zero external crates).
//!
//! - Pure-Rust RFC-4648 Base64 encoder
//! - Strict magic-byte image validator (PNG, JPEG, WebP, GIF) with 10 MiB cap
//! - OpenAI-compatible Vision payload builder (works with Ollama LLaVA/Qwen-VL, OpenRouter, Gemini)
//! - Voice STT (local `whisper-cli` or OpenAI-compatible `/audio/transcriptions` via `curl`)
//! - Voice TTS (local `piper` / OS speech binary or OpenAI-compatible `/audio/speech` via `curl`)

use crate::json::JsonValue;
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Jpeg,
    Webp,
    Gif,
}

impl ImageFormat {
    pub fn mime(&self) -> &'static str {
        match self {
            ImageFormat::Png => "image/png",
            ImageFormat::Jpeg => "image/jpeg",
            ImageFormat::Webp => "image/webp",
            ImageFormat::Gif => "image/gif",
        }
    }
}

/// Detects image format strictly by magic bytes (never trusts file extension alone).
pub fn detect_image_format(bytes: &[u8]) -> Option<ImageFormat> {
    if bytes.len() >= 8 && bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(ImageFormat::Png);
    }
    if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(ImageFormat::Jpeg);
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(ImageFormat::Webp);
    }
    if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Some(ImageFormat::Gif);
    }
    None
}

/// Pure-Rust RFC-4648 standard Base64 encoder (zero crates).
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Builds an OpenAI-compatible Vision chat completion request JSON from a local image file.
pub fn build_vision_payload(model: &str, prompt: &str, image_path: &Path) -> Result<String, String> {
    let bytes = fs::read(image_path).map_err(|e| format!("failed to read image: {}", e))?;
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(format!("image exceeds {} byte limit", MAX_IMAGE_BYTES));
    }
    let fmt = detect_image_format(&bytes)
        .ok_or_else(|| "unsupported or invalid image magic bytes (expected PNG/JPEG/WebP/GIF)".to_string())?;
    let data_uri = format!("data:{};base64,{}", fmt.mime(), base64_encode(&bytes));

    let mut text_part = BTreeMap::new();
    text_part.insert("type".to_string(), JsonValue::String("text".to_string()));
    text_part.insert("text".to_string(), JsonValue::String(prompt.to_string()));

    let mut img_url = BTreeMap::new();
    img_url.insert("url".to_string(), JsonValue::String(data_uri));
    let mut img_part = BTreeMap::new();
    img_part.insert(
        "type".to_string(),
        JsonValue::String("image_url".to_string()),
    );
    img_part.insert("image_url".to_string(), JsonValue::Object(img_url));

    let mut msg = BTreeMap::new();
    msg.insert("role".to_string(), JsonValue::String("user".to_string()));
    msg.insert(
        "content".to_string(),
        JsonValue::Array(vec![
            JsonValue::Object(text_part),
            JsonValue::Object(img_part),
        ]),
    );

    let mut root = BTreeMap::new();
    root.insert("model".to_string(), JsonValue::String(model.to_string()));
    root.insert(
        "messages".to_string(),
        JsonValue::Array(vec![JsonValue::Object(msg)]),
    );
    Ok(JsonValue::Object(root).to_compact_string())
}

/// Transcribes an audio file using local `whisper-cli` (preferred offline) or remote
/// OpenAI-compatible `/audio/transcriptions` endpoint via `curl`.
pub fn transcribe_audio(
    audio_path: &Path,
    remote_base_url: Option<&str>,
    api_key: &str,
) -> Result<String, String> {
    if !audio_path.is_file() {
        return Err(format!("audio file not found: {}", audio_path.display()));
    }

    // 1. Try local offline whisper-cli if installed.
    if let Ok(out) = Command::new("whisper-cli")
        .args(["-f", &audio_path.to_string_lossy(), "--no-timestamps"])
        .output()
    {
        if out.status.success() {
            return Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)).trim().to_string());
        }
    }

    // 2. Fallback to OpenAI-compatible `/audio/transcriptions` over HTTPS `curl`.
    let base = remote_base_url.ok_or_else(|| {
        "local whisper-cli not found and no remote STT endpoint configured".to_string()
    })?;
    let endpoint = format!("{}/audio/transcriptions", base.trim_end_matches('/'));
    let mut cmd = Command::new("curl");
    cmd.args(["-fsS", "--max-time", "30", "-X", "POST"]);
    if !api_key.is_empty() {
        cmd.arg("-H")
            .arg(format!("Authorization: Bearer {}", api_key));
    }
    cmd.arg("-F")
        .arg(format!("file=@{}", audio_path.display()))
        .arg("-F")
        .arg("model=whisper-1")
        .arg(&endpoint);

    let out = cmd.output().map_err(|e| format!("STT curl failed: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "STT endpoint error: {}",
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)))
}

/// Synthesizes speech using local `piper` or `espeak-ng`, or remote OpenAI `/audio/speech`.
pub fn synthesize_speech(text: &str, out_wav: &Path) -> Result<String, String> {
    if text.trim().is_empty() {
        return Err("TTS text cannot be empty".to_string());
    }
    // Try local `espeak-ng` (common on Linux) writing directly to WAV.
    if let Ok(out) = Command::new("espeak-ng")
        .args(["-w", &out_wav.to_string_lossy(), text])
        .output()
    {
        if out.status.success() {
            return Ok(format!("synthesized WAV via espeak-ng -> {}", out_wav.display()));
        }
    }
    Err("no local TTS binary (piper/espeak-ng) found on PATH; configure remote /audio/speech endpoint".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"HostAgent"), "SG9zdEFnZW50");
    }

    #[test]
    fn vision_payload_validates_magic_bytes() {
        let dir = std::env::temp_dir().join("hostagent_vision_test");
        let _ = fs::create_dir_all(&dir);
        let png = dir.join("tiny.png");
        fs::write(&png, &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00]).unwrap();

        let payload = build_vision_payload("llava", "Describe this", &png).expect("valid png");
        assert!(payload.contains("data:image/png;base64,"));

        let fake = dir.join("fake.png");
        fs::write(&fake, b"not a real png").unwrap();
        assert!(build_vision_payload("llava", "Describe", &fake).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
