//! On-Demand OCR & PDF Document Tools (`tesseract`, `pdftotext`, `pdfinfo`) — P2.
//!
//! Idle RAM: 0 MB (invoked strictly on demand with workspace path confinement & secret redaction).

use crate::security::{redact_secrets, SecurityGate};
use std::path::Path;
use std::process::Command;

pub const MAX_DOC_TEXT_BYTES: usize = 65_536;

/// Extracts text from an image using local `tesseract` OCR (workspace-confined).
pub fn ocr_image(gate: &SecurityGate, raw_path: &str, lang: &str) -> Result<String, String> {
    let path = gate.confine_path(raw_path)?;
    if !path.is_file() {
        return Err(format!("image file not found: {}", path.display()));
    }
    let clean_lang: String = lang
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '_')
        .collect();
    let lang_arg = if clean_lang.is_empty() {
        "eng".to_string()
    } else {
        clean_lang
    };
    let out = Command::new("tesseract")
        .args([&path.to_string_lossy(), "stdout", "-l", &lang_arg])
        .output()
        .map_err(|e| format!("`tesseract` binary not found/failed: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "tesseract error: {}",
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    Ok(cap_and_redact(&out.stdout))
}

/// Extracts text from a PDF using local `pdftotext` (workspace-confined).
pub fn extract_pdf_text(gate: &SecurityGate, raw_path: &str) -> Result<String, String> {
    let path = gate.confine_path(raw_path)?;
    if !path.is_file() {
        return Err(format!("PDF file not found: {}", path.display()));
    }
    let out = Command::new("pdftotext")
        .args([&path.to_string_lossy(), "-"])
        .output()
        .map_err(|e| format!("`pdftotext` (poppler-utils) not found/failed: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "pdftotext error: {}",
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    Ok(cap_and_redact(&out.stdout))
}

pub fn ocr_pdf_tools_status() -> Vec<(&'static str, bool)> {
    vec![
        ("tesseract", find_bin("tesseract")),
        ("pdftotext", find_bin("pdftotext")),
        ("pdfinfo", find_bin("pdfinfo")),
    ]
}

fn cap_and_redact(bytes: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(bytes).to_string();
    if text.len() > MAX_DOC_TEXT_BYTES {
        truncate_utf8_bytes(&mut text, MAX_DOC_TEXT_BYTES);
        text.push_str("\n...[truncated]");
    }
    redact_secrets(&text)
}

fn find_bin(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|d| {
        d.join(name).is_file() || d.join(format!("{}.exe", name)).is_file()
    })
}

pub fn validate_pdf_header(path: &Path) -> bool {
    std::fs::read(path)
        .map(|b| b.starts_with(b"%PDF-"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn ocr_and_pdf_block_path_traversal() {
        let gate = SecurityGate::new(PathBuf::from("/tmp/hostagent_ocr_ws"));
        assert!(ocr_image(&gate, "../../etc/passwd", "eng").is_err());
        assert!(extract_pdf_text(&gate, "../../etc/shadow").is_err());
    }
}

fn truncate_utf8_bytes(s: &mut String, max_bytes: usize) {
    if s.len() > max_bytes {
        let mut idx = max_bytes;
        while idx > 0 && !s.is_char_boundary(idx) {
            idx -= 1;
        }
        s.truncate(idx);
    }
}
