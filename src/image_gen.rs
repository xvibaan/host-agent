//! On-Demand Image Generation & Editing via `sd-server` / `stable-diffusion.cpp` (P0).
//!
//! Idle RAM: 0 MB when invoked via on-demand `sd` CLI, or connects to a running `sd-server`
//! (`http://127.0.0.1:7860/sdapi/v1/txt2img` & `img2img`).

use crate::json::JsonValue;
use crate::multimodal::{base64_encode, detect_image_format};
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ImageGenRequest {
    pub prompt: String,
    pub negative_prompt: String,
    pub width: u32,
    pub height: u32,
    pub steps: u32,
}

impl ImageGenRequest {
    pub fn new(prompt: &str) -> Self {
        Self {
            prompt: prompt.to_string(),
            negative_prompt: "blurry, watermark, lowres".to_string(),
            width: 512,
            height: 512,
            steps: 20,
        }
    }

    pub fn to_sd_server_json(&self, init_image_path: Option<&Path>) -> Result<String, String> {
        if self.prompt.trim().is_empty() {
            return Err("image prompt cannot be empty".to_string());
        }
        let mut map = BTreeMap::new();
        map.insert("prompt".to_string(), JsonValue::String(self.prompt.clone()));
        map.insert(
            "negative_prompt".to_string(),
            JsonValue::String(self.negative_prompt.clone()),
        );
        map.insert("width".to_string(), JsonValue::Number(self.width as f64));
        map.insert("height".to_string(), JsonValue::Number(self.height as f64));
        map.insert("steps".to_string(), JsonValue::Number(self.steps as f64));

        if let Some(img_path) = init_image_path {
            let bytes = fs::read(img_path).map_err(|e| format!("failed to read init image: {}", e))?;
            let fmt = detect_image_format(&bytes)
                .ok_or_else(|| "invalid init image magic bytes".to_string())?;
            let data_uri = format!("data:{};base64,{}", fmt.mime(), base64_encode(&bytes));
            map.insert(
                "init_images".to_string(),
                JsonValue::Array(vec![JsonValue::String(data_uri)]),
            );
        }
        Ok(JsonValue::Object(map).to_compact_string())
    }
}

/// Calls a local `sd-server` (`txt2img` or `img2img`) via zero-dep `curl`.
pub fn call_sd_server(
    base_url: &str,
    req: &ImageGenRequest,
    init_image: Option<&Path>,
) -> Result<String, String> {
    let route = if init_image.is_some() {
        "/sdapi/v1/img2img"
    } else {
        "/sdapi/v1/txt2img"
    };
    let endpoint = format!("{}{}", base_url.trim_end_matches('/'), route);
    let body = req.to_sd_server_json(init_image)?;

    let out = Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "120",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            &body,
            &endpoint,
        ])
        .output()
        .map_err(|e| format!("sd-server curl failed: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "sd-server error: {}",
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    Ok(format!("sd-server {} succeeded ({} bytes)", route, out.stdout.len()))
}

/// Runs `stable-diffusion.cpp` (`sd`) CLI on-demand (0 MB idle RAM).
pub fn run_sd_cli_ondemand(
    model_path: &Path,
    req: &ImageGenRequest,
    out_png: &Path,
) -> Result<String, String> {
    let out = Command::new("sd")
        .args([
            "-m",
            &model_path.to_string_lossy(),
            "-p",
            &req.prompt,
            "-n",
            &req.negative_prompt,
            "-W",
            &req.width.to_string(),
            "-H",
            &req.height.to_string(),
            "--steps",
            &req.steps.to_string(),
            "-o",
            &out_png.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("stable-diffusion.cpp `sd` binary not found/failed: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "sd CLI failed: {}",
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    Ok(format!("generated image -> {}", out_png.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_txt2img_and_img2img_payloads() {
        let req = ImageGenRequest::new("cyberpunk rust robot");
        let txt = req.to_sd_server_json(None).unwrap();
        assert!(txt.contains("\"prompt\":\"cyberpunk rust robot\""));

        let dir = std::env::temp_dir().join("hostagent_sd_test");
        let _ = fs::create_dir_all(&dir);
        let img = dir.join("in.png");
        fs::write(&img, &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x01]).unwrap();
        let edit = req.to_sd_server_json(Some(&img)).unwrap();
        assert!(edit.contains("\"init_images\""));
        let _ = fs::remove_dir_all(&dir);
    }
}
