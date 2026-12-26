//! Video & Music Generation Adapters (ComfyUI, Fal, Runway, PixVerse, AudioCraft/Lyria HTTP).
//!
//! Pure `std` Rust: builds validated JSON payloads and executes via `curl` subprocess transport
//! (no shell interpolation, TLS enforced for remote endpoints).

use crate::json::JsonValue;
use crate::security::redact_secrets;
use std::collections::BTreeMap;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VideoProvider {
    ComfyUi { base_url: String },
    Fal { api_key: String, model: String },
    Runway { api_key: String },
    PixVerse { api_key: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoGenRequest {
    pub prompt: String,
    pub duration_secs: u8,
    pub aspect_ratio: String,
    pub fps: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MusicProvider {
    LocalComfyAudio { base_url: String },
    HttpAudioApi { endpoint_url: String, api_key: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MusicGenRequest {
    pub prompt: String,
    pub duration_secs: u16,
    pub bpm: Option<u16>,
    pub instrumental: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaDispatchPlan {
    pub provider_name: String,
    pub endpoint_url: String,
    pub headers: Vec<(String, String)>,
    pub json_body: String,
}

impl VideoProvider {
    pub fn plan(&self, req: &VideoGenRequest) -> Result<MediaDispatchPlan, String> {
        if req.prompt.trim().is_empty() {
            return Err("video generation prompt cannot be empty".to_string());
        }
        let mut body = BTreeMap::new();
        body.insert("prompt".to_string(), JsonValue::String(req.prompt.clone()));
        body.insert("duration".to_string(), JsonValue::Number(req.duration_secs.clamp(2, 30) as f64));
        body.insert("aspect_ratio".to_string(), JsonValue::String(req.aspect_ratio.clone()));
        body.insert("fps".to_string(), JsonValue::Number(req.fps.clamp(8, 60) as f64));

        match self {
            VideoProvider::ComfyUi { base_url } => {
                if !base_url.starts_with("http://127.0.0.1") && !base_url.starts_with("http://localhost") && !base_url.starts_with("https://") {
                    return Err("ComfyUI base_url must be localhost or https://".to_string());
                }
                Ok(MediaDispatchPlan {
                    provider_name: "comfyui-video".to_string(),
                    endpoint_url: format!("{}/prompt", base_url.trim_end_matches('/')),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
            VideoProvider::Fal { api_key, model } => {
                if api_key.trim().is_empty() {
                    return Err("Fal API key required".to_string());
                }
                Ok(MediaDispatchPlan {
                    provider_name: "fal-video".to_string(),
                    endpoint_url: format!("https://queue.fal.run/{}", model.trim().trim_start_matches('/')),
                    headers: vec![
                        ("Content-Type".to_string(), "application/json".to_string()),
                        ("Authorization".to_string(), format!("Key {}", api_key.trim())),
                    ],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
            VideoProvider::Runway { api_key } => {
                if api_key.trim().is_empty() {
                    return Err("Runway API key required".to_string());
                }
                Ok(MediaDispatchPlan {
                    provider_name: "runway-video".to_string(),
                    endpoint_url: "https://api.dev.runwayml.com/v1/image_to_video".to_string(),
                    headers: vec![
                        ("Content-Type".to_string(), "application/json".to_string()),
                        ("Authorization".to_string(), format!("Bearer {}", api_key.trim())),
                    ],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
            VideoProvider::PixVerse { api_key } => {
                if api_key.trim().is_empty() {
                    return Err("PixVerse API key required".to_string());
                }
                Ok(MediaDispatchPlan {
                    provider_name: "pixverse-video".to_string(),
                    endpoint_url: "https://app-api.pixverse.ai/openapi/v2/video/text/generate".to_string(),
                    headers: vec![
                        ("Content-Type".to_string(), "application/json".to_string()),
                        ("API-KEY".to_string(), api_key.trim().to_string()),
                    ],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
        }
    }
}

impl MusicProvider {
    pub fn plan(&self, req: &MusicGenRequest) -> Result<MediaDispatchPlan, String> {
        if req.prompt.trim().is_empty() {
            return Err("music generation prompt cannot be empty".to_string());
        }
        let mut body = BTreeMap::new();
        body.insert("prompt".to_string(), JsonValue::String(req.prompt.clone()));
        body.insert("duration_secs".to_string(), JsonValue::Number(req.duration_secs.clamp(5, 300) as f64));
        body.insert("instrumental".to_string(), JsonValue::Bool(req.instrumental));
        if let Some(bpm) = req.bpm {
            body.insert("bpm".to_string(), JsonValue::Number(bpm as f64));
        }

        match self {
            MusicProvider::LocalComfyAudio { base_url } => {
                if !base_url.starts_with("http://127.0.0.1") && !base_url.starts_with("http://localhost") && !base_url.starts_with("https://") {
                    return Err("LocalComfyAudio base_url must be localhost or https://".to_string());
                }
                Ok(MediaDispatchPlan {
                    provider_name: "comfyui-music".to_string(),
                    endpoint_url: format!("{}/audio/generate", base_url.trim_end_matches('/')),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
            MusicProvider::HttpAudioApi { endpoint_url, api_key } => {
                if !endpoint_url.starts_with("https://") {
                    return Err("HttpAudioApi endpoint must use https://".to_string());
                }
                let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
                if !api_key.trim().is_empty() {
                    headers.push(("Authorization".to_string(), format!("Bearer {}", api_key.trim())));
                }
                Ok(MediaDispatchPlan {
                    provider_name: "http-music-api".to_string(),
                    endpoint_url: endpoint_url.clone(),
                    headers,
                    json_body: JsonValue::Object(body).to_compact_string(),
                })
            }
        }
    }
}

pub fn execute_media_plan(plan: &MediaDispatchPlan) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    cmd.args(["-fsS", "--max-time", "120", "-X", "POST"]);
    for (k, v) in &plan.headers {
        cmd.arg("-H").arg(format!("{}: {}", k, v));
    }
    cmd.arg("-d").arg(&plan.json_body).arg(&plan.endpoint_url);
    let out = cmd
        .output()
        .map_err(|e| format!("media '{}' curl failed: {}", plan.provider_name, e))?;
    if !out.status.success() {
        return Err(format!(
            "media '{}' HTTP error: {}",
            plan.provider_name,
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_video_and_music_generation_plans() {
        let vreq = VideoGenRequest {
            prompt: "Cyberpunk rain over Patna".to_string(),
            duration_secs: 6,
            aspect_ratio: "16:9".to_string(),
            fps: 24,
        };
        let comfy = VideoProvider::ComfyUi {
            base_url: "http://127.0.0.1:8188".to_string(),
        }
        .plan(&vreq)
        .unwrap();
        assert_eq!(comfy.endpoint_url, "http://127.0.0.1:8188/prompt");
        assert!(comfy.json_body.contains("Cyberpunk rain"));

        let fal = VideoProvider::Fal {
            api_key: "fal-key".to_string(),
            model: "fal-ai/kling-video".to_string(),
        }
        .plan(&vreq)
        .unwrap();
        assert!(fal.endpoint_url.contains("fal-ai/kling-video"));

        let mreq = MusicGenRequest {
            prompt: "Lo-fi tabla chill beats".to_string(),
            duration_secs: 45,
            bpm: Some(90),
            instrumental: true,
        };
        let mplan = MusicProvider::LocalComfyAudio {
            base_url: "http://127.0.0.1:8188".to_string(),
        }
        .plan(&mreq)
        .unwrap();
        assert!(mplan.json_body.contains("\"bpm\":90"));
    }
}
