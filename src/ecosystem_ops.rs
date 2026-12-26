//! Smart Home (Philips Hue, Home Assistant, HomeKit), Secrets Vault (`SecretRef` / 1Password),
//! OAuth Subscription PKCE Auth, and Policy-as-Code (`policy.json`) Engine.

use crate::json::JsonValue;
use crate::ledger::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

// ---------------------------------------------------------------------------
// 1. Smart Home / IoT
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmartHomeTarget {
    PhilipsHue { bridge_ip: String, username: String, light_id: u16 },
    HomeAssistant { base_url: String, token: String, domain: String, service: String, entity_id: String },
    HomeKitBridge { bridge_url: String, accessory_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartHomeDispatch {
    pub platform: String,
    pub method: String,
    pub url: String,
    pub json_body: String,
}

impl SmartHomeTarget {
    pub fn plan_toggle(&self, on: bool, brightness_pct: Option<u8>) -> Result<SmartHomeDispatch, String> {
        match self {
            SmartHomeTarget::PhilipsHue { bridge_ip, username, light_id } => {
                let mut m = BTreeMap::new();
                m.insert("on".to_string(), JsonValue::Bool(on));
                if let Some(bri) = brightness_pct {
                    let scaled = ((bri.min(100) as f64) * 2.54).round() as u32;
                    m.insert("bri".to_string(), JsonValue::Number(scaled as f64));
                }
                Ok(SmartHomeDispatch {
                    platform: "philips-hue".to_string(),
                    method: "PUT".to_string(),
                    url: format!("http://{}/api/{}/lights/{}/state", bridge_ip.trim(), username.trim(), light_id),
                    json_body: JsonValue::Object(m).to_compact_string(),
                })
            }
            SmartHomeTarget::HomeAssistant { base_url, domain, service, entity_id, .. } => {
                let mut m = BTreeMap::new();
                m.insert("entity_id".to_string(), JsonValue::String(entity_id.clone()));
                Ok(SmartHomeDispatch {
                    platform: "home-assistant".to_string(),
                    method: "POST".to_string(),
                    url: format!("{}/api/services/{}/{}", base_url.trim_end_matches('/'), domain.trim(), service.trim()),
                    json_body: JsonValue::Object(m).to_compact_string(),
                })
            }
            SmartHomeTarget::HomeKitBridge { bridge_url, accessory_id } => {
                let mut m = BTreeMap::new();
                m.insert("accessory_id".to_string(), JsonValue::String(accessory_id.clone()));
                m.insert("on".to_string(), JsonValue::Bool(on));
                Ok(SmartHomeDispatch {
                    platform: "homekit-bridge".to_string(),
                    method: "POST".to_string(),
                    url: format!("{}/characteristics", bridge_url.trim_end_matches('/')),
                    json_body: JsonValue::Object(m).to_compact_string(),
                })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Secrets Vault (`SecretRef` — 1Password `op://`, `env://`, `file://`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRef {
    OnePassword(String), // op://Vault/Item/Field
    EnvVar(String),      // env://OPENAI_API_KEY
    File(String),        // file:///run/secrets/token
}

impl SecretRef {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.starts_with("op://") {
            Ok(SecretRef::OnePassword(s.to_string()))
        } else if let Some(var) = s.strip_prefix("env://") {
            if var.is_empty() {
                return Err("env:// SecretRef missing variable name".to_string());
            }
            Ok(SecretRef::EnvVar(var.to_string()))
        } else if let Some(path) = s.strip_prefix("file://") {
            if path.is_empty() {
                return Err("file:// SecretRef missing path".to_string());
            }
            Ok(SecretRef::File(path.to_string()))
        } else {
            Err("SecretRef must start with op://, env://, or file://".to_string())
        }
    }

    pub fn resolve(&self) -> Result<String, String> {
        match self {
            SecretRef::EnvVar(var) => std::env::var(var)
                .map_err(|_| format!("SecretRef env://{} not set", var)),
            SecretRef::File(path) => fs::read_to_string(path)
                .map(|s| s.trim().to_string())
                .map_err(|e| format!("SecretRef file:// read failed: {}", e)),
            SecretRef::OnePassword(uri) => {
                let out = Command::new("op")
                    .args(["read", uri])
                    .output()
                    .map_err(|e| format!("1Password CLI `op` not available: {}", e))?;
                if !out.status.success() {
                    return Err("1Password `op read` failed".to_string());
                }
                Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. OAuth Subscription PKCE Auth (ChatGPT/Codex/Copilot/Google/GitHub)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthPkceFlow {
    pub provider: String,
    pub authorize_url: String,
    pub code_challenge_sha256: String,
    pub redirect_uri: String,
}

pub fn build_oauth_pkce_flow(provider: &str, client_id: &str, verifier: &str, redirect_uri: &str) -> Result<OAuthPkceFlow, String> {
    if client_id.trim().is_empty() || verifier.len() < 16 {
        return Err("OAuth PKCE requires non-empty client_id and verifier >= 16 chars".to_string());
    }
    let auth_base = match provider.trim().to_ascii_lowercase().as_str() {
        "openai" | "chatgpt" | "codex" => "https://auth.openai.com/oauth/authorize",
        "github" | "copilot" => "https://github.com/login/oauth/authorize",
        "google" | "gemini" => "https://accounts.google.com/o/oauth2/v2/auth",
        other => return Err(format!("unsupported OAuth subscription provider '{}'", other)),
    };
    let challenge = sha256_hex(verifier.as_bytes());
    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256",
        auth_base,
        client_id.trim(),
        redirect_uri.trim(),
        challenge
    );
    Ok(OAuthPkceFlow {
        provider: provider.to_string(),
        authorize_url: url,
        code_challenge_sha256: challenge,
        redirect_uri: redirect_uri.to_string(),
    })
}

// ---------------------------------------------------------------------------
// 4. Policy-as-Code Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyEffect {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub id: String,
    pub scope: String,         // e.g. "shell", "browser", "computer_use", "smart_home", "*"
    pub action_prefix: String, // e.g. "rm", "click", "lights"
    pub effect: PolicyEffect,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyEngine {
    pub rules: Vec<PolicyRule>,
}

impl PolicyEngine {
    pub fn default_hardened() -> Self {
        Self {
            rules: vec![
                PolicyRule {
                    id: "deny-destructive-shell".into(),
                    scope: "shell".into(),
                    action_prefix: "rm -rf".into(),
                    effect: PolicyEffect::Deny,
                },
                PolicyRule {
                    id: "approve-computer-use".into(),
                    scope: "computer_use".into(),
                    action_prefix: "".into(),
                    effect: PolicyEffect::RequireApproval,
                },
                PolicyRule {
                    id: "allow-readonly-browser".into(),
                    scope: "browser".into(),
                    action_prefix: "fetch".into(),
                    effect: PolicyEffect::Allow,
                },
            ],
        }
    }

    /// Evaluates `(scope, action)` fail-closed: Deny > RequireApproval > Allow > default RequireApproval.
    pub fn evaluate(&self, scope: &str, action: &str) -> PolicyEffect {
        let mut matched: Option<PolicyEffect> = None;
        for rule in &self.rules {
            let scope_ok = rule.scope == "*" || rule.scope.eq_ignore_ascii_case(scope);
            let act_ok = rule.action_prefix.is_empty() || action.starts_with(&rule.action_prefix);
            if scope_ok && act_ok {
                match rule.effect {
                    PolicyEffect::Deny => return PolicyEffect::Deny,
                    PolicyEffect::RequireApproval => matched = Some(PolicyEffect::RequireApproval),
                    PolicyEffect::Allow => {
                        if matched.is_none() {
                            matched = Some(PolicyEffect::Allow);
                        }
                    }
                }
            }
        }
        matched.unwrap_or(PolicyEffect::RequireApproval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_home_secretref_oauth_and_policy_as_code_work() {
        let hue = SmartHomeTarget::PhilipsHue {
            bridge_ip: "192.168.1.20".into(),
            username: "hueuser".into(),
            light_id: 1,
        }
        .plan_toggle(true, Some(80))
        .unwrap();
        assert!(hue.url.contains("/lights/1/state"));
        assert!(hue.json_body.contains("\"on\":true"));

        assert_eq!(
            SecretRef::parse("op://Personal/OpenAI/key").unwrap(),
            SecretRef::OnePassword("op://Personal/OpenAI/key".into())
        );
        assert!(SecretRef::parse("plaintext-secret").is_err());

        let pkce = build_oauth_pkce_flow("openai", "client-123", "verifier_secret_1234567890", "http://127.0.0.1:8788/cb").unwrap();
        assert!(pkce.authorize_url.contains("auth.openai.com"));

        let pe = PolicyEngine::default_hardened();
        assert_eq!(pe.evaluate("shell", "rm -rf /"), PolicyEffect::Deny);
        assert_eq!(pe.evaluate("browser", "fetch https://example.com"), PolicyEffect::Allow);
        assert_eq!(pe.evaluate("computer_use", "click 10 20"), PolicyEffect::RequireApproval);
    }
}
