//! Multi-Machine Node Registry, LAN Bonjour/mDNS Service Descriptor & Cloud Worker Profiles.
//!
//! Pure `std` Rust: manages paired desktop/server nodes (no mobile apps required), builds
//! SSH/HTTP remote dispatch plans, and defines Cloud Worker profiles (warm images & placement).

use crate::json::{parse_json, JsonValue};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeTransport {
    Http { base_url: String },
    Ssh { target: String, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerNode {
    pub id: String,
    pub hostname: String,
    pub os: String,
    pub transport: NodeTransport,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudWorkerProfile {
    pub name: String,
    pub provider: String, // e.g. "docker", "fly", "hetzner", "railway", "cloudflare-containers"
    pub warm_image: String,
    pub region: String,
    pub cpu_cores: u8,
    pub ram_mb: u32,
}

pub struct NodeRegistry {
    path: PathBuf,
    nodes: BTreeMap<String, PeerNode>,
}

impl NodeRegistry {
    pub fn load(path: PathBuf) -> Result<Self, String> {
        let mut nodes = BTreeMap::new();
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read nodes registry: {}", e))?;
            if let Ok(JsonValue::Array(arr)) = parse_json(&raw) {
                for item in arr {
                    let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let hostname = item.get("hostname").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let os = item.get("os").and_then(|v| v.as_str()).unwrap_or("linux").to_string();
                    let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("http");
                    let transport = if kind == "ssh" {
                        NodeTransport::Ssh {
                            target: item.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                            port: item.get("port").and_then(|v| v.as_u64()).unwrap_or(22) as u16,
                        }
                    } else {
                        NodeTransport::Http {
                            base_url: item.get("base_url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        }
                    };
                    let capabilities = item
                        .get("capabilities")
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                        .unwrap_or_default();
                    if !id.is_empty() {
                        nodes.insert(
                            id.clone(),
                            PeerNode {
                                id,
                                hostname,
                                os,
                                transport,
                                capabilities,
                            },
                        );
                    }
                }
            }
        }
        Ok(Self { path, nodes })
    }

    pub fn register(&mut self, node: PeerNode) -> Result<(), String> {
        if node.id.trim().is_empty() {
            return Err("node id cannot be empty".to_string());
        }
        self.nodes.insert(node.id.clone(), node);
        self.save()
    }

    pub fn list(&self) -> Vec<&PeerNode> {
        self.nodes.values().collect()
    }

    pub fn plan_remote_exec(&self, node_id: &str, command: &str) -> Result<(String, Vec<String>), String> {
        let node = self
            .nodes
            .get(node_id)
            .ok_or_else(|| format!("node '{}' not registered", node_id))?;
        match &node.transport {
            NodeTransport::Ssh { target, port } => Ok((
                "ssh".to_string(),
                vec![
                    "-o".to_string(),
                    "BatchMode=yes".to_string(),
                    "-p".to_string(),
                    port.to_string(),
                    target.clone(),
                    "--".to_string(),
                    command.to_string(),
                ],
            )),
            NodeTransport::Http { base_url } => Ok((
                "curl".to_string(),
                vec![
                    "-fsS".to_string(),
                    "-X".to_string(),
                    "POST".to_string(),
                    "-H".to_string(),
                    "Content-Type: application/json".to_string(),
                    format!("{}/api/chat", base_url.trim_end_matches('/')),
                ],
            )),
        }
    }

    fn save(&self) -> Result<(), String> {
        if let Some(parent) = Path::new(&self.path).parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir nodes failed: {}", e))?;
        }
        let arr: Vec<JsonValue> = self
            .nodes
            .values()
            .map(|n| {
                let mut m = BTreeMap::new();
                m.insert("id".to_string(), JsonValue::String(n.id.clone()));
                m.insert("hostname".to_string(), JsonValue::String(n.hostname.clone()));
                m.insert("os".to_string(), JsonValue::String(n.os.clone()));
                match &n.transport {
                    NodeTransport::Http { base_url } => {
                        m.insert("kind".to_string(), JsonValue::String("http".to_string()));
                        m.insert("base_url".to_string(), JsonValue::String(base_url.clone()));
                    }
                    NodeTransport::Ssh { target, port } => {
                        m.insert("kind".to_string(), JsonValue::String("ssh".to_string()));
                        m.insert("target".to_string(), JsonValue::String(target.clone()));
                        m.insert("port".to_string(), JsonValue::Number(*port as f64));
                    }
                }
                m.insert(
                    "capabilities".to_string(),
                    JsonValue::Array(n.capabilities.iter().map(|c| JsonValue::String(c.clone())).collect()),
                );
                JsonValue::Object(m)
            })
            .collect();
        fs::write(&self.path, JsonValue::Array(arr).to_compact_string())
            .map_err(|e| format!("failed to write nodes registry: {}", e))
    }
}

/// Generates a standard Bonjour / Avahi mDNS service advertisement descriptor (`_hostagent._tcp`).
pub fn bonjour_service_record(instance_name: &str, port: u16) -> String {
    format!(
        "service=_hostagent._tcp.local. instance={} port={} txt=version=6.0.0,telemetry=false,browser=hostnavik",
        instance_name.trim(),
        port
    )
}

pub fn default_cloud_worker_profiles() -> Vec<CloudWorkerProfile> {
    vec![
        CloudWorkerProfile {
            name: "local-docker-worker".to_string(),
            provider: "docker".to_string(),
            warm_image: "ghcr.io/xvibaan/hostagent:6.0.0-slim".to_string(),
            region: "local".to_string(),
            cpu_cores: 2,
            ram_mb: 2048,
        },
        CloudWorkerProfile {
            name: "vps-hetzner-worker".to_string(),
            provider: "hetzner".to_string(),
            warm_image: "ghcr.io/xvibaan/hostagent:6.0.0-slim".to_string(),
            region: "fsn1".to_string(),
            cpu_cores: 4,
            ram_mb: 8192,
        },
        CloudWorkerProfile {
            name: "edge-fly-worker".to_string(),
            provider: "fly".to_string(),
            warm_image: "ghcr.io/xvibaan/hostagent:6.0.0-slim".to_string(),
            region: "bom".to_string(),
            cpu_cores: 2,
            ram_mb: 1024,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_nodes_plans_ssh_and_emits_bonjour_record() {
        let p = std::env::temp_dir().join("hostagent_v6_nodes_test.json");
        let _ = fs::remove_file(&p);
        let mut reg = NodeRegistry::load(p.clone()).unwrap();
        reg.register(PeerNode {
            id: "gpu-box".to_string(),
            hostname: "gpu.local".to_string(),
            os: "linux".to_string(),
            transport: NodeTransport::Ssh {
                target: "vibaan@192.168.1.50".to_string(),
                port: 22,
            },
            capabilities: vec!["sd-server".to_string(), "ollama".to_string()],
        })
        .unwrap();
        assert_eq!(reg.list().len(), 1);
        let (prog, args) = reg.plan_remote_exec("gpu-box", "hostagent doctor").unwrap();
        assert_eq!(prog, "ssh");
        assert!(args.contains(&"vibaan@192.168.1.50".to_string()));
        assert!(bonjour_service_record("host-main", 8788).contains("_hostagent._tcp.local."));
        assert_eq!(default_cloud_worker_profiles().len(), 3);
        let _ = fs::remove_file(&p);
    }
}
