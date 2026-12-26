//! Built-in Zero-Dependency Titan Desktop Control UI (`hostagent desktop --bind 127.0.0.1:8788`).
//!
//! Serves Obsidian Dark Control UI + JSON APIs + Prometheus `/metrics` + A2A `/.well-known/agent.json`
//! + Reverse MCP HTTP `/mcp` with zero Electron, zero Node, and zero external crates.

use crate::agent::AgentEngine;
use crate::browser::BrowserEngine;
use crate::channels::SUPPORTED_CHANNEL_NAMES;
use crate::config::AgentConfig;
use crate::integrations::builtin_integrations;
use crate::json::{parse_json, JsonValue};
use crate::ledger::EvidenceLedger;
use crate::memory::MemoryStore;
use crate::observability::{inc_requests, render_prometheus_metrics};
use crate::plugins::PluginCatalog;
use crate::provider::LlmProvider;
use crate::reverse_mcp::{build_a2a_agent_card, handle_mcp_server_request};
use crate::security::{Decision, SecurityGate};
use crate::skills::SkillRegistry;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

pub const DESKTOP_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>HostAgent v6.0 — Titan Control UI (by HOST)</title>
<style>
  :root { --bg:#0b0e14; --panel:#131823; --border:#232b3b; --accent:#22d3ee; --accent2:#818cf8; --text:#e2e8f0; --muted:#94a3b8; --ok:#34d399; --warn:#fbbf24; --bad:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,sans-serif; background:var(--bg); color:var(--text); display:grid; grid-template-columns:270px 1fr 310px; height:100vh; }
  aside, main { padding:16px; overflow:auto; }
  .left { background:var(--panel); border-right:1px solid var(--border); }
  .right { background:var(--panel); border-left:1px solid var(--border); }
  h1 { font-size:18px; margin:0 0 6px; background:linear-gradient(90deg,var(--accent),var(--accent2)); -webkit-background-clip:text; color:transparent; }
  h2 { font-size:12px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); margin:16px 0 8px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; background:#1e293b; color:var(--accent); border:1px solid var(--border); }
  .card { background:#0f141e; border:1px solid var(--border); border-radius:10px; padding:12px; margin-bottom:10px; font-size:13px; }
  #chatLog { display:flex; flex-direction:column; gap:10px; height:calc(100vh - 130px); overflow:auto; padding-right:6px; }
  .msg { padding:10px 14px; border-radius:12px; max-width:85%; line-height:1.45; white-space:pre-wrap; font-size:14px; }
  .user { align-self:flex-end; background:#1e293b; border:1px solid #334155; }
  .bot { align-self:flex-start; background:#111827; border:1px solid var(--border); }
  .composer { display:flex; gap:8px; margin-top:12px; }
  input, button { font:inherit; border-radius:8px; border:1px solid var(--border); background:#0f141e; color:var(--text); padding:10px 12px; }
  input { flex:1; }
  button { background:linear-gradient(90deg,#0891b2,#4f46e5); border:none; cursor:pointer; font-weight:600; }
  .stat { display:flex; justify-content:space-between; margin:5px 0; font-size:12px; }
  .ok { color:var(--ok); } .bad { color:var(--bad); } .warn { color:var(--warn); }
  .bar { height:6px; background:#1e293b; border-radius:4px; overflow:hidden; margin-top:6px; }
  .bar > div { height:100%; width:100%; background:linear-gradient(90deg,var(--accent),var(--ok)); }
</style>
</head>
<body>
  <aside class="left">
    <h1>HostAgent v6.0</h1>
    <span class="badge">Titan Edition • Pure Rust</span>
    <h2>System Status</h2>
    <div class="card" id="statusBox">Loading...</div>
    <h2>Endpoints</h2>
    <div class="card" style="font-size:12px">
      <div>• <code>/metrics</code> (Prometheus)</div>
      <div>• <code>/.well-known/agent.json</code> (A2A)</div>
      <div>• <code>/mcp</code> (Reverse MCP)</div>
    </div>
    <h2>Integrations</h2>
    <div class="card" id="intBox">Loading...</div>
  </aside>
  <main>
    <div id="chatLog">
      <div class="msg bot">HostAgent v6.0 Titan Control UI ready. 22 channels, Reverse MCP, A2A, Computer Use, 10 search engines, xvibaan/hostnavik. Zero telemetry.</div>
    </div>
    <div class="composer">
      <input id="promptInput" placeholder="Ask HostAgent..." onkeydown="if(event.key==='Enter')sendChat()" />
      <button onclick="sendChat()">Send</button>
    </div>
  </main>
  <aside class="right">
    <h2>Progress & Health</h2>
    <div class="card">
      <div class="stat"><span>Pipeline Status</span><span class="ok">READY</span></div>
      <div class="bar"><div></div></div>
    </div>
    <h2>SecurityGate Probe</h2>
    <div class="card">
      <input id="cmdInput" placeholder="Test shell command..." style="width:100%;margin-bottom:8px" />
      <button onclick="checkCmd()" style="width:100%">Evaluate</button>
      <div id="cmdResult" style="margin-top:8px;font-size:12px"></div>
    </div>
    <h2>EvidenceLedger</h2>
    <div class="card">
      <button onclick="verifyLedger()" style="width:100%">Verify SHA-256 Chain</button>
      <div id="ledgerResult" style="margin-top:8px;font-size:12px"></div>
    </div>
  </aside>
<script>
async function loadStatus(){
  const r = await fetch('/api/status'); const d = await r.json();
  document.getElementById('statusBox').innerHTML =
    `<div class="stat"><span>Model</span><span>${d.model}</span></div>`+
    `<div class="stat"><span>Browser</span><span>${d.browser}</span></div>`+
    `<div class="stat"><span>Channels</span><span>${d.channels_count}</span></div>`+
    `<div class="stat"><span>Memory</span><span>${d.memory_count} notes</span></div>`+
    `<div class="stat"><span>Skills</span><span>${d.skills_count}</span></div>`+
    `<div class="stat"><span>Plugins</span><span>${d.plugins_count}</span></div>`+
    `<div class="stat"><span>Telemetry</span><span class="ok">OFF</span></div>`;
  document.getElementById('intBox').innerHTML = (d.integrations||[]).map(x=>`<div style="margin:4px 0">• <b>${x}</b></div>`).join('');
}
async function sendChat(){
  const inp = document.getElementById('promptInput'); const text = inp.value.trim(); if(!text) return;
  inp.value=''; addMsg(text,'user');
  const r = await fetch('/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:'desktop',text})});
  const d = await r.json(); addMsg(d.reply || d.error || 'No response','bot'); loadStatus();
}
function addMsg(t,cls){ const el=document.createElement('div'); el.className='msg '+cls; el.textContent=t; const log=document.getElementById('chatLog'); log.appendChild(el); log.scrollTop=log.scrollHeight; }
async function checkCmd(){
  const command = document.getElementById('cmdInput').value;
  const r = await fetch('/api/security-check',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({command})});
  const d = await r.json();
  document.getElementById('cmdResult').innerHTML = `<span class="${d.decision==='ALLOW'?'ok':d.decision==='HOLD'?'warn':'bad'}"><b>${d.decision}</b> ${d.reason||''}</span>`;
}
async function verifyLedger(){
  const r = await fetch('/api/ledger/verify'); const d = await r.json();
  document.getElementById('ledgerResult').innerHTML = d.ok ? `<span class="ok">VERIFIED (${d.entries} entries)</span>` : `<span class="bad">${d.error}</span>`;
}
loadStatus();
</script>
</body>
</html>"#;

pub fn serve_desktop_ui(
    bind_addr: &str,
    config: &AgentConfig,
    provider: &dyn LlmProvider,
) -> Result<(), String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind desktop UI on {}: {}", bind_addr, e))?;
    println!("HostAgent v6.0 Titan Control UI running at http://{}", bind_addr);
    for stream in listener.incoming() {
        if let Ok(conn) = stream {
            let _ = handle_desktop_request(conn, config, provider, bind_addr);
        }
    }
    Ok(())
}

pub fn build_status_json(config: &AgentConfig) -> String {
    let mem_n = MemoryStore::open(config.memory_path())
        .map(|m| m.list().len())
        .unwrap_or(0);
    let sk_n = SkillRegistry::load(config.skills_dir())
        .map(|s| s.list().len())
        .unwrap_or(0);
    let pl_n = PluginCatalog::load(config.plugins_dir())
        .map(|p| p.list().len())
        .unwrap_or(0);

    let mut map = BTreeMap::new();
    map.insert("agent".to_string(), JsonValue::String(config.agent_name.clone()));
    map.insert("version".to_string(), JsonValue::String("6.0.0".to_string()));
    map.insert("model".to_string(), JsonValue::String(config.model.clone()));
    map.insert(
        "browser".to_string(),
        JsonValue::String(BrowserEngine::discover().backend.label()),
    );
    map.insert(
        "channels_count".to_string(),
        JsonValue::Number(SUPPORTED_CHANNEL_NAMES.len() as f64),
    );
    map.insert("memory_count".to_string(), JsonValue::Number(mem_n as f64));
    map.insert("skills_count".to_string(), JsonValue::Number(sk_n as f64));
    map.insert("plugins_count".to_string(), JsonValue::Number(pl_n as f64));
    map.insert(
        "integrations".to_string(),
        JsonValue::Array(
            builtin_integrations()
                .into_iter()
                .map(|(id, _)| JsonValue::String(id.to_string()))
                .collect(),
        ),
    );
    JsonValue::Object(map).to_compact_string()
}

fn handle_desktop_request(
    mut stream: TcpStream,
    config: &AgentConfig,
    provider: &dyn LlmProvider,
    bind_addr: &str,
) -> Result<(), String> {
    inc_requests();
    let mut buf = vec![0u8; 65_536];
    let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let first = req.lines().next().unwrap_or("");
    let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

    if first.starts_with("GET / ") || first.starts_with("GET /index.html") {
        return write_http(&mut stream, 200, "text/html; charset=utf-8", DESKTOP_HTML);
    }
    if first.starts_with("GET /metrics") {
        return write_http(&mut stream, 200, "text/plain; version=0.0.4", &render_prometheus_metrics());
    }
    if first.starts_with("GET /.well-known/agent.json") {
        let card = build_a2a_agent_card(config, &format!("http://{}", bind_addr));
        return write_http(&mut stream, 200, "application/json", &card);
    }
    if first.starts_with("POST /mcp") {
        let resp = handle_mcp_server_request(body.trim(), config);
        return write_http(&mut stream, 200, "application/json", &resp);
    }
    if first.starts_with("GET /api/status") {
        return write_http(&mut stream, 200, "application/json", &build_status_json(config));
    }
    if first.starts_with("GET /api/ledger/verify") {
        let json = match EvidenceLedger::open(config.ledger_path()).and_then(|l| l.verify_chain()) {
            Ok(entries) => format!(r#"{{"ok":true,"entries":{}}}"#, entries),
            Err(e) => {
                let mut m = BTreeMap::new();
                m.insert("ok".to_string(), JsonValue::Bool(false));
                m.insert("error".to_string(), JsonValue::String(e));
                JsonValue::Object(m).to_compact_string()
            }
        };
        return write_http(&mut stream, 200, "application/json", &json);
    }
    if first.starts_with("POST /api/security-check") {
        let cmd = parse_json(body.trim())
            .ok()
            .and_then(|v| v.get("command").and_then(|c| c.as_str()).map(|s| s.to_string()))
            .unwrap_or_default();
        let gate = SecurityGate::new(config.workspace_dir.clone());
        let mut m = BTreeMap::new();
        match gate.evaluate_command(&cmd) {
            Decision::Allow => {
                m.insert("decision".to_string(), JsonValue::String("ALLOW".to_string()));
            }
            Decision::Hold(r) => {
                m.insert("decision".to_string(), JsonValue::String("HOLD".to_string()));
                m.insert("reason".to_string(), JsonValue::String(r));
            }
            Decision::Block(r) => {
                m.insert("decision".to_string(), JsonValue::String("BLOCK".to_string()));
                m.insert("reason".to_string(), JsonValue::String(r));
            }
        }
        return write_http(
            &mut stream,
            200,
            "application/json",
            &JsonValue::Object(m).to_compact_string(),
        );
    }
    if first.starts_with("POST /api/chat") {
        let parsed = parse_json(body.trim()).map_err(|e| e.to_string())?;
        let text = parsed
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let session = parsed
            .get("session_id")
            .and_then(|v| v.as_str())
            .unwrap_or("desktop");
        let mut engine = AgentEngine::new(config, provider)?;
        let reply = match engine.run_session_turn(session, text) {
            Ok(r) => {
                let mut m = BTreeMap::new();
                m.insert("reply".to_string(), JsonValue::String(r.final_reply));
                JsonValue::Object(m).to_compact_string()
            }
            Err(e) => {
                let mut m = BTreeMap::new();
                m.insert("error".to_string(), JsonValue::String(e));
                JsonValue::Object(m).to_compact_string()
            }
        };
        return write_http(&mut stream, 200, "application/json", &reply);
    }

    write_http(&mut stream, 404, "application/json", r#"{"error":"not_found"}"#)
}

fn write_http(stream: &mut TcpStream, status: u16, content_type: &str, body: &str) -> Result<(), String> {
    let reason = if status == 200 { "OK" } else { "Not Found" };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        content_type,
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn desktop_status_json_is_valid() {
        let dir = std::env::temp_dir().join("hostagent_desktop_test");
        let _ = fs::remove_dir_all(&dir);
        let cfg = AgentConfig::default_for_home(dir.clone(), dir.clone());
        let json = build_status_json(&cfg);
        let parsed = parse_json(&json).expect("valid status json");
        assert_eq!(parsed.get("version").and_then(|v| v.as_str()), Some("6.0.0"));
        assert!(DESKTOP_HTML.contains("HostAgent v6.0"));
        let _ = fs::remove_dir_all(&dir);
    }
}
