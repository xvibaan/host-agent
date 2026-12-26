//! Infrastructure & Ops Add-ons:
//! - P0: **`ntfy`** Phone Push Alerts (`ntfy.sh` or self-hosted `ntfy`)
//! - P0: **`Tailscale` / `cloudflared`** Zero-Port-Expose Secure Tunnels
//! - P2: **Uptime / Health Monitor + Free-RAM Watchdog** (reads Linux `/proc/meminfo` & checks endpoints)

use crate::security::redact_secrets;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamStats {
    pub total_mb: u64,
    pub available_mb: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchdogReport {
    pub ram: Option<RamStats>,
    pub low_ram_alert: bool,
    pub threshold_mb: u64,
    pub endpoint_ok: Option<bool>,
}

/// Sends a push alert to a phone via `ntfy` (`https://ntfy.sh/<topic>` or self-hosted server).
pub fn prepare_ntfy_url(server: &str, topic: &str) -> Result<String, String> {
    let srv = server.trim().trim_end_matches('/');
    let top = topic.trim().trim_start_matches('/');
    if (!srv.starts_with("https://") && !srv.starts_with("http://")) || top.is_empty() {
        return Err("invalid ntfy server URL or empty topic".to_string());
    }
    Ok(format!("{}/{}", srv, top))
}

pub fn send_ntfy_alert(
    server: &str,
    topic: &str,
    title: &str,
    message: &str,
    priority: &str,
) -> Result<String, String> {
    let url = prepare_ntfy_url(server, topic)?;
    let clean_msg = redact_secrets(message);
    let out = Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "10",
            "-H",
            &format!("Title: {}", title),
            "-H",
            &format!("Priority: {}", priority),
            "-H",
            "Tags: robot,shield",
            "-d",
            &clean_msg,
            &url,
        ])
        .output()
        .map_err(|e| format!("ntfy curl failed: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "ntfy error: {}",
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    Ok(format!("ntfy alert sent to {}", url))
}

/// Builds safe argv for exposing a local HostAgent port (`127.0.0.1:8788`) via Tailscale Serve
/// or `cloudflared` tunnel without opening any firewall ports.
pub fn build_tunnel_command(provider: &str, local_port: u16) -> Result<(String, Vec<String>), String> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "tailscale" => Ok((
            "tailscale".to_string(),
            vec![
                "serve".to_string(),
                "--bg".to_string(),
                format!("http://127.0.0.1:{}", local_port),
            ],
        )),
        "cloudflared" => Ok((
            "cloudflared".to_string(),
            vec![
                "tunnel".to_string(),
                "--url".to_string(),
                format!("http://127.0.0.1:{}", local_port),
            ],
        )),
        other => Err(format!(
            "unknown tunnel provider '{}' (expected tailscale|cloudflared)",
            other
        )),
    }
}

pub fn tunnel_tools_status() -> Vec<(&'static str, bool)> {
    vec![
        ("tailscale", find_bin("tailscale").is_some()),
        ("cloudflared", find_bin("cloudflared").is_some()),
    ]
}

/// Reads real Linux `/proc/meminfo` (returns `None` on non-Linux OS).
pub fn read_system_ram_mb() -> Option<RamStats> {
    let raw = fs::read_to_string("/proc/meminfo").ok()?;
    parse_proc_meminfo(&raw)
}

pub fn parse_proc_meminfo(raw: &str) -> Option<RamStats> {
    let mut total_kb = None;
    let mut avail_kb = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        }
    }
    Some(RamStats {
        total_mb: total_kb? / 1024,
        available_mb: avail_kb? / 1024,
    })
}

/// Runs a health + free-RAM watchdog check.
pub fn run_watchdog_check(min_free_ram_mb: u64, health_url: Option<&str>) -> WatchdogReport {
    let ram = read_system_ram_mb();
    let low_ram_alert = ram
        .as_ref()
        .map(|r| r.available_mb < min_free_ram_mb)
        .unwrap_or(false);

    let endpoint_ok = health_url.map(|u| {
        Command::new("curl")
            .args(["-fsS", "--max-time", "5", u])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    });

    WatchdogReport {
        ram,
        low_ram_alert,
        threshold_mb: min_free_ram_mb,
        endpoint_ok,
    }
}

fn find_bin(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
        let exe = dir.join(format!("{}.exe", name));
        if exe.is_file() {
            return Some(exe);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meminfo_and_prepares_ntfy_and_tunnels() {
        let sample = "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    8192000 kB\n";
        let stats = parse_proc_meminfo(sample).unwrap();
        assert_eq!(stats.total_mb, 16000);
        assert_eq!(stats.available_mb, 8000);

        assert_eq!(
            prepare_ntfy_url("https://ntfy.sh", "hostagent-alerts").unwrap(),
            "https://ntfy.sh/hostagent-alerts"
        );
        let (ts, ts_args) = build_tunnel_command("tailscale", 8788).unwrap();
        assert_eq!(ts, "tailscale");
        assert!(ts_args.contains(&"http://127.0.0.1:8788".to_string()));

        let (cf, cf_args) = build_tunnel_command("cloudflared", 8788).unwrap();
        assert_eq!(cf, "cloudflared");
        assert!(cf_args.contains(&"--url".to_string()));
    }
}
