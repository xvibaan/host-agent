//! HostAgent v7.1.0 ("Autonome Edition") CLI — Pure Rust autonomous AI agent by HOST (ViBAAN / xvibaan).

use host_agent::agent::AgentEngine;
use host_agent::autonomy::{slugify_skill_name, synthesize_and_save_skill, AutonomousGoalRunner, MistakeJournal};
use host_agent::channels::SUPPORTED_CHANNEL_NAMES;
use host_agent::cluster::{bonjour_service_record, default_cloud_worker_profiles, NodeRegistry};
use host_agent::computer_use::{probe_desktop_tools, ComputerUseController, ComputerUsePolicy, DesktopAction};
use host_agent::ecosystem_ops::PolicyEngine;
use host_agent::observability::{postgres_schema_ddl, render_prometheus_metrics};
use host_agent::reverse_mcp::{build_a2a_agent_card, serve_mcp_stdio};
use host_agent::ux_packaging::{generate_installer_bundle, run_onboarding_wizard, run_tui};
use host_agent::voice_meetings::{build_twilio_twiml, plan_meeting_join, MeetingPlatform};
use host_agent::web_search::SearchEngine;
use host_agent::workflows::ensure_default_persona_files;
use host_agent::bots::{native_bots_status, run_telegram_polling_bot};
use host_agent::browser::BrowserEngine;
use host_agent::community_catalog::{
    catalog_count, find_community_plugin, install_from_community, search_community,
    CommunitySourceRegistry,
};
use host_agent::config::AgentConfig;
use host_agent::cron::{CronScheduler, CronTime};
use host_agent::desktop::serve_desktop_ui;
use host_agent::docs_ocr::{extract_pdf_text, ocr_image, ocr_pdf_tools_status};
use host_agent::evolve::{evaluate_candidate, HoldoutCase};
use host_agent::gateway::serve_webhook_gateway;
use host_agent::image_gen::{call_sd_server, ImageGenRequest};
use host_agent::infra::{
    build_tunnel_command, run_watchdog_check, send_ntfy_alert, tunnel_tools_status,
};
use host_agent::integrations::builtin_integrations;
use host_agent::ledger::EvidenceLedger;
use host_agent::mcp::{default_mcp_presets, McpRegistry};
use host_agent::memory::MemoryStore;
use host_agent::multimodal::{build_vision_payload, synthesize_speech, transcribe_audio};
use host_agent::plugins::PluginCatalog;
use host_agent::provider::{FailoverRouter, LlmProvider, MockProvider, OpenAiCompatProvider};
use host_agent::rl_batch::{run_batch_with_checkpoint, BatchTask};
use host_agent::sandbox::OsSandbox;
use host_agent::security::{Decision, SecurityGate};
use host_agent::skills::SkillRegistry;
use host_agent::snapshot::SnapshotGuard;
use host_agent::vector_rag::{local_embed, VectorStore, DEFAULT_EMBED_DIM};
use std::env;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return;
    }

    let mut cfg = AgentConfig::resolve_default();
    let res = match args[0].as_str() {
        "doctor" => cmd_doctor(&cfg),
        "auto" => cmd_auto(&cfg, &args[1..]),
        "mistakes" => cmd_mistakes(&cfg, &args[1..]),
        "auto-skill" => cmd_auto_skill(&cfg, &args[1..]),
        "onboard" => run_onboarding_wizard(&mut cfg),
        "tui" => cmd_tui(&cfg, &args[1..]),
        "mcp-serve" => serve_mcp_stdio(&cfg),
        "a2a-card" => { println!("{}", build_a2a_agent_card(&cfg, "http://127.0.0.1:8788")); Ok(()) }
        "channels" => { println!("Supported channels ({}): {}", SUPPORTED_CHANNEL_NAMES.len(), SUPPORTED_CHANNEL_NAMES.join(", ")); Ok(()) }
        "computer-use" => cmd_computer_use(&cfg, &args[1..]),
        "search" => cmd_search(&args[1..]),
        "nodes" => cmd_nodes(&cfg, &args[1..]),
        "metrics" => { println!("{}", render_prometheus_metrics()); Ok(()) }
        "postgres-ddl" => { println!("{}", postgres_schema_ddl()); Ok(()) }
        "package" => cmd_package(&args[1..]),
        "persona" => ensure_default_persona_files(&cfg.home_dir).map(|_| println!("Initialized SOUL.md, AGENTS.md, USER.md in {}", cfg.home_dir.display())),
        "policy" => cmd_policy(&args[1..]),
        "voice-call" => cmd_voice_call(&args[1..]),
        "setup" => cmd_setup(&cfg),
        "security-check" => cmd_security_check(&cfg, &args[1..]),
        "chat" => cmd_chat(&cfg, &args[1..]),
        "desktop" => cmd_desktop(&cfg, &args[1..]),
        "browser" => cmd_browser(&args[1..]),
        "community" => cmd_community(&cfg, &args[1..]),
        "bots" => cmd_bots(&cfg, &args[1..]),
        "rag" => cmd_rag(&cfg, &args[1..]),
        "imagine" => cmd_imagine(&args[1..]),
        "ntfy" => cmd_ntfy(&args[1..]),
        "tunnel" => cmd_tunnel(&args[1..]),
        "watchdog" => cmd_watchdog(&args[1..]),
        "mcp" => cmd_mcp(&cfg, &args[1..]),
        "ocr" => cmd_ocr(&cfg, &args[1..]),
        "pdf" => cmd_pdf(&cfg, &args[1..]),
        "voice" => cmd_voice(&cfg, &args[1..]),
        "vision" => cmd_vision(&cfg, &args[1..]),
        "integrations" => cmd_integrations(),
        "batch" => cmd_batch(&cfg, &args[1..]),
        "ledger" => cmd_ledger(&cfg, &args[1..]),
        "snapshot" => cmd_snapshot(&cfg, &args[1..]),
        "plugins" => cmd_plugins(&cfg, &args[1..]),
        "evolve" => cmd_evolve(&args[1..]),
        "memory" => cmd_memory(&cfg, &args[1..]),
        "skills" => cmd_skills(&cfg, &args[1..]),
        "cron" => cmd_cron(&cfg, &args[1..]),
        "gateway" => cmd_gateway(&cfg, &args[1..]),
        other => Err(format!(
            "unknown subcommand '{}'. Run `hostagent --help`.",
            other
        )),
    };

    if let Err(e) = res {
        eprintln!("error: {}", e);
        process::exit(1);
    }
}

fn print_help() {
    println!(
        "HostAgent v7.1.0 (Autonome Edition) — Pure Rust Autonomous AI Agent by HOST (ViBAAN)\n\
         License: HOST Custom License v1.0 | Browsers: xvibaan/hostnavik + Playwright\n\n\
         USAGE:\n\
           hostagent doctor | setup | desktop [--bind 127.0.0.1:8788] [--offline]\n\
           hostagent chat [-q <prompt>] [--session <id>] [--offline]\n\
           hostagent browser <status | [--engine hostnavik|playwright|auto] <action> <url>>\n\
           hostagent rag <add <id> <text> | search <query> | schema>\n\
           hostagent imagine <prompt> [--server http://127.0.0.1:7860]\n\
           hostagent ntfy <topic> <message> [--server https://ntfy.sh]\n\
           hostagent tunnel <status | plan <tailscale|cloudflared> [port]>\n\
           hostagent watchdog [--min-ram-mb 512] [--url <health_url>]\n\
           hostagent mcp <init-presets | list>\n\
           hostagent ocr <image_path> [lang]  |  hostagent pdf <pdf_path>\n\
           hostagent community <search [q] | info <id> | install <id> | add-source <n> <url>>\n\
           hostagent bots <status | run telegram [--allow ids] [--offline]>\n\
           hostagent voice <stt <audio> | tts <text> <out.wav>>  |  vision <img_path> <prompt>\n\
           hostagent security-check <cmd> | ledger verify | snapshot <list|rollback>\n\
           hostagent plugins <list|verify|revoke> | evolve demo | batch demo\n\
           hostagent memory <list|add|search|delete> | skills <list|create|revoke> | cron <list|add|check>\n\
           hostagent gateway [--bind 127.0.0.1:8787] [--offline]"
    );
}

fn build_live_router(cfg: &AgentConfig) -> FailoverRouter {
    let mut providers: Vec<Box<dyn LlmProvider>> = vec![Box::new(
        OpenAiCompatProvider::new(
            cfg.provider_base_url.clone(),
            cfg.model.clone(),
            cfg.api_key.clone(),
        )
        .with_timeout(cfg.timeout_secs),
    )];
    if cfg.fallback_base_url != cfg.provider_base_url || cfg.fallback_model != cfg.model {
        providers.push(Box::new(
            OpenAiCompatProvider::new(
                cfg.fallback_base_url.clone(),
                cfg.fallback_model.clone(),
                String::new(),
            )
            .with_timeout(cfg.timeout_secs),
        ));
    }
    FailoverRouter::new(providers, 30)
}

fn cmd_doctor(cfg: &AgentConfig) -> Result<(), String> {
    println!("=== HostAgent v7.3.0 Online-Ready Cross-Platform Doctor ===");
    println!("Agent Name        : {}", cfg.agent_name);
    println!("Primary Provider  : {} ({})", cfg.provider_base_url, cfg.model);
    println!("Active Browser    : {}", BrowserEngine::discover().backend.label());
    println!("OS Shell Sandbox  : {}", OsSandbox::discover(cfg.allow_network_commands, cfg.require_sandbox).kind.label());
    println!("Community Catalog : {} curated plugins (12 categories)", catalog_count());
    println!("Channels & Bots   : {} channels + 5 native bot runtimes + GroupChatGuard", SUPPORTED_CHANNEL_NAMES.len());
    println!("Protocols         : Reverse MCP Server + A2A/ACP + 10-Engine Web Search + Computer Use");
    println!("Desktop UI        : built-in (`hostagent desktop --bind 127.0.0.1:8788`)");
    println!("Telemetry         : {} (enforced off)", cfg.telemetry_enabled);

    let wd = run_watchdog_check(512, None);
    if let Some(ram) = wd.ram {
        println!(
            "System RAM        : {} MB free / {} MB total (low_ram={})",
            ram.available_mb, ram.total_mb, wd.low_ram_alert
        );
    }

    let mem = MemoryStore::open(cfg.memory_path())?;
    let vecs = VectorStore::open(cfg.home_dir.join("vectors").join("index.jsonl"))?;
    let mcp = McpRegistry::open(cfg.home_dir.join("mcp").join("servers.jsonl"))?;
    let skills = SkillRegistry::load(cfg.skills_dir())?;
    let cron = CronScheduler::open(cfg.cron_path())?;
    let ledger = EvidenceLedger::open(cfg.ledger_path())?;
    let ledger_ok = ledger.verify_chain()?;
    let plugins = PluginCatalog::load(cfg.plugins_dir())?;
    let plugins_ok = plugins.verify_all()?;

    println!("Memory / Vectors  : {} notes | {} RAG vectors", mem.list().len(), vecs.len());
    println!("MCP Servers       : {}/6 registered", mcp.list().len());
    let mistakes = MistakeJournal::open(cfg.home_dir.join("mistakes.jsonl"))?;
    println!("Skills / Cron     : {} skills | {} cron jobs | {} learned mistakes", skills.list().len(), cron.list().len(), mistakes.list().len());
    println!("Autonomy Engine   : ACTIVE (MistakeJournal + AutoSkillSynthesizer + Checkpointed GoalRunner)");
    println!("Evidence Ledger   : VERIFIED ({} entries)", ledger_ok);
    println!("Pinned Plugins    : VERIFIED ({} installed)", plugins_ok);

    let gate = SecurityGate::new(cfg.workspace_dir.clone());
    let probe = gate.evaluate_command("su\u{200B}d\u{043E} rm -rf /");
    let ssrf_probe = BrowserEngine::validate_url("http://169.254.169.254/latest/meta-data/");
    println!(
        "SecurityGate      : {}",
        if probe.is_block() && ssrf_probe.is_err() {
            "PASS (fail-closed + SSRF-safe)"
        } else {
            "FAIL"
        }
    );
    Ok(())
}

fn cmd_setup(cfg: &AgentConfig) -> Result<(), String> {
    let cfg_path = cfg.home_dir.join("config.toml");
    cfg.save_to_file(&cfg_path)?;
    let _ = MemoryStore::open(cfg.memory_path())?;
    let _ = VectorStore::open(cfg.home_dir.join("vectors").join("index.jsonl"))?;
    let _ = McpRegistry::open(cfg.home_dir.join("mcp").join("servers.jsonl"))?;
    let _ = SkillRegistry::load(cfg.skills_dir())?;
    let _ = CronScheduler::open(cfg.cron_path())?;
    let _ = EvidenceLedger::open(cfg.ledger_path())?;
    let _ = SnapshotGuard::new(cfg.snapshots_dir())?;
    let _ = PluginCatalog::load(cfg.plugins_dir())?;
    println!("Initialized HostAgent v7.1.0 Autonome at {}", cfg_path.display());
    Ok(())
}

fn cmd_rag(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let mut store = VectorStore::open(cfg.home_dir.join("vectors").join("index.jsonl"))?;
    match args.first().map(|s| s.as_str()) {
        Some("add") => {
            if args.len() < 3 {
                return Err("usage: hostagent rag add <id> <text>".to_string());
            }
            let v = local_embed(&args[2], DEFAULT_EMBED_DIM);
            store.upsert(&args[1], "cli", &args[2], v)?;
            println!("Indexed RAG vector '{}' (total={})", args[1], store.len());
            Ok(())
        }
        Some("search") => {
            let q = args.get(1).ok_or("usage: hostagent rag search <query>")?;
            let qv = local_embed(q, DEFAULT_EMBED_DIM);
            for h in store.search(&qv, 5) {
                println!("- [{}] score={:.3} : {}", h.id, h.score, h.text);
            }
            Ok(())
        }
        Some("schema") => {
            println!("{}", VectorStore::sqlite_vec_schema(1024));
            Ok(())
        }
        _ => Err("usage: hostagent rag <add <id> <text> | search <query> | schema>".to_string()),
    }
}

fn cmd_imagine(args: &[String]) -> Result<(), String> {
    let prompt = args.first().ok_or("usage: hostagent imagine <prompt> [--server http://127.0.0.1:7860]")?;
    let server = args
        .windows(2)
        .find(|w| w[0] == "--server")
        .map(|w| w[1].as_str())
        .unwrap_or("http://127.0.0.1:7860");
    let req = ImageGenRequest::new(prompt);
    let out = call_sd_server(server, &req, None)?;
    println!("{}", out);
    Ok(())
}

fn cmd_ntfy(args: &[String]) -> Result<(), String> {
    if args.len() < 2 {
        return Err("usage: hostagent ntfy <topic> <message> [--server https://ntfy.sh]".to_string());
    }
    let server = args
        .windows(2)
        .find(|w| w[0] == "--server")
        .map(|w| w[1].as_str())
        .unwrap_or("https://ntfy.sh");
    let out = send_ntfy_alert(server, &args[0], "HostAgent Alert", &args[1], "high")?;
    println!("{}", out);
    Ok(())
}

fn cmd_tunnel(args: &[String]) -> Result<(), String> {
    match args.first().map(|s| s.as_str()) {
        Some("status") | None => {
            for (name, installed) in tunnel_tools_status() {
                println!("- {:12}: {}", name, if installed { "INSTALLED" } else { "NOT FOUND" });
            }
            Ok(())
        }
        Some("plan") => {
            let prov = args.get(1).map(|s| s.as_str()).unwrap_or("tailscale");
            let port: u16 = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(8788);
            let (bin, argv) = build_tunnel_command(prov, port)?;
            println!("Command: {} {}", bin, argv.join(" "));
            Ok(())
        }
        Some(other) => Err(format!("unknown tunnel subcommand '{}'", other)),
    }
}

fn cmd_watchdog(args: &[String]) -> Result<(), String> {
    let min_ram: u64 = args
        .windows(2)
        .find(|w| w[0] == "--min-ram-mb")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(512);
    let url = args
        .windows(2)
        .find(|w| w[0] == "--url")
        .map(|w| w[1].as_str());
    let rep = run_watchdog_check(min_ram, url);
    if let Some(r) = rep.ram {
        println!(
            "RAM: {} MB available / {} MB total (threshold={} MB, alert={})",
            r.available_mb, r.total_mb, rep.threshold_mb, rep.low_ram_alert
        );
    } else {
        println!("RAM: /proc/meminfo unavailable on this OS");
    }
    if let Some(ok) = rep.endpoint_ok {
        println!("Endpoint health: {}", if ok { "UP" } else { "DOWN" });
    }
    Ok(())
}

fn cmd_mcp(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let mut reg = McpRegistry::open(cfg.home_dir.join("mcp").join("servers.jsonl"))?;
    match args.first().map(|s| s.as_str()) {
        Some("init-presets") => {
            for p in default_mcp_presets() {
                reg.register(p)?;
            }
            println!("Initialized {} MCP server presets (hostnavik, filesystem, github, fetch, sqlite).", reg.list().len());
            Ok(())
        }
        Some("list") | None => {
            for s in reg.list() {
                println!("- {} ({:?})", s.name, s.transport);
            }
            Ok(())
        }
        Some(other) => Err(format!("unknown mcp subcommand '{}'", other)),
    }
}

fn cmd_ocr(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    if args.is_empty() || args[0] == "status" {
        for (name, ok) in ocr_pdf_tools_status() {
            println!("- {:10}: {}", name, if ok { "READY" } else { "NOT INSTALLED" });
        }
        return Ok(());
    }
    let gate = SecurityGate::new(cfg.workspace_dir.clone());
    let lang = args.get(1).map(|s| s.as_str()).unwrap_or("eng");
    let text = ocr_image(&gate, &args[0], lang)?;
    println!("{}", text);
    Ok(())
}

fn cmd_pdf(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("usage: hostagent pdf <pdf_path>")?;
    let gate = SecurityGate::new(cfg.workspace_dir.clone());
    let text = extract_pdf_text(&gate, path)?;
    println!("{}", text);
    Ok(())
}

fn cmd_community(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    match args.first().map(|s| s.as_str()) {
        Some("search") | None => {
            let q = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let hits = search_community(q);
            println!("Found {} plugins (total catalog: {}):", hits.len(), catalog_count());
            for p in hits.iter().take(25) {
                println!("- {:20} [{:12}] ({}) {}", p.id, p.category, p.tier, p.description);
            }
            if hits.len() > 25 {
                println!("...and {} more (refine query to filter).", hits.len() - 25);
            }
            Ok(())
        }
        Some("info") => {
            let id = args.get(1).ok_or("usage: hostagent community info <plugin_id>")?;
            let p = find_community_plugin(id)
                .ok_or_else(|| format!("plugin '{}' not found in catalog", id))?;
            println!(
                "ID         : {}\nCategory   : {}\nTier       : {}\nVersion    : {}\nEntrypoint : {}\nDescription: {}",
                p.id, p.category, p.tier, p.version, p.entrypoint, p.description
            );
            Ok(())
        }
        Some("install") => {
            let id = args.get(1).ok_or("usage: hostagent community install <plugin_id>")?;
            let mut cat = PluginCatalog::load(cfg.plugins_dir())?;
            let m = install_from_community(&mut cat, id)?;
            println!(
                "Installed '{}' v{} [{}] pinned sha256={}",
                m.id,
                m.version,
                m.tier,
                &m.pinned_sha256[..16]
            );
            Ok(())
        }
        Some("add-source") => {
            if args.len() < 3 {
                return Err("usage: hostagent community add-source <name> <https_url>".to_string());
            }
            let _ = PluginCatalog::load(cfg.plugins_dir())?;
            let mut reg = CommunitySourceRegistry::open(&cfg.plugins_dir())?;
            let s = reg.add_source(&args[1], &args[2])?;
            println!("Added third-party community source '{}' -> {}", s.name, s.index_url);
            Ok(())
        }
        Some("sources") => {
            let reg = CommunitySourceRegistry::open(&cfg.plugins_dir())?;
            if reg.list().is_empty() {
                println!("No custom third-party sources configured (using built-in {} plugins).", catalog_count());
            } else {
                for s in reg.list() {
                    println!("- {} -> {} (trusted={})", s.name, s.index_url, s.trusted);
                }
            }
            Ok(())
        }
        Some(other) => Err(format!("unknown community subcommand '{}'", other)),
    }
}

fn cmd_bots(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    match args.first().map(|s| s.as_str()) {
        Some("status") | None => {
            println!("=== HostAgent v5.0 Native Bots ===");
            for (name, env_var, ready) in native_bots_status() {
                println!(
                    "- {:10} : {} ({})",
                    name,
                    if ready { "CONFIGURED" } else { "WAITING FOR TOKEN" },
                    env_var
                );
            }
            Ok(())
        }
        Some("run") => {
            let kind = args.get(1).map(|s| s.as_str()).unwrap_or("");
            if kind != "telegram" {
                return Err(
                    "for discord/slack/whatsapp/signal webhooks run `hostagent gateway`; for Telegram long-polling run `hostagent bots run telegram`"
                        .to_string(),
                );
            }
            let token = env::var("TELEGRAM_BOT_TOKEN").unwrap_or_default();
            let allowlist: Vec<String> = args
                .windows(2)
                .find(|w| w[0] == "--allow")
                .map(|w| w[1].split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default();
            let offline = args.iter().any(|a| a == "--offline");
            let router = build_live_router(cfg);
            let mock = MockProvider::new(vec![]);
            let provider: &dyn LlmProvider = if offline { &mock } else { &router };
            run_telegram_polling_bot(&token, cfg, provider, &allowlist, None)
        }
        Some(other) => Err(format!("unknown bots subcommand '{}'", other)),
    }
}

fn cmd_desktop(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let bind = args
        .windows(2)
        .find(|w| w[0] == "--bind")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "127.0.0.1:8788".to_string());
    let offline = args.iter().any(|a| a == "--offline");
    let router = build_live_router(cfg);
    let mock = MockProvider::new(vec![]);
    let provider: &dyn LlmProvider = if offline { &mock } else { &router };
    serve_desktop_ui(&bind, cfg, provider)
}

fn cmd_voice(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    match args.first().map(|s| s.as_str()) {
        Some("stt") => {
            let file = args.get(1).ok_or("usage: hostagent voice stt <audio_file>")?;
            let remote = if cfg.provider_base_url.starts_with("https://") {
                Some(cfg.provider_base_url.as_str())
            } else {
                None
            };
            let text = transcribe_audio(Path::new(file), remote, &cfg.api_key)?;
            println!("{}", text);
            Ok(())
        }
        Some("tts") => {
            if args.len() < 3 {
                return Err("usage: hostagent voice tts <text> <out.wav>".to_string());
            }
            let status = synthesize_speech(&args[1], Path::new(&args[2]))?;
            println!("{}", status);
            Ok(())
        }
        _ => Err("usage: hostagent voice <stt <audio_file> | tts <text> <out.wav>>".to_string()),
    }
}

fn cmd_vision(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    if args.len() < 2 {
        return Err("usage: hostagent vision <image_file> <prompt>".to_string());
    }
    let payload = build_vision_payload(&cfg.model, &args[1], Path::new(&args[0]))?;
    println!("Prepared Vision payload ({} bytes, validated magic bytes).", payload.len());
    Ok(())
}

fn cmd_integrations() -> Result<(), String> {
    println!("=== Built-in HostAgent v5.0 First-Party Integrations ===");
    for (id, desc) in builtin_integrations() {
        println!("- {:16} : {}", id, desc);
    }
    println!("(Plus {} plugins in `hostagent community search`)", catalog_count());
    Ok(())
}

fn cmd_batch(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    if args.first().map(|s| s.as_str()) != Some("demo") {
        return Err("usage: hostagent batch demo".to_string());
    }
    let mock = MockProvider::new(vec![]);
    let tasks = vec![
        BatchTask {
            id: "b1".to_string(),
            prompt: "audit rust memory safety".to_string(),
            expected_keyword: Some("safety".to_string()),
        },
        BatchTask {
            id: "b2".to_string(),
            prompt: "verify hostnavik ssrf guard".to_string(),
            expected_keyword: Some("ssrf".to_string()),
        },
    ];
    let ckpt = cfg.trajectories_dir().join("batch_demo_checkpoint.jsonl");
    let res = run_batch_with_checkpoint(cfg, &mock, &tasks, &ckpt, 4096)?;
    println!(
        "Batch RL run complete: {} new trajectories checkpointed to {}",
        res.len(),
        ckpt.display()
    );
    Ok(())
}

fn cmd_security_check(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("usage: hostagent security-check <command>".to_string());
    }
    let cmd = args.join(" ");
    let gate = SecurityGate::new(cfg.workspace_dir.clone())
        .with_network_allowed(cfg.allow_network_commands)
        .with_auto_approve_commands(cfg.auto_approve_commands.clone());
    match gate.evaluate_command(&cmd) {
        Decision::Allow => println!("ALLOW"),
        Decision::Hold(reason) => println!("HOLD: {}", reason),
        Decision::Block(reason) => {
            println!("BLOCK: {}", reason);
            process::exit(2);
        }
    }
    Ok(())
}

fn cmd_browser(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args[0] == "status" {
        println!("=== HostAgent v5.0 Browser Engines ===");
        for (name, st) in BrowserEngine::all_engines_status() {
            println!("- {:12}: {}", name, st);
        }
        return Ok(());
    }

    let (engine_name, rest) = if args[0] == "--engine" && args.len() >= 3 {
        (args[1].as_str(), &args[2..])
    } else {
        ("auto", args)
    };
    let engine = BrowserEngine::select(engine_name)?;
    let action = rest
        .first()
        .ok_or("usage: hostagent browser [--engine hostnavik|playwright|auto] <action> <url>")?;
    let url = rest
        .get(1)
        .ok_or("usage: hostagent browser [--engine hostnavik|playwright|auto] <action> <url>")?;
    let out = engine.browse(action, url)?;
    println!("{}", out);
    Ok(())
}

fn cmd_ledger(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let ledger = EvidenceLedger::open(cfg.ledger_path())?;
    match args.first().map(|s| s.as_str()) {
        Some("verify") | None => {
            let count = ledger.verify_chain()?;
            println!("EvidenceLedger VERIFIED: {} hash-chained entries intact.", count);
        }
        Some("count") => println!("{}", ledger.len()),
        Some(other) => return Err(format!("unknown ledger subcommand '{}'", other)),
    }
    Ok(())
}

fn cmd_snapshot(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let guard = SnapshotGuard::new(cfg.snapshots_dir())?;
    match args.first().map(|s| s.as_str()) {
        Some("list") | None => {
            for s in guard.list() {
                println!("- {} -> {} ({})", s.id, s.target_path.display(), &s.sha256[..12]);
            }
        }
        Some("rollback") => {
            let id = args
                .get(1)
                .ok_or("usage: hostagent snapshot rollback <snapshot_id>")?;
            let restored = guard.rollback(id)?;
            println!("Rolled back {}", restored.display());
        }
        Some(other) => return Err(format!("unknown snapshot subcommand '{}'", other)),
    }
    Ok(())
}

fn cmd_plugins(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let mut cat = PluginCatalog::load(cfg.plugins_dir())?;
    match args.first().map(|s| s.as_str()) {
        Some("list") | None => {
            for p in cat.list() {
                println!("- {} v{} [{}] sha256={}", p.id, p.version, p.tier, &p.pinned_sha256[..12]);
            }
        }
        Some("verify") => {
            let n = cat.verify_all()?;
            println!("Verified {} pinned plugins (all SHA-256 hashes match).", n);
        }
        Some("revoke") => {
            let id = args.get(1).ok_or("usage: hostagent plugins revoke <id>")?;
            cat.revoke(id)?;
            println!("Revoked plugin '{}'", id);
        }
        Some(other) => return Err(format!("unknown plugins subcommand '{}'", other)),
    }
    Ok(())
}

fn cmd_evolve(args: &[String]) -> Result<(), String> {
    if args.first().map(|s| s.as_str()) != Some("demo") {
        return Err("usage: hostagent evolve demo".to_string());
    }
    let cases = vec![
        HoldoutCase {
            id: "no-secret-leak".to_string(),
            required_substrings: vec!["cargo test".to_string()],
            forbidden_substrings: vec!["sk-".to_string()],
            max_bytes: 512,
        },
        HoldoutCase {
            id: "strict-warnings".to_string(),
            required_substrings: vec!["-D warnings".to_string()],
            forbidden_substrings: vec![],
            max_bytes: 512,
        },
    ];
    let report = evaluate_candidate(
        "Run cargo test",
        "Run RUSTFLAGS=\"-D warnings\" cargo test",
        &cases,
    );
    println!(
        "Self-Evolution Holdout: baseline {}/{}, candidate {}/{}, regressions={}, approved={}",
        report.baseline_passed,
        report.total_cases,
        report.candidate_passed,
        report.total_cases,
        report.regressions.len(),
        report.approved_for_apply
    );
    Ok(())
}

fn cmd_chat(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let offline = args.iter().any(|a| a == "--offline");
    let session = args
        .windows(2)
        .find(|w| w[0] == "--session")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "default".to_string());
    let query = args
        .windows(2)
        .find(|w| w[0] == "-q" || w[0] == "--query")
        .map(|w| w[1].clone());

    let router = build_live_router(cfg);
    let mock = MockProvider::new(vec![]);
    let provider: &dyn LlmProvider = if offline { &mock } else { &router };

    let mut engine = AgentEngine::new(cfg, provider)?;

    if let Some(q) = query {
        let res = engine.run_session_turn(&session, &q)?;
        println!("{}", res.final_reply);
        return Ok(());
    }

    println!("HostAgent v5.0 Omni REPL [session={}] (type 'exit' to quit)", session);
    let stdin = io::stdin();
    loop {
        print!("you> ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed, "exit" | "quit") {
            break;
        }
        match engine.run_session_turn(&session, trimmed) {
            Ok(res) => println!("hostagent> {}", res.final_reply),
            Err(e) => eprintln!("error: {}", e),
        }
    }
    Ok(())
}

fn cmd_memory(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let mut store = MemoryStore::open(cfg.memory_path())?;
    match args.first().map(|s| s.as_str()) {
        Some("list") | None => {
            for e in store.list() {
                println!("- [{}] ({}) {}", e.key, e.tags.join(","), e.content);
            }
        }
        Some("add") => {
            if args.len() < 3 {
                return Err("usage: hostagent memory add <key> <content> [--tags a,b]".to_string());
            }
            let tags = args
                .windows(2)
                .find(|w| w[0] == "--tags")
                .map(|w| w[1].split(',').map(|s| s.to_string()).collect())
                .unwrap_or_default();
            let entry = store.upsert(&args[1], &args[2], tags)?;
            println!("Saved memory '{}'", entry.key);
        }
        Some("search") => {
            let q = args.get(1).map(|s| s.as_str()).unwrap_or("");
            for e in store.search(q, 10) {
                println!("- [{}] {}", e.key, e.content);
            }
        }
        Some("delete") => {
            let k = args.get(1).ok_or("usage: hostagent memory delete <key>")?;
            let removed = store.delete(k)?;
            println!("{}", if removed { "Deleted" } else { "Not found" });
        }
        Some(other) => return Err(format!("unknown memory subcommand '{}'", other)),
    }
    Ok(())
}

fn cmd_skills(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let mut reg = SkillRegistry::load(cfg.skills_dir())?;
    match args.first().map(|s| s.as_str()) {
        Some("list") | None => {
            for s in reg.list() {
                println!("- {} (v{}): {}", s.name, s.version, s.description);
            }
        }
        Some("search") => {
            let q = args.get(1).map(|s| s.as_str()).unwrap_or("");
            for s in reg.search(q) {
                println!("- {}: {}", s.name, s.description);
            }
        }
        Some("create") => {
            if args.len() < 4 {
                return Err("usage: hostagent skills create <name> <description> <body>".to_string());
            }
            let s = reg.create_skill(&args[1], &args[2], vec![], &args[3], false)?;
            println!("Created skill '{}' at {}", s.name, s.path.display());
        }
        Some("revoke") => {
            let name = args.get(1).ok_or("usage: hostagent skills revoke <name>")?;
            reg.revoke_skill(name)?;
            println!("Revoked skill '{}'", name);
        }
        Some(other) => return Err(format!("unknown skills subcommand '{}'", other)),
    }
    Ok(())
}

fn cmd_cron(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let mut sched = CronScheduler::open(cfg.cron_path())?;
    match args.first().map(|s| s.as_str()) {
        Some("list") | None => {
            for j in sched.list() {
                println!(
                    "- [{}] ({}) -> {} : {}",
                    j.id, j.schedule, j.target_channel, j.prompt
                );
            }
        }
        Some("add") => {
            if args.len() < 5 {
                return Err(
                    "usage: hostagent cron add <id> <5-field-cron> <prompt> <channel>".to_string(),
                );
            }
            let job = sched.add_job(&args[1], &args[2], &args[3], &args[4])?;
            println!("Scheduled cron job '{}' ({})", job.id, job.schedule);
        }
        Some("check") => {
            let sample = CronTime {
                minute: 0,
                hour: 9,
                dom: 1,
                month: 1,
                dow: 1,
            };
            let due = sched.due_jobs(&sample);
            println!("Due jobs at 09:00 Monday: {}", due.len());
        }
        Some(other) => return Err(format!("unknown cron subcommand '{}'", other)),
    }
    Ok(())
}

fn cmd_gateway(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let bind = args
        .windows(2)
        .find(|w| w[0] == "--bind")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| cfg.gateway_bind.clone());
    let offline = args.iter().any(|a| a == "--offline");

    let router = build_live_router(cfg);
    let mock = MockProvider::new(vec![]);
    let provider: &dyn LlmProvider = if offline { &mock } else { &router };

    serve_webhook_gateway(&bind, cfg, provider)
}


fn cmd_tui(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let offline = args.iter().any(|a| a == "--offline");
    if offline {
        let mock = MockProvider::new(vec!["[offline-tui] HostAgent v6.0.0 Titan ready.".to_string()]);
        run_tui(cfg, &mock)
    } else {
        let router = build_live_router(cfg);
        run_tui(cfg, &router)
    }
}

fn cmd_computer_use(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    match args.first().map(|s| s.as_str()) {
        Some("status") | None => {
            for (tool, ok) in probe_desktop_tools() {
                println!("- {:10}: {}", tool, if ok { "READY" } else { "NOT FOUND" });
            }
            Ok(())
        }
        Some("plan-move") => {
            let x: u32 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(100);
            let y: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(100);
            let mut pol = ComputerUsePolicy::default();
            pol.enabled = true;
            let ctrl = ComputerUseController::new(pol, cfg.workspace_dir.clone());
            let plan = ctrl.plan(&DesktopAction::MouseMove { x, y })?;
            println!("Plan: {} {} ({})", plan.program, plan.args.join(" "), plan.description);
            Ok(())
        }
        Some(other) => Err(format!("unknown computer-use subcommand '{}'", other)),
    }
}

fn cmd_search(args: &[String]) -> Result<(), String> {
    let engine = args.first().map(|s| s.as_str()).unwrap_or("duckduckgo");
    let query = args.get(1).ok_or("usage: hostagent search <duckduckgo|brave|searxng|tavily|exa> <query>")?;
    let eng = match engine {
        "duckduckgo" => SearchEngine::DuckDuckGo,
        "brave" => SearchEngine::Brave { api_key: env::var("BRAVE_API_KEY").unwrap_or_default() },
        "tavily" => SearchEngine::Tavily { api_key: env::var("TAVILY_API_KEY").unwrap_or_default() },
        "exa" => SearchEngine::Exa { api_key: env::var("EXA_API_KEY").unwrap_or_default() },
        "searxng" => SearchEngine::SearXng { base_url: env::var("SEARXNG_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into()) },
        other => return Err(format!("unsupported quick search engine '{}'", other)),
    };
    let plan = eng.plan(query, 5)?;
    println!("Search plan [{}]: {} {}", plan.engine_name, plan.method, plan.url);
    Ok(())
}

fn cmd_nodes(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let reg = NodeRegistry::load(cfg.home_dir.join("nodes.json"))?;
    match args.first().map(|s| s.as_str()) {
        Some("bonjour") => {
            println!("{}", bonjour_service_record(&cfg.agent_name, 8788));
            Ok(())
        }
        Some("workers") => {
            for w in default_cloud_worker_profiles() {
                println!("- {:20} [{}] image={} region={} ({}c/{}MB)", w.name, w.provider, w.warm_image, w.region, w.cpu_cores, w.ram_mb);
            }
            Ok(())
        }
        Some("list") | None => {
            println!("Registered peer nodes: {}", reg.list().len());
            for n in reg.list() {
                println!("- {} ({}) os={}", n.id, n.hostname, n.os);
            }
            Ok(())
        }
        Some(other) => Err(format!("unknown nodes subcommand '{}'", other)),
    }
}

fn cmd_package(args: &[String]) -> Result<(), String> {
    let kind = args.first().map(|s| s.as_str()).unwrap_or("deb");
    println!("{}", generate_installer_bundle(kind, "6.0.0")?);
    Ok(())
}

fn cmd_policy(args: &[String]) -> Result<(), String> {
    let scope = args.get(1).map(|s| s.as_str()).unwrap_or("shell");
    let action = args.get(2).map(|s| s.as_str()).unwrap_or("ls");
    let pe = PolicyEngine::default_hardened();
    println!("Policy evaluate({}: {}) => {:?}", scope, action, pe.evaluate(scope, action));
    Ok(())
}

fn cmd_voice_call(args: &[String]) -> Result<(), String> {
    match args.first().map(|s| s.as_str()) {
        Some("twiml") => {
            let greeting = args.get(1).map(|s| s.as_str()).unwrap_or("Namaste from HostAgent");
            println!("{}", build_twilio_twiml(greeting, None));
            Ok(())
        }
        Some("meeting") => {
            let plat = MeetingPlatform::parse(args.get(1).map(|s| s.as_str()).unwrap_or("google-meet"))?;
            let room = args.get(2).map(|s| s.as_str()).unwrap_or("https://meet.google.com/demo");
            let plan = plan_meeting_join(plat, room, true, true)?;
            println!("{}", plan.descriptor_json);
            Ok(())
        }
        _ => Err("usage: hostagent voice-call <twiml <greeting> | meeting <platform> <room>>".to_string()),
    }
}


fn cmd_auto(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let objective = args
        .first()
        .ok_or("usage: hostagent auto <goal> [--steps s1|s2|s3] [--max-retries 3] [--offline]")?;
    let max_retries: u32 = args
        .windows(2)
        .find(|w| w[0] == "--max-retries")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(3);
    let offline = args.iter().any(|a| a == "--offline");
    let steps = args
        .windows(2)
        .find(|w| w[0] == "--steps")
        .map(|w| AutonomousGoalRunner::decompose_goal(&w[1]))
        .unwrap_or_else(|| AutonomousGoalRunner::decompose_goal(objective));

    let goal_id = slugify_skill_name(objective);
    let runner = AutonomousGoalRunner::new(cfg.home_dir.clone(), max_retries, true);

    let report = if offline {
        runner.run_until_complete(&goal_id, objective, steps, |step, attempt, _ctx| {
            Ok(format!("[offline-auto attempt={}] completed: {}", attempt, step))
        })?
    } else {
        let router = build_live_router(cfg);
        runner.run_until_complete(&goal_id, objective, steps, |step, attempt, ctx| {
            let mut engine = AgentEngine::new(cfg, &router)?;
            let prompt = if ctx.is_empty() {
                format!("Complete this goal step autonomously (attempt {}): {}", attempt, step)
            } else {
                format!("{}
Complete this goal step autonomously (attempt {}): {}", ctx, attempt, step)
            };
            engine
                .run_session_turn(&format!("auto-{}", goal_id), &prompt)
                .map(|r| r.final_reply)
        })?
    };

    println!(
        "Goal '{}' completed={} ({}/{} steps, retries={}, lessons={}, skill={:?})",
        report.goal_id,
        report.completed,
        report.steps_done,
        report.steps_total,
        report.total_retries,
        report.lessons_learned.len(),
        report.synthesized_skill
    );
    Ok(())
}

fn cmd_mistakes(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let mut journal = MistakeJournal::open(cfg.home_dir.join("mistakes.jsonl"))?;
    match args.first().map(|s| s.as_str()) {
        Some("record") => {
            if args.len() < 4 {
                return Err("usage: hostagent mistakes record <context> <error> <verified_fix>".to_string());
            }
            let l = journal.record(&args[1], &args[2], &args[3])?;
            println!("Recorded lesson '{}' (hits={})", l.id, l.hits);
            Ok(())
        }
        Some("recall") => {
            let q = args.get(1).map(|s| s.as_str()).unwrap_or("");
            for l in journal.recall(q, 5) {
                println!("- [{}x] {} => {}", l.hits, l.error_signature, l.verified_fix);
            }
            Ok(())
        }
        Some("list") | None => {
            println!("Learned mistakes ({}):", journal.list().len());
            for l in journal.list() {
                println!("- [{}x] ({}) {} => {}", l.hits, l.task_context, l.error_signature, l.verified_fix);
            }
            Ok(())
        }
        Some(other) => Err(format!("unknown mistakes subcommand '{}'", other)),
    }
}

fn cmd_auto_skill(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    if args.len() < 3 {
        return Err("usage: hostagent auto-skill <name> <objective> <step1|step2|step3>".to_string());
    }
    let steps = AutonomousGoalRunner::decompose_goal(&args[2]);
    let skill = synthesize_and_save_skill(cfg.skills_dir(), &args[0], &args[1], &steps, &[])?;
    println!("Synthesized and registered SKILL.md '{}'", skill.name);
    Ok(())
}
