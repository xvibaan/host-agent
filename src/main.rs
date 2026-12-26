//! HostAgent CLI (`hostagent`) — Pure Rust autonomous AI agent by HOST (ViBAAN / xvibaan).

use host_agent::agent::AgentEngine;
use host_agent::config::AgentConfig;
use host_agent::cron::{CronScheduler, CronTime};
use host_agent::gateway::serve_webhook_gateway;
use host_agent::memory::MemoryStore;
use host_agent::provider::{LlmProvider, MockProvider, OpenAiCompatProvider};
use host_agent::security::{Decision, SecurityGate};
use host_agent::skills::SkillRegistry;
use std::env;
use std::io::{self, BufRead, Write};
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return;
    }

    let cfg = AgentConfig::resolve_default();
    let res = match args[0].as_str() {
        "doctor" => cmd_doctor(&cfg),
        "setup" => cmd_setup(&cfg),
        "security-check" => cmd_security_check(&cfg, &args[1..]),
        "chat" => cmd_chat(&cfg, &args[1..]),
        "memory" => cmd_memory(&cfg, &args[1..]),
        "skills" => cmd_skills(&cfg, &args[1..]),
        "cron" => cmd_cron(&cfg, &args[1..]),
        "gateway" => cmd_gateway(&cfg, &args[1..]),
        other => Err(format!("unknown subcommand '{}'. Run `hostagent --help`.", other)),
    };

    if let Err(e) = res {
        eprintln!("error: {}", e);
        process::exit(1);
    }
}

fn print_help() {
    println!(
        "HostAgent v1.0.0 — Pure Rust Fail-Closed Autonomous AI Agent by HOST (ViBAAN)\n\
         License: HOST Custom License v1.0\n\n\
         USAGE:\n\
           hostagent doctor\n\
           hostagent setup\n\
           hostagent security-check <command>\n\
           hostagent chat [-q <prompt>] [--offline]\n\
           hostagent memory <list|add|search|delete> ...\n\
           hostagent skills <list|create|search|revoke> ...\n\
           hostagent cron <list|add|check> ...\n\
           hostagent gateway [--bind 127.0.0.1:8787] [--offline]"
    );
}

fn cmd_doctor(cfg: &AgentConfig) -> Result<(), String> {
    println!("=== HostAgent Doctor ===");
    println!("Agent Name      : {}", cfg.agent_name);
    println!("Home Dir        : {}", cfg.home_dir.display());
    println!("Workspace Dir   : {}", cfg.workspace_dir.display());
    println!("Provider URL    : {}", cfg.provider_base_url);
    println!("Model           : {}", cfg.model);
    println!("Telemetry       : {} (enforced off)", cfg.telemetry_enabled);
    println!("Network Shell   : {}", cfg.allow_network_commands);

    let mem = MemoryStore::open(cfg.memory_path())?;
    let skills = SkillRegistry::load(cfg.skills_dir())?;
    let cron = CronScheduler::open(cfg.cron_path())?;
    println!("Memory Notes    : {}", mem.list().len());
    println!("Installed Skills: {}", skills.list().len());
    println!("Cron Jobs       : {}", cron.list().len());

    let gate = SecurityGate::new(cfg.workspace_dir.clone());
    let probe = gate.evaluate_command("su\u{200B}d\u{043E} rm -rf /");
    println!(
        "SecurityGate    : {}",
        if probe.is_block() {
            "PASS (fail-closed)"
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
    let _ = SkillRegistry::load(cfg.skills_dir())?;
    let _ = CronScheduler::open(cfg.cron_path())?;
    println!("Initialized HostAgent at {}", cfg_path.display());
    Ok(())
}

fn cmd_security_check(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("usage: hostagent security-check <command>".to_string());
    }
    let cmd = args.join(" ");
    let gate = SecurityGate::new(cfg.workspace_dir.clone())
        .with_network_allowed(cfg.allow_network_commands);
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

fn cmd_chat(cfg: &AgentConfig, args: &[String]) -> Result<(), String> {
    let offline = args.iter().any(|a| a == "--offline");
    let query = args
        .windows(2)
        .find(|w| w[0] == "-q" || w[0] == "--query")
        .map(|w| w[1].clone());

    let live = OpenAiCompatProvider::new(
        cfg.provider_base_url.clone(),
        cfg.model.clone(),
        cfg.api_key.clone(),
    );
    let mock = MockProvider::new(vec![]);
    let provider: &dyn LlmProvider = if offline { &mock } else { &live };

    let mut engine = AgentEngine::new(cfg, provider)?;

    if let Some(q) = query {
        let res = engine.run_turn(&q)?;
        println!("{}", res.final_reply);
        return Ok(());
    }

    println!("HostAgent interactive REPL (type 'exit' to quit)");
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
        match engine.run_turn(trimmed) {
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

    let live = OpenAiCompatProvider::new(
        cfg.provider_base_url.clone(),
        cfg.model.clone(),
        cfg.api_key.clone(),
    );
    let mock = MockProvider::new(vec![]);
    let provider: &dyn LlmProvider = if offline { &mock } else { &live };

    serve_webhook_gateway(&bind, cfg, provider)
}
