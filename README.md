# HostAgent v1.0.0 (by HOST)

Clean-room, zero-dependency (`std`-only), fail-closed autonomous AI agent written in pure Rust.

## Upgrades Over Python Hermes-Style Agents
- **Zero External Dependencies**: Compiles 100% offline with only Rust `std` — instant builds, tiny static binary, zero supply-chain bloat.
- **Fail-Closed Security Gate (`src/security.rs`)**: Bounded normalization closure (strips zero-width/control/homoglyph tricks up to a fixed-point cap) + structural shell/path AST invariant checks returning explicit `Allow` / `Hold` / `Block` decisions.
- **Disk-Full Resilient Atomic Storage (`src/memory.rs`)**: Write-temp-sync-rename persistence, bounded note sizes, reviewed-edit replacement, and tag/content search.
- **Open-Standard `SKILL.md` Engine (`src/skills.rs`)**: Frontmatter parsing, auto-skill creation, staged preview approval, and skill revocation registry.
- **Local-First & Free-Tier Provider Routing (`src/provider.rs`)**: OpenAI-compatible HTTP/1.1 client (works out of the box with local Ollama / vLLM / LM Studio) + cooldown & expiry tracking + offline `MockProvider`.
- **Parallel Sub-Agent Orchestrator (`src/subagent.rs`)**: Isolated multi-threaded worker agents with zero-context-cost delegation.
- **Built-in Cron Scheduler (`src/cron.rs`)**: Full 5-field cron parser (`*`, `*/n`, ranges, lists) with multi-platform delivery routing.
- **Multi-Platform Gateway (`src/gateway.rs`)**: Unified session continuity across CLI, Telegram, Discord, Slack, WhatsApp, and a built-in local HTTP/JSON webhook bridge (`127.0.0.1:8787`).
- **Trajectory Export (`src/agent.rs`)**: ShareGPT-compatible JSONL export with automatic secret redaction.

## Build & Verify
```bash
RUSTFLAGS="-D warnings" cargo test
cargo build --release
```

## CLI Usage
```bash
./target/release/hostagent doctor
./target/release/hostagent setup
./target/release/hostagent security-check "rm -rf /"
./target/release/hostagent chat -q "summarize my workspace"
./target/release/hostagent memory add project "HostAgent Rust build" --tags rust,host
./target/release/hostagent memory search rust
./target/release/hostagent skills list
./target/release/hostagent cron add daily-audit "0 9 * * *" "Run daily security audit" cli
./target/release/hostagent gateway --bind 127.0.0.1:8787
```

## License
Licensed under **HOST Custom License v1.0** — see `LICENSE`.
