# HostAgent v2.0.0 — 10x Edition (by HOST / ViBAAN)

Clean-room, zero-dependency (`std`-only), fail-closed autonomous AI agent written in pure Rust, engineered to outperform Python Hermes-style agents across security, speed, auditability, and native ecosystem integration.

## 10x Upgrades Over Hermes Agent
1. **Zero External Crates (`std`-only Rust)**: Instant offline compile, tiny static binary, zero supply-chain bloat.
2. **Native `xvibaan/hostnavik` Browser Engine (`src/browser.rs`)**: Auto-connects to **HostNavik** via MCP JSON-RPC (`HOSTNAVIK_MCP_URL`) or CLI (`HOSTNAVIK_BIN` / `hostnavik` on PATH), with strict SSRF URL guard blocking loopback, RFC-1918, `169.254.169.254`, `file://`, and `javascript:`.
3. **Zero-Dep HTTPS + Multi-Provider Failover Router (`src/provider.rs`)**: Supports 200+ HTTPS OpenAI-compatible providers (OpenRouter, Groq, Gemini, Nous Portal) via fail-closed `curl` argv transport + native `TcpStream` for local Ollama/vLLM, with circuit-breaker cooldowns and automatic failover.
4. **Tamper-Evident Hash-Chained `EvidenceLedger` (`src/ledger.rs`)**: Pure-Rust FIPS 180-4 SHA-256 chains every tool call and security verdict (`hostagent ledger verify`).
5. **Fail-Closed `SnapshotGuard` (`src/snapshot.rs`)**: Automatic SHA-256 pre-edit backup before every `file_write` with verified instant rollback (`hostagent snapshot rollback <id>`).
6. **Fail-Closed `SecurityGate` (`src/security.rs`)**: Bounded normalization closure (homoglyph, zero-width, bidi, multi-layer `%XX`), structural shell AST checks, `Allow`/`Hold`/`Block`, zero parser differential (`ValidatedCommand`), workspace path confinement, and secret redaction.
7. **Native Multi-Platform Channels + Authenticated Gateway (`src/channels.rs`, `src/gateway.rs`)**: Outbound connectors for Telegram, Discord, Slack, and WhatsApp (Evolution API) + Bearer-authenticated local HTTP/JSON webhook bridge + persistent cross-platform sessions.
8. **SHA-256 Pinned Plugin Catalog (`src/plugins.rs`)**: Official/community tiers, digest verification, and revocation registry.
9. **Built-in Self-Evolution Evaluator (`src/evolve.rs`)**: Held-out regression suite with strict zero-regression promotion gate.
10. **Parallel Sub-Agents & 5-Field Cron (`src/subagent.rs`, `src/cron.rs`)**: Scoped OS threads for parallel workstreams + ShareGPT trajectory export.

## Build & Verify
```bash
RUSTFLAGS="-D warnings" cargo test
RUSTFLAGS="-D warnings" cargo build --release
./target/release/hostagent doctor
./target/release/hostagent ledger verify
./target/release/hostagent browser status
./target/release/hostagent evolve demo
```

## License
Licensed under **HOST Custom License v1.0** — see `LICENSE`.
