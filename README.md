# HostAgent v3.0.0 — Apex Edition (by HOST / ViBAAN)

Clean-room, zero-dependency (`std`-only), fail-closed autonomous AI agent in pure Rust — now closing every gap with Hermes Agent while keeping a single tiny static binary and **HOST Custom License v1.0**.

## What's Inside v3.0.0 Apex Edition
- **Built-in Desktop UI (`src/desktop.rs`)**: Zero-Electron, zero-Node Obsidian Dark desktop interface (`hostagent desktop --bind 127.0.0.1:8788`) with live Chat, SecurityGate probe, EvidenceLedger verifier, and integrations dashboard — opens directly in `xvibaan/hostnavik` or any browser.
- **Voice (STT/TTS) & Vision Multimodal (`src/multimodal.rs`)**: Pure-Rust RFC-4648 Base64, magic-byte image validator (PNG/JPEG/WebP/GIF), OpenAI-compatible Vision payloads, offline `whisper-cli` + remote `/audio/transcriptions` STT, and local TTS.
- **Parallel RL/DPO Batch Trajectory Engine (`src/rl_batch.rs`)**: Multi-threaded batch runner with crash-resumable `checkpoint.jsonl`, trajectory compression, reward scoring, and ShareGPT + DPO (`chosen`/`rejected`) JSONL export.
- **Built-in First-Party Integrations (`src/integrations.rs`)**: Ready-to-use GitHub, Home Assistant, Spotify, n8n Webhook, Market Quotes (Binance), and `xvibaan/hostnavik` adapters.
- **Native `xvibaan/hostnavik` Browser (`src/browser.rs`)**: Auto-connects via MCP JSON-RPC (`HOSTNAVIK_MCP_URL`) or CLI (`HOSTNAVIK_BIN`), guarded by strict SSRF validation.
- **Fail-Closed Core**: `SecurityGate` (bounded normalization closure, `Allow`/`Hold`/`Block`, zero parser differential), pure-Rust SHA-256 `EvidenceLedger`, pre-write `SnapshotGuard` rollback, zero-dep HTTPS `FailoverRouter`, SHA-256 pinned `PluginCatalog`, zero-regression `evolve` evaluator, Telegram/Discord/Slack/WhatsApp connectors, persistent cross-platform sessions, and 5-field cron.

## Build & Run
```bash
RUSTFLAGS="-D warnings" cargo test
RUSTFLAGS="-D warnings" cargo build --release
./target/release/hostagent doctor
./target/release/hostagent desktop --bind 127.0.0.1:8788 --offline
./target/release/hostagent integrations
./target/release/hostagent batch demo
```

## License
Licensed under **HOST Custom License v1.0** — see `LICENSE`.
