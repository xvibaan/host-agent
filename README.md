# HostAgent v4.0.0 — Ultra Edition (by HOST / ViBAAN)

Clean-room, zero-dependency (`std`-only), fail-closed autonomous AI agent in pure Rust — **HOST Custom License v1.0**.

## What's New in v4.0.0 Ultra Edition
- **120+ Community Plugin Catalog & Third-Party Registry (`src/community_catalog.rs`)**: 120 curated plugins across 12 categories (`devops`, `messaging`, `browser`, `security`, `smarthome`, `media`, `finance`, `productivity`, `ai`, `automation`, `cloud`, `data`) with one-command SHA-256 pinned install (`hostagent community install <id>`) and HTTPS-only third-party community index support (`hostagent community add-source <name> <https_url>`).
- **Dual Browser Engine — `xvibaan/hostnavik` + Playwright (`src/browser.rs`)**: Auto-routes to **HostNavik** (MCP JSON-RPC / CLI) first, **Playwright** (`playwright` / `npx playwright` for Chromium/Firefox/WebKit screenshots, PDFs, automation) second, and SSRF-hardened `curl` third — or pick explicitly with `--engine hostnavik|playwright|auto`.
- **Native Multi-Platform Bots (`src/bots.rs`)**: Native Telegram `getUpdates` long-polling runner, Discord, Slack Events API (`url_verification` + loop-safe message handling), WhatsApp (Evolution API / Baileys), and Signal (`signal-cli`) with fail-closed sender allowlisting and persistent cross-platform sessions.
- **Full v3.0 Apex Stack Included**: Built-in Obsidian Dark Desktop UI (`hostagent desktop`), Voice STT/TTS + Vision multimodal pipeline, crash-resumable parallel RL/DPO batch engine, SHA-256 hash-chained `EvidenceLedger`, pre-write `SnapshotGuard` rollback, `SecurityGate` (`Allow`/`Hold`/`Block`, bounded normalization closure, zero parser differential), zero-dep HTTPS `FailoverRouter`, zero-regression `evolve` evaluator, and 5-field cron.

## Quick Commands
```bash
RUSTFLAGS="-D warnings" cargo test
RUSTFLAGS="-D warnings" cargo build --release
./target/release/hostagent doctor
./target/release/hostagent browser status
./target/release/hostagent community search playwright
./target/release/hostagent community install playwright-chromium
./target/release/hostagent bots status
./target/release/hostagent desktop --bind 127.0.0.1:8788 --offline
```

## License
Licensed under **HOST Custom License v1.0** — see `LICENSE`.
