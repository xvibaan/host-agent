# HostAgent v7.0.0 (Autonome Edition) — Pure Rust Self-Learning Autonomous AI Agent by HOST

# HostAgent v6.0.0 (Titan Edition) — Pure Rust Autonomous AI Agent by HOST

# HostAgent v5.0.0 — Omni Edition (by HOST / ViBAAN)

Clean-room, zero-dependency (`std`-only), fail-closed autonomous AI agent in pure Rust — **HOST Custom License v1.0**.

## All 11 P0 / P1 / P2 Add-Ons Integrated
- **P0 `sd-server` / `stable-diffusion.cpp` (`src/image_gen.rs`)**: On-demand `txt2img` & `img2img` (`0 MB` idle RAM).
- **P0 Embedding Server (`Qwen3-Embedding-0.6B`) + Vector Store (`sqlite-vec`) (`src/vector_rag.rs`)**: OpenAI-compat `/v1/embeddings` client, pure-Rust cosine RAG index, document chunker, and `sqlite-vec` (`vec0`) DDL.
- **P0 `ntfy` Phone Alerts (`src/infra.rs`)**: High-priority phone push alerts (`ntfy.sh` or self-hosted).
- **P0 `Tailscale` / `cloudflared` (`src/infra.rs`)**: Zero-port-expose secure tunnel launcher (`tailscale serve`, `cloudflared tunnel`).
- **P0 `Firejail` / `bwrap` Sandbox (`src/sandbox.rs`)**: OS-level namespace & network isolation wrapping `SecurityGate::ValidatedCommand`.
- **P1 `whisper.cpp` + `Piper` TTS (`src/multimodal.rs`)**: Offline `whisper-cli`, neural `piper` TTS (`PIPER_MODEL`), and Telegram `.ogg` voice-note auto-transcription.
- **P1 `mem0` / `OpenMemory` / `ContextLattice` (`src/vector_rag.rs`)**: Long-term semantic memory HTTP bridge alongside local atomic memory.
- **P1 MCP Client Manager (`src/mcp.rs`)**: Up to 6 bounded Stdio/HTTP MCP servers with presets for `hostnavik`, `filesystem`, `github`, `fetch`, and `sqlite`.
- **P2 OCR + PDF Tools (`src/docs_ocr.rs`)**: Workspace-confined `tesseract` OCR & `pdftotext` extraction.
- **P2 Uptime / Health Monitor + Free-RAM Watchdog (`src/infra.rs`)**: Reads `/proc/meminfo` and triggers low-RAM / service-down alerts.
- **Plus Full v4.0 Ultra Stack**: `xvibaan/hostnavik` + Playwright dual browser, 120-plugin community catalog + HTTPS third-party marketplace, 5 native bots, Obsidian Dark Desktop UI, SHA-256 `EvidenceLedger`, `SnapshotGuard`, `FailoverRouter`, and RL/DPO batch engine.

## Build & Verify
```bash
RUSTFLAGS="-D warnings" cargo test
RUSTFLAGS="-D warnings" cargo build --release
./target/release/hostagent doctor
./target/release/hostagent mcp init-presets
./target/release/hostagent rag add n1 "HostAgent v5 Omni Edition"
./target/release/hostagent rag search "Omni Edition"
./target/release/hostagent watchdog --min-ram-mb 512
./target/release/hostagent tunnel status
./target/release/hostagent ocr status
```

## License
Licensed under **HOST Custom License v1.0** — see `LICENSE`.

## What's New in v6.0.0 ("Titan Edition")
- **OS Computer Use** (`src/computer_use.rs`): Policy-gated desktop screenshot, mouse move/click, keyboard type/combo, scroll (fail-closed opt-in, bounds check, blocked dangerous combos).
- **22 Messaging Channels + GroupChatGuard** (`src/channels.rs`): Telegram, Discord, Slack, WhatsApp, Signal, iMessage, Google Chat, Matrix, MS Teams, SMS (Twilio), IRC, Mattermost, Nextcloud Talk, Nostr, Twitch, Feishu, LINE, WeChat, QQ Bot, Zalo, X/Twitter, A2A + mention-gating, bot-loop protection, streaming chunker, typing indicator.
- **Realtime Voice Calls & Live Meeting Bridges** (`src/voice_meetings.rs`): Twilio TwiML + outbound call planner, Talk Mode realtime session, Voice Wake, plus Google Meet, Zoom, FaceTime, MS Teams Meetings, Slack Huddles, Discord Voice.
- **Video & Music Generation** (`src/media_gen.rs`): ComfyUI, Fal, Runway, PixVerse video adapters + local ComfyUI/HTTP music generation.
- **Multi-Machine Nodes & Cloud Workers** (`src/cluster.rs`): Paired desktop/server peer nodes (SSH/HTTP), Bonjour/mDNS (`_hostagent._tcp.local`), Cloud Worker profiles.
- **Reverse MCP Server & A2A/ACP Protocol** (`src/reverse_mcp.rs`): Expose HostAgent as a JSON-RPC 2.0 MCP server (`hostagent mcp-serve` & HTTP `/mcp`) + `/.well-known/agent.json` A2A Agent Card.
- **10-Engine Web Search & Email Triggers** (`src/web_search.rs`): Brave, DuckDuckGo, Exa, Firecrawl, Tavily, Perplexity, SearXNG, Gemini, Grok, OllamaWebSearch + Gmail PubSub & IMAP triggers.
- **Smart Home, 1Password SecretRef, OAuth PKCE & Policy-as-Code** (`src/ecosystem_ops.rs`): Philips Hue, Home Assistant, HomeKit, `op://`/`env://`/`file://` SecretRef, OAuth2 PKCE, PolicyEngine.
- **Interactive Onboard Wizard, ANSI TUI, Native Installers & Auto-Updater** (`src/ux_packaging.rs`): `hostagent onboard`, `hostagent tui`, `.deb`/`AppImage`/`systemd`/`install.sh`/`install.ps1` generators, SHA-256 update verifier.
- **Observability, Postgres DDL & Extended Sandboxing** (`src/observability.rs`, `src/sandbox.rs`): OpenTelemetry OTLP JSON, Prometheus `/metrics`, PostgreSQL + `pgvector` DDL, plus Docker/Podman/SSH/Windows Container sandboxes alongside `bwrap`/`firejail`.
- **Lifecycle Hooks, Workflow Pipelines, `SOUL.md` & Active Memory Compaction** (`src/workflows.rs`): `SOUL.md`/`AGENTS.md`/`USER.md`, event hooks, Lobster-style multi-step pipelines, automatic token-budget compaction & memory flush.
- **Upgraded Titan Control UI** (`src/desktop.rs`): Serves `/metrics`, `/.well-known/agent.json`, `/mcp`, progress cards, and live status.

## What's New in v7.0.0 ("Autonome Edition")
- **Khud Seekhkar Skill Banana (`AutoSkillSynthesizer`)**: Automatically extracts verified multi-step runs into reusable `SKILL.md` skills and registers them in `SkillRegistry` (`hostagent auto-skill` or automatic on goal completion).
- **Galti Se Seekhna (`MistakeJournal`)**: Persists error signatures + verified fixes in `mistakes.jsonl`, deduplicates repeat hits, and auto-injects past pitfalls as guardrails before future tasks (`hostagent mistakes`).
- **Bina Ruke Poora Kaam Khud Khatam Karna (`AutonomousGoalRunner`)**: Decomposes goals into steps, checkpoints every step atomically (`goals/<id>.json`), self-heals on step failures with reflection retries, finishes all steps end-to-end, and crystallizes a new skill (`hostagent auto "<goal>"`).
