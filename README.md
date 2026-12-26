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

## Keywords
rust ai agent, autonomous agent, host agent, hostagent, hindi ai agent, telegram ai bot, whatsapp ai bot, mcp client, rag, vector search, whisper, piper tts, stable diffusion, self hosted ai, zero dependency, fail closed, seo, compression, lz77, sitemap, open graph, json-ld

## SEO & Compression
Built-in `src/seo.rs`: meta tags, OpenGraph, Twitter card, canonical, sitemap.xml, robots.txt, JSON-LD.
Built-in `src/compression.rs`: RLE compression/decompression for context, files and payloads, zero dependency.
