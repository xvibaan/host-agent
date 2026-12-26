//! Third-Party Community Plugin Marketplace & 120-Plugin Built-in Registry.
//!
//! Features:
//! - 120 curated plugins across 12 categories (`official`, `verified-community`, `third-party`)
//! - Third-party community registry source management (`add-source`, `list-sources`, HTTPS enforced)
//! - Fast search by keyword/category + one-command SHA-256 pinned installation into `PluginCatalog`

use crate::config::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::ledger::sha256_hex;
use crate::plugins::{PluginCatalog, PluginManifest};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityPluginEntry {
    pub id: &'static str,
    pub category: &'static str,
    pub tier: &'static str,
    pub version: &'static str,
    pub description: &'static str,
    pub entrypoint: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThirdPartySource {
    pub name: String,
    pub index_url: String,
    pub trusted: bool,
}

/// 120 curated official & community plugins across 12 categories.
pub const COMMUNITY_CATALOG: &[CommunityPluginEntry] = &[
    // 1. Coding & DevOps (10)
    CommunityPluginEntry { id: "github", category: "devops", tier: "official", version: "1.0.0", description: "GitHub Issues, PRs, Actions & repo automation", entrypoint: "rest:github" },
    CommunityPluginEntry { id: "gitlab", category: "devops", tier: "verified-community", version: "1.0.0", description: "GitLab MRs, pipelines & issue triage", entrypoint: "rest:gitlab" },
    CommunityPluginEntry { id: "bitbucket", category: "devops", tier: "third-party", version: "1.0.0", description: "Bitbucket repos & pull requests", entrypoint: "rest:bitbucket" },
    CommunityPluginEntry { id: "jira", category: "devops", tier: "verified-community", version: "1.0.0", description: "Jira sprint tickets & workflow updates", entrypoint: "rest:jira" },
    CommunityPluginEntry { id: "linear", category: "devops", tier: "verified-community", version: "1.0.0", description: "Linear issue tracking via GraphQL", entrypoint: "rest:linear" },
    CommunityPluginEntry { id: "docker", category: "devops", tier: "official", version: "1.0.0", description: "Docker container inspect, logs & lifecycle", entrypoint: "cli:docker" },
    CommunityPluginEntry { id: "kubernetes", category: "devops", tier: "verified-community", version: "1.0.0", description: "Kubernetes pod & deployment status", entrypoint: "cli:kubectl" },
    CommunityPluginEntry { id: "terraform", category: "devops", tier: "third-party", version: "1.0.0", description: "Terraform plan & state inspection", entrypoint: "cli:terraform" },
    CommunityPluginEntry { id: "sentry", category: "devops", tier: "verified-community", version: "1.0.0", description: "Sentry crash alerts & stacktrace fetch", entrypoint: "rest:sentry" },
    CommunityPluginEntry { id: "prometheus", category: "devops", tier: "verified-community", version: "1.0.0", description: "Prometheus PromQL metric queries", entrypoint: "rest:prometheus" },
    // 2. Messaging & Native Bots (10)
    CommunityPluginEntry { id: "telegram-bot", category: "messaging", tier: "official", version: "1.0.0", description: "Native Telegram Bot API long-polling runner", entrypoint: "bot:telegram" },
    CommunityPluginEntry { id: "discord-bot", category: "messaging", tier: "official", version: "1.0.0", description: "Native Discord Bot & Webhook bridge", entrypoint: "bot:discord" },
    CommunityPluginEntry { id: "slack-bot", category: "messaging", tier: "official", version: "1.0.0", description: "Native Slack Events API & postMessage bot", entrypoint: "bot:slack" },
    CommunityPluginEntry { id: "whatsapp-evolution", category: "messaging", tier: "official", version: "1.0.0", description: "WhatsApp native bot via Evolution API", entrypoint: "bot:whatsapp" },
    CommunityPluginEntry { id: "whatsapp-baileys", category: "messaging", tier: "verified-community", version: "1.0.0", description: "WhatsApp automation via Baileys bridge", entrypoint: "bot:whatsapp-baileys" },
    CommunityPluginEntry { id: "signal-bot", category: "messaging", tier: "official", version: "1.0.0", description: "Signal encrypted bot via signal-cli REST", entrypoint: "bot:signal" },
    CommunityPluginEntry { id: "matrix-bot", category: "messaging", tier: "verified-community", version: "1.0.0", description: "Matrix decentralized room bot", entrypoint: "rest:matrix" },
    CommunityPluginEntry { id: "mastodon", category: "messaging", tier: "third-party", version: "1.0.0", description: "Mastodon feed & post automation", entrypoint: "rest:mastodon" },
    CommunityPluginEntry { id: "reddit-monitor", category: "messaging", tier: "third-party", version: "1.0.0", description: "Reddit subreddit monitor & digest", entrypoint: "rest:reddit" },
    CommunityPluginEntry { id: "email-imap-smtp", category: "messaging", tier: "verified-community", version: "1.0.0", description: "Standard IMAP/SMTP inbox & sender bridge", entrypoint: "bridge:email" },
    // 3. Browser & Scraping (10)
    CommunityPluginEntry { id: "hostnavik", category: "browser", tier: "official", version: "1.0.0", description: "Native xvibaan/hostnavik pure-Rust browser MCP/CLI", entrypoint: "browser:hostnavik" },
    CommunityPluginEntry { id: "playwright-chromium", category: "browser", tier: "official", version: "1.0.0", description: "Playwright Chromium automation, screenshots & PDFs", entrypoint: "browser:playwright" },
    CommunityPluginEntry { id: "playwright-firefox", category: "browser", tier: "verified-community", version: "1.0.0", description: "Playwright Firefox headless engine", entrypoint: "browser:playwright-ff" },
    CommunityPluginEntry { id: "playwright-webkit", category: "browser", tier: "verified-community", version: "1.0.0", description: "Playwright WebKit headless engine", entrypoint: "browser:playwright-wk" },
    CommunityPluginEntry { id: "puppeteer-bridge", category: "browser", tier: "third-party", version: "1.0.0", description: "Puppeteer CDP remote bridge", entrypoint: "cdp:puppeteer" },
    CommunityPluginEntry { id: "searxng", category: "browser", tier: "verified-community", version: "1.0.0", description: "Self-hosted privacy SearXNG JSON search", entrypoint: "rest:searxng" },
    CommunityPluginEntry { id: "duckduckgo-lite", category: "browser", tier: "verified-community", version: "1.0.0", description: "Zero-key DuckDuckGo web search", entrypoint: "rest:ddg" },
    CommunityPluginEntry { id: "brave-search", category: "browser", tier: "third-party", version: "1.0.0", description: "Brave Search API web/news lookup", entrypoint: "rest:brave" },
    CommunityPluginEntry { id: "rss-reader", category: "browser", tier: "official", version: "1.0.0", description: "RSS/Atom feed monitor & summarizer", entrypoint: "rest:rss" },
    CommunityPluginEntry { id: "sitemap-crawler", category: "browser", tier: "verified-community", version: "1.0.0", description: "XML sitemap & robots.txt crawler", entrypoint: "rest:sitemap" },
    // 4. Cybersecurity & Bug Bounty (10)
    CommunityPluginEntry { id: "nmap-recon", category: "security", tier: "verified-community", version: "1.0.0", description: "Authorized Nmap port/service scanner wrapper", entrypoint: "cli:nmap" },
    CommunityPluginEntry { id: "subfinder", category: "security", tier: "verified-community", version: "1.0.0", description: "Passive subdomain enumeration wrapper", entrypoint: "cli:subfinder" },
    CommunityPluginEntry { id: "nuclei-audit", category: "security", tier: "verified-community", version: "1.0.0", description: "Nuclei template vulnerability scanner", entrypoint: "cli:nuclei" },
    CommunityPluginEntry { id: "httpx-probe", category: "security", tier: "verified-community", version: "1.0.0", description: "HTTP endpoint & TLS status prober", entrypoint: "cli:httpx" },
    CommunityPluginEntry { id: "cve-feed", category: "security", tier: "official", version: "1.0.0", description: "NVD/OSV live CVE vulnerability lookup", entrypoint: "rest:osv" },
    CommunityPluginEntry { id: "virustotal", category: "security", tier: "third-party", version: "1.0.0", description: "VirusTotal hash & URL reputation check", entrypoint: "rest:virustotal" },
    CommunityPluginEntry { id: "shodan-lookup", category: "security", tier: "third-party", version: "1.0.0", description: "Shodan host & banner lookup", entrypoint: "rest:shodan" },
    CommunityPluginEntry { id: "abuseipdb", category: "security", tier: "third-party", version: "1.0.0", description: "IP threat intelligence scoring", entrypoint: "rest:abuseipdb" },
    CommunityPluginEntry { id: "crtsh-certs", category: "security", tier: "verified-community", version: "1.0.0", description: "Certificate Transparency (crt.sh) lookup", entrypoint: "rest:crtsh" },
    CommunityPluginEntry { id: "cargo-audit-bridge", category: "security", tier: "official", version: "1.0.0", description: "RustSec advisory & dependency auditor", entrypoint: "cli:cargo-audit" },
    // 5. Smart Home & IoT (10)
    CommunityPluginEntry { id: "home-assistant", category: "smarthome", tier: "official", version: "1.0.0", description: "Home Assistant states & service control", entrypoint: "rest:home-assistant" },
    CommunityPluginEntry { id: "mqtt-bridge", category: "smarthome", tier: "verified-community", version: "1.0.0", description: "MQTT pub/sub broker bridge", entrypoint: "cli:mosquitto_pub" },
    CommunityPluginEntry { id: "philips-hue", category: "smarthome", tier: "third-party", version: "1.0.0", description: "Philips Hue local bridge lighting control", entrypoint: "rest:hue" },
    CommunityPluginEntry { id: "esphome", category: "smarthome", tier: "verified-community", version: "1.0.0", description: "ESPHome local sensor & relay API", entrypoint: "rest:esphome" },
    CommunityPluginEntry { id: "pihole", category: "smarthome", tier: "verified-community", version: "1.0.0", description: "Pi-hole DNS ad-block stats & toggle", entrypoint: "rest:pihole" },
    CommunityPluginEntry { id: "adguard-home", category: "smarthome", tier: "third-party", version: "1.0.0", description: "AdGuard Home DNS filtering control", entrypoint: "rest:adguard" },
    CommunityPluginEntry { id: "tailscale", category: "smarthome", tier: "verified-community", version: "1.0.0", description: "Tailscale mesh VPN peer status", entrypoint: "cli:tailscale" },
    CommunityPluginEntry { id: "wireguard", category: "smarthome", tier: "verified-community", version: "1.0.0", description: "WireGuard interface diagnostics", entrypoint: "cli:wg" },
    CommunityPluginEntry { id: "frigate-nvr", category: "smarthome", tier: "third-party", version: "1.0.0", description: "Frigate local camera AI alerts", entrypoint: "rest:frigate" },
    CommunityPluginEntry { id: "zigbee2mqtt", category: "smarthome", tier: "third-party", version: "1.0.0", description: "Zigbee2MQTT device telemetry", entrypoint: "rest:z2m" },
    // 6. Media & Creative (10)
    CommunityPluginEntry { id: "spotify", category: "media", tier: "official", version: "1.0.0", description: "Spotify Web API playback & playlists", entrypoint: "rest:spotify" },
    CommunityPluginEntry { id: "youtube-data", category: "media", tier: "verified-community", version: "1.0.0", description: "YouTube search, captions & channel stats", entrypoint: "rest:youtube" },
    CommunityPluginEntry { id: "yt-dlp-bridge", category: "media", tier: "verified-community", version: "1.0.0", description: "yt-dlp metadata & transcript extractor", entrypoint: "cli:yt-dlp" },
    CommunityPluginEntry { id: "ffmpeg-studio", category: "media", tier: "official", version: "1.0.0", description: "FFmpeg video/audio transcode & clip assembly", entrypoint: "cli:ffmpeg" },
    CommunityPluginEntry { id: "obs-websocket", category: "media", tier: "third-party", version: "1.0.0", description: "OBS Studio scene & recording controller", entrypoint: "ws:obs" },
    CommunityPluginEntry { id: "plex-media", category: "media", tier: "third-party", version: "1.0.0", description: "Plex library search & playback status", entrypoint: "rest:plex" },
    CommunityPluginEntry { id: "jellyfin", category: "media", tier: "verified-community", version: "1.0.0", description: "Self-hosted Jellyfin media server API", entrypoint: "rest:jellyfin" },
    CommunityPluginEntry { id: "twitch-live", category: "media", tier: "third-party", version: "1.0.0", description: "Twitch stream status & chat alerts", entrypoint: "rest:twitch" },
    CommunityPluginEntry { id: "podcast-digest", category: "media", tier: "third-party", version: "1.0.0", description: "Podcast RSS fetch + Whisper summary", entrypoint: "rest:podcast" },
    CommunityPluginEntry { id: "imagemagick-cli", category: "media", tier: "verified-community", version: "1.0.0", description: "Batch image resize, crop & watermark", entrypoint: "cli:magick" },
    // 7. Finance & Trading (10)
    CommunityPluginEntry { id: "binance-spot", category: "finance", tier: "official", version: "1.0.0", description: "Free Binance public ticker & klines feed", entrypoint: "rest:binance" },
    CommunityPluginEntry { id: "coingecko", category: "finance", tier: "verified-community", version: "1.0.0", description: "CoinGecko crypto prices & market cap", entrypoint: "rest:coingecko" },
    CommunityPluginEntry { id: "forex-rates", category: "finance", tier: "verified-community", version: "1.0.0", description: "Free FX & Gold/USD exchange rate feed", entrypoint: "rest:fx" },
    CommunityPluginEntry { id: "tradingview-alerts", category: "finance", tier: "verified-community", version: "1.0.0", description: "TradingView webhook alert receiver", entrypoint: "webhook:tv" },
    CommunityPluginEntry { id: "mt5-bridge", category: "finance", tier: "third-party", version: "1.0.0", description: "MetaTrader 5 local HTTP signal bridge", entrypoint: "rest:mt5" },
    CommunityPluginEntry { id: "yahoo-finance", category: "finance", tier: "third-party", version: "1.0.0", description: "Equities, ETFs & index quotes", entrypoint: "rest:yfinance" },
    CommunityPluginEntry { id: "alpha-vantage", category: "finance", tier: "third-party", version: "1.0.0", description: "Technical indicators & OHLCV data", entrypoint: "rest:alphavantage" },
    CommunityPluginEntry { id: "stripe-readonly", category: "finance", tier: "third-party", version: "1.0.0", description: "Stripe invoice & payout monitoring", entrypoint: "rest:stripe" },
    CommunityPluginEntry { id: "razorpay-monitor", category: "finance", tier: "third-party", version: "1.0.0", description: "Razorpay payment webhook monitor", entrypoint: "rest:razorpay" },
    CommunityPluginEntry { id: "ledger-budget", category: "finance", tier: "official", version: "1.0.0", description: "Local plain-text personal budget tracker", entrypoint: "local:budget" },
    // 8. Productivity & Workspace (10)
    CommunityPluginEntry { id: "obsidian-vault", category: "productivity", tier: "official", version: "1.0.0", description: "Local Obsidian Markdown vault sync & search", entrypoint: "local:obsidian" },
    CommunityPluginEntry { id: "notion-api", category: "productivity", tier: "verified-community", version: "1.0.0", description: "Notion databases & page append", entrypoint: "rest:notion" },
    CommunityPluginEntry { id: "google-calendar", category: "productivity", tier: "verified-community", version: "1.0.0", description: "Google Calendar agenda & event sync", entrypoint: "rest:gcal" },
    CommunityPluginEntry { id: "google-drive", category: "productivity", tier: "verified-community", version: "1.0.0", description: "Google Drive file search & metadata", entrypoint: "rest:gdrive" },
    CommunityPluginEntry { id: "google-sheets", category: "productivity", tier: "verified-community", version: "1.0.0", description: "Google Sheets row append & read", entrypoint: "rest:gsheets" },
    CommunityPluginEntry { id: "todoist", category: "productivity", tier: "third-party", version: "1.0.0", description: "Todoist task sync & quick capture", entrypoint: "rest:todoist" },
    CommunityPluginEntry { id: "trello", category: "productivity", tier: "third-party", version: "1.0.0", description: "Trello board cards & checklists", entrypoint: "rest:trello" },
    CommunityPluginEntry { id: "airtable", category: "productivity", tier: "third-party", version: "1.0.0", description: "Airtable base queries & updates", entrypoint: "rest:airtable" },
    CommunityPluginEntry { id: "caldav-sync", category: "productivity", tier: "verified-community", version: "1.0.0", description: "Open CalDAV/Nextcloud calendar sync", entrypoint: "rest:caldav" },
    CommunityPluginEntry { id: "pomodoro-focus", category: "productivity", tier: "official", version: "1.0.0", description: "Local focus timer & distraction blocker", entrypoint: "local:pomodoro" },
    // 9. AI & Local Models (10)
    CommunityPluginEntry { id: "ollama-local", category: "ai", tier: "official", version: "1.0.0", description: "Local Ollama model pull, list & inference", entrypoint: "rest:ollama" },
    CommunityPluginEntry { id: "vllm-serve", category: "ai", tier: "official", version: "1.0.0", description: "High-throughput local vLLM OpenAI endpoint", entrypoint: "rest:vllm" },
    CommunityPluginEntry { id: "lmstudio", category: "ai", tier: "verified-community", version: "1.0.0", description: "LM Studio local server bridge", entrypoint: "rest:lmstudio" },
    CommunityPluginEntry { id: "openrouter", category: "ai", tier: "official", version: "1.0.0", description: "OpenRouter 200+ free & paid model router", entrypoint: "rest:openrouter" },
    CommunityPluginEntry { id: "groq-fast", category: "ai", tier: "official", version: "1.0.0", description: "Groq free-tier ultra-fast LPU inference", entrypoint: "rest:groq" },
    CommunityPluginEntry { id: "huggingface-hub", category: "ai", tier: "verified-community", version: "1.0.0", description: "Hugging Face models, spaces & inference", entrypoint: "rest:huggingface" },
    CommunityPluginEntry { id: "comfyui-bridge", category: "ai", tier: "verified-community", version: "1.0.0", description: "Local ComfyUI image/cartoon workflow runner", entrypoint: "rest:comfyui" },
    CommunityPluginEntry { id: "whisper-cpp", category: "ai", tier: "official", version: "1.0.0", description: "Offline Whisper.cpp speech-to-text engine", entrypoint: "cli:whisper-cli" },
    CommunityPluginEntry { id: "piper-tts", category: "ai", tier: "official", version: "1.0.0", description: "Fast offline neural text-to-speech", entrypoint: "cli:piper" },
    CommunityPluginEntry { id: "qdrant-vector", category: "ai", tier: "verified-community", version: "1.0.0", description: "Qdrant semantic vector memory store", entrypoint: "rest:qdrant" },
    // 10. Automation & Workflows (10)
    CommunityPluginEntry { id: "n8n-webhook", category: "automation", tier: "official", version: "1.0.0", description: "Trigger self-hosted or cloud n8n workflows", entrypoint: "rest:n8n" },
    CommunityPluginEntry { id: "activepieces", category: "automation", tier: "verified-community", version: "1.0.0", description: "Activepieces open-source workflow trigger", entrypoint: "rest:activepieces" },
    CommunityPluginEntry { id: "zapier-hook", category: "automation", tier: "third-party", version: "1.0.0", description: "Zapier Catch Hook event dispatcher", entrypoint: "rest:zapier" },
    CommunityPluginEntry { id: "make-webhook", category: "automation", tier: "third-party", version: "1.0.0", description: "Make.com scenario webhook trigger", entrypoint: "rest:make" },
    CommunityPluginEntry { id: "ssh-fleet", category: "automation", tier: "verified-community", version: "1.0.0", description: "Multi-VPS SSH health & command runner", entrypoint: "cli:ssh" },
    CommunityPluginEntry { id: "rsync-backup", category: "automation", tier: "verified-community", version: "1.0.0", description: "Incremental rsync backup scheduler", entrypoint: "cli:rsync" },
    CommunityPluginEntry { id: "systemd-watch", category: "automation", tier: "verified-community", version: "1.0.0", description: "Linux systemd service health monitor", entrypoint: "cli:systemctl" },
    CommunityPluginEntry { id: "file-watcher", category: "automation", tier: "official", version: "1.0.0", description: "Workspace file-change trigger rules", entrypoint: "local:watcher" },
    CommunityPluginEntry { id: "uptime-probe", category: "automation", tier: "official", version: "1.0.0", description: "HTTP/TCP uptime & latency monitor", entrypoint: "local:uptime" },
    CommunityPluginEntry { id: "hostcode-bridge", category: "automation", tier: "official", version: "1.0.0", description: "Direct xvibaan/hostcode editor workspace bridge", entrypoint: "cli:hostcode" },
    // 11. Free-Tier Cloud & Hosting (10)
    CommunityPluginEntry { id: "cloudflare-workers", category: "cloud", tier: "verified-community", version: "1.0.0", description: "Cloudflare Workers & KV edge management", entrypoint: "rest:cloudflare" },
    CommunityPluginEntry { id: "vercel-deploy", category: "cloud", tier: "verified-community", version: "1.0.0", description: "Vercel deployment status & logs", entrypoint: "rest:vercel" },
    CommunityPluginEntry { id: "netlify-sites", category: "cloud", tier: "third-party", version: "1.0.0", description: "Netlify build hooks & deploy previews", entrypoint: "rest:netlify" },
    CommunityPluginEntry { id: "render-free", category: "cloud", tier: "verified-community", version: "1.0.0", description: "Render web service status & restart", entrypoint: "rest:render" },
    CommunityPluginEntry { id: "railway-app", category: "cloud", tier: "third-party", version: "1.0.0", description: "Railway service logs & deploy trigger", entrypoint: "rest:railway" },
    CommunityPluginEntry { id: "fly-io", category: "cloud", tier: "verified-community", version: "1.0.0", description: "Fly.io machines status & scaling", entrypoint: "rest:flyio" },
    CommunityPluginEntry { id: "supabase-rest", category: "cloud", tier: "verified-community", version: "1.0.0", description: "Supabase PostgREST & Edge Functions", entrypoint: "rest:supabase" },
    CommunityPluginEntry { id: "neon-postgres", category: "cloud", tier: "third-party", version: "1.0.0", description: "Neon serverless Postgres branch control", entrypoint: "rest:neon" },
    CommunityPluginEntry { id: "upstash-redis", category: "cloud", tier: "verified-community", version: "1.0.0", description: "Upstash REST Redis key-value cache", entrypoint: "rest:upstash" },
    CommunityPluginEntry { id: "oracle-oci", category: "cloud", tier: "third-party", version: "1.0.0", description: "Oracle Cloud Always-Free VM monitor", entrypoint: "cli:oci" },
    // 12. Data, Docs & Utilities (10)
    CommunityPluginEntry { id: "sqlite-query", category: "data", tier: "official", version: "1.0.0", description: "Read-only SQLite local database query tool", entrypoint: "cli:sqlite3" },
    CommunityPluginEntry { id: "duckdb-analytics", category: "data", tier: "verified-community", version: "1.0.0", description: "DuckDB Parquet/CSV analytics runner", entrypoint: "cli:duckdb" },
    CommunityPluginEntry { id: "postgres-psql", category: "data", tier: "verified-community", version: "1.0.0", description: "PostgreSQL schema & query inspector", entrypoint: "cli:psql" },
    CommunityPluginEntry { id: "pdf-extract", category: "data", tier: "official", version: "1.0.0", description: "Local PDF text & metadata extractor", entrypoint: "cli:pdftotext" },
    CommunityPluginEntry { id: "tesseract-ocr", category: "data", tier: "verified-community", version: "1.0.0", description: "Offline OCR text extraction from images", entrypoint: "cli:tesseract" },
    CommunityPluginEntry { id: "csv-profiler", category: "data", tier: "official", version: "1.0.0", description: "Zero-dep CSV schema & summary profiler", entrypoint: "local:csv" },
    CommunityPluginEntry { id: "markdown-site", category: "data", tier: "official", version: "1.0.0", description: "Static Markdown-to-HTML documentation builder", entrypoint: "local:mdsite" },
    CommunityPluginEntry { id: "latex-compile", category: "data", tier: "verified-community", version: "1.0.0", description: "LaTeX paper & formula PDF compiler", entrypoint: "cli:lualatex" },
    CommunityPluginEntry { id: "qr-generator", category: "data", tier: "third-party", version: "1.0.0", description: "Local QR code generator for URLs/UPI", entrypoint: "cli:qrencode" },
    CommunityPluginEntry { id: "weather-wttr", category: "data", tier: "verified-community", version: "1.0.0", description: "Zero-key weather forecast via wttr.in", entrypoint: "rest:wttr" },
];

pub fn catalog_count() -> usize {
    COMMUNITY_CATALOG.len()
}

pub fn search_community(query: &str) -> Vec<&'static CommunityPluginEntry> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return COMMUNITY_CATALOG.iter().collect();
    }
    COMMUNITY_CATALOG
        .iter()
        .filter(|e| {
            e.id.contains(&q)
                || e.category.contains(&q)
                || e.tier.contains(&q)
                || e.description.to_ascii_lowercase().contains(&q)
        })
        .collect()
}

pub fn find_community_plugin(id: &str) -> Option<&'static CommunityPluginEntry> {
    let clean = id.trim().to_ascii_lowercase();
    COMMUNITY_CATALOG.iter().find(|e| e.id == clean)
}

/// Installs a plugin from the 120-plugin community catalog into `PluginCatalog` with
/// deterministic SHA-256 manifest pinning.
pub fn install_from_community(
    catalog: &mut PluginCatalog,
    plugin_id: &str,
) -> Result<PluginManifest, String> {
    let entry = find_community_plugin(plugin_id)
        .ok_or_else(|| format!("plugin '{}' not found in community catalog", plugin_id))?;
    let manifest_payload = format!(
        "id={}\ncategory={}\ntier={}\nversion={}\nentrypoint={}\n",
        entry.id, entry.category, entry.tier, entry.version, entry.entrypoint
    );
    let digest = sha256_hex(manifest_payload.as_bytes());
    catalog.install_pinned(
        entry.id,
        entry.version,
        entry.tier,
        entry.description,
        entry.entrypoint,
        manifest_payload.as_bytes(),
        &digest,
    )
}

/// Manages third-party community plugin index sources (`~/.hostagent/plugins/sources.jsonl`).
#[derive(Debug, Clone)]
pub struct CommunitySourceRegistry {
    path: PathBuf,
    sources: Vec<ThirdPartySource>,
}

impl CommunitySourceRegistry {
    pub fn open(plugins_dir: &Path) -> Result<Self, String> {
        let path = plugins_dir.join("sources.jsonl");
        let mut sources = Vec::new();
        if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            for line in raw.lines() {
                if let Ok(v) = parse_json(line.trim()) {
                    if let (Some(name), Some(url)) = (
                        v.get("name").and_then(|s| s.as_str()),
                        v.get("index_url").and_then(|s| s.as_str()),
                    ) {
                        sources.push(ThirdPartySource {
                            name: name.to_string(),
                            index_url: url.to_string(),
                            trusted: v.get("trusted").and_then(|b| b.as_bool()).unwrap_or(false),
                        });
                    }
                }
            }
        }
        Ok(Self { path, sources })
    }

    pub fn add_source(&mut self, name: &str, index_url: &str) -> Result<ThirdPartySource, String> {
        let clean_name = name.trim();
        let clean_url = index_url.trim();
        if clean_name.is_empty() {
            return Err("source name cannot be empty".to_string());
        }
        if !clean_url.starts_with("https://") {
            return Err("third-party community index MUST use https:// (fail-closed)".to_string());
        }
        let src = ThirdPartySource {
            name: clean_name.to_string(),
            index_url: clean_url.to_string(),
            trusted: false, // Third-party sources start untrusted until explicitly pinned
        };
        self.sources.retain(|s| s.name != src.name);
        self.sources.push(src.clone());
        self.flush()?;
        Ok(src)
    }

    pub fn list(&self) -> &[ThirdPartySource] {
        &self.sources
    }

    fn flush(&self) -> Result<(), String> {
        let mut buf = String::new();
        for s in &self.sources {
            let mut m = BTreeMap::new();
            m.insert("name".to_string(), JsonValue::String(s.name.clone()));
            m.insert(
                "index_url".to_string(),
                JsonValue::String(s.index_url.clone()),
            );
            m.insert("trusted".to_string(), JsonValue::Bool(s.trusted));
            buf.push_str(&JsonValue::Object(m).to_compact_string());
            buf.push('\n');
        }
        atomic_write(&self.path, buf.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_120_plugins_and_installs_with_sha256_pin() {
        assert_eq!(catalog_count(), 120);
        assert!(!search_community("playwright").is_empty());
        assert!(!search_community("security").is_empty());

        let dir = std::env::temp_dir().join("hostagent_comm_test");
        let _ = fs::remove_dir_all(&dir);
        let mut cat = PluginCatalog::load(dir.clone()).unwrap();
        let installed = install_from_community(&mut cat, "playwright-chromium").unwrap();
        assert_eq!(installed.id, "playwright-chromium");
        assert_eq!(cat.verify_all().unwrap(), 1);

        let mut sources = CommunitySourceRegistry::open(&dir).unwrap();
        assert!(sources.add_source("insecure", "http://evil.local/index.json").is_err());
        sources
            .add_source("host-community", "https://github.com/xvibaan/host-plugins")
            .unwrap();
        assert_eq!(sources.list().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
