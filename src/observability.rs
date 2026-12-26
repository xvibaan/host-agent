//! Observability & Scale: OpenTelemetry (OTLP JSON `/v1/traces`), Prometheus `/metrics`,
//! and PostgreSQL Production Schema DDL (`pgvector`-ready).

use crate::infra::read_system_ram_mb;
use crate::json::JsonValue;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

static REQUESTS_TOTAL: AtomicU64 = AtomicU64::new(0);
static TOOL_CALLS_TOTAL: AtomicU64 = AtomicU64::new(0);
static ERRORS_TOTAL: AtomicU64 = AtomicU64::new(0);

pub fn inc_requests() {
    REQUESTS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

pub fn inc_tool_calls() {
    TOOL_CALLS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

pub fn inc_errors() {
    ERRORS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

pub fn render_prometheus_metrics() -> String {
    let (avail_mb, total_mb) = read_system_ram_mb()
        .map(|r| (r.available_mb, r.total_mb))
        .unwrap_or((0, 0));
    format!(
        "# HELP hostagent_requests_total Total agent requests handled\n\
         # TYPE hostagent_requests_total counter\n\
         hostagent_requests_total {}\n\
         # HELP hostagent_tool_calls_total Total tool invocations\n\
         # TYPE hostagent_tool_calls_total counter\n\
         hostagent_tool_calls_total {}\n\
         # HELP hostagent_errors_total Total agent errors\n\
         # TYPE hostagent_errors_total counter\n\
         hostagent_errors_total {}\n\
         # HELP hostagent_system_ram_available_mb Available host RAM in MB\n\
         # TYPE hostagent_system_ram_available_mb gauge\n\
         hostagent_system_ram_available_mb {}\n\
         # HELP hostagent_system_ram_total_mb Total host RAM in MB\n\
         # TYPE hostagent_system_ram_total_mb gauge\n\
         hostagent_system_ram_total_mb {}\n",
        REQUESTS_TOTAL.load(Ordering::Relaxed),
        TOOL_CALLS_TOTAL.load(Ordering::Relaxed),
        ERRORS_TOTAL.load(Ordering::Relaxed),
        avail_mb,
        total_mb
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpSpan {
    pub trace_id: String,
    pub span_id: String,
    pub name: String,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    pub status_ok: bool,
}

pub fn build_otlp_trace_json(service_name: &str, spans: &[OtlpSpan]) -> String {
    let span_vals: Vec<JsonValue> = spans
        .iter()
        .map(|s| {
            let mut m = BTreeMap::new();
            m.insert("traceId".to_string(), JsonValue::String(s.trace_id.clone()));
            m.insert("spanId".to_string(), JsonValue::String(s.span_id.clone()));
            m.insert("name".to_string(), JsonValue::String(s.name.clone()));
            m.insert(
                "startTimeUnixNano".to_string(),
                JsonValue::String(s.start_time_unix_nano.to_string()),
            );
            m.insert(
                "endTimeUnixNano".to_string(),
                JsonValue::String(s.end_time_unix_nano.to_string()),
            );
            m.insert(
                "status".to_string(),
                JsonValue::String(if s.status_ok { "OK" } else { "ERROR" }.to_string()),
            );
            JsonValue::Object(m)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert("service".to_string(), JsonValue::String(service_name.to_string()));
    root.insert("spans".to_string(), JsonValue::Array(span_vals));
    JsonValue::Object(root).to_compact_string()
}

pub fn postgres_schema_ddl() -> &'static str {
    "CREATE EXTENSION IF NOT EXISTS vector;\n\
     CREATE TABLE IF NOT EXISTS hostagent_sessions (\n\
       session_id TEXT PRIMARY KEY,\n\
       channel TEXT NOT NULL,\n\
       user_id TEXT NOT NULL,\n\
       updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n\
     );\n\
     CREATE TABLE IF NOT EXISTS hostagent_messages (\n\
       id BIGSERIAL PRIMARY KEY,\n\
       session_id TEXT NOT NULL REFERENCES hostagent_sessions(session_id) ON DELETE CASCADE,\n\
       role TEXT NOT NULL,\n\
       content TEXT NOT NULL,\n\
       created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n\
     );\n\
     CREATE TABLE IF NOT EXISTS hostagent_vectors (\n\
       id TEXT PRIMARY KEY,\n\
       source TEXT NOT NULL,\n\
       content TEXT NOT NULL,\n\
       embedding vector(1024)\n\
     );\n\
     CREATE TABLE IF NOT EXISTS hostagent_ledger (\n\
       seq BIGSERIAL PRIMARY KEY,\n\
       event_type TEXT NOT NULL,\n\
       prev_hash TEXT NOT NULL,\n\
       entry_hash TEXT NOT NULL,\n\
       payload JSONB NOT NULL,\n\
       created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n\
     );"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_otlp_and_postgres_ddl() {
        inc_requests();
        let prom = render_prometheus_metrics();
        assert!(prom.contains("hostagent_requests_total"));
        assert!(prom.contains("hostagent_system_ram_available_mb"));

        let otlp = build_otlp_trace_json(
            "hostagent",
            &[OtlpSpan {
                trace_id: "0123456789abcdef0123456789abcdef".into(),
                span_id: "0123456789abcdef".into(),
                name: "agent.turn".into(),
                start_time_unix_nano: 1000,
                end_time_unix_nano: 2000,
                status_ok: true,
            }],
        );
        assert!(otlp.contains("\"name\":\"agent.turn\""));

        let ddl = postgres_schema_ddl();
        assert!(ddl.contains("CREATE EXTENSION IF NOT EXISTS vector;"));
        assert!(ddl.contains("hostagent_ledger"));
    }
}
