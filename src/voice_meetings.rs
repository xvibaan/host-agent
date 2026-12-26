//! Realtime Voice Calls (Twilio / Talk Mode / Voice Wake) & Live Meeting Bridges
//! (Google Meet, Zoom, FaceTime, MS Teams Meetings, Slack Huddles, Discord Voice).
//!
//! Pure `std` Rust: builds TwiML XML, Twilio REST outbound call plans, realtime Talk session
//! descriptors, and meeting join/transcript hooks without external SDKs.

use crate::json::JsonValue;
use crate::security::redact_secrets;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceWakeConfig {
    pub wake_word: String,
    pub sensitivity_pct: u8,
    pub stt_backend: String,
    pub tts_backend: String,
}

impl Default for VoiceWakeConfig {
    fn default() -> Self {
        Self {
            wake_word: "hey host".to_string(),
            sensitivity_pct: 75,
            stt_backend: "whisper.cpp".to_string(),
            tts_backend: "piper".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TalkModeSession {
    pub session_id: String,
    pub realtime_ws_url: String,
    pub sample_rate_hz: u32,
    pub barge_in_enabled: bool,
    pub active: bool,
}

impl TalkModeSession {
    pub fn new(session_id: &str, realtime_ws_url: &str) -> Result<Self, String> {
        if !realtime_ws_url.starts_with("wss://") && !realtime_ws_url.starts_with("ws://127.0.0.1") {
            return Err("TalkMode realtime URL must use wss:// or ws://127.0.0.1".to_string());
        }
        Ok(Self {
            session_id: session_id.to_string(),
            realtime_ws_url: realtime_ws_url.to_string(),
            sample_rate_hz: 24000,
            barge_in_enabled: true,
            active: true,
        })
    }
}

/// Generates a Twilio TwiML `<Response>` document to connect an inbound/outbound phone call
/// to HostAgent's realtime voice stream or speech gather loop.
pub fn build_twilio_twiml(greeting: &str, stream_wss_url: Option<&str>) -> String {
    let safe_greeting = xml_escape(&redact_secrets(greeting));
    match stream_wss_url {
        Some(wss) if wss.starts_with("wss://") => format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Response><Say>{}</Say><Connect><Stream url=\"{}\" /></Connect></Response>",
            safe_greeting,
            xml_escape(wss)
        ),
        _ => format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Response><Gather input=\"speech\" action=\"/voice/turn\" method=\"POST\"><Say>{}</Say></Gather></Response>",
            safe_greeting
        ),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundCallPlan {
    pub endpoint_url: String,
    pub form_fields: Vec<(String, String)>,
}

/// Builds a Twilio REST API outbound call plan (offline testable; no raw credentials in logs).
pub fn plan_twilio_outbound_call(
    account_sid: &str,
    from_number: &str,
    to_number: &str,
    twiml_url: &str,
) -> Result<OutboundCallPlan, String> {
    if !account_sid.starts_with("AC") || account_sid.len() < 10 {
        return Err("invalid Twilio Account SID (must start with AC...)".to_string());
    }
    if !twiml_url.starts_with("https://") {
        return Err("Twilio TwiML callback URL must use https://".to_string());
    }
    Ok(OutboundCallPlan {
        endpoint_url: format!(
            "https://api.twilio.com/2010-04-01/Accounts/{}/Calls.json",
            account_sid.trim()
        ),
        form_fields: vec![
            ("From".to_string(), from_number.trim().to_string()),
            ("To".to_string(), to_number.trim().to_string()),
            ("Url".to_string(), twiml_url.trim().to_string()),
        ],
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeetingPlatform {
    GoogleMeet,
    Zoom,
    FaceTime,
    MsTeamsMeeting,
    SlackHuddle,
    DiscordVoice,
}

impl MeetingPlatform {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "google-meet" | "meet" => Ok(MeetingPlatform::GoogleMeet),
            "zoom" => Ok(MeetingPlatform::Zoom),
            "facetime" => Ok(MeetingPlatform::FaceTime),
            "teams-meeting" | "ms-teams-meeting" => Ok(MeetingPlatform::MsTeamsMeeting),
            "slack-huddle" | "huddle" => Ok(MeetingPlatform::SlackHuddle),
            "discord-voice" => Ok(MeetingPlatform::DiscordVoice),
            other => Err(format!("unknown meeting platform '{}'", other)),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            MeetingPlatform::GoogleMeet => "google-meet",
            MeetingPlatform::Zoom => "zoom",
            MeetingPlatform::FaceTime => "facetime",
            MeetingPlatform::MsTeamsMeeting => "ms-teams-meeting",
            MeetingPlatform::SlackHuddle => "slack-huddle",
            MeetingPlatform::DiscordVoice => "discord-voice",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeetingBridgePlan {
    pub platform: MeetingPlatform,
    pub room_url_or_id: String,
    pub record_transcript: bool,
    pub auto_summarize: bool,
    pub descriptor_json: String,
}

pub fn plan_meeting_join(
    platform: MeetingPlatform,
    room_url_or_id: &str,
    record_transcript: bool,
    auto_summarize: bool,
) -> Result<MeetingBridgePlan, String> {
    if room_url_or_id.trim().is_empty() {
        return Err("meeting room URL or ID cannot be empty".to_string());
    }
    let mut map = BTreeMap::new();
    map.insert(
        "platform".to_string(),
        JsonValue::String(platform.as_str().to_string()),
    );
    map.insert(
        "room".to_string(),
        JsonValue::String(room_url_or_id.trim().to_string()),
    );
    map.insert(
        "record_transcript".to_string(),
        JsonValue::Bool(record_transcript),
    );
    map.insert(
        "auto_summarize".to_string(),
        JsonValue::Bool(auto_summarize),
    );
    map.insert(
        "stt_engine".to_string(),
        JsonValue::String("whisper.cpp".to_string()),
    );
    Ok(MeetingBridgePlan {
        platform,
        room_url_or_id: room_url_or_id.trim().to_string(),
        record_transcript,
        auto_summarize,
        descriptor_json: JsonValue::Object(map).to_compact_string(),
    })
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_twiml_outbound_call_talk_session_and_meeting_plans() {
        let twiml = build_twilio_twiml("Namaste from HostAgent", Some("wss://voice.example.com/ws"));
        assert!(twiml.contains("<Stream url=\"wss://voice.example.com/ws\""));

        let call = plan_twilio_outbound_call(
            "AC1234567890abcdef",
            "+15550001111",
            "+919999999999",
            "https://voice.example.com/twiml",
        )
        .unwrap();
        assert!(call.endpoint_url.contains("AC1234567890abcdef/Calls.json"));

        assert!(TalkModeSession::new("s1", "ws://evil.com/stream").is_err());
        let talk = TalkModeSession::new("s1", "wss://voice.example.com/stream").unwrap();
        assert!(talk.barge_in_enabled);

        let meet = plan_meeting_join(
            MeetingPlatform::GoogleMeet,
            "https://meet.google.com/abc-defg-hij",
            true,
            true,
        )
        .unwrap();
        assert!(meet.descriptor_json.contains("\"google-meet\""));
    }
}
