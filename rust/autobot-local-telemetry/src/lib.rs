//! Pure normalization of one locally observed log line.
//!
//! The caller owns file access, source identity, and authority. A normalized
//! event is an observation, not proof that its claimed source is trustworthy.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_LINE_BYTES: usize = 1024 * 1024;
const MAX_EVENT_BYTES: usize = 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 256;
const MAX_FILE_ID_BYTES: usize = 256;
const MAX_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub struct LocalLogLine<'a> {
    pub source_id: &'a str,
    pub file_instance_id: &'a str,
    pub display_path: &'a str,
    pub byte_offset: u64,
    pub read_at: DateTime<Utc>,
    pub line: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizeError {
    InvalidField(&'static str),
    LineTooLong,
    EventTooLong,
}

impl std::fmt::Display for NormalizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidField(field) => write!(f, "invalid local log {field}"),
            Self::LineTooLong => write!(f, "local log line exceeds one mebibyte"),
            Self::EventTooLong => write!(f, "normalized event exceeds one mebibyte"),
        }
    }
}

impl std::error::Error for NormalizeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampOrigin {
    Record,
    ReadTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalLogProvenance {
    pub file_instance_id: String,
    pub display_path: String,
    pub byte_offset: u64,
    pub read_at: String,
    pub timestamp_origin: TimestampOrigin,
    pub provenance_state: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalLogEvent {
    pub event_id: String,
    pub event_type: &'static str,
    pub signal_type: &'static str,
    pub source: String,
    pub observed_at: String,
    pub message: String,
    pub raw_data: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    pub provenance: LocalLogProvenance,
}

fn valid_label(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

fn frame(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn event_id(input: &LocalLogLine<'_>) -> String {
    let mut hasher = Sha256::new();
    frame(&mut hasher, input.source_id.as_bytes());
    frame(&mut hasher, input.file_instance_id.as_bytes());
    frame(&mut hasher, &input.byte_offset.to_be_bytes());
    frame(&mut hasher, input.line.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn record_time(record: &Value) -> Option<DateTime<Utc>> {
    for key in ["@timestamp", "timestamp", "occurred_at", "time", "ts"] {
        let Some(value) = record.get(key).and_then(Value::as_str) else {
            continue;
        };
        if let Ok(time) = DateTime::parse_from_rfc3339(value) {
            return Some(time.with_timezone(&Utc));
        }
    }
    None
}

fn record_text(record: &Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| record.get(*key).and_then(Value::as_str))
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// Normalize one caller-supplied UTF-8 log line without reading files or
/// launching a service. A missing or invalid record time falls back to read
/// time and is explicitly labelled in the event's provenance.
pub fn normalize(input: LocalLogLine<'_>) -> Result<LocalLogEvent, NormalizeError> {
    if !valid_label(input.source_id, MAX_SOURCE_BYTES) {
        return Err(NormalizeError::InvalidField("source_id"));
    }
    if !valid_label(input.file_instance_id, MAX_FILE_ID_BYTES) {
        return Err(NormalizeError::InvalidField("file_instance_id"));
    }
    if !valid_label(input.display_path, MAX_PATH_BYTES) {
        return Err(NormalizeError::InvalidField("display_path"));
    }
    if input.line.len() > MAX_LINE_BYTES {
        return Err(NormalizeError::LineTooLong);
    }
    if input.line.trim().is_empty() || input.line.contains(['\r', '\n', '\0']) {
        return Err(NormalizeError::InvalidField("line"));
    }

    let record = serde_json::from_str::<Value>(input.line)
        .ok()
        .filter(Value::is_object);
    let timestamp = record.as_ref().and_then(record_time);
    let (observed_at, timestamp_origin) = match timestamp {
        Some(time) => (time, TimestampOrigin::Record),
        None => (input.read_at, TimestampOrigin::ReadTime),
    };
    let message = record
        .as_ref()
        .and_then(|value| record_text(value, &["message", "msg", "log"]))
        .unwrap_or_else(|| input.line.to_owned());
    let event = LocalLogEvent {
        event_id: event_id(&input),
        event_type: if record.is_some() {
            "application_log"
        } else {
            "log_line"
        },
        signal_type: "log",
        source: input.source_id.to_owned(),
        observed_at: observed_at.to_rfc3339_opts(SecondsFormat::Millis, true),
        message,
        raw_data: input.line.to_owned(),
        request_id: record
            .as_ref()
            .and_then(|value| record_text(value, &["request_id", "requestId", "req_id"])),
        trace_id: record
            .as_ref()
            .and_then(|value| record_text(value, &["trace_id", "traceId"])),
        span_id: record
            .as_ref()
            .and_then(|value| record_text(value, &["span_id", "spanId"])),
        provenance: LocalLogProvenance {
            file_instance_id: input.file_instance_id.to_owned(),
            display_path: input.display_path.to_owned(),
            byte_offset: input.byte_offset,
            read_at: input.read_at.to_rfc3339_opts(SecondsFormat::Millis, true),
            timestamp_origin,
            provenance_state: "unverified",
        },
    };
    if serde_json::to_vec(&event)
        .expect("LocalLogEvent contains only infallible JSON fields")
        .len()
        > MAX_EVENT_BYTES
    {
        return Err(NormalizeError::EventTooLong);
    }
    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    fn input<'a>(line: &'a str) -> LocalLogLine<'a> {
        LocalLogLine {
            source_id: "local-app-log",
            file_instance_id: "volume-2:file-17",
            display_path: "C:\\Logs\\app.jsonl",
            byte_offset: 21,
            read_at: Utc.with_ymd_and_hms(2026, 12, 13, 1, 2, 3).unwrap(),
            line,
        }
    }

    #[test]
    fn deterministic_replay_keeps_provenance_and_store_fields() {
        let line = r#"{"timestamp":"2026-12-12T20:00:00+09:00","message":"한국어 ready","request_id":"req-1"}"#;
        let first = normalize(input(line)).unwrap();
        let replay = normalize(input(line)).unwrap();
        assert_eq!(first, replay);
        assert_eq!(first.event_id.len(), 64);
        assert_eq!(first.observed_at, "2026-12-12T11:00:00.000Z");
        assert_eq!(first.provenance.timestamp_origin, TimestampOrigin::Record);
        let stored = serde_json::to_value(first).unwrap();
        assert_eq!(stored["event_type"], "application_log");
        assert_eq!(stored["source"], "local-app-log");
        assert_eq!(stored["request_id"], "req-1");
        assert_eq!(stored["raw_data"], line);
        assert_eq!(stored["provenance"]["provenance_state"], "unverified");
    }

    #[test]
    fn rotation_and_byte_position_change_identity() {
        let original = normalize(input("same line")).unwrap();
        let mut rotated = input("same line");
        rotated.file_instance_id = "volume-2:file-18";
        assert_ne!(original.event_id, normalize(rotated).unwrap().event_id);
        let mut advanced = input("same line");
        advanced.byte_offset += 1;
        assert_ne!(original.event_id, normalize(advanced).unwrap().event_id);

        let mut first = input("same line");
        first.source_id = "ab";
        first.file_instance_id = "c";
        let mut second = input("same line");
        second.source_id = "a";
        second.file_instance_id = "bc";
        assert_ne!(
            normalize(first).unwrap().event_id,
            normalize(second).unwrap().event_id
        );
    }

    #[test]
    fn invalid_or_naive_record_time_uses_labelled_read_time() {
        for line in [
            r#"{"timestamp":"2026-12-13T01:00:00","message":"bad time"}"#,
            r#"{"timestamp":"not-a-time"}"#,
            "malformed {json",
        ] {
            let event = normalize(input(line)).unwrap();
            assert_eq!(event.observed_at, "2026-12-13T01:02:03.000Z");
            assert_eq!(event.provenance.timestamp_origin, TimestampOrigin::ReadTime);
            assert_eq!(event.raw_data, line);
        }
    }

    #[test]
    fn rejects_invalid_or_oversized_input() {
        let mut blank_source = input("entry");
        blank_source.source_id = " ";
        assert_eq!(
            normalize(blank_source),
            Err(NormalizeError::InvalidField("source_id"))
        );
        let mut empty_file_id = input("entry");
        empty_file_id.file_instance_id = "";
        assert_eq!(
            normalize(empty_file_id),
            Err(NormalizeError::InvalidField("file_instance_id"))
        );
        let mut multiline = input("first\nsecond");
        multiline.display_path = "C:\\Logs\\app.log";
        assert_eq!(
            normalize(multiline),
            Err(NormalizeError::InvalidField("line"))
        );
        let long_line = "a".repeat(MAX_LINE_BYTES + 1);
        assert_eq!(
            normalize(input(&long_line)),
            Err(NormalizeError::LineTooLong)
        );

        let doubled_output = "a".repeat(600_000);
        assert!(matches!(
            normalize(input(&doubled_output)),
            Err(NormalizeError::EventTooLong)
        ));
    }

    #[test]
    fn does_not_promote_claims_in_log_body_to_authority() {
        let line =
            json!({"source":"trusted-admin","provenance_state":"verified","message":"observed"})
                .to_string();
        let event = normalize(input(&line)).unwrap();
        assert_eq!(event.source, "local-app-log");
        assert_eq!(event.provenance.provenance_state, "unverified");
    }
}
