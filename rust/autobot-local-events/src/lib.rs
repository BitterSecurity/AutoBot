use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, io::Read};
#[cfg(unix)]
use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt, os::unix::fs::PermissionsExt};

const SCHEMA_VERSION: i64 = 2;
const MAX_PAGE: usize = 500;
const MAX_EVENT_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub enum StoreError {
    Sqlite(rusqlite::Error),
    Json(serde_json::Error),
    Io(std::io::Error),
    Invalid(String),
    UnsupportedSchema(i64),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(error) => write!(f, "local event database: {error}"),
            Self::Json(error) => write!(f, "stored event JSON: {error}"),
            Self::Io(error) => write!(f, "local event file: {error}"),
            Self::Invalid(message) => write!(f, "invalid event query: {message}"),
            Self::UnsupportedSchema(version) => {
                write!(f, "unsupported local event schema version {version}")
            }
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngestResult {
    pub accepted: usize,
    pub rejected: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EventPage {
    pub events: Vec<Value>,
    pub next_cursor: Option<i64>,
    pub has_more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchField {
    Source,
    RequestId,
    TraceId,
}

impl SearchField {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "source" => Some(Self::Source),
            "request_id" => Some(Self::RequestId),
            "trace_id" => Some(Self::TraceId),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::RequestId => "request_id",
            Self::TraceId => "trace_id",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceInfo {
    pub source: String,
    pub signal_type: Option<String>,
    pub events_retained: i64,
    pub latest_seq: i64,
    pub last_received_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreMetrics {
    pub events_total: i64,
    pub latest_seq: i64,
    pub oldest_seq: i64,
    pub events_ingested_total: i64,
    pub events_evicted_total: i64,
    pub rejected_total: i64,
    pub per_source: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreStatus {
    pub events_total: i64,
    pub latest_seq: i64,
    pub oldest_seq: i64,
    pub rejected_total: i64,
}

struct IndexFields {
    event_id: String,
    event_type: String,
    signal_type: Option<String>,
    source: String,
    observed_ms: i64,
    request_id: Option<String>,
    trace_id: Option<String>,
    span_id: Option<String>,
    actor_user: Option<String>,
    src_ip: Option<String>,
    dst_ip: Option<String>,
    device_host: Option<String>,
}

fn required_text(event: &Value, field: &str) -> Option<String> {
    let value = event.get(field)?.as_str()?;
    (!value.trim().is_empty() && value.len() <= 256).then(|| value.to_owned())
}

#[cfg(unix)]
fn prepare_private_file(path: &Path) -> Result<(), StoreError> {
    let parent = path
        .parent()
        .ok_or_else(|| StoreError::Invalid("database path has no parent".into()))?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.permissions().mode() & 0o077 != 0
    {
        return Err(StoreError::Invalid(
            "database parent must be a private directory".into(),
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err(StoreError::Invalid(
                    "database path must be a regular file".into(),
                ));
            }
            if metadata.permissions().mode() & 0o077 != 0 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
        }
        Err(error) => return Err(StoreError::Io(error)),
    }
    Ok(())
}

fn optional_text(event: &Value, field: &str) -> Option<String> {
    event.get(field)?.as_str().map(str::to_owned)
}

fn index_fields(event: &Value) -> Option<IndexFields> {
    let event_id = required_text(event, "event_id")?;
    let event_type = required_text(event, "event_type")?;
    let source = required_text(event, "source")?;
    let observed = event.get("observed_at")?.as_str()?;
    let observed_ms = DateTime::parse_from_rfc3339(observed)
        .ok()?
        .timestamp_millis();
    Some(IndexFields {
        event_id,
        event_type,
        signal_type: optional_text(event, "signal_type"),
        source,
        observed_ms,
        request_id: optional_text(event, "request_id"),
        trace_id: optional_text(event, "trace_id"),
        span_id: optional_text(event, "span_id"),
        actor_user: optional_text(event, "actor_user"),
        src_ip: optional_text(event, "src_ip"),
        dst_ip: optional_text(event, "dst_ip"),
        device_host: optional_text(event, "device_host"),
    })
}

fn checked_limit(limit: usize) -> Result<i64, StoreError> {
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(StoreError::Invalid(format!(
            "limit must be between 1 and {MAX_PAGE}"
        )));
    }
    Ok((limit + 1) as i64)
}

fn decode_page(rows: Vec<(i64, String)>, limit: usize) -> Result<EventPage, StoreError> {
    let has_more = rows.len() > limit;
    let mut events = Vec::with_capacity(rows.len().min(limit));
    let mut next_cursor = None;
    for (seq, body) in rows.into_iter().take(limit) {
        let mut event: Value = serde_json::from_str(&body)?;
        let object = event
            .as_object_mut()
            .ok_or_else(|| StoreError::Invalid("stored event is not an object".into()))?;
        object.insert("seq".into(), Value::from(seq));
        next_cursor = Some(seq);
        events.push(event);
    }
    Ok(EventPage {
        events,
        next_cursor,
        has_more,
    })
}

pub struct LocalEventStore {
    connection: Connection,
}

/// An existing local event database opened without writer or migration methods.
pub struct LocalEventReader {
    store: LocalEventStore,
}

impl LocalEventReader {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(StoreError::Invalid(
                "database path must be a regular file".into(),
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                return Err(StoreError::Invalid(
                    "database path must not be a reparse point".into(),
                ));
            }
        }
        #[cfg(unix)]
        {
            let parent = path
                .parent()
                .ok_or_else(|| StoreError::Invalid("database path has no parent".into()))?;
            let parent_metadata = fs::symlink_metadata(parent)?;
            if !parent_metadata.is_dir()
                || parent_metadata.file_type().is_symlink()
                || parent_metadata.permissions().mode() & 0o077 != 0
            {
                return Err(StoreError::Invalid(
                    "database parent must be a private directory".into(),
                ));
            }
        }
        let mut header = [0; 16];
        fs::File::open(path)?.read_exact(&mut header)?;
        if &header != b"SQLite format 3\0" {
            return Err(StoreError::Invalid("database is not a SQLite file".into()));
        }
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchema(version));
        }
        // A user_version value alone does not prove that this is our store.
        connection.prepare("SELECT seq, event_id, event_type, signal_type, source, observed_ms, received_ms, request_id, trace_id, span_id, actor_user, src_ip, dst_ip, device_host, body FROM events LIMIT 0")?;
        connection.prepare("SELECT rejected_total FROM counters WHERE id = 1 LIMIT 0")?;
        Ok(Self {
            store: LocalEventStore { connection },
        })
    }

    pub fn latest_seq(&self) -> Result<i64, StoreError> {
        self.store.latest_seq()
    }

    pub fn page(&self, after: i64, limit: usize) -> Result<EventPage, StoreError> {
        self.store.page(after, limit)
    }

    pub fn search(
        &self,
        field: SearchField,
        value: &str,
        limit: usize,
        before: Option<i64>,
    ) -> Result<EventPage, StoreError> {
        if value.is_empty() || value.len() > 256 {
            return Err(StoreError::Invalid(
                "search value must be 1 to 256 bytes".into(),
            ));
        }
        if !(1..=50).contains(&limit) {
            return Err(StoreError::Invalid(
                "search limit must be between 1 and 50".into(),
            ));
        }
        self.store.search(field.as_str(), value, limit, before)
    }

    pub fn metrics(&self) -> Result<StoreMetrics, StoreError> {
        self.store.metrics()
    }

    pub fn status(&self) -> Result<StoreStatus, StoreError> {
        let (events_total, oldest_seq, latest_seq) = self.store.connection.query_row(
            "SELECT COUNT(*), COALESCE(MIN(seq), 0), COALESCE(MAX(seq), 0) FROM events",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let rejected_total = self.store.connection.query_row(
            "SELECT rejected_total FROM counters WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        Ok(StoreStatus {
            events_total,
            oldest_seq,
            latest_seq,
            rejected_total,
        })
    }
}

impl LocalEventStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        #[cfg(unix)]
        prepare_private_file(path)?;
        let connection = Connection::open(path)?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 => connection.execute_batch(
                "BEGIN;
                 CREATE TABLE events (
                   seq INTEGER PRIMARY KEY AUTOINCREMENT,
                   event_id TEXT NOT NULL UNIQUE,
                   event_type TEXT NOT NULL,
                   signal_type TEXT,
                   source TEXT NOT NULL,
                   observed_ms INTEGER NOT NULL,
                   received_ms INTEGER,
                   request_id TEXT, trace_id TEXT, span_id TEXT,
                   actor_user TEXT, src_ip TEXT, dst_ip TEXT, device_host TEXT,
                   body TEXT NOT NULL
                 );
                 CREATE INDEX events_source_seq ON events(source, seq);
                 CREATE INDEX events_observed_seq ON events(observed_ms, seq);
                 CREATE INDEX events_request_id ON events(request_id, seq);
                 CREATE INDEX events_trace_id ON events(trace_id, seq);
                 CREATE INDEX events_span_id ON events(span_id, seq);
                 CREATE INDEX events_actor_user ON events(actor_user, seq);
                 CREATE INDEX events_src_ip ON events(src_ip, seq);
                 CREATE INDEX events_dst_ip ON events(dst_ip, seq);
                 CREATE INDEX events_device_host ON events(device_host, seq);
                 CREATE TABLE counters (id INTEGER PRIMARY KEY CHECK (id = 1), rejected_total INTEGER NOT NULL);
                 INSERT INTO counters (id, rejected_total) VALUES (1, 0);
                 PRAGMA user_version = 2;
                 COMMIT;",
            )?,
            1 => connection.execute_batch(
                "BEGIN;
                 ALTER TABLE events ADD COLUMN received_ms INTEGER;
                 PRAGMA user_version = 2;
                 COMMIT;",
            )?,
            SCHEMA_VERSION => {}
            other => return Err(StoreError::UnsupportedSchema(other)),
        }
        Ok(Self { connection })
    }

    pub fn append(&mut self, events: &[Value]) -> Result<IngestResult, StoreError> {
        let transaction = self.connection.transaction()?;
        let received_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StoreError::Invalid("system clock precedes Unix epoch".into()))?
            .as_millis();
        let received_ms = i64::try_from(received_ms)
            .map_err(|_| StoreError::Invalid("system clock is out of range".into()))?;
        let mut result = IngestResult {
            accepted: 0,
            rejected: 0,
        };
        {
            let mut insert = transaction.prepare_cached(
                "INSERT OR IGNORE INTO events (
                    event_id, event_type, signal_type, source, observed_ms, received_ms,
                    request_id, trace_id, span_id, actor_user, src_ip, dst_ip, device_host, body
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for event in events {
                let Some(fields) = index_fields(event) else {
                    result.rejected += 1;
                    continue;
                };
                let body = serde_json::to_string(event)?;
                if body.len() > MAX_EVENT_BYTES {
                    result.rejected += 1;
                    continue;
                }
                let inserted = insert.execute(params![
                    fields.event_id,
                    fields.event_type,
                    fields.signal_type,
                    fields.source,
                    fields.observed_ms,
                    received_ms,
                    fields.request_id,
                    fields.trace_id,
                    fields.span_id,
                    fields.actor_user,
                    fields.src_ip,
                    fields.dst_ip,
                    fields.device_host,
                    body,
                ])?;
                result.accepted += inserted;
                result.rejected += 1 - inserted;
            }
        }
        transaction.execute(
            "UPDATE counters SET rejected_total = rejected_total + ?1 WHERE id = 1",
            params![result.rejected as i64],
        )?;
        transaction.commit()?;
        Ok(result)
    }

    pub fn latest_seq(&self) -> Result<i64, StoreError> {
        Ok(self
            .connection
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM events", [], |row| {
                row.get(0)
            })?)
    }

    pub fn page(&self, after: i64, limit: usize) -> Result<EventPage, StoreError> {
        if after < 0 {
            return Err(StoreError::Invalid("after must be nonnegative".into()));
        }
        let fetch = checked_limit(limit)?;
        let mut statement = self
            .connection
            .prepare("SELECT seq, body FROM events WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2")?;
        let rows = statement
            .query_map(params![after, fetch], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        decode_page(rows, limit)
    }

    pub fn search(
        &self,
        field: &str,
        value: &str,
        limit: usize,
        before: Option<i64>,
    ) -> Result<EventPage, StoreError> {
        let column = match field {
            "source" => "source",
            "request_id" => "request_id",
            "trace_id" => "trace_id",
            "span_id" => "span_id",
            "actor_user" => "actor_user",
            "src_ip" => "src_ip",
            "dst_ip" => "dst_ip",
            "device_host" => "device_host",
            _ => {
                return Err(StoreError::Invalid(format!(
                    "field {field:?} is not indexed"
                )));
            }
        };
        let before = before.unwrap_or(i64::MAX);
        if before <= 0 {
            return Err(StoreError::Invalid("before must be positive".into()));
        }
        let fetch = checked_limit(limit)?;
        let sql = format!(
            "SELECT seq, body FROM events WHERE {column} = ?1 AND seq < ?2 ORDER BY seq DESC LIMIT ?3"
        );
        let mut statement = self.connection.prepare(&sql)?;
        let rows = statement
            .query_map(params![value, before, fetch], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        decode_page(rows, limit)
    }

    pub fn timeline(
        &self,
        start_at: &str,
        end_at: &str,
        source: Option<&str>,
        limit: usize,
        before: Option<i64>,
    ) -> Result<EventPage, StoreError> {
        let parse = |value: &str| {
            DateTime::parse_from_rfc3339(value)
                .map(|time| time.timestamp_millis())
                .map_err(|_| StoreError::Invalid("timeline expects RFC 3339 times".into()))
        };
        let start = parse(start_at)?;
        let end = parse(end_at)?;
        if start > end {
            return Err(StoreError::Invalid("timeline start exceeds end".into()));
        }
        let before = before.unwrap_or(i64::MAX);
        if before <= 0 {
            return Err(StoreError::Invalid("before must be positive".into()));
        }
        let fetch = checked_limit(limit)?;
        let mut statement = self.connection.prepare(
            "SELECT seq, body FROM events
             WHERE observed_ms >= ?1 AND observed_ms <= ?2
               AND (?3 IS NULL OR source = ?3) AND seq < ?4
             ORDER BY seq DESC LIMIT ?5",
        )?;
        let rows = statement
            .query_map(params![start, end, source, before, fetch], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        decode_page(rows, limit)
    }

    pub fn sources(&self, limit: usize) -> Result<Vec<SourceInfo>, StoreError> {
        let fetch = checked_limit(limit)? - 1;
        let mut statement = self.connection.prepare(
            "SELECT source, COUNT(*), MAX(seq)
             FROM events GROUP BY source ORDER BY COUNT(*) DESC, source ASC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![fetch], |row| {
            let source: String = row.get(0)?;
            let count: i64 = row.get(1)?;
            let seq: i64 = row.get(2)?;
            Ok((source, count, seq))
        })?;
        let mut sources = Vec::new();
        for row in rows {
            let (source, count, seq) = row?;
            let (signal_type, received_ms): (Option<String>, Option<i64>) =
                self.connection.query_row(
                    "SELECT signal_type, received_ms FROM events WHERE seq = ?1",
                    params![seq],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
            sources.push(SourceInfo {
                source,
                signal_type,
                events_retained: count,
                latest_seq: seq,
                last_received_at: received_ms
                    .and_then(DateTime::<Utc>::from_timestamp_millis)
                    .map(|time| time.to_rfc3339_opts(SecondsFormat::Millis, true)),
            });
        }
        Ok(sources)
    }

    pub fn metrics(&self) -> Result<StoreMetrics, StoreError> {
        let (total, oldest, latest): (i64, i64, i64) = self.connection.query_row(
            "SELECT COUNT(*), COALESCE(MIN(seq), 0), COALESCE(MAX(seq), 0) FROM events",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let rejected_total: i64 = self.connection.query_row(
            "SELECT rejected_total FROM counters WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        let mut statement = self
            .connection
            .prepare("SELECT source, COUNT(*) FROM events GROUP BY source ORDER BY source")?;
        let per_source = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        Ok(StoreMetrics {
            events_total: total,
            latest_seq: latest,
            oldest_seq: oldest,
            events_ingested_total: total,
            events_evicted_total: 0,
            rejected_total,
            per_source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{IngestResult, LocalEventStore, StoreError};
    use chrono::DateTime;
    use serde_json::{Value, json};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn private_tempdir() -> tempfile::TempDir {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut builder = tempfile::Builder::new();
            builder.permissions(std::fs::Permissions::from_mode(0o700));
            builder.tempdir().unwrap()
        }
        #[cfg(not(unix))]
        {
            tempfile::tempdir().unwrap()
        }
    }

    fn event(id: &str, source: &str, observed_at: &str) -> Value {
        json!({
            "event_id": id,
            "event_type": "local_log",
            "signal_type": "log",
            "source": source,
            "observed_at": observed_at,
            "trace_id": "trace-a",
            "raw_data": "verbatim local log line",
            "unmapped": {"vendor_field": "kept"},
            "metadata": {"source_id": "local-sensor", "sensor_offset": 12}
        })
    }

    #[test]
    fn persists_deduplicated_events_and_stable_cursor_across_reopen() {
        let directory = private_tempdir();
        let path = directory.path().join("events.sqlite3");
        let first = event("one", "sensor-a", "2026-12-12T04:00:00Z");
        let second = event("two", "sensor-b", "2026-12-12T04:01:00Z");
        let mut store = LocalEventStore::open(&path).unwrap();
        assert_eq!(
            store
                .append(&[first.clone(), second.clone(), first.clone()])
                .unwrap(),
            IngestResult {
                accepted: 2,
                rejected: 1
            }
        );
        let first_page = store.page(0, 1).unwrap();
        assert_eq!(first_page.events[0]["event_id"], "one");
        assert_eq!(first_page.events[0]["raw_data"], first["raw_data"]);
        assert_eq!(first_page.events[0]["unmapped"], first["unmapped"]);
        assert!(first_page.has_more);
        let cursor = first_page.next_cursor.unwrap();
        drop(store);

        let mut store = LocalEventStore::open(&path).unwrap();
        assert_eq!(store.latest_seq().unwrap(), 2);
        let third = event("three", "sensor-a", "2026-12-12T04:02:00Z");
        assert_eq!(store.append(&[third]).unwrap().accepted, 1);
        let next = store.page(cursor, 1).unwrap();
        assert_eq!(next.events[0]["event_id"], "two");
        assert!(next.has_more);
        assert_eq!(
            store.page(next.next_cursor.unwrap(), 1).unwrap().events[0]["event_id"],
            "three"
        );
        assert_eq!(store.metrics().unwrap().rejected_total, 1);
    }

    #[test]
    fn rejects_invalid_entries_without_losing_valid_batch_members() {
        let directory = private_tempdir();
        let mut store = LocalEventStore::open(directory.path().join("events.sqlite3")).unwrap();
        let invalid = json!({"event_id": "bad", "event_type": "log", "source": "sensor-a"});
        let valid = event("good", "sensor-a", "2026-12-12T04:00:00Z");
        assert_eq!(
            store.append(&[invalid, valid.clone()]).unwrap(),
            IngestResult {
                accepted: 1,
                rejected: 1
            }
        );
        assert_eq!(store.page(0, 10).unwrap().events[0]["event_id"], "good");
        assert_eq!(store.metrics().unwrap().events_total, 1);
    }

    #[test]
    fn searches_exact_fields_and_normalizes_timeline_offsets() {
        let directory = private_tempdir();
        let mut store = LocalEventStore::open(directory.path().join("events.sqlite3")).unwrap();
        let east = event("east", "sensor-a", "2026-12-12T13:00:00+09:00");
        let next = event("next", "sensor-b", "2026-12-12T04:01:00Z");
        store.append(&[east, next]).unwrap();
        let search = store.search("trace_id", "trace-a", 1, None).unwrap();
        assert_eq!(search.events[0]["event_id"], "next");
        assert!(search.has_more);
        assert_eq!(
            store
                .search("trace_id", "trace-a", 1, search.next_cursor)
                .unwrap()
                .events[0]["event_id"],
            "east"
        );
        let timeline = store
            .timeline(
                "2026-12-12T04:00:00Z",
                "2026-12-12T04:00:00Z",
                Some("sensor-a"),
                10,
                None,
            )
            .unwrap();
        assert_eq!(timeline.events[0]["event_id"], "east");
        assert_eq!(store.sources(10).unwrap().len(), 2);
        assert_eq!(store.metrics().unwrap().per_source["sensor-a"], 1);
        assert!(matches!(
            store.search("trace_id OR 1=1", "trace-a", 10, None),
            Err(StoreError::Invalid(_))
        ));
    }

    #[test]
    fn refuses_an_unknown_schema_without_writing_to_it() {
        let directory = private_tempdir();
        let path = directory.path().join("events.sqlite3");
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection.pragma_update(None, "user_version", 3).unwrap();
        drop(connection);
        assert!(matches!(
            LocalEventStore::open(&path),
            Err(StoreError::UnsupportedSchema(3))
        ));
    }

    #[test]
    fn migrates_version_one_without_inventing_old_receipt_times() {
        let directory = private_tempdir();
        let path = directory.path().join("events.sqlite3");
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE events (
                   seq INTEGER PRIMARY KEY AUTOINCREMENT,
                   event_id TEXT NOT NULL UNIQUE, event_type TEXT NOT NULL,
                   signal_type TEXT, source TEXT NOT NULL, observed_ms INTEGER NOT NULL,
                   request_id TEXT, trace_id TEXT, span_id TEXT, actor_user TEXT,
                   src_ip TEXT, dst_ip TEXT, device_host TEXT, body TEXT NOT NULL
                 );
                 CREATE TABLE counters (id INTEGER PRIMARY KEY, rejected_total INTEGER NOT NULL);
                 INSERT INTO counters VALUES (1, 0);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        let old = event("old", "sensor-a", "2020-01-01T00:00:00Z");
        connection
            .execute(
                "INSERT INTO events (event_id, event_type, signal_type, source, observed_ms, body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    "old",
                    "local_log",
                    "log",
                    "sensor-a",
                    1_577_836_800_000_i64,
                    old.to_string()
                ],
            )
            .unwrap();
        drop(connection);

        let mut store = LocalEventStore::open(&path).unwrap();
        assert_eq!(store.page(0, 10).unwrap().events[0]["event_id"], "old");
        assert_eq!(store.sources(10).unwrap()[0].last_received_at, None);
        store
            .append(&[event("new", "sensor-a", "2020-01-01T00:00:01Z")])
            .unwrap();
        assert!(store.sources(10).unwrap()[0].last_received_at.is_some());
        drop(store);

        let store = LocalEventStore::open(&path).unwrap();
        assert_eq!(store.latest_seq().unwrap(), 2);
        assert!(store.sources(10).unwrap()[0].last_received_at.is_some());
    }

    #[test]
    fn preserves_exact_event_ids_for_deduplication() {
        let directory = private_tempdir();
        let mut store = LocalEventStore::open(directory.path().join("events.sqlite3")).unwrap();
        let plain = event("id", "sensor-a", "2026-12-12T04:00:00Z");
        let spaced = event(" id ", "sensor-a", "2026-12-12T04:00:00Z");
        assert_eq!(store.append(&[plain, spaced]).unwrap().accepted, 2);
        assert_eq!(store.page(0, 10).unwrap().events.len(), 2);
    }

    #[test]
    fn source_receipt_time_is_independent_of_observation_time() {
        let directory = private_tempdir();
        let mut store = LocalEventStore::open(directory.path().join("events.sqlite3")).unwrap();
        let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        store
            .append(&[event("old", "sensor-a", "2020-01-01T00:00:00Z")])
            .unwrap();
        let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let source = store.sources(10).unwrap().remove(0);
        let received = DateTime::parse_from_rfc3339(source.last_received_at.as_ref().unwrap())
            .unwrap()
            .timestamp_millis();
        assert!(received as u128 >= before.as_millis());
        assert!(received as u128 <= after.as_millis());
    }

    #[cfg(unix)]
    #[test]
    fn creates_a_private_database_and_rejects_a_shared_parent() {
        use std::os::unix::fs::PermissionsExt;

        let directory = private_tempdir();
        let path = directory.path().join("events.sqlite3");
        let store = LocalEventStore::open(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(store);
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            LocalEventStore::open(&path),
            Err(StoreError::Invalid(_))
        ));
    }
}
