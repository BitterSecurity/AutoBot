//! Bounded, caller-owned local log observation into SQLite.
//!
//! File access, cursor persistence, source grants and polling belong to the caller.

pub mod checkpoint;
pub mod incident_journal;

use autobot_local_events::{LocalEventStore, StoreError};
use autobot_local_log_reader::{Cursor, ReadError, read_page};
use autobot_local_telemetry::{LocalLogLine, NormalizeError, normalize};
use chrono::{DateTime, Utc};
use std::fs::File;

#[derive(Clone, Copy)]
pub struct Source<'a> {
    pub source_id: &'a str,
    pub display_path: &'a str,
    pub read_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestPage {
    pub next: Cursor,
    pub observed: usize,
    pub accepted: usize,
    pub not_inserted: usize,
    pub incomplete_tail: bool,
    pub has_more: bool,
}

#[derive(Debug)]
pub enum PipelineError {
    Read(ReadError),
    Normalize { offset: u64, error: NormalizeError },
    Encode(serde_json::Error),
    Store(StoreError),
}

impl std::fmt::Display for PipelineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(error) => write!(f, "{error}"),
            Self::Normalize { offset, error } => {
                write!(f, "local log at byte {offset}: {error}")
            }
            Self::Encode(error) => write!(f, "normalized local log JSON: {error}"),
            Self::Store(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for PipelineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read(error) => Some(error),
            Self::Normalize { error, .. } => Some(error),
            Self::Encode(error) => Some(error),
            Self::Store(error) => Some(error),
        }
    }
}

pub fn ingest_page(
    file: &mut File,
    cursor: &Cursor,
    source: Source<'_>,
    store: &mut LocalEventStore,
    limit: usize,
) -> Result<IngestPage, PipelineError> {
    let page = read_page(file, cursor, limit).map_err(PipelineError::Read)?;
    let mut events = Vec::with_capacity(page.lines.len());
    for observed in &page.lines {
        let event = normalize(LocalLogLine {
            source_id: source.source_id,
            file_instance_id: &cursor.file_instance_id,
            display_path: source.display_path,
            byte_offset: observed.byte_offset,
            read_at: source.read_at,
            line: &observed.line,
        })
        .map_err(|error| PipelineError::Normalize {
            offset: observed.byte_offset,
            error,
        })?;
        events.push(serde_json::to_value(event).map_err(PipelineError::Encode)?);
    }
    let result = store.append(&events).map_err(PipelineError::Store)?;
    Ok(IngestPage {
        next: page.next,
        observed: page.lines.len(),
        accepted: result.accepted,
        not_inserted: result.rejected,
        incomplete_tail: page.incomplete_tail,
        has_more: page.has_more,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autobot_local_log_reader::begin;
    use chrono::TimeZone;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use tempfile::TempDir;

    #[cfg(unix)]
    fn private_dir() -> TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[cfg(not(unix))]
    fn private_dir() -> TempDir {
        tempfile::tempdir().unwrap()
    }

    fn source() -> Source<'static> {
        Source {
            source_id: "local-app-log",
            display_path: "events.log",
            read_at: Utc.with_ymd_and_hms(2026, 12, 13, 1, 2, 3).unwrap(),
        }
    }

    #[test]
    fn file_to_sqlite_reopen_and_deterministic_replay() {
        let dir = private_dir();
        let log = dir.path().join("events.log");
        let database = dir.path().join("events.sqlite3");
        fs::write(&log, b"{\"timestamp\":\"2026-12-12T20:00:00+09:00\",\"message\":\"ready\",\"request_id\":\"req-1\"}\nplain\n").unwrap();
        let mut file = File::open(&log).unwrap();
        let cursor = begin(&file).unwrap();
        let mut store = LocalEventStore::open(&database).unwrap();
        let first = ingest_page(&mut file, &cursor, source(), &mut store, 16).unwrap();
        assert_eq!(
            (first.observed, first.accepted, first.not_inserted),
            (2, 2, 0)
        );
        assert!(!first.has_more);
        drop(store);

        let mut reopened = LocalEventStore::open(&database).unwrap();
        let page = reopened.page(0, 10).unwrap();
        assert_eq!(page.events.len(), 2);
        assert_eq!(page.events[0]["source"], "local-app-log");
        assert_eq!(page.events[0]["request_id"], "req-1");
        assert_eq!(page.events[0]["observed_at"], "2026-12-12T11:00:00.000Z");
        assert_eq!(page.events[1]["raw_data"], "plain");
        let replay = ingest_page(&mut file, &cursor, source(), &mut reopened, 16).unwrap();
        assert_eq!(
            (replay.observed, replay.accepted, replay.not_inserted),
            (2, 0, 2)
        );
        assert_eq!(replay.next, first.next);
        assert_eq!(reopened.metrics().unwrap().events_total, 2);
    }

    #[test]
    fn incomplete_tail_waits_for_append() {
        let dir = private_dir();
        let log = dir.path().join("events.log");
        fs::write(&log, b"first\npartial").unwrap();
        let mut file = File::open(&log).unwrap();
        let cursor = begin(&file).unwrap();
        let mut store = LocalEventStore::open(dir.path().join("events.sqlite3")).unwrap();
        let first = ingest_page(&mut file, &cursor, source(), &mut store, 10).unwrap();
        assert_eq!((first.observed, first.accepted), (1, 1));
        assert!(first.incomplete_tail);
        OpenOptions::new()
            .append(true)
            .open(&log)
            .unwrap()
            .write_all(b"-end\n")
            .unwrap();
        let second = ingest_page(&mut file, &first.next, source(), &mut store, 10).unwrap();
        assert_eq!((second.observed, second.accepted), (1, 1));
        assert_eq!(
            store.page(0, 10).unwrap().events[1]["raw_data"],
            "partial-end"
        );
    }

    #[test]
    fn normalization_failure_does_not_append_or_advance_cursor() {
        let dir = private_dir();
        let log = dir.path().join("events.log");
        fs::write(&log, b"valid\n\n").unwrap();
        let mut file = File::open(&log).unwrap();
        let cursor = begin(&file).unwrap();
        let mut store = LocalEventStore::open(dir.path().join("events.sqlite3")).unwrap();
        assert!(matches!(
            ingest_page(&mut file, &cursor, source(), &mut store, 10),
            Err(PipelineError::Normalize { offset: 6, .. })
        ));
        assert_eq!(store.metrics().unwrap().events_total, 0);
        fs::write(&log, b"valid\nrepaired\n").unwrap();
        let repaired = ingest_page(&mut file, &cursor, source(), &mut store, 10).unwrap();
        assert_eq!((repaired.accepted, repaired.not_inserted), (2, 0));
    }

    #[test]
    fn truncation_and_replacement_do_not_write_new_rows() {
        let dir = private_dir();
        let log = dir.path().join("events.log");
        fs::write(&log, b"first\nsecond\n").unwrap();
        let mut file = File::open(&log).unwrap();
        let cursor = begin(&file).unwrap();
        let mut store = LocalEventStore::open(dir.path().join("events.sqlite3")).unwrap();
        let first = ingest_page(&mut file, &cursor, source(), &mut store, 10).unwrap();
        fs::write(&log, b"x\n").unwrap();
        assert!(matches!(
            ingest_page(&mut file, &first.next, source(), &mut store, 10),
            Err(PipelineError::Read(ReadError::Truncated { .. }))
        ));
        assert_eq!(store.metrics().unwrap().events_total, 2);
        drop(file);
        fs::rename(&log, dir.path().join("old.log")).unwrap();
        fs::write(&log, b"other\n").unwrap();
        let mut replacement = File::open(&log).unwrap();
        assert!(matches!(
            ingest_page(&mut replacement, &cursor, source(), &mut store, 10),
            Err(PipelineError::Read(ReadError::FileChanged { .. }))
        ));
        assert_eq!(store.metrics().unwrap().events_total, 2);
    }
}
