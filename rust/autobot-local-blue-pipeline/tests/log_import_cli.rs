use autobot_local_events::LocalEventStore;
use serde_json::Value;
use std::{fs, io::Write, path::Path, process::Command};

fn private_dir() -> tempfile::TempDir {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = tempfile::Builder::new();
        builder.permissions(fs::Permissions::from_mode(0o700));
        builder.tempdir().unwrap()
    }
    #[cfg(not(unix))]
    {
        tempfile::tempdir().unwrap()
    }
}

fn run(log: &Path, events: &Path, state: &Path, source: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_autobot-local-log-import"))
        .arg("--log")
        .arg(log)
        .arg("--events-db")
        .arg(events)
        .arg("--state-db")
        .arg(state)
        .arg("--source-id")
        .arg(source)
        .arg("--limit")
        .arg("16")
        .output()
        .unwrap()
}

fn success(output: std::process::Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn count(events: &Path) -> i64 {
    LocalEventStore::open(events)
        .unwrap()
        .metrics()
        .unwrap()
        .events_total
}

fn offset(state: &Path, source: &str) -> i64 {
    rusqlite::Connection::open(state)
        .unwrap()
        .query_row(
            "SELECT next_offset FROM source_checkpoints WHERE source_id=?1",
            [source],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn imports_complete_lines_resumes_partial_tail_and_deduplicates_replay() {
    let dir = private_dir();
    let log = dir.path().join("local.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    fs::write(&log, b"first\npart").unwrap();

    let first = success(run(&log, &events, &state, "fixture-app"));
    assert_eq!(first["schema_version"], 1);
    assert_eq!(first["data"]["observed"], 1);
    assert_eq!(first["data"]["accepted"], 1);
    assert_eq!(first["data"]["incomplete_tail"], true);
    assert_eq!(count(&events), 1);
    assert_eq!(offset(&state, "fixture-app"), 6);

    fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(b"ial\n")
        .unwrap();
    let second = success(run(&log, &events, &state, "fixture-app"));
    assert_eq!(second["data"]["observed"], 1);
    assert_eq!(second["data"]["accepted"], 1);
    assert_eq!(count(&events), 2);
    assert_eq!(offset(&state, "fixture-app"), 14);

    let empty = success(run(&log, &events, &state, "fixture-app"));
    assert_eq!(empty["data"]["observed"], 0);
    assert_eq!(count(&events), 2);

    rusqlite::Connection::open(&state)
        .unwrap()
        .execute(
            "UPDATE source_checkpoints SET next_offset=0 WHERE source_id='fixture-app'",
            [],
        )
        .unwrap();
    let replay = success(run(&log, &events, &state, "fixture-app"));
    assert_eq!(replay["data"]["observed"], 2);
    assert_eq!(replay["data"]["accepted"], 0);
    assert_eq!(replay["data"]["not_inserted"], 2);
    assert_eq!(count(&events), 2);
    assert_eq!(offset(&state, "fixture-app"), 14);
}

#[test]
fn failure_does_not_advance_checkpoint_or_store() {
    let dir = private_dir();
    let log = dir.path().join("local.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    fs::write(&log, b"valid\n").unwrap();
    success(run(&log, &events, &state, "fixture-app"));
    let prior = offset(&state, "fixture-app");

    fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(b"\xff\n")
        .unwrap();
    assert!(!run(&log, &events, &state, "fixture-app")
        .status
        .success());
    assert_eq!(offset(&state, "fixture-app"), prior);
    assert_eq!(count(&events), 1);

    fs::write(&log, b"x\n").unwrap();
    assert!(!run(&log, &events, &state, "fixture-app")
        .status
        .success());
    assert_eq!(offset(&state, "fixture-app"), prior);
    assert_eq!(count(&events), 1);
}

#[test]
fn source_binding_rejects_path_change_and_keeps_sources_separate() {
    let dir = private_dir();
    let first_log = dir.path().join("first.log");
    let second_log = dir.path().join("second.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    fs::write(&first_log, b"one\n").unwrap();
    fs::write(&second_log, b"two\n").unwrap();
    success(run(&first_log, &events, &state, "source-a"));
    assert!(!run(&second_log, &events, &state, "source-a")
        .status
        .success());
    assert_eq!(count(&events), 1);
    success(run(&second_log, &events, &state, "source-b"));
    assert_eq!(count(&events), 2);
    assert_eq!(offset(&state, "source-a"), 4);
    assert_eq!(offset(&state, "source-b"), 4);

    fs::rename(&first_log, dir.path().join("old.log")).unwrap();
    fs::write(&first_log, b"new\n").unwrap();
    assert!(!run(&first_log, &events, &state, "source-a")
        .status
        .success());
    assert_eq!(count(&events), 2);
    assert_eq!(offset(&state, "source-a"), 4);
}
