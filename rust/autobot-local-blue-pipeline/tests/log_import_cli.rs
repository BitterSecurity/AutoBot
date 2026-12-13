use autobot_local_blue_pipeline::checkpoint::CheckpointStore;
use autobot_local_events::LocalEventStore;
use autobot_local_log_reader::Cursor;
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

struct FollowProcess(Option<Child>);

impl FollowProcess {
    fn start(log: &Path, events: &Path, state: &Path) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_autobot-local-log-import"))
            .arg("--log")
            .arg(log)
            .arg("--events-db")
            .arg(events)
            .arg("--state-db")
            .arg(state)
            .arg("--source-id")
            .arg("fixture-app")
            .arg("--limit")
            .arg("16")
            .arg("--follow")
            .arg("--interval-ms")
            .arg("100")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self(Some(child))
    }

    fn wait_for_count(&mut self, events: &Path, wanted: i64) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if events.exists() {
                let current = rusqlite::Connection::open_with_flags(
                    events,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )
                .and_then(|db| db.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0)));
                if current == Ok(wanted) {
                    return;
                }
            }
            let child = self.0.as_mut().unwrap();
            if let Some(status) = child.try_wait().unwrap() {
                let mut stderr = String::new();
                child
                    .stderr
                    .as_mut()
                    .unwrap()
                    .read_to_string(&mut stderr)
                    .unwrap();
                panic!("follower exited before {wanted} events: {status}: {stderr}");
            }
            assert!(
                Instant::now() < deadline,
                "follower did not reach {wanted} events"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop(mut self) -> Output {
        let mut child = self.0.take().unwrap();
        child.stdin.take().unwrap().write_all(b"stop\n").unwrap();
        Self::finish(child)
    }

    fn wait_for_exit(mut self) -> Output {
        Self::finish(self.0.take().unwrap())
    }

    fn close_input(mut self) -> Output {
        let mut child = self.0.take().unwrap();
        child.stdin.take();
        Self::finish(child)
    }

    fn finish(mut child: Child) -> Output {
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("follower did not stop after stop command");
            }
            thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().unwrap()
    }
}

impl Drop for FollowProcess {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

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
fn follow_reads_new_complete_lines_stops_and_resumes_from_checkpoint() {
    let dir = private_dir();
    let log = dir.path().join("local.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    fs::write(&log, b"one\npartial").unwrap();

    let mut follower = FollowProcess::start(&log, &events, &state);
    follower.wait_for_count(&events, 1);
    assert_eq!(offset(&state, "fixture-app"), 4);
    fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(b"-two\n")
        .unwrap();
    follower.wait_for_count(&events, 2);
    let stopped = follower.stop();
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    let receipts: Vec<Value> = stopped
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    assert_eq!(receipts.len(), 2, "one start and one stop receipt");
    assert_eq!(receipts[0]["data"]["state"], "following");
    assert_eq!(receipts[1]["data"]["state"], "stopped");
    assert_eq!(offset(&state, "fixture-app"), 16);
    assert_eq!(count(&events), 2);

    let resumed = success(run(&log, &events, &state, "fixture-app"));
    assert_eq!(resumed["data"]["observed"], 0);
    assert_eq!(count(&events), 2);
}

#[test]
fn follow_stops_on_source_replacement_and_truncation() {
    for replace in [true, false] {
        let dir = private_dir();
        let log = dir.path().join("local.log");
        let events = dir.path().join("events.sqlite3");
        let state = dir.path().join("state.sqlite3");
        fs::write(&log, b"one\n").unwrap();
        let mut follower = FollowProcess::start(&log, &events, &state);
        follower.wait_for_count(&events, 1);
        if replace {
            fs::rename(&log, dir.path().join("previous.log")).unwrap();
            fs::write(&log, b"two\n").unwrap();
        } else {
            fs::write(&log, b"x").unwrap();
        }
        let exited = follower.wait_for_exit();
        assert!(!exited.status.success(), "replace={replace}");
        assert_eq!(count(&events), 1);
        assert_eq!(offset(&state, "fixture-app"), 4);
    }
}

#[test]
fn follow_rejects_invalid_intervals_before_database_creation() {
    let dir = private_dir();
    let log = dir.path().join("local.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    fs::write(&log, b"one\n").unwrap();
    for flags in [
        vec!["--follow"],
        vec!["--interval-ms", "100"],
        vec!["--follow", "--interval-ms", "0"],
        vec!["--follow", "--interval-ms", "99"],
        vec!["--follow", "--interval-ms", "60001"],
        vec!["--follow", "--interval-ms", "not-a-number"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_autobot-local-log-import"))
            .args(["--log", log.to_str().unwrap()])
            .args(["--events-db", events.to_str().unwrap()])
            .args(["--state-db", state.to_str().unwrap()])
            .args(["--source-id", "fixture-app"])
            .args(&flags)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{flags:?}");
        assert!(!events.exists(), "{flags:?}");
        assert!(!state.exists(), "{flags:?}");
    }
}

#[test]
fn follow_exits_cleanly_on_stdin_eof() {
    let dir = private_dir();
    let log = dir.path().join("local.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    fs::write(&log, b"one\n").unwrap();
    let mut follower = FollowProcess::start(&log, &events, &state);
    follower.wait_for_count(&events, 1);
    let output = follower.close_input();
    assert!(output.status.success());
    assert_eq!(count(&events), 1);
    assert_eq!(offset(&state, "fixture-app"), 4);
    assert_eq!(
        output.stdout.iter().filter(|byte| **byte == b'\n').count(),
        2
    );
}

#[cfg(unix)]
#[test]
fn follow_rejects_fifo_without_blocking_or_creating_databases() {
    let dir = private_dir();
    let log = dir.path().join("fifo.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    let created = Command::new("mkfifo").arg(&log).status().unwrap();
    assert!(created.success());
    let mut child = Command::new(env!("CARGO_BIN_EXE_autobot-local-log-import"))
        .args(["--log", log.to_str().unwrap()])
        .args(["--events-db", events.to_str().unwrap()])
        .args(["--state-db", state.to_str().unwrap()])
        .args(["--source-id", "fixture-app"])
        .args(["--follow", "--interval-ms", "100"])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("FIFO follow blocked during preflight");
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!child.wait().unwrap().success());
    assert!(!events.exists());
    assert!(!state.exists());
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
    assert!(!run(&log, &events, &state, "fixture-app").status.success());
    assert_eq!(offset(&state, "fixture-app"), prior);
    assert_eq!(count(&events), 1);

    fs::write(&log, b"x\n").unwrap();
    assert!(!run(&log, &events, &state, "fixture-app").status.success());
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
    let before_mismatch = fs::read(&events).unwrap();
    assert!(
        !run(&second_log, &events, &state, "source-a")
            .status
            .success()
    );
    assert_eq!(fs::read(&events).unwrap(), before_mismatch);
    assert_eq!(count(&events), 1);
    success(run(&second_log, &events, &state, "source-b"));
    assert_eq!(count(&events), 2);
    assert_eq!(offset(&state, "source-a"), 4);
    assert_eq!(offset(&state, "source-b"), 4);

    fs::rename(&first_log, dir.path().join("old.log")).unwrap();
    fs::write(&first_log, b"new\n").unwrap();
    assert!(
        !run(&first_log, &events, &state, "source-a")
            .status
            .success()
    );
    assert_eq!(count(&events), 2);
    assert_eq!(offset(&state, "source-a"), 4);
}

#[test]
fn invalid_source_is_rejected_before_creating_databases() {
    let dir = private_dir();
    let log = dir.path().join("local.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    fs::write(&log, b"fixture\n").unwrap();
    let output = run(&log, &events, &state, "");
    assert_eq!(output.status.code(), Some(2));
    assert!(!events.exists());
    assert!(!state.exists());
}

#[test]
fn stale_checkpoint_writer_cannot_move_a_source_backward() {
    let dir = private_dir();
    let state = dir.path().join("state.sqlite3");
    let source = "local-app";
    let path = "/private/local-app.log";
    let initial = Cursor {
        file_instance_id: "fixture-instance".into(),
        next_offset: 0,
    };
    let advanced = Cursor {
        file_instance_id: "fixture-instance".into(),
        next_offset: 9,
    };
    let mut first = CheckpointStore::open(&state).unwrap();
    let mut second = CheckpointStore::open(&state).unwrap();
    first.save(source, path, None, &initial).unwrap();
    let stale = second.load(source, path).unwrap().unwrap();
    first.save(source, path, Some(&initial), &advanced).unwrap();
    assert!(second.save(source, path, Some(&stale), &stale).is_err());
    assert_eq!(second.load(source, path).unwrap().unwrap(), advanced);
}

#[test]
fn incomplete_empty_checkpoint_recovers_without_adopting_a_foreign_database() {
    let dir = private_dir();
    let empty = dir.path().join("empty.sqlite3");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&empty)
            .unwrap();
    }
    #[cfg(not(unix))]
    fs::write(&empty, []).unwrap();
    let recovered = CheckpointStore::open(&empty).unwrap();
    assert!(
        recovered
            .load("source", "/private/source.log")
            .unwrap()
            .is_none()
    );

    let foreign = dir.path().join("foreign.sqlite3");
    let db = rusqlite::Connection::open(&foreign).unwrap();
    db.execute_batch("CREATE TABLE unrelated (id INTEGER PRIMARY KEY);")
        .unwrap();
    drop(db);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let original = fs::read(&foreign).unwrap();
    assert!(CheckpointStore::open(&foreign).is_err());
    assert_eq!(fs::read(&foreign).unwrap(), original);
}

#[test]
fn missing_or_replaced_event_store_cannot_skip_prior_observations() {
    let dir = private_dir();
    let log = dir.path().join("local.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    fs::write(&log, b"one\n").unwrap();
    success(run(&log, &events, &state, "source-a"));
    let prior = offset(&state, "source-a");
    fs::rename(&events, dir.path().join("old-events.sqlite3")).unwrap();
    assert!(!run(&log, &events, &state, "source-a").status.success());
    assert!(!events.exists());
    assert_eq!(offset(&state, "source-a"), prior);

    drop(LocalEventStore::open(&events).unwrap());
    assert!(!run(&log, &events, &state, "source-a").status.success());
    assert_eq!(count(&events), 0);
    assert_eq!(offset(&state, "source-a"), prior);
}

#[test]
fn log_cannot_be_either_database_path_or_its_hardlink() {
    for database in ["events", "state"] {
        for alias in [false, true] {
            let dir = private_dir();
            let log = dir.path().join("local.log");
            let events = dir.path().join("events.sqlite3");
            let state = dir.path().join("state.sqlite3");
            fs::write(&log, []).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&log, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let destination = if database == "events" {
                &events
            } else {
                &state
            };
            let supplied = if alias {
                fs::hard_link(&log, destination).unwrap();
                destination.as_path()
            } else {
                log.as_path()
            };
            let before = fs::read(&log).unwrap();
            let output = if database == "events" {
                run(&log, supplied, &state, "fixture-app")
            } else {
                run(&log, &events, supplied, "fixture-app")
            };
            assert!(
                !output.status.success(),
                "{database} alias={alias}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                fs::read(&log).unwrap() == before,
                "{database} alias={alias}: input bytes changed"
            );
            if database == "events" {
                assert!(!state.exists(), "checkpoint created before alias rejection");
            } else {
                assert!(
                    !events.exists(),
                    "event store created before alias rejection"
                );
            }
        }
    }
}

#[test]
fn event_and_state_database_hardlinks_are_rejected_before_writes() {
    let dir = private_dir();
    let log = dir.path().join("local.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    fs::write(&log, b"one\n").unwrap();
    fs::write(&events, []).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&events, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::hard_link(&events, &state).unwrap();
    let before = fs::read(&events).unwrap();
    assert!(!run(&log, &events, &state, "fixture-app").status.success());
    assert!(fs::read(&events).unwrap() == before, "event bytes changed");
    assert!(fs::read(&state).unwrap() == before, "state bytes changed");
}

#[test]
fn replaced_legacy_event_database_is_rejected_without_migration() {
    let dir = private_dir();
    let log = dir.path().join("local.log");
    let events = dir.path().join("events.sqlite3");
    let state = dir.path().join("state.sqlite3");
    fs::write(&log, b"one\n").unwrap();
    success(run(&log, &events, &state, "fixture-app"));
    let prior = offset(&state, "fixture-app");
    fs::rename(&events, dir.path().join("old-events.sqlite3")).unwrap();

    let replacement = rusqlite::Connection::open(&events).unwrap();
    replacement
        .execute_batch(
            "CREATE TABLE events (seq INTEGER PRIMARY KEY, event_id TEXT NOT NULL);
             PRAGMA user_version = 1;",
        )
        .unwrap();
    drop(replacement);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&events, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let before = fs::read(&events).unwrap();
    assert!(!run(&log, &events, &state, "fixture-app").status.success());
    assert!(
        fs::read(&events).unwrap() == before,
        "replacement bytes changed"
    );
    assert_eq!(offset(&state, "fixture-app"), prior);
}
