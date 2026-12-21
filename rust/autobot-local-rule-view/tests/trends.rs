use autobot_local_events::LocalEventStore;
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn fixture(events: &[Value]) -> (tempfile::TempDir, std::path::PathBuf) {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; builder.permissions(fs::Permissions::from_mode(0o700)); }
    let dir = builder.tempdir().unwrap();
    let db = dir.path().join("secret-path.db");
    let mut store = LocalEventStore::open(&db).unwrap();
    for event in events { assert_eq!(store.append(&[event.clone()]).unwrap().accepted, 1); }
    drop(store);
    (dir, db)
}

fn event(id: &str, time: &str, severity: Value) -> Value {
    json!({"event_id": id, "event_type": "local_log", "source": "secret-source", "observed_at": time, "raw_data": "secret-raw", "severity_id": severity})
}

fn cli(db: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_autobot-local-trends"))
        .args(["--db", db.to_str().unwrap(), "--start", "2026-01-01T00:00:00Z", "--end", "2026-01-01T03:00:00Z", "--bucket-seconds", "3600"])
        .args(extra).output().unwrap()
}

#[test]
fn leap_second_before_exclusive_end_stays_in_final_bucket() {
    let (_dir, db) = fixture(&[event("synthetic", "2026-01-01T02:59:59Z", json!(4))]);
    let connection = rusqlite::Connection::open(&db).unwrap();
    connection.execute("UPDATE events SET body = json_set(body, '$.observed_at', '2026-01-01T02:59:60Z')", []).unwrap();
    drop(connection);
    let output = cli(&db, &["--format", "json"]);
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["buckets"][2]["events_by_severity"]["4"], 1);
}

#[test]
fn chronological_boundaries_and_zero_buckets_are_private() {
    let (_dir, db) = fixture(&[
        event("secret-a", "2026-01-01T02:59:59.999Z", json!(4)),
        event("secret-b", "2025-12-31T23:59:59Z", json!(1)),
        event("secret-c", "2026-01-01T00:00:00Z", Value::Null),
        event("secret-d", "2026-01-01T03:00:00Z", json!(99)),
        event("secret-e", "2026-01-01T02:00:00+00:00", json!(99)),
    ]);
    let output = cli(&db, &["--format", "json"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let text = String::from_utf8(output.stdout).unwrap();
    for forbidden in ["secret", "seq", "cursor", "source-label", "raw_data"] { assert!(!text.contains(forbidden), "{forbidden}"); }
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["complete"], true);
    assert_eq!(report["scanned"], 5);
    assert_eq!(report["buckets"][0]["start"], "2026-01-01T00:00:00Z");
    assert_eq!(report["buckets"][0]["events"], 1);
    assert_eq!(report["buckets"][0]["events_by_severity"]["0"], 1);
    assert_eq!(report["buckets"][1]["events"], 0);
    assert_eq!(report["buckets"][1]["events_by_severity"]["4"], 0);
    assert_eq!(report["buckets"][2]["events"], 2);
    assert_eq!(report["buckets"][2]["events_by_severity"]["4"], 1);
    assert_eq!(report["buckets"][2]["events_by_severity"]["99"], 1);
    let text = cli(&db, &[]);
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("complete for retained events: true"));
    assert!(!text.contains("secret"));
}

#[test]
fn partial_page_does_not_assume_time_order() {
    let (_dir, db) = fixture(&[
        event("a", "2026-01-02T00:00:00Z", json!(1)),
        event("b", "2026-01-01T00:30:00Z", json!(3)),
    ]);
    let output = cli(&db, &["--limit", "1", "--format", "json"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["has_more"], true);
    assert_eq!(report["complete"], false);
    assert_eq!(report["buckets"][0]["events"], 0);
}

#[test]
fn empty_and_unusable_timestamps_are_honest() {
    let (_dir, db) = fixture(&[]);
    let output = cli(&db, &["--format", "json"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["complete"], true);
    assert_eq!(report["scanned"], 0);
    assert_eq!(report["buckets"][2]["events"], 0);

    let (_dir, db) = fixture(&[event("a", "2026-01-01T00:00:00Z", json!(1)), event("b", "2026-01-01T00:00:00Z", json!(1))]);
    let connection = rusqlite::Connection::open(&db).unwrap();
    connection.execute("UPDATE events SET body = json_remove(body, '$.observed_at') WHERE event_id = 'a'", []).unwrap();
    connection.execute("UPDATE events SET body = json_set(body, '$.observed_at', 'not-a-time') WHERE event_id = 'b'", []).unwrap();
    drop(connection);
    let output = cli(&db, &["--format", "json"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["unusable_timestamps"], 2);
    assert_eq!(report["complete"], false);
}

#[test]
fn html_dashboard_is_private_accessible_and_honest() {
    let (_dir, db) = fixture(&[
        event("secret-a", "2026-01-01T00:30:00Z", json!(4)),
        event("secret-b", "2026-01-01T02:30:00Z", json!(99)),
        event("secret-c", "2026-01-01T02:45:00Z", Value::Null),
    ]);
    let normal = cli(&db, &["--format", "html"]);
    assert!(normal.status.success());
    let normal = String::from_utf8(normal.stdout).unwrap();
    for required in [
        "<html lang=\"en\">", "name=\"viewport\"", "<main>", "<h1>Historical event trends</h1>",
        "<h2 id=\"severity\">", "<h2 id=\"timeline\">", "summary:focus-visible",
        "Severity 4: 1 event</summary>", "Severity 99: 1 event</summary>", "Severity 0: 1 event</summary>",
        "<strong>3</strong><br>Events in window", "Complete for retained events: <strong>Yes</strong>",
        "More events beyond scanned page: <strong>No</strong>",
    ] { assert!(normal.contains(required), "{required}"); }
    assert_eq!(normal.matches("<details><summary>").count(), 11);
    let timeline = normal.split("<h2 id=\"timeline\">").nth(1).unwrap();
    assert!(timeline.find("2026-01-01T00:00:00Z").unwrap() < timeline.find("2026-01-01T01:00:00Z").unwrap());
    assert!(timeline.contains("2026-01-01T02:00:00Z</time>: 0 events"));
    for forbidden in ["secret", "raw_data", "<script", "<iframe", "https://", "http://"] {
        assert!(!normal.contains(forbidden), "{forbidden}");
    }

    let connection = rusqlite::Connection::open(&db).unwrap();
    connection.execute("UPDATE events SET body = json_remove(body, '$.observed_at') WHERE event_id = 'secret-a'", []).unwrap();
    drop(connection);
    let partial = cli(&db, &["--limit", "1", "--format", "html"]);
    assert!(partial.status.success());
    let partial = String::from_utf8(partial.stdout).unwrap();
    assert!(partial.contains("Complete for retained events: <strong>No</strong>"));
    assert!(partial.contains("More events beyond scanned page: <strong>Yes</strong>"));
    assert!(partial.contains("Unusable timestamps: <strong>1</strong>"));
    assert!(partial.contains("<strong>0</strong><br>Events in window"));

    let (_empty_dir, empty_db) = fixture(&[]);
    let empty = cli(&empty_db, &["--format", "html"]);
    assert!(empty.status.success());
    let empty = String::from_utf8(empty.stdout).unwrap();
    assert!(empty.contains("<strong>0</strong><br>Events scanned"));
    assert!(empty.contains("Complete for retained events: <strong>Yes</strong>"));
    assert_eq!(empty.matches("<details><summary>").count(), 11);
}

#[test]
fn limits_and_invalid_severity_fail_without_exposing_values() {
    let (_dir, db) = fixture(&[event("a", "2026-01-01T00:00:00Z", json!("secret-invalid"))]);
    let output = cli(&db, &["--format", "json"]);
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("secret"));
    for extra in [&["--limit", "501"][..], &["--limit", "0"][..]] {
        assert!(!cli(&db, extra).status.success());
    }
    for (start, end, bucket) in [
        ("2026-01-01T00:00:00Z", "2026-01-01T03:00:00Z", "1"),
        ("2026-01-01T00:00:00Z", "2026-02-02T00:00:00Z", "86400"),
        ("2026-01-01T00:00:00Z", "2026-01-01T03:00:00Z", "7000"),
        ("2026-01-01T00:00:00.5Z", "2026-01-01T03:00:00Z", "3600"),
        ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "3600"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_autobot-local-trends"))
            .args(["--db", db.to_str().unwrap(), "--start", start, "--end", end, "--bucket-seconds", bucket])
            .output().unwrap();
        assert_eq!(output.status.code(), Some(2));
    }
}
