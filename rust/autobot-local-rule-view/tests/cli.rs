use autobot_local_events::LocalEventStore;
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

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

fn cli(db: &Path, rules: &Path, more: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_autobot-local-rule-view"))
        .args([
            "--db",
            db.to_str().unwrap(),
            "--rules",
            rules.to_str().unwrap(),
        ])
        .args(more)
        .output()
        .unwrap()
}

fn fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = private_dir();
    let db = dir.path().join("events.sqlite3");
    let rules = dir.path().join("rules.jsonl");
    fs::write(&rules, "{\"id\":\"flag\",\"title\":\"Fixture flag\",\"level\":\"low\",\"match\":{\"raw_data\":\"flagged\"}}\n").unwrap();
    let mut writer = LocalEventStore::open(&db).unwrap();
    for (id, body) in [("a", "ordinary"), ("b", "flagged"), ("c", "flagged")] {
        assert_eq!(
            writer
                .append(&[json!({
                    "event_id": id, "event_type": "local_log", "source": "local-fixture",
                    "observed_at": "2020-01-01T00:00:00Z", "raw_data": body
                })])
                .unwrap()
                .accepted,
            1
        );
    }
    drop(writer);
    (dir, db, rules)
}

#[test]
fn paginates_real_event_history_with_unverified_candidate_identity() {
    let (_dir, db, rules) = fixture();
    let before = fs::read(&db).unwrap();
    let modified = fs::metadata(&db).unwrap().modified().unwrap();
    let files_before: Vec<_> = fs::read_dir(db.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    let first = cli(&db, &rules, &["--limit", "2"]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first["schema_version"], 1);
    assert_eq!(first["status"], "unverified_candidate_matches");
    assert_eq!(first["provenance"], "source_supplied_unverified");
    assert_eq!(first["candidates"].as_array().unwrap().len(), 1);
    assert_eq!(first["candidates"][0]["event_seq"], 2);
    assert_eq!(first["candidates"][0]["event_id"], "b");
    assert_eq!(first["candidates"][0]["source"], "local-fixture");
    assert_eq!(
        first["candidates"][0]["observed_at"],
        "2020-01-01T00:00:00Z"
    );
    assert_eq!(first["candidates"][0]["rule_id"], "flag");
    assert!(first["candidates"][0].get("event_ts").is_none());
    assert_eq!(first["next_cursor"], 2);
    assert_eq!(first["has_more"], true);
    let next = cli(&db, &rules, &["--after", "2", "--limit", "2"]);
    assert!(
        next.status.success(),
        "{}",
        String::from_utf8_lossy(&next.stderr)
    );
    let next: Value = serde_json::from_slice(&next.stdout).unwrap();
    assert_eq!(next["candidates"][0]["event_id"], "c");
    assert_eq!(next["has_more"], false);
    assert_eq!(fs::read(&db).unwrap(), before);
    assert_eq!(fs::metadata(&db).unwrap().modified().unwrap(), modified);
    let files_after: Vec<_> = fs::read_dir(db.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(files_after, files_before);
}

#[test]
fn rejects_missing_or_malformed_input_without_creating_database() {
    let (dir, db, rules) = fixture();
    let missing = dir.path().join("missing.sqlite3");
    assert!(!cli(&missing, &rules, &[]).status.success());
    assert!(!missing.exists());
    let before = fs::read(&db).unwrap();
    fs::write(&rules, "{bad json\n").unwrap();
    assert!(!cli(&db, &rules, &[]).status.success());
    assert_eq!(fs::read(&db).unwrap(), before);
    fs::write(&rules, "").unwrap();
    assert!(!cli(&db, &rules, &[]).status.success());
    assert_eq!(fs::read(&db).unwrap(), before);
}

#[test]
fn bounds_arguments_rules_matches_and_output() {
    let (_dir, db, rules) = fixture();
    for arg in ["0", "51", "999999999999999999999"] {
        assert!(!cli(&db, &rules, &["--limit", arg]).status.success());
    }
    assert!(!cli(&db, &rules, &["--after", "-1"]).status.success());
    assert!(
        !cli(&db, &rules, &["--limit", "2", "--limit", "2"])
            .status
            .success()
    );
    fs::write(
        &rules,
        "{\"id\":\"x\",\"match\":{\"raw_data\":\"flagged\"}}\n".repeat(129),
    )
    .unwrap();
    assert!(!cli(&db, &rules, &[]).status.success());
    fs::write(&rules, "x".repeat(1024 * 1024 + 1)).unwrap();
    assert!(!cli(&db, &rules, &[]).status.success());
    fs::write(
        &rules,
        "{\"id\":\"x\",\"match\":{\"raw_data\":\"flagged\"}}\n".repeat(51),
    )
    .unwrap();
    let bounded = cli(&db, &rules, &[]);
    assert!(!bounded.status.success());
    assert!(String::from_utf8_lossy(&bounded.stderr).contains("candidate matches"));
    assert!(bounded.stdout.is_empty());

    let title = "T".repeat(150_000);
    fs::write(
        &rules,
        format!("{{\"id\":\"x\",\"title\":\"{title}\",\"match\":{{\"raw_data\":\"flagged\"}}}}\n"),
    )
    .unwrap();
    let oversized = cli(&db, &rules, &[]);
    assert!(!oversized.status.success());
    assert!(String::from_utf8_lossy(&oversized.stderr).contains("output exceeds"));
    assert!(oversized.stdout.is_empty());
}

#[test]
fn rejects_corrupt_stored_event_without_mutation() {
    let (_dir, db, rules) = fixture();
    let connection = rusqlite::Connection::open(&db).unwrap();
    connection
        .execute("UPDATE events SET body = '{bad json' WHERE seq = 2", [])
        .unwrap();
    drop(connection);
    let before = fs::read(&db).unwrap();
    let output = cli(&db, &rules, &[]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(&db).unwrap(), before);
}
