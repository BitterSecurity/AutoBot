use autobot_local_events::LocalEventStore;
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn cli(db: &Path, rules: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_autobot-local-review"))
        .args(["--db", db.to_str().unwrap(), "--rules", rules.to_str().unwrap()])
        .args(args).output().unwrap()
}

fn fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; builder.permissions(fs::Permissions::from_mode(0o700)); }
    let dir = builder.tempdir().unwrap();
    let db = dir.path().join("events.db");
    let rules = dir.path().join("rules.jsonl");
    fs::write(&rules, "{\"id\":\"secret-rule\",\"match\":{\"raw_data\":\"flagged\"}}\n{\"id\":\"other-rule\",\"match\":{\"raw_data\":\"other\"}}\n").unwrap();
    let mut store = LocalEventStore::open(&db).unwrap();
    for (id, source, ip, raw, severity) in [("secret-id-1", "secret-source", "10.1.2.3", "flagged secret-body", 2), ("secret-id-2", "secret-source", "10.1.2.3", "flagged secret-body", 4), ("secret-id-3", "secret-source", "10.2.3.4", "flagged secret-body", 3), ("secret-id-4", "secret-source", "10.2.3.4", "other secret-body", 1)] {
        assert_eq!(store.append(&[json!({"event_id":id,"event_type":"local_log","source":source,"observed_at":"2020-01-01T00:00:00Z","src_ip":ip,"raw_data":raw,"severity_id":severity})]).unwrap().accepted, 1);
    }
    drop(store);
    (dir, db, rules)
}

#[test]
fn clusters_filters_paginates_without_disclosing_source_data_or_writing() {
    let (_dir, db, rules) = fixture();
    let before = fs::read(&db).unwrap();
    let out = cli(&db, &rules, &["--format", "json", "--limit", "3", "--rule", "secret-rule"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let output = String::from_utf8(out.stdout).unwrap();
    for secret in ["secret-", "10.1.2.3", "10.2.3.4", "flagged"] { assert!(!output.contains(secret)); }
    let v: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(v["status"], "unverified_observations");
    assert_eq!(v["clusters"].as_array().unwrap().len(), 2);
    assert_eq!(v["clusters"][0]["event_seqs"], json!([1, 2]));
    assert_eq!(v["clusters"][0]["severity_id"], 4);
    assert_eq!(v["clusters"][0]["disposition"], "matched_observation");
    assert_eq!(v["clusters"][0]["confidence"], 0.0);
    assert_eq!(v["next_cursor"], 3);
    assert_eq!(v["has_more"], true);
    let filtered = cli(&db, &rules, &["--format", "json", "--after", "3", "--rule", "secret-rule"]);
    let filtered: Value = serde_json::from_slice(&filtered.stdout).unwrap();
    assert_eq!(filtered["clusters"], json!([]));
    assert_eq!(filtered["next_cursor"], 4);
    assert_eq!(filtered["has_more"], false);
    assert_eq!(fs::read(&db).unwrap(), before);
    let human = cli(&db, &rules, &["--limit", "1"]);
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.contains("not confirmed findings"));
    assert!(human.contains("sequences [1]"));
    assert!(!human.contains("secret-"));
}

#[test]
fn generated_reports_have_accessible_document_semantics() {
    let (dir, db, rules) = fixture();
    let pages = [
        ("summary.html", vec!["--format", "summary-html", "--rule", "secret-rule", "--limit", "3"]),
        ("queue.html", vec!["--format", "html", "--rule", "secret-rule", "--limit", "3"]),
        ("empty.html", vec!["--format", "html", "--after", "4"]),
    ];
    let mut paths = Vec::new();
    for (name, args) in pages {
        let output = cli(&db, &rules, &args);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let path = dir.path().join(name);
        fs::write(&path, output.stdout).unwrap();
        paths.push(path);
    }
    let output = Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/accessibility.py"))
        .args(&paths)
        .output().expect("Python 3 is required for the rendered HTML accessibility checks");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    if let Some(preview) = std::env::var_os("AUTOBOT_REVIEW_PREVIEW_DIR") {
        for path in paths {
            fs::copy(&path, Path::new(&preview).join(path.file_name().unwrap())).unwrap();
        }
    }
}

#[test]
fn offline_report_groups_matches_and_excludes_private_fields() {
    let (_dir, db, rules) = fixture();
    let before = fs::read(&db).unwrap();
    let out = cli(&db, &rules, &["--format", "html", "--rule", "secret-rule", "--limit", "3"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let html = String::from_utf8(out.stdout).unwrap();
    assert!(html.contains("unverified observations, not confirmed incidents"));
    assert!(html.contains("Repeated only (1)"));
    assert!(html.contains("--after 3"));
    assert!(html.contains(r##"<a class="skip-clusters" href="#page-details">Skip cluster list to page details</a>"##));
    assert!(html.contains(r#"<h2 id="page-details" tabindex="-1">Page details</h2>"#));
    assert!(html.contains(r#"<span class="severity-prefix">Source severity: </span>High"#));
    let rows: Vec<_> = html.split("<details ").skip(1).collect();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].contains("High") && rows[0].contains("#1</li><li>#2"));
    assert!(rows[1].contains("Medium") && rows[1].contains("#3</li>"));
    for private in ["secret-", "flagged", "10.1.2.3", "10.2.3.4", "2020-01-01",
                    db.to_str().unwrap(), rules.to_str().unwrap(), "other-rule"] {
        assert!(!html.contains(private));
    }
    assert_eq!(fs::read(&db).unwrap(), before);
}

#[test]
fn offline_report_distinguishes_no_matches_from_no_remaining_events() {
    let (_dir, db, rules) = fixture();
    let out = cli(&db, &rules, &["--format", "html", "--rule", "<script>private</script>", "--limit", "2"]);
    assert!(out.status.success());
    let html = String::from_utf8(out.stdout).unwrap();
    assert!(html.contains("No matches on this page.") && html.contains("--after 2"));
    assert!(!html.contains("<script>") && !html.contains("Repeated only"));
    let end = cli(&db, &rules, &["--format", "html", "--after", "4"]);
    assert!(end.status.success());
    let html = String::from_utf8(end.stdout).unwrap();
    assert!(html.contains("No events on this page.") && html.contains("End of the recorded history."));
    assert!(!html.contains("--after"));
    assert!(!html.contains("skip-clusters\" href="));
}

#[test]
fn aggregate_counts_each_included_event_once_before_clustering() {
    let (_dir, db, rules) = fixture();
    fs::write(&rules, concat!(
        "{\"id\":\"secret-rule\",\"match\":{\"raw_data\":\"flagged\"}}\n",
        "{\"id\":\"another\",\"match\":{\"raw_data\":\"secret-body\"}}\n",
    )).unwrap();
    let output = cli(&db, &rules, &["--format", "summary-json", "--rule", "secret-rule"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary, json!({
        "schema_version": 1,
        "status": "unverified_observations",
        "provenance": "source_supplied_unverified",
        "rule_filtered": true,
        "has_more": false,
        "scanned": 4,
        "matched_events": 3,
        "clusters": 2,
        "repeated_clusters": 1,
        "events_by_severity": {"2": 1, "3": 1, "4": 1}
    }));
    let private = cli(&db, &rules, &["--format", "json"]);
    let queue: Value = serde_json::from_slice(&private.stdout).unwrap();
    assert_eq!(queue["clusters"][0]["event_seqs"], json!([1, 2]));
    assert!(queue.get("events_by_severity").is_none());
}

#[test]
fn aggregate_reports_omit_sequence_numbers_and_pagination_identifiers() {
    let (_dir, db, rules) = fixture();
    let out = cli(&db, &rules, &["--format", "summary-html", "--limit", "2"]);
    assert!(out.status.success());
    let html = String::from_utf8(out.stdout).unwrap();
    for private in ["<li>#1", "<li>#2", "--after", "secret-", "flagged", "10.1.2.3",
                    db.to_str().unwrap(), rules.to_str().unwrap()] {
        assert!(!html.contains(private));
    }
    assert!(html.contains("More events remain.") && html.contains("Low") && html.contains("High"));
    for (after, scanned, more) in [("0", 2, true), ("4", 0, false)] {
        let out = cli(&db, &rules, &["--format", "summary-json", "--after", after,
                                      "--rule", "no-match", "--limit", "2"]);
        assert!(out.status.success());
        let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(summary["scanned"], scanned);
        assert_eq!(summary["has_more"], more);
        assert_eq!(summary["matched_events"], 0);
        assert_eq!(summary["events_by_severity"], json!({}));
        assert!(summary.get("next_cursor").is_none());
    }
}

#[test]
fn errors_are_clear_and_never_echo_rule_or_event_contents() {
    let (dir, db, rules) = fixture();
    for args in [vec!["--limit", "0"], vec!["--after", "-1"], vec!["--format", "yaml"], vec!["--rule", ""], vec!["--limit", "1", "--limit", "2"]] {
        let out = cli(&db, &rules, &args);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
    let missing = dir.path().join("missing.db");
    assert!(!cli(&missing, &rules, &[]).status.success());
    assert!(!missing.exists());
    fs::write(&rules, "{\"secret-input\":\n").unwrap();
    let out = cli(&db, &rules, &[]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("secret-input"));
}
