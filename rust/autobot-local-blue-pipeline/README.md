# AutoBot local Blue pipeline

`ingest_page` combines three proposed Rust units for one caller-owned local log
page: bounded file reading, provenance-preserving normalization, and SQLite
event storage. It returns a new cursor only after the store append succeeds.
Callers of `ingest_page` own the file handle, source grant, polling and durable
cursor. The binary below stores the cursor for one explicit invocation.

The Rust `autobot-local-log-import` binary runs one page and exits. Supply an
absolute local log path, an event database path, a separate checkpoint database
path, and a source ID. On Unix, put both databases in a private directory.

```sh
cargo run --locked --bin autobot-local-log-import -- \
  --log /absolute/path/app.log \
  --events-db /private/autobot/events.sqlite3 \
  --state-db /private/autobot/checkpoints.sqlite3 \
  --source-id app-log --limit 64
```

The limit is 1 to 128 complete lines and defaults to 64. The JSON receipt
reports `observed`, `accepted`, `not_inserted`, `next_offset`, `has_more`, and
`incomplete_tail`. Rerun the same command to resume from the saved offset.
If the source or event database changes identity, the command exits with an
error and keeps the checkpoint.

This crate does not run an agent or monitor, inspect a target, classify an
incident, or assert that a log source is verified. See the [design contract](../../docs/design/2026-12-13-rust-local-blue-pipeline.md)
and [local measurements](../../docs/verification/rust-local-blue-pipeline-20261213.md).
The command's [design](../../docs/design/2026-12-13-rust-local-log-import-cli.md)
and [verification](../../docs/verification/rust-local-log-import-cli-20261213.md)
record its separate checkpoint contract.

The `incident_journal` module adds a separate SQLite record for bounded rule
candidates and an explicit dismissal or provisional incident decision. It
stores no raw log or model response, never opens an incident from a rule match
alone, and has no CLI or running monitor. Its caller must verify the event
database identity, source grant, rule revision and evidence digest. See the
[design](../../docs/design/2026-12-13-rust-local-incident-journal.md) and
[verification](../../docs/verification/rust-local-incident-journal-20261213.md).
