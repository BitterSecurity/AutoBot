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

To follow the same explicitly selected local file, opt in with `--follow
--interval-ms 1000` and keep standard input open. Send `stop` followed by a
newline, or close standard input, to stop after the current bounded page.
Each poll reads at most the configured 1 to 128 complete lines; even with a
backlog, it waits for the next interval. The interval must be 100 to 60,000 ms.
Follow mode requires a regular file; Unix opens it without blocking on a
last-moment FIFO replacement, and Windows accepts canonical drive-letter paths.
Follow mode prints a start receipt and a final stop receipt, with no log body or
path on standard output. The separate read-only `autobot-local-events status`
command reports live event counts. A replaced or truncated source, replaced
event database, incompatible checkpoint, or malformed log causes a nonzero
exit and leaves the last successful checkpoint intact. A supervisor must
explicitly restart it after inspection; the command does not respawn itself.

This is local defensive telemetry from a caller-selected file. It does not
authenticate the file's contents, monitor a network or target, classify an
incident, start an investigation agent, or connect Manul. See the
[follow design](../../docs/design/2026-12-13-rust-local-log-follower.md) and
[verification](../../docs/verification/rust-local-log-follower-20261213.md).
