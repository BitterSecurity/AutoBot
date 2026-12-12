# AutoBot local events

`autobot-local-events` is an unreleased Rust library for a device-local SQLite history of defensive observations. It stores normalized JSON events without changing `raw_data`, `unmapped`, or metadata and indexes the portable correlation fields used by AutoBot's Python event-store protocol.

The caller chooses the database path for a local profile and supplies already normalized events. On Unix, the parent directory must be private and the database is mode `0600`; on Windows, the caller must provide a profile directory with a private ACL. The store does not collect telemetry, authenticate a source, run an agent, create findings, or connect to Decepticon. It rejects entries missing an event ID, event type, source, or RFC 3339 observation time. It records local receipt time separately so delayed observations do not appear newly observed. A version 1 draft database migrates to version 2 on open; old rows have no known receipt time. IDs and sources are limited to 256 bytes, event JSON to 1 MiB, and pages to 500 events. IDs are indexed exactly as supplied. These limits and strict rejection differ from the existing Python OpenSearch writer and need parity review before replacement.

The [design contract](../../docs/design/2026-12-12-rust-local-event-store.md) records ownership, query behavior, and the remaining integration gates. The crate remains `0.0.0` until a package is qualified and released.

# Read-only CLI

`autobot-local-events status --db /private/path/events.sqlite3` returns event counts and sequence bounds. `autobot-local-events page --db /private/path/events.sqlite3 --after 0 --limit 20` returns events in ascending sequence order and a cursor. Both commands print one JSON object with `schema_version: 1` and `data`. The page limit is 1–50, with a default of 20. A missing or non-version-2 database is rejected without creation or migration.

The CLI reads existing local defensive observations. It neither starts a sensor nor verifies the origin or truth of stored events. Keep the database under a private profile directory. The reader checks a private parent on Unix; Windows ACL ownership must be enforced by the caller. Concurrent SQLite WAL readers can interact with `-wal` and `-shm` sidecars; only the ordinary DELETE-journal fixture's main file and directory entry set were proven unchanged by the CLI tests.
