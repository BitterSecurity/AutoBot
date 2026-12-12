# AutoBot local events

`autobot-local-events` is an unreleased Rust library for a device-local SQLite history of defensive observations. It stores normalized JSON events without changing `raw_data`, `unmapped`, or metadata and indexes the portable correlation fields used by AutoBot's Python event-store protocol.

The caller chooses the database path for a local profile and supplies already normalized events. On Unix, the parent directory must be private and the database is mode `0600`; on Windows, the caller must provide a profile directory with a private ACL. The store does not collect telemetry, authenticate a source, run an agent, create findings, or connect to Decepticon. It rejects entries missing an event ID, event type, source, or RFC 3339 receiver time. IDs and sources are limited to 256 bytes, event JSON to 1 MiB, and pages to 500 events. IDs are indexed exactly as supplied. These limits and strict rejection differ from the existing Python OpenSearch writer and need parity review before replacement.

The [design contract](../../docs/design/2026-12-12-rust-local-event-store.md) records ownership, query behavior, and the remaining integration gates. The crate remains `0.0.0` until a package is qualified and released.
