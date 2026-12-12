# Local event read interface

The CLI is a local defensive observation viewer for a future Manul adapter. It depends on the unreleased SQLite event store in [#23](https://github.com/BitterSecurity/AutoBot/pull/23). No sensor, agent, network server, or target operation is included.

`LocalEventReader` owns a SQLite connection opened with `SQLITE_OPEN_READ_ONLY`. It is a distinct public type with only `latest_seq`, bounded `page`, `metrics`, and `status` methods. It forwards these to the existing store's query logic without exposing `append`. Opening checks that the path is an existing regular SQLite file, rejects symlinks and Windows reparse points, checks the Unix parent directory is private, requires `user_version = 2`, and prepares queries against required event and counter columns. It never calls the writer's create, chmod, or migration path.

`status --db PATH` emits retained event counts and sequence bounds. `page --db PATH [--after N] [--limit N]` emits up to 50 events in ascending sequence order, with the existing cursor semantics. JSON uses `schema_version: 1` for the CLI response contract; this differs from SQLite schema version 2. Invalid options exit 2, database and query failures exit 1, and success exits 0. `status` emits no per-source map, so its JSON size does not grow with source cardinality. Event bodies remain caller-supplied and may contain arbitrary values; the interface does not attest source trust.

The caller selects and protects the database path. Unix private-parent checks apply without chmod. Native Windows ACL verification and active WAL sidecar immutability are outside this interface's current proof. SQLite can access WAL sidecars while reading a live WAL database; callers must not infer sidecar immutability from the main-file test.
