# Exact search of local defensive events

The existing `LocalEventStore::search` queries indexed fields by exact value,
newest local SQLite sequence first. `LocalEventStore::open` can create or
migrate a database.
The existing `LocalEventReader` verifies a regular, existing schema 2 database
and opens it read-only, but exposes only `status` and `page`. The search command
must use that reader boundary so a query cannot create or migrate a database.

Add a typed `SearchField` with only `source`, `request_id` and `trace_id`. Add
`LocalEventReader::search` that validates a nonempty value of at most 256 bytes
and a 1 to 50 result limit before calling the existing indexed query. Add a
`search` action to `autobot-local-events` with `--field`, `--value`, optional
positive `--before`, and optional `--limit`. Its JSON envelope stays at schema
version 1 and returns `events`, `next_cursor` and `has_more`. The `status` and
`page` commands keep their existing behavior.

The query matches a stored label. `source` remains an unverified caller label.
Events retain their original JSON. Search preserves a stored `unverified`
provenance state and hostile text in `raw_data`. The sequence and cursor
belong to this local SQLite database. They do not equal the Python sensor's
receiver sequence. The command has no model, network call, target scan,
incident classification or response action.

A separate executable with its own SQLite statements was considered. It would
repeat the existing reader's admission checks and the store's pagination
rules. The typed reader method keeps one owner for both. Python's `scan`,
`timeline` and body-reference tools have no equivalent in this change.
