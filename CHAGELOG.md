# AutoBot version history

## Unreleased

- Proposed local Rust rule candidate view ([#32](https://github.com/BitterSecurity/AutoBot/pull/32)): add a bounded read-only CLI that evaluates explicit JSONL rules against existing local event history and returns paged, unverified candidate metadata. It does not claim incidents, source trust or Python parity, and does not start a sensor or response action. No package release is claimed.

- Proposed Rust Blue sensor foundation ([#22](https://github.com/BitterSecurity/AutoBot/pull/22)): add a read-only `autobot-blue` crate that compiles local JSONL detection rules and evaluates structured events without Python or dynamic condition execution. It rejects malformed rules at load time; this is a compatibility change from the Python loader's skip-on-error behavior. No monitor, agent, incident persistence or release is included.
- Proposed local event reader CLI ([#30](https://github.com/BitterSecurity/AutoBot/pull/30); depends on [#23](https://github.com/BitterSecurity/AutoBot/pull/23)): add an existing-file, read-only Rust view and `status`/`page` JSON commands for local defensive event history. The CLI does not start a sensor or attest source trust. It requires schema version 2 and does not create or migrate a database. Windows profile ACLs and live WAL sidecar behavior remain the caller's responsibility. No package release is claimed.

- Proposed local Rust event history ([#23](https://github.com/BitterSecurity/AutoBot/pull/23)): add an unreleased SQLite store for normalized AutoBot observations with deduplication, source-agnostic cursor queries, separate local receipt time, and preserved raw provenance. The draft version 1 database migrates to version 2 without inventing receipt times for old rows. The writer requires an observation timestamp and bounds IDs, payloads, and pages; this is stricter than the Python OpenSearch writer. No sensor, agent, Manul integration, or package release is included.

- Proposed client compatibility fix ([#14](https://github.com/BitterSecurity/AutoBot/pull/14)): declare AutoBot's observation purpose via
  its installed role entry point, so clients do not require an attack scope for
  its read-only investigation graph. AutoBot retains its own middleware and
  sensor-only tools. Unknown roles keep the shared core's execution default.
  No package version or release is claimed by this source change.
