# AutoBot version history

## Unreleased

- Proposed local Rust event history: add an unreleased SQLite store for normalized AutoBot observations with deduplication, source-agnostic cursor queries, and preserved raw provenance. The writer requires a receiver timestamp and bounds IDs, payloads, and pages; this is stricter than the Python OpenSearch writer. No sensor, agent, Manul integration, or package release is included. PR link will be added when review opens.

- Proposed client compatibility fix ([#14](https://github.com/BitterSecurity/AutoBot/pull/14)): declare AutoBot's observation purpose via
  its installed role entry point, so clients do not require an attack scope for
  its read-only investigation graph. AutoBot retains its own middleware and
  sensor-only tools. Unknown roles keep the shared core's execution default.
  No package version or release is claimed by this source change.
