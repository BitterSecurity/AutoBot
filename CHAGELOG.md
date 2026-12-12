# AutoBot version history

## Unreleased

- Proposed one-shot local log import CLI ([#31](https://github.com/BitterSecurity/AutoBot/pull/31); depends on [#29](https://github.com/BitterSecurity/AutoBot/pull/29)): read a bounded page from an explicitly chosen local log into AutoBot's SQLite event history, then save a separate durable source checkpoint. It rejects log/event/checkpoint file aliases before database writes and rejects a replaced event database before schema migration. The checkpoint binds the source path and event database file identity. Replay deduplicates events after a stop between event and checkpoint commits. The command does not poll, run a sensor or agent, classify an incident, attest the log source or connect Manul. Windows profile ACLs and live source grants remain unverified. No package release is claimed.

- Proposed local Rust Blue pipeline ([#29](https://github.com/BitterSecurity/AutoBot/pull/29); depends on [#23](https://github.com/BitterSecurity/AutoBot/pull/23), [#27](https://github.com/BitterSecurity/AutoBot/pull/27), and [#28](https://github.com/BitterSecurity/AutoBot/pull/28)): combine bounded file reading, normalization and SQLite append in one caller-owned page operation. The next cursor is returned only after append; duplicate replay is reported without claiming a verified incident. No sensor service, agent, source authorization, Python parity or Manul integration is included.

- Proposed local Rust event history ([#23](https://github.com/BitterSecurity/AutoBot/pull/23)): add an unreleased SQLite store for normalized AutoBot observations with deduplication, source-agnostic cursor queries, separate local receipt time, and preserved raw provenance. The draft version 1 database migrates to version 2 without inventing receipt times for old rows. The writer requires an observation timestamp and bounds IDs, payloads, and pages; this is stricter than the Python OpenSearch writer. No sensor, agent, Manul integration, or package release is included.

- Proposed Rust local log normalization ([#27](https://github.com/BitterSecurity/AutoBot/pull/27)): adds a read-only event shape with deterministic file-instance identity, raw provenance, an explicit record-time or read-time label, and a one mebibyte serialized-event limit for the proposed local store. It does not start a sensor or establish Python receiver parity. No existing Python behavior changes.

- Proposed Rust local log reader ([#28](https://github.com/BitterSecurity/AutoBot/pull/28)): reads bounded complete UTF-8 lines from a caller-opened file and returns stable byte offsets with an explicit cursor. Replacement, truncation, invalid encoding and oversized input are reported instead of silently becoming continuous evidence. It does not start a sensor, authorize a source or change the Python runtime.

- Proposed client compatibility fix ([#14](https://github.com/BitterSecurity/AutoBot/pull/14)): declare AutoBot's observation purpose via
  its installed role entry point, so clients do not require an attack scope for
  its read-only investigation graph. AutoBot retains its own middleware and
  sensor-only tools. Unknown roles keep the shared core's execution default.
  No package version or release is claimed by this source change.
