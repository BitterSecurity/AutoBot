# AutoBot version history

## Unreleased

- Proposed Rust Blue triage projection ([PR #26](https://github.com/BitterSecurity/AutoBot/pull/26)): add an unreleased Rust crate with numeric OCSF severity and response-grade contracts, read-only heuristic verdicts, and Python-recorded parity fixtures. A rule hit remains `matched_observation` with zero issue confidence, consistent with the merged [Python correction #25](https://github.com/BitterSecurity/AutoBot/pull/25). No agent, sensor, verified issue, response execution, or package release is included. [Design](docs/design/2026-12-12-rust-blue-triage.md) · [verification](docs/verification/rust-blue-triage-20261212.md).
- Proposed triage evidence classification ([PR #25](https://github.com/BitterSecurity/AutoBot/pull/25), [issue #24](https://github.com/BitterSecurity/AutoBot/issues/24)): a heuristic rule match now yields `matched_observation` with zero issue confidence rather than `true_positive`; an empty context says evidence is missing. `suspected_issue` is reserved for a later verification contract. This changes a pre-release wire value for consumers of heuristic verdicts; no verified finding or response action is added. [Design](docs/design/2026-12-12-triage-disposition.md) · [verification](docs/verification/triage-disposition-20261212.md).
- Proposed local Rust event history ([#23](https://github.com/BitterSecurity/AutoBot/pull/23)): add an unreleased SQLite store for normalized AutoBot observations with deduplication, source-agnostic cursor queries, separate local receipt time, and preserved raw provenance. The draft version 1 database migrates to version 2 without inventing receipt times for old rows. The writer requires an observation timestamp and bounds IDs, payloads, and pages; this is stricter than the Python OpenSearch writer. No sensor, agent, Manul integration, or package release is included.
- Proposed Rust Blue sensor foundation ([#22](https://github.com/BitterSecurity/AutoBot/pull/22)): add a read-only `autobot-blue` crate that compiles local JSONL detection rules and evaluates structured events without Python or dynamic condition execution. It rejects malformed rules at load time; this is a compatibility change from the Python loader's skip-on-error behavior. No monitor, agent, incident persistence or release is included.

- Proposed client compatibility fix ([#14](https://github.com/BitterSecurity/AutoBot/pull/14)): declare AutoBot's observation purpose via
  its installed role entry point, so clients do not require an attack scope for
  its read-only investigation graph. AutoBot retains its own middleware and
  sensor-only tools. Unknown roles keep the shared core's execution default.
  No package version or release is claimed by this source change.
