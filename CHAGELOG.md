# AutoBot version history

## Unreleased

- Proposed Rust Blue triage projection ([PR #26](https://github.com/BitterSecurity/AutoBot/pull/26)): add an unreleased Rust crate with numeric OCSF severity and response-grade contracts, read-only heuristic verdicts, and Python-recorded parity fixtures. A rule hit remains `matched_observation` with zero issue confidence, dependent on the proposed [Python correction #25](https://github.com/BitterSecurity/AutoBot/pull/25). The README now identifies the existing Apache-2.0 repository license. No agent, sensor, verified issue, response execution, or package release is included. [Design](docs/design/2026-12-12-rust-blue-triage.md) · [verification](docs/verification/rust-blue-triage-20261212.md).

- Proposed client compatibility fix ([#14](https://github.com/BitterSecurity/AutoBot/pull/14)): declare AutoBot's observation purpose via
  its installed role entry point, so clients do not require an attack scope for
  its read-only investigation graph. AutoBot retains its own middleware and
  sensor-only tools. Unknown roles keep the shared core's execution default.
  No package version or release is claimed by this source change.
