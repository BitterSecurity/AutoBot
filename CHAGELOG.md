# AutoBot version history

## Unreleased

- Proposed triage evidence classification ([PR #25](https://github.com/BitterSecurity/AutoBot/pull/25), [issue #24](https://github.com/BitterSecurity/AutoBot/issues/24)): a heuristic rule match now yields `matched_observation` with zero issue confidence rather than `true_positive`; an empty context says evidence is missing. `suspected_issue` is reserved for a later verification contract. This changes a pre-release wire value for consumers of heuristic verdicts; no verified finding or response action is added. [Design](docs/design/2026-12-12-triage-disposition.md) · [verification](docs/verification/triage-disposition-20261212.md).

- Proposed client compatibility fix ([#14](https://github.com/BitterSecurity/AutoBot/pull/14)): declare AutoBot's observation purpose via
  its installed role entry point, so clients do not require an attack scope for
  its read-only investigation graph. AutoBot retains its own middleware and
  sensor-only tools. Unknown roles keep the shared core's execution default.
  No package version or release is claimed by this source change.
