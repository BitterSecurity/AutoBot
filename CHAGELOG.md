# AutoBot version history

## Unreleased

- Proposed Rust Blue sensor foundation ([#22](https://github.com/BitterSecurity/AutoBot/pull/22)): add a read-only `autobot-blue` crate that compiles local JSONL detection rules and evaluates structured events without Python or dynamic condition execution. It rejects malformed rules at load time; this is a compatibility change from the Python loader's skip-on-error behavior. No monitor, agent, incident persistence or release is included.

- Proposed client compatibility fix ([#14](https://github.com/BitterSecurity/AutoBot/pull/14)): declare AutoBot's observation purpose via
  its installed role entry point, so clients do not require an attack scope for
  its read-only investigation graph. AutoBot retains its own middleware and
  sensor-only tools. Unknown roles keep the shared core's execution default.
  No package version or release is claimed by this source change.
