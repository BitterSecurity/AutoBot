# AutoBot version history

## Unreleased

- Proposed Rust local log normalization ([#27](https://github.com/BitterSecurity/AutoBot/pull/27)): adds a read-only event shape with deterministic file-instance identity, raw provenance, an explicit record-time or read-time label, and a one mebibyte serialized-event limit for the proposed local store. It does not start a sensor or establish Python receiver parity. No existing Python behavior changes.

- Proposed client compatibility fix ([#14](https://github.com/BitterSecurity/AutoBot/pull/14)): declare AutoBot's observation purpose via
  its installed role entry point, so clients do not require an attack scope for
  its read-only investigation graph. AutoBot retains its own middleware and
  sensor-only tools. Unknown roles keep the shared core's execution default.
  No package version or release is claimed by this source change.
