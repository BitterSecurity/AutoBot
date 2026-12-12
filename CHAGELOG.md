# AutoBot version history

## Unreleased

- Proposed Rust local log reader ([#28](https://github.com/BitterSecurity/AutoBot/pull/28)): reads bounded complete UTF-8 lines from a caller-opened file and returns stable byte offsets with an explicit cursor. Replacement, truncation, invalid encoding and oversized input are reported instead of silently becoming continuous evidence. It does not start a sensor, authorize a source or change the Python runtime.

- Proposed client compatibility fix ([#14](https://github.com/BitterSecurity/AutoBot/pull/14)): declare AutoBot's observation purpose via
  its installed role entry point, so clients do not require an attack scope for
  its read-only investigation graph. AutoBot retains its own middleware and
  sensor-only tools. Unknown roles keep the shared core's execution default.
  No package version or release is claimed by this source change.
