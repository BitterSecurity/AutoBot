# Rust local telemetry normalization verification

Source baseline: AutoBot `dc58dde83372f3223a734e5d39605e09ceff81ef`. Task branch: `feat/rust-local-telemetry-normalizer`.

| Gate | Result | Scope |
| --- | --- | --- |
| `cargo +1.100 fmt --manifest-path rust/autobot-local-telemetry/Cargo.toml -- --check` | Passed, exit 0 after source formatting. | Rust source formatting only. |
| `bash ~/.local/bin/with-build-slot cargo +1.100 test --offline --locked --manifest-path rust/autobot-local-telemetry/Cargo.toml` | Passed on final source, exit 0: 5 unit tests, 0 failures; doc tests 0. | Deterministic replay, rotation/offset and framed-hash identity, UTC record time, labelled read-time fallback, raw preservation, invalid/oversized input and untrusted body claims. |
| `bash ~/.local/bin/with-build-slot cargo +1.100 clippy --offline --locked --manifest-path rust/autobot-local-telemetry/Cargo.toml --all-targets -- -D warnings` | Passed, exit 0 on final source. | Affected Rust crate and tests. |
| Windows x64 `cargo +1.100.1 test --locked --manifest-path C:\Users\catow\AppData\Local\AutoBot\normalizer-source-20261213\Cargo.toml --lib` through the shared slot | Passed on final source, exit 0: 5 tests, 0 failures. The C: staged Rust source matched the worktree SHA-256 `db7b8e67ad005d437b518ce94f2ee149a1b7823df471365c43d57ca03648bf75` before execution. Native target: `C:\Users\catow\AppData\Local\AutoBot\build`. The 1,204,224-byte test executable SHA-256 is `89832ef8ed036d4f75b8e0e781f1c51d0913cef2adef304df7bf964c785a6bb7`; a matching copy is retained under `C:\Users\catow\AppData\Local\AutoBot\verified\autobot-local-telemetry-89832ef8.exe`. The prior task-owned test copy was removed after hash confirmation. | Native Windows Rust test of the pure normalizer. |

Before the serialized-size check, the focused `rejects_invalid_or_oversized_input` test exited 101. A 600,000-byte line returned `Ok(LocalLogEvent)` while the test expected `Err(EventTooLong)`. The same test then passed after the normalized event was capped at one mebibyte. A first attempted command with `--exact` selected zero tests; it was not counted as the red run.

This unit does not open a log file or run a sensor. It has not verified file identity supplied by a collector, event-store integration, Python receiver parity, a Manul desktop view, or an installed package. Those are separate gates before a local defensive service can be shown as connected.
