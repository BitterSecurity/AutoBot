# Rust Blue triage verification, 2026-12-12

Source branch `feat/rust-blue-triage` starts from AutoBot `dc58dde8`; [PR #26](https://github.com/BitterSecurity/AutoBot/pull/26). Python parity reference: proposed triage correction `78832b7` in [PR #25](https://github.com/BitterSecurity/AutoBot/pull/25), with Decepticon Core checkout `75e3f1dd`.

The fixture was captured by Python 3.13.7 with `uv run --no-project`, Pydantic 2.14.4, and `HeuristicTriage.assess(...).model_dump(mode="json")`. The three expected verdicts include a matched observation with source severity 4, a no-evidence review with severity 0, and a blank rule-name fallback. The Rust parity test passed against these recorded verdicts.

| Check | Result |
| --- | --- |
| `cargo generate-lockfile --offline` | Passed; 14 packages locked after adding ordered cluster storage. |
| `cargo fmt --all --check` | Passed. |
| `cargo metadata --offline --locked --no-deps --format-version 1` | Passed. |
| `git diff --check` | Passed. |
| `bash /home/catow/.local/bin/with-build-slot --focused cargo test --manifest-path rust/autobot-triage/Cargo.toml --locked --offline -p autobot-triage` | Deferred before compilation, exit 75: Windows C: 2.5 GiB free versus 5 GiB required; WSL 773.6 GiB. |
| Same focused Rust test without `--offline` on 2026-12-13 | Passed, exit 0: 4 Linux tests and doc tests. The fixture assertion compared the full JSON verdict to the Python-recorded cases. |
| `bash /home/catow/.local/bin/with-build-slot cargo clippy --manifest-path rust/autobot-triage/Cargo.toml --locked -p autobot-triage --all-targets -- -D warnings` on 2026-12-13 | Passed, exit 0. |
| Windows x64 `cargo +1.100.1 test --manifest-path rust/autobot-triage/Cargo.toml --locked -p autobot-triage` through the shared slot on 2026-12-13 | Passed, exit 0: 4 Windows tests and doc tests. The current executable under `C:\Users\catow\AppData\Local\AutoBot\build` is `debug\build\autobot-triage\0ceb39f0a33cf7b4\out\autobot_triage-0ceb39f0a33cf7b4.exe` (1,296,384 bytes, SHA-256 `f42a2ebed4566cdc0d34b269d12c755865ba90f85e1d1b8066c3c6d43200b845`). |

An earlier focused invocation omitted `-p autobot-triage` and exited 2 during argument validation; it ran no tests. The table shows the corrected command.

The Rust fixture test includes a full verdict JSON round trip over three Python-recorded cases. It also rejects unknown numeric severity and response grades, numeric strings, and integral floats. This establishes parity for those cases, not for every Python triage path. A Manul flow, live AutoBot sensor, and installed AutoBot runtime remain unverified and outside this read-only projection unit.
