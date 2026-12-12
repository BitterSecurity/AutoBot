# Rust local event store verification, 2026-12-12

Source baseline: AutoBot `dc58dde8`, isolated branch `feat/rust-local-event-store`.

| Check | Result |
| --- | --- |
| `cargo +1.100 metadata --no-deps` | Passed; the standalone crate manifest resolves. |
| `cargo +1.100 fmt --all -- --check` | Passed. |
| `git diff --check` | Passed. |
| `bash /home/catow/.local/bin/with-build-slot --focused cargo +1.100 test --locked -p autobot-local-events --lib` | Deferred with exit 75 before compilation: Windows C: 2.4 GiB free against the 5 GiB focused-build floor; WSL reported 773.9 GiB free. Ubuntu's VHDX resides on C:, so WSL free space is not independent host headroom. |
| `cargo fmt --all --check` after receipt-time correction | Passed. |
| `cargo metadata --offline --locked --no-deps --format-version 1` after receipt-time correction | Passed; the manifest and lockfile remain consistent. |
| `bash /home/catow/.local/bin/with-build-slot cargo test --locked` after receipt-time correction | Deferred with exit 75 before compilation: Windows C: 2.4 GiB free against the 5 GiB full-build floor; WSL reported 773.8 GiB free. |
| `bash /home/catow/.local/bin/with-build-slot --focused cargo test --manifest-path rust/autobot-local-events/Cargo.toml --locked -p autobot-local-events` on 2026-12-13 | First execution compiled but failed all 8 tests because `tempfile::tempdir()` created 0755 directories under umask 0022 while the store requires a private parent. The test fixture now requests 0700; the same command passed all 8 tests and doc tests. |
| `bash /home/catow/.local/bin/with-build-slot cargo clippy --manifest-path rust/autobot-local-events/Cargo.toml --locked -p autobot-local-events --all-targets -- -D warnings` on 2026-12-13 | Passed with exit 0. |
| `cargo fmt --manifest-path rust/autobot-local-events/Cargo.toml --check` on 2026-12-13 | Passed with exit 0. |
| Windows x64 `cargo +1.100.1 test --manifest-path rust/autobot-local-events/Cargo.toml --locked -p autobot-local-events` through the shared slot on 2026-12-13 | Passed, exit 0: 7 Windows tests passed. The current executable under `C:\Users\catow\AppData\Local\AutoBot\build` is `debug\build\autobot-local-events\2a369849f696f523\out\autobot_local_events-2a369849f696f523.exe` (3,236,352 bytes, SHA-256 `5855503b301962f35869e1309e05bf8dcffdb8af3821cbb7b2c1d91610b73449`). |

Static review found that `last_received_at` had been derived from the event's observation time. The store now records receipt time on insert and tests a delayed observation. Independent review then found a version 1 database compatibility gap; the store now migrates to version 2, leaves old receipt times unknown, and tests reopen after migration. Linux and Windows Rust tests exercise the SQLite round trip and migration. Windows profile ACL ownership, a running sensor, and Manul integration remain unverified because this crate does not own those callers.
