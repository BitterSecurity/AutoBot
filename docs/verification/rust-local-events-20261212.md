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

Static review found that `last_received_at` had been derived from the event's observation time. The draft now records receipt time on insert and tests a delayed observation. Independent review then found a version 1 database compatibility gap; the draft now migrates to version 2, leaves old receipt times unknown, and tests reopen after migration. These corrections have not compiled yet. No local SQLite round trip or Manul integration is claimed. Retry the affected test and Clippy after measured C: recovery, then inspect the database file across reopen and update this record before opening a ready PR.
