# Rust local incident journal verification

Source branch: `feat/rust-local-incident-journal`, based on fetched AutoBot
`origin/main` `0119125b94aec630419c7c2f8197a38369574519` on 2026-12-13.
Final tested source: `42fb7b7ed53583f8fe681969bd0e6a9666aec95f`.
The journal is not a sensor, incident monitor, investigation agent or release.

| Gate | Result |
| --- | --- |
| Rust source formatting and diff | `cargo +1.100 fmt --manifest-path rust/autobot-local-blue-pipeline/Cargo.toml -- --check` and `git diff --check` exited 0 after the junction fix. |
| Independent source review | Initial `3f3ede35` review found a replay bug. A separate reviewer checked fixed head `902b125` and reported static PASS+NOTES. A new reviewer checked the Windows ancestor-junction correction after the red and green native runs and reported PASS: both writer and reader walk the complete parent chain; Unix code is unchanged. The reviewer identified the remaining same-user path-swap race and mapped-drive limit. |
| Focused Linux Rust tests | At `95fa42f`, `bash /home/catow/.local/bin/with-build-slot --focused cargo +1.100 test --manifest-path rust/autobot-local-blue-pipeline/Cargo.toml --lib incident_journal` passed 7/7, exit 0, including no-progress replay. After the junction correction, the full affected crate tests below passed at `42fb7b7`. |
| Linux full affected crate | `bash /home/catow/.local/bin/with-build-slot cargo +1.100 test --offline --locked --manifest-path rust/autobot-local-blue-pipeline/Cargo.toml --all-targets` passed 11 library and 10 CLI integration tests, exit 0 at `42fb7b7`. The same slot ran Clippy with `--all-targets -- -D warnings`, exit 0. |
| Native Windows red and green | The native test source was staged on C: with all 23 tracked source files matching the worktree hashes before and after the final run. An initial `--exact` filter selected zero tests and was discarded as evidence. At red commit `247db232`, `cargo +1.100.1 test --locked --lib journal_rejects_a_reparse_ancestor_before_read_or_create -- --nocapture` failed 1/1, exit 101: the read-only reader accepted `junction/nested/existing.sqlite3`. The same test passed 1/1, exit 0 after the fix. The full native `cargo +1.100.1 test --locked --lib` passed 13/13, exit 0 at `42fb7b7`, including plain-drive prefix and real junction rejection. All native Cargo invocations used the shared build slot and `C:\Users\catow\AppData\Local\AutoBot\build`; the task-owned staged source was `C:\Users\catow\AppData\Local\AutoBot\qa-incident-journal-20261213`. |
| Native artifact | The current native test executable is `C:\Users\catow\AppData\Local\AutoBot\build\debug\build\autobot-local-blue-pipeline\ccfb301d2e50574b\out\autobot_local_blue_pipeline-ccfb301d2e50574b.exe`. A byte-identical copy is retained at `C:\Users\catow\AppData\Local\AutoBot\verified\autobot-local-blue-pipeline-4498a7d7.exe`, SHA-256 `4498a7d7e50a76841f3f94ac3cc6bfdc312e9bd44782a79b7af107c1cc209719`, 3,480,576 bytes. Staged `incident_journal.rs` SHA-256 was `c8d5579086c107266e03c13a7b9c6e8ef5ecfdda8a5c7c898e5d5b3bf9e74b97`; staged `Cargo.lock` was `ee3e37922b3bcca3678679bb10275a014c38f4819f745e12b18d33de4c92135b`. |
| Live source, agent and installed desktop | Not in this unit. This module accepts a caller-supplied event-store identity and evidence digest; it does not verify either. |

The tests cover page replay and restart, decision persistence and idempotent
retry, competing stale decisions, changed event-store binding, conflicting or
omitted replay, cursor non-advancement on invalid input, no-progress poll and
read-only reopening. The Windows junction fixture rejects a stable nested
reparse path before read or creation. It does not prove an atomic file open,
private Windows profile ACLs, a nonremote mapped drive, a trusted event source,
or a running defensive agent. GitHub Actions were unavailable due to the
account spending limit; these are local measurements.
