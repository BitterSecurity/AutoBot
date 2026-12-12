# Rust local Blue pipeline verification

At the original measurement, AutoBot main was `dc58dde83372f3223a734e5d39605e09ceff81ef`; the local integration branch staged separate #23, #27 and #28 changes before they merged. During later merge preparation, those dependencies reached main `1944eea737e8a6ceddecae590e25515f0e9259be`. The updated candidate's diff against that main contains only the seven #29 files, and its focused Linux tests passed 4/4 again.

| Gate | Result | Scope |
| --- | --- | --- |
| Focused red test before `ingest_page` implementation | Exit 101: `file_to_sqlite_reopen_and_deterministic_replay` returned `Read(InvalidLimit)` for a valid page. | Demonstrated the missing integration behavior. |
| `bash ~/.local/bin/with-build-slot --focused cargo +1.100 test --offline --locked --manifest-path rust/autobot-local-blue-pipeline/Cargo.toml --lib` | Passed after implementation: 4/4 tests. | Actual local file to SQLite reopen, deterministic duplicate replay, incomplete-line append, no partial batch on normalization failure, and explicit truncation/replacement. |
| `cargo +1.100 fmt --manifest-path rust/autobot-local-blue-pipeline/Cargo.toml -- --check` | Passed, exit 0. | Affected Rust formatting. |
| `bash ~/.local/bin/with-build-slot cargo +1.100 clippy --offline --locked --manifest-path rust/autobot-local-blue-pipeline/Cargo.toml --all-targets -- -D warnings` | Passed, exit 0. | Affected crate and tests. |
| `bash ~/.local/bin/with-build-slot cargo +1.100 test --offline --locked --manifest-path rust/autobot-local-blue-pipeline/Cargo.toml` | Passed: 4 unit tests, 0 doc tests, exit 0. | Current Linux source, including dependency crates via path dependencies. |
| Native Windows Rust 1.100.1 `cargo test --locked --lib` through shared build slot | Passed: 4/4 tests, exit 0, target `C:\\Users\\catow\\AppData\\Local\\AutoBot\\build`. The task-owned staged source and lockfile matched the worktree SHA-256 `7bc12844879c5c143d60432d8ba465ad39650a6dea1131c9f93482b91ddd80f1` and `88f00ca7560f1d477f232a1e7319b958c2363327aa794763f00e208110519e67`. The 3,305,984-byte test executable SHA-256 is `e5ff2ca2805483f918a96fc729ec404ef52e49e878df07fad121dcd35bc6ab04`; a matching copy is retained at `C:\\Users\\catow\\AppData\\Local\\AutoBot\\verified\\autobot-local-blue-pipeline-e5ff2ca2.exe`. | Native file reader, normalizer and SQLite interaction against a real test file and database. |

The tests use temporary caller-owned file and database paths. They do not qualify an installed AutoBot sensor, private Windows profile ACL, durable cursor, Python parity, running agent, Decepticon connection, or Manul desktop UI. GitHub Actions are unavailable because of the account spending limit; these are local measurements.
