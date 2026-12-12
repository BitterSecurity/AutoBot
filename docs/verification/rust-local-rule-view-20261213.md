# Local rule candidate view verification, 2026-12-13

This task branch started from fetched AutoBot `origin/main` `dc58dde83372f3223a734e5d39605e09ceff81ef` and locally integrated Rust Blue #22 and local event reader #30/#23 for testing. It now includes public `main` `aa36d01b5b614e5fded8395d90ff98f08444751b`, where those dependencies and one-shot log import #31 are merged. The rule candidate view #32 remains proposed; no package release is claimed.

Linux commands from the task worktree:

- `cargo fmt --manifest-path rust/autobot-local-rule-view/Cargo.toml --all -- --check`: exit 0.
- `bash /home/catow/.local/bin/with-build-slot cargo test --manifest-path rust/autobot-local-rule-view/Cargo.toml --locked --all-targets`: exit 0, four subprocess integration tests passed.
- `bash /home/catow/.local/bin/with-build-slot cargo clippy --manifest-path rust/autobot-local-rule-view/Cargo.toml --locked --all-targets -- -D warnings`: exit 0.
- `bash /home/catow/.local/bin/with-build-slot cargo build --manifest-path rust/autobot-local-rule-view/Cargo.toml --locked`: exit 0.

Native Windows Rust `1.100.1-x86_64-pc-windows-msvc` used the same source files staged at `C:\Users\catow\AppData\Local\AutoBot\qa-rule-view-20261213` and the shared target `C:\Users\catow\AppData\Local\AutoBot\build`. The shared build slot ran `cargo +1.100.1 test --locked --all-targets`, `clippy --locked --all-targets -- -D warnings`, and `build --locked`; all exited 0. The same four integration tests passed on Windows. The native artifact is `C:\Users\catow\AppData\Local\AutoBot\build\debug\autobot-local-rule-view.exe`, SHA-256 `824C8EA2898B5A241104979E4EC6F4AA430873AF77FF4B9003A1E30AE987EE1D`. C: free space after the run was 29.75 GiB. Staged `src/main.rs`, `tests/cli.rs`, and `Cargo.lock` SHA-256 hashes matched the worktree (`3504a482…`, `a9072188…`, `6efb632e…`).

The task-owned Windows staging directory was removed after the binary hash was recorded; the verified native artifact and shared target were retained.

The tests invoke the built CLI with a real schema-2 SQLite fixture and JSONL file. They cover matching and nonmatching events, cursor and `has_more`, preserved source-supplied observation time, missing and malformed rules/database, corrupt stored JSON, duplicate and excessive bounds, match-count and output-byte rejection, no partial stdout on errors, and unchanged database bytes, modification time and directory entries for a closed-writer DELETE-journal fixture. They do not establish live WAL sidecar immutability, Windows directory ACL privacy, source authenticity, Python rule parity, Manul UI behavior, or packaged release behavior.
