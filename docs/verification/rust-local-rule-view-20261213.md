# Local rule candidate view verification, 2026-12-13

This task branch started from fetched AutoBot `origin/main` `dc58dde83372f3223a734e5d39605e09ceff81ef` and locally integrated Rust Blue #22 and local event reader #30/#23 for testing. It now includes public `main` `aa36d01b5b614e5fded8395d90ff98f08444751b`, where those dependencies and one-shot log import #31 are merged. The rule candidate view #32 remains proposed; no package release is claimed.

Linux commands from the task worktree:

- `cargo fmt --manifest-path rust/autobot-local-rule-view/Cargo.toml --all -- --check`: exit 0.
- `bash /home/catow/.local/bin/with-build-slot cargo test --manifest-path rust/autobot-local-rule-view/Cargo.toml --locked --all-targets`: exit 0, four subprocess integration tests passed.
- `bash /home/catow/.local/bin/with-build-slot cargo clippy --manifest-path rust/autobot-local-rule-view/Cargo.toml --locked --all-targets -- -D warnings`: exit 0.
- `bash /home/catow/.local/bin/with-build-slot cargo build --manifest-path rust/autobot-local-rule-view/Cargo.toml --locked`: exit 0.

After merging public `main` `aa36d01b5b614e5fded8395d90ff98f08444751b`, the same four Linux integration tests, Clippy with `-D warnings`, and build all passed again at commit `d662dae5a57e839fc19f9aaab60e44725ab93c10`. The combined local log is `/home/catow/.local/state/autobot/rust-local-rule-observation-view-20261213/linux-current-main.log`; `cargo fmt --check` and `git diff --check` also exited 0.

Native Windows Rust `1.100.1-x86_64-pc-windows-msvc` used the current source files staged at `C:\Users\catow\AppData\Local\AutoBot\qa-rule-view-20261213` and the shared target `C:\Users\catow\AppData\Local\AutoBot\build`. The shared build slot ran `cargo +1.100.1 test --locked --all-targets`, `clippy --locked --all-targets -- -D warnings`, and `build --locked`; all exited 0. The same four integration tests passed on Windows. The native artifact is `C:\Users\catow\AppData\Local\AutoBot\build\debug\autobot-local-rule-view.exe`, SHA-256 `00783169df5b0ac7ef93666ce7e029bb811c90198a087bd628c4b9c2ea2b1fa5`. C: free space changed from 17,369,563,136 to 17,366,560,768 bytes, above the 5 GiB floor. Staged `src/main.rs`, `tests/cli.rs`, and `Cargo.lock` SHA-256 hashes matched the worktree (`ac41d507…`, `a9072188…`, `6efb632e…`). The previous `824c8ea2…` executable measured an earlier `main.rs` (`3504a482…`) and is superseded by this current-source result. The full local command log is `/home/catow/.local/state/autobot/rust-local-rule-observation-view-20261213/native-current-source.log`.

The task-owned Windows staging directory was removed after the binary hash was recorded; the verified native artifact and shared target were retained.

Independent pstack no-comments review found no new Rust comments, lint suppressions, or required deletions. GitHub Actions status is separate from these measured local results.

The tests invoke the built CLI with a real schema-2 SQLite fixture and JSONL file. They cover matching and nonmatching events, cursor and `has_more`, preserved source-supplied observation time, missing and malformed rules/database, corrupt stored JSON, duplicate and excessive bounds, match-count and output-byte rejection, no partial stdout on errors, and unchanged database bytes, modification time and directory entries for a closed-writer DELETE-journal fixture. They do not establish live WAL sidecar immutability, Windows directory ACL privacy, source authenticity, Python rule parity, Manul UI behavior, or packaged release behavior.
