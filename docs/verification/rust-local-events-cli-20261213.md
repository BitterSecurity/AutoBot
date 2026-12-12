# Local event read CLI verification, 2026-12-13

Base: AutoBot origin/main `dc58dde83372f3223a734e5d39605e09ceff81ef`. Dependency: local merge of event store PR [#23](https://github.com/BitterSecurity/AutoBot/pull/23) at `6ad252317a6cc57dfc08ddde317661cc1bc42ea3`; the public PR was not merged for this task.

| Check | Actual result |
| --- | --- |
| New integration test before implementation | Failed to compile because `LocalEventReader` and the binary target were absent. |
| Linux `cargo test --all-targets` through shared build slot | Passed, 8 library and 4 CLI integration tests. |
| Linux `cargo clippy --all-targets -- -D warnings` through shared build slot | Passed, exit 0. |
| `cargo fmt --all -- --check` and `git diff --check` | Passed, exit 0. |
| Windows x64 `cargo +1.100.1 test --locked --all-targets` through shared build slot | Passed, 7 library and 4 CLI integration tests. Native target: `C:\Users\catow\AppData\Local\AutoBot\build`. |
| Native CLI invalid argument | `page --limit 0` exited 2. |

The subprocess integration test creates a version-2 database, writes three fixture events, closes the writer, and runs `status` and `page`. It parses JSON and checks counts, cursor, ordering, and page bound. It compares all database bytes, file length and modified time before and after; on Unix it also compares mode and inode. The directory file-name set is unchanged, so this DELETE-journal fixture created no sidecar. Missing and version-1 databases remain absent or byte-identical after rejected CLI reads. Non-SQLite files, forged version-2 schemas, symlinks on Unix, invalid and duplicate arguments are rejected.

The native source copy matched WSL source SHA-256 for `Cargo.toml` (`01B1A026D4369D19DC2A635F8E745B15ED84B79BF94530A6FA0D38E7E856B470`), `Cargo.lock` (`7D174122B4AF7647B32F698596CA6259F9DF838ACC60ACA5288DA26396A3209E`), `src/lib.rs` (`B6707E8152F721EEA1594F0721389D10FCE8B73F16C6EA0F87CEF701D0CAF04B`), CLI source (`2B2E98B1CED8994E790CBB424A6D1F26164DF6A96E4CBF0FE11545EB4F6E9465`), and integration test (`DFF9B327B881F274752CBB1B2B541438B0308F886D49D1F8F5F38D080BF15312`). The verified Windows CLI is `C:\Users\catow\AppData\Local\AutoBot\verified\autobot-local-events-read-cli.exe`, SHA-256 `1A22742A550AD93496FBD425220FE25E6DCDAD800FF5EDD57387459A716333B7`.

Limitations: Windows profile ACLs were not measured. The no-mutation proof covers the main SQLite file and sidecar file-name set in the closed-writer DELETE-journal fixture; active WAL sidecar metadata was not measured. No sensor or Manul integration is claimed. GitHub Actions were unavailable under the account spending limit, so results are local.
