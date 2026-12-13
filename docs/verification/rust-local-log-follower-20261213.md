# Rust local log follower verification

Baseline: AutoBot remote `main` `aa36d01b5b614e5fded8395d90ff98f08444751b` in an
isolated worktree. The command is local defensive telemetry only.

## Test-first signal

The real CLI regression `follow_reads_new_complete_lines_stops_and_resumes_from_checkpoint`
was committed first as `50a313aceb93443064a64477e040f68d4dfcac13`. It used an
actual temporary log, event SQLite database and checkpoint database. Running
`bash /home/catow/.local/bin/with-build-slot --focused cargo test --locked
--manifest-path rust/autobot-local-blue-pipeline/Cargo.toml --test
log_import_cli follow_reads_new_complete_lines_stops_and_resumes_from_checkpoint
-- --nocapture` exited 101 with `follower exited before 1 events: exit status:
2: unknown or duplicate option`; 0 passed, 1 failed. This measured the
missing follow mode, not a mocked scheduler.

## Implementation signal

With the Rust follow implementation present, the identical focused command
passed: 1 passed, 0 failed, 0.21 seconds. The event store held two observations
after append and stop, the checkpoint held byte offset 16, and a one-shot
restart observed zero additional lines. The test asserts exactly two stdout
lifecycle receipts.

## Linux package gates

After adding follow-only regular-file checks and a nonblocking Unix source
open, `bash /home/catow/.local/bin/with-build-slot cargo test --locked
--manifest-path rust/autobot-local-blue-pipeline/Cargo.toml` passed: 4 library
tests and 15 real CLI tests, with zero failures. The CLI cases cover source
replacement, truncation, invalid intervals, EOF, bounded lifecycle output and
a FIFO input rejected before database creation. The affected package's
`cargo clippy --locked --manifest-path rust/autobot-local-blue-pipeline/Cargo.toml
--lib --bin autobot-local-log-import --test log_import_cli -- -D warnings`
passed through the shared slot. `cargo fmt --check` and `git diff --check`
passed. The C: volume had 17 GiB free at the last Linux gate, above the 5 GiB
floor.

## Remaining gates

Pending: native Windows CLI fixture, executable hash, target path and profile
ACL check. A mapped Windows drive can still reach remote storage; the prefix
check cannot prove physical locality. No installed sensor, agent, Manul
integration, source trust or package release is claimed.
