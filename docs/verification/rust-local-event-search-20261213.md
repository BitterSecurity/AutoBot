# Local event search verification

Baseline: AutoBot origin/main `aa36d01b5b614e5fded8395d90ff98f08444751b`
in a separate task worktree. This change reads only local defensive history.

## Test-first signal

The actual SQLite CLI regression
`search_reads_exact_matches_newest_first_from_existing_sqlite` was committed
before production code as `0933f376148701ad62b9f5ecb240e2ff0946bd0c`.
It writes four events and asks the real CLI for exact request ID matches,
newest-first pagination, and unchanged unverified provenance and raw text.
The first focused run used
`bash /home/catow/.local/bin/with-build-slot --focused cargo test --locked
--manifest-path rust/autobot-local-events/Cargo.toml --test read_cli
search_reads_exact_matches_newest_first_from_existing_sqlite -- --nocapture`.
It exited 101 with 0 passed and 1 failed. The actual CLI returned
`expected status or page. Usage: autobot-local-events <status|page> ...`.
The failure measured the missing command rather than a mocked query.
With the typed reader and CLI present, the same focused command passed:
1 passed, 0 failed, 0.05 seconds. The output preserved the unverified
provenance and raw text while returning exact matches in descending local
sequence order.

## Gates

`bash /home/catow/.local/bin/with-build-slot cargo test --locked
--manifest-path rust/autobot-local-events/Cargo.toml` passed 8 library tests
and 6 CLI tests. The CLI tests use actual SQLite files and subprocesses.
They cover exact indexed source, request ID and trace ID matches, literal `%`,
newest-first order, positive `before` pagination, limits and invalid input,
old or forged schemas, Unix symlink refusal, preserved hostile raw text and
unverified provenance. Search leaves database bytes, size, modification time
and the parent directory entry set unchanged in the ordinary DELETE-journal
fixture. The tests do not claim concurrent WAL sidecar immutability.

`cargo clippy --locked --manifest-path rust/autobot-local-events/Cargo.toml
--all-targets -- -D warnings` passed through the shared build slot.
`cargo fmt --all -- --check` and `git diff --check` passed. C: had about
15 GiB free after these Linux gates, above the 5 GiB floor.

## Windows native gate

The source-only Windows stage matched the worktree SHA-256 for `Cargo.toml`
(`01b1a026...`), `Cargo.lock` (`7d174122...`), `src/lib.rs` (`2bb82107...`),
the CLI (`6c22dd61...`) and its integration test (`76671a82...`). Native
Windows x64 Rust 1.100.1 used the shared target
`C:\Users\catow\AppData\Local\AutoBot\build`. `cargo test --locked --all-targets`
passed 7 library and 6 real CLI tests. The eighth Linux library test is Unix
specific. Clippy `--all-targets -- -D warnings` and the CLI build exited 0.

The built CLI is 2,314,240 bytes with SHA-256
`43fa3aed8c5488847fac06a73ddb16ad4e209879bde114b70882bb291c148716`.
A matching copy is retained at
`C:\Users\catow\AppData\Local\AutoBot\verified\autobot-local-events-43fa3aed.exe`.
C: free space was 16,013,905,920 bytes before and 15,997,087,744 bytes
afterward, above the 5 GiB floor. The disposable source stage was removed.
The superseded `autobot-local-events-read-cli.exe` copy was removed after its
recorded hash and inactive process state were checked; its prior verification
record remains in the repo.

## Integration with the local follower and rule view

The branch includes AutoBot #33 head `4f84ed4a` after merged #32 main
`0119125b`. The merge changed only `CHAGELOG.md` by hand. It keeps #34 and
#33 proposed, and records #32 and #31 as merged. There is one entry for each
PR. The #34 diff against #33 contains seven #34-owned files: the change
history, design, verification, README, library, CLI, and CLI tests.

The `rust/autobot-local-events` subtree matches the reviewed #34 head
`2fecd91c`. The follower source and tests match #33 head `4f84ed4a`, and the
rule-view source and tests match merged #32 main `0119125b`. `git diff
--cached --quiet` returned 0 for each comparison before the merge commit.
At the combined tree, `cargo test --locked --manifest-path
rust/autobot-local-events/Cargo.toml` passed 8 library and 6 real CLI tests
through the shared build slot. `cargo fmt --all --manifest-path
rust/autobot-local-events/Cargo.toml -- --check` and `git diff --check`
passed. The prior native Windows checks apply to byte-identical #34 source;
the combined branch has no new Windows package result.
`cargo clippy --locked --manifest-path rust/autobot-local-events/Cargo.toml
--all-targets -- -D warnings` also passed at the combined tree.

## Review and limits

Independent read-only review returned `PASS+NOTES` with no new blocking
finding and zero comments or lint suppressions to remove. The existing
reader's path preflight/open race and concurrent WAL sidecar behavior remain
outside this exact-search unit. No source authorization, Python sensor
receiver sequence, installed profile ACL, agent, model, network sensor or
package release is claimed.
