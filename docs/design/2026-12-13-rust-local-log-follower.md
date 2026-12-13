# Explicit local log follow mode

The Rust `autobot-local-log-import` command already reads one bounded page of
an explicitly supplied local log, appends normalized observations to a local
SQLite event store, and then saves a separate source checkpoint. A caller can
repeat it, but there is no process with an explicit start and stop lifecycle.

Two shapes were considered. A second executable could launch the one-shot CLI
each interval. That would add executable identity, subprocess cancellation and
output plumbing to a path that already has the required file and checkpoint
checks. This change keeps one importer and adds an opt-in `Follow` mode. The
default `Once` mode and its JSON response stay compatible.

`Follow` takes a bounded 100–60,000 ms interval. It runs the existing import
operation once, then waits for the interval or a `stop` line or EOF on standard
input. One tick reads no more than the existing 1–128 complete-line page and
waits even when more lines remain. Stop takes effect after an in-progress page
commits. Startup and clean stop print bounded JSON state receipts; live counts
come from the existing read-only event CLI. This keeps the long-lived process
from filling its output pipe with repeated empty polls or raw records.

Each tick reopens the selected pathname and checks the source file ID against
its durable cursor. The existing preflight rejects aliases among source,
event and checkpoint files, then checks the event DB binding before writing.
Follow mode checks that the canonical source is a regular file before and after
open. On Unix it opens without waiting on a FIFO swapped in after preflight;
on Windows it accepts only a canonical disk path, excluding UNC and device
namespace prefixes. This check applies only to follow mode, leaving the
one-shot command's existing behavior unchanged.
The checkpoint advances only after the event append. Replacement, truncation,
schema, decoding and normalization errors stop the process with a nonzero exit;
no automatic reset or new-source adoption occurs. A crash between event append
and checkpoint save can replay a page, and the event store deduplicates it.

The caller still owns permission to read the local source, private profile
storage, process lifetime and any supervisor. This mode does not authorize the
source, prove event authenticity, classify an incident, start an LLM agent or
perform an automatic response. File IDs alone cannot detect every in-place
same-length rewrite or file ID reuse after deletion. Windows profile ACLs,
native package installation and Manul process ownership need separate gates.
A mapped Windows drive can still refer to remote storage; this path check does
not prove physical locality. Local file writers can mutate records in place.
