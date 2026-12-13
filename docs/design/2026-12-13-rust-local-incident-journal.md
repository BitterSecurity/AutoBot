# Rust local incident journal

Status: source implementation proposed on 2026-12-13 from AutoBot `0119125b`.
The current Python monitor is `examples/local-sensor/blue_monitor.py`; the
merged Rust rule candidate reader is `rust/autobot-local-rule-view`. This
unit does not run a monitor, sensor, model, or response action.

## Ownership and shape

| Shape | State owner | Decision |
| --- | --- | --- |
| Migrate `autobot-local-events` schema 2 to include incidents | One file could hold the event and decision cursor. | Rejected for this unit. It would change every existing read/import client and its migration path before the decision contract is measured. |
| Separate profile-private journal, with its own event cursor and event-store binding | AutoBot owns one decision writer; the event store remains a read-only input for this step. | Chosen. Replayed pages are idempotent, and the journal transaction commits candidates and its cursor together. The caller must check the source file identity before every operation. |

`CandidateKey` is the event sequence and ID, source ID, rule ID, and rule
revision. `CandidateInput` adds the source observation time and a SHA-256 digest
of the evidence the caller selected. It does not store the raw log, model
output, credential, or request body. The digest and event-store identity are
caller-supplied labels in this unit; neither attests the source. A candidate
can become `Dismissed` or `ProvisionalIncident` only through an explicit
`DecisionRequest` naming an actor, expected evidence digest, and revision 0.
The actor string is a record of the caller's assertion, not proof of an
authorization grant. A provisional incident is a hypothesis, not a verified
finding or a completed defensive response.

The SQLite schema has a single binding and cursor row plus candidate rows
keyed by `CandidateKey`. `ingest_page` takes at most 100 candidates in
nondecreasing event sequence. An immediate transaction checks the bound
event-store identity, inserts identical candidates once, and advances the
cursor only after all rows are accepted. The last page's start and candidate
count reject an omitted-candidate replay; each supplied candidate is also
compared with its stored fields.
Different evidence for the same key, a changed binding, a stale page, and a
competing decision fail without changing the journal. Replaying the same
decision from the same actor returns its existing record. The read-only
`IncidentJournalReader` opens an existing journal without migration or write
methods. Unix requires a private parent and database mode. Windows accepts
only a plain absolute drive path and rejects UNC, device and verbatim prefixes.
The writer and reader reject a reparse-point file or any parent folder through
the drive root. A native junction under a normal immediate parent reproduced
the earlier bypass before this check was added. A mapped drive may still
resolve remotely, and a same-user path replacement between inspection and the
SQLite open remains possible. Native Windows profile ACL verification remains
an integration gate; this module does not prove atomic path ownership.

## Next integration gates

1. Run focused Linux and native Windows Rust tests on this exact source, with
   replay, restart, changed binding, stale decision, and read-only access.
2. Have a caller open the actual event DB and obtain its file identity and
   bounded page; validate event/rule digests and source grant before passing
   candidates to this journal. The current API cannot prove those facts.
3. Persist rule decisions, a notification cursor, and analysis work with
   versioned transitions. Compare monitor behavior with recorded Python cases
   before claiming incident parity.
4. Expose a versioned local CLI/service and measure Manul's desktop and
   installed Windows flow. A journal record alone cannot prove a live sensor
   or Rust investigation agent.

The broader [Rust agent plan](https://github.com/BitterSecurity/AutoBot/pull/35) is proposed
separately. That document is not part of this branch's
baseline. The Python monitor's current rule hits can open incidents directly;
this Rust journal intentionally requires a separate decision because the
desktop must distinguish observation from an assessed incident.
