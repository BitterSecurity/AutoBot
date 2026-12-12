# AutoBot local Blue pipeline

`ingest_page` combines three proposed Rust units for one caller-owned local log
page: bounded file reading, provenance-preserving normalization, and SQLite
event storage. It returns a new cursor only after the store append succeeds.
The caller owns the file handle, source grant, polling and durable cursor.

This crate does not run an agent or monitor, inspect a target, classify an
incident, or assert that a log source is verified. See the [design contract](../../docs/design/2026-12-13-rust-local-blue-pipeline.md)
and [local measurements](../../docs/verification/rust-local-blue-pipeline-20261213.md).
