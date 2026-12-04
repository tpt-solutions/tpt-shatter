# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Workspace scaffolding: nine crates, CI (fmt, clippy, test, SPDX headers, cargo-deny, cargo-audit), and licensing (`MIT OR Apache-2.0`).
- `tpt-shatter-common`: core types (`FragmentId`, `ShardKey`, `CapabilityToken`, `ShatterError`, `VaultId`), zeroization helpers, and the versioned `ShatterSchema`.
- `ShatterSchema::from_json_str` and `ShatterSchema::load_json_file` for loading schemas from JSON.
- `tpt-shatter-anonymize`: bucketing, pseudonymization, Laplace noise, k-anonymity gate, and display masking.
- `tpt-shatter-token`: HMAC-SHA256 capability tokens with TTL, scope binding, and key rotation.
- Pipeline test that emits into the embedded `StrataSink` and checks the JSONL log and count view for raw identifiers.
- `insight-vault/README.md` documents the analytics storage layout.
- Concurrent read tests on the node read path: a gate that no read returns a partial record, and an ignored load measurement (`concurrent_read_load`).
- Erasure writes a synced tombstone (three FragmentIds per shard) before it deletes. `tpt-shatter-node replay-tombstones <config.json>` deletes erased fragments that a restore brought back, and verifies.

### Changed
- The architecture document is `spec.txt`. Links that pointed at `DESIGN.md` now point at `spec.txt` and `DECISIONS.md`.
- Vault calls run under a per-call timeout (`BreakerConfig::call_timeout`, default 2 s). A timed-out call counts as a vault failure, so a stalled vault opens its breaker.
- Vault retries back off exponentially (`BreakerConfig::retry_backoff`, default 20 ms).
- `spec.txt` gains section 7.3 (decided threat-model addenda) and 10.1 (status of the six known gaps).
- Static lint (`tpt-shatter-node/tests/log_lint.rs`) fails if a tracing call names a sensitive identifier.
- cargo-fuzz targets for the token verifier and the audit-line decoder (`fuzz/`), run in CI.
- Grafana dashboard and Prometheus alert rules (`infrastructure/observability/`).
