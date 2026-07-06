# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-07-06

### Added

- Initial release of the official Rust SDK for the Invoance compliance API.
- Async `InvoanceClient` (tokio + reqwest, rustls-tls) with `new()`, `from_config()`, and a fluent `builder()`.
- Environment-based configuration (`INVOANCE_API_KEY`, `INVOANCE_BASE_URL`) with explicit overrides for base URL, API version, timeout, default idempotency key, and extra headers.
- Resource handles: `events()`, `documents()`, `attestations()`, `traces()`, and the `audit()` namespace (`events`, `orgs`, `streams`, `portal_sessions`, `exports`).
- Full error hierarchy via a single `Error` enum with `status_code()`, `error_code()`, `retry_after_seconds()`, `body()`, `request()`, and boolean predicates (`is_authentication()`, `is_quota_exceeded()`, …). `Retry-After` parsing supports numeric seconds and HTTP-date.
- Client-side SHA-256 hex validation for `document_hash`, `payload_hash`, and `content_hash`.
- Offline crypto helpers: `invoance.audit/1` canonicalization (`canonical_audit_bytes`, `payload_hash_hex`, `normalize_ts`, `AUDIT_SCHEMA_ID`), `verify_audit_event` (Ed25519), `content_idempotency_key`, attestation `verify_payload` (order-preserving) and `verify_signature`.
- `client.validate()` for non-throwing API-key health checks.
- Runnable examples for each resource area and unit/integration test coverage (canonicalization golden vectors, Ed25519 round-trip, error mapping, mock-server HTTP).
- `ComplianceEvent` reflects the real `GET /v1/events/:id` shape: `access_tier` is optional (`Option<String>`) and `expires_at` is included.

[0.1.0]: https://github.com/Invoance/invoance-rust/releases/tag/v0.1.0
