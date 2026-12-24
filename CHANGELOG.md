# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-23

### Security
- The `git` and `filesystem` adapters refuse every change until `GAEP_REPO_ALLOWLIST` or `GAEP_FILESYSTEM_ALLOWLIST` names what they may change. In 0.1.0 an unset allowlist meant no limit, so a proposal could write anywhere the server's user could.
- A target outside the allowlist gets the same answer whatever is there. In 0.1.0 the error showed whether the path existed and where a symlink led.
- `GAEP_ENV=production` refuses to start when an allowlist names the root of the disk.

### Fixed
- Approving or undoing a transaction checks the allowlist before the status changes. In 0.1.0 an undo refused by a changed allowlist ended in `compensation_failed` and could not be repeated.
- A malformed target path is refused with a validation error instead of an internal error, and a missing one is refused instead of meaning the server's current folder.

### Upgrading
- If you use the `git` or `filesystem` adapter, set the matching allowlist before you start 0.1.1, and name the target path in every action. The PostgreSQL adapter does not use these settings.

## [0.1.0] - 2026-12-23

The initial open-source release, on the frozen `gaep/v0.1` protocol line.

### Added
- Frozen `gaep/v0.1` protocol specification ([SPEC.md](SPEC.md)), release policy ([RELEASE.md](RELEASE.md)), and exported JSON Schemas (`schemas/`).
- Installable Python package (`gaep`) with `gaep` CLI, `gaep-install-lockdown` guard installer, and `gaep-mcp` MCP server (`gaep[mcp]`).
- Core FastAPI transaction server (`gaep.app.main:app`) with compare-and-swap state transitions, startup crash recovery into terminal `execution_uncertain`, and no stranded states: a blocked approval stays retryable in `awaiting_approval`, and a failed policy evaluation or blocked automatic execution rejects the transaction.
- Four adapters: `git` (sandboxed diffs, isolated commit execution, `git revert` compensation, protected-branch blocking), `filesystem` (allowlisted writes with compensation in reverse order; both file adapters refuse `.git` path segments in any case, trailing-dot or short-name spelling), `postgres` (SQL classification with the PostgreSQL parser, safety cases, catalog discovery/reconciliation, source-backed backup/RPO verification, two-person approvals, approvals bound to the safety case reviewers saw, break-glass quorum, brokered execution leases), and `safety_gateway` (proposal-only fail-closed classification decided by the action type, which payload fields can escalate but never downgrade, with S3 and Railway marked `deferred_fail_closed`).
- In-database PostgreSQL lockdown guards (`gaep_lockdown_ddl_guard` and `gaep_lockdown_drop_guard` event triggers and `gaep_lockdown_dml_guard` per-table triggers installed `ENABLE ALWAYS` with pinned `search_path`, a check that both the login role and the current role are allowlisted, and a `gaep.allow_destructive` gate; the DDL event trigger also blocks drops and alters of the types, domains, collations and extensions a table depends on and the commands that plant code, such as `CREATE TRIGGER` and `CREATE FUNCTION`, and the `sql_drop` event trigger refuses any command whose effects, `CASCADE` included, would drop a table, column, view, index, constraint, column default, trigger, rule, policy or function) and drift verifier (`GET /audit/postgres-lockdown`, `gaep verify-lockdown`) that also reports `TRIGGER` grants on protected tables, every member of an allowlisted role whatever its grant options, a writer role that is allowlisted or superuser-equivalent, a database owner that is neither a superuser nor the proxy role, and login roles that are members of superuser roles or of the predefined roles that can gain superuser-level access.
- Standalone PostgreSQL statement proxy (`gaep.postgres_proxy_service.main:app`) enforcing exact statement hashes, unexpired single-use leases, structural fingerprints, and per-transaction modes (`read_only`, `read_write`, `destructive_approved`), with two database identities: the allowlisted role (`GAEP_POSTGRES_PROXY_DSN`) only for approved destructive statements, and a writer role the guards refuse (`GAEP_POSTGRES_PROXY_WRITER_DSN`) for everything else.
- SQL classification that flags nested data-modifying statements, treats `INSERT ... ON CONFLICT DO UPDATE` as destructive, and rejects `CASCADE`.
- PostgreSQL bypass detection (`pg_stat_activity` scanning and `/audit/bypass-alerts` lifecycle endpoints).
- Policy engine supporting `local`, `http`, and `opa` providers plus HMAC-signed policy bundle verification.
- Fail-closed startup readiness checks when `GAEP_ENV=production`, including minimum-length, non-placeholder signing and session secrets, and SSO/WebAuthn break-glass approvals with a quorum of at least three when break-glass is enabled.
- Hash-chained SQLite ledger (the hash covers each entry's ID and timestamp; with signing, startup accepts an anchor that lags the head after a failed anchor write) with optional HMAC-SHA256 signatures, local JSONL or remote HTTP anchoring (`gaep.anchor_service.main:app`), and `/audit/ledger` endpoints.
- Bearer-token auth (`proposer` and `reviewer` roles), CSRF-protected review dashboard (`/review`), global kill switch, per-process rate limits, `X-Request-ID` propagation, structured JSON logs, and `/metrics`.
