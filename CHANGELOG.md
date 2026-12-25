# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- The live PostgreSQL tests also run against version 19. GAEP 0.1.2 passes them without changes.

## [0.1.2] - 2026-12-24

### Security
- The lockdown verifier checks the `event_triggers` setting that PostgreSQL 17 added. While it is off, no event trigger fires, so two of the three guards do nothing and the owner of a protected table can drop it. Only a superuser can change the setting unless an operator grants it to another role. In 0.1.1 the verifier reported `locked_down` even when the setting was off for a database or a role, or when an ordinary role had been granted it. It now reports each of these as critical drift. PostgreSQL 16 and earlier do not have the setting and are not affected.
- The PostgreSQL proxy refuses a writer role for which `event_triggers` is off or that could turn it off. In 0.1.1 a statement that ran without review could have used it to get past the guards.

### Changed
- The live PostgreSQL tests run against versions 16, 17 and 18, and one of them tries every on/off and multiple-choice server setting against the guards. In 0.1.1 they ran against version 16 only.

### Upgrading
- The guards themselves have not changed, so there is no need to install them again. On PostgreSQL 17 or later, run `gaep verify-lockdown` after you upgrade. If it reports `event_triggers`, the message says what to reset or revoke.

## [0.1.1] - 2026-12-24

### Security
- The `git` and `filesystem` adapters refuse every change until `GAEP_REPO_ALLOWLIST` or `GAEP_FILESYSTEM_ALLOWLIST` names what they may change. In 0.1.0 an unset allowlist meant no limit, so a proposal could write anywhere the server's user could.
- A target outside the allowlist gets the same answer whatever is there. In 0.1.0 the error showed whether the path existed and where a symlink led.
- `GAEP_ENV=production` refuses to start when an allowlist names the root of the disk. `prod`, `prd` and `live` now mean production too, and an unknown name such as `prodution` stops the server. In 0.1.0 they all skipped the production checks.
- GAEP refuses to start on a setting it cannot read. In 0.1.0 `GAEP_AUTH_ENABLED=true` left login off, because only `1` meant on, and the kill switch, ledger signing, signed policy bundles and ledger verification had the same problem.
- GAEP refuses to start when it would ignore API tokens, a ledger signing secret, a policy bundle path, manifest path or signing secret, a policy URL, a token for the ledger anchor or the PostgreSQL proxy, or the interval of a background scan. In 0.1.0 `GAEP_OPA_URL` without `GAEP_POLICY_PROVIDER` used the built-in policy.
- With login on but `GAEP_REVIEW_SESSION_SECRET` not set, 0.1.0 signed reviewer sessions with a published default, so anyone could forge one. GAEP now uses a random secret instead of a missing, default or example value.
- GAEP refuses to change its own database, local anchor log, catalogs, policy bundle and code. In 0.1.0 a proposal could overwrite them when they were inside an allowed folder, as they were in the quickstart and in `compose.yaml`. Both now keep them apart.
- An empty `GAEP_PROTECTED_BRANCHES` protects `main` and `master`, and names match in any letter case. In 0.1.0 an empty value protected nothing, and on a disk that ignores case a checkout of `Main` could be used to write `main`.
- With login off, GAEP refuses requests to a public domain name and changes sent from another website, and it logs a warning that anyone who can reach it can approve changes.

### Changed
- When no database is connected, the execution record of a PostgreSQL transaction now says that no SQL was run. Production mode refuses that state instead of recording the transaction as `executed`.

### Fixed
- Approving or undoing a transaction checks the allowlist before the status changes. In 0.1.0 an undo refused by a changed allowlist ended in `compensation_failed` and could not be repeated.
- A malformed target path is refused with a validation error instead of an internal error, and a missing one is refused instead of meaning the server's current folder.
- A login token with characters outside ASCII is refused instead of causing an internal error.

- An undo in a Git repository that conflicts with a later change leaves the repository as it was. In 0.1.0 it left an unfinished revert with conflict markers.

### Upgrading
- If you use the `git` or `filesystem` adapter, set the matching allowlist before you start 0.1.1, and name the target path in every action. The PostgreSQL adapter does not use these settings.
- If GAEP stops at startup, the message names the setting to correct. `GAEP_ENV` accepts only the names listed in the [configuration reference](docs/CONFIGURATION.md#production-mode).
- If you use login without `GAEP_REVIEW_SESSION_SECRET`, reviewers sign in again after each restart until you set it.
- If you reach GAEP through a public domain name, turn on login.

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
