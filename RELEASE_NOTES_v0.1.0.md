# GAEP v0.1.0

GAEP (Governed Action Execution Protocol) is a simulation-first, policy-gated protocol and Python reference implementation for executing agent-proposed actions with explicit approval, auditability, and compensation support.

## Release Summary

This release freezes the `gaep/v0.1` protocol line and ships the `gaep` Python package (`pip install gaep`, or `pip install 'gaep[mcp]'` for the MCP server), providing the reference HTTP server, CLI, PostgreSQL guard installer, standalone PostgreSQL statement proxy, MCP server, and checked-in JSON Schemas.

## Highlights

- **Frozen `gaep/v0.1` protocol and schemas**: protocol specification in [SPEC.md](SPEC.md), release policy in [RELEASE.md](RELEASE.md), and checked-in JSON Schemas in [schemas](schemas).
- **Installable package and entrypoints**: `pip install gaep` installs `gaep` (the HTTP CLI), `gaep-install-lockdown` (the PostgreSQL guard installer), and `gaep-mcp` (the MCP server, requiring the `mcp` extra).
- **Four scoped adapters**:
  - `git`: sandboxed unified-diff simulation, single prepared-commit execution in isolated clones, `git revert` compensation, protected-branch write blocking, and repository path allowlists;
  - `filesystem`: allowlisted root writes with prior-state capture and compensation in reverse order (both file adapters refuse `.git` path segments in any spelling);
  - `postgres`: SQL parsing and classification with the PostgreSQL parser, safety cases bound to statement hashes and structural fingerprints, catalog discovery and reconciliation, source-backed backup and RPO evidence checks, approvals that must match the safety case and policy decision reviewers saw, two-person quorum approvals, break-glass quorum override bound to the reviewed safety case, backup evidence that must belong to the resource under review, and brokered execution leases;
  - `safety_gateway`: proposal-only classification decided by the action type (payload fields can escalate it but never downgrade it) and fail-closed default denial for protected production resources (with S3 and Railway marked `deferred_fail_closed`).
- **In-database PostgreSQL lockdown guards and verifier**: `gaep-install-lockdown` installs a database-wide DDL event trigger (`gaep_lockdown_ddl_guard`), an `sql_drop` event trigger (`gaep_lockdown_drop_guard`) that refuses any command whose effects, `CASCADE` included, would drop a table, column, view, index, constraint, column default, trigger, rule, row-level security policy or function, and per-table `BEFORE DELETE OR TRUNCATE OR UPDATE` triggers (`gaep_lockdown_dml_guard`) with `ENABLE ALWAYS`, pinned `search_path = pg_catalog, pg_temp`, a check that both the login role and the current role are allowlisted (so a foreign-key cascade, a `SECURITY DEFINER` function or `SET ROLE` cannot lend another role the proxy's identity), and the per-transaction `gaep.allow_destructive = 'on'` gate. The DDL event trigger also blocks drops and alters of the types, domains, collations and extensions a table depends on, and the commands that plant code, such as `CREATE TRIGGER` and `CREATE FUNCTION`. `GET /audit/postgres-lockdown` and `gaep verify-lockdown` verify guard definitions, trigger modes, grants (including `PUBLIC` and `TRIGGER`), role memberships whatever their grant options (a member of the proxy role may be able to change its password), the writer role, the database owner, login-capable superusers, and login roles that are members of superuser roles or of the predefined roles that can gain superuser-level access.
- **Standalone PostgreSQL statement proxy and transaction modes**: `gaep.postgres_proxy_service.main:app` holds the execution DSN out of the control plane and agent path, requires a bearer token whenever it holds a DSN, verifies execution leases (unexpired, not replayed within the proxy process), statement hashes, and preflight structural fingerprints, and sets transaction mode per classification (`read_only` with `SET TRANSACTION READ ONLY`, `read_write`, or `destructive_approved` with `SET LOCAL gaep.allow_destructive = 'on'`). Only `destructive_approved` bundles run as the allowlisted role; every other bundle runs as a writer role (`GAEP_POSTGRES_PROXY_WRITER_DSN`) that the guards refuse, so SQL inside an auto-executed statement cannot unlock them by turning the setting on.
- **SQL classification that fails closed**: it flags data-modifying statements nested in CTEs and subqueries, treats `INSERT ... ON CONFLICT DO UPDATE` as destructive, requires every write to name the cataloged table, and rejects any statement using `CASCADE`, since its effect on dependent objects is invisible to the reviewer.
- **PostgreSQL bypass detection**: `pg_stat_activity` scanning via `/audit/bypass-alerts` and `/audit/bypass-alerts/scan` with acknowledge and resolve workflows in the API and review UI.
- **MCP server (`gaep-mcp`)**: exposes read and propose tools (`propose_transaction`, `get_transaction`, `list_transactions`, `get_lockdown_status`) with no approval, rejection, break-glass, or compensation tools.
- **Policy providers and signed policy bundles**: deterministic local rules, generic HTTP hook, and OPA/Rego integration, plus HMAC-signed policy bundle manifest verification (`scripts/sign_policy_bundle.py`).
- **Production readiness validation**: `GAEP_ENV=production` refuses to start unless bearer auth, signing and session secrets of at least 32 characters with no default or placeholder values, signed policy bundle verification, ledger signing, ledger anchoring, fail-on-ledger-error, positive rate limits, and `sso` or `webauthn` approval auth strength are configured; with break-glass enabled it also requires `sso` or `webauthn` break-glass approvals and a quorum of at least three.
- **Concurrency safety and crash recovery**: compare-and-swap state transitions abort lost races, concurrent quorum approvals reach quorum instead of stalling, a blocked approval leaves the transaction retryable in `awaiting_approval`, and startup recovery moves transactions left in `executing` by a crashed process into terminal `execution_uncertain` so retries stay blocked until an operator investigates.
- **Tamper-evident ledger, anchoring, and observability**: hash-chained SQLite ledger with optional HMAC-SHA256 signatures, local JSONL or remote HTTP anchoring (`gaep.anchor_service.main:app`), audit endpoints (`/audit/ledger` and `/audit/ledger/events`), bearer-token auth with `proposer` and `reviewer` roles, CSRF-protected browser review UI (`/review`), global kill switch, rate limits, request ID propagation, structured JSON logs, and `/metrics`.

## Explicitly Out Of Scope

GAEP v0.1.0 is intentionally narrow. It is not:
- a general agent interoperability standard,
- a workflow engine,
- a distributed transaction protocol,
- or a promise of universal rollback.

## Known Limits

- A PostgreSQL superuser, or anyone holding the proxy role's credentials, can get past the in-database guards. Keep both out of agent runtimes, CI paths and application configuration; the lockdown verifier reports every login-capable superuser as residual risk, and any other login role that is a member of a superuser role, or of a predefined role that can gain superuser-level access, as critical.
- A role that can change the proxy role's password can log in as it. A member that can `SET ROLE` to the proxy role can change its password, because a role may change its own; a member with `ADMIN OPTION` on the proxy role, or on any role between them, can grant itself that option first; and a `CREATEROLE` role with `ADMIN OPTION` on it can change the password directly. The verifier reports every member of the proxy role as critical, whatever the grant options; grant the proxy role to no other role.
- The database owner, and any role that holds its privileges, can `DROP DATABASE`, which event triggers cannot see. The verifier reports an owner that is neither a superuser nor the proxy role, every member of the proxy role, and every login role that is a member of a superuser role.
- Once the guards are installed, schema changes that can remove data or plant code are refused anywhere in the database outside an approved proxy transaction: dropping or altering tables, views, indexes, types, domains, collations, extensions and schemas, and creating, altering or dropping functions, triggers, rules or row-level security policies. The proxy refuses statements it cannot classify, such as `ALTER TYPE` and `CREATE FUNCTION`, so install extensions and run migrations first or in a maintenance window. Statements that need table ownership, such as `CREATE INDEX` on a protected table, cannot run through the proxy's writer role. `REFRESH MATERIALIZED VIEW CONCURRENTLY` is refused for every role, because PostgreSQL runs `ALTER TABLE` and `DROP TABLE` on temporary tables inside it; a plain `REFRESH MATERIALIZED VIEW` works. The same applies to an application's own temporary tables: `DROP TABLE` and `ALTER TABLE` on them are refused, so create them with `ON COMMIT DROP`, run `DISCARD TEMP`, or let the session end.
- The proxy's lease replay protection and the control plane's rate limits are kept per process, and execution leases are not signed in v0.1.
- Windows is untested.

The full lists are in [docs/SAFETY_INVARIANTS.md](docs/SAFETY_INVARIANTS.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Recommended Demo and Release Check

Run the canonical Git-backed flow in [CANONICAL_DEMO.md](CANONICAL_DEMO.md) or the PostgreSQL lockdown demo (`make lockdown-demo`).

Before tagging a release commit, verify the repository state with:

```bash
make release-check
```

## Start Here

- [README.md](README.md)
- [CANONICAL_DEMO.md](CANONICAL_DEMO.md)
- [SPEC.md](SPEC.md)
