# GAEP Threat Model

## Protected Assets

- Production PostgreSQL data and schema.
- Backup and restore evidence associated with protected resources.
- GAEP policy bundles, approval records, execution leases, and audit ledger.
- PostgreSQL statement proxy credentials and `GAEP_POSTGRES_PROXY_TOKEN`.
- Anchor service API token (`GAEP_ANCHOR_API_TOKEN`) and ledger anchors.
- Resource catalog ownership, criticality, and RPO metadata.

## Primary Threats

- Careless or compromised agents proposing destructive actions.
- Agents, CI jobs, or humans bypassing GAEP with raw production credentials.
- Confused or compromised reviewers approving unsafe actions.
- Stale or poisoned catalog entries causing policy to evaluate the wrong
  resource.
- OPA policy bundle poisoning or rollback.
- Worker replay, lease theft, or unsafe retry after uncertain execution.
- PostgreSQL proxy compromise.
- Ledger tampering or anchor mismatch.
- Operator misconfiguration that weakens credential isolation.

## Hard-Boundary Requirements

- Remove raw production-destructive credentials from agent runtimes and CI paths.
- Keep PostgreSQL superuser credentials and the proxy role's credentials out of
  agent runtimes, CI paths and application configuration. The in-database
  guards cannot refuse either one: the proxy role is allowlisted, and a
  superuser can switch its session to it (`SET SESSION AUTHORIZATION`), remove
  the guards or, on PostgreSQL 17 and later, turn event triggers off for its
  own session. The writer role's credentials grant only what the writer
  role's own privileges allow, because the guards refuse it outright; keep them
  in the proxy service alongside the proxy role's.
- Turn on login (`GAEP_AUTH_ENABLED=1`) before an agent uses GAEP, and give the
  agent the proposer role only. Without login, whoever can reach the server can
  approve changes.
- Keep GAEP's database, anchor log, catalogs, policy bundle and code outside the
  folders and repositories that agents may change. GAEP refuses to change the
  ones it is configured with.
- Route PostgreSQL destructive execution through the GAEP statement proxy.
- Alert on protected PostgreSQL access by non-GAEP roles using
  `pg_stat_activity` role/session monitoring.
- Sign and version policy bundles before production use.
- Fail production startup on missing, altered, unsigned, or untrusted signed
  policy bundles when signed-bundle verification is required.
- Give the standalone proxy a writer role (`GAEP_POSTGRES_PROXY_WRITER_DSN`)
  that is not allowlisted, not a superuser and not a member of an allowlisted
  role, a superuser role, or `pg_execute_server_program`,
  `pg_read_server_files` or `pg_write_server_files`, which PostgreSQL
  documents as able to gain superuser-level access.
- Grant the proxy role to no other role, with any grant options: a member
  that can `SET ROLE` to it can change its password, as any role may change
  its own; `ADMIN OPTION` on it, or on any role between them, lets a member
  grant itself that option; and a `CREATEROLE` role with `ADMIN OPTION` on it
  can change the password directly. Any of them can then log in as the proxy
  role. For the same reasons, grant superuser roles and the three roles above
  to no login role. Make a superuser or the proxy role the owner of each
  protected database, because the owner, and any role that holds its
  privileges, can `DROP DATABASE`, which event triggers cannot see. The
  verifier reports all of these as critical.
- On PostgreSQL 17 and later, leave the `event_triggers` setting on and grant
  `SET` or `ALTER SYSTEM` on it to no role. While it is off, two of the three
  guards do not fire. The verifier reports either case as critical, and the
  proxy refuses a writer role it applies to.
- Require `GAEP_POSTGRES_PROXY_TOKEN` whenever the standalone PostgreSQL proxy
  is configured with `GAEP_POSTGRES_PROXY_DSN`, and require
  `GAEP_ANCHOR_API_TOKEN` on the standalone anchor service when
  `GAEP_ENV=production`.
- Treat `GAEP_POSTGRES_PROXY_TOKEN` as equivalent to control-plane authority:
  whoever holds it can submit a lease and statements of their choosing, because
  the proxy checks internal request consistency rather than verifying that GAEP
  issued the lease (leases are not signed in v0.1). Keep the proxy on a private
  network and treat the token like the database credential it guards.
- Fail closed for destructive actions when policy, catalog, proxy, broker, or
  backup evidence is unavailable.
- Keep break-glass inside GAEP, with stronger quorum, time boxes, incident
  references, and post-hoc review.
- Treat break-glass ledger events as critical operational evidence; they must
  not become the normal execution path.

## PostgreSQL Classifier Limits And Proxy Mitigations

Static SQL classification parses the top-level statement AST and nested clauses
(such as data-modifying CTEs), but it cannot see inside stored functions or
triggers. A `SELECT` or `INSERT` statement can invoke a function or trigger that
attempts writes the parser cannot observe.

The safety case lists the tables a statement names. PostgreSQL can reach other
tables through them, and those are not listed. Examples:

- the partitions and inheritance children of a named table;
- the table behind a view, when a statement writes through the view;
- tables linked by a foreign key. A `DELETE` or `UPDATE` changes their rows when
  the key has an action such as `ON DELETE CASCADE`, and dropping the key, or the
  table that has it, locks the table it references.

Check for these before approving a destructive statement.

To reduce the risk of hidden writes at execution time:

- The classifier rejects `CASCADE` clauses (`DROP_CASCADE` anywhere in the
  AST) so reviewers cannot unknowingly approve implicit cascade effects on
  dependent objects.
- The proxy checks that `lease.expires_at` is present and in the future, binds
  non-empty structural fingerprints across the lease preflight and current
  object state, and keeps an in-memory set of seen `lease_id`s per proxy
  process to refuse replays within the lease lifetime (default 300 seconds;
  v0.1 expects a single proxy process, and a restart forgets prior leases).
- The proxy enforces `read_only` transactions (`SET TRANSACTION READ ONLY`) for
  plain `SELECT` bundles so PostgreSQL refuses any write inside a called
  function.
- The proxy connects as the allowlisted role and sets
  `SET LOCAL gaep.allow_destructive = 'on'` only for `destructive_approved`
  transactions, which the default policy sends to human review. It runs every
  other bundle, including auto-executed `read_write` statements such as a plain
  `INSERT`, as the writer role. The setting is ordinary SQL state that any
  statement can turn on (`set_config`), so it is the writer's untrusted login
  role, not the setting, that lets the in-database guards reject a hidden
  `DELETE`, `UPDATE`, `TRUNCATE`, or guarded DDL against protected tables.

Remaining limits: a stored function or trigger invoked by an auto-executed
`INSERT` can still write to tables that are not protected by the lockdown
guards, to the extent the writer role's privileges allow. An external policy
that auto-executes statements GAEP classifies as destructive runs them as the
allowlisted role with no human review.

## Out Of Scope Until Implemented

- S3 backup deletion proxy enforcement. Current behavior is proposal
  classification plus fail-closed rejection for production destructive actions.
- Railway resource deletion proxy enforcement. Current behavior is proposal
  classification plus fail-closed rejection for production destructive actions.
- Hosted multi-tenant operation.
- Claims that GAEP prevents bypass when raw production credentials remain
  outside GAEP.
