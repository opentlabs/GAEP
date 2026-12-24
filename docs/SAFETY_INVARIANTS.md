# GAEP Safety Invariants

GAEP is only a hard boundary when protected production execution is impossible
without GAEP-controlled credentials.

## Non-Negotiable Invariants

- Agents can submit proposals, inspect results, and receive execution records.
- Agents must not receive raw production credentials.
- Credential brokers issue scoped execution leases, not raw provider secrets.
- Production-destructive PostgreSQL statements must execute only through the GAEP
  PostgreSQL statement proxy.
- The proxy must accept only the exact statement hashes approved by policy and
  reviewers.
- Unknown catalog, backup, RPO, policy, or resource state means deny for
  destructive operations.
- Backup and RPO evidence must come from an operator-controlled source when
  `GAEP_BACKUP_EVIDENCE_CATALOG_PATH` is configured.
- Production policy bundles must be signed and verified before startup when
  `GAEP_REQUIRE_SIGNED_POLICY_BUNDLE=1`.
- Approval is valid only for the exact transaction, simulation, policy, catalog,
  resource fingerprint, and approved SQL statement bundle reviewed.
- Approval records expire and stale approvals do not count toward quorum.
- Production and break-glass approvals must satisfy the configured reviewer
  identity strength, for example SSO or WebAuthn-backed authentication.
- Execution must revalidate immediately before side effects, and the proxy must
  enforce the same binding at execution time.
- Break-glass must still go through GAEP-controlled credentials and policy,
  require a stronger quorum, expire, include an incident reference, bind each
  approval to the safety case reviewers saw, and emit critical audit events.
- A refused or failed step must never strand a transaction in a non-terminal
  state that no endpoint can move: a blocked approval leaves it in
  `awaiting_approval`, and a failed policy evaluation or blocked automatic
  execution rejects it.
- Broad executor credentials must not be shipped as a temporary shortcut.
- Protected PostgreSQL access by non-GAEP roles must emit a bypass alert into
  the audit stream and review surface.
- The global kill switch and configured rate limits must fail closed for new
  proposals and executions.
- Transaction status transitions must be compare-and-swap database updates;
  a lost race must abort the transition instead of double-executing.
- Transactions found in `executing` at startup must be parked in the terminal
  `execution_uncertain` state and refuse retries until an operator investigates.
- Agent-facing interfaces must expose proposal and read operations only. The
  MCP server exposes propose, read, list and lockdown-status tools; approval,
  rejection, break-glass and compensation are reviewer operations that the API
  gates behind the reviewer role, and must not be reachable by a proposer
  credential (`tests/test_mcp_server_contract.py`).
- GAEP must refuse to start on a setting that it cannot read, and on one that
  shows a protection was meant to be on while it is off (`tests/test_defaults.py`).
- GAEP must refuse to change the files its decisions rest on: its database,
  local anchor log, catalogs, policy bundle and code. This applies to an undo
  too, and to every name that leads to one of these files.
- `GAEP_ENV=production` must refuse startup unless authentication, non-default
  secrets, signed policy bundles, ledger signing, anchoring, and rate limits are
  all configured, and, when break-glass is enabled, SSO or WebAuthn break-glass
  approvals with a quorum of at least three (see
  `gaep/app/services/production_readiness.py`).

## Provable Exclusivity (PostgreSQL Lockdown)

The boundary claim above holds only when the database itself enforces it and
GAEP re-proves, on demand or on a schedule, that the enforcement is still in
place:

- `gaep-install-lockdown` (or `python -m scripts.install_postgres_lockdown`
  from a clone) installs three guards:
  - an event trigger on `ddl_command_start` that blocks guarded DDL across the
    whole database: `DROP TABLE`, `ALTER TABLE` and the other drops of
    relations; `ALTER INDEX`, `ALTER VIEW`, `ALTER MATERIALIZED VIEW` and
    `ALTER FOREIGN TABLE`, which PostgreSQL also accepts for renaming a table
    or its columns; drops and alters of the objects a table depends on (`DROP TYPE`,
    `ALTER TYPE`, `DROP DOMAIN`, `ALTER DOMAIN`, `DROP COLLATION`,
    `ALTER COLLATION`, `DROP EXTENSION`, `ALTER EXTENSION`, `ALTER SCHEMA`);
    and the commands that plant code, with their `ALTER` and `DROP` forms
    (triggers, rules, functions, procedures, routines and row-level security
    policies);
  - an event trigger on `sql_drop`, with no tag filter, that runs after
    PostgreSQL has worked out everything a command drops, `CASCADE` included,
    and refuses the command if it would drop a non-temporary table, column,
    composite type attribute, view, materialized view, sequence, index, table
    or domain constraint, column default, trigger, rule, row-level security
    policy, function or procedure. This holds whatever
    the command is, so a `CASCADE` from a type, domain, collation, extension,
    operator or text search configuration that a protected table depends on
    cannot remove the table, its columns, constraints, defaults, indexes,
    triggers, rules or policies, or the views built on it, even if the command
    is missing from the DDL guard's list;
  - a statement-level `BEFORE DELETE OR TRUNCATE OR UPDATE` trigger on each
    protected table (including protected partitioned parent tables).
- All three guards enforce three checks: the login role (`session_user`) and
  the current role (`current_user`) must both be listed in
  `GAEP_POSTGRES_ALLOWED_EXECUTION_ROLES`, and the current transaction must set
  `SET LOCAL gaep.allow_destructive = 'on'`. Checking the login role matters
  because PostgreSQL runs a foreign-key cascade as the referencing table's
  owner and a `SECURITY DEFINER` function as its owner, and because a member of
  the proxy role can `SET ROLE` into it. None of those change the login role,
  and a role that is not a superuser cannot change it. Even an allowlisted
  proxy role is refused without the per-transaction setting.
- The setting alone cannot separate approved from unapproved work, because
  any SQL in the transaction can turn it on (`set_config`). So the proxy uses
  two identities: statements it classifies as destructive, which always need
  approval under the default policy, run as the allowlisted role with the
  setting on; every other statement, including anything that can auto-execute,
  runs as a separate writer role (`GAEP_POSTGRES_PROXY_WRITER_DSN`) that the
  guards refuse outright. SQL inside an auto-executed statement can turn the
  setting on, but it cannot change the login role. Without a writer DSN, the
  proxy refuses non-destructive writes rather than run them as the allowlisted
  role, and it checks on every writer transaction that the writer is not a
  superuser and not a member of an allowlisted role, of a superuser role, or
  of a predefined role that can gain superuser-level access
  (`pg_execute_server_program`, `pg_read_server_files`,
  `pg_write_server_files`).
- The guard functions are created as `SECURITY INVOKER` with a pinned
  `SET search_path = pg_catalog, pg_temp`, explicitly qualified operators
  (`OPERATOR(pg_catalog.=)`), and schema-qualified catalog calls
  (`pg_catalog.format`, `pg_catalog.current_setting`). Caller `search_path`
  manipulation cannot shadow `=` or built-in functions, even if `search_path`
  is later altered.
- All guards are installed as `ENABLE ALWAYS`. A default ("origin") trigger is
  silently skipped when a session sets `session_replication_role='replica'`, a
  superuser-settable, session-local flag that leaves no persistent drift. Only
  `ENABLE ALWAYS` guards fire under replica mode, so this is required, not
  optional. The verifier flags any guard that is not `ENABLE ALWAYS` (state `A`)
  as `critical` `*_replica_bypassable` drift, distinct from a fully disabled
  guard.
- On PostgreSQL 17 and later, two of the three guards depend on the
  `event_triggers` setting. While it is off in a session, no event trigger
  fires there, not even an `ENABLE ALWAYS` one, so the DDL guard and the
  `sql_drop` guard do nothing and a table owner can drop its table or disable
  the table guard. It is on by default, and only a superuser or a role granted
  `SET` on it can change it. The verifier reports as `critical`: the setting
  being off for the server, a stored default that turns it off for this
  database or any role (`ALTER DATABASE ... SET`, `ALTER ROLE ... SET`), and a
  grant of `SET` or `ALTER SYSTEM` on it to any role that is not a superuser,
  including `PUBLIC`. The statement proxy refuses to run anything as a writer
  role for which the setting is off or that could turn it off.
- `GET /audit/postgres-lockdown` (or `gaep verify-lockdown`;
  `python gaep_cli.py verify-lockdown` from a clone) connects with an ordinary
  login role and compares the live database against the expected lockdown
  definition: guard existence, `ENABLE ALWAYS` state, exact `pg_proc.prosrc`
  function bodies, pinned `search_path`, `SECURITY INVOKER` mode, superuser
  ownership of guard functions, the event, tags and target function of both
  event triggers (the `sql_drop` guard must have no tag filter), table trigger
  `tgtype`/target function, non-empty catalog coverage for the connected
  database, destructive grants (`DELETE`, `UPDATE`, `TRUNCATE` and `TRIGGER`)
  from `pg_class`/`aclexplode` (including `PUBLIC`), non-superuser membership
  in allowlisted roles whatever the grant options, any `CREATEROLE` role
  before PostgreSQL 16 (it can change the password of any role that is not a
  superuser), a writer role listed in `GAEP_POSTGRES_WRITER_ROLES` that is
  allowlisted or superuser-equivalent, a database owner that is neither a
  superuser nor an allowlisted role, login-capable superusers, and
  superuser-equivalent login roles: members of a superuser role through any
  chain of grants, whatever the options, and members of
  `pg_execute_server_program`, `pg_read_server_files` or
  `pg_write_server_files`, which PostgreSQL documents as able to gain
  superuser-level access.
- Drift (missing, disabled, replica-bypassable, or tampered guard definitions,
  allowlisted role memberships, a trusted writer role, an ungoverned database
  owner, a superuser-equivalent role, an `event_triggers` setting that is off
  or that a role may turn off, or wrong-database catalog coverage) is a
  `critical` ledger event; `GAEP_POSTGRES_LOCKDOWN_SCAN_INTERVAL_SECONDS`
  re-verifies on a schedule.
- Superusers remain the residual trust root. A superuser can still drop or
  replace the guards; every such persistent tamper (disabling or dropping an
  event trigger, altering a function body or `search_path`, weakening a
  trigger's enable state via `ALTER TABLE`) is either blocked by the DDL guard
  or shows up as drift on the next scan. On PostgreSQL 17 and later a superuser
  can also turn `event_triggers` off for its own session and then drop a
  protected table. The missing table shows up as drift, but the setting itself
  leaves nothing to find. A superuser can also switch its
  session to an allowlisted role (`SET SESSION AUTHORIZATION gaep_proxy`,
  which only a superuser may run) and set `gaep.allow_destructive` inside one
  transaction. The guards permit that, as they would for the proxy, and it
  leaves no persistent change for the verifier to find. Anyone holding the
  proxy role's own credentials can do the same by logging in as it. This is
  why the verifier reports every login-capable superuser as residual risk, and
  why superuser and proxy credentials must stay out of agent runtimes, CI
  paths and application configuration.
- A role able to change the proxy role's password can also log in as it.
  `SET ROLE` alone does not get a member of the proxy role past the guards,
  because it changes the current role but not the login role. But a member
  that can `SET ROLE` to the proxy role can then change that role's password
  with `ALTER ROLE`, as any role may change its own. A member with
  `ADMIN OPTION` on the proxy role, or on any role between them, can grant
  itself the `SET` option first, and a `CREATEROLE` role with `ADMIN OPTION`
  on it can change the password directly. A member with `INHERIT` holds the
  proxy role's privileges without `SET ROLE`, including `DROP DATABASE` on a
  database the proxy role owns. So the verifier reports every member of an
  allowlisted role as critical, whatever the grant options, and says which
  route it can confirm; grant the proxy role to no other role. Membership in
  a superuser role is treated the same way, which is why any login role that is
  a member of one counts as superuser-equivalent.
- Known limits: event triggers cannot intercept `DROP DATABASE`, which the
  database owner can run (the verifier reports an owner that is neither a
  superuser nor an allowlisted role), and they do not fire in single-user mode
  (`postgres --single`, a physical or maintenance boundary). They do not
  support `REASSIGN OWNED` either, so a role can still hand the tables it owns
  to another role it is a member of. Direct DML against
  an uncataloged child partition or inheritance child by name bypasses the
  parent's statement trigger; the verifier emits a warning listing uncataloged
  children so operators can add them to the catalog and guard them directly.
  `REFRESH MATERIALIZED VIEW CONCURRENTLY` is refused once the guards are
  installed, because PostgreSQL runs `ALTER TABLE` and `DROP TABLE` on
  temporary tables inside it and the DDL guard cannot tell those from changes
  to permanent tables; a plain `REFRESH MATERIALIZED VIEW` works. For the same
  reason `DROP TABLE` and `ALTER TABLE` on a session's own temporary table are
  refused; create it with `ON COMMIT DROP`, run `DISCARD TEMP`, or let the
  session end. Code that
  already runs inside an approved destructive transaction, such as an existing
  trigger on a protected table or a function the approved SQL calls, runs with
  the proxy's identity and the setting on, so it can change more than the
  approved statement shows. The DDL guard stops new triggers, rules and
  function bodies after installation; review existing triggers and functions
  on protected tables before installing the guards. Extensions and schema
  migrations must run before the guards are installed, or in a maintenance
  window followed by re-running the installer, because the guarded commands
  are refused anywhere in the database outside an approved proxy transaction,
  and the proxy refuses statements it cannot classify, such as `ALTER TYPE`
  and `CREATE FUNCTION`.

## Scope Boundary

GAEP is a hard boundary only when bypass removal and bypass detection are
demonstrably working. If agents, CI jobs, or humans still hold direct
production-destructive credentials, GAEP governs only the paths routed through
it.
