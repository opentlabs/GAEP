# PostgreSQL Statement Proxy

GAEP uses a scoped statement proxy for PostgreSQL destructive execution. This is
intentional: PostgreSQL cannot safely express short-lived `DROP TABLE` or
ownership-level grants as ordinary scoped credentials.

## Rejected Credential Models

- Time-limited table grants for destructive actions.
- Temporary owner swapping before and after execution.
- Broad executor credentials exposed directly to workers or agents.

## Proxy Contract

The proxy is the only component that holds the production PostgreSQL execution
credential. It accepts an execution lease and an approved statement bundle. The
current reference path splits enforcement across the transaction service and the
proxy:

- The transaction service re-simulates before recording each approval and
  again before execution. Every approval must match the safety case and policy
  decision that reviewers saw; if either changed, reviewers must approve the
  updated safety case again, and the transaction is rejected if policy now
  rejects it. Production-destructive transactions require two unexpired
  approvals bound to the same safety-case hash and policy hash, so approvals
  given before a change stop counting. Break-glass approvals are bound the
  same way to the safety case stored for review.
- `INSERT ... ON CONFLICT DO UPDATE` classifies as destructive, because it
  overwrites existing rows. Every write statement (`INSERT` included) must name
  the cataloged table with a schema-qualified relation. The same applies to
  every other table the statement names, except tables it only reads. Commands
  that tie two tables together are therefore refused: `ATTACH PARTITION`,
  `DETACH PARTITION`, `INHERIT`, `NO INHERIT`, `PARTITION OF`, `INHERITS`, and a
  foreign key that references another table. Run those as migrations, before the
  lockdown guards are installed or in a maintenance window.
- Backup evidence counts only when it maps to the resource under review and,
  when the catalog names one, to that resource's backup resource ID.
- The credential broker validates the catalog credential profile and issues a
  TTL-bound execution lease; it never returns raw database credentials to agents.
- The catalog is reloaded for each simulation/execution so stale or drifted
  resource state cannot rely on startup-time metadata.
- When configured, live `pg_catalog` discovery reconciles table metadata against
  the configured catalog before policy evaluation.
- The proxy refuses execution unless the lease is claimed and unexpired
  (`expires_at` is required and must be in the future), has not already been
  submitted to that proxy instance, and matches the lease bundle hash, approved
  statement hashes, requested statement hashes, credential profile, preflight
  catalog evidence, and non-empty structural object fingerprint (both against
  `lease.preflight_result["structural_fingerprint"]` and the current
  fingerprint).

The proxy executes only exact approved statements. If a statement differs by
even one token after normalization, the hash changes and the proxy refuses it.

## Replay Protection Scope

Each `PostgresStatementProxy` instance records every `lease_id` it begins
executing in process memory before invoking the statement executor, so a crash
or database error partway through still prevents a second run of that lease,
and expired entries are pruned as newer leases arrive. Because this replay
state lives in the proxy process's memory, a restart within the lease lifetime
(default 300 seconds) forgets which leases ran, and multiple proxy replicas do
not share it. v0.1 expects a single proxy process.

## Transaction Modes

No static SQL parser can inspect the body of a stored function or trigger. To
let PostgreSQL itself refuse hidden writes, `PsycopgStatementExecutor` chooses
one of three transaction modes for each execution, and runs each mode under one
of two identities:

- the allowlisted proxy role (`GAEP_POSTGRES_PROXY_DSN`), only for
  `destructive_approved` bundles;
- a writer role (`GAEP_POSTGRES_PROXY_WRITER_DSN`) for every other bundle. The
  lockdown guards refuse the writer outright, because its login role is not
  allowlisted. Before each writer transaction the proxy checks that the writer
  is not a superuser and not a member of an allowlisted role or a superuser
  role, and refuses to run the bundle otherwise. On PostgreSQL 17 and later it
  also checks that the `event_triggers` setting is on for the writer and that
  the writer cannot turn it off, because two of the three guards do not fire
  while it is off.

Two identities are needed because `gaep.allow_destructive` is ordinary SQL
state: any statement in a transaction can turn it on with `set_config`, so the
setting cannot by itself keep an auto-executed statement from unlocking the
guards. The login role can, because only a superuser can change it.

- `read_only`: selected when every statement in the bundle classifies as a
  plain `SELECT` (`verb == "SELECT"`, `destructive == False`, and
  `availability_risk == False`). The proxy executes `SET TRANSACTION READ ONLY`
  at the start of the transaction so PostgreSQL rejects any write, including one
  hidden inside a stored function. It runs as the writer role, or as the proxy
  role when no writer DSN is configured.
- `destructive_approved`: selected when at least one statement classifies as
  destructive (which the default policy always sends to human review). The
  proxy connects as the allowlisted role, runs a read-write transaction and
  executes `SET LOCAL gaep.allow_destructive = 'on'` as the first statement
  inside the transaction so in-database lockdown guards permit the approved
  destructive action on protected tables.
- `read_write`: selected for all remaining bundles (for example a plain
  `INSERT`, a locking `SELECT ... FOR UPDATE`, or `CREATE INDEX`; an upsert
  that updates rows is destructive). The proxy runs them as the writer role, so
  the database lockdown guards refuse any destructive write against a
  protected table hidden inside them, even one that turns
  `gaep.allow_destructive` on first. Without a writer DSN the proxy refuses
  these bundles. Statements that need table ownership, such as `CREATE INDEX`
  or `REINDEX` on a table the proxy role owns, fail as the writer role; run
  them in a maintenance window.

The proxy always derives `transaction_mode` itself by classifying
`requested_statements` with `PostgresStatementClassifier`. It never accepts a
mode or override flag from the request payload, fails closed with
`ExecutionError` if classification fails, and records `transaction_mode` and
`execution_role` (`proxy` or `writer`) in the execution result details.

## Structural Fingerprint

PostgreSQL object fingerprints are structural hashes over stable metadata:

- table OID
- schema and relation name
- column names, types, defaults, and nullability
- constraints
- indexes
- owner
- partition children
- relevant privileges

Routine storage metadata such as relfilenode is excluded because maintenance
operations can change it without changing the approved object structure.

## SQL Parser

SQL classification uses `postgast`, which is backed by `libpg_query`, the
PostgreSQL server's own parser packaged as a library. `gaep` requires one exact
`postgast` version, because the parser decides which SQL is destructive.

Each statement is written back from its parse tree, and that text is what
reviewers see, what is hashed and what is executed. Comments and layout are
dropped; text inside literals and quoted identifiers is kept as it is. GAEP
parses the text again and refuses the statement if the two parse trees differ,
so what runs is what was classified. A statement whose parse tree is more than
about 100 levels deep, such as an expression that joins more than about 45
strings with `||`, is refused.

`DROP` is accepted only for tables, foreign tables, views, materialized views,
indexes and sequences. Other unsupported constructs, such as dynamic `DO`
blocks, prepared execution, unsafe `COPY PROGRAM`, and unclassified
multi-statement scripts, fail closed.
Statements with `CASCADE` (`DROP_CASCADE` anywhere in the AST, including
`DROP ... CASCADE`, `TRUNCATE ... CASCADE`, and `ALTER TABLE ... DROP ... CASCADE`)
are also rejected because `CASCADE` can affect dependent objects the reviewer
does not see; dependent objects must be dropped or truncated explicitly.

## Deployment Boundary

The in-process proxy remains available for local tests. A standalone FastAPI
proxy service is also available at `gaep.postgres_proxy_service.main:app`.
Configure the control plane with `GAEP_POSTGRES_PROXY_URL` to call it over HTTP,
configure both sides with `GAEP_POSTGRES_PROXY_TOKEN`, and configure the proxy
service itself with `GAEP_POSTGRES_PROXY_DSN` (the allowlisted role) and
`GAEP_POSTGRES_PROXY_WRITER_DSN` (the writer role) so only that service holds
the PostgreSQL execution credentials. The proxy service reads
`GAEP_POSTGRES_ALLOWED_EXECUTION_ROLES` (default `gaep_proxy`) for its writer
check; set it to the same value as the control plane and the lockdown guards.
The control plane should use a separate discovery-only credential through
`GAEP_POSTGRES_DISCOVERY_DSN`, and lists the writer role in
`GAEP_POSTGRES_WRITER_ROLES` (default `gaep_writer`) so bypass detection treats
it as governed and the lockdown verifier checks it is not trusted.

When `GAEP_POSTGRES_PROXY_DSN` is set, the proxy service refuses to start unless
`GAEP_POSTGRES_PROXY_TOKEN` is also configured. In reference mode (when no DSN
is set, or the control plane has no `GAEP_POSTGRES_PROXY_URL`), the proxy checks
the statements but runs no SQL. GAEP still records the transaction as `executed`,
with a note that no SQL was run. Reference mode is for trying GAEP: it can start
without a token, but it logs a startup warning, and it is refused when `GAEP_ENV`
is `production` or when only `GAEP_POSTGRES_PROXY_WRITER_DSN` is set.
It also logs a warning at startup when `GAEP_POSTGRES_PROXY_DSN` is set without
`GAEP_POSTGRES_PROXY_WRITER_DSN`.
Treat `GAEP_POSTGRES_PROXY_TOKEN` as equivalent to control-plane authority:
whoever holds it can submit a lease and statements of their choosing, because the
proxy verifies that the request is internally consistent rather than checking
whether GAEP issued it (leases are not signed in v0.1). Keep the proxy on a
private network and protect the token like the database credential it guards.

When the standalone proxy has `GAEP_POSTGRES_PROXY_DSN`, it re-discovers the
approved relation from `pg_catalog` immediately before executing and uses that
proxy-held fingerprint as the current object identity. It does not trust the
client-supplied current fingerprint in this mode.

Run `make postgres-smoke` for a production-like Compose smoke covering live
discovery, bypass detection, an auto-executed `INSERT` that runs as the writer
role, two-person approval, HTTP proxy execution, and the final table drop as the
proxy role.

## Bypass Detection

Bypass detection is intentionally separate from proxy enforcement. Configure the
control plane with `GAEP_POSTGRES_BYPASS_DETECTION_DSN`, normally a discovery
or monitoring role with `pg_read_all_stats`, set
`GAEP_POSTGRES_ALLOWED_EXECUTION_ROLES` to the dedicated GAEP proxy role list,
and set `GAEP_POSTGRES_WRITER_ROLES` to the proxy's writer roles. Sessions of
both lists are GAEP's own and do not raise alerts.

The detector scans `pg_stat_activity`, parses active or idle-in-transaction SQL,
matches referenced relations against the protected catalog, and stores
high-severity `BypassAlert` records when non-GAEP roles touch protected tables.
Schema-qualified references match that exact schema and table in the session's
database; unqualified table references match every cataloged protected table with
that name in the same database regardless of schema, because a session's
`search_path` can resolve outside `public`. Alerts are exposed through
`/audit/bypass-alerts`, `/audit/bypass-alerts/scan`, the review dashboard, and
the ledger event stream. Set `GAEP_POSTGRES_BYPASS_SCAN_INTERVAL_SECONDS` to a
positive value to run the scanner in the background. Open alerts can be
acknowledged or resolved from the audit API or dashboard; lifecycle changes are
also written to the ledger.

## Retry Rule

If execution becomes uncertain, the proxy must not blindly retry. The lease must
move to an explicit uncertain or failed state for human/operator review.
