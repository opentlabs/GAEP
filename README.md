# GAEP

**Governed Action Execution Protocol**

GAEP is an open protocol and reference implementation for simulation-first,
policy-gated execution of agent-proposed actions.

![A PostgreSQL role that owns a table is refused DROP TABLE and an unbounded DELETE on it; a superuser using replica mode is refused as well; the GAEP proxy role then executes a delete inside a transaction approved with gaep.allow_destructive](https://raw.githubusercontent.com/opentlabs/GAEP/main/docs/demo/lockdown.gif)

Every line above is real `psql` output. The agent's database role owns that
table and holds every privilege on it, so PostgreSQL alone would let it destroy
the table. The guards refuse. They also refuse a superuser who sets
`session_replication_role='replica'`, the standard way to make PostgreSQL skip
triggers, though a superuser still has other ways past the guards (see below).
The guards live inside the database, not in an approval workflow in front of
it.

Run it yourself in about a minute, from a clone of this repo (Docker required):

```bash
git clone https://github.com/opentlabs/GAEP.git
cd GAEP
make lockdown-demo

# when you are done, remove the throwaway container
make lockdown-demo-down
```

That starts a throwaway PostgreSQL instance, makes an application role the owner
of a protected table, installs the guards, and prints the commands to try to
destroy it. Replica mode is blocked because the guards are installed
`ENABLE ALWAYS`. In the first version it was a working bypass, written up in
[the postmortem](https://github.com/opentlabs/GAEP/blob/main/docs/POSTMORTEM_REPLICA_BYPASS.md).

In July 2025, an AI coding agent deleted a production database during an
explicitly declared code freeze and incorrectly reported that rollback was
not possible. The failures in that incident are mapped to specific GAEP
controls in the [incident case study](https://github.com/opentlabs/GAEP/blob/main/docs/CASE_STUDY_REPLIT_INCIDENT.md).

Agents propose; GAEP simulates the impact, evaluates policy, collects
evidence-bound human approvals when needed, executes through a
credential-isolated proxy, and records everything in a tamper-evident ledger.
On the governed path, an action that is not approved is recorded in the ledger
and is not applied to the target system.

GAEP enforces the boundary inside the target system rather than at the
approval layer alone: for PostgreSQL, GAEP installs in-database
guards (two event triggers plus per-table triggers) so the database itself
refuses destructive commands unless the session logged in as the GAEP proxy
role, including from the role that owns the table. The proxy
logs in as that role only for statements it classifies as destructive; it runs
everything else, including statements that auto-execute, as a writer role the
guards refuse. A lockdown verifier re-proves that the guards are in place, on
demand or on a schedule. A PostgreSQL superuser remains the trust root: it can
switch its session to the proxy role, turn event triggers off or remove the
guards, so superuser and proxy credentials must stay out of agent runtimes and
application configuration, and the verifier reports every login-capable superuser as
residual risk. The
[safety invariants](https://github.com/opentlabs/GAEP/blob/main/docs/SAFETY_INVARIANTS.md)
list this and the other known limits.

The current reference server supports four adapters:
- Git-backed unified diffs inside allowlisted repositories
- Governed filesystem writes inside an allowlisted root
- A proposal-only safety gateway for protected production resources
- A PostgreSQL-first protected-operation adapter that produces safety cases and
  executes only through an exact-statement proxy contract

## Install

```bash
pip install gaep                 # protocol, reference server, CLI
pip install 'gaep[mcp]'          # plus the MCP server
```

Installing provides three commands: `gaep` (the CLI), `gaep-install-lockdown`
(the PostgreSQL guard installer) and `gaep-mcp` (the MCP server). To use GAEP
from Claude Code or another MCP client, see [docs/MCP.md](https://github.com/opentlabs/GAEP/blob/main/docs/MCP.md).

## How GAEP works

Agents can already reason, call tools, and operate across real systems, and
several coding-agent products already include permissions, approvals,
sandboxing, hooks, and audit controls. A portable contract for deciding whether
an agent-proposed action should actually be allowed to cause side effects is a
distinct layer from those controls. GAEP defines that layer:

1. A client submits a transaction containing one or more agent-proposed actions.
2. The system simulates expected impact without applying permanent side effects.
3. A policy engine decides whether the transaction is auto-executable, requires approval, or must be rejected.
4. If approved or auto-executable, the adapter executes the transaction against the target system.
5. If compensation is later requested, the adapter attempts a compensating action.
6. The full lifecycle is recorded in a tamper-evident ledger.

GAEP is simulation-first, policy-gated, approval-aware, adapter-scoped,
audit-oriented, and compensation-based where reversibility is possible. It is
not a general agent interoperability protocol, a workflow engine, a distributed
transaction protocol, or a promise of universal rollback.

v0.1 is intentionally narrow. The goal is not breadth: it is to make governed
execution semantics concrete and testable on the four adapters listed above.

## Release Snapshot

GAEP v0.1 is the frozen reference line for governed agent action execution.

If you want the fastest path to evaluating the project:
- read the [v0.1.0 release notes](https://github.com/opentlabs/GAEP/blob/main/RELEASE_NOTES_v0.1.0.md) and the [changelog](https://github.com/opentlabs/GAEP/blob/main/CHANGELOG.md)
- run the [canonical demo](https://github.com/opentlabs/GAEP/blob/main/CANONICAL_DEMO.md)
- verify the release snapshot with `make release-check`

## 5-Minute Quickstart

This Quickstart runs **from a clone of this repository**. It uses `scripts/`,
`examples/`, and `policies/`, none of which ship in the `pip install gaep`
distribution, and it invokes the CLI as `./.venv/bin/python gaep_cli.py`. If you
installed with `pip install gaep` instead, the same CLI is on your `PATH` as
`gaep`. Substitute `gaep` for `./.venv/bin/python gaep_cli.py` throughout, and
supply your own transaction JSON in place of the `examples/` payloads.

If Python 3, Git, and `venv` are already available on your machine, this gets you from clone to first governed transaction in a few minutes.

### 1. Clone the repository, create a virtual environment, and install dependencies

```bash
git clone https://github.com/opentlabs/GAEP.git
cd GAEP
python3 -m venv .venv
./.venv/bin/pip install -e '.[dev]'
```

Installing the project resolves dependencies from `pyproject.toml` (the single
source of dependencies) and puts `gaep`, `gaep-install-lockdown`, and `gaep-mcp`
on your `PATH` (`gaep-mcp` also needs the optional MCP dependency:
`./.venv/bin/pip install -e '.[dev,mcp]'`). `requirements.txt` contains
`-e .[dev]` so `./.venv/bin/pip install -r requirements.txt` (used by the
`Makefile` and CI) installs the project in editable mode with the `dev` extra.

### 2. Create a demo repository

This creates a clean local Git repo on a safe branch named `gaep-demo`.

```bash
python3 scripts/demo_repo_setup.py --path ./tmp/gaep-demo-repo
```

### 3. Start the API server

GAEP changes only the repositories and folders that these two allowlists name.
Without them it refuses every Git and filesystem change. Keep GAEP's own files,
such as its database, outside them.

```bash
mkdir -p ./tmp/files
GAEP_DB_PATH=./tmp/gaep.db \
GAEP_REPO_ALLOWLIST=$(pwd)/tmp/gaep-demo-repo \
GAEP_FILESYSTEM_ALLOWLIST=$(pwd)/tmp/files \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

This runs without login, so anyone who can reach the server can approve changes.
Before you connect an agent, [turn on login](https://github.com/opentlabs/GAEP/blob/main/docs/CONFIGURATION.md#authentication-and-reviewer-roles)
and give the agent a token with the proposer role only.

### 4. Prepare an example transaction JSON file

Git examples under [examples](https://github.com/opentlabs/GAEP/blob/main/examples) use the placeholder `__REPO_PATH__`. The filesystem example uses `__ROOT_PATH__`.

```bash
sed "s|__REPO_PATH__|$(pwd)/tmp/gaep-demo-repo|g" \
  examples/auto_execute_transaction.json > /tmp/gaep-auto.json
```

### 5. Submit a transaction through the CLI

```bash
./.venv/bin/python gaep_cli.py propose /tmp/gaep-auto.json
```

### 6. Try the other example flows

Policy rejection:

```bash
sed "s|__REPO_PATH__|$(pwd)/tmp/gaep-demo-repo|g" \
  examples/reject_transaction.json > /tmp/gaep-reject.json
./.venv/bin/python gaep_cli.py propose /tmp/gaep-reject.json
```

Manual approval:

```bash
sed "s|__REPO_PATH__|$(pwd)/tmp/gaep-demo-repo|g" \
  examples/requires_approval_transaction.json > /tmp/gaep-approval.json
./.venv/bin/python gaep_cli.py propose /tmp/gaep-approval.json
./.venv/bin/python gaep_cli.py approve <transaction_id> --approved-by reviewer
```

Manual rejection:

```bash
./.venv/bin/python gaep_cli.py reject <transaction_id> \
  --rejected-by reviewer \
  --reason "too much surface area"
```

Compensation:

```bash
./.venv/bin/python gaep_cli.py compensate <transaction_id>
```

Filesystem write:

```bash
sed "s|__ROOT_PATH__|$(pwd)/tmp/files|g" \
  examples/filesystem_write_transaction.json > /tmp/gaep-filesystem.json
./.venv/bin/python gaep_cli.py propose /tmp/gaep-filesystem.json
```

Production safety rejection:

```bash
./.venv/bin/python gaep_cli.py propose \
  examples/production_database_delete_transaction.json
./.venv/bin/python gaep_cli.py propose \
  examples/s3_backup_delete_transaction.json
./.venv/bin/python gaep_cli.py propose \
  examples/railway_service_delete_transaction.json
```

These model agent-proposed production deletions for Railway/database and
S3-compatible backup resources. The local policy rejects them before execution
because production destructive actions are prohibited by default. S3 and Railway
are explicitly marked as `deferred_fail_closed`: GAEP classifies and denies the
dangerous proposal, but it does not claim provider-level proxy enforcement for
those platforms yet.

PostgreSQL hard-boundary safety case:

The catalog settings are read by the GAEP server process; the CLI is only an
HTTP client. GAEP refuses to act on a catalog older than
`GAEP_POSTGRES_CATALOG_MAX_AGE_MINUTES` (60 by default), so first copy the
sample catalog with a current `freshness_timestamp`:

```bash
sed -E "s|\"freshness_timestamp\": \"[^\"]*\"|\"freshness_timestamp\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"|" \
  examples/postgres_catalog.json > tmp/postgres_catalog.json
```

Stop the server from step 3 and restart it with the catalog configured:

```bash
GAEP_DB_PATH=./tmp/gaep.db \
GAEP_REPO_ALLOWLIST=$(pwd)/tmp/gaep-demo-repo \
GAEP_FILESYSTEM_ALLOWLIST=$(pwd)/tmp/files \
GAEP_POSTGRES_CATALOG_PATH=$(pwd)/tmp/postgres_catalog.json \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

Then propose the sample PostgreSQL transaction:

```bash
./.venv/bin/python gaep_cli.py propose \
  examples/postgres_drop_table_transaction.json
```

The response has `status: "awaiting_approval"`, the policy decision
`REQUIRE_APPROVAL` ("postgres production destructive actions require two-person
approval and proxy execution"), `requires_two_person_approval: true` and
`blocking_evidence_gaps: []`. Approving it takes two different reviewers. If
the catalog is more than an hour old, GAEP fails closed instead: the simulation
reports `catalog_stale` as a blocking evidence gap and the proposal is rejected
with HTTP 403 (`policy_rejected`).

No database is connected in this example. After the second approval GAEP checks
the statement again and records the transaction as `executed`, but it runs no
SQL, and the execution record says so. To run statements, connect the
[PostgreSQL proxy](https://github.com/opentlabs/GAEP/blob/main/docs/POSTGRES_PROXY.md).

This models a production PostgreSQL destructive statement. The adapter parses
and classifies the SQL with a PostgreSQL parser, binds approval to statement
hashes and a structural resource fingerprint, requires backup evidence, and
routes execution through a proxy contract rather than handing raw database
credentials to the agent.

Connecting the PostgreSQL adapter to a live database (catalog discovery,
backup evidence, the standalone proxy, and bypass detection) is covered in
[docs/CONFIGURATION.md](https://github.com/opentlabs/GAEP/blob/main/docs/CONFIGURATION.md#postgresql).

### 7. Use the API directly with curl

Auto-execute:

```bash
curl -sS http://127.0.0.1:8000/transactions \
  -H 'content-type: application/json' \
  --data @/tmp/gaep-auto.json
```

Get status:

```bash
curl -sS http://127.0.0.1:8000/transactions/<transaction_id>
```

List recent transactions (read-only, most recent first; `limit` defaults to 50
and caps at 200, `status` filters by lifecycle state):

```bash
curl -sS 'http://127.0.0.1:8000/transactions?limit=20'
curl -sS 'http://127.0.0.1:8000/transactions?status=awaiting_approval&limit=20'
```

Inspect audit status:

```bash
curl -sS http://127.0.0.1:8000/audit/ledger
```

Inspect recent ledger events:

```bash
curl -sS 'http://127.0.0.1:8000/audit/ledger/events?limit=20'
curl -sS 'http://127.0.0.1:8000/audit/ledger/events?transaction_id=<transaction_id>&limit=20'
```

Approve:

```bash
curl -sS http://127.0.0.1:8000/transactions/<transaction_id>/approve \
  -H 'content-type: application/json' \
  --data '{"approved_by":"reviewer"}'
```

Reject:

```bash
curl -sS http://127.0.0.1:8000/transactions/<transaction_id>/reject \
  -H 'content-type: application/json' \
  --data '{"rejected_by":"reviewer","reason":"too much surface area"}'
```

Compensate:

```bash
curl -sS -X POST http://127.0.0.1:8000/transactions/<transaction_id>/compensate
```

### 8. Inspect the OpenAPI contract, review dashboard, and export JSON Schemas

Live API docs:

```text
http://127.0.0.1:8000/docs
http://127.0.0.1:8000/openapi.json
http://127.0.0.1:8000/review
```

Export checked-in JSON Schemas:

```bash
./.venv/bin/python scripts/export_schemas.py
```

### 9. Use the Makefile shortcuts

If you prefer one-command flows:

```bash
make install
make demo
make examples
make dev
make anchor-dev
make test
make schemas
make postgres-smoke
make lockdown-demo
make lockdown-demo-down
make release-check
make clean-tmp
```

`make help` prints the same targets with one-line descriptions. These targets
live in the repository's `Makefile` and are available only from a clone, not
from `pip install gaep`.

## Lock down a real PostgreSQL database

```bash
# Install the guards (requires a superuser DSN; idempotent)
gaep-install-lockdown --apply \
  --dsn postgresql://postgres:...@db.internal/app \
  --catalog /path/to/postgres_catalog.json

# Prove they are still in place (exit code 0 only when locked_down)
gaep verify-lockdown
```

`gaep-install-lockdown` and `gaep` are installed with the package. From a clone
of this repo the equivalents are
`./.venv/bin/python -m scripts.install_postgres_lockdown` and
`./.venv/bin/python gaep_cli.py`, and `examples/postgres_catalog.json` is a
ready-made sample catalog to point `--catalog` at.

The installer creates three guards. An event trigger blocks guarded DDL
across the database (`DROP TABLE`, `ALTER TABLE`, `DROP TYPE` and friends,
plus `CREATE TRIGGER`, `CREATE FUNCTION` and the other commands that plant
code). A second event trigger runs after PostgreSQL has worked out everything
a command would drop, `CASCADE` included, and refuses any command, whatever it
is, that would drop a table, column, view, index, constraint, column default,
trigger, rule, policy or function. A
statement-level `BEFORE DELETE OR TRUNCATE OR UPDATE` trigger sits on every
protected table. All three refuse unless the login role and the current role
are both in `GAEP_POSTGRES_ALLOWED_EXECUTION_ROLES` and the transaction has set
`SET LOCAL gaep.allow_destructive = 'on'`. Checking the login role means a
foreign-key cascade, a `SECURITY DEFINER` function or `SET ROLE` cannot lend
another role the proxy's identity. Give the proxy a separate writer role for
everything that is not destructive (`GAEP_POSTGRES_PROXY_WRITER_DSN`; see
[POSTGRES_PROXY.md](https://github.com/opentlabs/GAEP/blob/main/docs/POSTGRES_PROXY.md#transaction-modes)),
because SQL inside a statement can turn the setting on but cannot change the
login role. Install extensions and run schema migrations before the guards, or
in a maintenance window followed by re-running the installer: once the guards
are in place, the commands above are refused anywhere in the database outside
an approved proxy transaction, and the proxy refuses statements it cannot
classify, such as `ALTER TYPE` and `CREATE FUNCTION`.
The guard functions pin `search_path = pg_catalog, pg_temp` and use
schema-qualified operators so caller `search_path` changes cannot bypass them.
The guards protect each other: disabling the table trigger requires
`ALTER TABLE`, which the DDL event trigger blocks. If a superuser drops,
disables, or alters the guards, the verifier compares the live guard definitions, trigger
types, grants (including `PUBLIC`), and role memberships against the expected
configuration and reports critical drift on the next scan. It also reports a
writer role that is allowlisted or superuser-equivalent, a database owner other
than a superuser or the proxy role (the owner can `DROP DATABASE`, which event
triggers cannot see), every member of the proxy role whatever its grant options
(a member that can `SET ROLE` to it can change its password, since a role may
change its own, and `ADMIN OPTION` anywhere along the way lets a member grant
itself that), and every login role that is a member of a superuser role or of a
predefined role that can gain superuser-level access. PostgreSQL 17 added a
setting, `event_triggers`, that turns every event trigger off, and with it two
of the three guards. Only a superuser or a role granted that setting can change
it. The verifier reports as critical a database or role where it is off, and any
role that has been granted it. The guards and the verifier are tested against
PostgreSQL 16, 17, 18 and 19. `GET /audit/postgres-lockdown`
returns the verification report; set
`GAEP_POSTGRES_LOCKDOWN_SCAN_INTERVAL_SECONDS` to re-verify on a schedule and
write drift to the ledger. Details and residual limits are documented in
[SAFETY_INVARIANTS.md](https://github.com/opentlabs/GAEP/blob/main/docs/SAFETY_INVARIANTS.md).

## Configuration

The quickstart sets only the database path and the two allowlists. Everything
else is set with environment variables and documented in [docs/CONFIGURATION.md](https://github.com/opentlabs/GAEP/blob/main/docs/CONFIGURATION.md):

- bearer-token authentication with proposer and reviewer roles, and the browser
  review UI;
- external policy through a generic HTTP hook or OPA, and signed policy bundles;
- HMAC ledger signing and external or remote ledger anchoring;
- PostgreSQL live discovery, backup evidence, the standalone proxy, and bypass
  detection;
- break-glass approvals and credential leases;
- a global kill switch and rate limits;
- request IDs and metrics.

Setting `GAEP_ENV=production` turns the safety controls from opt-in into
required: GAEP refuses to start until authentication, a signed policy bundle,
ledger signing and anchoring, rate limits, and strong production approvals are
configured ([full list](https://github.com/opentlabs/GAEP/blob/main/docs/CONFIGURATION.md#production-mode)).

## Repository Docs

- [GAEP spec](https://github.com/opentlabs/GAEP/blob/main/SPEC.md)
- [Operations guide](https://github.com/opentlabs/GAEP/blob/main/OPERATIONS.md)
- [Configuration reference](https://github.com/opentlabs/GAEP/blob/main/docs/CONFIGURATION.md)
- [Release policy](https://github.com/opentlabs/GAEP/blob/main/RELEASE.md)
- [Changelog](https://github.com/opentlabs/GAEP/blob/main/CHANGELOG.md)
- [Contributing](https://github.com/opentlabs/GAEP/blob/main/CONTRIBUTING.md)
- [Security policy](https://github.com/opentlabs/GAEP/blob/main/SECURITY.md)
- [v0.1.0 release notes](https://github.com/opentlabs/GAEP/blob/main/RELEASE_NOTES_v0.1.0.md)
- [Canonical demo](https://github.com/opentlabs/GAEP/blob/main/CANONICAL_DEMO.md)
- [Example payloads](https://github.com/opentlabs/GAEP/blob/main/examples)
- [OPA example policies](https://github.com/opentlabs/GAEP/blob/main/policies/opa/README.md)
- [JSON Schemas](https://github.com/opentlabs/GAEP/blob/main/schemas)
- [Incident case study (would GAEP have prevented it?)](https://github.com/opentlabs/GAEP/blob/main/docs/CASE_STUDY_REPLIT_INCIDENT.md)
- [Postmortem: the replica-mode bypass](https://github.com/opentlabs/GAEP/blob/main/docs/POSTMORTEM_REPLICA_BYPASS.md)
- [Using GAEP from an MCP client](https://github.com/opentlabs/GAEP/blob/main/docs/MCP.md)
- [Lockdown demo](https://github.com/opentlabs/GAEP/blob/main/docs/demo/README.md)
- [Safety invariants](https://github.com/opentlabs/GAEP/blob/main/docs/SAFETY_INVARIANTS.md)
- [Threat model](https://github.com/opentlabs/GAEP/blob/main/docs/THREAT_MODEL.md)
- [PostgreSQL proxy contract](https://github.com/opentlabs/GAEP/blob/main/docs/POSTGRES_PROXY.md)

## Current Status

This repository includes:
- the GAEP v0.1 protocol spec,
- a Python reference implementation,
- a CLI,
- an installable package (`pip install gaep`) that registers the `gaep`,
  `gaep-install-lockdown`, and `gaep-mcp` commands,
- an MCP server that lets an agent propose and read through the protocol
  without being able to approve, reject or reverse anything
  ([docs/MCP.md](https://github.com/opentlabs/GAEP/blob/main/docs/MCP.md)),
- sample transaction payloads,
- and an automated test suite.

Current hardening controls:
- PostgreSQL in-database lockdown guards (DDL and `sql_drop` event triggers
  plus per-table destructive-DML triggers) with pinned `search_path`, a
  login-role check and a per-transaction `gaep.allow_destructive` gate that
  block ungoverned destructive commands at the database itself,
- a statement proxy with two database identities: the allowlisted role for
  approved destructive statements and an untrusted writer role for everything
  else,
- a lockdown verifier (`/audit/postgres-lockdown`, `gaep verify-lockdown`, or
  `python gaep_cli.py verify-lockdown` from a clone) that checks guard
  definitions, trigger metadata, grants including `PUBLIC`, role memberships,
  and residual risk as drift,
- `GAEP_ENV=production` fail-closed startup validation of the safety controls,
- compare-and-swap transaction state transitions that abort on a lost race
  instead of double-executing,
- crash recovery that parks interrupted executions in a terminal
  `execution_uncertain` state and refuses retry until an operator investigates,
- bearer-token auth with proposer and reviewer roles,
- authenticated reviewer browser flow at `/review/login`,
- signed review sessions with CSRF protection for browser actions,
- reviewer-first transaction detail pages with touched files, risk signals, and policy rationale ahead of raw JSON,
- file-level change briefs for Git diffs and filesystem writes before the raw evidence blocks,
- first-class local, generic HTTP, and OPA policy providers,
- optional signed policy bundle verification with startup fail-closed behavior,
- GAEP-controlled break-glass approvals for PostgreSQL emergencies,
- internal credential broker validation for scoped execution leases,
- source-backed backup/RPO evidence checks for PostgreSQL destructive actions,
- global kill switch and proposal/execution rate-limit self-protection controls,
- explicit fail-closed S3 and Railway protected-resource proposal handling,
- request ID propagation from API edge to ledger entries,
- optional HMAC-signed ledger entries with startup verification,
- optional external ledger-head anchoring via a JSONL anchor log outside SQLite,
- optional remote HTTP ledger-head anchoring with startup head verification,
- structured request logs with stable JSON payloads,
- a JSON metrics endpoint at `/metrics`,
- a minimal review dashboard,
- isolated Git execution via prepared commits in temp clones,
- a governed filesystem adapter with compensation support,
- a PostgreSQL safety adapter with exact-statement proxy binding,
- explicit approve and reject flows,
- protected-branch write protection by default,
- repository and filesystem allowlists that refuse every change until they are set,
- diff path safety checks,
- tamper-evident ledger verification,
- and a typed OpenAPI contract backed by checked-in JSON Schemas.

## License

GAEP is open source under the [Apache License 2.0](https://github.com/opentlabs/GAEP/blob/main/LICENSE). Copyright 2026
Open T Labs LLC; see [NOTICE](https://github.com/opentlabs/GAEP/blob/main/NOTICE).
The libraries it installs keep their own licenses. All of them are permissive
except `psycopg` (LGPL-3.0) and `certifi` (MPL-2.0), which GAEP uses unmodified.

Issues, forks, and pull requests are welcome. Pull requests need a one-time
[Contributor License Agreement](https://github.com/opentlabs/GAEP/blob/main/CLA.md); [CONTRIBUTING.md](https://github.com/opentlabs/GAEP/blob/main/CONTRIBUTING.md)
explains how to accept it and how to set up a development environment.
