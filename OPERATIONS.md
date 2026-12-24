## GAEP Operations Guide

This document covers the operational path for running GAEP v0.1, backing up its state, and handling schema changes safely.

## Deployment Paths

### Local Single-Process Path

This path is intended for development and manual evaluation.

```bash
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
python3 scripts/demo_repo_setup.py --path ./tmp/gaep-demo-repo

GAEP_DB_PATH=./tmp/gaep.db \
GAEP_REPO_ALLOWLIST=$(pwd)/tmp/gaep-demo-repo \
GAEP_FILESYSTEM_ALLOWLIST=$(pwd)/tmp/files \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

If you want remote anchoring in local development, start the reference anchor service in a second terminal:

```bash
GAEP_ANCHOR_LOG_PATH=./tmp/gaep-anchor.jsonl \
./.venv/bin/uvicorn gaep.anchor_service.main:app --reload --port 8182
```

Then point GAEP at it:

```bash
GAEP_LEDGER_ANCHOR_URL=http://127.0.0.1:8182/anchor \
GAEP_DB_PATH=./tmp/gaep.db \
GAEP_REPO_ALLOWLIST=$(pwd)/tmp/gaep-demo-repo \
GAEP_FILESYSTEM_ALLOWLIST=$(pwd)/tmp/files \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

### Multi-Process Path

The repository ships a reference multi-process deployment in [compose.yaml](compose.yaml).

It runs:
- the GAEP API (`gaep`) on `http://127.0.0.1:8000`
- the reference anchor service (`anchor`) on internal port `8182`
- the standalone PostgreSQL statement proxy (`postgres-proxy`) on `http://127.0.0.1:8183`
- PostgreSQL 17 (`postgres`) on `127.0.0.1:15432` with data stored in the `postgres_data` Docker volume

Bring it up with:

```bash
mkdir -p tmp
GAEP_UID=$(id -u) GAEP_GID=$(id -g) docker compose up --build
```

The compose file bind-mounts `./tmp` on the host to `/workspace/tmp` inside both `gaep` and `anchor`, so `gaep.db`, `gaep-anchor.jsonl`, and governed local workspaces under `./tmp/governed` persist on the host. GAEP may change only `./tmp/governed`, which keeps the database and the anchor log out of its reach. Those two containers run as `GAEP_UID:GAEP_GID` (default `1000:1000`) so they can write `./tmp`; on Linux, set both to your own user as shown. `make postgres-smoke` sets them for you.

The `postgres` service keeps its bootstrap superuser (`postgres`) separate from GAEP's execution roles. On first start, [scripts/compose/postgres-init.sql](scripts/compose/postgres-init.sql) creates `gaep_proxy`, which runs approved destructive statements, and `gaep_writer`, which runs every other statement, both as ordinary roles. The passwords in `compose.yaml` and that script are local demo values.

## Runtime State

GAEP v0.1 persists important state in:
- the SQLite database at `GAEP_DB_PATH`
- the local JSONL anchor log at `GAEP_LEDGER_ANCHOR_PATH` or `GAEP_ANCHOR_LOG_PATH`
- the governed target repos or filesystem roots themselves

If you are using remote HTTP anchoring, the remote anchor backend is also part of the effective audit state.

## Backup And Restore

### What To Back Up

Back up all of the following together:
- `gaep.db` or the configured SQLite database path
- any local anchor logs such as `gaep-anchor.jsonl`
- the governed target repositories or governed filesystem roots when they matter for audit or compensation

If you split these, you can lose audit continuity or make compensation records harder to interpret later.

### Safe Backup Procedure

For a local runtime, stop the local GAEP and anchor processes first, then copy the files:

```bash
mkdir -p backups
STAMP=$(date +%Y%m%d-%H%M%S)
cp ./tmp/gaep.db "./backups/gaep.db.${STAMP}"
if [ -f ./tmp/gaep-anchor.jsonl ]; then
  cp ./tmp/gaep-anchor.jsonl "./backups/gaep-anchor.jsonl.${STAMP}"
fi
```

For Docker Compose (`compose.yaml` bind-mounts `./tmp` to `/workspace/tmp` in `gaep` and `anchor`):

```bash
mkdir -p backups
STAMP=$(date +%Y%m%d-%H%M%S)
docker compose stop gaep anchor
cp ./tmp/gaep.db "./backups/gaep.db.${STAMP}"
if [ -f ./tmp/gaep-anchor.jsonl ]; then
  cp ./tmp/gaep-anchor.jsonl "./backups/gaep-anchor.jsonl.${STAMP}"
fi
docker compose start anchor gaep
```

If you also use the `postgres` service in `compose.yaml`, back up the `postgres_data` volume (or run `pg_dump` against it) from the same maintenance window.

### Restore Procedure

Restore both the database and the anchor log from the same backup timestamp (`<STAMP>`).

For a local runtime (with GAEP and anchor stopped):

```bash
cp "./backups/gaep.db.<STAMP>" ./tmp/gaep.db
if [ -f "./backups/gaep-anchor.jsonl.<STAMP>" ]; then
  cp "./backups/gaep-anchor.jsonl.<STAMP>" ./tmp/gaep-anchor.jsonl
fi
```

For Docker Compose:

```bash
docker compose stop gaep anchor
cp "./backups/gaep.db.<STAMP>" ./tmp/gaep.db
if [ -f "./backups/gaep-anchor.jsonl.<STAMP>" ]; then
  cp "./backups/gaep-anchor.jsonl.<STAMP>" ./tmp/gaep-anchor.jsonl
fi
docker compose start anchor gaep
```

After restore, restart GAEP and let startup integrity verification run before accepting traffic.

## Ledger Migration Policy

GAEP v0.1 currently uses lightweight startup migrations in the SQLite initializer. These migrations are intentionally conservative and additive.

Current policy:
- additive columns are acceptable in v0.1
- destructive schema rewrites are not
- runtime startup should be able to open an older v0.1 database and bring it forward safely

Examples already in the reference implementation:
- adding the `signature` column to `ledger_entries`

### Before Any Schema Change

Before changing GAEP persistence:
- back up the SQLite database
- back up all local anchor logs
- record the previous schema shape in the PR or release notes
- document whether the change is additive, compatible, or breaking

### If A Migration Is Breaking

If a schema change cannot be handled additively:
- do not silently patch it into startup initialization
- create an explicit migration note in the release documentation
- document rollback expectations
- and treat the change as post-v0.1 unless it is required to preserve correctness

## Release-Oriented Checks

Before calling GAEP v0.1 operationally ready:
- run the full test suite
- regenerate checked-in schemas
- verify `/audit/ledger` and `/audit/ledger/events`
- verify anchor persistence for whichever backend you deploy
- verify startup integrity checks against the restored runtime state
