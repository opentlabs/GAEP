# Configuration reference

GAEP is configured with environment variables. Outside production the server
starts with none of them, but it refuses every Git and filesystem change until
the matching allowlist is set; `GAEP_ENV=production` makes the safety controls
mandatory (see [Production mode](#production-mode)).

A switch takes `1`, `true`, `yes` or `on`, or `0`, `false`, `no` or `off`. An
empty value means that the setting is not set. GAEP refuses to start when a value
is not valid, or when a setting shows that you meant to use a protection that
is off:

- API tokens, a ledger signing secret, or a policy bundle path, manifest path or
  signing secret is set, but the switch that uses it is not;
- a token for the ledger anchor or the PostgreSQL proxy is set, but its URL is
  not;
- a background scan interval is set, but no database to scan is;
- a policy URL is set that the chosen policy provider does not use.

Commands run from the root of a clone, as in the README quickstart. If you
installed with `pip install gaep`, run `uvicorn` and `gaep` from your `PATH`
instead of `./.venv/bin/uvicorn` and `./.venv/bin/python gaep_cli.py`.

## Core settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `GAEP_DB_PATH` | `gaep.db` | SQLite database for transactions, approvals and the ledger. |
| `GAEP_REPO_ALLOWLIST` | empty | Colon-separated repositories, or folders that contain them, that the `git` adapter may change. Empty refuses every change. |
| `GAEP_FILESYSTEM_ALLOWLIST` | empty | Colon-separated folders that the `filesystem` adapter may write in. Empty refuses every write. |
| `GAEP_PROTECTED_BRANCHES` | `main:master` | Colon-separated branches the `git` adapter refuses to write, in any letter case. Patterns are not supported. |
| `GAEP_ALLOW_PROTECTED_BRANCH_WRITES` | `0` | Set to `1` to let the `git` adapter write protected branches. |
| `GAEP_FAIL_ON_LEDGER_ERROR` | `1` | Refuse to start when ledger verification fails. With `0`, the server starts without verifying the ledger. Production requires `1`. |
| `GAEP_REVIEW_SESSION_TTL_SECONDS` | `28800` | Lifetime of a review UI session (8 hours). |
| `GAEP_APP_NAME` | `GAEP` | Name sent to external policy providers in the request context. |
| `GAEP_PROTOCOL_VERSION` | `gaep/v0.1` | Protocol version sent to external policy providers. Leave the default. |

Keep GAEP's own files outside both allowlists. GAEP refuses to change its
database, local anchor log, resource and backup catalogs, policy bundle and
installed code even inside an allowed folder, also through a link, but it cannot recognize files that
belong to another service, such as the log of a separate anchor service.

## Production mode

```bash
GAEP_ENV=production ./.venv/bin/uvicorn gaep.app.main:app
```

With `GAEP_ENV` set to `production` (or `prod`, `prd` or `live`), GAEP refuses
to start unless the safety controls are actually configured (below). Other names
are `development` (the default), `dev`, `local`, `test`, `testing`, `ci`, `qa`,
`uat`, `staging`, `stage`, `demo`, `sandbox` and `preview`. GAEP refuses to
start with any other name, because it may be a misspelt `production`.

Production mode requires these controls: authentication enabled with real
tokens, a signed policy bundle, ledger signing, ledger anchoring, positive
proposal/execution rate limits, and SSO/WebAuthn-strength production approvals.
When break-glass is enabled, it also requires SSO/WebAuthn-strength break-glass
approvals and a quorum of at least three reviewers. An allowlist that names the
root of the disk (`/`) is refused, because it allows everything. A PostgreSQL
catalog needs `GAEP_POSTGRES_PROXY_URL`, because without a proxy GAEP runs no
SQL. The review session secret, the policy bundle signing secret and the ledger
signing secret must each be at least 32 characters, must not be the built-in
default, and must not contain the placeholder text `change-me` or `replace-this`
used in these examples. Every other environment leaves these opt-in, so local
development requires no extra configuration; production inverts the default so a
misconfigured deployment fails at startup instead of running without a boundary.

## Authentication and reviewer roles

Login is off by default, so that you can try GAEP on your own machine. Without
it, GAEP believes whatever name a request gives, and anyone who can reach the
server, including an agent, can approve and undo changes. Turn it on before an
agent uses GAEP. Until then GAEP accepts requests only to an IP address or a
private name such as `localhost`, and refuses changes that a website sends
through your browser. If you publish the container's port, publish it on
`127.0.0.1` only, as [compose.yaml](../compose.yaml) does.

```bash
GAEP_AUTH_ENABLED=1 \
GAEP_API_TOKENS='proposer-token|agent-bot|proposer|api_token;reviewer-token|alice|reviewer|webauthn' \
GAEP_PRODUCTION_APPROVAL_AUTH_STRENGTH=webauthn \
GAEP_REVIEW_SESSION_SECRET="$(openssl rand -hex 32)" \
GAEP_REPO_ALLOWLIST=$(pwd)/tmp/gaep-demo-repo \
GAEP_FILESYSTEM_ALLOWLIST=$(pwd)/tmp/files \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

Each semicolon-separated entry in `GAEP_API_TOKENS` requires 3 or 4
pipe-separated fields: `token|actor_id|role1,role2` or
`token|actor_id|role1,role2|auth_strength`. The roles field is required, and
entries without roles are rejected. The fourth field (`auth_strength`) is
optional and defaults to `api_token`; allowed strengths are `api_token`, `sso`,
and `webauthn`. Production PostgreSQL approvals can require a minimum strength
with `GAEP_PRODUCTION_APPROVAL_AUTH_STRENGTH`; break-glass approvals use
`GAEP_BREAK_GLASS_AUTH_STRENGTH`. Raising either one also discounts unexpired
approvals already recorded at a weaker strength.

Give an agent the `proposer` role only. Someone with both roles can approve their
own request, except for a destructive production PostgreSQL action, which needs
two reviewers who did not submit it.

```bash
GAEP_API_TOKEN=proposer-token \
  ./.venv/bin/python gaep_cli.py propose /tmp/gaep-auto.json
```

Authenticated reviewer UI:

```text
http://127.0.0.1:8000/review/login
```

Use a reviewer token there to open the browser-based approval, rejection, and compensation flow. The review UI now uses a signed, time-bounded session cookie plus hidden CSRF tokens on browser POST actions. The session cookie is scoped to `/review`, so the JSON API remains bearer-token oriented.

`GAEP_REVIEW_SESSION_SECRET` signs that cookie. If it is not set, or is one of the
example values, GAEP uses a random secret, and reviewers sign in again after each
restart.

## Policy providers

### Generic HTTP policy hook

```bash
GAEP_POLICY_PROVIDER=http \
GAEP_EXTERNAL_POLICY_URL=http://127.0.0.1:9000/decide \
GAEP_EXTERNAL_POLICY_TIMEOUT_SECONDS=5 \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

### OPA policy hook

```bash
GAEP_POLICY_PROVIDER=opa \
GAEP_OPA_URL=http://127.0.0.1:8181 \
GAEP_OPA_POLICY_PATH=/v1/data/gaep/decision \
GAEP_EXTERNAL_POLICY_TIMEOUT_SECONDS=5 \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

OPA receives the GAEP transaction, simulation report, and runtime context under `input`, and should return a `result` object shaped like:

```json
{
  "decision": "REQUIRE_APPROVAL",
  "reason": "rego wants a reviewer",
  "policy_version": "opa/gaep/v1"
}
```

A runnable example Rego pack lives under [policies/opa/README.md](../policies/opa/README.md).

### Signed policy bundles

```bash
export GAEP_POLICY_BUNDLE_SIGNING_SECRET='replace-this-with-a-long-random-secret'
./.venv/bin/python scripts/sign_policy_bundle.py \
  policies/opa \
  --policy-version gaep-policy-v0.1

GAEP_REQUIRE_SIGNED_POLICY_BUNDLE=1 \
GAEP_POLICY_BUNDLE_PATH=$(pwd)/policies/opa \
GAEP_POLICY_BUNDLE_MANIFEST_PATH=$(pwd)/policies/opa/policy-bundle.manifest.json \
GAEP_POLICY_BUNDLE_SIGNING_SECRET="$GAEP_POLICY_BUNDLE_SIGNING_SECRET" \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

When signed policy bundles are required, GAEP verifies the manifest at startup
and again during policy evaluation. Startup and destructive-policy evaluation
fail closed if the bundle is missing, unsigned, altered, signed with the wrong
secret, or versioned differently from `GAEP_POLICY_VERSION`. Policy decisions
record the verified bundle hash so approvals are bound to the trusted policy
artifact.

## Ledger signing and anchoring

### Ledger signing

```bash
GAEP_LEDGER_SIGNING_ENABLED=1 \
GAEP_LEDGER_SIGNING_SECRET='replace-this-with-a-long-random-secret' \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

When signing is enabled, GAEP stores an HMAC-backed signature alongside each ledger entry and verifies those signatures during startup integrity checks.

### External ledger anchoring

```bash
GAEP_LEDGER_ANCHOR_PATH=./tmp/gaep-ledger-anchor.jsonl \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

When an anchor path is configured, GAEP appends the current ledger head to an external JSONL anchor log outside SQLite and verifies on startup that the latest anchored head still matches the current ledger head. If an anchor write fails, the ledger entry is kept and the next successful append anchors the new head. With ledger signing enabled, startup also accepts an anchor that lags the head after such a failure, as long as it matches an earlier entry in the verified chain; without signing, a lagging anchor fails startup verification. The accepted lag is logged as `ledger_anchor_behind_head`. Entries after the anchored one are then protected only by their signatures, so treat that log line as an alert and protect `GAEP_LEDGER_SIGNING_SECRET` accordingly.

### Remote HTTP anchoring

```bash
GAEP_LEDGER_ANCHOR_URL=https://anchor.example.com/gaep/ledger \
GAEP_LEDGER_ANCHOR_TIMEOUT_SECONDS=5 \
GAEP_LEDGER_ANCHOR_TOKEN=anchor-service-token \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

When an anchor URL is configured, GAEP:
- `POST`s each new anchor record to that URL,
- `GET`s the latest anchor from that same URL during startup verification,
- expects the latest anchor JSON to include `ledger_entry_id`, `transaction_id`, `ledger_hash`, `ledger_prev_hash`, and `anchored_at`,
- and fails startup if the remote anchor head does not match the current local ledger head.

### Reference HTTP anchor service

```bash
GAEP_ANCHOR_LOG_PATH=./tmp/gaep-anchor.jsonl \
./.venv/bin/uvicorn gaep.anchor_service.main:app --reload --port 8182
```

Then point GAEP at it:

```bash
GAEP_LEDGER_ANCHOR_URL=http://127.0.0.1:8182/anchor \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

If you want bearer auth on the anchor service, set `GAEP_ANCHOR_API_TOKEN` before starting it.
With `GAEP_ENV=production` the anchor service refuses to start without it.
Then set the same value in `GAEP_LEDGER_ANCHOR_TOKEN` on the GAEP server so the remote anchor client sends `Authorization: Bearer ...` on both append and verification requests.

## PostgreSQL

Installing and verifying the in-database lockdown guards is covered in the
[README](../README.md#lock-down-a-real-postgresql-database).

| Variable | Default | Purpose |
| --- | --- | --- |
| `GAEP_POSTGRES_CATALOG_PATH` | unset | Protected resource catalog. Without it, every `postgres` resource is unknown and destructive SQL is rejected. |
| `GAEP_POSTGRES_CATALOG_MAX_AGE_MINUTES` | `60` | Catalog entries older than this are stale, which blocks destructive SQL. |
| `GAEP_POSTGRES_PROXY_TIMEOUT_SECONDS` | `10.0` | Timeout for calls to the standalone proxy (`GAEP_POSTGRES_PROXY_URL`). |
| `GAEP_POSTGRES_LOCKDOWN_DSN` | `GAEP_POSTGRES_DISCOVERY_DSN` | DSN the lockdown verifier (`GET /audit/postgres-lockdown`) connects with. |
| `GAEP_POSTGRES_LOCKDOWN_SCAN_INTERVAL_SECONDS` | `0` | Set to a positive value to verify the lockdown in the background at that interval. |

### Live discovery, backup evidence, standalone proxy, and bypass detection

When `GAEP_POSTGRES_DISCOVERY_DSN` is configured, GAEP discovers live table
metadata from `pg_catalog`, reconciles it against the configured catalog, and
denies destructive actions if the live resource is unknown, stale, or drifted.
When `GAEP_BACKUP_EVIDENCE_CATALOG_PATH` is configured, GAEP verifies
PostgreSQL backup and RPO evidence from that operator-controlled catalog instead
of trusting agent-submitted backup claims alone.
When `GAEP_POSTGRES_PROXY_URL` is configured, the control plane calls the
standalone PostgreSQL proxy service instead of using the in-process reference
proxy. The proxy service receives `GAEP_POSTGRES_PROXY_DSN` (the allowlisted
proxy role, used only for approved destructive statements) and
`GAEP_POSTGRES_PROXY_WRITER_DSN` (a writer role the lockdown guards do not
trust, used for every other statement), keeping the database execution
credentials out of the control plane and away from agents. Without a writer
DSN the proxy refuses non-destructive writes. The proxy service also reads
`GAEP_POSTGRES_ALLOWED_EXECUTION_ROLES` (default `gaep_proxy`) and refuses to
use a writer role that is a superuser or a member of one of those roles, of a
superuser role, or of `pg_execute_server_program`, `pg_read_server_files` or
`pg_write_server_files` (roles that PostgreSQL documents as able to gain
superuser-level access). On PostgreSQL 17 and later it also refuses a writer
role that has the `event_triggers` setting off or may change it, because the
lockdown guards depend on that setting.
Use `GAEP_POSTGRES_PROXY_TOKEN` for the control-plane-to-proxy call and a
separate discovery-only `GAEP_POSTGRES_DISCOVERY_DSN` for live catalog reads.
The proxy service refuses to start when `GAEP_POSTGRES_PROXY_DSN` is set without
`GAEP_POSTGRES_PROXY_TOKEN`. Anyone holding that token can submit statements to
the proxy, so protect it like the database credential behind it (see
[POSTGRES_PROXY.md](POSTGRES_PROXY.md#deployment-boundary)).
For bypass detection, configure `GAEP_POSTGRES_BYPASS_DETECTION_DSN` with a
role that can read `pg_stat_activity`, list the proxy role in
`GAEP_POSTGRES_ALLOWED_EXECUTION_ROLES`, and list the proxy's writer role in
`GAEP_POSTGRES_WRITER_ROLES` (default `gaep_writer`); sessions of those roles
are GAEP's own and raise no alert. The lockdown verifier reports a writer role
that is also allowlisted, a superuser, or a member of a superuser role or of
one of those three roles as critical drift. Bypass alerts are
available at
`/audit/bypass-alerts`, can be triggered with `/audit/bypass-alerts/scan`, and
appear on the review dashboard. Set
`GAEP_POSTGRES_BYPASS_SCAN_INTERVAL_SECONDS` to a positive value to run the
scanner in the background. Alert lifecycle actions are exposed through
`/audit/bypass-alerts/{alert_id}/acknowledge`,
`/audit/bypass-alerts/{alert_id}/resolve`, and matching review-dashboard
buttons.

### Production-like proxy smoke test

```bash
make postgres-smoke
```

This starts Docker Compose services, seeds `public.customers`, generates a live
catalog from `pg_catalog`, opens a direct non-GAEP database session to prove
bypass detection, submits a destructive proposal, records two distinct
approvals, executes through the standalone proxy with `psycopg`, and verifies
that only the proxy dropped the table.

## Break-glass and credential leases

```bash
GAEP_BREAK_GLASS_ENABLED=1 \
GAEP_BREAK_GLASS_REQUIRED_APPROVALS=3 \
GAEP_BREAK_GLASS_TTL_SECONDS=900 \
GAEP_BREAK_GLASS_AUTH_STRENGTH=webauthn \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

Break-glass approvals use
`POST /transactions/{transaction_id}/break-glass/approve` with
`approved_by`, `incident_reference`, and `reason`. The path is intentionally not
a raw credential handoff: it still records critical ledger events, requires
distinct reviewers, expires approvals, recomputes the safety-case binding before
execution, and executes PostgreSQL statements through the GAEP proxy. Each
approval must match the safety case stored for review; if the evidence changed,
the approval is refused and reviewers approve the updated safety case.
`GAEP_BREAK_GLASS_POLICY_VERSION` (default `gaep-break-glass-v0.1`) is part of
the binding, so changing it invalidates outstanding break-glass approvals. In
production mode, break-glass needs `GAEP_BREAK_GLASS_AUTH_STRENGTH` set to
`sso` or `webauthn` and `GAEP_BREAK_GLASS_REQUIRED_APPROVALS` of at least 3.

Credential leases are issued internally by GAEP's broker. The broker validates
the protected resource's catalog credential profile, attaches a TTL using
`GAEP_CREDENTIAL_LEASE_TTL_SECONDS`, and returns an execution lease to the
worker/proxy path. It does not return raw database credentials to agents.

## Kill switch and rate limits

```bash
GAEP_GLOBAL_KILL_SWITCH=1
GAEP_PROPOSAL_RATE_LIMIT_PER_MINUTE=60
GAEP_EXECUTION_RATE_LIMIT_PER_MINUTE=20
```

The kill switch blocks new proposals and executions. Rate limits are per-process
sliding-window guards intended to stop runaway local campaigns; production
deployments should pair them with gateway/provider limits.

## Request IDs and metrics

```bash
curl -i http://127.0.0.1:8000/health -H 'X-Request-ID: demo-request-123'
curl -sS http://127.0.0.1:8000/metrics
```

GAEP echoes `X-Request-ID` on every response, records it in ledger events generated during that request, and emits structured request logs under the `gaep.observability` logger. `/health`, `/metrics` and the API documentation need no token, even with login on. The metrics are counts and timings.
