## GAEP Canonical Demo

This is the canonical GAEP v0.1 use case:

**An AI agent proposes a code change to a local Git repository, GAEP simulates it, forces human approval for risky scope, executes it only after approval, records the full audit trail, and exposes anchored evidence through the audit API.**

This demo illustrates the difference between:
- direct or runtime-specific agent execution controls,
- and a portable governed-execution lifecycle where side effects are simulated, evaluated, approved, executed, compensated, and auditable through explicit protocol artifacts.

## Why This Demo

This use case exercises the core GAEP design premise:

GAEP is not an agent framework. It is a portable execution-governance layer between an agent-proposed action and a real side effect.

The Git adapter is used for the canonical demo because:
- the side effect is obvious,
- the simulation is meaningful,
- approval is easy to understand,
- compensation is concrete,
- and the audit trail is inspectable.

## Demo Outcome

By the end of the demo, a reviewer should see:
- one transaction rejected by policy,
- one transaction gated for approval,
- one approved transaction executed,
- one compensation event,
- and one anchored audit trail visible through `/audit/ledger` and `/audit/ledger/events`.

## Demo Setup

Create the environment:

```bash
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
mkdir -p tmp
python3 scripts/demo_repo_setup.py --path ./tmp/gaep-demo-repo
```

Start the reference anchor service:

```bash
GAEP_ANCHOR_LOG_PATH=./tmp/gaep-anchor.jsonl \
./.venv/bin/uvicorn gaep.anchor_service.main:app --reload --port 8182
```

Start GAEP with remote anchoring enabled:

```bash
GAEP_DB_PATH=./tmp/gaep.db \
GAEP_REPO_ALLOWLIST=$(pwd)/tmp/gaep-demo-repo \
GAEP_FILESYSTEM_ALLOWLIST=$(pwd)/tmp/files \
GAEP_LEDGER_ANCHOR_URL=http://127.0.0.1:8182/anchor \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

Prepare example payloads:

```bash
sed "s|__REPO_PATH__|$(pwd)/tmp/gaep-demo-repo|g" \
  examples/reject_transaction.json > /tmp/gaep-reject.json

sed "s|__REPO_PATH__|$(pwd)/tmp/gaep-demo-repo|g" \
  examples/requires_approval_transaction.json > /tmp/gaep-approval.json
```

## Demo Flow

### 1. Show Policy Rejection

Submit the rejection example:

```bash
./.venv/bin/python gaep_cli.py propose /tmp/gaep-reject.json
```

What this proves:
- GAEP does not blindly execute low-confidence actions.
- Policy rejection is a first-class terminal outcome.

### 2. Show Approval Gating

Submit the large-diff example:

```bash
./.venv/bin/python gaep_cli.py propose /tmp/gaep-approval.json
```

Expected result:
- the transaction lands in `awaiting_approval`
- no repo mutation happens yet

What this proves:
- simulation happens before side effects
- policy can hold execution behind human review

### 3. Review Before Execution

Open:

```text
http://127.0.0.1:8000/review
```

What to point out:
- reviewer summary
- file-level change brief
- policy rationale
- touched files
- raw evidence below the human summary

What this proves:
- GAEP is built for inspection as well as enforcement

### 4. Approve And Execute

Approve the gated transaction:

```bash
./.venv/bin/python gaep_cli.py approve <transaction_id> --approved-by reviewer
```

What this proves:
- side effects happen only after approval
- execution is recorded as part of the lifecycle

### 5. Inspect Audit State

Inspect the live audit status:

```bash
curl -sS http://127.0.0.1:8000/audit/ledger
curl -sS 'http://127.0.0.1:8000/audit/ledger/events?transaction_id=<transaction_id>&limit=20'
```

What to point out:
- current ledger head
- latest anchor record
- matching anchored hash and ledger head
- recent lifecycle events for the approved transaction

What this proves:
- post-execution evidence is available through the API
- audit state is not trapped inside SQLite

### 6. Compensate

Compensate the executed transaction:

```bash
./.venv/bin/python gaep_cli.py compensate <transaction_id>
```

Then inspect the audit events again:

```bash
curl -sS 'http://127.0.0.1:8000/audit/ledger/events?transaction_id=<transaction_id>&limit=20'
```

What this proves:
- GAEP models compensation explicitly
- the audit trail captures both execution and reversal attempts

## What The Demo Shows

The key message is:

Without a GAEP-style protocol boundary, this action would either be applied directly by an agent integration or governed through product-specific approvals and logs.

With GAEP, the same action was:
- simulated first,
- policy checked,
- held for approval,
- executed only after human review,
- anchored outside the main database,
- and exposed through an audit API.

That is the execution-governance contract GAEP defines.
