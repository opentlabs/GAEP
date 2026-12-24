# Using GAEP from an MCP client

GAEP ships an MCP server so an agent can propose actions through the protocol
instead of acting on a target system directly. The server is a thin client for
the GAEP HTTP API: it holds at most a proposer-scoped API token, and never holds
database credentials.

## What the agent can and cannot do

The server exposes four tools:

| Tool | Purpose |
|---|---|
| `propose_transaction` | Submit actions for simulation, policy evaluation and governed execution |
| `get_transaction` | Read the status, simulation report and records of one transaction |
| `list_transactions` | List recent transactions, optionally filtered by status |
| `get_lockdown_status` | Read-only check that the PostgreSQL guards are intact |

Approval, rejection, break-glass and compensation are deliberately **not**
exposed, and must not be added. An agent that could approve its own proposal
would remove the separation between proposing and executing, which is the
property the protocol exists to provide. Compensation sits on the same side of
that line: it applies a reversing side effect to the target system, and the API
requires the reviewer role for `POST /transactions/{id}/compensate`, so a
proposer token receives `403 authorization_error`. Reviewers act through the
review dashboard at `/review` or through the authenticated HTTP API using
reviewer credentials the agent does not hold.
`tests/test_mcp_server_contract.py` enforces this boundary.

## Install

```bash
pip install 'gaep[mcp]'
```

The `mcp` extra requires `mcp` 2.x (`mcp>=2.0,<3`).

## Run the control plane

The MCP server talks to a GAEP API instance, which must be running:

```bash
GAEP_DB_PATH=./gaep.db \
GAEP_FILESYSTEM_ALLOWLIST=$(pwd)/workspace \
uvicorn gaep.app.main:app --host 127.0.0.1 --port 8000
```

## Configure the client

For Claude Code, add to `.mcp.json` in the project, or to your user config:

```json
{
  "mcpServers": {
    "gaep": {
      "command": "gaep-mcp",
      "env": {
        "GAEP_BASE_URL": "http://127.0.0.1:8000",
        "GAEP_API_TOKEN": "proposer-token"
      }
    }
  }
}
```

`GAEP_API_TOKEN` is optional when the API runs with `GAEP_AUTH_ENABLED=0`. Use
that only to try GAEP: without login, an agent that can call the API directly can
approve its own proposals. With login on, give the agent a token bound to a **proposer** principal only:

```bash
GAEP_AUTH_ENABLED=1 \
GAEP_API_TOKENS='proposer-token|agent-bot|proposer;reviewer-token|alice|reviewer|sso' \
uvicorn gaep.app.main:app
```

The agent's token carries the `proposer` role. Even if the agent tried to call an
approval endpoint directly, the API would reject it for lack of the reviewer
role. The MCP tool surface is the first control, not the only one.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `GAEP_BASE_URL` | `http://127.0.0.1:8000` | Base URL of the GAEP API |
| `GAEP_API_TOKEN` | unset | Bearer token for the proposer principal |
| `GAEP_MCP_TIMEOUT` | `30` | Request timeout in seconds |

## What the agent sees

A proposal that policy allows returns `status: "executed"`. A proposal that
needs review returns `status: "awaiting_approval"` and a transaction id; the
agent should report that id and stop, because it cannot approve it. A proposal
that policy forbids returns an error with code `policy_rejected`. In every case
the outcome is recorded in the ledger.

Every error has `ok: false` and carries the API's error code in `error`, for
example `policy_rejected` or `authentication_error`, or `http_<status>` when
the API gave no code. Proposing again with an `idempotency_key` that was
already used returns the original transaction instead of acting twice, so a
retried proposal that policy rejected comes back as `ok: true` with
`status: "rejected"`.

If an executed transaction needs to be reversed, the agent should report the
transaction id and ask for a reviewer; compensation is a reviewer operation.
