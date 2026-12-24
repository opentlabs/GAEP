"""MCP server that lets an agent propose actions through GAEP.

The server is a thin client for the GAEP HTTP API. It deliberately exposes only
the operations an agent is allowed to perform:

    propose_transaction     submit actions for simulation and policy evaluation
    get_transaction         read the status and records of one transaction
    list_transactions       list recent transactions
    get_lockdown_status     read-only proof that the database guards are intact

Approval, rejection, break-glass and compensation are NOT exposed, and must not
be added. An agent that could approve its own proposal would defeat the entire
protocol: the separation between proposing and executing is the property GAEP
exists to provide. Compensation belongs on the same side of that line: it
applies a reversing side effect to the target system, and the API enforces this
by requiring the reviewer role for POST /transactions/{id}/compensate, which a
proposer token does not carry. Reviewers act through the review dashboard or the
authenticated HTTP API with credentials the agent does not hold.

The server never receives database credentials. It holds at most a GAEP API
token scoped to the proposer role; the executor DSN stays with the GAEP
PostgreSQL proxy.

Configuration (environment):
    GAEP_BASE_URL    base URL of the GAEP API (default http://127.0.0.1:8000)
    GAEP_API_TOKEN   optional bearer token for the proposer principal
    GAEP_MCP_TIMEOUT request timeout in seconds (default 30)
"""

from __future__ import annotations

import sys
from typing import Any
from urllib.parse import quote

import httpx

from gaep import __version__
from gaep.app.utils.env import env_seconds, env_text

try:
    from mcp.server.mcpserver import MCPServer
except ImportError as error:  # pragma: no cover (depends on optional extra)
    missing = error.name or ""
    if missing == "mcp" or missing.startswith("mcp."):
        raise SystemExit(
            "the GAEP MCP server requires the 'mcp' extra (mcp 2.x):\n"
            "    pip install 'gaep[mcp]'"
        ) from error
    raise


DEFAULT_BASE_URL = "http://127.0.0.1:8000"

server = MCPServer(
    name="gaep",
    title="GAEP",
    version=__version__,
    instructions=(
        "Propose actions through GAEP instead of executing them directly. "
        "GAEP simulates each proposal, evaluates policy, and either executes it, "
        "rejects it, or holds it for human approval. A proposal that is not "
        "approved produces an audit record and no side effect. You cannot "
        "approve your own proposals, and you cannot reverse an executed one; "
        "report the transaction id to the user and let a reviewer act on it."
    ),
)


def _base_url() -> str:
    return (env_text("GAEP_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")


def _timeout() -> float:
    return env_seconds("GAEP_MCP_TIMEOUT", 30.0)


def _headers() -> dict[str, str]:
    token = env_text("GAEP_API_TOKEN")
    return {"Authorization": f"Bearer {token}"} if token else {}


def _error_code(payload: Any, status_code: int) -> str:
    """Return the GAEP error code from an API error body.

    The API returns the code at the top level for errors raised through its
    exception handler, and nested under "detail" for errors a route raises
    itself (a policy rejection from POST /transactions is one).
    """

    if isinstance(payload, dict):
        code = payload.get("code")
        detail = payload.get("detail")
        if not code and isinstance(detail, dict):
            code = detail.get("code")
        if isinstance(code, str) and code:
            return code
    return f"http_{status_code}"


def _request(method: str, path: str, **kwargs: Any) -> dict[str, Any]:
    """Call the GAEP API and return a JSON-serialisable result or error."""

    url = _base_url() + path
    try:
        with httpx.Client(timeout=_timeout(), headers=_headers()) as client:
            response = client.request(method, url, **kwargs)
    except httpx.RequestError as error:
        return {
            "ok": False,
            "error": "gaep_unreachable",
            "detail": f"could not reach the GAEP API at {url}: {error}",
        }
    try:
        payload = response.json()
    except ValueError:
        payload = {"raw": response.text}
    if response.is_error:
        return {
            "ok": False,
            "error": _error_code(payload, response.status_code),
            "status_code": response.status_code,
            "detail": payload,
        }
    return {"ok": True, "result": payload}


@server.tool()
def propose_transaction(
    adapter_type: str,
    actions: list[dict[str, Any]],
    submitted_by: str = "mcp-agent",
) -> dict[str, Any]:
    """Propose one or more actions for governed execution.

    GAEP simulates the proposal, evaluates policy, and returns one of:
      - status "executed": the action was auto-approved and applied
      - status "awaiting_approval": a human reviewer must approve it; report the
        transaction_id to the user, you cannot approve it yourself
      - an error with code "policy_rejected": the action is not permitted
      - status "rejected": an earlier proposal with the same idempotency_key
        was rejected, and the original transaction is returned unchanged

    adapter_type selects the target system: "git", "filesystem",
    "safety_gateway" or "postgres".

    Each action is an object with:
      action_type             e.g. "apply_unified_diff" (git), "write_file"
                              (filesystem), "postgres.sql" or
                              "postgres.migration" (postgres), or
                              "database.delete" (safety_gateway)
      action_schema_version   e.g. "v1"
      target                  adapter-specific target, e.g. {"repo_path": "..."}
      payload                 adapter-specific payload, e.g. {"diff": "..."}
      idempotency_key         a stable key; re-proposing the same key returns the
                              original transaction instead of acting twice
      meta                    optional, e.g. {"proposed_by": "agent"}

    Example action for the filesystem adapter:
      {"action_type": "write_file", "action_schema_version": "v1",
       "target": {"root_path": "/srv/workspace"},
       "payload": {"path": "notes.txt", "content": "hello"},
       "idempotency_key": "notes-2026-08-17-1"}
    """

    return _request(
        "POST",
        "/transactions",
        json={
            "adapter_type": adapter_type,
            "submitted_by": submitted_by,
            "actions": actions,
        },
    )


@server.tool()
def get_transaction(transaction_id: str) -> dict[str, Any]:
    """Read one transaction: status, simulation report, policy decision, records.

    Use this after propose_transaction returns "awaiting_approval" to check
    whether a reviewer has acted on it.
    """

    return _request("GET", f"/transactions/{quote(transaction_id, safe='')}")


@server.tool()
def list_transactions(limit: int = 20, status: str | None = None) -> dict[str, Any]:
    """List recent transactions, most recent first.

    status optionally filters by lifecycle state, for example "awaiting_approval",
    "executed", "rejected" or "execution_uncertain".
    """

    params: dict[str, Any] = {"limit": max(1, min(limit, 200))}
    if status:
        params["status"] = status
    return _request("GET", "/transactions", params=params)


@server.tool()
def get_lockdown_status() -> dict[str, Any]:
    """Report whether the PostgreSQL in-database guards are installed and intact.

    Returns status "locked_down" when the guards exist and are ENABLE ALWAYS,
    "drifted" when a guard is missing, disabled or replica-bypassable, and
    "unconfigured" when lockdown verification is not set up. Read-only.
    """

    return _request("GET", "/audit/postgres-lockdown")


def run() -> None:
    """Entry point for the `gaep-mcp` console script (stdio transport)."""

    server.run(transport="stdio")


if __name__ == "__main__":
    sys.exit(run())
