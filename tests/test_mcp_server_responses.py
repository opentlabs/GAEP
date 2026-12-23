"""What an agent receives from the MCP tools for real API responses.

The MCP server module is loaded with a stand-in for the optional `mcp` package,
so these tests run without the extra installed, and its HTTP calls are sent to
an in-process GAEP app.
"""

from __future__ import annotations

import contextlib
import importlib.util
import sys
import types
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from gaep.app.config import TokenPrincipal
from gaep.app.main import create_app
from tests.helpers import build_transaction_payload

MCP_MAIN = Path(__file__).resolve().parent.parent / "gaep" / "mcp_server" / "main.py"


class _StubMCPServer:
    def __init__(self, **_: Any) -> None:
        pass

    def tool(self):
        return lambda fn: fn


def _load_mcp_module(monkeypatch: pytest.MonkeyPatch, app=None) -> types.ModuleType:
    stub = types.ModuleType("mcp.server.mcpserver")
    stub.MCPServer = _StubMCPServer
    monkeypatch.setitem(sys.modules, "mcp", types.ModuleType("mcp"))
    monkeypatch.setitem(sys.modules, "mcp.server", types.ModuleType("mcp.server"))
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", stub)
    spec = importlib.util.spec_from_file_location("gaep_mcp_main_under_test", MCP_MAIN)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def client_factory(*, timeout: float, headers: dict[str, str]):
        return contextlib.nullcontext(TestClient(app, headers=headers))

    monkeypatch.setattr(
        module,
        "httpx",
        types.SimpleNamespace(Client=client_factory, RequestError=httpx.RequestError),
    )
    return module


def _rejected_proposal(demo_repo: Path) -> dict[str, Any]:
    payload = build_transaction_payload(
        demo_repo,
        "--- /dev/null\n+++ b/mcp-reject.txt\n@@ -0,0 +1 @@\n+rejected\n",
        confidence_score=0.1,
        idempotency_key="mcp-policy-reject",
    )
    return {
        "adapter_type": payload["adapter_type"],
        "actions": payload["actions"],
    }


def test_policy_rejection_reaches_the_agent_as_policy_rejected(
    settings, demo_repo, monkeypatch
) -> None:
    app = create_app(settings)
    with TestClient(app):
        mcp_main = _load_mcp_module(monkeypatch, app)
        proposal = _rejected_proposal(demo_repo)

        first = mcp_main.propose_transaction(**proposal)
        assert first["ok"] is False
        assert first["error"] == "policy_rejected"
        assert first["status_code"] == 403

        retried = mcp_main.propose_transaction(**proposal)
        assert retried["ok"] is True
        assert retried["result"]["status"] == "rejected"
        assert retried["result"]["transaction_id"] == first["detail"]["detail"]["transaction_id"]


def test_authentication_failure_reaches_the_agent_with_its_code(
    settings, demo_repo, monkeypatch
) -> None:
    auth_settings = replace(
        settings,
        auth_enabled=True,
        api_tokens=(TokenPrincipal("proposer-token", "agent-bot", ("proposer",)),),
    )
    app = create_app(auth_settings)
    with TestClient(app):
        mcp_main = _load_mcp_module(monkeypatch, app)

        monkeypatch.setenv("GAEP_API_TOKEN", "wrong-token")
        denied = mcp_main.list_transactions()
        assert denied["ok"] is False
        assert denied["error"] == "authentication_error"
        assert denied["status_code"] == 401

        monkeypatch.setenv("GAEP_API_TOKEN", "proposer-token")
        rejected = mcp_main.propose_transaction(**_rejected_proposal(demo_repo))
        assert rejected["error"] == "policy_rejected"


def test_error_code_reads_either_error_shape(monkeypatch) -> None:
    mcp_main = _load_mcp_module(monkeypatch)

    assert mcp_main._error_code({"code": "authentication_error"}, 401) == "authentication_error"
    assert mcp_main._error_code({"detail": {"code": "policy_rejected"}}, 403) == "policy_rejected"
    assert mcp_main._error_code({"detail": [{"loc": ["body"]}]}, 422) == "http_422"
    assert mcp_main._error_code({"raw": "Bad Gateway"}, 502) == "http_502"
    assert mcp_main._error_code(["unexpected"], 500) == "http_500"
