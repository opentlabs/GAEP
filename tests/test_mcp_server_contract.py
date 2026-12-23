"""Contract tests for the MCP server's exposed tool surface.

The security property under test is that the MCP server never lets an agent
approve, reject, break-glass or compensate its own proposal. Those operations
belong to reviewers holding credentials the agent does not have: the API
requires the reviewer role for each of them, so exposing one as an agent tool
would ship a tool that cannot work and would blur the boundary besides.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

MCP_MAIN = Path(__file__).resolve().parent.parent / "gaep" / "mcp_server" / "main.py"

FORBIDDEN_SUBSTRINGS = (
    "approve",
    "reject",
    "break_glass",
    "break-glass",
    "compensat",
)


def _tool_functions() -> list[ast.FunctionDef]:
    tree = ast.parse(MCP_MAIN.read_text(encoding="utf-8"))
    tools: list[ast.FunctionDef] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            if isinstance(target, ast.Attribute) and target.attr == "tool":
                tools.append(node)
    return tools


def test_expected_tool_surface() -> None:
    assert {fn.name for fn in _tool_functions()} == {
        "propose_transaction",
        "get_transaction",
        "list_transactions",
        "get_lockdown_status",
    }


def test_no_approval_tool_is_exposed() -> None:
    for fn in _tool_functions():
        lowered = fn.name.lower()
        assert not any(bad in lowered for bad in FORBIDDEN_SUBSTRINGS), (
            f"{fn.name} exposes an approval-side operation to the agent"
        )


def test_no_tool_calls_a_reviewer_only_endpoint() -> None:
    """No tool may call an endpoint the API gates behind the reviewer role."""

    calls = [
        node
        for fn in _tool_functions()
        for node in ast.walk(fn)
        if isinstance(node, ast.Call)
    ]
    literals = [
        segment
        for call in calls
        for node in ast.walk(call)
        for segment in (
            [node.value] if isinstance(node, ast.Constant) and isinstance(node.value, str)
            else []
        )
    ]
    for reviewer_only in ("/approve", "/reject", "/break-glass", "/compensate"):
        for literal in literals:
            assert reviewer_only not in literal, (
                f"an MCP tool calls the reviewer-only endpoint {reviewer_only}"
            )


def _run_mcp_import_with_blocker(blocker_code: str) -> subprocess.CompletedProcess[str]:
    script = (
        "import sys\n"
        + blocker_code
        + "\nimport gaep.mcp_server.main\n"
    )
    return subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )


def test_missing_or_v1_mcp_package_exits_with_install_hint() -> None:
    for missing_name in ("mcp", "mcp.server.mcpserver"):
        blocker = (
            "class Blocker:\n"
            "    def find_spec(self, fullname, path=None, target=None):\n"
            f"        if fullname == {missing_name!r}:\n"
            f"            raise ModuleNotFoundError(f'No module named {{fullname!r}}', name=fullname)\n"
            "        return None\n"
            "sys.meta_path.insert(0, Blocker())\n"
        )
        result = _run_mcp_import_with_blocker(blocker)
        assert result.returncode != 0
        assert "mcp 2.x" in result.stderr
        assert "pip install 'gaep[mcp]'" in result.stderr
        assert "Traceback" not in result.stderr


def test_unrelated_import_error_is_reraised() -> None:
    # Intercept the first module the import touches ("mcp"), so the test
    # behaves the same whether or not the mcp extra is installed.
    blocker = (
        "class Blocker:\n"
        "    def find_spec(self, fullname, path=None, target=None):\n"
        "        if fullname == 'mcp':\n"
        "            raise ModuleNotFoundError(\"No module named 'unrelated_dep'\", name='unrelated_dep')\n"
        "        return None\n"
        "sys.meta_path.insert(0, Blocker())\n"
    )
    result = _run_mcp_import_with_blocker(blocker)
    assert result.returncode != 0
    assert "ModuleNotFoundError" in result.stderr
    assert "unrelated_dep" in result.stderr
    assert "pip install 'gaep[mcp]'" not in result.stderr


def test_propose_transaction_docstring_uses_valid_action_types() -> None:
    propose = next(fn for fn in _tool_functions() if fn.name == "propose_transaction")
    docstring = ast.get_docstring(propose) or ""
    assert "execute_sql" not in docstring
    assert "postgres.sql" in docstring
    assert "apply_unified_diff" in docstring
    assert "write_file" in docstring


def test_get_transaction_url_encodes_path_id() -> None:
    tree = ast.parse(MCP_MAIN.read_text(encoding="utf-8"))
    quote_imported = any(
        isinstance(node, ast.ImportFrom)
        and node.module == "urllib.parse"
        and any(alias.name == "quote" for alias in node.names)
        for node in tree.body
    )
    assert quote_imported, "gaep.mcp_server.main must import urllib.parse.quote"

    get_tx = next(fn for fn in _tool_functions() if fn.name == "get_transaction")
    quote_calls = [
        node
        for node in ast.walk(get_tx)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "quote"
    ]
    assert quote_calls, "get_transaction must encode transaction_id with quote()"
    assert any(
        call.args
        and isinstance(call.args[0], ast.Name)
        and call.args[0].id == "transaction_id"
        and any(
            kw.arg == "safe"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value == ""
            for kw in call.keywords
        )
        for call in quote_calls
    )
    raw_interpolations = [
        node
        for node in ast.walk(get_tx)
        if isinstance(node, ast.FormattedValue)
        and isinstance(node.value, ast.Name)
        and node.value.id == "transaction_id"
    ]
    assert not raw_interpolations, "transaction_id must not be interpolated unencoded"
