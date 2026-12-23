"""Tests for the GAEP CLI client."""

from __future__ import annotations

import importlib.metadata
import json
from typing import Callable

import httpx
import pytest

import gaep
import gaep_cli


def _install_mock_client(
    monkeypatch: pytest.MonkeyPatch,
    handler: Callable[[httpx.Request], httpx.Response],
) -> list[httpx.Request]:
    recorded: list[httpx.Request] = []
    real_client = httpx.Client

    def wrapped_client(*args, **kwargs):
        def recording_handler(request: httpx.Request) -> httpx.Response:
            recorded.append(request)
            return handler(request)

        kwargs["transport"] = httpx.MockTransport(recording_handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(gaep_cli.httpx, "Client", wrapped_client)
    return recorded


def test_cli_base_url_defaults_to_env(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GAEP_BASE_URL", "http://gaep.internal:9000/")
    recorded = _install_mock_client(
        monkeypatch,
        lambda request: httpx.Response(200, request=request, json=[]),
    )

    exit_code = gaep_cli.main(["list"])

    assert exit_code == 0
    assert len(recorded) == 1
    assert str(recorded[0].url).startswith("http://gaep.internal:9000/transactions")
    assert json.loads(capsys.readouterr().out) == []


def test_cli_version_prints_installed_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(importlib.metadata, "version", lambda _name: "9.9.9")

    with pytest.raises(SystemExit) as exc_info:
        gaep_cli.main(["--version"])

    assert exc_info.value.code == 0
    assert capsys.readouterr().out.strip() == "gaep 9.9.9"


def test_cli_version_falls_back_to_package_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_not_found(_name: str) -> str:
        raise importlib.metadata.PackageNotFoundError("gaep")

    monkeypatch.setattr(importlib.metadata, "version", raise_not_found)

    assert gaep_cli._package_version() == gaep.__version__


def test_cli_connection_error_exits_one_with_single_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail_request(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    _install_mock_client(monkeypatch, fail_request)

    exit_code = gaep_cli.main(["--base-url", "http://127.0.0.1:9999", "list"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == ""
    lines = [line for line in captured.err.splitlines() if line]
    assert len(lines) == 1
    assert "error: could not reach GAEP at http://127.0.0.1:9999/transactions" in lines[0]
    assert "Traceback" not in captured.err


def test_cli_url_encodes_transaction_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    raw_id = "tx/123?foo=bar#baz"
    encoded_id = "tx%2F123%3Ffoo%3Dbar%23baz"
    recorded = _install_mock_client(
        monkeypatch,
        lambda request: httpx.Response(200, request=request, json={"status": "ok"}),
    )

    assert gaep_cli.main(["status", raw_id]) == 0
    assert gaep_cli.main(["approve", raw_id]) == 0
    assert gaep_cli.main(["reject", raw_id, "--reason", "nope"]) == 0
    assert gaep_cli.main(["compensate", raw_id]) == 0

    raw_paths = [request.url.raw_path.decode("ascii") for request in recorded]
    assert raw_paths == [
        f"/transactions/{encoded_id}",
        f"/transactions/{encoded_id}/approve",
        f"/transactions/{encoded_id}/reject",
        f"/transactions/{encoded_id}/compensate",
    ]


def test_cli_list_sends_limit_and_status_query(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded = _install_mock_client(
        monkeypatch,
        lambda request: httpx.Response(200, request=request, json=[]),
    )

    assert gaep_cli.main(["list"]) == 0
    assert gaep_cli.main(["list", "--limit", "15", "--status", "awaiting_approval"]) == 0

    assert dict(recorded[0].url.params) == {"limit": "50"}
    assert dict(recorded[1].url.params) == {
        "limit": "15",
        "status": "awaiting_approval",
    }
