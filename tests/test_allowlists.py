"""The git and filesystem allowlists refuse everything they do not name."""

from __future__ import annotations

import re
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gaep import __version__
from gaep.app.config import Settings
from gaep.app.main import create_app
from tests.helpers import (
    build_filesystem_transaction_payload,
    build_transaction_payload,
    multi_file_additions_diff,
    unified_diff_for_file,
)


def _git_payload(repo: Path, key: str) -> dict:
    before = (repo / "hello.txt").read_text(encoding="utf-8")
    diff = unified_diff_for_file("hello.txt", before, "changed\n")
    return build_transaction_payload(repo, diff, idempotency_key=key)


def _head(repo: Path) -> str:
    command = ["git", "-C", str(repo), "rev-parse", "HEAD"]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def _refusal(response) -> str:
    assert response.status_code == 400, response.text
    assert response.json()["detail"]["code"] == "validation_error"
    return response.json()["detail"]["message"]


@pytest.mark.parametrize("value", [None, "", " : "])
def test_nothing_may_be_changed_until_an_allowlist_is_set(
    value: str | None, tmp_path: Path, demo_repo: Path, monkeypatch
) -> None:
    for name in ("GAEP_REPO_ALLOWLIST", "GAEP_FILESYSTEM_ALLOWLIST"):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    monkeypatch.setenv("GAEP_DB_PATH", str(tmp_path / "gaep.db"))
    folder = tmp_path / "folder"
    folder.mkdir()
    head = _head(demo_repo)

    with TestClient(create_app(Settings.from_env())) as client:
        files = client.post(
            "/transactions", json=build_filesystem_transaction_payload(folder, "a", "x")
        )
        assert "GAEP_FILESYSTEM_ALLOWLIST is set" in _refusal(files)
        git = client.post("/transactions", json=_git_payload(demo_repo, "unset"))
        assert "GAEP_REPO_ALLOWLIST is set" in _refusal(git)

    assert list(folder.iterdir()) == []
    assert _head(demo_repo) == head


def test_each_allowlist_covers_only_its_own_adapter(
    settings: Settings, tmp_path: Path, demo_repo: Path
) -> None:
    only_files = replace(settings, repo_allowlist=())
    with TestClient(create_app(only_files)) as client:
        _refusal(client.post("/transactions", json=_git_payload(demo_repo, "git")))
    only_repos = replace(settings, filesystem_allowlist=())
    payload = build_filesystem_transaction_payload(tmp_path, "a", "x")
    with TestClient(create_app(only_repos)) as client:
        _refusal(client.post("/transactions", json=payload))


def test_refusal_does_not_show_whether_an_outside_path_exists(
    settings: Settings, tmp_path: Path, demo_repo: Path
) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "allowed-too")
    narrow = replace(settings, repo_allowlist=(allowed,), filesystem_allowlist=(allowed,))
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    (allowed / "way-out").symlink_to(tmp_path)
    outside = [
        str(demo_repo),
        str(tmp_path),
        str(tmp_path / "missing"),
        str(tmp_path / "allowed-too"),
        str(tmp_path / "link"),
        str(tmp_path / "loop"),
        str(allowed / "way-out"),
        str(allowed / ".." / "missing"),
        "~no-such-user/x",
        "a\x00b",
        "/",
        ".",
    ]

    with TestClient(create_app(narrow)) as client:
        for index, path in enumerate(outside):
            for field, message, payload in (
                (
                    "root_path",
                    "filesystem root is outside the configured allowlist",
                    build_filesystem_transaction_payload(
                        path, "a", "x", idempotency_key=f"fs-{index}"
                    ),
                ),
                (
                    "repo_path",
                    "target repository is outside the configured allowlist",
                    build_transaction_payload(path, "x", idempotency_key=f"git-{index}"),
                ),
            ):
                response = client.post("/transactions", json=payload)
                assert _refusal(response) == message
                # The path comes back as submitted, not where it leads.
                assert response.json()["detail"]["details"] == {field: path}


def test_target_must_be_one_path(settings: Settings, tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    payload = build_filesystem_transaction_payload(first, "a", "x")
    action = payload["actions"][0]

    with TestClient(create_app(settings)) as client:
        for index, target in enumerate(({}, {"root_path": ""}, {"root_path": 5})):
            payload["actions"] = [
                {**action, "target": target, "idempotency_key": f"malformed-{index}"}
            ]
            message = _refusal(client.post("/transactions", json=payload))
            assert message == "every filesystem action requires a target root_path"

        payload["actions"] = [
            {**action, "idempotency_key": "one"},
            {**action, "target": {"root_path": str(second)}, "idempotency_key": "two"},
        ]
        assert "same target root_path" in _refusal(
            client.post("/transactions", json=payload)
        )
    assert list(first.iterdir()) == list(second.iterdir()) == []


def test_file_path_without_a_real_location_is_refused(
    settings: Settings, tmp_path: Path
) -> None:
    with TestClient(create_app(settings)) as client:
        payload = build_filesystem_transaction_payload(tmp_path, "a\x00b", "x")
        assert "escaped" in _refusal(client.post("/transactions", json=payload))


@pytest.mark.parametrize("adapter", ["git", "filesystem"])
def test_undo_refused_by_the_allowlist_can_be_repeated(
    adapter: str, settings: Settings, tmp_path: Path, demo_repo: Path
) -> None:
    folder = tmp_path / "folder"
    folder.mkdir()
    payload = (
        _git_payload(demo_repo, "undo")
        if adapter == "git"
        else build_filesystem_transaction_payload(folder, "a", "x")
    )
    with TestClient(create_app(settings)) as client:
        proposed = client.post("/transactions", json=payload).json()
        assert proposed["status"] == "executed"
    url = f"/transactions/{proposed['transaction_id']}"

    unset = replace(settings, repo_allowlist=(), filesystem_allowlist=())
    with TestClient(create_app(unset)) as client:
        assert "ALLOWLIST is set" in _refusal(client.post(f"{url}/compensate"))
        assert client.get(url).json()["status"] == "executed"

    with TestClient(create_app(settings)) as client:
        assert client.post(f"{url}/compensate").json()["status"] == "compensated"
    assert not (folder / "a").exists()
    assert (demo_repo / "hello.txt").read_text(encoding="utf-8") != "changed\n"


def test_approval_refused_by_the_allowlist_can_be_repeated(
    settings: Settings, demo_repo: Path
) -> None:
    payload = build_transaction_payload(demo_repo, multi_file_additions_diff(51))
    with TestClient(create_app(settings)) as client:
        proposed = client.post("/transactions", json=payload).json()
        assert proposed["status"] == "awaiting_approval"
    url = f"/transactions/{proposed['transaction_id']}"
    approval = {"approved_by": "alice"}

    with TestClient(create_app(replace(settings, repo_allowlist=()))) as client:
        refused = client.post(f"{url}/approve", json=approval)
        assert "GAEP_REPO_ALLOWLIST is set" in _refusal(refused)
        assert client.get(url).json()["status"] == "awaiting_approval"

    with TestClient(create_app(settings)) as client:
        approved = client.post(f"{url}/approve", json=approval)
        assert approved.json()["status"] == "executed", approved.text


def test_version_is_the_same_everywhere(client: TestClient) -> None:
    pyproject = (Path(__file__).parent.parent / "pyproject.toml").read_text("utf-8")
    assert re.search(r'^version = "(.+)"$', pyproject, re.MULTILINE)[1] == __version__
    assert client.get("/openapi.json").json()["info"]["version"] == __version__
