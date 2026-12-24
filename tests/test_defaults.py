"""A missing, empty or misspelt setting must never leave a protection off."""

from __future__ import annotations

import json
import subprocess
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import gaep
from gaep.app.api.review import REVIEW_SESSION_COOKIE, _encode_review_session
from gaep.app.config import DEFAULT_REVIEW_SESSION_SECRET, Settings, TokenPrincipal
from gaep.app.errors import ProductionReadinessError
from gaep.app.main import create_app
from gaep.app.models.auth import AuthenticatedActor
from tests.helpers import (
    build_filesystem_transaction_payload,
    build_transaction_payload,
    unified_diff_for_file,
)

FLAGS = {
    "GAEP_AUTH_ENABLED": "auth_enabled",
    "GAEP_REQUIRE_SIGNED_POLICY_BUNDLE": "require_signed_policy_bundle",
    "GAEP_LEDGER_SIGNING_ENABLED": "ledger_signing_enabled",
    "GAEP_BREAK_GLASS_ENABLED": "break_glass_enabled",
    "GAEP_GLOBAL_KILL_SWITCH": "global_kill_switch_enabled",
    "GAEP_ALLOW_PROTECTED_BRANCH_WRITES": "allow_protected_branch_writes",
    "GAEP_FAIL_ON_LEDGER_ERROR": "fail_on_ledger_integrity_error",
}
REVIEWER = TokenPrincipal(token="r", actor_id="alice", roles=("reviewer",))


@pytest.fixture(autouse=True)
def no_gaep_settings(monkeypatch) -> None:
    import os

    for name in [name for name in os.environ if name.startswith("GAEP_")]:
        monkeypatch.delenv(name)


@pytest.mark.parametrize("name", FLAGS)
def test_switches_accept_words_and_refuse_anything_else(name, monkeypatch) -> None:
    default = name == "GAEP_FAIL_ON_LEDGER_ERROR"
    for value, expected in (
        *((on, True) for on in ("1", "true", "TRUE", "yes", "on", " 1 ")),
        *((off, False) for off in ("0", "false", "No", "off")),
        ("", default),
        (" ", default),
    ):
        monkeypatch.setenv(name, value)
        assert getattr(Settings.from_env(), FLAGS[name]) is expected, value
    for value in ("enabled", "2", "y", "tru"):
        monkeypatch.setenv(name, value)
        with pytest.raises(ValueError, match=f"{name} must be 1 or 0"):
            Settings.from_env()


@pytest.mark.parametrize(
    ("switch", "name", "value"),
    [
        ("GAEP_AUTH_ENABLED", "GAEP_API_TOKENS", "t|alice|reviewer"),
        ("GAEP_LEDGER_SIGNING_ENABLED", "GAEP_LEDGER_SIGNING_SECRET", "s"),
        ("GAEP_REQUIRE_SIGNED_POLICY_BUNDLE", "GAEP_POLICY_BUNDLE_PATH", "/x"),
    ],
)
def test_value_without_its_switch_stops_the_server(
    switch, name, value, monkeypatch
) -> None:
    monkeypatch.setenv(name, value)
    for unset in (None, ""):
        if unset is not None:
            monkeypatch.setenv(switch, unset)
        with pytest.raises(ValueError, match=f"{name} is set but {switch} is not"):
            Settings.from_env()
    for chosen in ("0", "1"):
        monkeypatch.setenv(switch, chosen)
        assert getattr(Settings.from_env(), FLAGS[switch]) is (chosen == "1")


@pytest.mark.parametrize(
    ("name", "bad_values"),
    [
        ("GAEP_BREAK_GLASS_REQUIRED_APPROVALS", ["0", "-1", "two"]),
        ("GAEP_BREAK_GLASS_TTL_SECONDS", ["0", "1.5"]),
        ("GAEP_CREDENTIAL_LEASE_TTL_SECONDS", ["0", "-5"]),
        ("GAEP_REVIEW_SESSION_TTL_SECONDS", ["0"]),
        ("GAEP_PROPOSAL_RATE_LIMIT_PER_MINUTE", ["-1", "abc"]),
        ("GAEP_EXECUTION_RATE_LIMIT_PER_MINUTE", ["-1"]),
        ("GAEP_POSTGRES_CATALOG_MAX_AGE_MINUTES", ["-1"]),
        ("GAEP_EXTERNAL_POLICY_TIMEOUT_SECONDS", ["0", "nan", "inf", "-1", "x"]),
        ("GAEP_POSTGRES_BYPASS_SCAN_INTERVAL_SECONDS", ["nan", "-1"]),
        ("GAEP_PRODUCTION_APPROVAL_AUTH_STRENGTH", ["mfa", "web-authn"]),
        ("GAEP_BREAK_GLASS_AUTH_STRENGTH", ["strong"]),
        ("GAEP_POLICY_PROVIDER", ["opaa", "opa", "http"]),
        (
            "GAEP_PROTECTED_BRANCHES",
            ["main,master", "main master", "main:release/*", "main:v1?"],
        ),
    ],
)
def test_unreadable_values_stop_the_server(name, bad_values, monkeypatch) -> None:
    defaults = Settings.from_env()
    monkeypatch.setenv(name, " ")
    assert Settings.from_env() == defaults
    for value in bad_values:
        monkeypatch.setenv(name, value)
        with pytest.raises(ValueError, match=name):
            Settings.from_env()


def test_policy_url_is_used_or_refused(monkeypatch) -> None:
    monkeypatch.setenv("GAEP_OPA_URL", "http://127.0.0.1:9")
    assert Settings.from_env().policy_provider == "opa"
    for provider in ("local", "http"):
        monkeypatch.setenv("GAEP_POLICY_PROVIDER", provider)
        with pytest.raises(ValueError, match="belongs to opa"):
            Settings.from_env()
    monkeypatch.delenv("GAEP_POLICY_PROVIDER")
    monkeypatch.setenv("GAEP_EXTERNAL_POLICY_URL", "http://127.0.0.1:9")
    with pytest.raises(ValueError, match="not both"):
        Settings.from_env()
    monkeypatch.delenv("GAEP_OPA_URL")
    for provider in ("", "http", "local"):
        monkeypatch.setenv("GAEP_POLICY_PROVIDER", provider)
        assert Settings.from_env().policy_provider == "http"


@pytest.mark.parametrize("name", ["production", " Production", "prod", "PRD", "live"])
def test_every_name_for_production_turns_on_its_checks(name, settings) -> None:
    with pytest.raises(ProductionReadinessError):
        create_app(replace(settings, environment=name))


def test_example_settings_file_is_valid(monkeypatch) -> None:
    example = Path(__file__).parent.parent / ".env.example"
    for line in example.read_text("utf-8").splitlines():
        if line and not line.startswith("#"):
            monkeypatch.setenv(*line.split("=", 1))
    loaded = Settings.from_env()
    assert not any(
        loaded.database_path.resolve().is_relative_to(folder)
        for folder in (*loaded.repo_allowlist, *loaded.filesystem_allowlist)
    )


@pytest.mark.parametrize(
    "secret", ["", " ", DEFAULT_REVIEW_SESSION_SECRET, "change-me-please", "own-secret"]
)
def test_reviewer_session_cannot_be_forged_with_a_published_secret(
    secret, settings
) -> None:
    def forge(key: str) -> str:
        state = SimpleNamespace(
            review_session_key=key.encode(),
            settings=SimpleNamespace(review_session_ttl_seconds=600),
        )
        request = SimpleNamespace(app=SimpleNamespace(state=state))
        actor = AuthenticatedActor(actor_id="mallory", roles=("reviewer",))
        return _encode_review_session(request, actor)

    with_login = replace(
        settings,
        auth_enabled=True,
        api_tokens=(REVIEWER,),
        review_session_secret=secret,
    )
    with TestClient(create_app(with_login), follow_redirects=False) as client:
        client.cookies.set(REVIEW_SESSION_COOKIE, forge(secret), path="/review")
        # Only someone who knows the server's own secret can sign a session.
        expected = 200 if secret == "own-secret" else 303
        assert client.get("/review").status_code == expected
        client.cookies.clear()
        assert client.post("/review/login", data={"token": "r"}).status_code == 303
        assert client.get("/review").status_code == 200


@pytest.mark.parametrize("token", ["\u00e9", "\u0080", "r\u00e9"])
def test_login_token_outside_ascii_is_refused(token, settings) -> None:
    with_login = replace(settings, auth_enabled=True, api_tokens=(REVIEWER,))
    with TestClient(create_app(with_login)) as client:
        header = {b"authorization": b"Bearer " + token.encode("latin-1")}
        assert client.get("/transactions", headers=header).status_code == 401
        page = client.post("/review/login", data={"token": token})
        assert "Token was not recognized" in page.text


def test_files_adapter_refuses_gaeps_own_files(settings, tmp_path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (tmp_path / "alias.json").hardlink_to(_write(tmp_path / "catalog.json", "{}"))
    (tmp_path / "link").symlink_to(bundle)
    guarded = replace(
        settings,
        filesystem_allowlist=(tmp_path, Path(gaep.__file__).parent.parent),
        ledger_anchor_path=tmp_path / "anchor.jsonl",
        postgres_catalog_path=tmp_path / "catalog.json",
        backup_evidence_catalog_path=_write(tmp_path / "backups.json", "{}"),
        policy_bundle_path=bundle,
        policy_bundle_manifest_path=tmp_path / "manifest.json",
    )
    own = [
        *("gaep.db", "gaep.db-wal", "gaep.db-shm", "gaep.db-journal", "GAEP.DB"),
        *("anchor.jsonl", "catalog.json", "alias.json", "backups.json"),
        *("manifest.json", "bundle/policy.rego", "Bundle/new/x", "link/x"),
    ]
    with TestClient(create_app(guarded)) as client:
        for index, name in enumerate([*own, "gaep/__init__.py"]):
            in_code = name.startswith("gaep/")
            root = Path(gaep.__file__).parent.parent if in_code else tmp_path
            response = client.post(
                "/transactions",
                json=build_filesystem_transaction_payload(
                    root, name, "x", idempotency_key=f"own-{index}"
                ),
            )
            assert response.status_code == 400, (name, response.text)
            assert "GAEP does not change its own" in response.text, name
        # Files beside them, with similar names, can still be changed.
        for index, name in enumerate(["gaep.db.txt", "catalog.json.new", "bundles/x"]):
            payload = build_filesystem_transaction_payload(
                tmp_path, name, "x", idempotency_key=f"other-{index}"
            )
            assert client.post("/transactions", json=payload).status_code == 200, name
    assert (tmp_path / "catalog.json").read_text() == "{}"
    assert list(bundle.iterdir()) == []


@pytest.mark.parametrize("quoted", [False, True])
def test_git_adapter_refuses_gaeps_own_files(quoted, settings, demo_repo) -> None:
    folder = demo_repo / "policy"
    guarded = replace(settings, policy_bundle_path=folder)
    diff = unified_diff_for_file("policy/allow.rego", "", "allow := true\n")
    if quoted:
        # Git reads \141 as "a", so the diff does not show the real name.
        diff = diff.replace("a/policy/allow.rego", '"a/policy/\\141llow.rego"')
        diff = diff.replace("b/policy/allow.rego", '"b/policy/\\141llow.rego"')
    with TestClient(create_app(guarded)) as client:
        response = client.post(
            "/transactions", json=build_transaction_payload(demo_repo, diff)
        )
        assert response.status_code == 400, response.text
        assert "GAEP does not change its own" in response.text
    assert not folder.exists()


def test_undo_of_a_file_that_gaep_now_owns_is_refused(settings, tmp_path) -> None:
    payload = build_filesystem_transaction_payload(tmp_path, "catalog.json", "{}")
    with TestClient(create_app(settings)) as client:
        done = client.post("/transactions", json=payload).json()
        assert done["status"] == "executed"
    url = f"/transactions/{done['transaction_id']}"
    owns = replace(settings, postgres_catalog_path=tmp_path / "catalog.json")
    with TestClient(create_app(owns)) as client:
        assert client.post(f"{url}/compensate").status_code == 400
        assert client.get(url).json()["status"] == "executed"
    assert (tmp_path / "catalog.json").exists()


@pytest.mark.parametrize("value", [None, "", ":", "refs/heads/main", "MAIN:other"])
def test_main_stays_protected(value, tmp_path, monkeypatch) -> None:
    if value is not None:
        monkeypatch.setenv("GAEP_PROTECTED_BRANCHES", value)
    monkeypatch.setenv("GAEP_DB_PATH", str(tmp_path / "gaep.db"))
    monkeypatch.setenv("GAEP_REPO_ALLOWLIST", str(tmp_path))
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    _write(repo / "x", "a\n")
    for command in (
        ["config", "user.name", "Test"],
        ["config", "user.email", "test@example.test"],
        ["add", "."],
        ["commit", "-q", "-m", "first"],
    ):
        subprocess.run(["git", "-C", str(repo), *command], check=True)
    payload = build_transaction_payload(repo, unified_diff_for_file("x", "a\n", "b\n"))
    with TestClient(create_app(Settings.from_env())) as client:
        response = client.post("/transactions", json=payload)
    assert "writes to protected branches are disabled" in response.text
    assert (repo / "x").read_text() == "a\n"


@pytest.mark.parametrize(
    ("host", "accepted"),
    [
        *((name, True) for name in ("127.0.0.1:8000", "[::1]:8000", "192.168.1.5")),
        *((name, True) for name in ("localhost", "gaep:8000", "LOCALHOST:8000")),
        *((name, True) for name in ("host.docker.internal", "app.localhost:8000")),
        *((name, False) for name in ("evil.example", "evil.example:8000")),
        *((name, False) for name in ("127.0.0.1.evil.example", "[evil", "x.local.io")),
    ],
)
def test_without_login_only_private_names_are_answered(host, accepted, client) -> None:
    for path in ("/transactions", "/review", "/health"):
        status = client.get(path, headers={"Host": host}).status_code
        assert (status == 200) is accepted, (path, status)


def test_without_login_other_websites_cannot_send_changes(client, tmp_path) -> None:
    payload = build_filesystem_transaction_payload(tmp_path, "a", "x")
    body = json.dumps(payload)
    done = client.post("/transactions", json=payload).json()
    undo = f"/transactions/{done['transaction_id']}/compensate"
    for origin in ("https://evil.example", "null", "http://testserver:9999"):
        for path in ("/transactions", undo, "/review/x/approve"):
            refused = client.post(path, content=body, headers={"Origin": origin})
            assert refused.status_code == 403, (origin, path, refused.text)
            assert "another website" in refused.json()["message"]
    assert (tmp_path / "a").exists()
    same = client.post(undo, headers={"Origin": "http://testserver"})
    assert same.json()["status"] == "compensated"


def test_with_login_a_public_name_is_answered(settings) -> None:
    with_login = replace(settings, auth_enabled=True, api_tokens=(REVIEWER,))
    headers = {"Host": "gaep.example.com", "Authorization": "Bearer r"}
    with TestClient(create_app(with_login)) as client:
        assert client.get("/transactions", headers=headers).status_code == 200


def test_starting_without_login_logs_a_warning(settings, caplog) -> None:
    with TestClient(create_app(settings)):
        assert "without login" in caplog.text
    caplog.clear()
    with_login = replace(
        settings,
        auth_enabled=True,
        api_tokens=(REVIEWER,),
        review_session_secret="own-secret",
    )
    with TestClient(create_app(with_login)):
        assert "without login" not in caplog.text


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path
