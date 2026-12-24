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
from gaep.anchor_service.config import AnchorServiceSettings
from gaep.app.api.review import REVIEW_SESSION_COOKIE, _encode_review_session
from gaep.app.config import DEFAULT_REVIEW_SESSION_SECRET, Settings, TokenPrincipal
from gaep.app.errors import ProductionReadinessError
from gaep.app.main import create_app
from gaep.app.models.auth import AuthenticatedActor
from gaep.postgres_proxy_service.config import PostgresProxyServiceSettings
from tests.helpers import (
    build_filesystem_transaction_payload,
    build_transaction_payload,
    multi_file_additions_diff,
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
        ("GAEP_REQUIRE_SIGNED_POLICY_BUNDLE", "GAEP_POLICY_BUNDLE_MANIFEST_PATH", "/x"),
        ("GAEP_REQUIRE_SIGNED_POLICY_BUNDLE", "GAEP_POLICY_BUNDLE_SIGNING_SECRET", "s"),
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
    ("needed", "name", "value"),
    [
        ("GAEP_LEDGER_ANCHOR_URL", "GAEP_LEDGER_ANCHOR_TOKEN", "t"),
        ("GAEP_POSTGRES_PROXY_URL", "GAEP_POSTGRES_PROXY_TOKEN", "t"),
        (
            "GAEP_POSTGRES_BYPASS_DETECTION_DSN",
            "GAEP_POSTGRES_BYPASS_SCAN_INTERVAL_SECONDS",
            "60",
        ),
        (
            "GAEP_POSTGRES_LOCKDOWN_DSN",
            "GAEP_POSTGRES_LOCKDOWN_SCAN_INTERVAL_SECONDS",
            "60",
        ),
    ],
)
def test_value_without_its_address_stops_the_server(
    needed, name, value, monkeypatch
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=f"{name} is set but .*{needed}"):
        Settings.from_env()
    monkeypatch.setenv(needed, "x")
    Settings.from_env()
    if value == "60":
        monkeypatch.delenv(needed)
        monkeypatch.setenv("GAEP_POSTGRES_DISCOVERY_DSN", "x")
        Settings.from_env()
        monkeypatch.delenv("GAEP_POSTGRES_DISCOVERY_DSN")
        monkeypatch.setenv(name, "0")
        Settings.from_env()


@pytest.mark.parametrize(
    "service", [Settings, AnchorServiceSettings, PostgresProxyServiceSettings]
)
def test_misspelt_environment_stops_every_service(service, monkeypatch) -> None:
    for value in ("prodution", "eu-prod", "production-eu"):
        monkeypatch.setenv("GAEP_ENV", value)
        with pytest.raises(ValueError, match="GAEP_ENV must be one of"):
            service.from_env()
    for value, expected in (("", "development"), (" PROD ", "prod"), ("Dev", "dev")):
        monkeypatch.setenv("GAEP_ENV", value)
        assert service.from_env().environment == expected


def test_lists_ignore_spaces_and_empty_entries(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GAEP_REPO_ALLOWLIST", f" {tmp_path} : ")
    monkeypatch.setenv("GAEP_FILESYSTEM_ALLOWLIST", f"{tmp_path} :{tmp_path}/a")
    for name in ("GAEP_POSTGRES_ALLOWED_EXECUTION_ROLES", "GAEP_POSTGRES_WRITER_ROLES"):
        monkeypatch.setenv(name, " , ,")
    settings = Settings.from_env()
    assert settings.repo_allowlist == (tmp_path.resolve(),)
    assert settings.filesystem_allowlist == (
        tmp_path.resolve(),
        tmp_path.resolve() / "a",
    )
    assert settings.postgres_allowed_execution_roles == ("gaep_proxy",)
    assert settings.postgres_writer_roles == ("gaep_writer",)
    monkeypatch.setenv("GAEP_ANCHOR_LOG_PATH", " ")
    assert AnchorServiceSettings.from_env() == AnchorServiceSettings()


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


def test_files_adapter_knows_gaeps_own_files_by_any_name(settings, tmp_path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    bundle = tmp_path / "bundle"
    _write(bundle / "sub" / "a.rego", "a")
    (allowed / "hard.rego").hardlink_to(bundle / "sub" / "a.rego")
    # The bundle can also reach out of its folder through a symlink.
    (bundle / "b.rego").symlink_to(_write(allowed / "linked.rego", "b"))
    (bundle / "more").symlink_to(_write(allowed / "folder" / "c.rego", "c").parent)
    database = tmp_path / "link.db"
    database.symlink_to(allowed / "real.db")
    guarded = replace(
        settings,
        database_path=database,
        filesystem_allowlist=(allowed,),
        policy_bundle_path=bundle,
    )
    single = replace(guarded, policy_bundle_path=allowed / "single.rego")
    for index, (config, name) in enumerate(
        [
            *((guarded, name) for name in ("hard.rego", "linked.rego")),
            *((guarded, name) for name in ("folder/c.rego", "folder/new.rego")),
            *((guarded, f"real.db{end}") for end in ("", "-wal", "-shm", "-journal")),
            *((single, name) for name in ("single.rego", "single.rego.manifest.json")),
        ]
    ):
        payload = build_filesystem_transaction_payload(
            allowed, name, "x", idempotency_key=f"any-{index}"
        )
        with TestClient(create_app(config)) as client:
            response = client.post("/transactions", json=payload)
        assert "GAEP does not change its own" in response.text, name
    assert (bundle / "sub" / "a.rego").read_text() == "a"
    assert (allowed / "linked.rego").read_text() == "b"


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


def test_git_approval_of_a_file_that_gaep_now_owns_can_be_repeated(
    settings, demo_repo
) -> None:
    _write(demo_repo / "caf\u00e9.json", "{}\n" * 9)
    _git(demo_repo, "add", ".")
    _git(demo_repo, "commit", "-q", "-m", "more files")
    _git(demo_repo, "mv", "caf\u00e9.json", "moved.json")
    rename = _git(demo_repo, "diff", "--cached", "-M")
    _git(demo_repo, "reset", "-q", "--hard")
    assert "rename from" in rename and "caf\u00e9" not in rename
    diff = multi_file_additions_diff(50) + rename
    with TestClient(create_app(settings)) as client:
        waiting = client.post(
            "/transactions", json=build_transaction_payload(demo_repo, diff)
        ).json()
        assert waiting["status"] == "awaiting_approval"
    url = f"/transactions/{waiting['transaction_id']}"
    approval = {"approved_by": "alice"}
    for own in ("moved.json", "caf\u00e9.json"):
        owns = replace(settings, backup_evidence_catalog_path=demo_repo / own)
        with TestClient(create_app(owns)) as client:
            refused = client.post(f"{url}/approve", json=approval)
            assert "GAEP does not change its own" in refused.text, own
            assert client.get(url).json()["status"] == "awaiting_approval"
    with TestClient(create_app(settings)) as client:
        assert client.post(f"{url}/approve", json=approval).json()["status"] == (
            "executed"
        )


@pytest.mark.parametrize("renamed", [False, True])
def test_git_undo_of_a_file_that_gaep_now_owns_can_be_repeated(
    renamed, settings, demo_repo
) -> None:
    before = "".join(f"line {number}\n" for number in range(30))
    after = before.replace("line 5\n", "line five\n")
    _write(demo_repo / "a.json", before)
    _git(demo_repo, "add", ".")
    _git(demo_repo, "commit", "-q", "-m", "a file")
    diff = unified_diff_for_file("a.json", before, after)
    with TestClient(create_app(settings)) as client:
        done = client.post(
            "/transactions", json=build_transaction_payload(demo_repo, diff)
        ).json()
        assert done["status"] == "executed"
    own = demo_repo / "a.json"
    if renamed:
        # Git applies the undo to the file's new name.
        own = demo_repo / "catalog.json"
        _git(demo_repo, "mv", "a.json", "catalog.json")
        _git(demo_repo, "commit", "-q", "-m", "rename")
    head = _git(demo_repo, "rev-parse", "HEAD")
    url = f"/transactions/{done['transaction_id']}"
    owns = replace(settings, backup_evidence_catalog_path=own)
    with TestClient(create_app(owns)) as client:
        refused = client.post(f"{url}/compensate")
        assert "GAEP does not change its own" in refused.text
        assert client.get(url).json()["status"] == "executed"
    assert own.read_text() == after
    assert _git(demo_repo, "rev-parse", "HEAD") == head
    with TestClient(create_app(settings)) as client:
        assert client.post(f"{url}/compensate").json()["status"] == "compensated"
    assert own.read_text() == before


def test_git_undo_that_conflicts_leaves_the_repository_alone(
    settings, demo_repo
) -> None:
    _write(demo_repo / "a", "one\n")
    _git(demo_repo, "add", ".")
    _git(demo_repo, "commit", "-q", "-m", "a file")
    diff = unified_diff_for_file("a", "one\n", "two\n")
    with TestClient(create_app(settings)) as client:
        done = client.post(
            "/transactions", json=build_transaction_payload(demo_repo, diff)
        ).json()
        _write(demo_repo / "a", "three\n")
        _git(demo_repo, "commit", "-q", "-a", "-m", "later change")
        url = f"/transactions/{done['transaction_id']}"
        assert "git revert failed" in client.post(f"{url}/compensate").text
        assert client.get(url).json()["status"] == "compensation_failed"
    assert _git(demo_repo, "status", "--porcelain") == ""
    assert not (demo_repo / ".git" / "REVERT_HEAD").exists()
    assert (demo_repo / "a").read_text() == "three\n"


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
        *((name, False) for name in ("", "evil.example@localhost", "localhost/x")),
        *((name, False) for name in ("localhost#", "a b", "localhost:x", "[::1]x")),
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
    for origin in (
        *("https://evil.example", "null", "", "http://", "http://["),
        *("http://testserver:9999", "ftp://testserver", "http://x@testserver"),
    ):
        for path in ("/transactions", undo, "/review/x/approve"):
            refused = client.post(path, content=body, headers={"Origin": origin})
            assert refused.status_code == 403, (origin, path, refused.text)
            assert "another website" in refused.json()["message"]
    assert (tmp_path / "a").exists()
    nameless = {"Host": "", "Origin": "null"}
    assert client.post(undo, headers=nameless).status_code == 403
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


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path
