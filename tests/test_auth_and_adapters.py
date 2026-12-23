"""Coverage for auth, external policy hooks, filesystem actions, and review UI."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import re

import httpx
from fastapi.testclient import TestClient

from gaep.app.api.review import _inline_metric, _review_signal
from gaep.app.config import Settings, TokenPrincipal
from gaep.app.main import create_app
from gaep.app.models.ledger import PolicyDecisionType
from gaep.app.models.simulation import (
    ActionSimulationResult,
    SimulationReport,
    SimulationStatus,
)
from gaep.app.models.transaction import TransactionEnvelope
from gaep.app.services.policy_bundle import write_policy_bundle_manifest
from gaep.app.services.policy_engine import PolicyEngine
from tests.helpers import (
    build_filesystem_transaction_payload,
    build_transaction_payload,
    multi_file_additions_diff,
    unified_diff_for_file,
)


def _policy_simulation(transaction_id: str, files_changed: int) -> SimulationReport:
    return SimulationReport(
        transaction_id=transaction_id,
        simulation_status=SimulationStatus.SUCCESS,
        summary="ok",
        impact_metrics={"files_changed": files_changed},
        action_results=[
            ActionSimulationResult(
                action_id="action-1",
                status=SimulationStatus.SUCCESS,
                summary="ok",
            )
        ],
    )


def _client_for_settings(settings: Settings) -> TestClient:
    app = create_app(settings)
    return TestClient(app)


def _extract_csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match is not None, html
    return match.group(1)


def test_review_summary_components_render_expected_markup() -> None:
    metric = _inline_metric("Touched Files", "3")
    signal = _review_signal(
        "Low risk", "Simulation touched 3 files and stayed within the allowlist."
    )

    assert "metric-label" in metric
    assert "Touched Files" in metric
    assert "metric-value" in metric
    assert "signal" in signal
    assert "Low risk" in signal
    assert "Simulation touched 3 files" in signal


def test_filesystem_transaction_executes_and_compensates(
    settings: Settings, tmp_path: Path
) -> None:
    governed_root = tmp_path / "fs-root"
    governed_root.mkdir()
    fs_settings = replace(settings, filesystem_allowlist=(governed_root,))
    payload = build_filesystem_transaction_payload(
        governed_root,
        "notes/today.txt",
        "hello from gaep\n",
        idempotency_key="filesystem-roundtrip",
    )

    with _client_for_settings(fs_settings) as client:
        propose_response = client.post("/transactions", json=payload)
        assert propose_response.status_code == 200, propose_response.text
        proposed = propose_response.json()
        assert proposed["status"] == "executed"
        assert proposed["transaction"]["adapter_type"] == "filesystem"
        assert (governed_root / "notes/today.txt").read_text(encoding="utf-8") == (
            "hello from gaep\n"
        )

        compensate_response = client.post(
            f"/transactions/{proposed['transaction_id']}/compensate"
        )
        assert compensate_response.status_code == 200, compensate_response.text
        assert compensate_response.json()["status"] == "compensated"
        assert not (governed_root / "notes/today.txt").exists()


def test_filesystem_rejects_git_directory_spellings(
    settings: Settings, tmp_path: Path
) -> None:
    governed_root = tmp_path / "fs-root"
    governed_root.mkdir()
    fs_settings = replace(settings, filesystem_allowlist=(governed_root,))
    paths = [
        ".GIT/hooks/pre-commit",
        ".Git/config",
        ".git./config",
        ".git /config",
        "GIT~1/config",
        "nested/.GIT/config",
        ".g\u200cit/config",
    ]

    with _client_for_settings(fs_settings) as client:
        for index, relative_path in enumerate(paths):
            payload = build_filesystem_transaction_payload(
                governed_root,
                relative_path,
                "pwned\n",
                idempotency_key=f"filesystem-git-spelling-{index}",
            )
            response = client.post("/transactions", json=payload)
            assert response.status_code == 400, (relative_path, response.text)
            assert response.json()["detail"]["code"] == "validation_error"
    assert list(governed_root.iterdir()) == []


def test_filesystem_compensation_undoes_repeated_writes_in_reverse(
    settings: Settings, tmp_path: Path
) -> None:
    governed_root = tmp_path / "fs-root"
    governed_root.mkdir()
    (governed_root / "keep.txt").write_text("original\n", encoding="utf-8")
    fs_settings = replace(settings, filesystem_allowlist=(governed_root,))
    payload = build_filesystem_transaction_payload(
        governed_root, "new.txt", "v1\n", idempotency_key="fs-repeat-1"
    )
    template = payload["actions"][0]
    payload["actions"] = [
        {**template, "payload": {"path": path, "content": content}, "idempotency_key": key}
        for path, content, key in (
            ("new.txt", "v1\n", "fs-repeat-1"),
            ("new.txt", "v2\n", "fs-repeat-2"),
            ("keep.txt", "changed once\n", "fs-repeat-3"),
            ("keep.txt", "changed twice\n", "fs-repeat-4"),
        )
    ]

    with _client_for_settings(fs_settings) as client:
        proposed = client.post("/transactions", json=payload)
        assert proposed.status_code == 200, proposed.text
        assert proposed.json()["status"] == "executed"
        assert (governed_root / "new.txt").read_text(encoding="utf-8") == "v2\n"

        compensated = client.post(
            f"/transactions/{proposed.json()['transaction_id']}/compensate"
        )
        assert compensated.status_code == 200, compensated.text
        assert compensated.json()["status"] == "compensated"
    assert not (governed_root / "new.txt").exists()
    assert (governed_root / "keep.txt").read_text(encoding="utf-8") == "original\n"


def test_filesystem_review_detail_shows_change_brief(
    settings: Settings, tmp_path: Path
) -> None:
    governed_root = tmp_path / "fs-root"
    governed_root.mkdir()
    fs_settings = replace(settings, filesystem_allowlist=(governed_root,))
    payload = build_filesystem_transaction_payload(
        governed_root,
        "notes/today.txt",
        "hello from gaep\nfilesystem preview\n",
        idempotency_key="filesystem-review-brief",
    )

    with _client_for_settings(fs_settings) as client:
        propose_response = client.post("/transactions", json=payload)
        assert propose_response.status_code == 200, propose_response.text
        proposed = propose_response.json()

        detail_response = client.get(f"/review/{proposed['transaction_id']}")
        assert detail_response.status_code == 200, detail_response.text
        html = detail_response.text
        assert "Proposed Changes" in html
        assert "notes/today.txt" in html
        assert "Creates a new governed file." in html
        assert "filesystem preview" in html


def test_authenticated_api_enforces_roles(settings: Settings, demo_repo: Path) -> None:
    auth_settings = replace(
        settings,
        auth_enabled=True,
        api_tokens=(
            TokenPrincipal("proposer-token", "agent-bot", ("proposer",)),
            TokenPrincipal("reviewer-token", "alice", ("reviewer",)),
        ),
    )
    payload = build_transaction_payload(
        demo_repo,
        multi_file_additions_diff(51),
        idempotency_key="auth-approval-flow",
    )

    with _client_for_settings(auth_settings) as client:
        unauthenticated = client.post("/transactions", json=payload)
        assert unauthenticated.status_code == 401, unauthenticated.text
        assert unauthenticated.json()["code"] == "authentication_error"

        propose_response = client.post(
            "/transactions",
            json=payload,
            headers={"Authorization": "Bearer proposer-token"},
        )
        assert propose_response.status_code == 200, propose_response.text
        proposed = propose_response.json()
        assert proposed["status"] == "awaiting_approval"
        assert proposed["transaction"]["submitted_by"] == "agent-bot"

        proposer_cannot_approve = client.post(
            f"/transactions/{proposed['transaction_id']}/approve",
            json={},
            headers={"Authorization": "Bearer proposer-token"},
        )
        assert proposer_cannot_approve.status_code == 403, proposer_cannot_approve.text
        assert proposer_cannot_approve.json()["code"] == "authorization_error"

        approve_response = client.post(
            f"/transactions/{proposed['transaction_id']}/approve",
            json={},
            headers={"Authorization": "Bearer reviewer-token"},
        )
        assert approve_response.status_code == 200, approve_response.text
        approved = approve_response.json()
        assert approved["status"] == "executed"
        assert approved["transaction"]["approved_by"] == "alice"


def test_external_policy_hook_is_used(
    settings: Settings, demo_repo: Path, monkeypatch
) -> None:
    policy_settings = replace(
        settings,
        external_policy_url="https://policy.example.test/decide",
        external_policy_timeout_seconds=2.5,
    )
    payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file(
            "hello.txt",
            (demo_repo / "hello.txt").read_text(encoding="utf-8"),
            "hello\nfrom external policy\n",
        ),
        idempotency_key="external-policy",
    )
    transaction = TransactionEnvelope.model_validate(payload)
    simulation = _policy_simulation(transaction.transaction_id, 3)

    def fake_post(url: str, *, json: dict, timeout: float) -> httpx.Response:
        assert url == "https://policy.example.test/decide"
        assert timeout == 2.5
        assert json["transaction"]["transaction_id"] == transaction.transaction_id
        request = httpx.Request("POST", url)
        return httpx.Response(
            200,
            request=request,
            json={
                "decision": "REQUIRE_APPROVAL",
                "reason": "external policy wants human review",
                "policy_version": "external/v1",
            },
        )

    monkeypatch.setattr(httpx, "post", fake_post)

    decision = PolicyEngine(policy_settings).evaluate(transaction, simulation)

    assert decision.decision == PolicyDecisionType.REQUIRE_APPROVAL
    assert decision.reason == "external policy wants human review"
    assert decision.policy_version == "external/v1"


def test_review_dashboard_and_forms(settings: Settings, demo_repo: Path) -> None:
    payload = build_transaction_payload(
        demo_repo,
        multi_file_additions_diff(51),
        idempotency_key="review-dashboard",
    )

    with _client_for_settings(settings) as client:
        propose_response = client.post("/transactions", json=payload)
        assert propose_response.status_code == 200, propose_response.text
        proposed = propose_response.json()

        dashboard_response = client.get("/review")
        assert dashboard_response.status_code == 200, dashboard_response.text
        assert "GAEP Review Dashboard" in dashboard_response.text
        assert proposed["transaction_id"] in dashboard_response.text

        reject_response = client.post(
            f"/review/{proposed['transaction_id']}/reject",
            data={"rejected_by": "reviewer", "reason": "not today"},
            follow_redirects=False,
        )
        assert reject_response.status_code == 303, reject_response.text

        detail_response = client.get(f"/review/{proposed['transaction_id']}")
        assert detail_response.status_code == 200, detail_response.text
        assert "transaction rejected" in detail_response.text
        assert "not today" in detail_response.text


def test_authenticated_review_dashboard_flow(settings: Settings, demo_repo: Path) -> None:
    auth_settings = replace(
        settings,
        auth_enabled=True,
        api_tokens=(
            TokenPrincipal("proposer-token", "agent-bot", ("proposer",)),
            TokenPrincipal("reviewer-token", "alice", ("reviewer",)),
        ),
    )
    payload = build_transaction_payload(
        demo_repo,
        multi_file_additions_diff(51),
        idempotency_key="review-auth-flow",
    )

    with _client_for_settings(auth_settings) as client:
        propose_response = client.post(
            "/transactions",
            json=payload,
            headers={"Authorization": "Bearer proposer-token"},
        )
        assert propose_response.status_code == 200, propose_response.text
        proposed = propose_response.json()

        dashboard_redirect = client.get("/review", follow_redirects=False)
        assert dashboard_redirect.status_code == 303, dashboard_redirect.text
        assert dashboard_redirect.headers["location"].startswith("/review/login")

        login_page = client.get("/review/login?next=/review")
        assert login_page.status_code == 200, login_page.text
        assert "GAEP Reviewer Sign In" in login_page.text

        bad_login = client.post(
            "/review/login",
            data={"token": "proposer-token", "next": f"/review/{proposed['transaction_id']}"},
        )
        assert bad_login.status_code == 200, bad_login.text
        assert "does not have reviewer access" in bad_login.text

        good_login = client.post(
            "/review/login",
            data={"token": "reviewer-token", "next": f"/review/{proposed['transaction_id']}"},
            follow_redirects=False,
        )
        assert good_login.status_code == 303, good_login.text
        assert good_login.headers["location"] == f"/review/{proposed['transaction_id']}"

        detail_response = client.get(f"/review/{proposed['transaction_id']}")
        assert detail_response.status_code == 200, detail_response.text
        assert "Reviewer Brief" in detail_response.text
        assert "Touched Files" in detail_response.text
        assert "Policy Rationale" in detail_response.text
        assert "bulk/file_01.txt" in detail_response.text
        assert "Reviewer session:" in detail_response.text
        assert "alice" in detail_response.text
        assert "Approve And Execute" in detail_response.text
        csrf_token = _extract_csrf_token(detail_response.text)

        csrf_failure = client.post(
            f"/review/{proposed['transaction_id']}/approve",
            data={},
            follow_redirects=False,
        )
        assert csrf_failure.status_code == 200, csrf_failure.text
        assert "CSRF" in csrf_failure.text

        approve_response = client.post(
            f"/review/{proposed['transaction_id']}/approve",
            data={"csrf_token": csrf_token},
            follow_redirects=False,
        )
        assert approve_response.status_code == 303, approve_response.text

        final_detail = client.get(f"/review/{proposed['transaction_id']}")
        assert final_detail.status_code == 200, final_detail.text
        assert "Structured Records" in final_detail.text
        assert "transaction executed successfully" in final_detail.text
        assert "Compensate Transaction" in final_detail.text
        assert "&quot;approved_by&quot;: &quot;alice&quot;" in final_detail.text
        logout_csrf_token = _extract_csrf_token(client.get("/review").text)

        logout_response = client.post(
            "/review/logout",
            data={"csrf_token": logout_csrf_token},
            follow_redirects=False,
        )
        assert logout_response.status_code == 303, logout_response.text

        after_logout = client.get("/review", follow_redirects=False)
        assert after_logout.status_code == 303, after_logout.text
        assert after_logout.headers["location"].startswith("/review/login")


def test_review_detail_page_prioritizes_summary_before_raw_json(
    settings: Settings, demo_repo: Path
) -> None:
    payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file(
            "hello.txt",
            (demo_repo / "hello.txt").read_text(encoding="utf-8"),
            "hello\nsummary-first\n",
        ),
        idempotency_key="review-summary-layout",
    )

    with _client_for_settings(settings) as client:
        propose_response = client.post("/transactions", json=payload)
        assert propose_response.status_code == 200, propose_response.text
        proposed = propose_response.json()

        detail_response = client.get(f"/review/{proposed['transaction_id']}")
        assert detail_response.status_code == 200, detail_response.text

        html = detail_response.text
        summary_markers = [
            "Touched Files",
            "Risk Signal",
            "Policy Rationale",
            "Next Action",
            "Proposed Changes",
        ]
        for marker in summary_markers:
            assert marker in html

        summary_block = html.index("Proposed Changes")
        raw_json_block = html.index("<pre>")
        assert summary_block < raw_json_block
        assert "Modifies an existing file in the governed repo." in html
        assert "summary-first" in html


def test_review_login_blocks_open_redirects(settings: Settings) -> None:
    auth_settings = replace(
        settings,
        auth_enabled=True,
        api_tokens=(
            TokenPrincipal("reviewer-token", "alice", ("reviewer",)),
        ),
    )
    unsafe_targets = [
        "https://evil.example",
        "https://evil.example/review",
        "//evil.example",
        "//evil.example/review",
        "/\\evil.example",
        "\\/evil.example",
        "/review\\evil",
        "javascript:alert(1)",
        "/transactions",
        "/review-evil",
    ]

    with _client_for_settings(auth_settings) as client:
        unauthenticated_detail = client.get("/review/tx-123", follow_redirects=False)
        assert unauthenticated_detail.status_code == 303
        assert unauthenticated_detail.headers["location"] == "/review/login?next=%2Freview%2Ftx-123"

        for unsafe_next in unsafe_targets:
            client.cookies.clear()
            login_page = client.get("/review/login", params={"next": unsafe_next})
            assert login_page.status_code == 200, login_page.text
            assert 'name="next" value="/review"' in login_page.text

            login_submit = client.post(
                "/review/login",
                data={"token": "reviewer-token", "next": unsafe_next},
                follow_redirects=False,
            )
            assert login_submit.status_code == 303, login_submit.text
            assert login_submit.headers["location"] == "/review"

            already_logged_in = client.get(
                "/review/login",
                params={"next": unsafe_next},
                follow_redirects=False,
            )
            assert already_logged_in.status_code == 303, already_logged_in.text
            assert already_logged_in.headers["location"] == "/review"

        valid_post = client.post(
            "/review/login",
            data={"token": "reviewer-token", "next": "/review/tx-123"},
            follow_redirects=False,
        )
        assert valid_post.status_code == 303
        assert valid_post.headers["location"] == "/review/tx-123"

        valid_get = client.get(
            "/review/login",
            params={"next": "/review/tx-123"},
            follow_redirects=False,
        )
        assert valid_get.status_code == 303
        assert valid_get.headers["location"] == "/review/tx-123"


def test_review_session_cookie_secure_flag(settings: Settings, tmp_path: Path) -> None:
    dev_settings = replace(
        settings,
        environment="development",
        auth_enabled=True,
        api_tokens=(
            TokenPrincipal(
                "reviewer-token",
                "alice",
                ("reviewer",),
                auth_strength="sso",
            ),
        ),
    )

    with TestClient(create_app(dev_settings)) as http_client:
        dev_login = http_client.post(
            "/review/login",
            data={"token": "reviewer-token", "next": "/review"},
            follow_redirects=False,
        )
        assert dev_login.status_code == 303
        dev_cookie = dev_login.headers.get("set-cookie", "")
        assert "gaep_review_session=" in dev_cookie
        assert "; secure" not in dev_cookie.lower()

    with TestClient(create_app(dev_settings), base_url="https://testserver") as https_client:
        https_login = https_client.post(
            "/review/login",
            data={"token": "reviewer-token", "next": "/review"},
            follow_redirects=False,
        )
        assert https_login.status_code == 303
        https_cookie = https_login.headers.get("set-cookie", "")
        assert "; secure" in https_cookie.lower()

        csrf_token = _extract_csrf_token(https_client.get("/review").text)
        https_logout = https_client.post(
            "/review/logout",
            data={"csrf_token": csrf_token},
            follow_redirects=False,
        )
        assert https_logout.status_code == 303
        logout_cookie = https_logout.headers.get("set-cookie", "")
        assert "; secure" in logout_cookie.lower()
        assert "; httponly" in logout_cookie.lower()
        assert "samesite=lax" in logout_cookie.lower()

    bundle_path = tmp_path / "policy"
    bundle_path.mkdir()
    (bundle_path / "gaep.rego").write_text(
        'package gaep\n\ndefault decision := {"decision": "AUTO_EXECUTE"}\n',
        encoding="utf-8",
    )
    policy_secret = "prod-policy-bundle-secret-0123456789abcdef"
    manifest_path = write_policy_bundle_manifest(
        bundle_path=bundle_path,
        policy_version=dev_settings.policy_version,
        secret=policy_secret,
    )
    prod_settings = replace(
        dev_settings,
        environment="Production",
        review_session_secret="prod-review-session-secret-0123456789abcdef",
        require_signed_policy_bundle=True,
        policy_bundle_path=bundle_path,
        policy_bundle_manifest_path=manifest_path,
        policy_bundle_signing_secret=policy_secret,
        ledger_signing_enabled=True,
        ledger_signing_secret="prod-ledger-signing-secret-0123456789abcdef",
        ledger_anchor_path=tmp_path / "anchor.jsonl",
        fail_on_ledger_integrity_error=True,
        proposal_rate_limit_per_minute=60,
        execution_rate_limit_per_minute=30,
        production_approval_auth_strength="sso",
    )
    with TestClient(create_app(prod_settings)) as prod_client:
        prod_login = prod_client.post(
            "/review/login",
            data={"token": "reviewer-token", "next": "/review"},
            follow_redirects=False,
        )
        assert prod_login.status_code == 303
        prod_cookie = prod_login.headers.get("set-cookie", "")
        assert "; secure" in prod_cookie.lower()
