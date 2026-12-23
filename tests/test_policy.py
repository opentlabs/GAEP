"""Policy engine tests."""

from __future__ import annotations

from dataclasses import replace

import httpx

from gaep.app.errors import PolicyEvaluationError
from gaep.app.models.ledger import PolicyDecisionType
from gaep.app.models.simulation import (
    ActionSimulationResult,
    SimulationReport,
    SimulationStatus,
)
from gaep.app.models.transaction import TransactionEnvelope
from gaep.app.services.policy_engine import PolicyEngine
from tests.helpers import build_transaction_payload


def _simulation_report(transaction_id: str, files_changed: int) -> SimulationReport:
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


def test_policy_rejects_low_confidence(settings, demo_repo) -> None:
    payload = build_transaction_payload(
        demo_repo,
        "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+hi\n",
        confidence_score=0.4,
    )
    transaction = TransactionEnvelope.model_validate(payload)
    decision = PolicyEngine(settings).evaluate(
        transaction, _simulation_report(transaction.transaction_id, 1)
    )
    assert decision.decision == PolicyDecisionType.REJECT


def test_policy_requires_approval_for_large_diff(settings, demo_repo) -> None:
    payload = build_transaction_payload(
        demo_repo,
        "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+hi\n",
    )
    transaction = TransactionEnvelope.model_validate(payload)
    decision = PolicyEngine(settings).evaluate(
        transaction, _simulation_report(transaction.transaction_id, 51)
    )
    assert decision.decision == PolicyDecisionType.REQUIRE_APPROVAL


def test_policy_auto_executes_normal_case(settings, demo_repo) -> None:
    payload = build_transaction_payload(
        demo_repo,
        "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+hi\n",
    )
    transaction = TransactionEnvelope.model_validate(payload)
    decision = PolicyEngine(settings).evaluate(
        transaction, _simulation_report(transaction.transaction_id, 1)
    )
    assert decision.decision == PolicyDecisionType.AUTO_EXECUTE


def test_policy_uses_opa_provider(settings, demo_repo, monkeypatch) -> None:
    opa_settings = replace(
        settings,
        policy_provider="opa",
        opa_url="https://opa.example.test",
        opa_policy_path="/v1/data/gaep/decision",
        external_policy_timeout_seconds=3.0,
    )
    payload = build_transaction_payload(
        demo_repo,
        "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+rego\n",
    )
    transaction = TransactionEnvelope.model_validate(payload)

    def fake_post(url: str, *, json: dict, timeout: float) -> httpx.Response:
        assert url == "https://opa.example.test/v1/data/gaep/decision"
        assert json["input"]["transaction"]["transaction_id"] == transaction.transaction_id
        assert json["input"]["context"]["policy_provider"] == "opa"
        assert timeout == 3.0
        request = httpx.Request("POST", url)
        return httpx.Response(
            200,
            request=request,
            json={
                "result": {
                    "decision": "require_approval",
                    "reason": "rego wants a reviewer",
                    "policy_version": "opa/gaep/v1",
                }
            },
        )

    monkeypatch.setattr(httpx, "post", fake_post)

    decision = PolicyEngine(opa_settings).evaluate(
        transaction, _simulation_report(transaction.transaction_id, 4)
    )

    assert decision.decision == PolicyDecisionType.REQUIRE_APPROVAL
    assert decision.reason == "rego wants a reviewer"
    assert decision.policy_version == "opa/gaep/v1"


def test_policy_raises_when_opa_result_is_invalid(settings, demo_repo, monkeypatch) -> None:
    opa_settings = replace(
        settings,
        policy_provider="opa",
        opa_url="https://opa.example.test",
    )
    payload = build_transaction_payload(
        demo_repo,
        "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+broken\n",
    )
    transaction = TransactionEnvelope.model_validate(payload)

    def fake_post(url: str, *, json: dict, timeout: float) -> httpx.Response:
        request = httpx.Request("POST", url)
        return httpx.Response(200, request=request, json={"result": True})

    monkeypatch.setattr(httpx, "post", fake_post)

    try:
        PolicyEngine(opa_settings).evaluate(
            transaction, _simulation_report(transaction.transaction_id, 1)
        )
    except PolicyEvaluationError as error:
        assert error.code == "policy_evaluation_error"
        assert error.retryable is True
        return
    raise AssertionError("expected invalid OPA result to raise PolicyEvaluationError")
