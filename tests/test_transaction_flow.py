"""End-to-end transaction flow tests."""

from __future__ import annotations

from dataclasses import replace

import pytest

from gaep.app.errors import AuthorizationError, CompensationError, ExecutionError
from gaep.app.services.transaction_service import TransactionService
from tests.helpers import (
    build_transaction_payload,
    multi_file_additions_diff,
    unified_diff_for_file,
)


def test_full_flow_execute_then_compensate(client, demo_repo) -> None:
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nworld\n")
    payload = build_transaction_payload(demo_repo, diff_text)

    propose_response = client.post("/transactions", json=payload)
    assert propose_response.status_code == 200, propose_response.text
    proposed = propose_response.json()
    assert proposed["status"] == "executed"
    transaction_id = proposed["transaction_id"]
    assert "world\n" in (demo_repo / "hello.txt").read_text(encoding="utf-8")

    compensate_response = client.post(f"/transactions/{transaction_id}/compensate")
    assert compensate_response.status_code == 200, compensate_response.text
    compensated = compensate_response.json()
    assert compensated["status"] == "compensated"
    assert (demo_repo / "hello.txt").read_text(encoding="utf-8") == before


def test_approval_flow_can_be_rejected(client, demo_repo) -> None:
    payload = build_transaction_payload(
        demo_repo,
        multi_file_additions_diff(51),
        idempotency_key="approval-flow",
    )

    propose_response = client.post("/transactions", json=payload)
    assert propose_response.status_code == 200, propose_response.text
    proposed = propose_response.json()
    assert proposed["status"] == "awaiting_approval"

    reject_response = client.post(
        "/transactions/{transaction_id}/reject".format(
            transaction_id=proposed["transaction_id"]
        ),
        json={"rejected_by": "reviewer", "reason": "too much surface area"},
    )
    assert reject_response.status_code == 200, reject_response.text
    rejected = reject_response.json()
    assert rejected["status"] == "rejected"
    assert rejected["transaction"]["rejected_by"] == "reviewer"


def test_global_kill_switch_blocks_new_proposals(settings, demo_repo) -> None:
    service = TransactionService(replace(settings, global_kill_switch_enabled=True))
    payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file(
            "hello.txt",
            (demo_repo / "hello.txt").read_text(encoding="utf-8"),
            "hello\nblocked\n",
        ),
        idempotency_key="kill-switch",
    )

    with pytest.raises(AuthorizationError):
        service.propose(payload)


def test_proposal_rate_limit_blocks_runaway_campaigns(settings, demo_repo) -> None:
    service = TransactionService(replace(settings, proposal_rate_limit_per_minute=1))
    first = build_transaction_payload(
        demo_repo,
        unified_diff_for_file(
            "hello.txt",
            (demo_repo / "hello.txt").read_text(encoding="utf-8"),
            "hello\nfirst\n",
        ),
        idempotency_key="rate-limit-first",
    )
    second = build_transaction_payload(
        demo_repo,
        unified_diff_for_file("hello.txt", "hello\nfirst\n", "hello\nsecond\n"),
        idempotency_key="rate-limit-second",
    )

    assert service.propose(first).status == "executed"
    with pytest.raises(AuthorizationError):
        service.propose(second)


def test_unexpected_execution_error_marks_transaction_failed(
    service, demo_repo, monkeypatch
) -> None:
    transaction_id = "execution-failure-transaction"
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file("hello.txt", before, "hello\nexecution failure\n"),
        idempotency_key="unexpected-execution-failure",
    )
    payload["transaction_id"] = transaction_id

    def fail_execution(_transaction):
        raise OSError("disk is unavailable")

    monkeypatch.setattr(
        service.execution_service.adapters["git"],
        "execute_transaction",
        fail_execution,
    )

    with pytest.raises(ExecutionError):
        service.propose(payload)

    response = service.get_transaction(transaction_id)
    assert response.status == "execution_failed"
    assert response.execution_record is None
    events = service.ledger.list_entries(transaction_id=transaction_id)
    assert events[0].event_type == "execution_failed"
    assert events[0].event_payload["error_code"] == "execution_error"


def test_unexpected_compensation_error_marks_transaction_failed(
    service, demo_repo, monkeypatch
) -> None:
    transaction_id = "compensation-failure-transaction"
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file("hello.txt", before, "hello\ncompensation failure\n"),
        idempotency_key="unexpected-compensation-failure",
    )
    payload["transaction_id"] = transaction_id

    proposed = service.propose(payload)
    assert proposed.status == "executed"

    def fail_compensation(_transaction, _execution):
        raise OSError("backup is unavailable")

    monkeypatch.setattr(
        service.compensation_service.adapters["git"],
        "compensate_transaction",
        fail_compensation,
    )

    with pytest.raises(CompensationError):
        service.compensate(transaction_id)

    response = service.get_transaction(transaction_id)
    assert response.status == "compensation_failed"
    events = service.ledger.list_entries(transaction_id=transaction_id)
    assert events[0].event_type == "compensation_failed"
    assert events[0].event_payload["error_code"] == "compensation_error"


def test_failed_simulation_marks_transaction_rejected(client, demo_repo) -> None:
    transaction_id = "simulation-failure-transaction"
    bad_diff = unified_diff_for_file(
        "hello.txt",
        "nonexistent line that will fail context matching\n",
        "replacement\n",
    )
    payload = build_transaction_payload(
        demo_repo,
        bad_diff,
        idempotency_key="failed-simulation-rejected",
    )
    payload["transaction_id"] = transaction_id

    response = client.post("/transactions", json=payload)

    assert response.status_code == 400, response.text
    assert response.json()["detail"]["code"] == "simulation_error"

    fetched = client.get(f"/transactions/{transaction_id}")
    assert fetched.status_code == 200, fetched.text
    body = fetched.json()
    assert body["status"] == "rejected"
    assert body["transaction"]["rejected_by"] == "simulation_service"
    assert body["transaction"]["rejected_at"] is not None
    assert "simulation_error" in body["transaction"]["rejection_reason"]
    assert "git apply failed" in body["transaction"]["rejection_reason"]

    events = client.app.state.transaction_service.ledger.list_entries(
        transaction_id=transaction_id
    )
    assert events[0].event_type == "simulation_failed"
    assert events[0].event_payload["status"] == "rejected"
    assert events[0].event_payload["source"] == "simulation_failure"
    assert events[0].event_payload["error_code"] == "simulation_error"


def test_unexpected_simulation_exception_marks_transaction_rejected(
    service, demo_repo, monkeypatch
) -> None:
    transaction_id = "unexpected-simulation-failure"
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file("hello.txt", before, "hello\nboom\n"),
        idempotency_key="unexpected-simulation-failure",
    )
    payload["transaction_id"] = transaction_id

    def fail_simulation(_transaction):
        raise RuntimeError("boom")

    monkeypatch.setattr(
        service.simulation_service.adapters["git"],
        "simulate_transaction",
        fail_simulation,
    )

    with pytest.raises(RuntimeError, match="boom"):
        service.propose(payload)

    response = service.get_transaction(transaction_id)
    assert response.status == "rejected"
    assert response.transaction.rejected_by == "simulation_service"
    assert "RuntimeError" in (response.transaction.rejection_reason or "")
    # Arbitrary exception text can carry connection details, so only the
    # exception type is recorded on the transaction and in the ledger.
    assert "boom" not in (response.transaction.rejection_reason or "")
    events = service.ledger.list_entries(transaction_id=transaction_id)
    assert events[0].event_type == "simulation_failed"
    assert events[0].event_payload["source"] == "simulation_failure"
