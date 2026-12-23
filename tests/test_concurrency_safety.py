"""Concurrency and crash-recovery safety tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from dataclasses import replace

from gaep.app.errors import (
    AuthorizationError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    PolicyEvaluationError,
)
from gaep.app.models.ledger import PolicyDecision, PolicyDecisionType
from gaep.app.models.safety import ApprovalRecord
from gaep.app.models.transaction import TransactionEnvelope, TransactionStatus
from gaep.app.services.transaction_service import TransactionService
from gaep.app.utils.hashing import canonical_json
from tests.helpers import build_filesystem_transaction_payload


def _db_status(service: TransactionService, transaction_id: str) -> str:
    with service.database.connect() as connection:
        row = connection.execute(
            "SELECT status FROM transactions WHERE transaction_id = ?",
            (transaction_id,),
        ).fetchone()
    return row["status"]


def _force_db_status(
    service: TransactionService, transaction_id: str, status: TransactionStatus
) -> None:
    with service.database.connect() as connection:
        row = connection.execute(
            "SELECT transaction_json FROM transactions WHERE transaction_id = ?",
            (transaction_id,),
        ).fetchone()
        envelope = TransactionEnvelope.model_validate(
            json.loads(row["transaction_json"])
        )
        envelope.status = status
        connection.execute(
            "UPDATE transactions SET status = ?, transaction_json = ? WHERE transaction_id = ?",
            (
                status.value,
                canonical_json(envelope.model_dump(mode="json")),
                transaction_id,
            ),
        )


def _lookup_none_once():
    """Simulate the TOCTOU where the duplicate check misses a concurrent insert."""

    original = TransactionService._lookup_transaction_by_idempotency_key
    calls = {"count": 0}

    def lookup(self, idempotency_key):
        calls["count"] += 1
        if calls["count"] == 1:
            return None
        return original(self, idempotency_key)

    return lookup


def test_update_transaction_raises_when_status_changed_concurrently(
    service, tmp_path
) -> None:
    response = service.propose(
        build_filesystem_transaction_payload(tmp_path, "a.txt", "hello")
    )
    transaction = service._load_transaction(response.transaction_id)
    stale_expectation = transaction.status
    _force_db_status(
        service, transaction.transaction_id, TransactionStatus.COMPENSATING
    )
    with pytest.raises(InvalidStateTransitionError) as exc_info:
        service._update_transaction(transaction, expected_status=stale_expectation)
    assert exc_info.value.details["expected_status"] == stale_expectation.value


def test_concurrent_second_approval_cannot_double_execute(
    service, tmp_path, monkeypatch
) -> None:
    def require_approval(self, transaction, simulation):
        return PolicyDecision(
            decision=PolicyDecisionType.REQUIRE_APPROVAL,
            reason="test forced approval",
            policy_version="test",
        )

    monkeypatch.setattr(
        type(service.policy_engine), "evaluate", require_approval
    )
    response = service.propose(
        build_filesystem_transaction_payload(tmp_path, "a.txt", "hello")
    )
    assert response.status == TransactionStatus.AWAITING_APPROVAL
    transaction_id = response.transaction_id

    executions: list[str] = []
    original_run = TransactionService._run_execution

    def counting_run(self, transaction, **kwargs):
        executions.append(transaction.transaction_id)
        return original_run(self, transaction, **kwargs)

    monkeypatch.setattr(TransactionService, "_run_execution", counting_run)

    first = service.approve(transaction_id, "reviewer-1")
    assert first.status == TransactionStatus.EXECUTED
    assert executions == [transaction_id]

    # A racing approval that loaded the row before the first one persisted
    # must lose the compare-and-swap instead of executing again.
    stale_transaction = service._load_transaction(transaction_id)
    stale_transaction.status = TransactionStatus.AWAITING_APPROVAL
    monkeypatch.setattr(
        TransactionService,
        "_load_transaction",
        lambda self, tid: stale_transaction,
    )
    with pytest.raises(InvalidStateTransitionError):
        service.approve(transaction_id, "reviewer-2")
    assert executions == [transaction_id]


def test_startup_sweep_marks_stale_executing_transactions_uncertain(
    service, settings, tmp_path
) -> None:
    response = service.propose(
        build_filesystem_transaction_payload(tmp_path, "a.txt", "hello")
    )
    _force_db_status(service, response.transaction_id, TransactionStatus.EXECUTING)

    recovered_service = TransactionService(settings)

    assert (
        _db_status(recovered_service, response.transaction_id)
        == TransactionStatus.EXECUTION_UNCERTAIN.value
    )
    status_response = recovered_service.get_transaction(response.transaction_id)
    assert status_response.status == TransactionStatus.EXECUTION_UNCERTAIN
    events = recovered_service.ledger.list_entries(
        transaction_id=response.transaction_id
    )
    assert any(entry.event_type == "execution_marked_uncertain" for entry in events)


def test_execution_uncertain_refuses_compensation_and_retry(
    service, settings, tmp_path
) -> None:
    response = service.propose(
        build_filesystem_transaction_payload(tmp_path, "a.txt", "hello")
    )
    _force_db_status(service, response.transaction_id, TransactionStatus.EXECUTING)
    recovered_service = TransactionService(settings)

    with pytest.raises(InvalidStateTransitionError):
        recovered_service.compensate(response.transaction_id)

    # Re-proposing the identical payload maps to the same idempotency key and
    # returns the uncertain transaction instead of executing again.
    replay = recovered_service.propose(
        build_filesystem_transaction_payload(tmp_path, "a.txt", "hello")
    )
    assert replay.transaction_id == response.transaction_id
    assert replay.status == TransactionStatus.EXECUTION_UNCERTAIN


def test_idempotency_insert_race_returns_existing_transaction(
    service, tmp_path, monkeypatch
) -> None:
    first = service.propose(
        build_filesystem_transaction_payload(tmp_path, "a.txt", "hello")
    )
    monkeypatch.setattr(
        TransactionService,
        "_lookup_transaction_by_idempotency_key",
        _lookup_none_once(),
    )
    replay = service.propose(
        build_filesystem_transaction_payload(tmp_path, "a.txt", "hello")
    )
    assert replay.transaction_id == first.transaction_id


def test_idempotency_insert_race_with_different_payload_conflicts(
    service, tmp_path, monkeypatch
) -> None:
    service.propose(
        build_filesystem_transaction_payload(tmp_path, "a.txt", "hello")
    )
    monkeypatch.setattr(
        TransactionService,
        "_lookup_transaction_by_idempotency_key",
        _lookup_none_once(),
    )
    with pytest.raises(IdempotencyConflictError):
        service.propose(
            build_filesystem_transaction_payload(tmp_path, "a.txt", "changed")
        )


def test_same_approver_replay_keeps_single_approval_row(service) -> None:
    record_kwargs = dict(
        transaction_id="txn-quorum",
        auth_strength="sso",
        approved_safety_case_hash="hash-a",
        approved_policy_hash="hash-b",
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
    )
    service._store_approval_record(
        ApprovalRecord(approver_id="reviewer-1", **record_kwargs)
    )
    service._store_approval_record(
        ApprovalRecord(approver_id="reviewer-1", **record_kwargs)
    )
    records = service._list_approval_records("txn-quorum")
    assert len(records) == 1
    assert records[0].approver_id == "reviewer-1"


def _force_require_approval(service, monkeypatch) -> None:
    def require_approval(self, transaction, simulation):
        return PolicyDecision(
            decision=PolicyDecisionType.REQUIRE_APPROVAL,
            reason="test forced approval",
            policy_version="test",
        )

    monkeypatch.setattr(type(service.policy_engine), "evaluate", require_approval)


def test_kill_switch_at_approval_leaves_transaction_awaiting_approval(
    service, tmp_path, monkeypatch
) -> None:
    _force_require_approval(service, monkeypatch)
    transaction_id = service.propose(
        build_filesystem_transaction_payload(tmp_path, "a.txt", "hello")
    ).transaction_id

    service.settings = replace(service.settings, global_kill_switch_enabled=True)
    with pytest.raises(AuthorizationError, match="kill switch"):
        service.approve(transaction_id, "reviewer-1")
    assert _db_status(service, transaction_id) == "awaiting_approval"

    service.settings = replace(service.settings, global_kill_switch_enabled=False)
    assert service.approve(transaction_id, "reviewer-1").status == (
        TransactionStatus.EXECUTED
    )


def test_execution_rate_limit_at_proposal_rejects_instead_of_stranding(
    service, tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(service.execution_rate_limiter, "allow", lambda: False)

    with pytest.raises(AuthorizationError, match="rate limit") as excinfo:
        service.propose(build_filesystem_transaction_payload(tmp_path, "a.txt", "hello"))

    transaction_id = excinfo.value.transaction_id
    assert _db_status(service, transaction_id) == "rejected"
    transaction = service._load_transaction(transaction_id)
    assert transaction.rejected_by == "execution_preflight"
    events = service.ledger.list_entries(transaction_id=transaction_id)
    assert "execution_blocked" in {event.event_type for event in events}
    assert not (tmp_path / "a.txt").exists()


def test_policy_evaluation_failure_at_proposal_rejects_instead_of_stranding(
    service, tmp_path, monkeypatch
) -> None:
    def unavailable(self, transaction, simulation):
        raise PolicyEvaluationError("policy service unavailable")

    monkeypatch.setattr(type(service.policy_engine), "evaluate", unavailable)

    with pytest.raises(PolicyEvaluationError) as excinfo:
        service.propose(build_filesystem_transaction_payload(tmp_path, "a.txt", "hello"))

    transaction_id = excinfo.value.transaction_id
    assert _db_status(service, transaction_id) == "rejected"
    assert service._load_transaction(transaction_id).rejected_by == "policy_engine"
    events = service.ledger.list_entries(transaction_id=transaction_id)
    assert "policy_evaluation_failed" in {event.event_type for event in events}

