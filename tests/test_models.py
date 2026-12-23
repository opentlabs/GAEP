"""Model validation tests."""

from __future__ import annotations

import pytest
from pydantic import ValidationError as PydanticValidationError

from gaep.app.models.action import ActionRequest
from gaep.app.models.transaction import (
    TransactionEnvelope,
    TransactionStatus,
    is_valid_transition,
)


def test_action_request_rejects_invalid_confidence() -> None:
    with pytest.raises(PydanticValidationError):
        ActionRequest(
            action_type="apply_unified_diff",
            target={"repo_path": "/tmp/repo"},
            payload={"diff": "--- a/hello.txt\n+++ b/hello.txt\n"},
            idempotency_key="key-1",
            meta={"confidence_score": 1.5, "proposed_by": "pytest"},
        )


def test_transaction_requires_at_least_one_action() -> None:
    with pytest.raises(PydanticValidationError):
        TransactionEnvelope(adapter_type="git", actions=[])


def test_state_machine_rejects_invalid_transition() -> None:
    assert not is_valid_transition(TransactionStatus.PENDING, TransactionStatus.EXECUTED)
    assert is_valid_transition(TransactionStatus.SIMULATED, TransactionStatus.EXECUTING)
