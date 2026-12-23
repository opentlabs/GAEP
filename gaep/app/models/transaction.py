"""Transaction models and state machine rules."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from gaep.app.models.action import ActionRequest


class TransactionStatus(str, Enum):
    """Deterministic transaction lifecycle states."""

    PENDING = "pending"
    SIMULATED = "simulated"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    EXECUTED = "executed"
    EXECUTION_FAILED = "execution_failed"
    EXECUTION_UNCERTAIN = "execution_uncertain"
    COMPENSATING = "compensating"
    COMPENSATED = "compensated"
    COMPENSATION_FAILED = "compensation_failed"


ALLOWED_TRANSITIONS: dict[TransactionStatus, set[TransactionStatus]] = {
    TransactionStatus.PENDING: {
        TransactionStatus.SIMULATED,
        TransactionStatus.REJECTED,
    },
    TransactionStatus.SIMULATED: {
        TransactionStatus.AWAITING_APPROVAL,
        TransactionStatus.EXECUTING,
        TransactionStatus.REJECTED,
    },
    TransactionStatus.AWAITING_APPROVAL: {
        TransactionStatus.APPROVED,
        TransactionStatus.REJECTED,
    },
    TransactionStatus.APPROVED: {
        TransactionStatus.EXECUTING,
    },
    TransactionStatus.EXECUTING: {
        TransactionStatus.EXECUTED,
        TransactionStatus.EXECUTION_FAILED,
        TransactionStatus.EXECUTION_UNCERTAIN,
    },
    TransactionStatus.EXECUTED: {
        TransactionStatus.COMPENSATING,
    },
    TransactionStatus.COMPENSATING: {
        TransactionStatus.COMPENSATED,
        TransactionStatus.COMPENSATION_FAILED,
    },
    TransactionStatus.REJECTED: set(),
    TransactionStatus.EXECUTION_FAILED: set(),
    TransactionStatus.EXECUTION_UNCERTAIN: set(),
    TransactionStatus.COMPENSATED: set(),
    TransactionStatus.COMPENSATION_FAILED: set(),
}


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


def is_valid_transition(
    current: TransactionStatus, target: TransactionStatus
) -> bool:
    """Return whether a state transition is allowed."""

    return target in ALLOWED_TRANSITIONS.get(current, set())


class TransactionEnvelope(BaseModel):
    """Represents a transaction containing one or more actions."""

    model_config = ConfigDict(extra="forbid")

    transaction_id: str = Field(default_factory=lambda: str(uuid4()))
    protocol_version: str = "gaep/v0.1"
    actions: list[ActionRequest]
    status: TransactionStatus = TransactionStatus.PENDING
    created_at: datetime = Field(default_factory=utc_now)
    submitted_by: str | None = None
    adapter_type: str
    approval_required: bool = False
    approval_reason: str | None = None
    approved_by: str | None = None
    approved_at: datetime | None = None
    rejected_by: str | None = None
    rejected_at: datetime | None = None
    rejection_reason: str | None = None
    correlation_id: str | None = None

    @field_validator("actions")
    @classmethod
    def ensure_actions_exist(cls, value: list[ActionRequest]) -> list[ActionRequest]:
        if not value:
            raise ValueError("transactions must include at least one action")
        return value

    @field_validator("adapter_type", "protocol_version")
    @classmethod
    def ensure_non_empty_string(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("field must be non-empty")
        return value
