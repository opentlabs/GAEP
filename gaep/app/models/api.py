"""API request and response models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from gaep.app.models.compensation import CompensationRecord
from gaep.app.models.execution import ExecutionRecord
from gaep.app.models.ledger import ActorType, PolicyDecision
from gaep.app.models.simulation import SimulationReport
from gaep.app.models.transaction import TransactionEnvelope, TransactionStatus


class ErrorResponse(BaseModel):
    """Structured error response."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    transaction_id: str | None = None
    retryable: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


class ValidationErrorResponse(BaseModel):
    """Structured request validation error response."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    details: list[dict[str, Any]]


class TransactionResponse(BaseModel):
    """Transaction detail response returned by the GAEP API."""

    model_config = ConfigDict(extra="forbid")

    transaction_id: str
    status: TransactionStatus
    message: str
    transaction: TransactionEnvelope
    simulation_report: SimulationReport | None = None
    policy_decision: PolicyDecision | None = None
    execution_record: ExecutionRecord | None = None
    compensation_record: CompensationRecord | None = None


class PolicyRejectedResponse(ErrorResponse):
    """Structured policy rejection response."""

    current_state: TransactionResponse | None = None


class LedgerHeadResponse(BaseModel):
    """Latest ledger head metadata."""

    model_config = ConfigDict(extra="forbid")

    ledger_entry_id: str
    transaction_id: str
    event_type: str
    hash: str
    prev_hash: str
    timestamp: datetime
    actor_type: ActorType
    actor_id: str | None = None
    request_id: str | None = None
    signature_present: bool = False


class AnchorRecordResponse(BaseModel):
    """Latest external anchor record."""

    model_config = ConfigDict(extra="forbid")

    anchor_id: str
    ledger_entry_id: str
    transaction_id: str
    ledger_hash: str
    ledger_prev_hash: str
    ledger_signature: str | None = None
    anchored_at: str


class LedgerAuditResponse(BaseModel):
    """Ledger audit status response."""

    model_config = ConfigDict(extra="forbid")

    signing_enabled: bool
    anchor_backend: str | None = None
    head: LedgerHeadResponse | None = None
    latest_anchor: AnchorRecordResponse | None = None
