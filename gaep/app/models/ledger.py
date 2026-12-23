"""Ledger and policy models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


class PolicyDecisionType(str, Enum):
    """Policy decision outcomes."""

    AUTO_EXECUTE = "AUTO_EXECUTE"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    REJECT = "REJECT"


class ActorType(str, Enum):
    """Actor categories for ledger events."""

    USER = "user"
    AGENT = "agent"
    SYSTEM = "system"


class PolicyDecision(BaseModel):
    """Policy output for a transaction."""

    model_config = ConfigDict(extra="forbid")

    decision: PolicyDecisionType
    reason: str
    decided_at: datetime = Field(default_factory=utc_now)
    policy_version: str
    policy_bundle_hash: str | None = None


class LedgerEntry(BaseModel):
    """One append-only event in the ledger chain."""

    model_config = ConfigDict(extra="forbid")

    ledger_entry_id: str = Field(default_factory=lambda: str(uuid4()))
    transaction_id: str
    event_type: str
    event_payload: dict[str, Any]
    prev_hash: str
    hash: str
    timestamp: datetime = Field(default_factory=utc_now)
    actor_type: ActorType = ActorType.SYSTEM
    actor_id: str | None = None
    request_id: str | None = None
    signature: str | None = None
