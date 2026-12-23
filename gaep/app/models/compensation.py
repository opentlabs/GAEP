"""Compensation models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


class CompensationStatus(str, Enum):
    """Compensation result states."""

    SUCCESS = "success"
    FAILED = "failed"
    ALREADY_COMPENSATED = "already_compensated"


class CompensationRecord(BaseModel):
    """Compensation output for a transaction."""

    model_config = ConfigDict(extra="forbid")

    transaction_id: str
    compensation_status: CompensationStatus
    details: dict[str, Any]
    attempted_at: datetime = Field(default_factory=utc_now)
