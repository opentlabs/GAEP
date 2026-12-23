"""Execution models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


class ExecutionStatus(str, Enum):
    """Execution result states."""

    SUCCESS = "success"
    FAILED = "failed"


class ExecutionRecord(BaseModel):
    """Execution output for a transaction."""

    model_config = ConfigDict(extra="forbid")

    transaction_id: str
    execution_status: ExecutionStatus
    adapter_results: list[dict[str, Any]]
    executed_at: datetime = Field(default_factory=utc_now)
