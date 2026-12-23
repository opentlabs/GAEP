"""Action models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


class ActionMeta(BaseModel):
    """Optional metadata attached to an action request."""

    model_config = ConfigDict(extra="allow")

    confidence_score: float = 1.0
    proposed_by: str = "unknown"
    agent_id: str | None = None
    session_id: str | None = None
    timestamp: datetime = Field(default_factory=utc_now)
    reason: str | None = None

    @field_validator("confidence_score")
    @classmethod
    def validate_confidence_score(cls, value: float) -> float:
        if value < 0 or value > 1:
            raise ValueError("confidence_score must be between 0 and 1")
        return value


class ActionRequest(BaseModel):
    """Represents one requested operation against a target system."""

    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(default_factory=lambda: str(uuid4()))
    action_type: str
    action_schema_version: str = "v1"
    target: dict[str, Any]
    payload: dict[str, Any]
    idempotency_key: str
    preconditions: list[dict[str, Any]] = Field(default_factory=list)
    can_simulate: bool = True
    can_compensate: bool = True
    conflict_scope: str | list[str] | None = None
    meta: ActionMeta = Field(default_factory=ActionMeta)

    @field_validator("action_type", "action_schema_version", "idempotency_key")
    @classmethod
    def ensure_non_empty_string(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("field must be non-empty")
        return value
