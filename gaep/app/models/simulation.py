"""Simulation models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


class SimulationStatus(str, Enum):
    """Simulation result status."""

    SUCCESS = "success"
    FAILED = "failed"


class ActionSimulationResult(BaseModel):
    """Per-action simulation data."""

    model_config = ConfigDict(extra="forbid")

    action_id: str
    status: SimulationStatus
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)


class SimulationReport(BaseModel):
    """Transaction-level simulation output."""

    model_config = ConfigDict(extra="forbid")

    transaction_id: str
    simulation_status: SimulationStatus
    summary: str
    impact_metrics: dict[str, Any]
    action_results: list[ActionSimulationResult]
    generated_at: datetime = Field(default_factory=utc_now)
