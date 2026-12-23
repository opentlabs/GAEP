"""Audit-oriented API routes."""

from __future__ import annotations

from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict

from gaep.app.auth import get_authenticated_actor, require_roles, resolve_actor_id
from gaep.app.models.api import LedgerAuditResponse
from gaep.app.models.auth import AuthenticatedActor
from gaep.app.models.ledger import LedgerEntry
from gaep.app.models.safety import BypassAlert, LockdownReport

router = APIRouter(prefix="/audit", tags=["audit"])

AuthenticatedRequestActor = Annotated[
    Optional[AuthenticatedActor], Depends(get_authenticated_actor)
]
ReviewerActor = Annotated[
    Optional[AuthenticatedActor], Depends(require_roles("reviewer"))
]


class BypassAlertStatusRequest(BaseModel):
    """Request body for alert lifecycle updates."""

    model_config = ConfigDict(extra="forbid")

    actor_id: str | None = None
    reason: str | None = None


@router.get("/ledger", response_model=LedgerAuditResponse)
def ledger_audit_status(
    request: Request,
    _: AuthenticatedRequestActor = None,
) -> LedgerAuditResponse:
    service = request.app.state.transaction_service
    return service.ledger.audit_status()


@router.get("/ledger/events", response_model=list[LedgerEntry])
def ledger_events(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    transaction_id: str | None = None,
    _: AuthenticatedRequestActor = None,
) -> list[LedgerEntry]:
    service = request.app.state.transaction_service
    return service.ledger.list_entries(limit=limit, transaction_id=transaction_id)


@router.get("/postgres-lockdown", response_model=LockdownReport)
def postgres_lockdown_status(
    request: Request,
    _: AuthenticatedRequestActor = None,
) -> LockdownReport:
    service = request.app.state.transaction_service
    return service.verify_postgres_lockdown()


@router.get("/bypass-alerts", response_model=list[BypassAlert])
def bypass_alerts(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    status: str | None = Query(default=None),
    _: AuthenticatedRequestActor = None,
) -> list[BypassAlert]:
    service = request.app.state.transaction_service
    return service.list_bypass_alerts(limit=limit, status=status)


@router.post("/bypass-alerts/scan", response_model=list[BypassAlert])
def scan_bypass_alerts(
    request: Request,
    _: AuthenticatedRequestActor = None,
) -> list[BypassAlert]:
    service = request.app.state.transaction_service
    return service.scan_postgres_bypass_alerts()


@router.post("/bypass-alerts/{alert_id}/acknowledge", response_model=BypassAlert)
def acknowledge_bypass_alert(
    alert_id: str,
    request: Request,
    payload: BypassAlertStatusRequest | None = None,
    actor: ReviewerActor = None,
) -> BypassAlert:
    service = request.app.state.transaction_service
    actor_id = resolve_actor_id(
        actor,
        payload.actor_id if payload else None,
        field_name="actor_id",
        required_when_unauthenticated=True,
    )
    return service.update_bypass_alert_status(
        alert_id,
        status="acknowledged",
        actor_id=actor_id or "",
        reason=payload.reason if payload else None,
    )


@router.post("/bypass-alerts/{alert_id}/resolve", response_model=BypassAlert)
def resolve_bypass_alert(
    alert_id: str,
    request: Request,
    payload: BypassAlertStatusRequest | None = None,
    actor: ReviewerActor = None,
) -> BypassAlert:
    service = request.app.state.transaction_service
    actor_id = resolve_actor_id(
        actor,
        payload.actor_id if payload else None,
        field_name="actor_id",
        required_when_unauthenticated=True,
    )
    return service.update_bypass_alert_status(
        alert_id,
        status="resolved",
        actor_id=actor_id or "",
        reason=payload.reason if payload else None,
    )
