"""Transaction API routes."""

from __future__ import annotations

from typing import Annotated, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from gaep.app.auth import (
    get_authenticated_actor,
    require_roles,
    resolve_actor_id,
)
from gaep.app.errors import GAEPError, PolicyRejectedError
from gaep.app.errors import status_code_for_error
from gaep.app.models.auth import AuthenticatedActor
from gaep.app.models.api import (
    ErrorResponse,
    PolicyRejectedResponse,
    TransactionResponse,
    ValidationErrorResponse,
)
from gaep.app.models.transaction import TransactionEnvelope, TransactionStatus

router = APIRouter(prefix="/transactions", tags=["transactions"])


class ApprovalRequest(BaseModel):
    """Approval payload."""

    approved_by: str | None = Field(
        default=None,
        description="Human or system identity approving the transaction",
    )
    auth_strength: str | None = Field(
        default=None,
        description="Step-up identity strength when auth is disabled or externally asserted",
    )


class RejectionRequest(BaseModel):
    """Manual rejection payload."""

    rejected_by: str | None = Field(
        default=None,
        description="Human or system identity rejecting the transaction"
    )
    reason: str = Field(description="Reason the transaction was rejected")


class BreakGlassApprovalRequest(BaseModel):
    """Emergency approval payload."""

    approved_by: str | None = Field(
        default=None,
        description="Human identity approving the break-glass action",
    )
    incident_reference: str = Field(
        description="Incident, change, or ticket reference authorizing break-glass"
    )
    reason: str = Field(description="Why normal safeguards are being overridden")
    auth_strength: str | None = Field(
        default=None,
        description="Step-up identity strength when auth is disabled or externally asserted",
    )


ProposerActor = Annotated[Optional[AuthenticatedActor], Depends(require_roles("proposer"))]
ReviewerActor = Annotated[Optional[AuthenticatedActor], Depends(require_roles("reviewer"))]
AuthenticatedRequestActor = Annotated[
    Optional[AuthenticatedActor], Depends(get_authenticated_actor)
]


PROPOSE_EXAMPLES = {
    "auto_execute": {
        "summary": "Small diff that auto-executes",
        "value": {
            "adapter_type": "git",
            "submitted_by": "cli-user",
            "actions": [
                {
                    "action_type": "apply_unified_diff",
                    "action_schema_version": "v1",
                    "target": {
                        "repo_path": "/tmp/gaep-demo-repo",
                        "branch": "gaep-demo",
                    },
                    "payload": {
                        "diff": "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1,2 @@\n hello\n+world\n"
                    },
                    "idempotency_key": "example-auto-transaction",
                    "meta": {
                        "confidence_score": 1.0,
                        "proposed_by": "cli-example",
                    },
                }
            ],
        },
    },
    "needs_approval": {
        "summary": "Large diff that will require approval",
        "value": {
            "adapter_type": "git",
            "submitted_by": "cli-user",
            "actions": [
                {
                    "action_type": "apply_unified_diff",
                    "action_schema_version": "v1",
                    "target": {
                        "repo_path": "/tmp/gaep-demo-repo",
                        "branch": "gaep-demo",
                    },
                    "payload": {
                        "diff": "--- /dev/null\n+++ b/bulk/file_01.txt\n@@ -0,0 +1 @@\n+file 1\n"
                    },
                    "idempotency_key": "example-approval-transaction",
                    "meta": {
                        "confidence_score": 1.0,
                        "proposed_by": "cli-example",
                    },
                }
            ],
        },
    },
}


def _example_transaction(
    *,
    status: str,
    approval_required: bool = False,
    approval_reason: str | None = None,
    approved_by: str | None = None,
    approved_at: str | None = None,
    rejected_by: str | None = None,
    rejected_at: str | None = None,
    rejection_reason: str | None = None,
) -> dict:
    return {
        "transaction_id": "7b8f4a0f-6957-4a8d-a026-8f78d335e55f",
        "protocol_version": "gaep/v0.1",
        "actions": [
            {
                "action_id": "0fceff50-25e2-4bb2-a6a8-09dc13b8bc7e",
                "action_type": "apply_unified_diff",
                "action_schema_version": "v1",
                "target": {
                    "repo_path": "/tmp/gaep-demo-repo",
                    "branch": "gaep-demo",
                },
                "payload": {
                    "diff": "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1,2 @@\n hello\n+world\n"
                },
                "idempotency_key": "example-auto-transaction",
                "preconditions": [],
                "can_simulate": True,
                "can_compensate": True,
                "conflict_scope": None,
                "meta": {
                    "confidence_score": 1.0,
                    "proposed_by": "cli-example",
                    "agent_id": None,
                    "session_id": None,
                    "timestamp": "2026-03-24T17:00:00Z",
                    "reason": None,
                },
            }
        ],
        "status": status,
        "created_at": "2026-03-24T17:00:00Z",
        "submitted_by": "cli-user",
        "adapter_type": "git",
        "approval_required": approval_required,
        "approval_reason": approval_reason,
        "approved_by": approved_by,
        "approved_at": approved_at,
        "rejected_by": rejected_by,
        "rejected_at": rejected_at,
        "rejection_reason": rejection_reason,
        "correlation_id": None,
    }


def _example_response(
    *,
    status: str,
    message: str,
    policy_decision: str,
    policy_reason: str,
    execution_status: str | None = None,
    compensation_status: str | None = None,
    approval_required: bool = False,
    approval_reason: str | None = None,
    approved_by: str | None = None,
    approved_at: str | None = None,
    rejected_by: str | None = None,
    rejected_at: str | None = None,
    rejection_reason: str | None = None,
) -> dict:
    transaction = _example_transaction(
        status=status,
        approval_required=approval_required,
        approval_reason=approval_reason,
        approved_by=approved_by,
        approved_at=approved_at,
        rejected_by=rejected_by,
        rejected_at=rejected_at,
        rejection_reason=rejection_reason,
    )
    return {
        "transaction_id": transaction["transaction_id"],
        "status": status,
        "message": message,
        "transaction": transaction,
        "simulation_report": {
            "transaction_id": transaction["transaction_id"],
            "simulation_status": "success",
            "summary": "transaction applies cleanly in sandbox",
            "impact_metrics": {
                "files_changed": 1 if not approval_required else 51,
                "insertions": 1 if not approval_required else 51,
                "deletions": 0,
                "paths_touched": ["hello.txt"] if not approval_required else ["bulk/file_01.txt"],
                "risk_score": 0.02 if not approval_required else 1.0,
            },
            "action_results": [
                {
                    "action_id": transaction["actions"][0]["action_id"],
                    "status": "success",
                    "summary": "diff applies cleanly in sandbox",
                    "details": {},
                }
            ],
            "generated_at": "2026-03-24T17:00:01Z",
        },
        "policy_decision": {
            "decision": policy_decision,
            "reason": policy_reason,
            "decided_at": "2026-03-24T17:00:02Z",
            "policy_version": "gaep-policy-v0.1",
        },
        "execution_record": (
            {
                "transaction_id": transaction["transaction_id"],
                "execution_status": execution_status,
                "adapter_results": [
                    {
                        "repo_path": "/tmp/gaep-demo-repo",
                        "branch": "gaep-demo",
                        "head_before": "abc123",
                        "commit_sha": "def456",
                    }
                ],
                "executed_at": "2026-03-24T17:00:03Z",
            }
            if execution_status
            else None
        ),
        "compensation_record": (
            {
                "transaction_id": transaction["transaction_id"],
                "compensation_status": compensation_status,
                "details": {
                    "repo_path": "/tmp/gaep-demo-repo",
                    "reverted_commit_sha": "def456",
                    "compensation_commit_sha": "ghi789",
                },
                "attempted_at": "2026-03-24T17:05:00Z",
            }
            if compensation_status
            else None
        ),
    }


SUCCESS_RESPONSE_EXAMPLES = {
    "executed": {
        "summary": "Auto-executed transaction",
        "value": _example_response(
            status="executed",
            message="transaction executed successfully",
            policy_decision="AUTO_EXECUTE",
            policy_reason="transaction meets the auto-execute policy",
            execution_status="success",
        ),
    },
    "awaiting_approval": {
        "summary": "Transaction waiting for manual review",
        "value": _example_response(
            status="awaiting_approval",
            message="transaction is awaiting approval",
            policy_decision="REQUIRE_APPROVAL",
            policy_reason="simulation touched more than 50 files",
            approval_required=True,
            approval_reason="simulation touched more than 50 files",
        ),
    },
}

POLICY_REJECTED_EXAMPLES = {
    "rejected_by_policy": {
        "summary": "Transaction rejected by policy",
        "value": {
            "code": "policy_rejected",
            "message": "minimum confidence score is below 0.5",
            "transaction_id": "7b8f4a0f-6957-4a8d-a026-8f78d335e55f",
            "retryable": False,
            "details": {},
            "current_state": _example_response(
                status="rejected",
                message="transaction rejected",
                policy_decision="REJECT",
                policy_reason="minimum confidence score is below 0.5",
                rejected_by="policy_engine",
                rejected_at="2026-03-24T17:00:02Z",
                rejection_reason="minimum confidence score is below 0.5",
            ),
        },
    }
}

ERROR_RESPONSE_EXAMPLES = {
    "invalid_state": {
        "summary": "Transaction is in the wrong state for this operation",
        "value": {
            "code": "invalid_state_transition",
            "message": "invalid status transition",
            "transaction_id": "7b8f4a0f-6957-4a8d-a026-8f78d335e55f",
            "retryable": False,
            "details": {"from_status": "executed", "to_status": "approved"},
        },
    },
    "not_found": {
        "summary": "Transaction does not exist",
        "value": {
            "code": "validation_error",
            "message": "transaction not found",
            "transaction_id": "missing-id",
            "retryable": False,
            "details": {},
        },
    },
}

VALIDATION_RESPONSE_EXAMPLES = {
    "request_validation_failed": {
        "summary": "Body validation failed",
        "value": {
            "code": "validation_error",
            "message": "request validation failed",
            "details": [
                {
                    "type": "missing",
                    "loc": ["body", "actions"],
                    "msg": "Field required",
                    "input": {"adapter_type": "git"},
                }
            ],
        },
    }
}

APPROVE_RESPONSE_EXAMPLES = {
    "approved_and_executed": {
        "summary": "Approval triggers execution",
        "value": _example_response(
            status="executed",
            message="transaction executed successfully",
            policy_decision="REQUIRE_APPROVAL",
            policy_reason="simulation touched more than 50 files",
            execution_status="success",
            approval_required=True,
            approval_reason="simulation touched more than 50 files",
            approved_by="reviewer",
            approved_at="2026-03-24T17:01:00Z",
        ),
    }
}

REJECT_RESPONSE_EXAMPLES = {
    "manually_rejected": {
        "summary": "Manual rejection of an approval-gated transaction",
        "value": _example_response(
            status="rejected",
            message="transaction rejected",
            policy_decision="REQUIRE_APPROVAL",
            policy_reason="simulation touched more than 50 files",
            approval_required=True,
            approval_reason="simulation touched more than 50 files",
            rejected_by="reviewer",
            rejected_at="2026-03-24T17:01:00Z",
            rejection_reason="too much surface area",
        ),
    }
}

COMPENSATE_RESPONSE_EXAMPLES = {
    "compensated": {
        "summary": "Executed transaction was compensated",
        "value": _example_response(
            status="compensated",
            message="transaction compensated successfully",
            policy_decision="AUTO_EXECUTE",
            policy_reason="transaction meets the auto-execute policy",
            execution_status="success",
            compensation_status="success",
        ),
    }
}

COMMON_ERROR_RESPONSES = {
    401: {"model": ErrorResponse},
    400: {
        "model": ErrorResponse,
        "content": {"application/json": {"examples": ERROR_RESPONSE_EXAMPLES}},
    },
    422: {
        "model": ValidationErrorResponse,
        "content": {"application/json": {"examples": VALIDATION_RESPONSE_EXAMPLES}},
    },
}


def _raise_http_error(error: GAEPError) -> None:
    headers = {"WWW-Authenticate": "Bearer"} if error.code == "authentication_error" else None
    raise HTTPException(
        status_code=status_code_for_error(error),
        detail=error.to_dict(),
        headers=headers,
    ) from error


def _request_auth_strength(
    actor: AuthenticatedActor | None,
    asserted_auth_strength: str | None,
) -> str:
    if actor is not None:
        return actor.auth_strength
    return (asserted_auth_strength or "api_token").strip() or "api_token"


@router.post(
    "",
    response_model=TransactionResponse,
    responses={
        200: {
            "content": {"application/json": {"examples": SUCCESS_RESPONSE_EXAMPLES}}
        },
        401: COMMON_ERROR_RESPONSES[401],
        400: COMMON_ERROR_RESPONSES[400],
        403: {
            "model": PolicyRejectedResponse,
            "content": {"application/json": {"examples": POLICY_REJECTED_EXAMPLES}},
        },
        422: COMMON_ERROR_RESPONSES[422],
    },
)
def propose_transaction(
    request: Request,
    payload: TransactionEnvelope = Body(..., openapi_examples=PROPOSE_EXAMPLES),
    actor: ProposerActor = None,
) -> TransactionResponse:
    service = request.app.state.transaction_service
    try:
        submitted_by = actor.actor_id if actor is not None else payload.submitted_by
        transaction = payload.model_copy(update={"submitted_by": submitted_by})
        return service.propose(transaction)
    except PolicyRejectedError as error:
        detail = PolicyRejectedResponse(
            **error.to_dict(),
            current_state=(
                service.get_transaction(error.transaction_id)
                if error.transaction_id
                else None
            ),
        )
        raise HTTPException(status_code=403, detail=detail.model_dump(mode="json")) from error
    except GAEPError as error:
        _raise_http_error(error)


@router.post(
    "/{transaction_id}/approve",
    response_model=TransactionResponse,
    responses={
        200: {
            "content": {"application/json": {"examples": APPROVE_RESPONSE_EXAMPLES}}
        },
        401: COMMON_ERROR_RESPONSES[401],
        400: COMMON_ERROR_RESPONSES[400],
        403: {"model": ErrorResponse},
        422: COMMON_ERROR_RESPONSES[422],
    },
)
def approve_transaction(
    transaction_id: str,
    payload: ApprovalRequest,
    request: Request,
    actor: ReviewerActor = None,
) -> TransactionResponse:
    service = request.app.state.transaction_service
    try:
        approved_by = resolve_actor_id(
            actor,
            payload.approved_by,
            field_name="approved_by",
            required_when_unauthenticated=True,
        )
        return service.approve(
            transaction_id,
            approved_by or "",
            auth_strength=_request_auth_strength(actor, payload.auth_strength),
        )
    except GAEPError as error:
        _raise_http_error(error)


@router.post(
    "/{transaction_id}/break-glass/approve",
    response_model=TransactionResponse,
    responses={
        200: {"content": {"application/json": {}}},
        401: COMMON_ERROR_RESPONSES[401],
        400: COMMON_ERROR_RESPONSES[400],
        403: {"model": ErrorResponse},
        422: COMMON_ERROR_RESPONSES[422],
    },
)
def approve_break_glass_transaction(
    transaction_id: str,
    payload: BreakGlassApprovalRequest,
    request: Request,
    actor: ReviewerActor = None,
) -> TransactionResponse:
    service = request.app.state.transaction_service
    try:
        approved_by = resolve_actor_id(
            actor,
            payload.approved_by,
            field_name="approved_by",
            required_when_unauthenticated=True,
        )
        return service.approve_break_glass(
            transaction_id,
            approved_by=approved_by or "",
            auth_strength=_request_auth_strength(actor, payload.auth_strength),
            incident_reference=payload.incident_reference,
            reason=payload.reason,
        )
    except GAEPError as error:
        _raise_http_error(error)


@router.post(
    "/{transaction_id}/reject",
    response_model=TransactionResponse,
    responses={
        200: {
            "content": {"application/json": {"examples": REJECT_RESPONSE_EXAMPLES}}
        },
        401: COMMON_ERROR_RESPONSES[401],
        400: COMMON_ERROR_RESPONSES[400],
        403: {"model": ErrorResponse},
        422: COMMON_ERROR_RESPONSES[422],
    },
)
def reject_transaction(
    transaction_id: str,
    payload: RejectionRequest,
    request: Request,
    actor: ReviewerActor = None,
) -> TransactionResponse:
    service = request.app.state.transaction_service
    try:
        rejected_by = resolve_actor_id(
            actor,
            payload.rejected_by,
            field_name="rejected_by",
            required_when_unauthenticated=True,
        )
        return service.reject(transaction_id, rejected_by or "", payload.reason)
    except GAEPError as error:
        _raise_http_error(error)


@router.post(
    "/{transaction_id}/compensate",
    response_model=TransactionResponse,
    responses={
        200: {
            "content": {"application/json": {"examples": COMPENSATE_RESPONSE_EXAMPLES}}
        },
        401: COMMON_ERROR_RESPONSES[401],
        400: COMMON_ERROR_RESPONSES[400],
        403: {"model": ErrorResponse},
        422: COMMON_ERROR_RESPONSES[422],
    },
)
def compensate_transaction(
    transaction_id: str,
    request: Request,
    _: ReviewerActor = None,
) -> TransactionResponse:
    service = request.app.state.transaction_service
    try:
        return service.compensate(transaction_id)
    except GAEPError as error:
        _raise_http_error(error)


@router.get(
    "",
    response_model=list[TransactionResponse],
    responses={401: COMMON_ERROR_RESPONSES[401], 422: COMMON_ERROR_RESPONSES[422]},
)
def list_transactions(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    status: Optional[TransactionStatus] = Query(default=None),
    _: AuthenticatedRequestActor = None,
) -> list[TransactionResponse]:
    """List recent transactions, most recent first."""

    service = request.app.state.transaction_service
    return service.list_transactions(limit=limit, status=status)


@router.get(
    "/{transaction_id}",
    response_model=TransactionResponse,
    responses={
        200: {
            "content": {"application/json": {"examples": SUCCESS_RESPONSE_EXAMPLES}}
        },
        401: COMMON_ERROR_RESPONSES[401],
        404: {
            "model": ErrorResponse,
            "content": {"application/json": {"examples": {"not_found": ERROR_RESPONSE_EXAMPLES["not_found"]}}},
        },
        422: COMMON_ERROR_RESPONSES[422],
    },
)
def get_transaction(
    transaction_id: str,
    request: Request,
    _: AuthenticatedRequestActor = None,
) -> TransactionResponse:
    service = request.app.state.transaction_service
    try:
        return service.get_transaction(transaction_id)
    except GAEPError as error:
        raise HTTPException(
            status_code=404 if error.code == "validation_error" else status_code_for_error(error),
            detail=error.to_dict(),
            headers={"WWW-Authenticate": "Bearer"}
            if error.code == "authentication_error"
            else None,
        ) from error
