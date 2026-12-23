"""Application-specific exceptions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class GAEPError(Exception):
    """Base structured error."""

    code: str
    message: str
    transaction_id: str | None = None
    retryable: bool = False
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "transaction_id": self.transaction_id,
            "retryable": self.retryable,
            "details": self.details or {},
        }

    def __str__(self) -> str:
        return self.message


class ValidationError(GAEPError):
    """Raised when input validation fails."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("validation_error", message, **kwargs)


class SimulationError(GAEPError):
    """Raised when simulation fails."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("simulation_error", message, **kwargs)


class PolicyRejectedError(GAEPError):
    """Raised when policy rejects a transaction."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("policy_rejected", message, **kwargs)


class IdempotencyConflictError(GAEPError):
    """Raised when an idempotency key is reused for a different request."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("idempotency_conflict", message, **kwargs)


class ExecutionError(GAEPError):
    """Raised when execution fails."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("execution_error", message, **kwargs)


class CompensationError(GAEPError):
    """Raised when compensation fails."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("compensation_error", message, **kwargs)


class LedgerIntegrityError(GAEPError):
    """Raised when the ledger hash chain is invalid."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("ledger_integrity_error", message, **kwargs)


class InvalidStateTransitionError(GAEPError):
    """Raised when a status transition is not allowed."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("invalid_state_transition", message, **kwargs)


class PolicyEvaluationError(GAEPError):
    """Raised when the policy engine cannot produce a decision."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("policy_evaluation_error", message, retryable=True, **kwargs)


class PolicyBundleIntegrityError(GAEPError):
    """Raised when a required policy bundle cannot be trusted."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("policy_bundle_integrity_error", message, **kwargs)


class ProductionReadinessError(GAEPError):
    """Raised when GAEP_ENV=production is configured without fail-closed controls."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("production_readiness_error", message, **kwargs)


class AuthenticationError(GAEPError):
    """Raised when request authentication fails."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("authentication_error", message, **kwargs)


class AuthorizationError(GAEPError):
    """Raised when the caller lacks permission for an action."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__("authorization_error", message, **kwargs)


def status_code_for_error(error: GAEPError) -> int:
    """Return the HTTP status code associated with a structured GAEP error."""

    return {
        "validation_error": 400,
        "simulation_error": 400,
        "execution_error": 400,
        "compensation_error": 400,
        "invalid_state_transition": 400,
        "policy_rejected": 403,
        "idempotency_conflict": 409,
        "authentication_error": 401,
        "authorization_error": 403,
        "policy_evaluation_error": 502,
        "policy_bundle_integrity_error": 500,
        "production_readiness_error": 500,
        "ledger_integrity_error": 500,
    }.get(error.code, 400)
