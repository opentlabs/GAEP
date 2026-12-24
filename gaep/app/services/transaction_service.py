"""Transaction lifecycle orchestration and persistence."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, NoReturn, TypeVar

from gaep.app.adapters.filesystem_adapter import FilesystemAdapter
from gaep.app.adapters.git_adapter import GitAdapter
from gaep.app.adapters.postgres_adapter import PostgresAdapter
from gaep.app.adapters.safety_gateway_adapter import SafetyGatewayAdapter
from gaep.app.config import Settings
from gaep.app.db import Database
from gaep.app.errors import (
    CompensationError,
    AuthorizationError,
    ExecutionError,
    GAEPError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    PolicyRejectedError,
    ValidationError,
)
from gaep.app.models.api import TransactionResponse
from gaep.app.models.compensation import CompensationRecord, CompensationStatus
from gaep.app.models.execution import ExecutionRecord
from gaep.app.models.ledger import ActorType, PolicyDecision, PolicyDecisionType
from gaep.app.models.safety import (
    ApprovalDecision,
    ApprovalRecord,
    BreakGlassApprovalRecord,
    BypassAlert,
    ExecutionLease,
    LockdownReport,
)
from gaep.app.models.simulation import SimulationReport
from gaep.app.models.transaction import (
    TransactionEnvelope,
    TransactionStatus,
    is_valid_transition,
)
from gaep.app.observability import MetricsCollector, current_request_id, log_event
from gaep.app.services.approval_service import ApprovalService
from gaep.app.services.compensation_service import CompensationService
from gaep.app.services.execution_service import ExecutionService
from gaep.app.services.ledger_service import LedgerService
from gaep.app.services.policy_engine import PolicyEngine
from gaep.app.services.postgres_bypass import PostgresBypassDetector
from gaep.app.services.postgres_lockdown import (
    STATUS_DRIFTED,
    STATUS_LOCKED_DOWN,
    PostgresLockdownVerifier,
)
from gaep.app.services.self_protection import InMemoryRateLimiter
from gaep.app.services.simulation_service import SimulationService
from gaep.app.utils.hashing import canonical_json, sha256_hex

T = TypeVar("T")


class TransactionService:
    """Coordinates the GAEP lifecycle end to end."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        verify_ledger: bool = True,
        metrics: MetricsCollector | None = None,
    ) -> None:
        self.settings = settings or Settings.from_env()
        self.database = Database(self.settings.database_path)
        self.database.initialize()
        self.ledger = LedgerService(
            self.database,
            signing_enabled=self.settings.ledger_signing_enabled,
            signing_secret=self.settings.ledger_signing_secret,
            anchor_path=self.settings.ledger_anchor_path,
            anchor_url=self.settings.ledger_anchor_url,
            anchor_timeout_seconds=self.settings.ledger_anchor_timeout_seconds,
            anchor_token=self.settings.ledger_anchor_token,
        )
        self.metrics = metrics or MetricsCollector()
        if verify_ledger:
            self.ledger.verify_ledger_integrity()
        adapters = {
            "git": GitAdapter(self.settings),
            "filesystem": FilesystemAdapter(self.settings),
            "safety_gateway": SafetyGatewayAdapter(),
            "postgres": PostgresAdapter(self.settings),
        }
        self.simulation_service = SimulationService(adapters)
        self.execution_service = ExecutionService(adapters)
        self.compensation_service = CompensationService(adapters)
        self.approval_service = ApprovalService()
        self.policy_engine = PolicyEngine(self.settings)
        self.proposal_rate_limiter = InMemoryRateLimiter(
            self.settings.proposal_rate_limit_per_minute
        )
        self.execution_rate_limiter = InMemoryRateLimiter(
            self.settings.execution_rate_limit_per_minute
        )
        self._last_lockdown_fingerprint: str | None = None
        self._recover_stale_executing_transactions()

    def _recover_stale_executing_transactions(self) -> None:
        """Mark transactions left in EXECUTING by a crashed process as uncertain.

        An interrupted execution may or may not have reached the target system,
        so the outcome cannot be reported as success or failure. The transaction
        is parked in the terminal EXECUTION_UNCERTAIN state, which refuses
        retries until an operator investigates.
        """

        with self.database.connect() as connection:
            rows = connection.execute(
                "SELECT transaction_json FROM transactions WHERE status = ?",
                (TransactionStatus.EXECUTING.value,),
            ).fetchall()
        for row in rows:
            transaction = TransactionEnvelope.model_validate(
                json.loads(row["transaction_json"])
            )
            previous_status = self._transition(
                transaction, TransactionStatus.EXECUTION_UNCERTAIN
            )
            try:
                self._update_transaction(transaction, expected_status=previous_status)
            except InvalidStateTransitionError:
                continue
            self.metrics.record_operation(
                "transaction.recovery", "execution_uncertain"
            )
            self._append_ledger(
                transaction.transaction_id,
                "execution_marked_uncertain",
                {
                    "status": transaction.status.value,
                    "reason": (
                        "transaction was still executing when the service started; "
                        "the previous run was interrupted and the execution outcome "
                        "is unknown"
                    ),
                    "severity": "critical",
                },
                actor_id="startup_recovery",
            )
            log_event(
                "transaction_execution_marked_uncertain",
                transaction_id=transaction.transaction_id,
                adapter_type=transaction.adapter_type,
            )

    def propose(self, payload: dict[str, Any] | TransactionEnvelope) -> TransactionResponse:
        self._assert_self_protection_allows("proposal")
        self.metrics.record_operation("transaction.propose", "attempt")
        transaction = (
            payload
            if isinstance(payload, TransactionEnvelope)
            else TransactionEnvelope.model_validate(payload)
        )
        if transaction.status != TransactionStatus.PENDING:
            raise ValidationError("new transactions must start in pending state")
        idempotency_key = self._transaction_idempotency_key(transaction)
        idempotency_fingerprint = self._transaction_idempotency_fingerprint(transaction)
        existing_transaction = self._lookup_transaction_by_idempotency_key(idempotency_key)
        if existing_transaction is not None:
            if (
                self._transaction_idempotency_fingerprint(existing_transaction)
                != idempotency_fingerprint
            ):
                raise IdempotencyConflictError(
                    "idempotency key was already used for a different transaction payload",
                    transaction_id=existing_transaction.transaction_id,
                    details={"idempotency_key": idempotency_key},
                )
            self.metrics.record_operation("transaction.propose", "idempotency_hit")
            log_event(
                "transaction_idempotency_hit",
                transaction_id=existing_transaction.transaction_id,
                adapter_type=transaction.adapter_type,
            )
            return self.get_transaction(existing_transaction.transaction_id)
        try:
            self._insert_transaction(transaction, idempotency_key)
        except sqlite3.IntegrityError:
            concurrent_transaction = self._lookup_transaction_by_idempotency_key(
                idempotency_key
            )
            if concurrent_transaction is None:
                raise
            if (
                self._transaction_idempotency_fingerprint(concurrent_transaction)
                != idempotency_fingerprint
            ):
                raise IdempotencyConflictError(
                    "idempotency key was already used for a different transaction payload",
                    transaction_id=concurrent_transaction.transaction_id,
                    details={"idempotency_key": idempotency_key},
                )
            self.metrics.record_operation("transaction.propose", "idempotency_hit")
            log_event(
                "transaction_idempotency_hit",
                transaction_id=concurrent_transaction.transaction_id,
                adapter_type=transaction.adapter_type,
            )
            return self.get_transaction(concurrent_transaction.transaction_id)
        self._append_ledger(
            transaction.transaction_id,
            "transaction_proposed",
            {"status": transaction.status.value},
            actor_type=ActorType.AGENT,
            actor_id=transaction.submitted_by,
        )
        try:
            simulation = self.simulation_service.simulate(transaction)
        except GAEPError as error:
            if error.transaction_id is None:
                error.transaction_id = transaction.transaction_id
            self._record_simulation_failure(
                transaction,
                error_code=error.code,
                message=error.message,
            )
            raise
        except Exception as error:
            self._record_simulation_failure(
                transaction,
                error_code="simulation_error",
                message=f"unexpected {type(error).__name__} during simulation",
            )
            raise
        self._store_json("simulation_reports", transaction.transaction_id, simulation)
        previous_status = self._transition(transaction, TransactionStatus.SIMULATED)
        self._update_transaction(transaction, expected_status=previous_status)
        self.metrics.record_operation("transaction.simulate", "success")
        self._append_ledger(
            transaction.transaction_id,
            "transaction_simulated",
            simulation.model_dump(mode="json"),
        )
        try:
            decision = self.policy_engine.evaluate(transaction, simulation)
        except GAEPError as error:
            if error.transaction_id is None:
                error.transaction_id = transaction.transaction_id
            self._record_system_rejection(
                transaction,
                rejected_by="policy_engine",
                event_type="policy_evaluation_failed",
                error_code=error.code,
                message=error.message,
            )
            raise
        except Exception as error:
            self._record_system_rejection(
                transaction,
                rejected_by="policy_engine",
                event_type="policy_evaluation_failed",
                error_code="policy_evaluation_error",
                message=f"unexpected {type(error).__name__} during policy evaluation",
            )
            raise
        self._store_json("policy_decisions", transaction.transaction_id, decision)
        self.metrics.record_operation(
            "policy.decision", decision.decision.value.lower()
        )
        self._append_ledger(
            transaction.transaction_id,
            "policy_decided",
            decision.model_dump(mode="json"),
        )
        log_event(
            "policy_decided",
            transaction_id=transaction.transaction_id,
            decision=decision.decision.value,
            reason=decision.reason,
        )
        if decision.decision == PolicyDecisionType.REJECT:
            transaction.approval_required = False
            transaction.approval_reason = decision.reason
            self._reject_by_policy(transaction, decision)
        if decision.decision == PolicyDecisionType.REQUIRE_APPROVAL:
            transaction.approval_required = True
            transaction.approval_reason = decision.reason
            previous_status = self._transition(
                transaction, TransactionStatus.AWAITING_APPROVAL
            )
            self._update_transaction(transaction, expected_status=previous_status)
            self.metrics.record_operation("transaction.approval", "required")
            return self.get_transaction(transaction.transaction_id)
        try:
            self._assert_execution_allowed(transaction)
        except GAEPError as error:
            self._record_system_rejection(
                transaction,
                rejected_by="execution_preflight",
                event_type="execution_blocked",
                error_code=error.code,
                message=error.message,
            )
            raise
        self._run_execution(transaction)
        return self.get_transaction(transaction.transaction_id)

    def approve(
        self,
        transaction_id: str,
        approved_by: str,
        *,
        auth_strength: str = "api_token",
    ) -> TransactionResponse:
        transaction = self._load_transaction(transaction_id)
        if self._requires_two_person_approval(transaction):
            return self._record_quorum_approval(
                transaction,
                approved_by,
                auth_strength=auth_strength,
            )
        if transaction.status == TransactionStatus.AWAITING_APPROVAL:
            # Every check runs before the approved transition: an approved
            # transaction can only move to executing, so a failure after it
            # would strand the transaction.
            if transaction.adapter_type == "postgres":
                self._assert_reviewed_safety_case_is_current(transaction)
            self._assert_execution_allowed(transaction)
        previous_status = self._transition(transaction, TransactionStatus.APPROVED)
        self.approval_service.approve(transaction, approved_by)
        self._update_transaction(transaction, expected_status=previous_status)
        self.metrics.record_operation("transaction.approve", "success")
        self._append_ledger(
            transaction.transaction_id,
            "approval_recorded",
            {
                "approved_by": approved_by,
                "approved_at": transaction.approved_at.isoformat()
                if transaction.approved_at
                else None,
            },
            actor_type=ActorType.USER,
            actor_id=approved_by,
        )
        log_event(
            "transaction_approved",
            transaction_id=transaction.transaction_id,
            approved_by=approved_by,
        )
        self._run_execution(transaction)
        return self.get_transaction(transaction_id)

    def approve_break_glass(
        self,
        transaction_id: str,
        *,
        approved_by: str,
        auth_strength: str = "api_token",
        incident_reference: str,
        reason: str,
    ) -> TransactionResponse:
        if not self.settings.break_glass_enabled:
            raise AuthorizationError(
                "break-glass approval is not enabled",
                transaction_id=transaction_id,
            )
        transaction = self._load_transaction(transaction_id)
        if transaction.adapter_type != "postgres":
            raise ValidationError(
                "break-glass execution is currently supported only for postgres transactions",
                transaction_id=transaction_id,
            )
        if transaction.status not in {
            TransactionStatus.REJECTED,
            TransactionStatus.AWAITING_APPROVAL,
        }:
            raise InvalidStateTransitionError(
                "break-glass approval requires a rejected or awaiting approval transaction",
                transaction_id=transaction_id,
                details={"status": transaction.status.value},
            )
        if transaction.submitted_by and approved_by == transaction.submitted_by:
            raise AuthorizationError(
                "proposer cannot approve their own break-glass transaction",
                transaction_id=transaction_id,
            )
        self._assert_auth_strength(
            auth_strength,
            required_strength=self.settings.break_glass_auth_strength,
            transaction_id=transaction_id,
        )
        incident_reference = incident_reference.strip()
        reason = reason.strip()
        if not incident_reference or not reason:
            raise ValidationError(
                "break-glass approval requires incident_reference and reason",
                transaction_id=transaction_id,
            )
        simulation = self._assert_break_glass_safety_case_is_current(transaction)
        safety_case_hash, policy_hash = self._break_glass_binding_hashes(
            transaction, simulation
        )

        def matching_approvals() -> list[BreakGlassApprovalRecord]:
            return self._active_matching_break_glass_approvals(
                self._list_break_glass_approval_records(transaction_id),
                safety_case_hash=safety_case_hash,
                policy_hash=policy_hash,
                incident_reference=incident_reference,
                required_auth_strength=self.settings.break_glass_auth_strength,
            )

        already_approved = any(
            record.approver_id == approved_by for record in matching_approvals()
        )
        if not already_approved:
            record = BreakGlassApprovalRecord(
                transaction_id=transaction_id,
                approver_id=approved_by,
                auth_strength=auth_strength,
                incident_reference=incident_reference,
                reason=reason,
                approved_safety_case_hash=safety_case_hash,
                approved_policy_hash=policy_hash,
                expires_at=datetime.now(timezone.utc)
                + timedelta(seconds=self.settings.break_glass_ttl_seconds),
            )
            self._store_break_glass_approval_record(record)
            self.metrics.record_operation("break_glass.approval", "recorded")
            self._append_ledger(
                transaction_id,
                "break_glass_approval_recorded",
                {**record.model_dump(mode="json"), "severity": "critical"},
                actor_type=ActorType.USER,
                actor_id=approved_by,
            )
        # Re-read after storing so concurrent approvals see each other.
        approvers = {approval.approver_id for approval in matching_approvals()}
        required = max(1, self.settings.break_glass_required_approvals)
        if len(approvers) < required:
            if already_approved:
                raise AuthorizationError(
                    "break-glass quorum requires distinct reviewers",
                    transaction_id=transaction_id,
                )
            self.metrics.record_operation("break_glass.approval", "quorum_pending")
            return self.get_transaction(transaction_id)
        # A reviewer who already approved can resubmit to retry execution
        # after a transient preflight failure.
        self._assert_execution_allowed(transaction, break_glass=True)
        previous_status = transaction.status
        transaction.status = TransactionStatus.APPROVED
        transaction.approval_required = True
        transaction.approval_reason = (
            f"break-glass quorum satisfied for {incident_reference}"
        )
        self.approval_service.approve(
            transaction,
            "break-glass:" + ",".join(sorted(approvers)),
        )
        self._update_transaction(transaction, expected_status=previous_status)
        self.metrics.record_operation("break_glass.approval", "quorum_satisfied")
        self._append_ledger(
            transaction_id,
            "break_glass_quorum_satisfied",
            {
                "severity": "critical",
                "incident_reference": incident_reference,
                "approvals_recorded": len(approvers),
                "required_approvals": required,
            },
            actor_type=ActorType.SYSTEM,
            actor_id="break_glass_policy",
        )
        self._run_execution(transaction)
        return self.get_transaction(transaction_id)

    def reject(
        self, transaction_id: str, rejected_by: str, reason: str
    ) -> TransactionResponse:
        transaction = self._load_transaction(transaction_id)
        previous_status = self._transition(transaction, TransactionStatus.REJECTED)
        transaction.rejected_by = rejected_by
        transaction.rejected_at = datetime.now(timezone.utc)
        transaction.rejection_reason = reason
        self._update_transaction(transaction, expected_status=previous_status)
        self.metrics.record_operation("transaction.reject", "manual")
        self._append_ledger(
            transaction.transaction_id,
            "rejection_recorded",
            {
                "rejected_by": rejected_by,
                "rejected_at": transaction.rejected_at.isoformat()
                if transaction.rejected_at
                else None,
                "reason": reason,
            },
            actor_type=ActorType.USER,
            actor_id=rejected_by,
        )
        log_event(
            "transaction_rejected",
            transaction_id=transaction.transaction_id,
            rejected_by=rejected_by,
            reason=reason,
        )
        return self.get_transaction(transaction_id)

    def _record_quorum_approval(
        self,
        transaction: TransactionEnvelope,
        approved_by: str,
        *,
        auth_strength: str,
    ) -> TransactionResponse:
        if transaction.status != TransactionStatus.AWAITING_APPROVAL:
            raise InvalidStateTransitionError(
                "only awaiting_approval transactions can be approved",
                transaction_id=transaction.transaction_id,
            )
        if transaction.submitted_by and approved_by == transaction.submitted_by:
            raise AuthorizationError(
                "proposer cannot approve their own production destructive transaction",
                transaction_id=transaction.transaction_id,
            )
        self._assert_auth_strength(
            auth_strength,
            required_strength=self.settings.production_approval_auth_strength,
            transaction_id=transaction.transaction_id,
        )
        safety_case_hash, policy_hash = self._assert_reviewed_safety_case_is_current(
            transaction
        )

        def matching_approvals() -> list[ApprovalRecord]:
            return self._active_matching_approvals(
                self._list_approval_records(transaction.transaction_id),
                safety_case_hash=safety_case_hash,
                policy_hash=policy_hash,
                required_auth_strength=self.settings.production_approval_auth_strength,
            )

        already_approved = any(
            record.approver_id == approved_by for record in matching_approvals()
        )
        if not already_approved:
            self._store_quorum_approval(
                transaction,
                approved_by,
                auth_strength=auth_strength,
                safety_case_hash=safety_case_hash,
                policy_hash=policy_hash,
            )
        # Re-read after storing so concurrent approvals see each other.
        approvers = {approval.approver_id for approval in matching_approvals()}
        if len(approvers) < 2:
            if already_approved:
                raise AuthorizationError(
                    "approval quorum requires distinct reviewers",
                    transaction_id=transaction.transaction_id,
                )
            self.metrics.record_operation("transaction.approve", "quorum_pending")
            log_event(
                "transaction_approval_quorum_pending",
                transaction_id=transaction.transaction_id,
                approved_by=approved_by,
                approvals_recorded=len(approvers),
            )
            return self.get_transaction(transaction.transaction_id)
        # A reviewer who already approved can resubmit to retry execution
        # after a transient preflight failure.
        self._assert_execution_allowed(transaction)
        previous_status = self._transition(transaction, TransactionStatus.APPROVED)
        self.approval_service.approve(transaction, ",".join(sorted(approvers)))
        self._update_transaction(transaction, expected_status=previous_status)
        self.metrics.record_operation("transaction.approve", "quorum_satisfied")
        log_event(
            "transaction_approval_quorum_satisfied",
            transaction_id=transaction.transaction_id,
            approvals_recorded=len(approvers),
        )
        self._run_execution(transaction)
        return self.get_transaction(transaction.transaction_id)

    def _store_quorum_approval(
        self,
        transaction: TransactionEnvelope,
        approved_by: str,
        *,
        auth_strength: str,
        safety_case_hash: str,
        policy_hash: str,
    ) -> None:
        record = ApprovalRecord(
            transaction_id=transaction.transaction_id,
            approver_id=approved_by,
            auth_strength=auth_strength,
            decision=ApprovalDecision.APPROVE,
            reason="postgres production destructive quorum approval",
            approved_safety_case_hash=safety_case_hash,
            approved_policy_hash=policy_hash,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
        )
        self._store_approval_record(record)
        self._append_ledger(
            transaction.transaction_id,
            "approval_recorded",
            record.model_dump(mode="json"),
            actor_type=ActorType.USER,
            actor_id=approved_by,
        )

    def compensate(self, transaction_id: str) -> TransactionResponse:
        self.metrics.record_operation("transaction.compensate", "attempt")
        existing_record = self._load_optional_json(
            "compensation_records", transaction_id, CompensationRecord
        )
        if existing_record and existing_record.compensation_status in (
            CompensationStatus.SUCCESS,
            CompensationStatus.ALREADY_COMPENSATED,
        ):
            self.metrics.record_operation("transaction.compensate", "already_compensated")
            return self.get_transaction(transaction_id)
        transaction = self._load_transaction(transaction_id)
        if transaction.status == TransactionStatus.COMPENSATED:
            already_compensated = CompensationRecord(
                transaction_id=transaction_id,
                compensation_status=CompensationStatus.ALREADY_COMPENSATED,
                details={"message": "transaction was already compensated"},
            )
            self._store_json("compensation_records", transaction_id, already_compensated)
            self.metrics.record_operation("transaction.compensate", "already_compensated")
            return self.get_transaction(transaction_id)
        if transaction.status != TransactionStatus.EXECUTED:
            raise InvalidStateTransitionError(
                "only executed transactions can be compensated",
                transaction_id=transaction_id,
            )
        execution = self._load_required_json(
            "execution_records", transaction_id, ExecutionRecord
        )
        self.compensation_service.check_allowed(transaction, execution)
        previous_status = self._transition(transaction, TransactionStatus.COMPENSATING)
        self._update_transaction(transaction, expected_status=previous_status)
        self._append_ledger(
            transaction_id,
            "compensation_started",
            {"status": transaction.status.value},
        )
        try:
            record = self.compensation_service.compensate(transaction, execution)
        except GAEPError as error:
            self._record_compensation_failure(transaction, error)
            raise
        except Exception as error:
            wrapped_error = CompensationError(
                "compensation failed unexpectedly",
                transaction_id=transaction_id,
                details={"error_type": type(error).__name__},
            )
            self._record_compensation_failure(transaction, wrapped_error)
            raise wrapped_error from error
        self._store_json("compensation_records", transaction_id, record)
        self.metrics.record_operation("transaction.compensate", "success")
        self._append_ledger(
            transaction_id,
            "compensation_completed",
            record.model_dump(mode="json"),
        )
        previous_status = self._transition(transaction, TransactionStatus.COMPENSATED)
        self._update_transaction(transaction, expected_status=previous_status)
        log_event(
            "transaction_compensated",
            transaction_id=transaction_id,
            compensation_status=record.compensation_status.value,
        )
        return self.get_transaction(transaction_id)

    def get_transaction(self, transaction_id: str) -> TransactionResponse:
        transaction = self._load_transaction(transaction_id)
        simulation = self._load_optional_json(
            "simulation_reports", transaction_id, SimulationReport
        )
        policy = self._load_optional_json("policy_decisions", transaction_id, PolicyDecision)
        execution = self._load_optional_json(
            "execution_records", transaction_id, ExecutionRecord
        )
        compensation = self._load_optional_json(
            "compensation_records", transaction_id, CompensationRecord
        )
        return TransactionResponse(
            transaction_id=transaction.transaction_id,
            status=transaction.status,
            message=self._message_for_status(transaction.status),
            transaction=transaction,
            simulation_report=simulation,
            policy_decision=policy,
            execution_record=execution,
            compensation_record=compensation,
        )

    def list_transactions(
        self,
        *,
        limit: int = 50,
        status: TransactionStatus | None = None,
    ) -> list[TransactionResponse]:
        safe_limit = max(1, min(limit, 200))
        query = "SELECT transaction_id FROM transactions"
        parameters: tuple[object, ...]
        if status is not None:
            query += " WHERE status = ?"
            parameters = (status.value, safe_limit)
        else:
            parameters = (safe_limit,)
        query += " ORDER BY created_at DESC LIMIT ?"
        with self.database.connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [self.get_transaction(row["transaction_id"]) for row in rows]

    def scan_postgres_bypass_alerts(self) -> list[BypassAlert]:
        self.metrics.record_operation("postgres_bypass.scan", "attempt")
        detector = PostgresBypassDetector(self.settings)
        new_alerts: list[BypassAlert] = []
        try:
            detected_alerts = detector.scan()
        except Exception:
            self.metrics.record_operation("postgres_bypass.scan", "failure")
            log_event("postgres_bypass_scan_failed")
            raise
        for alert in detected_alerts:
            if self._store_bypass_alert(alert):
                new_alerts.append(alert)
                self.metrics.record_operation("postgres_bypass.alert", alert.severity)
                self._append_ledger(
                    alert.alert_id,
                    "postgres_bypass_detected",
                    alert.model_dump(mode="json"),
                    actor_type=ActorType.SYSTEM,
                    actor_id="postgres_bypass_detector",
                )
        self.metrics.record_operation("postgres_bypass.scan", "success")
        return new_alerts

    def verify_postgres_lockdown(self) -> LockdownReport:
        self.metrics.record_operation("postgres_lockdown.verify", "attempt")
        try:
            report = PostgresLockdownVerifier(self.settings).verify()
        except Exception:
            self.metrics.record_operation("postgres_lockdown.verify", "failure")
            log_event("postgres_lockdown_verify_failed")
            raise
        self.metrics.record_operation("postgres_lockdown.verify", report.status)
        if report.fingerprint != self._last_lockdown_fingerprint:
            previous_fingerprint = self._last_lockdown_fingerprint
            self._last_lockdown_fingerprint = report.fingerprint
            if report.status == STATUS_DRIFTED:
                self._append_ledger(
                    "postgres-lockdown",
                    "postgres_lockdown_drifted",
                    {**report.model_dump(mode="json"), "severity": "critical"},
                    actor_id="postgres_lockdown_verifier",
                )
                log_event(
                    "postgres_lockdown_drifted",
                    database=report.database,
                    findings=len(report.findings),
                )
            elif report.status == STATUS_LOCKED_DOWN and previous_fingerprint is not None:
                self._append_ledger(
                    "postgres-lockdown",
                    "postgres_lockdown_verified",
                    report.model_dump(mode="json"),
                    actor_id="postgres_lockdown_verifier",
                )
        return report

    def list_bypass_alerts(
        self,
        *,
        limit: int = 50,
        status: str | None = None,
    ) -> list[BypassAlert]:
        safe_limit = max(1, min(limit, 200))
        parameters: tuple[object, ...]
        query = """
            SELECT record_json
            FROM bypass_alerts
        """
        if status is not None:
            query += " WHERE status = ?"
            parameters = (status, safe_limit)
        else:
            parameters = (safe_limit,)
        query += " ORDER BY created_at DESC LIMIT ?"
        with self.database.connect() as connection:
            rows = connection.execute(
                query,
                parameters,
            ).fetchall()
        return [BypassAlert.model_validate(json.loads(row[0])) for row in rows]

    def get_bypass_alert(self, alert_id: str) -> BypassAlert:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT record_json FROM bypass_alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
        if row is None:
            raise ValidationError(
                "bypass alert was not found",
                details={"alert_id": alert_id},
            )
        return BypassAlert.model_validate(json.loads(row[0]))

    def update_bypass_alert_status(
        self,
        alert_id: str,
        *,
        status: str,
        actor_id: str,
        reason: str | None = None,
    ) -> BypassAlert:
        normalized_status = status.strip().lower()
        if normalized_status not in {"open", "acknowledged", "resolved"}:
            raise ValidationError(
                "bypass alert status is not supported",
                details={"status": status},
            )
        existing = self.get_bypass_alert(alert_id)
        updated = existing.model_copy(
            update={
                "status": normalized_status,
                "updated_at": datetime.now(timezone.utc),
            }
        )
        with self.database.connect() as connection:
            connection.execute(
                """
                UPDATE bypass_alerts
                SET status = ?, record_json = ?
                WHERE alert_id = ?
                """,
                (
                    updated.status,
                    canonical_json(updated.model_dump(mode="json")),
                    alert_id,
                ),
            )
        self.metrics.record_operation("postgres_bypass.alert_status", normalized_status)
        self._append_ledger(
            alert_id,
            f"postgres_bypass_alert_{normalized_status}",
            {
                "alert_id": alert_id,
                "status": normalized_status,
                "reason": reason,
            },
            actor_type=ActorType.USER,
            actor_id=actor_id,
        )
        return updated

    def _assert_execution_allowed(
        self,
        transaction: TransactionEnvelope,
        *,
        break_glass: bool = False,
    ) -> None:
        """Run every check that must pass before execution starts.

        Callers run this before they change the transaction's status, so a
        failure (for example the kill switch or a rate limit) leaves the
        transaction where it was instead of stranded in `approved`.
        """

        if break_glass:
            self._assert_break_glass_quorum_is_current(transaction)
        else:
            self._assert_execution_approval_is_current(transaction)
        self.execution_service.check_target_allowed(transaction)
        self._assert_self_protection_allows(
            "execution", transaction_id=transaction.transaction_id
        )

    def _run_execution(self, transaction: TransactionEnvelope) -> None:
        """Execute a transaction that already passed _assert_execution_allowed."""

        previous_status = self._transition(transaction, TransactionStatus.EXECUTING)
        self._update_transaction(transaction, expected_status=previous_status)
        self.metrics.record_operation("transaction.execute", "attempt")
        self._append_ledger(
            transaction.transaction_id,
            "execution_started",
            {"status": transaction.status.value},
        )
        try:
            record = self.execution_service.execute(transaction)
        except GAEPError as error:
            self._record_execution_failure(transaction, error)
            raise
        except Exception as error:
            wrapped_error = ExecutionError(
                "execution failed unexpectedly",
                transaction_id=transaction.transaction_id,
                details={"error_type": type(error).__name__},
            )
            self._record_execution_failure(transaction, wrapped_error)
            raise wrapped_error from error
        self._store_json("execution_records", transaction.transaction_id, record)
        self._store_execution_leases_from_record(record)
        self.metrics.record_operation("transaction.execute", "success")
        self._append_ledger(
            transaction.transaction_id,
            "execution_completed",
            record.model_dump(mode="json"),
        )
        previous_status = self._transition(transaction, TransactionStatus.EXECUTED)
        self._update_transaction(transaction, expected_status=previous_status)
        log_event(
            "transaction_executed",
            transaction_id=transaction.transaction_id,
            adapter_type=transaction.adapter_type,
        )

    def _transition(
        self, transaction: TransactionEnvelope, next_status: TransactionStatus
    ) -> TransactionStatus:
        previous_status = transaction.status
        if not is_valid_transition(previous_status, next_status):
            raise InvalidStateTransitionError(
                "invalid status transition",
                transaction_id=transaction.transaction_id,
                details={
                    "from_status": previous_status.value,
                    "to_status": next_status.value,
                },
            )
        transaction.status = next_status
        return previous_status

    def _insert_transaction(
        self, transaction: TransactionEnvelope, idempotency_key: str
    ) -> None:
        with self.database.connect() as connection:
            connection.execute(
                """
                INSERT INTO transactions (
                    transaction_id, status, adapter_type, created_at, idempotency_key,
                    transaction_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    transaction.transaction_id,
                    transaction.status.value,
                    transaction.adapter_type,
                    transaction.created_at.isoformat(),
                    idempotency_key,
                    canonical_json(transaction.model_dump(mode="json")),
                ),
            )

    def _update_transaction(
        self,
        transaction: TransactionEnvelope,
        *,
        expected_status: TransactionStatus,
    ) -> None:
        with self.database.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE transactions
                SET status = ?, transaction_json = ?
                WHERE transaction_id = ? AND status = ?
                """,
                (
                    transaction.status.value,
                    canonical_json(transaction.model_dump(mode="json")),
                    transaction.transaction_id,
                    expected_status.value,
                ),
            )
        if cursor.rowcount == 0:
            self.metrics.record_operation("transaction.update", "lost_race")
            raise InvalidStateTransitionError(
                "transaction was modified concurrently; status transition aborted",
                transaction_id=transaction.transaction_id,
                details={
                    "expected_status": expected_status.value,
                    "attempted_status": transaction.status.value,
                },
            )

    def _load_transaction(self, transaction_id: str) -> TransactionEnvelope:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT transaction_json FROM transactions WHERE transaction_id = ?",
                (transaction_id,),
            ).fetchone()
        if row is None:
            raise ValidationError("transaction not found", transaction_id=transaction_id)
        return TransactionEnvelope.model_validate(json.loads(row["transaction_json"]))

    def _lookup_transaction_by_idempotency_key(
        self, idempotency_key: str
    ) -> TransactionEnvelope | None:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT transaction_json FROM transactions WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
        if row is None:
            return None
        return TransactionEnvelope.model_validate(json.loads(row["transaction_json"]))

    def _store_json(self, table: str, transaction_id: str, model: Any) -> None:
        with self.database.connect() as connection:
            connection.execute(
                f"INSERT OR REPLACE INTO {table} (transaction_id, {self._json_column_for_table(table)}) VALUES (?, ?)",
                (transaction_id, canonical_json(model.model_dump(mode="json"))),
            )

    def _load_optional_json(self, table: str, transaction_id: str, model_class: type[T]) -> T | None:
        with self.database.connect() as connection:
            row = connection.execute(
                f"SELECT {self._json_column_for_table(table)} FROM {table} WHERE transaction_id = ?",
                (transaction_id,),
            ).fetchone()
        if row is None:
            return None
        return model_class.model_validate(json.loads(row[0]))

    def _load_required_json(self, table: str, transaction_id: str, model_class: type[T]) -> T:
        value = self._load_optional_json(table, transaction_id, model_class)
        if value is None:
            raise ValidationError(
                "required transaction record is missing",
                transaction_id=transaction_id,
                details={"table": table},
            )
        return value

    def _store_approval_record(self, record: ApprovalRecord) -> None:
        with self.database.connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO approval_records (
                    approval_id, transaction_id, approver_id, record_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    record.approval_id,
                    record.transaction_id,
                    record.approver_id,
                    canonical_json(record.model_dump(mode="json")),
                    record.created_at.isoformat(),
                ),
            )

    def _list_approval_records(self, transaction_id: str) -> list[ApprovalRecord]:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT record_json
                FROM approval_records
                WHERE transaction_id = ?
                ORDER BY created_at ASC
                """,
                (transaction_id,),
            ).fetchall()
        return [ApprovalRecord.model_validate(json.loads(row[0])) for row in rows]

    def _store_break_glass_approval_record(
        self,
        record: BreakGlassApprovalRecord,
    ) -> None:
        with self.database.connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO break_glass_approval_records (
                    approval_id, transaction_id, approver_id, incident_reference,
                    record_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record.approval_id,
                    record.transaction_id,
                    record.approver_id,
                    record.incident_reference,
                    canonical_json(record.model_dump(mode="json")),
                    record.created_at.isoformat(),
                ),
            )

    def _list_break_glass_approval_records(
        self,
        transaction_id: str,
    ) -> list[BreakGlassApprovalRecord]:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT record_json
                FROM break_glass_approval_records
                WHERE transaction_id = ?
                ORDER BY created_at ASC
                """,
                (transaction_id,),
            ).fetchall()
        return [
            BreakGlassApprovalRecord.model_validate(json.loads(row[0]))
            for row in rows
        ]

    def _store_execution_leases_from_record(self, record: ExecutionRecord) -> None:
        for adapter_result in record.adapter_results:
            lease_payload = adapter_result.get("execution_lease")
            if not isinstance(lease_payload, dict):
                continue
            lease = ExecutionLease.model_validate(lease_payload)
            with self.database.connect() as connection:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO execution_leases (
                        lease_id, transaction_id, lease_status, record_json, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        lease.lease_id,
                        lease.transaction_id,
                        lease.lease_status.value,
                        canonical_json(lease.model_dump(mode="json")),
                        lease.created_at.isoformat(),
                    ),
                )

    def _store_bypass_alert(self, alert: BypassAlert) -> bool:
        with self.database.connect() as connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO bypass_alerts (
                    alert_id, alert_fingerprint, provider, resource_id, severity,
                    status, record_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.alert_fingerprint,
                    alert.provider,
                    alert.resource_id,
                    alert.severity,
                    alert.status,
                    canonical_json(alert.model_dump(mode="json")),
                    alert.detected_at.isoformat(),
                ),
            )
        return cursor.rowcount > 0

    def _requires_two_person_approval(self, transaction: TransactionEnvelope) -> bool:
        if transaction.adapter_type != "postgres":
            return False
        simulation = self._load_optional_json(
            "simulation_reports", transaction.transaction_id, SimulationReport
        )
        if simulation is None:
            return False
        return bool(simulation.impact_metrics.get("requires_two_person_approval"))

    def _safety_case_hash(self, transaction_id: str) -> str:
        transaction = self._load_transaction(transaction_id)
        simulation = self._load_required_json(
            "simulation_reports", transaction_id, SimulationReport
        )
        return self._safety_case_binding_hash(transaction, simulation)

    def _policy_hash(self, transaction_id: str) -> str:
        policy = self._load_required_json(
            "policy_decisions", transaction_id, PolicyDecision
        )
        return self._policy_binding_hash(policy)

    def _break_glass_binding_hashes(
        self,
        transaction: TransactionEnvelope,
        simulation: SimulationReport | None = None,
    ) -> tuple[str, str]:
        if simulation is None:
            simulation = self.simulation_service.simulate(transaction)
        policy_payload = {
            "policy_version": self.settings.break_glass_policy_version,
            "runtime_policy_version": self.settings.policy_version,
            "required_approvals": max(1, self.settings.break_glass_required_approvals),
            "transaction_fingerprint": self._transaction_idempotency_fingerprint(
                transaction
            ),
            "blocking_evidence_gaps": simulation.impact_metrics.get(
                "blocking_evidence_gaps",
                [],
            ),
        }
        return (
            self._safety_case_binding_hash(transaction, simulation),
            sha256_hex(canonical_json(policy_payload)),
        )

    def _current_approval_binding_hashes(
        self, transaction: TransactionEnvelope
    ) -> tuple[str, str]:
        simulation = self.simulation_service.simulate(transaction)
        decision = self.policy_engine.evaluate(transaction, simulation)
        if decision.decision == PolicyDecisionType.REJECT:
            raise PolicyRejectedError(
                decision.reason,
                transaction_id=transaction.transaction_id,
            )
        return (
            self._safety_case_binding_hash(transaction, simulation),
            self._policy_binding_hash(decision),
        )

    def _reject_by_policy(
        self, transaction: TransactionEnvelope, decision: PolicyDecision
    ) -> NoReturn:
        transaction.rejected_by = "policy_engine"
        transaction.rejected_at = datetime.now(timezone.utc)
        transaction.rejection_reason = decision.reason
        previous_status = self._transition(transaction, TransactionStatus.REJECTED)
        self._update_transaction(transaction, expected_status=previous_status)
        self.metrics.record_operation("transaction.reject", "policy")
        raise PolicyRejectedError(
            decision.reason, transaction_id=transaction.transaction_id
        )

    def _assert_reviewed_safety_case_is_current(
        self, transaction: TransactionEnvelope
    ) -> tuple[str, str]:
        """Re-simulate a postgres transaction before recording an approval.

        Reviewers see the safety case and policy decision stored for the
        transaction, so an approval must match them. This runs before any
        approval is recorded and before the approved transition, because an
        approved transaction can only move to executing. If the evidence
        changed, the fresh simulation and decision replace the stored ones and
        the approval is refused so reviewers can review again; approvals bound
        to the previous safety case stop counting toward quorum. When policy
        now rejects, the transaction is rejected. A simulation error
        propagates and leaves the transaction awaiting approval. Returns the
        reviewed safety case hash and policy hash.
        """

        transaction_id = transaction.transaction_id
        reviewed_simulation = self._load_required_json(
            "simulation_reports", transaction_id, SimulationReport
        )
        reviewed_policy = self._load_required_json(
            "policy_decisions", transaction_id, PolicyDecision
        )
        simulation = self.simulation_service.simulate(transaction)
        decision = self.policy_engine.evaluate(transaction, simulation)
        reviewed_safety_case_hash = self._safety_case_binding_hash(
            transaction, reviewed_simulation
        )
        reviewed_policy_hash = self._policy_binding_hash(reviewed_policy)
        current_safety_case_hash = self._safety_case_binding_hash(
            transaction, simulation
        )
        current_policy_hash = self._policy_binding_hash(decision)
        if (
            current_safety_case_hash == reviewed_safety_case_hash
            and current_policy_hash == reviewed_policy_hash
        ):
            return reviewed_safety_case_hash, reviewed_policy_hash
        error = self._record_safety_case_change(
            transaction,
            simulation,
            decision,
            {
                "reviewed_safety_case_hash": reviewed_safety_case_hash,
                "current_safety_case_hash": current_safety_case_hash,
                "reviewed_policy_hash": reviewed_policy_hash,
                "current_policy_hash": current_policy_hash,
            },
        )
        if decision.decision == PolicyDecisionType.REJECT:
            self._reject_by_policy(transaction, decision)
        raise error

    def _assert_break_glass_safety_case_is_current(
        self, transaction: TransactionEnvelope
    ) -> SimulationReport:
        """Re-simulate before recording a break-glass approval.

        Break-glass reviewers see the stored safety case, so their approvals
        must match it. Break-glass deliberately does not consult the normal
        policy engine, so only the safety case is compared and a change never
        rejects the transaction. Returns the fresh simulation.
        """

        transaction_id = transaction.transaction_id
        reviewed_simulation = self._load_required_json(
            "simulation_reports", transaction_id, SimulationReport
        )
        simulation = self.simulation_service.simulate(transaction)
        reviewed_safety_case_hash = self._safety_case_binding_hash(
            transaction, reviewed_simulation
        )
        current_safety_case_hash = self._safety_case_binding_hash(
            transaction, simulation
        )
        if current_safety_case_hash == reviewed_safety_case_hash:
            return simulation
        raise self._record_safety_case_change(
            transaction,
            simulation,
            None,
            {
                "reviewed_safety_case_hash": reviewed_safety_case_hash,
                "current_safety_case_hash": current_safety_case_hash,
            },
        )

    def _record_safety_case_change(
        self,
        transaction: TransactionEnvelope,
        simulation: SimulationReport,
        decision: PolicyDecision | None,
        hashes: dict[str, str],
    ) -> AuthorizationError:
        """Store the fresh evidence for review and return the refusal to raise."""

        transaction_id = transaction.transaction_id
        self._store_json("simulation_reports", transaction_id, simulation)
        payload: dict[str, Any] = {
            **hashes,
            "simulation": simulation.model_dump(mode="json"),
        }
        if decision is not None:
            self._store_json("policy_decisions", transaction_id, decision)
            payload["policy_decision"] = decision.model_dump(mode="json")
        self.metrics.record_operation("transaction.approve", "safety_case_changed")
        self._append_ledger(transaction_id, "safety_case_changed", payload)
        log_event(
            "transaction_safety_case_changed",
            transaction_id=transaction_id,
            decision=decision.decision.value if decision is not None else None,
        )
        return AuthorizationError(
            "the safety case or policy decision changed after review; "
            "review the updated safety case and approve again",
            transaction_id=transaction_id,
            details=hashes,
        )

    def _assert_execution_approval_is_current(
        self, transaction: TransactionEnvelope
    ) -> None:
        # Every postgres approval was checked against the reviewed safety case
        # before the approved transition that leads here. Single approvals
        # execute in the same request; quorum approvals are re-checked below.
        if not self._requires_two_person_approval(transaction):
            return
        safety_case_hash, policy_hash = self._current_approval_binding_hashes(
            transaction
        )
        active_approvals = self._active_matching_approvals(
            self._list_approval_records(transaction.transaction_id),
            safety_case_hash=safety_case_hash,
            policy_hash=policy_hash,
            required_auth_strength=self.settings.production_approval_auth_strength,
        )
        if len({approval.approver_id for approval in active_approvals}) < 2:
            raise AuthorizationError(
                "execution requires two unexpired approvals for the current safety case and policy",
                transaction_id=transaction.transaction_id,
            )

    def _assert_break_glass_quorum_is_current(
        self,
        transaction: TransactionEnvelope,
    ) -> None:
        safety_case_hash, policy_hash = self._break_glass_binding_hashes(transaction)
        active_approvals = [
            record
            for record in self._list_break_glass_approval_records(
                transaction.transaction_id
            )
            if record.expires_at > datetime.now(timezone.utc)
            and record.approved_safety_case_hash == safety_case_hash
            and record.approved_policy_hash == policy_hash
            and _auth_strength_rank(record.auth_strength)
            >= _auth_strength_rank(self.settings.break_glass_auth_strength)
        ]
        approvals_by_incident: dict[str, set[str]] = {}
        for record in active_approvals:
            approvals_by_incident.setdefault(record.incident_reference, set()).add(
                record.approver_id
            )
        required = max(1, self.settings.break_glass_required_approvals)
        if not any(len(approvers) >= required for approvers in approvals_by_incident.values()):
            raise AuthorizationError(
                "break-glass execution requires an unexpired quorum for the current safety case and break-glass policy",
                transaction_id=transaction.transaction_id,
            )

    @staticmethod
    def _assert_auth_strength(
        auth_strength: str,
        *,
        required_strength: str,
        transaction_id: str,
    ) -> None:
        if _auth_strength_rank(auth_strength) < _auth_strength_rank(required_strength):
            raise AuthorizationError(
                "approval requires stronger reviewer authentication",
                transaction_id=transaction_id,
                details={
                    "auth_strength": auth_strength,
                    "required_auth_strength": required_strength,
                },
            )

    def _assert_self_protection_allows(
        self,
        operation: str,
        *,
        transaction_id: str | None = None,
    ) -> None:
        if self.settings.global_kill_switch_enabled:
            self.metrics.record_operation("self_protection.kill_switch", operation)
            log_event(
                "self_protection_kill_switch_blocked",
                operation=operation,
                transaction_id=transaction_id,
            )
            raise AuthorizationError(
                "GAEP global kill switch is active",
                transaction_id=transaction_id,
                details={"operation": operation},
            )
        limiter = (
            self.proposal_rate_limiter
            if operation == "proposal"
            else self.execution_rate_limiter
        )
        if not limiter.allow():
            self.metrics.record_operation("self_protection.rate_limit", operation)
            log_event(
                "self_protection_rate_limit_blocked",
                operation=operation,
                transaction_id=transaction_id,
            )
            raise AuthorizationError(
                "GAEP self-protection rate limit exceeded",
                transaction_id=transaction_id,
                details={"operation": operation},
            )

    @staticmethod
    def _active_matching_break_glass_approvals(
        approvals: list[BreakGlassApprovalRecord],
        *,
        safety_case_hash: str,
        policy_hash: str,
        incident_reference: str,
        required_auth_strength: str,
    ) -> list[BreakGlassApprovalRecord]:
        # Approvals recorded before the required strength was raised no longer
        # count, so tightening the setting takes effect for in-flight quorums.
        now = datetime.now(timezone.utc)
        return [
            approval
            for approval in approvals
            if approval.expires_at > now
            and approval.approved_safety_case_hash == safety_case_hash
            and approval.approved_policy_hash == policy_hash
            and approval.incident_reference == incident_reference
            and _auth_strength_rank(approval.auth_strength)
            >= _auth_strength_rank(required_auth_strength)
        ]

    @staticmethod
    def _active_matching_approvals(
        approvals: list[ApprovalRecord],
        *,
        safety_case_hash: str,
        policy_hash: str,
        required_auth_strength: str,
    ) -> list[ApprovalRecord]:
        # As above: approvals weaker than the current requirement do not count.
        now = datetime.now(timezone.utc)
        return [
            approval
            for approval in approvals
            if approval.decision == ApprovalDecision.APPROVE
            and approval.expires_at > now
            and approval.approved_safety_case_hash == safety_case_hash
            and approval.approved_policy_hash == policy_hash
            and _auth_strength_rank(approval.auth_strength)
            >= _auth_strength_rank(required_auth_strength)
        ]

    def _safety_case_binding_hash(
        self, transaction: TransactionEnvelope, simulation: SimulationReport
    ) -> str:
        impact_metrics = self._stable_impact_metrics(simulation.impact_metrics)
        action_results = [
            {
                "action_id": result.action_id,
                "status": result.status.value,
                "summary": result.summary,
            }
            for result in simulation.action_results
        ]
        payload = {
            "transaction_id": transaction.transaction_id,
            "transaction_fingerprint": self._transaction_idempotency_fingerprint(
                transaction
            ),
            "simulation_status": simulation.simulation_status.value,
            "summary": simulation.summary,
            "impact_metrics": impact_metrics,
            "action_results": action_results,
        }
        return sha256_hex(canonical_json(payload))

    @staticmethod
    def _stable_impact_metrics(impact_metrics: dict[str, Any]) -> dict[str, Any]:
        stable = dict(impact_metrics)
        stable["safety_cases"] = [
            TransactionService._stable_safety_case_payload(case)
            for case in stable.get("safety_cases", [])
            if isinstance(case, dict)
        ]
        stable["catalog_reconciliation"] = [
            TransactionService._stable_catalog_source_payload(item)
            for item in stable.get("catalog_reconciliation", [])
            if isinstance(item, dict)
        ]
        return stable

    @staticmethod
    def _stable_safety_case_payload(case: dict[str, Any]) -> dict[str, Any]:
        return {
            key: value
            for key, value in case.items()
            if key not in {"safety_case_id", "generated_at"}
        }

    @staticmethod
    def _stable_catalog_source_payload(source: dict[str, Any]) -> dict[str, Any]:
        return {
            key: value
            for key, value in source.items()
            if key != "freshness_timestamp"
        }

    @staticmethod
    def _policy_binding_hash(policy: PolicyDecision) -> str:
        payload = policy.model_dump(mode="json")
        payload.pop("decided_at", None)
        return sha256_hex(canonical_json(payload))

    def _transaction_idempotency_key(self, transaction: TransactionEnvelope) -> str:
        key_input = "{adapter}|{keys}".format(
            adapter=transaction.adapter_type,
            keys="|".join(action.idempotency_key for action in transaction.actions),
        )
        return sha256_hex(key_input)

    def _transaction_idempotency_fingerprint(
        self, transaction: TransactionEnvelope
    ) -> str:
        key_input = {
            "protocol_version": transaction.protocol_version,
            "adapter_type": transaction.adapter_type,
            "submitted_by": transaction.submitted_by,
            "actions": [
                {
                    "action_type": action.action_type,
                    "action_schema_version": action.action_schema_version,
                    "target": action.target,
                    "payload": action.payload,
                    "idempotency_key": action.idempotency_key,
                    "preconditions": action.preconditions,
                    "can_simulate": action.can_simulate,
                    "can_compensate": action.can_compensate,
                    "conflict_scope": action.conflict_scope,
                }
                for action in transaction.actions
            ],
        }
        return sha256_hex(canonical_json(key_input))

    @staticmethod
    def _json_column_for_table(table: str) -> str:
        return {
            "simulation_reports": "report_json",
            "policy_decisions": "decision_json",
            "execution_records": "record_json",
            "compensation_records": "record_json",
        }[table]

    @staticmethod
    def _message_for_status(status: TransactionStatus) -> str:
        return {
            TransactionStatus.PENDING: "transaction received",
            TransactionStatus.SIMULATED: "transaction simulated",
            TransactionStatus.AWAITING_APPROVAL: "transaction is awaiting approval",
            TransactionStatus.APPROVED: "transaction approved",
            TransactionStatus.REJECTED: "transaction rejected",
            TransactionStatus.EXECUTING: "transaction is executing",
            TransactionStatus.EXECUTED: "transaction executed successfully",
            TransactionStatus.EXECUTION_FAILED: "transaction execution failed",
            TransactionStatus.EXECUTION_UNCERTAIN: (
                "transaction execution was interrupted and its outcome is unknown; "
                "operator investigation required before any retry"
            ),
            TransactionStatus.COMPENSATING: "transaction compensation is in progress",
            TransactionStatus.COMPENSATED: "transaction compensated successfully",
            TransactionStatus.COMPENSATION_FAILED: "transaction compensation failed",
        }[status]

    def _append_ledger(
        self,
        transaction_id: str,
        event_type: str,
        event_payload: dict[str, Any],
        *,
        actor_type: ActorType = ActorType.SYSTEM,
        actor_id: str | None = None,
    ) -> None:
        self.ledger.append(
            transaction_id,
            event_type,
            event_payload,
            actor_type=actor_type,
            actor_id=actor_id,
            request_id=current_request_id(),
        )

    def _record_system_rejection(
        self,
        transaction: TransactionEnvelope,
        *,
        rejected_by: str,
        event_type: str,
        error_code: str,
        message: str,
    ) -> None:
        """Reject a transaction that failed before review or execution."""

        previous_status = self._transition(transaction, TransactionStatus.REJECTED)
        transaction.rejected_by = rejected_by
        transaction.rejected_at = datetime.now(timezone.utc)
        transaction.rejection_reason = f"{error_code}: {message}"
        try:
            self._update_transaction(transaction, expected_status=previous_status)
        except InvalidStateTransitionError:
            log_event(
                "transaction_failure_record_lost_race",
                transaction_id=transaction.transaction_id,
                attempted_status=transaction.status.value,
            )
        self.metrics.record_operation("transaction.reject", rejected_by)
        self._append_ledger(
            transaction.transaction_id,
            event_type,
            {
                "status": transaction.status.value,
                "rejected_by": rejected_by,
                "rejected_at": transaction.rejected_at.isoformat(),
                "reason": transaction.rejection_reason,
                "error_code": error_code,
                "message": message,
            },
            actor_type=ActorType.SYSTEM,
            actor_id=rejected_by,
        )
        log_event(
            f"transaction_{event_type}",
            transaction_id=transaction.transaction_id,
            error_code=error_code,
        )

    def _record_simulation_failure(
        self,
        transaction: TransactionEnvelope,
        *,
        error_code: str,
        message: str,
    ) -> None:
        previous_status = self._transition(transaction, TransactionStatus.REJECTED)
        transaction.approval_required = False
        transaction.rejected_by = "simulation_service"
        transaction.rejected_at = datetime.now(timezone.utc)
        transaction.rejection_reason = f"{error_code}: {message}"
        try:
            self._update_transaction(transaction, expected_status=previous_status)
        except InvalidStateTransitionError:
            log_event(
                "transaction_failure_record_lost_race",
                transaction_id=transaction.transaction_id,
                attempted_status=transaction.status.value,
            )
        self.metrics.record_operation("transaction.simulate", "failure")
        self.metrics.record_operation("transaction.reject", "simulation")
        self._append_ledger(
            transaction.transaction_id,
            "simulation_failed",
            {
                "status": transaction.status.value,
                "source": "simulation_failure",
                "rejected_by": transaction.rejected_by,
                "rejected_at": transaction.rejected_at.isoformat()
                if transaction.rejected_at
                else None,
                "reason": transaction.rejection_reason,
                "error_code": error_code,
                "message": message,
            },
            actor_type=ActorType.SYSTEM,
            actor_id="simulation_service",
        )
        log_event(
            "transaction_simulation_failed",
            transaction_id=transaction.transaction_id,
            adapter_type=transaction.adapter_type,
            error_code=error_code,
        )

    def _record_execution_failure(
        self, transaction: TransactionEnvelope, error: GAEPError
    ) -> None:
        previous_status = transaction.status
        transaction.status = TransactionStatus.EXECUTION_FAILED
        try:
            self._update_transaction(transaction, expected_status=previous_status)
        except InvalidStateTransitionError:
            log_event(
                "transaction_failure_record_lost_race",
                transaction_id=transaction.transaction_id,
                attempted_status=transaction.status.value,
            )
        self.metrics.record_operation("transaction.execute", "failure")
        self._append_ledger(
            transaction.transaction_id,
            "execution_failed",
            {
                "status": transaction.status.value,
                "error_code": error.code,
                "message": error.message,
            },
        )
        log_event(
            "transaction_execution_failed",
            transaction_id=transaction.transaction_id,
            adapter_type=transaction.adapter_type,
            error_code=error.code,
        )

    def _record_compensation_failure(
        self, transaction: TransactionEnvelope, error: GAEPError
    ) -> None:
        previous_status = transaction.status
        transaction.status = TransactionStatus.COMPENSATION_FAILED
        try:
            self._update_transaction(transaction, expected_status=previous_status)
        except InvalidStateTransitionError:
            log_event(
                "transaction_failure_record_lost_race",
                transaction_id=transaction.transaction_id,
                attempted_status=transaction.status.value,
            )
        self.metrics.record_operation("transaction.compensate", "failure")
        self._append_ledger(
            transaction.transaction_id,
            "compensation_failed",
            {
                "status": transaction.status.value,
                "error_code": error.code,
                "message": error.message,
            },
        )
        log_event(
            "transaction_compensation_failed",
            transaction_id=transaction.transaction_id,
            error_code=error.code,
        )


def _auth_strength_rank(auth_strength: str) -> int:
    ranks = {
        "api_token": 1,
        "sso": 2,
        "webauthn": 3,
    }
    return ranks.get(auth_strength.strip().lower(), 0)
