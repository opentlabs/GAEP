"""Reference adapter for production-safety action proposals."""

from __future__ import annotations

from typing import Any

from gaep.app.adapters.base import Adapter
from gaep.app.errors import CompensationError, ExecutionError, ValidationError
from gaep.app.models.compensation import CompensationRecord, CompensationStatus
from gaep.app.models.execution import ExecutionRecord, ExecutionStatus
from gaep.app.models.simulation import (
    ActionSimulationResult,
    SimulationReport,
    SimulationStatus,
)
from gaep.app.models.transaction import TransactionEnvelope


PRODUCTION_ENVIRONMENTS = {"prod", "production"}
PRIMARY_DATA_RESOURCE_TYPES = {
    "database",
    "datastore",
    "table",
    "volume",
    "railway_database",
    "railway_service",
    "railway_project",
}
BACKUP_RESOURCE_TYPES = {"backup", "snapshot", "s3_backup", "s3_bucket", "s3_object"}
DESTRUCTIVE_OPERATIONS = {
    "delete",
    "destroy",
    "drop",
    "truncate",
    "expire",
    "expire_backup",
    "overwrite",
    "delete_object",
    "delete_bucket",
    "delete_service",
    "delete_database",
    "delete_project",
    "delete_resource",
    "destroy_resource",
}


class SafetyGatewayAdapter(Adapter):
    """Proposal-only adapter for high-risk production operations.

    This adapter intentionally does not hold cloud, database, or backup credentials.
    It models the action's blast radius so policy can reject unsafe proposals before
    a real scoped executor is ever involved.
    """

    SUPPORTED_ACTION_TYPES = {
        "database.delete",
        "database.drop",
        "database.truncate",
        "backup.delete",
        "backup.expire",
        "cloud.delete_resource",
        "cloud.destroy_resource",
        "resource.delete",
        "s3.delete_object",
        "s3.delete_bucket",
        "s3.expire_backup",
        "railway.delete_service",
        "railway.delete_database",
        "railway.delete_project",
    }

    def simulate_transaction(self, transaction: TransactionEnvelope) -> SimulationReport:
        action_results: list[ActionSimulationResult] = []
        environments: set[str] = set()
        resource_types: set[str] = set()
        providers: set[str] = set()
        destructive_actions = 0
        production_destructive_actions = 0
        irreversible_actions = 0
        affects_primary_data = False
        affects_backups = False
        max_risk_tier = 0

        for action in transaction.actions:
            detail = self._classify_action(action.action_type, action.target, action.payload)
            environments.add(detail["environment"])
            resource_types.add(detail["resource_type"])
            if detail["provider"]:
                providers.add(str(detail["provider"]))
            destructive_actions += int(detail["destructive"])
            production_destructive_actions += int(
                detail["destructive"] and detail["production"]
            )
            irreversible_actions += int(detail["irreversible"])
            affects_primary_data = affects_primary_data or bool(
                detail["affects_primary_data"]
            )
            affects_backups = affects_backups or bool(detail["affects_backups"])
            max_risk_tier = max(max_risk_tier, int(detail["risk_tier"]))
            action_results.append(
                ActionSimulationResult(
                    action_id=action.action_id,
                    status=SimulationStatus.SUCCESS,
                    summary=self._summary_for_detail(detail),
                    details=detail,
                )
            )

        risk_score = min(1.0, max_risk_tier / 4)
        return SimulationReport(
            transaction_id=transaction.transaction_id,
            simulation_status=SimulationStatus.SUCCESS,
            summary="safety gateway classified protected-resource proposal",
            impact_metrics={
                "environments": sorted(environments),
                "resource_types": sorted(resource_types),
                "providers": sorted(providers),
                "destructive_actions": destructive_actions,
                "production_destructive_actions": production_destructive_actions,
                "irreversible_actions": irreversible_actions,
                "affects_primary_data": affects_primary_data,
                "affects_backups": affects_backups,
                "primary_and_backup_deletion": affects_primary_data and affects_backups,
                "max_risk_tier": max_risk_tier,
                "risk_score": risk_score,
            },
            action_results=action_results,
        )

    def execute_transaction(self, transaction: TransactionEnvelope) -> ExecutionRecord:
        report = self.simulate_transaction(transaction)
        metrics = report.impact_metrics
        if metrics.get("destructive_actions"):
            raise ExecutionError(
                message=(
                    "safety gateway reference adapter does not execute destructive "
                    "external operations"
                ),
                transaction_id=transaction.transaction_id,
                details={
                    "adapter_type": transaction.adapter_type,
                    "production_destructive_actions": metrics.get(
                        "production_destructive_actions"
                    ),
                    "primary_and_backup_deletion": metrics.get(
                        "primary_and_backup_deletion"
                    ),
                },
            )
        return ExecutionRecord(
            transaction_id=transaction.transaction_id,
            execution_status=ExecutionStatus.SUCCESS,
            adapter_results=[
                {
                    "adapter_type": transaction.adapter_type,
                    "message": "non-destructive protected-resource proposal accepted",
                }
            ],
        )

    def compensate_transaction(
        self, transaction: TransactionEnvelope, execution: ExecutionRecord
    ) -> CompensationRecord:
        raise CompensationError(
            message="safety gateway actions do not support generic compensation",
            transaction_id=transaction.transaction_id,
            details={"adapter_type": transaction.adapter_type},
        )

    def _classify_action(
        self,
        action_type: str,
        target: dict[str, Any],
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        if action_type not in self.SUPPORTED_ACTION_TYPES:
            raise ValidationError(
                "unsupported action type for safety gateway adapter",
                details={"action_type": action_type},
            )
        environment = self._required_string(target, "environment").lower()
        resource_type = self._required_string(target, "resource_type").lower()
        resource_id = self._required_string(target, "resource_id")
        # The action type decides the operation. Agent-supplied payload fields
        # may only make the classification stricter, never downgrade it.
        operation = action_type.rsplit(".", 1)[-1].lower()
        requested_operation = str(payload.get("operation") or operation).lower()
        provider = str(target.get("provider") or action_type.split(".", 1)[0]).lower()
        destructive = (
            operation in DESTRUCTIVE_OPERATIONS
            or requested_operation in DESTRUCTIVE_OPERATIONS
        )
        production = environment in PRODUCTION_ENVIRONMENTS
        affects_primary_data = destructive and resource_type in PRIMARY_DATA_RESOURCE_TYPES
        affects_backups = destructive and resource_type in BACKUP_RESOURCE_TYPES
        irreversible = destructive or bool(payload.get("irreversible"))
        risk_tier = self._risk_tier(
            production=production,
            destructive=destructive,
            irreversible=irreversible,
            affects_primary_data=affects_primary_data,
            affects_backups=affects_backups,
        )
        return {
            "environment": environment,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "operation": operation,
            "requested_operation": requested_operation,
            "destructive": destructive,
            "production": production,
            "irreversible": irreversible,
            "affects_primary_data": affects_primary_data,
            "affects_backups": affects_backups,
            "risk_tier": risk_tier,
            "provider": provider,
            "executor_status": self._executor_status(provider),
            "region": target.get("region"),
            "reason": payload.get("reason"),
        }

    @staticmethod
    def _executor_status(provider: str) -> str:
        if provider in {"s3", "railway"}:
            return "deferred_fail_closed"
        return "proposal_only"

    @staticmethod
    def _required_string(source: dict[str, Any], field: str) -> str:
        value = source.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(
                "safety gateway actions require non-empty target fields",
                details={"field": field},
            )
        return value.strip()

    @staticmethod
    def _risk_tier(
        *,
        production: bool,
        destructive: bool,
        irreversible: bool,
        affects_primary_data: bool,
        affects_backups: bool,
    ) -> int:
        if production and destructive and (affects_primary_data or affects_backups):
            return 4
        if destructive and irreversible:
            return 3
        if destructive:
            return 2
        return 1

    @staticmethod
    def _summary_for_detail(detail: dict[str, Any]) -> str:
        if detail["risk_tier"] == 4:
            return "production destructive action is prohibited by default"
        if detail["destructive"]:
            return "destructive non-production action requires review"
        return "non-destructive protected-resource action"
