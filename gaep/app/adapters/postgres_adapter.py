"""PostgreSQL protected-operation adapter."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from gaep.app.adapters.base import Adapter
from gaep.app.config import Settings
from gaep.app.errors import CompensationError, ExecutionError, ValidationError
from gaep.app.models.compensation import CompensationRecord
from gaep.app.models.execution import ExecutionRecord, ExecutionStatus
from gaep.app.models.safety import (
    BackupEvidence,
    CatalogStatus,
    LeaseStatus,
    Retryability,
    SafetyCase,
)
from gaep.app.models.simulation import (
    ActionSimulationResult,
    SimulationReport,
    SimulationStatus,
)
from gaep.app.models.transaction import TransactionEnvelope
from gaep.app.services.backup_evidence import BackupEvidenceVerifier
from gaep.app.services.credential_broker import CredentialBroker
from gaep.app.services.postgres_catalog import (
    PostgresCatalogDiscovery,
    PostgresResourceCatalog,
)
from gaep.app.services.postgres_proxy import (
    HttpPostgresStatementProxy,
    PostgresStatementProxy,
)
from gaep.app.services.postgres_sql import (
    PostgresStatementClassifier,
    statement_bundle_hash,
)
from gaep.app.utils.env import is_production
from gaep.app.utils.hashing import canonical_json, sha256_hex




class PostgresAdapter(Adapter):
    """Adapter for PostgreSQL proposals executed through a statement proxy."""

    SUPPORTED_ACTION_TYPES = {"postgres.sql", "postgres.migration"}

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.classifier = PostgresStatementClassifier()
        self.proxy = (
            HttpPostgresStatementProxy(
                settings.postgres_proxy_url,
                timeout_seconds=settings.postgres_proxy_timeout_seconds,
                api_token=settings.postgres_proxy_token,
            )
            if settings.postgres_proxy_url
            else PostgresStatementProxy()
        )
        self.credential_broker = CredentialBroker(settings)
        self.backup_verifier = BackupEvidenceVerifier(
            settings.backup_evidence_catalog_path
        )

    def simulate_transaction(self, transaction: TransactionEnvelope) -> SimulationReport:
        catalog, reconciliation = self._catalog_with_reconciliation()
        action_results: list[ActionSimulationResult] = []
        safety_cases: list[SafetyCase] = []
        destructive_actions = 0
        availability_risk_actions = 0
        production_destructive_actions = 0
        blocking_gaps: list[str] = []

        for action in transaction.actions:
            if action.action_type not in self.SUPPORTED_ACTION_TYPES:
                raise ValidationError(
                    "unsupported action type for postgres adapter",
                    transaction_id=transaction.transaction_id,
                    details={"action_type": action.action_type},
                )
            sql = self._required_payload_string(action.payload, "sql")
            classifications = self.classifier.classify_script(sql)
            resource_id = self._required_target_string(action.target, "resource_id")
            requested_environment = self._required_target_string(
                action.target, "environment"
            ).lower()
            catalog_entry = catalog.lookup(resource_id)
            if catalog_entry is not None:
                catalog_environment = catalog_entry.environment.strip().lower()
                if requested_environment != catalog_environment:
                    raise ValidationError(
                        "target environment does not match the catalog entry",
                        transaction_id=transaction.transaction_id,
                        details={
                            "resource_id": resource_id,
                            "target_environment": requested_environment,
                            "catalog_environment": catalog_environment,
                        },
                    )
                environment = catalog_environment
            else:
                environment = requested_environment
            self._validate_statement_targets(
                transaction_id=transaction.transaction_id,
                resource_id=resource_id,
                classifications=classifications,
                catalog_entry=catalog_entry,
            )
            catalog_status = (
                catalog_entry.catalog_status if catalog_entry else CatalogStatus.UNKNOWN
            )
            submitted_backup_evidence = self._backup_evidence(action.payload)
            backup_verification = self.backup_verifier.verify(
                resource_id=resource_id,
                submitted=submitted_backup_evidence,
            )
            backup_evidence = backup_verification.evidence
            fingerprint = (
                catalog_entry.structural_fingerprint
                if catalog_entry is not None
                else None
            )
            action_destructive = any(item.destructive for item in classifications)
            action_availability_risk = any(
                item.availability_risk for item in classifications
            )
            destructive_actions += int(action_destructive)
            availability_risk_actions += int(action_availability_risk)
            production_destructive_actions += int(
                action_destructive and is_production(environment)
            )
            case_gaps = self._blocking_gaps(
                destructive=action_destructive,
                resource_id=resource_id,
                catalog_backup_resource_id=(
                    catalog_entry.backup_resource_id if catalog_entry else None
                ),
                environment=environment,
                catalog_status=catalog_status,
                catalog_entry_exists=catalog_entry is not None,
                backup_evidence=backup_evidence,
                structural_fingerprint=fingerprint,
            )
            case_gaps.extend(backup_verification.gaps)
            blocking_gaps.extend(case_gaps)
            safety_case = SafetyCase(
                transaction_id=transaction.transaction_id,
                resource_id=resource_id,
                environment=environment,
                owner=catalog_entry.owner if catalog_entry else None,
                criticality=catalog_entry.criticality if catalog_entry else None,
                action_taxonomy={
                    "statements": [item.model_dump() for item in classifications],
                    "destructive": action_destructive,
                    "availability_risk": action_availability_risk,
                    "data_loss_risk": any(item.data_loss_risk for item in classifications),
                },
                approved_sql_statements=[item.statement for item in classifications],
                approved_statement_hashes=[
                    item.statement_hash for item in classifications
                ],
                structural_fingerprint=fingerprint,
                blast_radius={
                    "resource_id": resource_id,
                    "object_refs": [
                        ref
                        for item in classifications
                        for ref in item.object_refs
                    ],
                },
                availability_risk={
                    "risky": action_availability_risk,
                    "reasons": [
                        reason
                        for item in classifications
                        for reason in item.reasons
                        if reason.startswith("availability:")
                    ],
                },
                backup_evidence=backup_evidence,
                rpo_status=self._rpo_status(backup_evidence),
                catalog_status=catalog_status,
                catalog_hash=catalog.catalog_hash(),
                simulation_hash=self._simulation_hash(
                    transaction.transaction_id, action.action_id, classifications
                ),
                blocking_evidence_gaps=case_gaps,
            )
            safety_cases.append(safety_case)
            action_results.append(
                ActionSimulationResult(
                    action_id=action.action_id,
                    status=SimulationStatus.SUCCESS,
                    summary=self._summary(safety_case),
                    details={"safety_case": safety_case.model_dump(mode="json")},
                )
            )

        return SimulationReport(
            transaction_id=transaction.transaction_id,
            simulation_status=SimulationStatus.SUCCESS,
            summary="postgres safety case generated",
            impact_metrics={
                "adapter_family": "postgres",
                "safety_cases": [
                    case.model_dump(mode="json") for case in safety_cases
                ],
                "destructive_actions": destructive_actions,
                "availability_risk_actions": availability_risk_actions,
                "production_destructive_actions": production_destructive_actions,
                "requires_two_person_approval": production_destructive_actions > 0,
                "blocking_evidence_gaps": sorted(set(blocking_gaps)),
                "catalog_reconciliation": [
                    item.model_dump(mode="json") for item in reconciliation
                ],
            },
            action_results=action_results,
        )

    def execute_transaction(self, transaction: TransactionEnvelope) -> ExecutionRecord:
        report = self.simulate_transaction(transaction)
        catalog = self._catalog_with_reconciliation()[0]
        adapter_results: list[dict[str, Any]] = []
        for case_payload in report.impact_metrics.get("safety_cases", []):
            case = SafetyCase.model_validate(case_payload)
            bundle_hash = statement_bundle_hash(case.approved_statement_hashes)
            preflight_result = {
                "catalog_hash": case.catalog_hash,
                "structural_fingerprint": case.structural_fingerprint,
                **self._preflight_object_identity(
                    case, catalog.lookup(case.resource_id)
                ),
            }
            lease = self.credential_broker.issue_postgres_execution_lease(
                transaction_id=transaction.transaction_id,
                worker_id="inline-postgres-worker",
                credential_profile_id=self._credential_profile_for(case.resource_id),
                resource_id=case.resource_id,
                approved_statement_bundle_hash=bundle_hash,
                preflight_result=preflight_result,
            )
            result = self.proxy.execute(
                lease=lease,
                approved_statement_hashes=case.approved_statement_hashes,
                requested_statements=case.approved_sql_statements,
                current_structural_fingerprint=case.structural_fingerprint,
                approved_structural_fingerprint=case.structural_fingerprint,
            )
            reference_mode = result.details.get("execution_mode") == "reference"
            if reference_mode and is_production(self.settings.environment):
                raise ExecutionError(
                    "the postgres proxy ran no SQL: it is not connected to a database",
                    transaction_id=transaction.transaction_id,
                    details={"resource_id": case.resource_id},
                )
            lease.lease_status = LeaseStatus.EXECUTED
            lease.proxy_session_id = result.proxy_session_id
            lease.retryability = Retryability.CANNOT_RETRY
            lease.final_result = result.details
            lease.finished_at = datetime.now(timezone.utc)
            adapter_results.append(
                {
                    "adapter_type": transaction.adapter_type,
                    "resource_id": case.resource_id,
                    "proxy_session_id": result.proxy_session_id,
                    "proxy_status": result.status,
                    "approved_statement_bundle_hash": bundle_hash,
                    "executed_statement_hashes": result.executed_statement_hashes,
                    "execution_lease": lease.model_dump(mode="json"),
                    "note": (
                        "reference mode: the statements were checked, but no SQL was "
                        "run, because no database is connected"
                        if reference_mode
                        else "the proxy ran exactly the approved statements"
                    ),
                }
            )
        return ExecutionRecord(
            transaction_id=transaction.transaction_id,
            execution_status=ExecutionStatus.SUCCESS,
            adapter_results=adapter_results,
        )

    def compensate_transaction(
        self, transaction: TransactionEnvelope, execution: ExecutionRecord
    ) -> CompensationRecord:
        raise CompensationError(
            "postgres destructive actions require explicit restore plans; generic compensation is not available",
            transaction_id=transaction.transaction_id,
            details={"adapter_type": transaction.adapter_type},
        )

    def _credential_profile_for(self, resource_id: str) -> str | None:
        entry = self._catalog_with_reconciliation()[0].lookup(resource_id)
        return entry.credential_profile_id if entry else None

    def _catalog(self) -> PostgresResourceCatalog:
        return PostgresResourceCatalog.from_path(
            self.settings.postgres_catalog_path,
            max_age_minutes=self.settings.postgres_catalog_max_age_minutes,
        )

    def _catalog_with_reconciliation(
        self,
    ) -> tuple[PostgresResourceCatalog, list[Any]]:
        catalog = self._catalog()
        if not self.settings.postgres_discovery_dsn:
            return catalog, []
        discovered = PostgresCatalogDiscovery(self.settings.postgres_discovery_dsn).discover()
        return catalog.with_reconciliation(discovered)

    @staticmethod
    def _required_payload_string(payload: dict[str, Any], field: str) -> str:
        value = payload.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(
                "postgres action requires non-empty payload field",
                details={"field": field},
            )
        return value

    @staticmethod
    def _required_target_string(target: dict[str, Any], field: str) -> str:
        value = target.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(
                "postgres action requires non-empty target field",
                details={"field": field},
            )
        return value.strip()

    @staticmethod
    def _backup_evidence(payload: dict[str, Any]) -> BackupEvidence | None:
        raw = payload.get("backup_evidence")
        if raw is None:
            return None
        if not isinstance(raw, dict):
            raise ValidationError("backup_evidence must be an object")
        return BackupEvidence.model_validate(raw)

    @staticmethod
    def _rpo_status(backup_evidence: BackupEvidence | None) -> str:
        if backup_evidence is None:
            return "unknown"
        if (
            backup_evidence.backup_resource_id
            and backup_evidence.maps_to_resource_id
            and backup_evidence.latest_restorable_at
            and backup_evidence.independently_retained
            and backup_evidence.evidence_fresh
        ):
            return "verified"
        return "incomplete"

    @staticmethod
    def _blocking_gaps(
        *,
        destructive: bool,
        resource_id: str,
        catalog_backup_resource_id: str | None,
        environment: str,
        catalog_status: CatalogStatus,
        catalog_entry_exists: bool,
        backup_evidence: BackupEvidence | None,
        structural_fingerprint: str | None,
    ) -> list[str]:
        if not destructive:
            return []
        gaps: list[str] = []
        if not catalog_entry_exists:
            gaps.append("catalog_unknown")
        elif catalog_status != CatalogStatus.KNOWN:
            gaps.append(f"catalog_{catalog_status.value}")
        if not structural_fingerprint:
            gaps.append("resource_fingerprint_unknown")
        elif not _is_sha256_hex(structural_fingerprint):
            gaps.append("resource_fingerprint_invalid")
        if is_production(environment):
            if backup_evidence is None:
                gaps.append("backup_evidence_missing")
            else:
                if not backup_evidence.backup_resource_id:
                    gaps.append("backup_resource_unknown")
                if not backup_evidence.maps_to_resource_id:
                    gaps.append("backup_mapping_unknown")
                elif backup_evidence.maps_to_resource_id != resource_id:
                    gaps.append("backup_mapping_mismatch")
                if (
                    catalog_backup_resource_id
                    and backup_evidence.backup_resource_id
                    and backup_evidence.backup_resource_id != catalog_backup_resource_id
                ):
                    gaps.append("backup_resource_mismatch")
                if not backup_evidence.latest_restorable_at:
                    gaps.append("latest_restorable_backup_unknown")
                if not backup_evidence.independently_retained:
                    gaps.append("independent_retention_missing")
                if not backup_evidence.evidence_fresh:
                    gaps.append("backup_evidence_stale")
        return gaps

    @staticmethod
    def _simulation_hash(
        transaction_id: str,
        action_id: str,
        classifications: list[Any],
    ) -> str:
        payload = {
            "transaction_id": transaction_id,
            "action_id": action_id,
            "statement_hashes": [item.statement_hash for item in classifications],
            "classification": [item.model_dump() for item in classifications],
        }
        return sha256_hex(canonical_json(payload))

    @staticmethod
    def _summary(safety_case: SafetyCase) -> str:
        if safety_case.blocking_evidence_gaps:
            return "postgres action is blocked by missing safety evidence"
        if safety_case.action_taxonomy.get("destructive"):
            return "postgres destructive action requires approval and proxy execution"
        if safety_case.action_taxonomy.get("availability_risk"):
            return "postgres availability-risk action requires review"
        return "postgres action is non-destructive"

    @staticmethod
    def _validate_statement_targets(
        *,
        transaction_id: str,
        resource_id: str,
        classifications: list[Any],
        catalog_entry: Any | None,
    ) -> None:
        for item in classifications:
            # Writes are bound to the cataloged table too: an INSERT into
            # another table must not ride on this resource's approval.
            if not (item.destructive or item.availability_risk or item.verb == "INSERT"):
                continue
            for ref in item.object_refs:
                if not ref.get("schema_name"):
                    raise ValidationError(
                        "write, destructive or availability-risk SQL requires schema-qualified relation names",
                        transaction_id=transaction_id,
                        details={
                            "resource_id": resource_id,
                            "table_name": ref.get("table_name"),
                        },
                    )
            if catalog_entry is None:
                continue
            expected = (catalog_entry.schema_name, catalog_entry.table_name)
            if not item.object_refs or any(
                (ref.get("schema_name"), ref.get("table_name")) != expected
                for ref in item.object_refs
            ):
                raise ValidationError(
                    "statement targets relations outside the cataloged resource",
                    transaction_id=transaction_id,
                    details={
                        "resource_id": resource_id,
                        "expected": {
                            "schema_name": catalog_entry.schema_name,
                            "table_name": catalog_entry.table_name,
                        },
                        "object_refs": item.object_refs,
                    },
                )

    @staticmethod
    def _preflight_object_identity(
        case: SafetyCase, catalog_entry: Any | None = None
    ) -> dict[str, str]:
        object_refs = case.blast_radius.get("object_refs", [])
        if not isinstance(object_refs, list):
            return {"resource_id": case.resource_id}
        if not object_refs and catalog_entry is not None:
            # Plain reads name no target relation; the proxy still checks the
            # cataloged table's structural fingerprint before running them.
            return {
                "resource_id": case.resource_id,
                "schema_name": catalog_entry.schema_name,
                "table_name": catalog_entry.table_name,
            }
        if len(object_refs) != 1:
            return {"resource_id": case.resource_id}
        ref = object_refs[0]
        if not isinstance(ref, dict):
            return {"resource_id": case.resource_id}
        result = {"resource_id": case.resource_id}
        schema_name = ref.get("schema_name")
        table_name = ref.get("table_name")
        if isinstance(schema_name, str):
            result["schema_name"] = schema_name
        if isinstance(table_name, str):
            result["table_name"] = table_name
        return result


def _is_sha256_hex(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789abcdef" for char in value)
