"""Export JSON Schemas for core GAEP models."""

from __future__ import annotations

import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gaep.app.api.audit import BypassAlertStatusRequest
from gaep.app.api.transactions import (
    ApprovalRequest,
    BreakGlassApprovalRequest,
    RejectionRequest,
)
from gaep.app.models.action import ActionRequest
from gaep.app.models.api import (
    AnchorRecordResponse,
    ErrorResponse,
    LedgerAuditResponse,
    LedgerHeadResponse,
    PolicyRejectedResponse,
    TransactionResponse,
    ValidationErrorResponse,
)
from gaep.app.models.compensation import CompensationRecord
from gaep.app.models.execution import ExecutionRecord
from gaep.app.models.ledger import LedgerEntry, PolicyDecision
from gaep.app.models.safety import (
    ApprovalRecord,
    BackupEvidenceSource,
    BreakGlassApprovalRecord,
    BypassAlert,
    CatalogSource,
    CredentialProfile,
    ExecutionLease,
    LockdownReport,
    ResourceCatalogEntry,
    SafetyCase,
)
from gaep.app.models.simulation import SimulationReport
from gaep.app.models.transaction import TransactionEnvelope


SCHEMAS = {
    "action-request.schema.json": ActionRequest,
    "transaction-envelope.schema.json": TransactionEnvelope,
    "transaction-response.schema.json": TransactionResponse,
    "error-response.schema.json": ErrorResponse,
    "validation-error-response.schema.json": ValidationErrorResponse,
    "policy-rejected-response.schema.json": PolicyRejectedResponse,
    "ledger-head-response.schema.json": LedgerHeadResponse,
    "anchor-record-response.schema.json": AnchorRecordResponse,
    "ledger-audit-response.schema.json": LedgerAuditResponse,
    "approval-request.schema.json": ApprovalRequest,
    "break-glass-approval-request.schema.json": BreakGlassApprovalRequest,
    "rejection-request.schema.json": RejectionRequest,
    "simulation-report.schema.json": SimulationReport,
    "policy-decision.schema.json": PolicyDecision,
    "execution-record.schema.json": ExecutionRecord,
    "compensation-record.schema.json": CompensationRecord,
    "ledger-entry.schema.json": LedgerEntry,
    "safety-case.schema.json": SafetyCase,
    "approval-record.schema.json": ApprovalRecord,
    "break-glass-approval-record.schema.json": BreakGlassApprovalRecord,
    "backup-evidence-source.schema.json": BackupEvidenceSource,
    "execution-lease.schema.json": ExecutionLease,
    "resource-catalog-entry.schema.json": ResourceCatalogEntry,
    "catalog-source.schema.json": CatalogSource,
    "credential-profile.schema.json": CredentialProfile,
    "bypass-alert.schema.json": BypassAlert,
    "bypass-alert-status-request.schema.json": BypassAlertStatusRequest,
    "lockdown-report.schema.json": LockdownReport,
}


def export_schemas(output_dir: Path) -> None:
    """Write model JSON schemas to disk."""

    output_dir.mkdir(parents=True, exist_ok=True)
    for filename, model in SCHEMAS.items():
        path = output_dir / filename
        path.write_text(
            json.dumps(model.model_json_schema(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    export_schemas(REPO_ROOT / "schemas")
