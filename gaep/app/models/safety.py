"""Safety-case models for protected production operations."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


class CatalogStatus(str, Enum):
    """Reconciliation state for a protected resource catalog entry."""

    KNOWN = "known"
    UNKNOWN = "unknown"
    STALE = "stale"
    DRIFTED = "drifted"


class ApprovalDecision(str, Enum):
    """Reviewer decision recorded for a transaction."""

    APPROVE = "approve"
    REJECT = "reject"


class LeaseStatus(str, Enum):
    """Execution lease lifecycle states."""

    PENDING = "pending"
    CLAIMED = "claimed"
    EXECUTED = "executed"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


class Retryability(str, Enum):
    """Whether a failed or interrupted execution can be retried."""

    SAFE_TO_RETRY = "safe_to_retry"
    CANNOT_RETRY = "cannot_retry"
    UNKNOWN = "unknown"


class ResourceCatalogEntry(BaseModel):
    """Security-critical catalog metadata for a protected resource."""

    model_config = ConfigDict(extra="forbid")

    resource_id: str
    provider: str = "postgres"
    environment: str
    owner: str
    criticality: str
    database: str
    schema_name: str
    table_name: str
    credential_profile_id: str
    backup_resource_id: str | None = None
    rpo_minutes: int | None = None
    allowed_operations: list[str] = Field(default_factory=list)
    catalog_status: CatalogStatus = CatalogStatus.KNOWN
    provenance: str = "configured"
    freshness_timestamp: datetime = Field(default_factory=utc_now)
    structural_fingerprint: str | None = None


class CatalogSource(BaseModel):
    """Discovered resource state and catalog reconciliation outcome."""

    model_config = ConfigDict(extra="forbid")

    resource_id: str
    provider: str = "postgres"
    discovered_resource: dict[str, Any]
    catalog_status: CatalogStatus
    provenance: str
    freshness_timestamp: datetime = Field(default_factory=utc_now)
    reviewer_resolution_status: str | None = None


class BackupEvidence(BaseModel):
    """Evidence that a protected resource has a usable backup."""

    model_config = ConfigDict(extra="forbid")

    backup_resource_id: str | None = None
    maps_to_resource_id: str | None = None
    latest_restorable_at: datetime | None = None
    last_restore_tested_at: datetime | None = None
    independently_retained: bool = False
    retention_days: int | None = None
    rpo_minutes: int | None = None
    evidence_fresh: bool = False


class BackupEvidenceSource(BackupEvidence):
    """Source-backed backup evidence discovered outside the agent proposal."""

    provenance: str = "configured"
    freshness_timestamp: datetime = Field(default_factory=utc_now)


class SafetyCase(BaseModel):
    """Reviewable safety case produced before protected execution."""

    model_config = ConfigDict(extra="forbid")

    safety_case_id: str = Field(default_factory=lambda: str(uuid4()))
    transaction_id: str
    resource_id: str
    environment: str
    owner: str | None = None
    criticality: str | None = None
    action_taxonomy: dict[str, Any]
    approved_sql_statements: list[str] = Field(default_factory=list)
    approved_statement_hashes: list[str] = Field(default_factory=list)
    structural_fingerprint: str | None = None
    blast_radius: dict[str, Any] = Field(default_factory=dict)
    availability_risk: dict[str, Any] = Field(default_factory=dict)
    backup_evidence: BackupEvidence | None = None
    rpo_status: str = "unknown"
    catalog_status: CatalogStatus = CatalogStatus.UNKNOWN
    catalog_hash: str | None = None
    policy_hash: str | None = None
    simulation_hash: str | None = None
    blocking_evidence_gaps: list[str] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=utc_now)


class ApprovalRecord(BaseModel):
    """First-class approval bound to a specific safety case and policy."""

    model_config = ConfigDict(extra="forbid")

    approval_id: str = Field(default_factory=lambda: str(uuid4()))
    transaction_id: str
    approver_id: str
    auth_strength: str = "api_token"
    role: str = "reviewer"
    decision: ApprovalDecision = ApprovalDecision.APPROVE
    reason: str | None = None
    approved_safety_case_hash: str
    approved_policy_hash: str
    expires_at: datetime
    created_at: datetime = Field(default_factory=utc_now)


class BreakGlassApprovalRecord(BaseModel):
    """Emergency approval that still binds execution to GAEP policy and proxying."""

    model_config = ConfigDict(extra="forbid")

    approval_id: str = Field(default_factory=lambda: str(uuid4()))
    transaction_id: str
    approver_id: str
    auth_strength: str = "api_token"
    role: str = "break_glass_reviewer"
    incident_reference: str
    reason: str
    approved_safety_case_hash: str
    approved_policy_hash: str
    expires_at: datetime
    created_at: datetime = Field(default_factory=utc_now)


class ExecutionLease(BaseModel):
    """Lease claimed by a worker before executing through a protected proxy."""

    model_config = ConfigDict(extra="forbid")

    lease_id: str = Field(default_factory=lambda: str(uuid4()))
    transaction_id: str
    worker_id: str
    lease_status: LeaseStatus = LeaseStatus.PENDING
    credential_profile_id: str | None = None
    approved_statement_bundle_hash: str
    proxy_session_id: str | None = None
    preflight_result: dict[str, Any] = Field(default_factory=dict)
    retryability: Retryability = Retryability.UNKNOWN
    final_result: dict[str, Any] = Field(default_factory=dict)
    started_at: datetime | None = None
    expires_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime = Field(default_factory=utc_now)


class CredentialProfile(BaseModel):
    """Credential scope metadata for protected execution components."""

    model_config = ConfigDict(extra="forbid")

    credential_profile_id: str
    provider: str = "postgres"
    environment: str
    resource_scope: list[str]
    allowed_verbs: list[str]
    max_ttl_seconds: int
    issuance_backend: str
    audit_label: str


class LockdownFinding(BaseModel):
    """One drift or risk observation from the postgres lockdown verifier."""

    model_config = ConfigDict(extra="forbid")

    severity: str
    kind: str
    detail: str
    schema_name: str | None = None
    table_name: str | None = None
    role: str | None = None


class LockdownReport(BaseModel):
    """Proof-of-exclusivity verification result for protected postgres resources."""

    model_config = ConfigDict(extra="forbid")

    status: str
    database: str | None = None
    allowed_roles: list[str] = Field(default_factory=list)
    protected_table_count: int = 0
    findings: list[LockdownFinding] = Field(default_factory=list)
    fingerprint: str
    verified_at: datetime = Field(default_factory=utc_now)


class BypassAlert(BaseModel):
    """Alert emitted when protected resources are touched outside GAEP."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(default_factory=lambda: str(uuid4()))
    alert_fingerprint: str
    provider: str = "postgres"
    severity: str = "high"
    status: str = "open"
    resource_id: str
    database: str
    schema_name: str
    table_name: str
    role: str
    source: str | None = None
    application_name: str | None = None
    query_class: str
    query: str
    backend_pid: int | None = None
    activity_state: str | None = None
    query_start: datetime | None = None
    detected_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime | None = None
