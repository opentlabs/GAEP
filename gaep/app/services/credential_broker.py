"""Internal credential lease broker.

The broker issues execution leases, not raw provider credentials. Provider
secrets remain inside the proxy/executor component that owns them.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from gaep.app.config import Settings
from gaep.app.errors import AuthorizationError, ValidationError
from gaep.app.models.safety import ExecutionLease, LeaseStatus
from gaep.app.services.postgres_catalog import PostgresResourceCatalog


class CredentialBroker:
    """Validate resource scope before issuing execution leases."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def issue_postgres_execution_lease(
        self,
        *,
        transaction_id: str,
        worker_id: str,
        resource_id: str,
        credential_profile_id: str | None,
        approved_statement_bundle_hash: str,
        preflight_result: dict[str, object],
    ) -> ExecutionLease:
        if not credential_profile_id:
            raise AuthorizationError(
                "postgres credential profile is required before issuing an execution lease",
                transaction_id=transaction_id,
                details={"resource_id": resource_id},
            )
        catalog_entry = PostgresResourceCatalog.from_path(
            self.settings.postgres_catalog_path,
            max_age_minutes=self.settings.postgres_catalog_max_age_minutes,
        ).require_known(resource_id)
        if catalog_entry.credential_profile_id != credential_profile_id:
            raise AuthorizationError(
                "credential profile does not match protected resource catalog",
                transaction_id=transaction_id,
                details={
                    "resource_id": resource_id,
                    "requested_credential_profile_id": credential_profile_id,
                    "catalog_credential_profile_id": catalog_entry.credential_profile_id,
                },
            )
        if not approved_statement_bundle_hash:
            raise ValidationError(
                "approved statement bundle hash is required before issuing an execution lease",
                transaction_id=transaction_id,
            )
        now = datetime.now(timezone.utc)
        return ExecutionLease(
            transaction_id=transaction_id,
            worker_id=worker_id,
            lease_status=LeaseStatus.CLAIMED,
            credential_profile_id=credential_profile_id,
            approved_statement_bundle_hash=approved_statement_bundle_hash,
            preflight_result=preflight_result,
            started_at=now,
            expires_at=now + timedelta(seconds=self.settings.credential_lease_ttl_seconds),
        )
