"""Credential broker hardening tests."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from gaep.app.errors import AuthorizationError
from gaep.app.services.credential_broker import CredentialBroker
from gaep.app.services.postgres_sql import structural_fingerprint


def _catalog_path(tmp_path: Path) -> Path:
    structure = {
        "table_oid": "16420",
        "schema_name": "public",
        "table_name": "customers",
        "columns": [{"name": "id", "type": "uuid", "nullable": False}],
        "constraints": [],
        "indexes": [],
        "owner": "data-platform",
        "partition_children": [],
        "privileges": [],
    }
    path = tmp_path / "postgres-catalog.json"
    path.write_text(
        json.dumps(
            {
                "resources": [
                    {
                        "resource_id": "prod-postgres-public-customers",
                        "provider": "postgres",
                        "environment": "production",
                        "owner": "data-platform",
                        "criticality": "critical",
                        "database": "app",
                        "schema_name": "public",
                        "table_name": "customers",
                        "credential_profile_id": "gaep-postgres-prod-customers",
                        "backup_resource_id": "prod-postgres-public-customers-backups",
                        "rpo_minutes": 60,
                        "allowed_operations": ["DROP"],
                        "catalog_status": "known",
                        "provenance": "pytest",
                        "freshness_timestamp": datetime.now(timezone.utc).isoformat(),
                        "structural_fingerprint": structural_fingerprint(structure),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return path


def test_credential_broker_issues_scoped_postgres_execution_lease(
    settings,
    tmp_path: Path,
) -> None:
    broker = CredentialBroker(
        replace(
            settings,
            postgres_catalog_path=_catalog_path(tmp_path),
            credential_lease_ttl_seconds=60,
        )
    )

    lease = broker.issue_postgres_execution_lease(
        transaction_id="tx-1",
        worker_id="worker-1",
        resource_id="prod-postgres-public-customers",
        credential_profile_id="gaep-postgres-prod-customers",
        approved_statement_bundle_hash="bundle-hash",
        preflight_result={"resource_id": "prod-postgres-public-customers"},
    )

    assert lease.credential_profile_id == "gaep-postgres-prod-customers"
    assert lease.expires_at is not None
    assert lease.expires_at > lease.started_at


def test_credential_broker_rejects_profile_outside_catalog_scope(
    settings,
    tmp_path: Path,
) -> None:
    broker = CredentialBroker(
        replace(settings, postgres_catalog_path=_catalog_path(tmp_path))
    )

    with pytest.raises(AuthorizationError):
        broker.issue_postgres_execution_lease(
            transaction_id="tx-1",
            worker_id="worker-1",
            resource_id="prod-postgres-public-customers",
            credential_profile_id="wrong-profile",
            approved_statement_bundle_hash="bundle-hash",
            preflight_result={"resource_id": "prod-postgres-public-customers"},
        )
