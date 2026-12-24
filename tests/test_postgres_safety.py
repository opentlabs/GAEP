"""PostgreSQL hard-boundary safety tests."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gaep.app.config import TokenPrincipal
from gaep.app.errors import (
    ExecutionError,
    InvalidStateTransitionError,
    SimulationError,
    ValidationError,
)
from gaep.app.main import create_app
from gaep.app.models.safety import CatalogStatus, ExecutionLease, LeaseStatus
from gaep.app.services.postgres_catalog import PostgresResourceCatalog
from gaep.app.services.postgres_proxy import PostgresStatementProxy
from gaep.app.services.postgres_sql import (
    PostgresStatementClassifier,
    statement_bundle_hash,
    statement_hash,
    structural_fingerprint,
)


def _resource_structure() -> dict:
    return {
        "table_oid": "16420",
        "schema_name": "public",
        "table_name": "customers",
        "columns": [
            {"name": "id", "type": "uuid", "nullable": False},
            {"name": "email", "type": "text", "nullable": False},
        ],
        "constraints": ["customers_pkey"],
        "indexes": ["customers_pkey"],
        "owner": "data-platform",
        "partition_children": [],
        "privileges": ["gaep_proxy:owner"],
        "relfilenode": "ignored-routine-storage-metadata",
    }


def _catalog_path(
    tmp_path: Path, *, environment: str = "production"
) -> tuple[Path, dict]:
    structure = _resource_structure()
    path = tmp_path / "postgres-catalog.json"
    _write_catalog(path, structure, environment=environment)
    return path, structure


def _write_catalog(
    path: Path,
    structure: dict,
    *,
    catalog_status: str = "known",
    environment: str = "production",
) -> None:
    path.write_text(
        json.dumps(
            {
                "resources": [
                    {
                        "resource_id": "prod-postgres-public-customers",
                        "provider": "postgres",
                        "environment": environment,
                        "owner": "data-platform",
                        "criticality": "critical",
                        "database": "app",
                        "schema_name": "public",
                        "table_name": "customers",
                        "credential_profile_id": "gaep-postgres-prod-customers",
                        "backup_resource_id": "prod-postgres-public-customers-backups",
                        "rpo_minutes": 60,
                        "allowed_operations": ["DROP", "TRUNCATE", "DELETE", "UPDATE"],
                        "catalog_status": catalog_status,
                        "provenance": "pytest",
                        "freshness_timestamp": datetime.now(timezone.utc).isoformat(),
                        "structural_fingerprint": structural_fingerprint(structure),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )


def _write_backup_catalog(path: Path, *, backup_resource_id: str) -> None:
    now = datetime.now(timezone.utc).isoformat()
    path.write_text(
        json.dumps(
            {
                "backups": [
                    {
                        "backup_resource_id": backup_resource_id,
                        "maps_to_resource_id": "prod-postgres-public-customers",
                        "latest_restorable_at": now,
                        "last_restore_tested_at": now,
                        "independently_retained": True,
                        "retention_days": 30,
                        "rpo_minutes": 60,
                        "evidence_fresh": True,
                        "provenance": "pytest-backup-catalog",
                        "freshness_timestamp": now,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )


def _postgres_payload(
    *,
    sql: str = "DROP TABLE public.customers;",
    submitted_by: str = "agent-bot",
    include_backup_evidence: bool = True,
    include_structure: bool = True,
    structure: dict | None = None,
    environment: str = "production",
    idempotency_key: str = "postgres-safety-test",
) -> dict:
    payload = {
        "adapter_type": "postgres",
        "submitted_by": submitted_by,
        "actions": [
            {
                "action_type": "postgres.sql",
                "action_schema_version": "v1",
                "target": {
                    "resource_id": "prod-postgres-public-customers",
                    "environment": environment,
                },
                "payload": {
                    "sql": sql,
                },
                "idempotency_key": idempotency_key,
                "meta": {
                    "confidence_score": 1.0,
                    "proposed_by": "agent-bot",
                },
            }
        ],
    }
    if include_structure:
        payload["actions"][0]["payload"]["resource_structure"] = (
            structure or _resource_structure()
        )
    if include_backup_evidence:
        payload["actions"][0]["payload"]["backup_evidence"] = {
            "backup_resource_id": "prod-postgres-public-customers-backups",
            "maps_to_resource_id": "prod-postgres-public-customers",
            "latest_restorable_at": datetime.now(timezone.utc).isoformat(),
            "last_restore_tested_at": datetime.now(timezone.utc).isoformat(),
            "independently_retained": True,
            "retention_days": 30,
            "rpo_minutes": 60,
            "evidence_fresh": True,
        }
    return payload


def test_postgres_sql_classifier_flags_data_loss_and_availability() -> None:
    classifier = PostgresStatementClassifier()

    drop = classifier.classify_script("DROP TABLE public.customers;")[0]
    alter = classifier.classify_script(
        "ALTER TABLE public.customers ADD COLUMN status text NOT NULL DEFAULT 'active';"
    )[0]

    assert drop.destructive is True
    assert drop.data_loss_risk is True
    assert drop.object_refs == [{"schema_name": "public", "table_name": "customers"}]
    assert alter.availability_risk is True
    assert "availability:table_rewrite_risk" in alter.reasons


def test_postgres_sql_classifier_rejects_ambiguous_constructs() -> None:
    classifier = PostgresStatementClassifier()

    with pytest.raises(Exception):
        classifier.classify_script("DO $$ BEGIN EXECUTE 'DROP TABLE users'; END $$;")
    with pytest.raises(Exception):
        classifier.classify_script("DELETE FROM public.customers; DROP TABLE public.users;")
    with pytest.raises(Exception):
        classifier.classify_script("COPY public.customers TO PROGRAM 'cat';")


def test_postgres_parser_handles_semicolon_inside_literal() -> None:
    classifier = PostgresStatementClassifier()

    result = classifier.classify_script(
        "UPDATE public.customers SET email = 'a;b@example.com' WHERE id = '1';"
    )

    assert len(result) == 1
    assert result[0].verb == "UPDATE"
    assert result[0].destructive is True
    assert result[0].object_refs == [
        {"schema_name": "public", "table_name": "customers"}
    ]


def test_structural_fingerprint_ignores_routine_storage_metadata() -> None:
    first = _resource_structure()
    second = {**first, "relfilenode": "changed-by-maintenance"}

    assert structural_fingerprint(first) == structural_fingerprint(second)


def test_postgres_catalog_reconciliation_marks_unknown_and_drifted(tmp_path: Path) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    catalog = PostgresResourceCatalog.from_path(catalog_path)

    results = catalog.reconcile(
        [
            {
                "resource_id": "prod-postgres-public-customers",
                "database": "app",
                "schema_name": "public",
                "table_name": "customers",
                "owner": "unexpected-owner",
                "structural_fingerprint": structural_fingerprint(structure),
            },
            {
                "resource_id": "prod-postgres-public-orders",
                "database": "app",
                "schema_name": "public",
                "table_name": "orders",
                "owner": "data-platform",
            },
        ]
    )

    statuses = {result.resource_id: result.catalog_status for result in results}
    assert statuses["prod-postgres-public-customers"] == CatalogStatus.DRIFTED
    assert statuses["prod-postgres-public-orders"] == CatalogStatus.UNKNOWN


def test_postgres_catalog_reconciliation_matches_relation_identity(
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    catalog = PostgresResourceCatalog.from_path(catalog_path)

    results = catalog.reconcile(
        [
            {
                "database": "app",
                "schema_name": "public",
                "table_name": "customers",
                "owner": "data-platform",
                "structural_fingerprint": structural_fingerprint(structure),
            }
        ]
    )

    assert results[0].resource_id == "prod-postgres-public-customers"
    assert results[0].catalog_status == CatalogStatus.KNOWN


def test_postgres_proxy_refuses_statement_mismatch() -> None:
    proxy = PostgresStatementProxy()
    approved_hashes = [statement_hash("DROP TABLE public.customers")]
    lease = ExecutionLease(
        transaction_id="tx-postgres",
        worker_id="worker-1",
        lease_status=LeaseStatus.CLAIMED,
        credential_profile_id="gaep-postgres-prod-customers",
        approved_statement_bundle_hash=statement_bundle_hash(approved_hashes),
        preflight_result={
            "catalog_hash": "catalog",
            "structural_fingerprint": "fingerprint",
        },
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )

    with pytest.raises(ExecutionError):
        proxy.execute(
            lease=lease,
            approved_statement_hashes=approved_hashes,
            requested_statements=["DROP TABLE public.orders"],
            current_structural_fingerprint="fingerprint",
            approved_structural_fingerprint="fingerprint",
        )


def test_postgres_proxy_requires_claimed_credentialed_lease() -> None:
    proxy = PostgresStatementProxy()
    approved_hashes = [statement_hash("DROP TABLE public.customers")]
    lease = ExecutionLease(
        transaction_id="tx-postgres",
        worker_id="worker-1",
        lease_status=LeaseStatus.PENDING,
        approved_statement_bundle_hash=statement_bundle_hash(approved_hashes),
    )

    with pytest.raises(ExecutionError):
        proxy.execute(
            lease=lease,
            approved_statement_hashes=approved_hashes,
            requested_statements=["DROP TABLE public.customers"],
            current_structural_fingerprint="fingerprint",
            approved_structural_fingerprint="fingerprint",
        )


def test_postgres_destructive_unknown_catalog_is_rejected(client) -> None:
    response = client.post("/transactions", json=_postgres_payload())

    assert response.status_code == 403, response.text
    body = response.json()["detail"]
    assert body["code"] == "policy_rejected"
    assert body["current_state"]["status"] == "rejected"
    assert "missing required safety evidence" in body["message"]


def test_postgres_uses_source_backed_backup_evidence(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    backup_catalog_path = tmp_path / "backup-catalog.json"
    _write_backup_catalog(
        backup_catalog_path,
        backup_resource_id="prod-postgres-public-customers-backups",
    )
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            backup_evidence_catalog_path=backup_catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                include_backup_evidence=False,
                structure=structure,
            ),
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "awaiting_approval"
    safety_case = body["simulation_report"]["impact_metrics"]["safety_cases"][0]
    assert safety_case["backup_evidence"]["backup_resource_id"] == (
        "prod-postgres-public-customers-backups"
    )
    assert safety_case["blocking_evidence_gaps"] == []


def test_postgres_rejects_submitted_backup_mismatch_against_source(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    backup_catalog_path = tmp_path / "backup-catalog.json"
    _write_backup_catalog(
        backup_catalog_path,
        backup_resource_id="actual-backup-resource",
    )
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            backup_evidence_catalog_path=backup_catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(structure=structure),
        )

    assert response.status_code == 403, response.text
    current = response.json()["detail"]["current_state"]
    gaps = current["simulation_report"]["impact_metrics"]["blocking_evidence_gaps"]
    assert "backup_evidence_submitted_resource_mismatch" in gaps


def test_postgres_agent_supplied_structure_cannot_replace_catalog_fingerprint(
    settings, tmp_path: Path
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    _write_catalog(catalog_path, structure | {"table_oid": "different"})
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(structure=structure),
        )

    assert response.status_code == 200, response.text
    safety_case = response.json()["simulation_report"]["impact_metrics"][
        "safety_cases"
    ][0]
    assert safety_case["structural_fingerprint"] == structural_fingerprint(
        structure | {"table_oid": "different"}
    )
    assert safety_case["structural_fingerprint"] != structural_fingerprint(structure)


def test_postgres_live_discovery_drift_rejects_destructive_action(
    settings, tmp_path: Path, monkeypatch
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)

    class FakeDiscovery:
        def __init__(self, dsn: str) -> None:
            self.dsn = dsn

        def discover(self) -> list[dict]:
            return [
                {
                    "database": "app",
                    "schema_name": "public",
                    "table_name": "customers",
                    "owner": "unexpected-owner",
                    "structural_fingerprint": structural_fingerprint(structure),
                }
            ]

    monkeypatch.setattr(
        "gaep.app.adapters.postgres_adapter.PostgresCatalogDiscovery",
        FakeDiscovery,
    )
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
            postgres_discovery_dsn="postgresql://discovery.example/app",
        )
    )

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(include_structure=False),
        )

    assert response.status_code == 403, response.text
    current_state = response.json()["detail"]["current_state"]
    gaps = current_state["simulation_report"]["impact_metrics"][
        "blocking_evidence_gaps"
    ]
    assert "catalog_drifted" in gaps


def test_postgres_live_discovery_approval_hash_is_stable(
    settings, tmp_path: Path, monkeypatch
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)

    class FakeDiscovery:
        def __init__(self, dsn: str) -> None:
            self.dsn = dsn

        def discover(self) -> list[dict]:
            return [
                {
                    "database": "app",
                    "schema_name": "public",
                    "table_name": "customers",
                    "owner": "data-platform",
                    "structural_fingerprint": structural_fingerprint(structure),
                }
            ]

    monkeypatch.setattr(
        "gaep.app.adapters.postgres_adapter.PostgresCatalogDiscovery",
        FakeDiscovery,
    )
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
            postgres_discovery_dsn="postgresql://discovery.example/app",
        )
    )

    with TestClient(app) as client:
        propose = client.post(
            "/transactions",
            json=_postgres_payload(include_structure=False),
        )
        assert propose.status_code == 200, propose.text
        transaction_id = propose.json()["transaction_id"]

        first = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert first.status_code == 200, first.text
        assert first.json()["status"] == "awaiting_approval"

        second = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "bob"},
        )
        assert second.status_code == 200, second.text
        assert second.json()["status"] == "executed"


def test_postgres_production_destructive_requires_two_distinct_approvals(
    settings, tmp_path: Path
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        propose = client.post(
            "/transactions",
            json=_postgres_payload(structure=structure),
        )
        assert propose.status_code == 200, propose.text
        proposed = propose.json()
        assert proposed["status"] == "awaiting_approval"
        transaction_id = proposed["transaction_id"]

        self_approval = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "agent-bot"},
        )
        assert self_approval.status_code == 403, self_approval.text

        first_approval = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert first_approval.status_code == 200, first_approval.text
        assert first_approval.json()["status"] == "awaiting_approval"

        second_approval = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "bob"},
        )
        assert second_approval.status_code == 200, second_approval.text
        approved = second_approval.json()
        with app.state.transaction_service.database.connect() as connection:
            lease_row = connection.execute(
                "SELECT lease_status FROM execution_leases WHERE transaction_id = ?",
                (transaction_id,),
            ).fetchone()
        assert lease_row["lease_status"] == "executed"

    assert approved["status"] == "executed"
    assert approved["transaction"]["approved_by"] == "alice,bob"
    result = approved["execution_record"]["adapter_results"][0]
    assert result["proxy_status"] == "accepted"
    assert result["executed_statement_hashes"] == [
        statement_hash("DROP TABLE public.customers")
    ]


def test_transient_resimulation_failure_during_approval_keeps_transaction_open(
    settings, tmp_path: Path, monkeypatch
) -> None:
    """Only a failure at proposal time rejects; approval-time failures do not."""

    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        propose = client.post(
            "/transactions",
            json=_postgres_payload(structure=structure),
        )
        assert propose.status_code == 200, propose.text
        transaction_id = propose.json()["transaction_id"]
        adapter = app.state.transaction_service.simulation_service.adapters[
            "postgres"
        ]
        original_simulate = adapter.simulate_transaction

        def failing_simulate(_transaction):
            raise SimulationError("catalog temporarily unavailable")

        monkeypatch.setattr(adapter, "simulate_transaction", failing_simulate)
        failed = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert failed.status_code == 400, failed.text
        current = client.get(f"/transactions/{transaction_id}").json()
        assert current["status"] == "awaiting_approval"

        monkeypatch.setattr(adapter, "simulate_transaction", original_simulate)
        for approver in ("alice", "bob"):
            response = client.post(
                f"/transactions/{transaction_id}/approve",
                json={"approved_by": approver},
            )
            assert response.status_code == 200, response.text
        assert response.json()["status"] == "executed"


def _single_approval_app(settings, tmp_path: Path):
    catalog_path, structure = _catalog_path(tmp_path, environment="staging")
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )
    return app, catalog_path, structure


def _propose_single_approval(client, structure: dict) -> str:
    propose = client.post(
        "/transactions",
        json=_postgres_payload(
            structure=structure,
            environment="staging",
            include_backup_evidence=False,
        ),
    )
    assert propose.status_code == 200, propose.text
    body = propose.json()
    assert body["status"] == "awaiting_approval"
    metrics = body["simulation_report"]["impact_metrics"]
    assert metrics["requires_two_person_approval"] is False
    assert metrics["blocking_evidence_gaps"] == []
    return body["transaction_id"]


def test_single_approval_postgres_executes_when_safety_case_is_unchanged(
    settings, tmp_path: Path
) -> None:
    app, _catalog, structure = _single_approval_app(settings, tmp_path)

    with TestClient(app) as client:
        transaction_id = _propose_single_approval(client, structure)
        approved = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert approved.status_code == 200, approved.text
        assert approved.json()["status"] == "executed"
        events = app.state.transaction_service.ledger.list_entries(
            transaction_id=transaction_id
        )
        assert "safety_case_changed" not in {event.event_type for event in events}


def test_single_approval_postgres_requires_re_review_when_table_changes(
    settings, tmp_path: Path
) -> None:
    app, catalog_path, structure = _single_approval_app(settings, tmp_path)

    with TestClient(app) as client:
        transaction_id = _propose_single_approval(client, structure)
        reviewed = client.get(f"/transactions/{transaction_id}").json()
        reviewed_fingerprint = reviewed["simulation_report"]["impact_metrics"][
            "safety_cases"
        ][0]["structural_fingerprint"]

        altered = dict(structure)
        altered["columns"] = structure["columns"] + [
            {"name": "deleted_at", "type": "timestamptz", "nullable": True}
        ]
        _write_catalog(catalog_path, altered, environment="staging")

        refused = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert refused.status_code == 403, refused.text
        assert refused.json()["detail"]["code"] == "authorization_error"

        current = client.get(f"/transactions/{transaction_id}").json()
        assert current["status"] == "awaiting_approval"
        current_fingerprint = current["simulation_report"]["impact_metrics"][
            "safety_cases"
        ][0]["structural_fingerprint"]
        assert current_fingerprint == structural_fingerprint(altered)
        assert current_fingerprint != reviewed_fingerprint
        events = app.state.transaction_service.ledger.list_entries(
            transaction_id=transaction_id
        )
        assert "safety_case_changed" in {event.event_type for event in events}

        approved = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert approved.status_code == 200, approved.text
        assert approved.json()["status"] == "executed"


def test_single_approval_postgres_is_rejected_when_evidence_now_blocks(
    settings, tmp_path: Path
) -> None:
    app, catalog_path, structure = _single_approval_app(settings, tmp_path)

    with TestClient(app) as client:
        transaction_id = _propose_single_approval(client, structure)
        _write_catalog(
            catalog_path, structure, catalog_status="drifted", environment="staging"
        )

        refused = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert refused.status_code == 403, refused.text
        assert refused.json()["detail"]["code"] == "policy_rejected"

        current = client.get(f"/transactions/{transaction_id}").json()
        assert current["status"] == "rejected"
        assert current["transaction"]["rejected_by"] == "policy_engine"
        assert "catalog_drifted" in (
            current["simulation_report"]["impact_metrics"]["blocking_evidence_gaps"]
        )


def test_single_approval_postgres_transient_failure_keeps_transaction_open(
    settings, tmp_path: Path, monkeypatch
) -> None:
    app, _catalog, structure = _single_approval_app(settings, tmp_path)

    with TestClient(app) as client:
        transaction_id = _propose_single_approval(client, structure)
        adapter = app.state.transaction_service.simulation_service.adapters[
            "postgres"
        ]
        original_simulate = adapter.simulate_transaction

        def failing_simulate(_transaction):
            raise SimulationError("catalog temporarily unavailable")

        monkeypatch.setattr(adapter, "simulate_transaction", failing_simulate)
        failed = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert failed.status_code == 400, failed.text
        current = client.get(f"/transactions/{transaction_id}").json()
        assert current["status"] == "awaiting_approval"

        monkeypatch.setattr(adapter, "simulate_transaction", original_simulate)
        approved = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert approved.status_code == 200, approved.text
        assert approved.json()["status"] == "executed"


def test_postgres_production_approval_can_require_step_up_identity(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            auth_enabled=True,
            api_tokens=(
                TokenPrincipal("proposer-token", "agent-bot", ("proposer",)),
                TokenPrincipal("weak-token", "alice", ("reviewer",), "api_token"),
                TokenPrincipal("strong-token", "bob", ("reviewer",), "webauthn"),
                TokenPrincipal("strong-token-2", "carol", ("reviewer",), "webauthn"),
            ),
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
            production_approval_auth_strength="webauthn",
        )
    )

    with TestClient(app) as client:
        propose = client.post(
            "/transactions",
            json=_postgres_payload(structure=structure),
            headers={"Authorization": "Bearer proposer-token"},
        )
        assert propose.status_code == 200, propose.text
        transaction_id = propose.json()["transaction_id"]

        weak = client.post(
            f"/transactions/{transaction_id}/approve",
            json={},
            headers={"Authorization": "Bearer weak-token"},
        )
        assert weak.status_code == 403, weak.text
        assert weak.json()["detail"]["details"]["required_auth_strength"] == "webauthn"

        first = client.post(
            f"/transactions/{transaction_id}/approve",
            json={},
            headers={"Authorization": "Bearer strong-token"},
        )
        assert first.status_code == 200, first.text
        assert first.json()["status"] == "awaiting_approval"

        second = client.post(
            f"/transactions/{transaction_id}/approve",
            json={},
            headers={"Authorization": "Bearer strong-token-2"},
        )
        assert second.status_code == 200, second.text
        assert second.json()["status"] == "executed"

        with app.state.transaction_service.database.connect() as connection:
            rows = connection.execute(
                "SELECT record_json FROM approval_records WHERE transaction_id = ?",
                (transaction_id,),
            ).fetchall()
        records = [json.loads(row["record_json"]) for row in rows]
        assert {record["auth_strength"] for record in records} == {"webauthn"}


def test_postgres_approval_is_invalidated_when_catalog_drifts(
    settings, tmp_path: Path
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        propose = client.post(
            "/transactions",
            json=_postgres_payload(include_structure=False),
        )
        assert propose.status_code == 200, propose.text
        transaction_id = propose.json()["transaction_id"]

        first_approval = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert first_approval.status_code == 200, first_approval.text

        _write_catalog(catalog_path, structure, catalog_status="drifted")

        second_approval = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "bob"},
        )
        assert second_approval.status_code == 403, second_approval.text
        assert second_approval.json()["detail"]["code"] == "policy_rejected"
        current = client.get(f"/transactions/{transaction_id}").json()
        assert current["status"] == "rejected"
        assert current["transaction"]["rejected_by"] == "policy_engine"


def test_two_person_approval_requires_re_review_when_table_changes(
    settings, tmp_path: Path
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        propose = client.post(
            "/transactions",
            json=_postgres_payload(structure=structure),
        )
        assert propose.status_code == 200, propose.text
        transaction_id = propose.json()["transaction_id"]
        reviewed_fingerprint = propose.json()["simulation_report"]["impact_metrics"][
            "safety_cases"
        ][0]["structural_fingerprint"]

        first = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert first.status_code == 200, first.text
        assert first.json()["status"] == "awaiting_approval"

        altered = dict(structure)
        altered["columns"] = structure["columns"] + [
            {"name": "deleted_at", "type": "timestamptz", "nullable": True}
        ]
        _write_catalog(catalog_path, altered)

        refused = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "bob"},
        )
        assert refused.status_code == 403, refused.text
        assert refused.json()["detail"]["code"] == "authorization_error"
        current = client.get(f"/transactions/{transaction_id}").json()
        assert current["status"] == "awaiting_approval"
        current_fingerprint = current["simulation_report"]["impact_metrics"][
            "safety_cases"
        ][0]["structural_fingerprint"]
        assert current_fingerprint == structural_fingerprint(altered)
        assert current_fingerprint != reviewed_fingerprint
        events = app.state.transaction_service.ledger.list_entries(
            transaction_id=transaction_id
        )
        assert "safety_case_changed" in {event.event_type for event in events}

        # Alice approved the previous safety case, so her approval no longer
        # counts: Bob's approval alone does not reach quorum.
        bob = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "bob"},
        )
        assert bob.status_code == 200, bob.text
        assert bob.json()["status"] == "awaiting_approval"

        alice = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert alice.status_code == 200, alice.text
        assert alice.json()["status"] == "executed"


def test_expired_postgres_approval_does_not_count(settings, tmp_path: Path) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        propose = client.post(
            "/transactions",
            json=_postgres_payload(structure=structure),
        )
        assert propose.status_code == 200, propose.text
        transaction_id = propose.json()["transaction_id"]

        first_approval = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice"},
        )
        assert first_approval.status_code == 200, first_approval.text

        with app.state.transaction_service.database.connect() as connection:
            row = connection.execute(
                "SELECT approval_id, record_json FROM approval_records WHERE transaction_id = ?",
                (transaction_id,),
            ).fetchone()
            record = json.loads(row["record_json"])
            record["expires_at"] = "2000-01-01T00:00:00Z"
            connection.execute(
                "UPDATE approval_records SET record_json = ? WHERE approval_id = ?",
                (json.dumps(record), row["approval_id"]),
            )

        second_approval = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "bob"},
        )
        assert second_approval.status_code == 200, second_approval.text
        body = second_approval.json()
        assert body["status"] == "awaiting_approval"
        assert body["execution_record"] is None


def test_postgres_break_glass_requires_stronger_quorum_and_executes_via_proxy(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
            break_glass_enabled=True,
            break_glass_required_approvals=3,
            break_glass_auth_strength="webauthn",
        )
    )

    with TestClient(app) as client:
        propose = client.post(
            "/transactions",
            json=_postgres_payload(
                include_backup_evidence=False,
                structure=structure,
            ),
        )
        assert propose.status_code == 403, propose.text
        rejected = propose.json()["detail"]["current_state"]
        assert rejected["status"] == "rejected"
        transaction_id = rejected["transaction_id"]

        proposer_approval = client.post(
            f"/transactions/{transaction_id}/break-glass/approve",
            json={
                "approved_by": "agent-bot",
                "incident_reference": "INC-123",
                "reason": "restore production service",
            },
        )
        assert proposer_approval.status_code == 403, proposer_approval.text

        for approver in ("alice", "bob"):
            approval = client.post(
                f"/transactions/{transaction_id}/break-glass/approve",
                json={
                "approved_by": approver,
                "auth_strength": "webauthn",
                "incident_reference": "INC-123",
                "reason": "restore production service",
                },
            )
            assert approval.status_code == 200, approval.text
            assert approval.json()["status"] == "rejected"

        executed = client.post(
            f"/transactions/{transaction_id}/break-glass/approve",
            json={
                "approved_by": "carol",
                "auth_strength": "webauthn",
                "incident_reference": "INC-123",
                "reason": "restore production service",
            },
        )

        assert executed.status_code == 200, executed.text
        body = executed.json()
        assert body["status"] == "executed"
        assert body["transaction"]["approved_by"] == "break-glass:alice,bob,carol"
        result = body["execution_record"]["adapter_results"][0]
        assert result["proxy_status"] == "accepted"

        events = client.get(
            "/audit/ledger/events",
            params={"transaction_id": transaction_id, "limit": 20},
        )
        assert events.status_code == 200, events.text
        event_types = [event["event_type"] for event in events.json()]
        assert "break_glass_approval_recorded" in event_types
        assert "break_glass_quorum_satisfied" in event_types


def test_postgres_sql_classifier_flags_nested_cte_delete_and_update() -> None:
    classifier = PostgresStatementClassifier()

    cte_delete = classifier.classify_script(
        "WITH wiped AS (DELETE FROM public.customers RETURNING *) SELECT count(*) FROM wiped;"
    )[0]
    cte_update = classifier.classify_script(
        "WITH u AS (UPDATE public.customers SET email = 'x' RETURNING *) SELECT count(*) FROM u;"
    )[0]

    for result in (cte_delete, cte_update):
        assert result.verb == "SELECT"
        assert result.destructive is True
        assert result.data_loss_risk is True
        assert result.object_refs == [
            {"schema_name": "public", "table_name": "customers"}
        ]
        assert "destructive:nested_data_modifying_statement" in result.reasons


def test_postgres_sql_classifier_flags_nested_insert_and_merge() -> None:
    classifier = PostgresStatementClassifier()

    cte_insert = classifier.classify_script(
        "WITH ins AS (INSERT INTO public.customers (email) VALUES ('a') RETURNING *) SELECT count(*) FROM ins;"
    )[0]
    cte_merge = classifier.classify_script(
        "WITH m AS (MERGE INTO public.customers c USING public.src s ON c.id = s.id WHEN MATCHED THEN DELETE RETURNING *) SELECT * FROM m;"
    )[0]

    assert cte_insert.verb == "SELECT"
    assert cte_insert.destructive is True
    assert cte_insert.data_loss_risk is False
    assert cte_insert.object_refs == [
        {"schema_name": "public", "table_name": "customers"}
    ]
    assert "destructive:nested_data_modifying_statement" in cte_insert.reasons

    assert cte_merge.verb == "SELECT"
    assert cte_merge.destructive is True
    assert cte_merge.data_loss_risk is True
    assert cte_merge.object_refs == [
        {"schema_name": "public", "table_name": "customers"}
    ]


def test_postgres_sql_classifier_flags_nested_delete_in_insert_with() -> None:
    classifier = PostgresStatementClassifier()

    result = classifier.classify_script(
        "WITH d AS (DELETE FROM public.customers RETURNING *) INSERT INTO public.archive SELECT * FROM d;"
    )[0]

    assert result.verb == "INSERT"
    assert result.destructive is True
    assert result.data_loss_risk is True
    assert {"schema_name": "public", "table_name": "customers"} in result.object_refs
    assert {"schema_name": "public", "table_name": "archive"} in result.object_refs
    assert "destructive:nested_data_modifying_statement" in result.reasons


def test_postgres_sql_classifier_flags_data_modifying_cte_in_subquery() -> None:
    classifier = PostgresStatementClassifier()

    result = classifier.classify_script(
        "SELECT * FROM (WITH d AS (DELETE FROM public.customers RETURNING *) SELECT * FROM d) sub;"
    )[0]

    assert result.verb == "SELECT"
    assert result.destructive is True
    assert result.data_loss_risk is True
    assert result.object_refs == [
        {"schema_name": "public", "table_name": "customers"}
    ]
    assert "destructive:nested_data_modifying_statement" in result.reasons


def test_postgres_sql_classifier_select_into_matches_create_table_as() -> None:
    classifier = PostgresStatementClassifier()

    select_into = classifier.classify_script(
        "SELECT * INTO public.backup_customers FROM public.customers;"
    )[0]
    ctas = classifier.classify_script(
        "CREATE TABLE public.backup_customers AS SELECT * FROM public.customers;"
    )[0]

    assert select_into.verb == ctas.verb == "CREATE"
    assert select_into.destructive == ctas.destructive is False
    assert select_into.availability_risk == ctas.availability_risk is True
    assert select_into.data_loss_risk == ctas.data_loss_risk is False
    assert select_into.object_refs == ctas.object_refs == [
        {"schema_name": "public", "table_name": "backup_customers"}
    ]
    assert select_into.reasons == ctas.reasons


def test_postgres_sql_classifier_flags_locking_select_availability_risk() -> None:
    classifier = PostgresStatementClassifier()

    for_update = classifier.classify_script(
        "SELECT * FROM public.customers FOR UPDATE;"
    )[0]
    for_share = classifier.classify_script(
        "SELECT * FROM public.customers FOR SHARE;"
    )[0]

    for result in (for_update, for_share):
        assert result.verb == "SELECT"
        assert result.destructive is False
        assert result.data_loss_risk is False
        assert result.availability_risk is True
        assert any(reason.startswith("availability:") for reason in result.reasons)
        assert result.object_refs == [
            {"schema_name": "public", "table_name": "customers"}
        ]


def test_postgres_sql_classifier_still_rejects_unsupported_statements() -> None:
    classifier = PostgresStatementClassifier()

    for sql in (
        "CREATE FUNCTION public.f() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;",
        "DO $$ BEGIN NULL; END $$;",
        "CALL public.do_work();",
    ):
        with pytest.raises(ValidationError):
            classifier.classify_script(sql)


def test_postgres_cte_delete_requires_approval_and_backup_evidence(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )
    cte_delete_sql = (
        "WITH wiped AS (DELETE FROM public.customers RETURNING *) "
        "SELECT count(*) FROM wiped;"
    )

    with TestClient(app) as client:
        missing_backup = client.post(
            "/transactions",
            json=_postgres_payload(
                sql=cte_delete_sql,
                include_backup_evidence=False,
                structure=structure,
                idempotency_key="cte-delete-missing-backup",
            ),
        )
        assert missing_backup.status_code == 403, missing_backup.text
        rejected = missing_backup.json()["detail"]["current_state"]
        assert "backup_evidence_missing" in (
            rejected["simulation_report"]["impact_metrics"]["blocking_evidence_gaps"]
        )

        with_backup = client.post(
            "/transactions",
            json=_postgres_payload(
                sql=cte_delete_sql,
                include_backup_evidence=True,
                structure=structure,
                idempotency_key="cte-delete-with-backup",
            ),
        )
        assert with_backup.status_code == 200, with_backup.text
        proposed = with_backup.json()
        assert proposed["status"] == "awaiting_approval"
        metrics = proposed["simulation_report"]["impact_metrics"]
        assert metrics["destructive_actions"] == 1
        assert metrics["requires_two_person_approval"] is True
        assert metrics["safety_cases"][0]["blast_radius"]["object_refs"] == [
            {"schema_name": "public", "table_name": "customers"}
        ]


def test_postgres_rejects_target_environment_mismatch(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                structure=structure,
                environment="staging",
            ),
        )

    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail["code"] == "validation_error"
    assert "environment" in detail["message"]


def test_postgres_accepts_matching_target_environment_case_insensitive(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                structure=structure,
                environment="PRODUCTION",
            ),
        )

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "awaiting_approval"


def test_postgres_rejects_destructive_sql_on_different_table(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                sql="DROP TABLE public.orders;",
                structure=structure,
            ),
        )

    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail["code"] == "validation_error"
    assert "outside the cataloged resource" in detail["message"]


def test_postgres_rejects_unqualified_destructive_sql(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                sql="DROP TABLE customers;",
                structure=structure,
            ),
        )

    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail["code"] == "validation_error"
    assert "schema-qualified" in detail["message"]


def test_postgres_accepts_destructive_sql_on_cataloged_table(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                sql="DELETE FROM public.customers WHERE id = '1';",
                structure=structure,
            ),
        )

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "awaiting_approval"


def test_postgres_accepts_non_destructive_select_joining_other_tables(
    settings,
    tmp_path: Path,
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                sql="SELECT c.id FROM public.customers c JOIN public.orders o ON c.id = o.customer_id;",
                include_backup_evidence=False,
                structure=structure,
            ),
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "executed"
    assert body["execution_record"]["adapter_results"][0]["execution_lease"][
        "final_result"
    ]["transaction_mode"] == "read_only"


def test_postgres_sql_classifier_rejects_cascade_statements() -> None:
    classifier = PostgresStatementClassifier()

    for sql in (
        "DROP TABLE public.customers CASCADE;",
        "TRUNCATE public.customers CASCADE;",
        "ALTER TABLE public.customers DROP COLUMN email CASCADE;",
        "ALTER TABLE public.customers DROP CONSTRAINT customers_pkey CASCADE;",
        "REVOKE SELECT ON public.customers FROM app_actor CASCADE;",
    ):
        with pytest.raises(ValidationError) as exc_info:
            classifier.classify_script(sql)
        message = exc_info.value.message
        assert "CASCADE" in message
        assert "reviewer does not see" in message
        assert "explicitly" in message


def test_postgres_sql_classifier_accepts_non_cascade_variants() -> None:
    classifier = PostgresStatementClassifier()

    expected = [
        ("DROP TABLE public.customers;", "DROP"),
        ("TRUNCATE public.customers;", "TRUNCATE"),
        ("ALTER TABLE public.customers DROP COLUMN email;", "ALTER"),
        ("ALTER TABLE public.customers DROP CONSTRAINT customers_pkey;", "ALTER"),
        ("REVOKE SELECT ON public.customers FROM app_actor;", "REVOKE"),
    ]
    for sql, expected_verb in expected:
        result = classifier.classify_script(sql)[0]
        assert result.verb == expected_verb
        assert result.destructive is True

    literal_cascade = classifier.classify_script(
        "DELETE FROM public.customers WHERE email = 'CASCADE';"
    )[0]
    assert literal_cascade.verb == "DELETE"
    assert literal_cascade.destructive is True


def test_postgres_sql_classifier_flags_upsert_that_updates_rows() -> None:
    classifier = PostgresStatementClassifier()
    upsert = classifier.classify_statement(
        "INSERT INTO public.customers (id, email) VALUES (1, 'x') "
        "ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email"
    )
    assert upsert.destructive is True
    assert upsert.data_loss_risk is True
    assert "destructive:insert_on_conflict_update" in upsert.reasons
    assert upsert.object_refs == [{"schema_name": "public", "table_name": "customers"}]

    nested = classifier.classify_statement(
        "WITH u AS (INSERT INTO public.customers (id) VALUES (1) "
        "ON CONFLICT (id) DO UPDATE SET id = EXCLUDED.id RETURNING *) "
        "SELECT count(*) FROM u"
    )
    assert nested.destructive is True
    assert nested.data_loss_risk is True

    do_nothing = classifier.classify_statement(
        "INSERT INTO public.customers (id) VALUES (1) ON CONFLICT DO NOTHING"
    )
    assert do_nothing.destructive is False


def test_postgres_upsert_requires_approval(settings, tmp_path: Path) -> None:
    app, _catalog, structure = _single_approval_app(settings, tmp_path)

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                sql=(
                    "INSERT INTO public.customers (id, email) VALUES (1, 'x') "
                    "ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email;"
                ),
                structure=structure,
                environment="staging",
                include_backup_evidence=False,
                idempotency_key="postgres-upsert",
            ),
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "awaiting_approval"
    assert body["simulation_report"]["impact_metrics"]["destructive_actions"] == 1


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO public.orders (id) VALUES (1);",
        "INSERT INTO customers (id) VALUES (1);",
    ],
)
def test_postgres_insert_must_target_the_cataloged_table(
    settings, tmp_path: Path, sql: str
) -> None:
    app, _catalog, structure = _single_approval_app(settings, tmp_path)

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                sql=sql,
                structure=structure,
                environment="staging",
                include_backup_evidence=False,
                idempotency_key="postgres-insert-other-table",
            ),
        )

    assert response.status_code == 400, response.text
    assert response.json()["detail"]["code"] == "validation_error"


@pytest.mark.parametrize(
    ("sql", "status_code"),
    [
        (
            "ALTER TABLE public.customers ATTACH PARTITION public.orders "
            "FOR VALUES FROM (1) TO (9);",
            400,
        ),
        ("ALTER TABLE public.customers INHERIT public.orders;", 400),
        ("ALTER TABLE public.customers ADD COLUMN o int REFERENCES public.orders;", 400),
        ("ALTER TABLE public.customers ADD COLUMN o int REFERENCES public.customers;", 200),
    ],
)
def test_postgres_alter_must_not_reach_a_second_table(
    settings, tmp_path: Path, sql: str, status_code: int
) -> None:
    app, _catalog, structure = _single_approval_app(settings, tmp_path)

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                sql=sql,
                structure=structure,
                environment="staging",
                include_backup_evidence=False,
                idempotency_key="postgres-alter-second-table",
            ),
        )

    assert response.status_code == status_code, response.text
    if status_code == 400:
        message = response.json()["detail"]["message"]
        assert "outside the cataloged resource" in message
    else:
        assert response.json()["status"] == "awaiting_approval"


def test_postgres_insert_into_the_cataloged_table_still_executes(
    settings, tmp_path: Path
) -> None:
    app, _catalog, structure = _single_approval_app(settings, tmp_path)

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                sql="INSERT INTO public.customers (id) VALUES (1);",
                structure=structure,
                environment="staging",
                include_backup_evidence=False,
                idempotency_key="postgres-insert-same-table",
            ),
        )

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "executed"


def test_postgres_plain_select_lease_carries_catalog_table_identity(
    settings, tmp_path: Path
) -> None:
    app, _catalog, structure = _single_approval_app(settings, tmp_path)

    with TestClient(app) as client:
        response = client.post(
            "/transactions",
            json=_postgres_payload(
                sql="SELECT count(*) FROM public.customers;",
                structure=structure,
                environment="staging",
                include_backup_evidence=False,
                idempotency_key="postgres-plain-select",
            ),
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "executed"
    lease = body["execution_record"]["adapter_results"][0]["execution_lease"]
    assert lease["preflight_result"]["schema_name"] == "public"
    assert lease["preflight_result"]["table_name"] == "customers"


def test_postgres_backup_of_another_resource_does_not_count(
    settings, tmp_path: Path
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    backup_catalog_path = tmp_path / "backup-catalog.json"
    now = datetime.now(timezone.utc).isoformat()
    backup_catalog_path.write_text(
        json.dumps(
            {
                "backups": [
                    {
                        "backup_resource_id": "backup-orders-only",
                        "maps_to_resource_id": "prod-postgres-public-orders",
                        "latest_restorable_at": now,
                        "last_restore_tested_at": now,
                        "independently_retained": True,
                        "retention_days": 30,
                        "rpo_minutes": 60,
                        "evidence_fresh": True,
                        "provenance": "pytest-backup-catalog",
                        "freshness_timestamp": now,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            backup_evidence_catalog_path=backup_catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )
    payload = _postgres_payload(include_backup_evidence=False, structure=structure)
    payload["actions"][0]["payload"]["backup_evidence"] = {
        "backup_resource_id": "backup-orders-only"
    }

    with TestClient(app) as client:
        response = client.post("/transactions", json=payload)

    assert response.status_code == 403, response.text
    gaps = response.json()["detail"]["current_state"]["simulation_report"][
        "impact_metrics"
    ]["blocking_evidence_gaps"]
    assert "backup_evidence_source_unknown" in gaps


@pytest.mark.parametrize(
    ("override", "expected_gap"),
    [
        ({"maps_to_resource_id": "prod-postgres-public-orders"}, "backup_mapping_mismatch"),
        ({"backup_resource_id": "some-other-backup"}, "backup_resource_mismatch"),
    ],
)
def test_postgres_submitted_backup_must_belong_to_the_resource(
    settings, tmp_path: Path, override: dict, expected_gap: str
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )
    payload = _postgres_payload(structure=structure)
    payload["actions"][0]["payload"]["backup_evidence"].update(override)

    with TestClient(app) as client:
        response = client.post("/transactions", json=payload)

    assert response.status_code == 403, response.text
    gaps = response.json()["detail"]["current_state"]["simulation_report"][
        "impact_metrics"
    ]["blocking_evidence_gaps"]
    assert expected_gap in gaps


def test_break_glass_requires_re_review_when_table_changes(
    settings, tmp_path: Path
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
            break_glass_enabled=True,
            break_glass_required_approvals=2,
        )
    )
    request = {
        "incident_reference": "INC-7",
        "reason": "restore production service",
    }

    with TestClient(app) as client:
        propose = client.post(
            "/transactions",
            json=_postgres_payload(include_backup_evidence=False, structure=structure),
        )
        assert propose.status_code == 403, propose.text
        transaction_id = propose.json()["detail"]["current_state"]["transaction_id"]

        first = client.post(
            f"/transactions/{transaction_id}/break-glass/approve",
            json={**request, "approved_by": "alice"},
        )
        assert first.status_code == 200, first.text

        altered = dict(structure)
        altered["columns"] = structure["columns"] + [
            {"name": "deleted_at", "type": "timestamptz", "nullable": True}
        ]
        _write_catalog(catalog_path, altered)

        refused = client.post(
            f"/transactions/{transaction_id}/break-glass/approve",
            json={**request, "approved_by": "bob"},
        )
        assert refused.status_code == 403, refused.text
        assert refused.json()["detail"]["code"] == "authorization_error"
        current = client.get(f"/transactions/{transaction_id}").json()
        assert current["status"] == "rejected"
        assert current["simulation_report"]["impact_metrics"]["safety_cases"][0][
            "structural_fingerprint"
        ] == structural_fingerprint(altered)

        # Alice's approval was for the previous safety case and no longer counts.
        bob = client.post(
            f"/transactions/{transaction_id}/break-glass/approve",
            json={**request, "approved_by": "bob"},
        )
        assert bob.status_code == 200, bob.text
        assert bob.json()["status"] == "rejected"
        alice = client.post(
            f"/transactions/{transaction_id}/break-glass/approve",
            json={**request, "approved_by": "alice"},
        )
        assert alice.status_code == 200, alice.text
        assert alice.json()["status"] == "executed"


def _production_quorum_app(settings, tmp_path: Path):
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
        )
    )
    return app, structure


def test_quorum_approval_can_retry_after_a_transient_execution_block(
    settings, tmp_path: Path
) -> None:
    app, structure = _production_quorum_app(settings, tmp_path)

    with TestClient(app) as client:
        service = app.state.transaction_service
        propose = client.post("/transactions", json=_postgres_payload(structure=structure))
        assert propose.status_code == 200, propose.text
        transaction_id = propose.json()["transaction_id"]
        first = client.post(
            f"/transactions/{transaction_id}/approve", json={"approved_by": "alice"}
        )
        assert first.status_code == 200, first.text

        service.settings = replace(service.settings, global_kill_switch_enabled=True)
        blocked = client.post(
            f"/transactions/{transaction_id}/approve", json={"approved_by": "bob"}
        )
        assert blocked.status_code == 403, blocked.text
        assert "kill switch" in blocked.json()["detail"]["message"]
        assert client.get(f"/transactions/{transaction_id}").json()["status"] == (
            "awaiting_approval"
        )

        service.settings = replace(service.settings, global_kill_switch_enabled=False)
        retried = client.post(
            f"/transactions/{transaction_id}/approve", json={"approved_by": "bob"}
        )
        assert retried.status_code == 200, retried.text
        assert retried.json()["status"] == "executed"


def test_duplicate_quorum_approval_without_quorum_is_still_refused(
    settings, tmp_path: Path
) -> None:
    app, structure = _production_quorum_app(settings, tmp_path)

    with TestClient(app) as client:
        propose = client.post("/transactions", json=_postgres_payload(structure=structure))
        transaction_id = propose.json()["transaction_id"]
        first = client.post(
            f"/transactions/{transaction_id}/approve", json={"approved_by": "alice"}
        )
        assert first.status_code == 200, first.text
        again = client.post(
            f"/transactions/{transaction_id}/approve", json={"approved_by": "alice"}
        )
        assert again.status_code == 403, again.text
        assert "distinct reviewers" in again.json()["detail"]["message"]


def test_concurrent_quorum_approvals_reach_quorum_and_execute_once(
    settings, tmp_path: Path, monkeypatch
) -> None:
    import threading

    from gaep.app.services.transaction_service import TransactionService

    app, structure = _production_quorum_app(settings, tmp_path)

    with TestClient(app) as client:
        service = app.state.transaction_service
        propose = client.post("/transactions", json=_postgres_payload(structure=structure))
        assert propose.status_code == 200, propose.text
        transaction_id = propose.json()["transaction_id"]

        barrier = threading.Barrier(2, timeout=10)
        original_store = TransactionService._store_approval_record

        def synchronized_store(self, record):
            # Both reviewers have checked for existing approvals before either
            # stores one: the interleaving that used to strand the quorum.
            barrier.wait()
            return original_store(self, record)

        monkeypatch.setattr(
            TransactionService, "_store_approval_record", synchronized_store
        )
        outcomes: dict[str, object] = {}

        def approve(reviewer: str) -> None:
            try:
                outcomes[reviewer] = service.approve(transaction_id, reviewer).status
            except Exception as error:  # noqa: BLE001 (recorded for assertions)
                outcomes[reviewer] = error

        threads = [
            threading.Thread(target=approve, args=(reviewer,))
            for reviewer in ("alice", "bob")
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        final = client.get(f"/transactions/{transaction_id}").json()
        assert final["status"] == "executed", outcomes
        events = service.ledger.list_entries(transaction_id=transaction_id, limit=200)
        assert [event.event_type for event in events].count("execution_started") == 1
        # Whichever approval is stored second sees both and executes. The
        # other reviewer either lost the compare-and-swap to the executing
        # request, or saw only its own approval. In that case it is told the
        # status at that moment, which can be any step of the execution.
        assert "executed" in outcomes.values(), outcomes
        for outcome in outcomes.values():
            assert outcome in (
                "awaiting_approval",
                "approved",
                "executing",
                "executed",
            ) or isinstance(outcome, InvalidStateTransitionError), outcome


def test_raising_quorum_auth_strength_discounts_weaker_approvals(
    settings, tmp_path: Path
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
            production_approval_auth_strength="sso",
        )
    )

    with TestClient(app) as client:
        service = app.state.transaction_service
        propose = client.post("/transactions", json=_postgres_payload(structure=structure))
        assert propose.status_code == 200, propose.text
        transaction_id = propose.json()["transaction_id"]
        alice = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice", "auth_strength": "sso"},
        )
        assert alice.status_code == 200, alice.text

        # The operator raises the requirement while the quorum is in flight.
        service.settings = replace(
            service.settings, production_approval_auth_strength="webauthn"
        )
        bob = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "bob", "auth_strength": "webauthn"},
        )
        assert bob.status_code == 200, bob.text
        assert bob.json()["status"] == "awaiting_approval"

        alice_again = client.post(
            f"/transactions/{transaction_id}/approve",
            json={"approved_by": "alice", "auth_strength": "webauthn"},
        )
        assert alice_again.status_code == 200, alice_again.text
        assert alice_again.json()["status"] == "executed"


def test_raising_break_glass_auth_strength_discounts_weaker_approvals(
    settings, tmp_path: Path
) -> None:
    catalog_path, structure = _catalog_path(tmp_path)
    app = create_app(
        replace(
            settings,
            postgres_catalog_path=catalog_path,
            postgres_catalog_max_age_minutes=1440,
            break_glass_enabled=True,
            break_glass_required_approvals=2,
            break_glass_auth_strength="sso",
        )
    )
    request = {"incident_reference": "INC-9", "reason": "restore production service"}

    with TestClient(app) as client:
        service = app.state.transaction_service
        propose = client.post(
            "/transactions",
            json=_postgres_payload(include_backup_evidence=False, structure=structure),
        )
        assert propose.status_code == 403, propose.text
        transaction_id = propose.json()["detail"]["current_state"]["transaction_id"]
        alice = client.post(
            f"/transactions/{transaction_id}/break-glass/approve",
            json={**request, "approved_by": "alice", "auth_strength": "sso"},
        )
        assert alice.status_code == 200, alice.text

        service.settings = replace(service.settings, break_glass_auth_strength="webauthn")
        bob = client.post(
            f"/transactions/{transaction_id}/break-glass/approve",
            json={**request, "approved_by": "bob", "auth_strength": "webauthn"},
        )
        assert bob.status_code == 200, bob.text
        assert bob.json()["status"] == "rejected"

        alice_again = client.post(
            f"/transactions/{transaction_id}/break-glass/approve",
            json={**request, "approved_by": "alice", "auth_strength": "webauthn"},
        )
        assert alice_again.status_code == 200, alice_again.text
        assert alice_again.json()["status"] == "executed"


def test_execution_record_says_whether_sql_was_run(settings, tmp_path) -> None:
    catalog_path, structure = _catalog_path(tmp_path, environment="staging")
    postgres = replace(settings, postgres_catalog_path=catalog_path)
    modes = ("reference", "psycopg")
    with TestClient(create_app(postgres)) as client:
        adapter = client.app.state.transaction_service.execution_service.adapters[
            "postgres"
        ]
        run = adapter.proxy.execute
        for environment in ("development", "production"):
            adapter.settings = replace(postgres, environment=environment)
            for mode in modes:

                def execute(**kwargs):
                    result = run(**kwargs)
                    result.details["execution_mode"] = mode
                    return result

                adapter.proxy.execute = execute
                response = client.post(
                    "/transactions",
                    json=_postgres_payload(
                        sql="INSERT INTO public.customers (id) VALUES ('1');",
                        environment="staging",
                        structure=structure,
                        idempotency_key=f"{environment}-{mode}",
                    ),
                )
                if (environment, mode) == ("production", "reference"):
                    assert "ran no SQL" in response.text
                    assert client.get("/transactions").json()[0]["status"] == (
                        "execution_failed"
                    )
                    continue
                body = response.json()
                assert body["status"] == "executed", response.text
                note = body["execution_record"]["adapter_results"][0]["note"]
                assert ("no SQL was run" in note) is (mode == "reference")
