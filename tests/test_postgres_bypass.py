"""PostgreSQL bypass detection tests."""

from __future__ import annotations

import json
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from gaep.app.main import create_app
from gaep.app.models.safety import BypassAlert
from gaep.app.services.postgres_bypass import (
    PostgresActivity,
    PostgresBypassDetector,
)


def _write_catalog(path: Path) -> None:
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
                        "allowed_operations": ["SELECT", "DROP"],
                        "catalog_status": "known",
                        "provenance": "pytest",
                        "freshness_timestamp": datetime.now(timezone.utc).isoformat(),
                        "structural_fingerprint": "fingerprint",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )


def test_postgres_bypass_detector_alerts_on_non_gaep_role(
    settings,
    tmp_path: Path,
    monkeypatch,
) -> None:
    catalog_path = tmp_path / "postgres-catalog.json"
    _write_catalog(catalog_path)
    detector_settings = replace(
        settings,
        postgres_catalog_path=catalog_path,
        postgres_bypass_detection_dsn="postgresql://unused",
        postgres_allowed_execution_roles=("gaep_proxy",),
    )
    query_start = datetime.now(timezone.utc)

    monkeypatch.setattr(
        PostgresBypassDetector,
        "_load_activity",
        lambda self: [
            PostgresActivity(
                backend_pid=123,
                role="app_actor",
                database="app",
                source="127.0.0.1",
                application_name="pytest",
                activity_state="active",
                query="SELECT pg_sleep(5) FROM public.customers;",
                query_start=query_start,
            )
        ],
    )

    alerts = PostgresBypassDetector(detector_settings).scan()

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.resource_id == "prod-postgres-public-customers"
    assert alert.role == "app_actor"
    assert alert.query_class == "SELECT"
    assert alert.severity == "high"
    assert alert.backend_pid == 123


def test_postgres_bypass_detector_marks_destructive_access_critical(
    settings,
    tmp_path: Path,
    monkeypatch,
) -> None:
    catalog_path = tmp_path / "postgres-catalog.json"
    _write_catalog(catalog_path)
    detector_settings = replace(
        settings,
        postgres_catalog_path=catalog_path,
        postgres_bypass_detection_dsn="postgresql://unused",
        postgres_allowed_execution_roles=("gaep_proxy",),
    )

    monkeypatch.setattr(
        PostgresBypassDetector,
        "_load_activity",
        lambda self: [
            PostgresActivity(
                backend_pid=123,
                role="app_actor",
                database="app",
                source="127.0.0.1",
                application_name="pytest",
                activity_state="active",
                query="DELETE FROM public.customers WHERE id = '1';",
                query_start=None,
            )
        ],
    )

    alerts = PostgresBypassDetector(detector_settings).scan()

    assert alerts[0].query_class == "DELETE"
    assert alerts[0].severity == "critical"


def test_postgres_bypass_detector_ignores_allowed_roles_and_other_databases(
    settings,
    tmp_path: Path,
    monkeypatch,
) -> None:
    catalog_path = tmp_path / "postgres-catalog.json"
    _write_catalog(catalog_path)
    detector_settings = replace(
        settings,
        postgres_catalog_path=catalog_path,
        postgres_bypass_detection_dsn="postgresql://unused",
        postgres_allowed_execution_roles=("gaep_proxy",),
    )

    monkeypatch.setattr(
        PostgresBypassDetector,
        "_load_activity",
        lambda self: [
            PostgresActivity(
                backend_pid=1,
                role="gaep_proxy",
                database="app",
                source=None,
                application_name=None,
                activity_state="active",
                query="SELECT * FROM public.customers;",
                query_start=None,
            ),
            PostgresActivity(
                backend_pid=2,
                role="app_actor",
                database="analytics",
                source=None,
                application_name=None,
                activity_state="active",
                query="SELECT * FROM public.customers;",
                query_start=None,
            ),
            # The proxy's writer role runs auto-executed statements; it is a
            # governed path, not a bypass.
            PostgresActivity(
                backend_pid=3,
                role="gaep_writer",
                database="app",
                source=None,
                application_name=None,
                activity_state="active",
                query="INSERT INTO public.customers (id) VALUES (3);",
                query_start=None,
            ),
        ],
    )

    assert PostgresBypassDetector(detector_settings).scan() == []
    no_writer_roles = replace(detector_settings, postgres_writer_roles=())
    assert [alert.role for alert in PostgresBypassDetector(no_writer_roles).scan()] == [
        "gaep_writer"
    ]


def test_transaction_service_stores_new_bypass_alert_once(service) -> None:
    alert = BypassAlert(
        alert_fingerprint="bypass-fingerprint",
        resource_id="prod-postgres-public-customers",
        database="app",
        schema_name="public",
        table_name="customers",
        role="app_actor",
        query_class="SELECT",
        query="SELECT * FROM public.customers;",
    )

    assert service._store_bypass_alert(alert) is True
    assert service._store_bypass_alert(alert) is False

    alerts = service.list_bypass_alerts()
    assert len(alerts) == 1
    assert alerts[0].alert_fingerprint == "bypass-fingerprint"


def test_background_bypass_scanner_stores_alerts(
    settings,
    monkeypatch,
) -> None:
    alert = BypassAlert(
        alert_fingerprint="background-bypass-fingerprint",
        resource_id="prod-postgres-public-customers",
        database="app",
        schema_name="public",
        table_name="customers",
        role="app_actor",
        query_class="SELECT",
        query="SELECT * FROM public.customers;",
    )
    scanner_settings = replace(settings, postgres_bypass_scan_interval_seconds=0.05)
    monkeypatch.setattr(PostgresBypassDetector, "scan", lambda self: [alert])

    with TestClient(create_app(scanner_settings)) as client:
        deadline = time.monotonic() + 10.0
        alerts: list[dict] = []
        metrics: dict = {"operations": {}}
        while time.monotonic() < deadline:
            response = client.get("/audit/bypass-alerts")
            assert response.status_code == 200, response.text
            alerts = response.json()
            metrics = client.get("/metrics").json()
            # The scanner stores alerts inside the scan and records its success
            # counter only after the scan returns, so an alert can be readable a
            # moment before the counter exists. Wait for both.
            if alerts and metrics["operations"].get(
                "postgres_bypass.background_scan.success"
            ):
                break
            time.sleep(0.05)

    assert alerts
    assert alerts[0]["alert_fingerprint"] == "background-bypass-fingerprint"
    assert metrics["operations"]["postgres_bypass.background_scan.success"] >= 1


def _write_multi_schema_catalog(path: Path) -> None:
    now = datetime.now(timezone.utc).isoformat()
    path.write_text(
        json.dumps(
            {
                "resources": [
                    {
                        "resource_id": "prod-postgres-billing-customers",
                        "provider": "postgres",
                        "environment": "production",
                        "owner": "billing",
                        "criticality": "critical",
                        "database": "app",
                        "schema_name": "billing",
                        "table_name": "customers",
                        "credential_profile_id": "gaep-postgres-billing-customers",
                        "backup_resource_id": "prod-postgres-billing-customers-backups",
                        "rpo_minutes": 60,
                        "allowed_operations": ["SELECT", "DROP"],
                        "catalog_status": "known",
                        "provenance": "pytest",
                        "freshness_timestamp": now,
                        "structural_fingerprint": "fingerprint-billing",
                    },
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
                        "allowed_operations": ["SELECT", "DROP"],
                        "catalog_status": "known",
                        "provenance": "pytest",
                        "freshness_timestamp": now,
                        "structural_fingerprint": "fingerprint-public",
                    },
                    {
                        "resource_id": "analytics-postgres-billing-customers",
                        "provider": "postgres",
                        "environment": "production",
                        "owner": "analytics",
                        "criticality": "critical",
                        "database": "analytics",
                        "schema_name": "billing",
                        "table_name": "customers",
                        "credential_profile_id": "gaep-postgres-analytics-customers",
                        "backup_resource_id": "analytics-postgres-billing-customers-backups",
                        "rpo_minutes": 60,
                        "allowed_operations": ["SELECT", "DROP"],
                        "catalog_status": "known",
                        "provenance": "pytest",
                        "freshness_timestamp": now,
                        "structural_fingerprint": "fingerprint-analytics",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )


def test_postgres_bypass_detector_matches_unqualified_table_in_non_public_schema(
    settings,
    tmp_path: Path,
    monkeypatch,
) -> None:
    catalog_path = tmp_path / "postgres-catalog.json"
    _write_multi_schema_catalog(catalog_path)
    detector_settings = replace(
        settings,
        postgres_catalog_path=catalog_path,
        postgres_bypass_detection_dsn="postgresql://unused",
        postgres_allowed_execution_roles=("gaep_proxy",),
    )

    monkeypatch.setattr(
        PostgresBypassDetector,
        "_load_activity",
        lambda self: [
            PostgresActivity(
                backend_pid=201,
                role="app_actor",
                database="app",
                source="127.0.0.1",
                application_name="pytest",
                activity_state="active",
                query="SELECT * FROM customers;",
                query_start=None,
            )
        ],
    )

    alerts = PostgresBypassDetector(detector_settings).scan()

    assert {alert.resource_id for alert in alerts} == {
        "prod-postgres-billing-customers",
        "prod-postgres-public-customers",
    }


def test_postgres_bypass_detector_keeps_qualified_schema_matching_exact(
    settings,
    tmp_path: Path,
    monkeypatch,
) -> None:
    catalog_path = tmp_path / "postgres-catalog.json"
    _write_multi_schema_catalog(catalog_path)
    detector_settings = replace(
        settings,
        postgres_catalog_path=catalog_path,
        postgres_bypass_detection_dsn="postgresql://unused",
        postgres_allowed_execution_roles=("gaep_proxy",),
    )

    monkeypatch.setattr(
        PostgresBypassDetector,
        "_load_activity",
        lambda self: [
            PostgresActivity(
                backend_pid=202,
                role="app_actor",
                database="app",
                source="127.0.0.1",
                application_name="pytest",
                activity_state="active",
                query="SELECT * FROM billing.customers;",
                query_start=None,
            )
        ],
    )

    alerts = PostgresBypassDetector(detector_settings).scan()

    assert [alert.resource_id for alert in alerts] == [
        "prod-postgres-billing-customers"
    ]
