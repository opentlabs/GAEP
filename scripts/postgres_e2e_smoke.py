"""Run a PostgreSQL hard-boundary smoke test against Docker Compose services."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg

from gaep.app.services.postgres_catalog import PostgresCatalogDiscovery


DEFAULT_BASE_URL = "http://127.0.0.1:8000"
DEFAULT_PROXY_HEALTH_URL = "http://127.0.0.1:8183/health"
# Administrative DSN for seeding: the compose database's bootstrap superuser.
DEFAULT_POSTGRES_DSN = (
    "postgresql://postgres:postgres_password@127.0.0.1:15432/app"
)
DEFAULT_DISCOVERY_DSN = (
    "postgresql://gaep_discovery:gaep_discovery_password@127.0.0.1:15432/app"
)
DEFAULT_BYPASS_ACTOR_DSN = (
    "postgresql://app_actor:app_actor_password@127.0.0.1:15432/app"
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--proxy-health-url", default=DEFAULT_PROXY_HEALTH_URL)
    parser.add_argument(
        "--postgres-dsn",
        default=DEFAULT_POSTGRES_DSN,
        help="Administrative DSN used to seed the database and check results.",
    )
    parser.add_argument("--discovery-dsn", default=DEFAULT_DISCOVERY_DSN)
    parser.add_argument("--bypass-actor-dsn", default=DEFAULT_BYPASS_ACTOR_DSN)
    parser.add_argument("--tmp-dir", type=Path, default=Path("tmp"))
    parser.add_argument(
        "--manage-compose",
        action="store_true",
        help="Run docker compose up for postgres, proxy, anchor, and GAEP first.",
    )
    args = parser.parse_args(argv)

    args.tmp_dir.mkdir(parents=True, exist_ok=True)
    if args.manage_compose:
        reset_runtime_files(args.tmp_dir)
        run(["docker", "compose", "down", "--volumes", "--remove-orphans"])
        run(
            [
                "docker",
                "compose",
                "up",
                "-d",
                "--build",
                "postgres",
                "postgres-proxy",
                "anchor",
                "gaep",
            ]
        )

    wait_for_postgres(args.postgres_dsn)
    seed_database(args.postgres_dsn)
    ensure_runtime_roles(args.postgres_dsn)
    wait_for_postgres(args.discovery_dsn)
    resource = discover_customers(args.discovery_dsn)
    catalog_path = write_catalog(args.tmp_dir, resource)
    transaction_path = write_transaction(args.tmp_dir)
    insert_path = write_insert_transaction(args.tmp_dir)
    wait_for_http(args.base_url.rstrip("/") + "/health")
    wait_for_proxy(args.proxy_health_url)

    with httpx.Client(timeout=30.0) as client:
        bypass_connection = open_bypass_session(args.bypass_actor_dsn)
        try:
            bypass_alert = scan_until_bypass_alert(
                client,
                args.base_url.rstrip("/"),
                expected_role="app_actor",
                expected_resource_id="prod-postgres-public-customers",
            )
        finally:
            bypass_connection.close()

        # A non-destructive INSERT auto-executes, and the proxy runs it as the
        # writer role that the lockdown guards do not trust.
        inserted = post_json(
            client,
            args.base_url.rstrip() + "/transactions",
            json.loads(insert_path.read_text(encoding="utf-8")),
        )
        verify_executed_response(inserted, expected_role="writer")
        verify_customer_count(args.postgres_dsn, 2)

        proposed = post_json(
            client,
            args.base_url.rstrip() + "/transactions",
            json.loads(transaction_path.read_text(encoding="utf-8")),
        )
        if proposed["status"] != "awaiting_approval":
            raise RuntimeError(f"expected awaiting_approval, got {proposed['status']}")
        transaction_id = proposed["transaction_id"]
        first = post_json(
            client,
            f"{args.base_url.rstrip()}/transactions/{transaction_id}/approve",
            {"approved_by": "alice"},
        )
        if first["status"] != "awaiting_approval":
            raise RuntimeError(f"expected first approval to wait, got {first['status']}")
        executed = post_json(
            client,
            f"{args.base_url.rstrip()}/transactions/{transaction_id}/approve",
            {"approved_by": "bob"},
        )

    verify_executed_response(executed, expected_role="proxy")
    verify_customers_dropped(args.postgres_dsn)
    print(
        json.dumps(
            {
                "status": "ok",
                "transaction_id": executed["transaction_id"],
                "catalog_path": str(catalog_path),
                "transaction_path": str(transaction_path),
                "bypass_alert_role": bypass_alert["role"],
                "bypass_alert_resource": bypass_alert["resource_id"],
                "proxy_execution_mode": executed["execution_record"][
                    "adapter_results"
                ][0]["execution_lease"]["final_result"]["execution_mode"],
                "insert_execution_role": "writer",
                "drop_execution_role": "proxy",
            },
            indent=2,
        )
    )
    return 0


def run(command: list[str]) -> None:
    # The gaep and anchor containers run as GAEP_UID:GAEP_GID so they can
    # write the ./tmp bind mount; default to the current user.
    env = dict(os.environ)
    if hasattr(os, "getuid"):
        env.setdefault("GAEP_UID", str(os.getuid()))
        env.setdefault("GAEP_GID", str(os.getgid()))
    subprocess.run(command, check=True, env=env)


def reset_runtime_files(tmp_dir: Path) -> None:
    for name in (
        "gaep.db",
        "gaep-anchor.jsonl",
        "postgres_catalog.live.json",
        "postgres_drop_table.live.json",
        "postgres_insert.live.json",
    ):
        path = tmp_dir / name
        if path.exists():
            path.unlink()


def wait_for_postgres(dsn: str, *, timeout_seconds: int = 90) -> None:
    deadline = time.monotonic() + timeout_seconds
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(dsn) as connection:
                connection.execute("SELECT 1")
            return
        except Exception as error:
            last_error = error
            time.sleep(1)
    raise RuntimeError(f"postgres did not become ready: {last_error}")


def wait_for_http(url: str, *, timeout_seconds: int = 90) -> None:
    deadline = time.monotonic() + timeout_seconds
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            response = httpx.get(url, timeout=5.0)
            response.raise_for_status()
            return
        except Exception as error:
            last_error = error
            time.sleep(1)
    raise RuntimeError(
        f"{url} did not become ready: {last_error}. If the services run under "
        "Docker Compose, `docker compose ps -a` and `docker compose logs` show "
        "whether a container exited and why."
    )


def wait_for_proxy(url: str) -> None:
    wait_for_http(url)
    response = httpx.get(url, timeout=5.0)
    if response.json().get("execution_mode") != "psycopg":
        raise RuntimeError(f"proxy is not using psycopg execution: {response.text}")


def seed_database(dsn: str) -> None:
    with psycopg.connect(dsn) as connection:
        with connection.transaction():
            connection.execute("DROP TABLE IF EXISTS public.customers")
            connection.execute(
                """
                CREATE TABLE public.customers (
                    id uuid PRIMARY KEY,
                    email text NOT NULL
                )
                """
            )
            connection.execute(
                """
                INSERT INTO public.customers (id, email)
                VALUES ('00000000-0000-0000-0000-000000000001', 'a@example.com')
                """
            )
            # The proxy role owns protected tables, as the lockdown verifier
            # expects; the writer role may read and insert.
            connection.execute("ALTER TABLE public.customers OWNER TO gaep_proxy")
            connection.execute(
                "GRANT SELECT, INSERT ON TABLE public.customers TO gaep_writer"
            )


def ensure_runtime_roles(dsn: str) -> None:
    with psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute(
            """
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_roles WHERE rolname = 'gaep_discovery'
                ) THEN
                    CREATE ROLE gaep_discovery
                    LOGIN PASSWORD 'gaep_discovery_password';
                END IF;
            END
            $$;
            """
        )
        connection.execute(
            """
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_roles WHERE rolname = 'app_actor'
                ) THEN
                    CREATE ROLE app_actor
                    LOGIN PASSWORD 'app_actor_password';
                END IF;
            END
            $$;
            """
        )
        connection.execute(
            "ALTER ROLE gaep_discovery LOGIN PASSWORD 'gaep_discovery_password'"
        )
        connection.execute("ALTER ROLE app_actor LOGIN PASSWORD 'app_actor_password'")
        connection.execute("GRANT CONNECT ON DATABASE app TO gaep_discovery")
        connection.execute("GRANT CONNECT ON DATABASE app TO app_actor")
        connection.execute("GRANT USAGE ON SCHEMA public TO gaep_discovery")
        connection.execute("GRANT USAGE ON SCHEMA public TO app_actor")
        connection.execute("GRANT pg_read_all_stats TO gaep_discovery")
        connection.execute("GRANT SELECT ON TABLE public.customers TO app_actor")


def open_bypass_session(dsn: str) -> psycopg.Connection:
    connection = psycopg.connect(dsn, application_name="gaep-bypass-smoke")
    connection.execute("BEGIN")
    connection.execute("SELECT * FROM public.customers").fetchall()
    return connection


def scan_until_bypass_alert(
    client: httpx.Client,
    base_url: str,
    *,
    expected_role: str,
    expected_resource_id: str,
    timeout_seconds: int = 15,
) -> dict:
    deadline = time.monotonic() + timeout_seconds
    last_alerts: list[dict] = []
    while time.monotonic() < deadline:
        alerts = post_json(client, f"{base_url}/audit/bypass-alerts/scan", {})
        last_alerts = alerts
        for alert in alerts:
            if (
                alert["role"] == expected_role
                and alert["resource_id"] == expected_resource_id
            ):
                return alert
        time.sleep(1)
    raise RuntimeError(
        "expected postgres bypass alert was not detected; "
        f"last scan result: {last_alerts}"
    )


def discover_customers(dsn: str) -> dict:
    resource = PostgresCatalogDiscovery(dsn).discover_relation(
        schema_name="public",
        table_name="customers",
    )
    if resource is None:
        raise RuntimeError("seeded public.customers table was not discovered")
    return resource


def write_catalog(tmp_dir: Path, resource: dict) -> Path:
    path = tmp_dir / "postgres_catalog.live.json"
    now = datetime.now(timezone.utc).isoformat()
    path.write_text(
        json.dumps(
            {
                "resources": [
                    {
                        "resource_id": "prod-postgres-public-customers",
                        "provider": "postgres",
                        "environment": "production",
                        "owner": resource["owner"],
                        "criticality": "critical",
                        "database": resource["database"],
                        "schema_name": resource["schema_name"],
                        "table_name": resource["table_name"],
                        "credential_profile_id": "gaep-postgres-prod-customers",
                        "backup_resource_id": (
                            "prod-postgres-public-customers-backups"
                        ),
                        "rpo_minutes": 60,
                        "allowed_operations": [
                            "SELECT",
                            "INSERT",
                            "DELETE",
                            "UPDATE",
                            "ALTER",
                            "TRUNCATE",
                            "DROP",
                        ],
                        "catalog_status": "known",
                        "provenance": "docker-compose-smoke",
                        "freshness_timestamp": now,
                        "structural_fingerprint": resource[
                            "structural_fingerprint"
                        ],
                    }
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def write_transaction(tmp_dir: Path) -> Path:
    path = tmp_dir / "postgres_drop_table.live.json"
    now = datetime.now(timezone.utc).isoformat()
    path.write_text(
        json.dumps(
            {
                "adapter_type": "postgres",
                "submitted_by": "agent-bot",
                "actions": [
                    {
                        "action_type": "postgres.sql",
                        "action_schema_version": "v1",
                        "target": {
                            "resource_id": "prod-postgres-public-customers",
                            "environment": "production",
                        },
                        "payload": {
                            "sql": "DROP TABLE public.customers;",
                            "backup_evidence": {
                                "backup_resource_id": (
                                    "prod-postgres-public-customers-backups"
                                ),
                                "maps_to_resource_id": (
                                    "prod-postgres-public-customers"
                                ),
                                "latest_restorable_at": now,
                                "last_restore_tested_at": now,
                                "independently_retained": True,
                                "retention_days": 30,
                                "rpo_minutes": 60,
                                "evidence_fresh": True,
                            },
                        },
                        "idempotency_key": f"postgres-smoke-{uuid4()}",
                        "meta": {
                            "confidence_score": 1.0,
                            "proposed_by": "agent-bot",
                        },
                    }
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def write_insert_transaction(tmp_dir: Path) -> Path:
    path = tmp_dir / "postgres_insert.live.json"
    path.write_text(
        json.dumps(
            {
                "adapter_type": "postgres",
                "submitted_by": "agent-bot",
                "actions": [
                    {
                        "action_type": "postgres.sql",
                        "action_schema_version": "v1",
                        "target": {
                            "resource_id": "prod-postgres-public-customers",
                            "environment": "production",
                        },
                        "payload": {
                            "sql": (
                                "INSERT INTO public.customers (id, email) VALUES "
                                "('00000000-0000-0000-0000-000000000002', "
                                "'b@example.com');"
                            ),
                        },
                        "idempotency_key": f"postgres-smoke-insert-{uuid4()}",
                        "meta": {
                            "confidence_score": 1.0,
                            "proposed_by": "agent-bot",
                        },
                    }
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def post_json(client: httpx.Client, url: str, payload: dict) -> dict:
    response = client.post(url, json=payload)
    if response.is_error:
        raise RuntimeError(f"{url} failed: {response.status_code} {response.text}")
    return response.json()


def verify_executed_response(payload: dict, *, expected_role: str) -> None:
    if payload["status"] != "executed":
        raise RuntimeError(f"expected executed transaction, got {payload['status']}")
    result = payload["execution_record"]["adapter_results"][0]
    if result["proxy_status"] != "accepted":
        raise RuntimeError(f"expected proxy accepted, got {result['proxy_status']}")
    final_result = result["execution_lease"]["final_result"]
    if final_result.get("execution_mode") != "psycopg":
        raise RuntimeError(f"expected psycopg execution, got {final_result}")
    if final_result.get("execution_role") != expected_role:
        raise RuntimeError(
            f"expected execution as the {expected_role} role, got {final_result}"
        )


def verify_customer_count(dsn: str, expected: int) -> None:
    with psycopg.connect(dsn) as connection:
        count = connection.execute("SELECT count(*) FROM public.customers").fetchone()[0]
    if count != expected:
        raise RuntimeError(f"expected {expected} customers, found {count}")


def verify_customers_dropped(dsn: str) -> None:
    with psycopg.connect(dsn) as connection:
        exists = connection.execute(
            "SELECT to_regclass('public.customers') IS NOT NULL"
        ).fetchone()[0]
    if exists:
        raise RuntimeError("public.customers still exists after proxy execution")


if __name__ == "__main__":
    sys.exit(main())
