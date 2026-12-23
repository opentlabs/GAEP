"""Observability-surface regression tests."""

from __future__ import annotations

import json
import logging

from gaep.app.models.ledger import ActorType
from tests.helpers import (
    build_transaction_payload,
    multi_file_additions_diff,
    unified_diff_for_file,
)
from gaep.app.services.transaction_service import TransactionService


def test_health_endpoint_stays_minimal_and_stable(client) -> None:
    response = client.get("/health")

    assert response.status_code == 200, response.text
    assert response.json() == {"status": "ok"}
    assert response.headers["content-type"].startswith("application/json")


def test_root_redirects_to_review_dashboard(client) -> None:
    response = client.get("/", follow_redirects=False)

    assert response.status_code == 307, response.text
    assert response.headers["location"] == "/review"


def test_review_dashboard_reflects_live_queue_state(client, demo_repo) -> None:
    empty_dashboard = client.get("/review")
    assert empty_dashboard.status_code == 200, empty_dashboard.text
    assert "GAEP Review Dashboard" in empty_dashboard.text
    assert "No transactions are waiting for approval." in empty_dashboard.text
    assert "Bypass Alerts" in empty_dashboard.text
    assert "No open bypass alerts." in empty_dashboard.text
    assert "Recent Transactions" in empty_dashboard.text

    executed_payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file(
            "hello.txt",
            (demo_repo / "hello.txt").read_text(encoding="utf-8"),
            "hello\nobservability\n",
        ),
        idempotency_key="observability-executed",
    )
    awaiting_payload = build_transaction_payload(
        demo_repo,
        multi_file_additions_diff(51),
        idempotency_key="observability-awaiting",
    )

    executed = client.post("/transactions", json=executed_payload)
    awaiting = client.post("/transactions", json=awaiting_payload)

    assert executed.status_code == 200, executed.text
    assert awaiting.status_code == 200, awaiting.text
    executed_transaction = executed.json()
    awaiting_transaction = awaiting.json()
    assert executed_transaction["status"] == "executed"
    assert awaiting_transaction["status"] == "awaiting_approval"

    dashboard = client.get("/review")
    assert dashboard.status_code == 200, dashboard.text
    assert "Awaiting Approval" in dashboard.text
    assert "Recent Transactions" in dashboard.text
    assert awaiting_transaction["transaction_id"] in dashboard.text
    assert executed_transaction["transaction_id"] in dashboard.text
    assert "No transactions are waiting for approval." not in dashboard.text


def test_ledger_request_id_is_persisted_and_verified(settings) -> None:
    service = TransactionService(settings)

    entry = service.ledger.append(
        transaction_id="observability-transaction",
        event_type="transaction_proposed",
        event_payload={"status": "pending"},
        actor_type=ActorType.AGENT,
        actor_id="pytest-agent",
        request_id="req-12345",
    )

    with service.database.connect() as connection:
        row = connection.execute(
            """
            SELECT request_id, event_type, transaction_id
            FROM ledger_entries
            WHERE ledger_entry_id = ?
            """,
            (entry.ledger_entry_id,),
        ).fetchone()

    assert row is not None
    assert row["transaction_id"] == "observability-transaction"
    assert row["event_type"] == "transaction_proposed"
    assert row["request_id"] == "req-12345"

    service.ledger.verify_ledger_integrity()


def test_transaction_request_id_is_echoed_and_recorded(client, demo_repo) -> None:
    request_id = "req-observability-123"
    payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file(
            "hello.txt",
            (demo_repo / "hello.txt").read_text(encoding="utf-8"),
            "hello\nrequest id\n",
        ),
        idempotency_key="observability-request-id",
    )

    response = client.post(
        "/transactions",
        json=payload,
        headers={"X-Request-ID": request_id},
    )

    assert response.status_code == 200, response.text
    assert response.headers["X-Request-ID"] == request_id
    transaction_id = response.json()["transaction_id"]

    service = client.app.state.transaction_service
    with service.database.connect() as connection:
        rows = connection.execute(
            """
            SELECT DISTINCT request_id
            FROM ledger_entries
            WHERE transaction_id = ?
            ORDER BY request_id
            """,
            (transaction_id,),
        ).fetchall()

    assert rows
    assert [row["request_id"] for row in rows] == [request_id]


def test_metrics_endpoint_reports_http_and_lifecycle_counts(client, demo_repo) -> None:
    payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file(
            "hello.txt",
            (demo_repo / "hello.txt").read_text(encoding="utf-8"),
            "hello\nmetrics\n",
        ),
        idempotency_key="observability-metrics",
    )

    propose_response = client.post("/transactions", json=payload)
    assert propose_response.status_code == 200, propose_response.text

    metrics_response = client.get("/metrics")
    assert metrics_response.status_code == 200, metrics_response.text
    body = metrics_response.json()

    assert body["http"]["requests_total"] >= 1
    assert body["http"]["errors_total"] == 0
    assert body["operations"]["transaction.propose.attempt"] == 1
    assert body["operations"]["transaction.simulate.success"] == 1
    assert body["operations"]["policy.decision.auto_execute"] == 1
    assert body["operations"]["transaction.execute.success"] == 1
    assert any(
        route["method"] == "POST"
        and route["route"] == "/transactions"
        and route["requests_total"] >= 1
        for route in body["http"]["routes"]
    )


def test_structured_request_log_contains_request_id(client, caplog) -> None:
    caplog.set_level(logging.INFO, logger="gaep.observability")

    response = client.get("/health", headers={"X-Request-ID": "req-log-123"})

    assert response.status_code == 200, response.text
    matching = [
        json.loads(record.message)
        for record in caplog.records
        if '"event": "http_request_completed"' in record.message
    ]

    assert matching
    assert matching[-1]["request_id"] == "req-log-123"
    assert matching[-1]["route"] == "/health"
    assert matching[-1]["status_code"] == 200
