"""Regression tests for the audit API surface."""

from __future__ import annotations

from dataclasses import replace

from fastapi.testclient import TestClient

from gaep.app.config import TokenPrincipal
from gaep.app.main import create_app
from gaep.app.models.safety import BypassAlert
from tests.helpers import build_transaction_payload, unified_diff_for_file


def test_audit_endpoint_reports_empty_ledger(client) -> None:
    response = client.get("/audit/ledger")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["signing_enabled"] is False
    assert body["anchor_backend"] is None
    assert body["head"] is None
    assert body["latest_anchor"] is None


def test_audit_endpoint_reports_latest_head_and_anchor(settings, tmp_path, demo_repo) -> None:
    anchored_settings = replace(
        settings,
        ledger_anchor_path=tmp_path / "audit-anchor.jsonl",
    )
    app = create_app(anchored_settings)
    payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file(
            "hello.txt",
            (demo_repo / "hello.txt").read_text(encoding="utf-8"),
            "hello\naudit\n",
        ),
        idempotency_key="audit-status",
    )

    with TestClient(app) as client:
        propose_response = client.post("/transactions", json=payload)
        assert propose_response.status_code == 200, propose_response.text

        audit_response = client.get("/audit/ledger")

    assert audit_response.status_code == 200, audit_response.text
    body = audit_response.json()
    assert body["anchor_backend"] == "file"
    assert body["head"]["transaction_id"] == propose_response.json()["transaction_id"]
    assert body["head"]["signature_present"] is False
    assert body["latest_anchor"]["transaction_id"] == propose_response.json()["transaction_id"]
    assert body["latest_anchor"]["ledger_hash"] == body["head"]["hash"]
    assert body["latest_anchor"]["ledger_entry_id"] == body["head"]["ledger_entry_id"]


def test_audit_events_endpoint_returns_recent_entries_and_supports_filtering(
    client, demo_repo
) -> None:
    first_payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file(
            "hello.txt",
            (demo_repo / "hello.txt").read_text(encoding="utf-8"),
            "hello\naudit events one\n",
        ),
        idempotency_key="audit-events-one",
    )
    first_response = client.post("/transactions", json=first_payload)
    assert first_response.status_code == 200, first_response.text
    first_transaction_id = first_response.json()["transaction_id"]

    second_payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file(
            "hello.txt",
            "hello\naudit events one\n",
            "hello\naudit events two\n",
        ),
        idempotency_key="audit-events-two",
    )
    second_response = client.post("/transactions", json=second_payload)
    assert second_response.status_code == 200, second_response.text
    second_transaction_id = second_response.json()["transaction_id"]

    all_events = client.get("/audit/ledger/events?limit=5")
    filtered_events = client.get(
        "/audit/ledger/events",
        params={"transaction_id": second_transaction_id, "limit": 10},
    )

    assert all_events.status_code == 200, all_events.text
    all_body = all_events.json()
    assert all_body
    assert len(all_body) <= 5
    assert all_body[0]["transaction_id"] in {first_transaction_id, second_transaction_id}
    assert "event_type" in all_body[0]
    assert "event_payload" in all_body[0]

    assert filtered_events.status_code == 200, filtered_events.text
    filtered_body = filtered_events.json()
    assert filtered_body
    assert all(entry["transaction_id"] == second_transaction_id for entry in filtered_body)


def test_audit_bypass_alert_endpoint_returns_recent_alerts(client) -> None:
    alert = BypassAlert(
        alert_fingerprint="audit-bypass-alert",
        resource_id="prod-postgres-public-customers",
        database="app",
        schema_name="public",
        table_name="customers",
        role="app_actor",
        source="127.0.0.1",
        application_name="pytest",
        query_class="SELECT",
        query="SELECT * FROM public.customers;",
    )
    service = client.app.state.transaction_service
    assert service._store_bypass_alert(alert) is True

    response = client.get("/audit/bypass-alerts")

    assert response.status_code == 200, response.text
    body = response.json()
    assert len(body) == 1
    assert body[0]["alert_fingerprint"] == "audit-bypass-alert"
    assert body[0]["role"] == "app_actor"


def test_audit_bypass_alert_lifecycle_actions(client) -> None:
    alert = BypassAlert(
        alert_fingerprint="audit-bypass-lifecycle",
        resource_id="prod-postgres-public-customers",
        database="app",
        schema_name="public",
        table_name="customers",
        role="app_actor",
        query_class="SELECT",
        query="SELECT * FROM public.customers;",
    )
    service = client.app.state.transaction_service
    assert service._store_bypass_alert(alert) is True

    acknowledge = client.post(
        f"/audit/bypass-alerts/{alert.alert_id}/acknowledge",
        json={"actor_id": "alice", "reason": "investigating"},
    )
    resolved = client.post(
        f"/audit/bypass-alerts/{alert.alert_id}/resolve",
        json={"actor_id": "alice", "reason": "credential removed"},
    )

    assert acknowledge.status_code == 200, acknowledge.text
    assert acknowledge.json()["status"] == "acknowledged"
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "resolved"

    open_alerts = client.get("/audit/bypass-alerts", params={"status": "open"})
    resolved_alerts = client.get("/audit/bypass-alerts", params={"status": "resolved"})
    assert open_alerts.status_code == 200, open_alerts.text
    assert open_alerts.json() == []
    assert resolved_alerts.status_code == 200, resolved_alerts.text
    assert resolved_alerts.json()[0]["alert_id"] == alert.alert_id


def test_audit_endpoints_require_auth_when_auth_is_enabled(settings) -> None:
    auth_settings = replace(
        settings,
        auth_enabled=True,
        api_tokens=(TokenPrincipal("auditor-token", "auditor", ("auditor",)),),
    )
    app = create_app(auth_settings)

    with TestClient(app) as client:
        unauthenticated_head = client.get("/audit/ledger")
        unauthenticated_events = client.get("/audit/ledger/events")
        unauthenticated_bypass = client.get("/audit/bypass-alerts")
        unauthenticated_bypass_scan = client.post("/audit/bypass-alerts/scan")
        unauthenticated_bypass_ack = client.post(
            "/audit/bypass-alerts/alert-1/acknowledge"
        )
        authenticated_head = client.get(
            "/audit/ledger",
            headers={"Authorization": "Bearer auditor-token"},
        )

    assert unauthenticated_head.status_code == 401, unauthenticated_head.text
    assert unauthenticated_head.json()["code"] == "authentication_error"
    assert unauthenticated_events.status_code == 401, unauthenticated_events.text
    assert unauthenticated_bypass.status_code == 401, unauthenticated_bypass.text
    assert unauthenticated_bypass_scan.status_code == 401, unauthenticated_bypass_scan.text
    assert unauthenticated_bypass_ack.status_code == 401, unauthenticated_bypass_ack.text
    assert authenticated_head.status_code == 200, authenticated_head.text


def test_bypass_alert_lifecycle_requires_reviewer_role_and_verified_actor(
    settings,
) -> None:
    auth_settings = replace(
        settings,
        auth_enabled=True,
        api_tokens=(
            TokenPrincipal("proposer-token", "agent-bot", ("proposer",)),
            TokenPrincipal("reviewer-token", "alice", ("reviewer",)),
        ),
    )
    app = create_app(auth_settings)
    alert = BypassAlert(
        alert_fingerprint="audit-bypass-auth-check",
        resource_id="prod-postgres-public-customers",
        database="app",
        schema_name="public",
        table_name="customers",
        role="app_actor",
        query_class="SELECT",
        query="SELECT * FROM public.customers;",
    )

    with TestClient(app) as client:
        service = client.app.state.transaction_service
        assert service._store_bypass_alert(alert) is True

        proposer_headers = {"Authorization": "Bearer proposer-token"}
        reviewer_headers = {"Authorization": "Bearer reviewer-token"}

        listed = client.get("/audit/bypass-alerts", headers=proposer_headers)
        assert listed.status_code == 200, listed.text
        scanned = client.post("/audit/bypass-alerts/scan", headers=proposer_headers)
        assert scanned.status_code == 200, scanned.text

        proposer_ack = client.post(
            f"/audit/bypass-alerts/{alert.alert_id}/acknowledge",
            json={"reason": "agent trying to silence alert"},
            headers=proposer_headers,
        )
        proposer_resolve = client.post(
            f"/audit/bypass-alerts/{alert.alert_id}/resolve",
            json={"reason": "agent trying to resolve alert"},
            headers=proposer_headers,
        )
        assert proposer_ack.status_code == 403, proposer_ack.text
        assert proposer_ack.json()["code"] == "authorization_error"
        assert proposer_resolve.status_code == 403, proposer_resolve.text
        assert proposer_resolve.json()["code"] == "authorization_error"

        spoofed_ack = client.post(
            f"/audit/bypass-alerts/{alert.alert_id}/acknowledge",
            json={"actor_id": "mallory", "reason": "spoofed"},
            headers=reviewer_headers,
        )
        spoofed_resolve = client.post(
            f"/audit/bypass-alerts/{alert.alert_id}/resolve",
            json={"actor_id": "mallory", "reason": "spoofed"},
            headers=reviewer_headers,
        )
        assert spoofed_ack.status_code == 403, spoofed_ack.text
        assert spoofed_ack.json()["code"] == "authorization_error"
        assert spoofed_resolve.status_code == 403, spoofed_resolve.text
        assert spoofed_resolve.json()["code"] == "authorization_error"

        ack_response = client.post(
            f"/audit/bypass-alerts/{alert.alert_id}/acknowledge",
            json={"reason": "investigating"},
            headers=reviewer_headers,
        )
        assert ack_response.status_code == 200, ack_response.text
        assert ack_response.json()["status"] == "acknowledged"

        resolve_response = client.post(
            f"/audit/bypass-alerts/{alert.alert_id}/resolve",
            headers=reviewer_headers,
        )
        assert resolve_response.status_code == 200, resolve_response.text
        assert resolve_response.json()["status"] == "resolved"

        stored_alerts = client.get("/audit/bypass-alerts", headers=reviewer_headers)
        assert stored_alerts.status_code == 200, stored_alerts.text
        assert stored_alerts.json()[0]["alert_id"] == alert.alert_id
        assert stored_alerts.json()[0]["status"] == "resolved"
        assert stored_alerts.json()[0]["updated_at"] is not None

        events_response = client.get(
            "/audit/ledger/events",
            params={"transaction_id": alert.alert_id},
            headers=reviewer_headers,
        )
        assert events_response.status_code == 200, events_response.text
        events = events_response.json()
        event_types = {entry["event_type"]: entry for entry in events}
        assert "postgres_bypass_alert_acknowledged" in event_types
        assert "postgres_bypass_alert_resolved" in event_types
        assert event_types["postgres_bypass_alert_acknowledged"]["actor_id"] == "alice"
        assert event_types["postgres_bypass_alert_resolved"]["actor_id"] == "alice"


def test_bypass_alert_lifecycle_requires_actor_id_when_auth_disabled(client) -> None:
    alert = BypassAlert(
        alert_fingerprint="audit-bypass-unauth-actor",
        resource_id="prod-postgres-public-customers",
        database="app",
        schema_name="public",
        table_name="customers",
        role="app_actor",
        query_class="SELECT",
        query="SELECT * FROM public.customers;",
    )
    service = client.app.state.transaction_service
    assert service._store_bypass_alert(alert) is True

    missing_ack = client.post(f"/audit/bypass-alerts/{alert.alert_id}/acknowledge")
    blank_ack = client.post(
        f"/audit/bypass-alerts/{alert.alert_id}/acknowledge",
        json={"actor_id": "   "},
    )
    missing_resolve = client.post(f"/audit/bypass-alerts/{alert.alert_id}/resolve")
    assert missing_ack.status_code == 400, missing_ack.text
    assert missing_ack.json()["code"] == "validation_error"
    assert blank_ack.status_code == 400, blank_ack.text
    assert blank_ack.json()["code"] == "validation_error"
    assert missing_resolve.status_code == 400, missing_resolve.text
    assert missing_resolve.json()["code"] == "validation_error"

    valid_ack = client.post(
        f"/audit/bypass-alerts/{alert.alert_id}/acknowledge",
        json={"actor_id": "oncall-bob", "reason": "checking"},
    )
    assert valid_ack.status_code == 200, valid_ack.text
    assert valid_ack.json()["status"] == "acknowledged"

    events = client.get(
        "/audit/ledger/events",
        params={"transaction_id": alert.alert_id},
    )
    assert events.status_code == 200, events.text
    assert events.json()[0]["actor_id"] == "oncall-bob"
