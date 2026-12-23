"""Regression tests for the reference HTTP anchor service."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gaep.anchor_service.config import AnchorServiceSettings
from gaep.anchor_service.main import create_app
from gaep.app.errors import ProductionReadinessError


def _client_for_settings(settings: AnchorServiceSettings) -> TestClient:
    return TestClient(create_app(settings))


def _anchor_payload() -> dict[str, str | None]:
    return {
        "anchor_id": "anchor-123",
        "ledger_entry_id": "ledger-entry-123",
        "transaction_id": "transaction-123",
        "ledger_hash": "hash-123",
        "ledger_prev_hash": "prev-hash-122",
        "ledger_signature": None,
        "anchored_at": "2026-03-25T00:00:00Z",
    }


def test_anchor_service_health_endpoint(tmp_path: Path) -> None:
    settings = AnchorServiceSettings(log_path=tmp_path / "anchors.jsonl")
    with _client_for_settings(settings) as client:
        response = client.get("/health")

    assert response.status_code == 200, response.text
    assert response.json() == {"status": "ok"}


def test_anchor_service_returns_404_when_empty(tmp_path: Path) -> None:
    settings = AnchorServiceSettings(log_path=tmp_path / "anchors.jsonl")
    with _client_for_settings(settings) as client:
        response = client.get("/anchor")

    assert response.status_code == 404, response.text
    assert response.json()["detail"] == "anchor not found"


def test_anchor_service_persists_and_returns_latest_anchor(tmp_path: Path) -> None:
    log_path = tmp_path / "anchors.jsonl"
    settings = AnchorServiceSettings(log_path=log_path)
    payload = _anchor_payload()

    with _client_for_settings(settings) as client:
        create_response = client.post("/anchor", json=payload)
        latest_response = client.get("/anchor")

    assert create_response.status_code == 201, create_response.text
    assert create_response.json()["ledger_hash"] == "hash-123"
    assert latest_response.status_code == 200, latest_response.text
    assert latest_response.json() == payload
    assert log_path.exists()
    assert "ledger-entry-123" in log_path.read_text(encoding="utf-8")


def test_anchor_service_enforces_bearer_auth_when_configured(tmp_path: Path) -> None:
    settings = AnchorServiceSettings(
        log_path=tmp_path / "anchors.jsonl",
        api_token="anchor-token",
    )
    payload = _anchor_payload()

    with _client_for_settings(settings) as client:
        unauthorized = client.post("/anchor", json=payload)
        wrong_token = client.post(
            "/anchor",
            json=payload,
            headers={"Authorization": "Bearer wrong-token"},
        )
        authorized = client.post(
            "/anchor",
            json=payload,
            headers={"Authorization": "Bearer anchor-token"},
        )
        latest = client.get(
            "/anchor",
            headers={"Authorization": "Bearer anchor-token"},
        )

    assert unauthorized.status_code == 401, unauthorized.text
    assert unauthorized.headers["www-authenticate"] == "Bearer"
    assert wrong_token.status_code == 401, wrong_token.text
    assert wrong_token.headers["www-authenticate"] == "Bearer"
    assert authorized.status_code == 201, authorized.text
    assert latest.status_code == 200, latest.text
    assert latest.json()["transaction_id"] == "transaction-123"


def test_anchor_service_refuses_production_without_token(
    tmp_path: Path, monkeypatch
) -> None:
    settings = AnchorServiceSettings(
        log_path=tmp_path / "anchors.jsonl",
        api_token=None,
        environment="production",
    )

    with pytest.raises(ProductionReadinessError, match="GAEP_ANCHOR_API_TOKEN"):
        create_app(settings)

    monkeypatch.setenv("GAEP_ENV", "production")
    monkeypatch.delenv("GAEP_ANCHOR_API_TOKEN", raising=False)
    monkeypatch.setenv("GAEP_ANCHOR_LOG_PATH", str(tmp_path / "env-anchors.jsonl"))
    with pytest.raises(ProductionReadinessError, match="GAEP_ANCHOR_API_TOKEN"):
        create_app(AnchorServiceSettings.from_env())


def test_anchor_service_allows_production_with_token_and_warns_outside_production(
    tmp_path: Path, caplog
) -> None:
    prod_settings = AnchorServiceSettings(
        log_path=tmp_path / "prod-anchors.jsonl",
        api_token="anchor-prod-token",
        environment="production",
    )
    with _client_for_settings(prod_settings) as client:
        response = client.get("/health")
    assert response.status_code == 200

    dev_settings = AnchorServiceSettings(
        log_path=tmp_path / "dev-anchors.jsonl",
        api_token=None,
        environment="development",
    )
    with caplog.at_level("WARNING"):
        with _client_for_settings(dev_settings) as client:
            response = client.get("/health")
    assert response.status_code == 200
    assert any(
        "GAEP_ANCHOR_API_TOKEN" in record.getMessage() for record in caplog.records
    )
