"""Tests for the read-only transaction listing endpoint."""

from __future__ import annotations

from tests.helpers import build_filesystem_transaction_payload


def test_list_transactions_returns_recent_first(client, tmp_path) -> None:
    for index in range(3):
        payload = build_filesystem_transaction_payload(
            tmp_path, f"file_{index}.txt", "content", idempotency_key=f"list-{index}"
        )
        assert client.post("/transactions", json=payload).status_code == 200

    response = client.get("/transactions", params={"limit": 10})

    assert response.status_code == 200, response.text
    body = response.json()
    assert len(body) == 3
    assert {item["status"] for item in body} == {"executed"}


def test_list_transactions_filters_by_status(client, tmp_path) -> None:
    payload = build_filesystem_transaction_payload(
        tmp_path, "only.txt", "content", idempotency_key="list-filter"
    )
    assert client.post("/transactions", json=payload).status_code == 200

    executed = client.get("/transactions", params={"status": "executed"})
    awaiting = client.get("/transactions", params={"status": "awaiting_approval"})

    assert executed.status_code == 200
    assert len(executed.json()) == 1
    assert awaiting.status_code == 200
    assert awaiting.json() == []


def test_list_transactions_rejects_unknown_status(client) -> None:
    assert client.get("/transactions", params={"status": "nonsense"}).status_code == 422
