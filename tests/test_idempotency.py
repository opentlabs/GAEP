"""Idempotency tests."""

from __future__ import annotations

from tests.helpers import build_transaction_payload, unified_diff_for_file


def test_duplicate_propose_returns_existing_transaction(client, demo_repo) -> None:
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nagain\n")
    payload = build_transaction_payload(
        demo_repo, diff_text, idempotency_key="shared-key"
    )

    first = client.post("/transactions", json=payload)
    second = client.post("/transactions", json=payload)

    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert first.json()["transaction_id"] == second.json()["transaction_id"]


def test_idempotency_key_reuse_with_different_payload_is_rejected(
    client, demo_repo
) -> None:
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    first_payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file("hello.txt", before, "hello\nfirst\n"),
        idempotency_key="conflicting-key",
    )
    second_payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file("hello.txt", before, "hello\nsecond\n"),
        idempotency_key="conflicting-key",
    )

    first = client.post("/transactions", json=first_payload)
    second = client.post("/transactions", json=second_payload)

    assert first.status_code == 200, first.text
    assert second.status_code == 409, second.text
    body = second.json()["detail"]
    assert body["code"] == "idempotency_conflict"
    assert body["transaction_id"] == first.json()["transaction_id"]


def test_failed_simulation_retry_returns_rejected_without_rerunning_simulation(
    client, demo_repo, monkeypatch
) -> None:
    simulation_service = client.app.state.transaction_service.simulation_service
    original_simulate = simulation_service.simulate
    calls = 0

    def counting_simulate(transaction):
        nonlocal calls
        calls += 1
        return original_simulate(transaction)

    monkeypatch.setattr(simulation_service, "simulate", counting_simulate)

    bad_diff = unified_diff_for_file(
        "hello.txt",
        "nonexistent line that will fail context matching\n",
        "replacement\n",
    )
    payload = build_transaction_payload(
        demo_repo,
        bad_diff,
        idempotency_key="failed-sim-retry-key",
    )

    first = client.post("/transactions", json=payload)
    assert first.status_code == 400, first.text
    assert first.json()["detail"]["code"] == "simulation_error"
    assert calls == 1

    second = client.post("/transactions", json=payload)
    assert second.status_code == 200, second.text
    retried = second.json()
    assert retried["status"] == "rejected"
    assert retried["transaction"]["rejected_by"] == "simulation_service"
    assert "simulation_error" in retried["transaction"]["rejection_reason"]
    assert calls == 1
