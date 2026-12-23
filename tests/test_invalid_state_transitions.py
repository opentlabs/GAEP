"""Invalid transaction transition tests."""

from __future__ import annotations


def test_cannot_approve_executed_transaction(client, demo_repo) -> None:
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    payload = {
        "adapter_type": "git",
        "submitted_by": "pytest",
        "actions": [
            {
                "action_type": "apply_unified_diff",
                "action_schema_version": "v1",
                "target": {"repo_path": str(demo_repo)},
                "payload": {
                    "diff": "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1,2 @@\n hello\n+approved\n"
                },
                "idempotency_key": "approve-invalid",
                "meta": {"confidence_score": 1.0, "proposed_by": "pytest"},
            }
        ],
    }

    propose = client.post("/transactions", json=payload)
    assert propose.status_code == 200, propose.text
    transaction_id = propose.json()["transaction_id"]

    approve = client.post(
        f"/transactions/{transaction_id}/approve", json={"approved_by": "reviewer"}
    )
    assert approve.status_code == 400, approve.text
    assert approve.json()["detail"]["code"] == "invalid_state_transition"
