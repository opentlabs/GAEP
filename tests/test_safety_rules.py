"""Safety guard tests."""

from __future__ import annotations

from gaep.app.models.transaction import TransactionEnvelope
from gaep.app.adapters.git_adapter import GitAdapter
from gaep.app.errors import ValidationError
from gaep.app.utils.git import run_git
from tests.helpers import build_transaction_payload, unified_diff_for_file


def test_protected_branch_writes_are_rejected(client, demo_repo) -> None:
    run_git(demo_repo, ["branch", "-M", "main"])
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    payload = build_transaction_payload(
        demo_repo,
        unified_diff_for_file("hello.txt", before, "hello\nblocked\n"),
        idempotency_key="protected-branch",
    )
    payload["actions"][0]["target"]["branch"] = "main"

    response = client.post("/transactions", json=payload)

    assert response.status_code == 400, response.text
    assert response.json()["detail"]["code"] == "validation_error"
    assert "protected branches" in response.json()["detail"]["message"]


def test_diff_cannot_touch_dot_git(settings, demo_repo) -> None:
    payload = build_transaction_payload(
        demo_repo,
        "--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-test\n+unsafe\n",
        idempotency_key="dot-git",
    )
    transaction = TransactionEnvelope.model_validate(payload)

    try:
        GitAdapter(settings).simulate_transaction(transaction)
    except ValidationError:
        return
    raise AssertionError("expected .git diff to be rejected")
