"""Protocol-level conformance and regression tests for GAEP."""

from __future__ import annotations

import json

from tests.helpers import (
    build_transaction_payload,
    unified_add_file_diff,
    unified_diff_for_file,
)


def _multi_file_additions_diff(prefix: str, count: int) -> str:
    """Create a diff that adds a numbered set of files under a given prefix."""

    return "".join(
        unified_add_file_diff(
            f"{prefix}/file_{index:02d}.txt", f"file {index}\n"
        )
        for index in range(1, count + 1)
    )


def _assert_transaction_response(
    response: dict, *, expected_status: str, expected_message: str
) -> None:
    """Validate the shared top-level transaction response contract."""

    assert response["status"] == expected_status
    assert response["message"] == expected_message
    assert response["transaction_id"] == response["transaction"]["transaction_id"]
    assert response["transaction"]["status"] == expected_status
    assert response["transaction"]["adapter_type"] == "git"
    assert response["transaction"]["protocol_version"] == "gaep/v0.1"
    assert response["simulation_report"]["transaction_id"] == response["transaction_id"]
    assert response["policy_decision"]["policy_version"] == "gaep-policy-test"


def test_execute_and_compensate_round_trip(client, demo_repo) -> None:
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nworld\n")
    payload = build_transaction_payload(demo_repo, diff_text)

    propose_response = client.post("/transactions", json=payload)
    assert propose_response.status_code == 200, propose_response.text
    proposed = propose_response.json()
    _assert_transaction_response(
        proposed,
        expected_status="executed",
        expected_message="transaction executed successfully",
    )
    assert proposed["policy_decision"]["decision"] == "AUTO_EXECUTE"
    assert proposed["execution_record"]["execution_status"] == "success"
    assert "world\n" in (demo_repo / "hello.txt").read_text(encoding="utf-8")

    transaction_id = proposed["transaction_id"]
    fetch_response = client.get(f"/transactions/{transaction_id}")
    assert fetch_response.status_code == 200, fetch_response.text
    assert fetch_response.json()["status"] == "executed"

    compensate_response = client.post(f"/transactions/{transaction_id}/compensate")
    assert compensate_response.status_code == 200, compensate_response.text
    compensated = compensate_response.json()
    _assert_transaction_response(
        compensated,
        expected_status="compensated",
        expected_message="transaction compensated successfully",
    )
    assert compensated["compensation_record"]["compensation_status"] == "success"
    assert (demo_repo / "hello.txt").read_text(encoding="utf-8") == before


def test_approval_and_rejection_flows(client, demo_repo) -> None:
    approval_payload = build_transaction_payload(
        demo_repo,
        _multi_file_additions_diff("bulk-approval", 51),
        idempotency_key="approval-flow",
    )
    propose_response = client.post("/transactions", json=approval_payload)
    assert propose_response.status_code == 200, propose_response.text
    proposed = propose_response.json()
    _assert_transaction_response(
        proposed,
        expected_status="awaiting_approval",
        expected_message="transaction is awaiting approval",
    )
    assert proposed["transaction"]["approval_required"] is True
    assert proposed["policy_decision"]["decision"] == "REQUIRE_APPROVAL"
    assert proposed["execution_record"] is None

    approve_response = client.post(
        f"/transactions/{proposed['transaction_id']}/approve",
        json={"approved_by": "reviewer"},
    )
    assert approve_response.status_code == 200, approve_response.text
    approved = approve_response.json()
    _assert_transaction_response(
        approved,
        expected_status="executed",
        expected_message="transaction executed successfully",
    )
    assert approved["transaction"]["approved_by"] == "reviewer"
    assert approved["transaction"]["approved_at"] is not None
    assert approved["execution_record"]["execution_status"] == "success"

    fetch_response = client.get(f"/transactions/{proposed['transaction_id']}")
    assert fetch_response.status_code == 200, fetch_response.text
    assert fetch_response.json()["status"] == "executed"

    reject_payload = build_transaction_payload(
        demo_repo,
        _multi_file_additions_diff("bulk-reject", 51),
        idempotency_key="reject-flow",
    )
    reject_propose_response = client.post("/transactions", json=reject_payload)
    assert reject_propose_response.status_code == 200, reject_propose_response.text
    reject_proposed = reject_propose_response.json()
    _assert_transaction_response(
        reject_proposed,
        expected_status="awaiting_approval",
        expected_message="transaction is awaiting approval",
    )

    reject_response = client.post(
        f"/transactions/{reject_proposed['transaction_id']}/reject",
        json={"rejected_by": "reviewer", "reason": "too much surface area"},
    )
    assert reject_response.status_code == 200, reject_response.text
    rejected = reject_response.json()
    _assert_transaction_response(
        rejected,
        expected_status="rejected",
        expected_message="transaction rejected",
    )
    assert rejected["transaction"]["rejected_by"] == "reviewer"
    assert rejected["transaction"]["rejection_reason"] == "too much surface area"
    assert rejected["execution_record"] is None

    fetch_rejected_response = client.get(f"/transactions/{reject_proposed['transaction_id']}")
    assert fetch_rejected_response.status_code == 200, fetch_rejected_response.text
    assert fetch_rejected_response.json()["status"] == "rejected"


def test_error_response_contracts(client, demo_repo) -> None:
    policy_reject_response = client.post(
        "/transactions",
        json=build_transaction_payload(
            demo_repo,
            _multi_file_additions_diff("policy-reject", 1),
            confidence_score=0.1,
            idempotency_key="policy-reject",
        ),
    )
    assert policy_reject_response.status_code == 403, policy_reject_response.text
    policy_reject = policy_reject_response.json()
    assert policy_reject["detail"]["code"] == "policy_rejected"
    assert policy_reject["detail"]["message"] == "minimum confidence score is below 0.5"
    assert policy_reject["detail"]["current_state"]["status"] == "rejected"
    assert policy_reject["detail"]["current_state"]["transaction"]["rejected_by"] == "policy_engine"

    validation_response = client.post("/transactions", json={"adapter_type": "git"})
    assert validation_response.status_code == 422, validation_response.text
    validation = validation_response.json()
    assert validation["detail"][0]["loc"] == ["body", "actions"]
    assert validation["detail"][0]["msg"] == "Field required"


def test_openapi_and_schema_export_contract(client, tmp_path) -> None:
    openapi_response = client.get("/openapi.json")
    assert openapi_response.status_code == 200, openapi_response.text
    openapi = openapi_response.json()

    post_operation = openapi["paths"]["/transactions"]["post"]
    assert "executed" in post_operation["responses"]["200"]["content"]["application/json"][
        "examples"
    ]
    assert "awaiting_approval" in post_operation["responses"]["200"]["content"][
        "application/json"
    ]["examples"]
    assert "rejected_by_policy" in post_operation["responses"]["403"]["content"][
        "application/json"
    ]["examples"]

    output_dir = tmp_path / "schemas"
    from scripts.export_schemas import export_schemas

    export_schemas(output_dir)

    expected_files = {
        "action-request.schema.json",
        "approval-request.schema.json",
        "compensation-record.schema.json",
        "approval-record.schema.json",
        "bypass-alert.schema.json",
        "bypass-alert-status-request.schema.json",
        "backup-evidence-source.schema.json",
        "break-glass-approval-record.schema.json",
        "break-glass-approval-request.schema.json",
        "catalog-source.schema.json",
        "credential-profile.schema.json",
        "error-response.schema.json",
        "execution-lease.schema.json",
        "execution-record.schema.json",
        "anchor-record-response.schema.json",
        "ledger-audit-response.schema.json",
        "ledger-entry.schema.json",
        "ledger-head-response.schema.json",
        "lockdown-report.schema.json",
        "policy-decision.schema.json",
        "policy-rejected-response.schema.json",
        "rejection-request.schema.json",
        "resource-catalog-entry.schema.json",
        "safety-case.schema.json",
        "simulation-report.schema.json",
        "transaction-envelope.schema.json",
        "transaction-response.schema.json",
        "validation-error-response.schema.json",
    }
    assert expected_files == {path.name for path in output_dir.iterdir()}

    transaction_response_schema = json.loads(
        (output_dir / "transaction-response.schema.json").read_text(encoding="utf-8")
    )
    assert {"transaction_id", "status", "transaction"}.issubset(
        transaction_response_schema["properties"]
    )
    assert transaction_response_schema["properties"]["execution_record"]["anyOf"]
