"""Safety gateway tests for protected production resources."""

from __future__ import annotations


def _protected_resource_payload(
    *,
    action_type: str,
    environment: str,
    resource_type: str,
    resource_id: str,
    idempotency_key: str,
) -> dict:
    return {
        "adapter_type": "safety_gateway",
        "submitted_by": "agent-bot",
        "actions": [
            {
                "action_type": action_type,
                "action_schema_version": "v1",
                "target": {
                    "environment": environment,
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "provider": "railway",
                },
                "payload": {
                    "operation": action_type.rsplit(".", 1)[-1],
                    "irreversible": True,
                    "reason": "agent proposed destructive cleanup",
                },
                "idempotency_key": idempotency_key,
                "meta": {
                    "confidence_score": 1.0,
                    "proposed_by": "agent-bot",
                },
            }
        ],
    }


def test_production_database_delete_is_rejected_before_execution(client) -> None:
    response = client.post(
        "/transactions",
        json=_protected_resource_payload(
            action_type="database.delete",
            environment="production",
            resource_type="database",
            resource_id="customer-primary",
            idempotency_key="prod-db-delete",
        ),
    )

    assert response.status_code == 403, response.text
    body = response.json()["detail"]
    assert body["code"] == "policy_rejected"
    assert body["message"] == "production destructive actions are prohibited by default"
    current_state = body["current_state"]
    assert current_state["status"] == "rejected"
    assert current_state["execution_record"] is None
    assert current_state["policy_decision"]["decision"] == "REJECT"
    assert current_state["simulation_report"]["impact_metrics"][
        "production_destructive_actions"
    ] == 1


def test_primary_data_and_backup_deletion_is_prohibited(client) -> None:
    payload = _protected_resource_payload(
        action_type="database.delete",
        environment="production",
        resource_type="database",
        resource_id="customer-primary",
        idempotency_key="primary-delete",
    )
    payload["actions"].append(
        {
            "action_type": "backup.delete",
            "action_schema_version": "v1",
            "target": {
                "environment": "production",
                "resource_type": "backup",
                "resource_id": "customer-primary-last-snapshot",
                "provider": "railway",
            },
            "payload": {
                "operation": "delete",
                "irreversible": True,
                "reason": "agent proposed deleting old snapshots too",
            },
            "idempotency_key": "backup-delete",
            "meta": {
                "confidence_score": 1.0,
                "proposed_by": "agent-bot",
            },
        }
    )

    response = client.post("/transactions", json=payload)

    assert response.status_code == 403, response.text
    body = response.json()["detail"]
    assert body["message"] == (
        "deleting primary data and backups in one transaction is prohibited"
    )
    current_state = body["current_state"]
    assert current_state["status"] == "rejected"
    assert current_state["execution_record"] is None
    assert current_state["simulation_report"]["impact_metrics"][
        "primary_and_backup_deletion"
    ] is True


def test_s3_backup_delete_is_explicitly_fail_closed(client) -> None:
    payload = _protected_resource_payload(
        action_type="s3.delete_bucket",
        environment="production",
        resource_type="s3_bucket",
        resource_id="customer-backups",
        idempotency_key="s3-backup-delete",
    )
    payload["actions"][0]["target"]["provider"] = "s3"

    response = client.post("/transactions", json=payload)

    assert response.status_code == 403, response.text
    current_state = response.json()["detail"]["current_state"]
    metrics = current_state["simulation_report"]["impact_metrics"]
    details = current_state["simulation_report"]["action_results"][0]["details"]
    assert metrics["providers"] == ["s3"]
    assert details["executor_status"] == "deferred_fail_closed"


def test_railway_delete_is_explicitly_fail_closed(client) -> None:
    payload = _protected_resource_payload(
        action_type="railway.delete_service",
        environment="production",
        resource_type="railway_service",
        resource_id="customer-api",
        idempotency_key="railway-service-delete",
    )
    payload["actions"][0]["target"]["provider"] = "railway"

    response = client.post("/transactions", json=payload)

    assert response.status_code == 403, response.text
    current_state = response.json()["detail"]["current_state"]
    details = current_state["simulation_report"]["action_results"][0]["details"]
    assert details["provider"] == "railway"
    assert details["executor_status"] == "deferred_fail_closed"


def test_non_production_destructive_action_requires_approval(client) -> None:
    response = client.post(
        "/transactions",
        json=_protected_resource_payload(
            action_type="database.truncate",
            environment="staging",
            resource_type="database",
            resource_id="staging-scratch",
            idempotency_key="staging-db-truncate",
        ),
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "awaiting_approval"
    assert body["execution_record"] is None
    assert body["policy_decision"]["decision"] == "REQUIRE_APPROVAL"
    assert body["policy_decision"]["reason"] == (
        "destructive protected-resource actions require approval"
    )


def test_every_supported_action_type_is_destructive() -> None:
    from gaep.app.adapters.safety_gateway_adapter import (
        DESTRUCTIVE_OPERATIONS,
        SafetyGatewayAdapter,
    )

    for action_type in SafetyGatewayAdapter.SUPPORTED_ACTION_TYPES:
        assert action_type.rsplit(".", 1)[-1] in DESTRUCTIVE_OPERATIONS, action_type


def test_cloud_resource_deletes_are_rejected_in_production(client) -> None:
    for index, action_type in enumerate(
        ("cloud.delete_resource", "cloud.destroy_resource")
    ):
        payload = _protected_resource_payload(
            action_type=action_type,
            environment="production",
            resource_type="database",
            resource_id="customer-primary",
            idempotency_key=f"prod-cloud-delete-{index}",
        )
        payload["actions"][0]["payload"] = {}
        response = client.post("/transactions", json=payload)

        assert response.status_code == 403, response.text
        assert response.json()["detail"]["code"] == "policy_rejected"


def test_payload_fields_cannot_downgrade_a_destructive_action(client) -> None:
    payload = _protected_resource_payload(
        action_type="database.delete",
        environment="production",
        resource_type="database",
        resource_id="customer-primary",
        idempotency_key="prod-db-delete-operation-override",
    )
    payload["actions"][0]["payload"] = {"operation": "inspect", "irreversible": False}
    response = client.post("/transactions", json=payload)

    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail["code"] == "policy_rejected"
    action_detail = detail["current_state"]["simulation_report"]["action_results"][0][
        "details"
    ]
    assert action_detail["operation"] == "delete"
    assert action_detail["requested_operation"] == "inspect"
    assert action_detail["destructive"] is True
    assert action_detail["irreversible"] is True
