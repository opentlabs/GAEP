"""OpenAPI contract tests."""

from __future__ import annotations


def test_openapi_exposes_transaction_envelope_schema(client) -> None:
    response = client.get("/openapi.json")
    assert response.status_code == 200, response.text
    schema = response.json()
    schemas = schema["components"]["schemas"]
    assert "TransactionResponse" in schemas
    request_schema = schema["paths"]["/transactions"]["post"]["requestBody"]["content"][
        "application/json"
    ]["schema"]
    request_schema_name = request_schema["$ref"].rsplit("/", 1)[-1]
    assert request_schema_name in schemas
    assert request_schema_name.startswith("TransactionEnvelope")
    assert any(name.startswith("TransactionEnvelope") for name in schemas)
    response_schema = schema["paths"]["/transactions"]["post"]["responses"]["200"]["content"][
        "application/json"
    ]["schema"]
    assert response_schema["$ref"].endswith("/TransactionResponse")
    success_examples = schema["paths"]["/transactions"]["post"]["responses"]["200"][
        "content"
    ]["application/json"]["examples"]
    assert "executed" in success_examples
    assert "awaiting_approval" in success_examples
    rejected_examples = schema["paths"]["/transactions"]["post"]["responses"]["403"][
        "content"
    ]["application/json"]["examples"]
    assert "rejected_by_policy" in rejected_examples
