"""Regression tests for GAEP_API_TOKENS parsing and role enforcement."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gaep.app.config import Settings, TokenPrincipal, _parse_api_tokens
from gaep.app.main import create_app
from tests.helpers import build_transaction_payload, multi_file_additions_diff


def test_parse_documented_proposer_example() -> None:
    principals = _parse_api_tokens("proposer-token|agent-bot|proposer|api_token")

    assert principals == (
        TokenPrincipal(
            token="proposer-token",
            actor_id="agent-bot",
            roles=("proposer",),
            auth_strength="api_token",
        ),
    )


def test_parse_reviewer_with_sso() -> None:
    principals = _parse_api_tokens("reviewer-token|alice|reviewer|sso")

    assert principals == (
        TokenPrincipal(
            token="reviewer-token",
            actor_id="alice",
            roles=("reviewer",),
            auth_strength="sso",
        ),
    )


def test_parse_multiple_roles_with_default_strength() -> None:
    principals = _parse_api_tokens("t|a|proposer,reviewer")

    assert principals == (
        TokenPrincipal(
            token="t",
            actor_id="a",
            roles=("proposer", "reviewer"),
            auth_strength="api_token",
        ),
    )


def test_parse_normalizes_auth_strength_case() -> None:
    principals = _parse_api_tokens("t|a|reviewer|WebAuthn")

    assert principals == (
        TokenPrincipal(
            token="t",
            actor_id="a",
            roles=("reviewer",),
            auth_strength="webauthn",
        ),
    )


def test_parse_rejects_two_fields_without_leaking_token() -> None:
    with pytest.raises(ValueError) as exc_info:
        _parse_api_tokens("secret-two-fields|alice")

    message = str(exc_info.value)
    assert "roles" in message.lower()
    assert "secret-two-fields" not in message


@pytest.mark.parametrize(
    ("raw_value", "secret_token"),
    [
        ("secret-empty-roles|alice|", "secret-empty-roles"),
        ("secret-comma-roles|alice| , |api_token", "secret-comma-roles"),
    ],
)
def test_parse_rejects_empty_roles_field_without_leaking_token(
    raw_value: str, secret_token: str
) -> None:
    with pytest.raises(ValueError) as exc_info:
        _parse_api_tokens(raw_value)

    message = str(exc_info.value)
    assert "role" in message.lower()
    assert secret_token not in message


@pytest.mark.parametrize(
    ("raw_value", "secret_token"),
    [
        ("secret-bad-strength|alice|reviewer|password", "secret-bad-strength"),
        ("secret-empty-strength|alice|reviewer|", "secret-empty-strength"),
    ],
)
def test_parse_rejects_invalid_auth_strength_without_leaking_token(
    raw_value: str, secret_token: str
) -> None:
    with pytest.raises(ValueError) as exc_info:
        _parse_api_tokens(raw_value)

    message = str(exc_info.value)
    assert "api_token" in message
    assert "sso" in message
    assert "webauthn" in message
    assert secret_token not in message


def test_parse_rejects_duplicate_tokens_without_leaking_token() -> None:
    with pytest.raises(ValueError) as exc_info:
        _parse_api_tokens("secret-dup|alice|proposer;secret-dup|bob|reviewer")

    message = str(exc_info.value)
    assert "duplicate" in message.lower()
    assert "secret-dup" not in message


def test_parse_rejects_five_fields_without_leaking_token() -> None:
    with pytest.raises(ValueError) as exc_info:
        _parse_api_tokens("secret-five|alice|reviewer|sso|extra")

    message = str(exc_info.value)
    assert "3 or 4" in message
    assert "secret-five" not in message


def test_settings_from_env_parses_documented_principals(monkeypatch) -> None:
    monkeypatch.setenv("GAEP_AUTH_ENABLED", "1")
    monkeypatch.setenv(
        "GAEP_API_TOKENS",
        "proposer-token|agent-bot|proposer|api_token;reviewer-token|alice|reviewer|webauthn",
    )

    loaded = Settings.from_env()

    assert loaded.api_tokens == (
        TokenPrincipal(
            token="proposer-token",
            actor_id="agent-bot",
            roles=("proposer",),
            auth_strength="api_token",
        ),
        TokenPrincipal(
            token="reviewer-token",
            actor_id="alice",
            roles=("reviewer",),
            auth_strength="webauthn",
        ),
    )


def test_http_four_field_proposer_token_cannot_approve_transaction(
    settings: Settings, demo_repo: Path
) -> None:
    auth_settings = replace(
        settings,
        auth_enabled=True,
        api_tokens=_parse_api_tokens(
            "proposer-token|agent-bot|proposer|api_token;"
            "reviewer-token|alice|reviewer|webauthn"
        ),
    )
    payload = build_transaction_payload(
        demo_repo,
        multi_file_additions_diff(51),
        idempotency_key="four-field-proposer-auth",
    )

    app = create_app(auth_settings)
    with TestClient(app) as client:
        propose_response = client.post(
            "/transactions",
            json=payload,
            headers={"Authorization": "Bearer proposer-token"},
        )
        assert propose_response.status_code == 200, propose_response.text
        proposed = propose_response.json()
        assert proposed["status"] == "awaiting_approval"

        approve_response = client.post(
            f"/transactions/{proposed['transaction_id']}/approve",
            json={},
            headers={"Authorization": "Bearer proposer-token"},
        )
        assert approve_response.status_code == 403, approve_response.text
        assert approve_response.json()["code"] == "authorization_error"
