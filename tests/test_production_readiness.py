"""GAEP_ENV=production fail-closed startup validation tests."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from gaep.app.config import DEFAULT_REVIEW_SESSION_SECRET, TokenPrincipal
from gaep.app.errors import ProductionReadinessError
from gaep.app.main import create_app
from gaep.app.services.production_readiness import (
    assert_production_ready,
    collect_production_violations,
)


def _production_ready_settings(settings, tmp_path: Path):
    return replace(
        settings,
        environment="production",
        auth_enabled=True,
        api_tokens=(
            TokenPrincipal(
                token="secret-token",
                actor_id="ops",
                roles=("admin",),
                auth_strength="sso",
            ),
        ),
        review_session_secret="prod-review-session-secret-0123456789abcdef",
        require_signed_policy_bundle=True,
        policy_bundle_signing_secret="prod-policy-bundle-secret-0123456789abcdef",
        ledger_signing_enabled=True,
        ledger_signing_secret="prod-ledger-signing-secret-0123456789abcdef",
        ledger_anchor_path=tmp_path / "anchor.jsonl",
        fail_on_ledger_integrity_error=True,
        proposal_rate_limit_per_minute=60,
        execution_rate_limit_per_minute=30,
        production_approval_auth_strength="sso",
    )


def test_development_settings_are_not_validated(settings) -> None:
    assert_production_ready(settings)


def test_default_settings_fail_production_validation(settings) -> None:
    production_settings = replace(settings, environment="production")
    violations = collect_production_violations(production_settings)
    assert any("GAEP_AUTH_ENABLED" in violation for violation in violations)
    assert any("GAEP_REVIEW_SESSION_SECRET" in violation for violation in violations)
    assert any(
        "GAEP_REQUIRE_SIGNED_POLICY_BUNDLE" in violation for violation in violations
    )
    assert any("GAEP_LEDGER_SIGNING_ENABLED" in violation for violation in violations)
    assert any("anchoring" in violation for violation in violations)
    assert any("RATE_LIMIT" in violation for violation in violations)
    assert any("AUTH_STRENGTH" in violation for violation in violations)
    with pytest.raises(ProductionReadinessError):
        assert_production_ready(production_settings)


def test_fully_configured_production_settings_pass(settings, tmp_path) -> None:
    production_settings = _production_ready_settings(settings, tmp_path)
    assert collect_production_violations(production_settings) == []
    assert_production_ready(production_settings)


def test_production_refuses_an_allowlist_that_allows_everything(
    settings, tmp_path
) -> None:
    production_settings = _production_ready_settings(settings, tmp_path)
    unset = replace(production_settings, repo_allowlist=(), filesystem_allowlist=())
    assert collect_production_violations(unset) == []

    root = Path(tmp_path.anchor)
    open_settings = replace(
        production_settings,
        repo_allowlist=(tmp_path, root),
        filesystem_allowlist=(root,),
    )
    assert collect_production_violations(open_settings) == [
        "GAEP_REPO_ALLOWLIST must not allow the whole disk in production",
        "GAEP_FILESYSTEM_ALLOWLIST must not allow the whole disk in production",
    ]


def test_production_needs_a_proxy_to_run_sql(settings, tmp_path) -> None:
    production_settings = replace(
        _production_ready_settings(settings, tmp_path),
        postgres_catalog_path=tmp_path / "catalog.json",
    )
    violations = collect_production_violations(production_settings)
    assert len(violations) == 1
    assert "GAEP_POSTGRES_PROXY_URL must be set" in violations[0]
    connected = replace(production_settings, postgres_proxy_url="http://proxy:8183")
    assert collect_production_violations(connected) == []


def test_create_app_refuses_misconfigured_production(settings) -> None:
    with pytest.raises(ProductionReadinessError) as exc_info:
        create_app(replace(settings, environment="production"))
    assert exc_info.value.details is not None
    assert exc_info.value.details["violations"]


@pytest.mark.parametrize(
    ("field_name", "env_var"),
    [
        ("review_session_secret", "GAEP_REVIEW_SESSION_SECRET"),
        ("ledger_signing_secret", "GAEP_LEDGER_SIGNING_SECRET"),
        ("policy_bundle_signing_secret", "GAEP_POLICY_BUNDLE_SIGNING_SECRET"),
    ],
)
@pytest.mark.parametrize(
    "bad_secret",
    [
        DEFAULT_REVIEW_SESSION_SECRET,
        "change-me-for-shared-deployments",
        "CHANGE-ME-01234567890123456789012345",
        "replace-this-for-shared-deployments",
        "Replace-This-012345678901234567890123",
        "short-secret-value-under-32",
        "a" * 31,
    ],
)
def test_production_mode_rejects_weak_or_placeholder_secrets(
    settings, tmp_path, field_name: str, env_var: str, bad_secret: str
) -> None:
    production_settings = replace(
        _production_ready_settings(settings, tmp_path),
        **{field_name: bad_secret},
    )

    violations = collect_production_violations(production_settings)

    assert any(env_var in violation for violation in violations)
    assert all(bad_secret not in violation for violation in violations)
    with pytest.raises(ProductionReadinessError):
        assert_production_ready(production_settings)


def test_production_mode_accepts_32_char_secrets(settings, tmp_path) -> None:
    production_settings = replace(
        _production_ready_settings(settings, tmp_path),
        review_session_secret="r" * 32,
        ledger_signing_secret="l" * 32,
        policy_bundle_signing_secret="p" * 32,
    )

    assert collect_production_violations(production_settings) == []
    assert_production_ready(production_settings)


def test_production_mode_requires_strong_break_glass_settings(
    settings, tmp_path
) -> None:
    ready = _production_ready_settings(settings, tmp_path)

    weak = replace(
        ready,
        break_glass_enabled=True,
        break_glass_auth_strength="api_token",
        break_glass_required_approvals=1,
    )
    violations = collect_production_violations(weak)
    assert any("GAEP_BREAK_GLASS_AUTH_STRENGTH" in item for item in violations)
    assert any("GAEP_BREAK_GLASS_REQUIRED_APPROVALS" in item for item in violations)

    two_approvals = replace(
        ready,
        break_glass_enabled=True,
        break_glass_auth_strength="webauthn",
        break_glass_required_approvals=2,
    )
    assert any(
        "GAEP_BREAK_GLASS_REQUIRED_APPROVALS" in item
        for item in collect_production_violations(two_approvals)
    )

    strong = replace(
        ready,
        break_glass_enabled=True,
        break_glass_auth_strength="webauthn",
        break_glass_required_approvals=3,
    )
    assert collect_production_violations(strong) == []

    disabled = replace(
        ready,
        break_glass_enabled=False,
        break_glass_auth_strength="api_token",
        break_glass_required_approvals=1,
    )
    assert collect_production_violations(disabled) == []
