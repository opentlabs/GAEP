"""Fail-closed startup validation for production deployments."""

from __future__ import annotations

from gaep.app.config import (
    DEFAULT_REVIEW_SESSION_SECRET,
    Settings,
    is_placeholder_secret,
)
from gaep.app.errors import ProductionReadinessError
from gaep.app.utils.env import is_production

MIN_PRODUCTION_SECRET_LENGTH = 32
_STRONG_APPROVAL_AUTH_STRENGTHS = {"sso", "webauthn"}
_MIN_BREAK_GLASS_APPROVALS = 3


def _validate_production_secret(env_var: str, value: str | None) -> list[str]:
    if not value or not value.strip():
        return [f"{env_var} must be set in production"]
    if value == DEFAULT_REVIEW_SESSION_SECRET:
        return [f"{env_var} must be set to a non-default secret"]
    violations: list[str] = []
    if is_placeholder_secret(value):
        violations.append(
            f"{env_var} must not contain a placeholder value in production"
        )
    if len(value) < MIN_PRODUCTION_SECRET_LENGTH:
        violations.append(
            f"{env_var} must be at least {MIN_PRODUCTION_SECRET_LENGTH} characters in production"
        )
    return violations


def assert_production_ready(settings: Settings) -> None:
    """Refuse to start a production GAEP instance with safety controls disabled.

    In every other environment the flags below are opt-in, so local development
    requires no extra configuration. GAEP_ENV=production inverts that: each
    control must be explicitly configured or the service does not boot.
    """

    if not is_production(settings.environment):
        return
    violations = collect_production_violations(settings)
    if violations:
        raise ProductionReadinessError(
            "GAEP_ENV=production requires fail-closed configuration; "
            "refusing to start",
            details={"violations": violations},
        )


def collect_production_violations(settings: Settings) -> list[str]:
    violations: list[str] = []
    if not settings.auth_enabled:
        violations.append("GAEP_AUTH_ENABLED must be 1 in production")
    if settings.auth_enabled and not settings.api_tokens:
        violations.append("GAEP_API_TOKENS must define at least one principal")
    violations.extend(
        _validate_production_secret(
            "GAEP_REVIEW_SESSION_SECRET", settings.review_session_secret
        )
    )
    if not settings.require_signed_policy_bundle:
        violations.append("GAEP_REQUIRE_SIGNED_POLICY_BUNDLE must be 1 in production")
    else:
        violations.extend(
            _validate_production_secret(
                "GAEP_POLICY_BUNDLE_SIGNING_SECRET",
                settings.policy_bundle_signing_secret,
            )
        )
    if not settings.ledger_signing_enabled:
        violations.append("GAEP_LEDGER_SIGNING_ENABLED must be 1 in production")
    if settings.ledger_signing_enabled:
        violations.extend(
            _validate_production_secret(
                "GAEP_LEDGER_SIGNING_SECRET", settings.ledger_signing_secret
            )
        )
    if settings.ledger_anchor_path is None and settings.ledger_anchor_url is None:
        violations.append(
            "ledger anchoring must be configured via GAEP_LEDGER_ANCHOR_PATH "
            "or GAEP_LEDGER_ANCHOR_URL"
        )
    if not settings.fail_on_ledger_integrity_error:
        violations.append("GAEP_FAIL_ON_LEDGER_ERROR must be 1 in production")
    if settings.proposal_rate_limit_per_minute <= 0:
        violations.append(
            "GAEP_PROPOSAL_RATE_LIMIT_PER_MINUTE must be greater than 0"
        )
    if settings.execution_rate_limit_per_minute <= 0:
        violations.append(
            "GAEP_EXECUTION_RATE_LIMIT_PER_MINUTE must be greater than 0"
        )
    if (
        settings.production_approval_auth_strength.strip().lower()
        not in _STRONG_APPROVAL_AUTH_STRENGTHS
    ):
        violations.append(
            "GAEP_PRODUCTION_APPROVAL_AUTH_STRENGTH must be sso or webauthn"
        )
    for env_var, allowlist in (
        ("GAEP_REPO_ALLOWLIST", settings.repo_allowlist),
        ("GAEP_FILESYSTEM_ALLOWLIST", settings.filesystem_allowlist),
    ):
        # Without an allowlist the adapter refuses every change, so only a list
        # that allows everything needs a check here.
        if any(path == path.parent for path in allowlist):
            violations.append(f"{env_var} must not allow the whole disk in production")
    if settings.postgres_catalog_path and not settings.postgres_proxy_url:
        violations.append(
            "GAEP_POSTGRES_PROXY_URL must be set in production when "
            "GAEP_POSTGRES_CATALOG_PATH is set; without it GAEP runs no SQL"
        )
    if settings.break_glass_enabled:
        if (
            settings.break_glass_auth_strength.strip().lower()
            not in _STRONG_APPROVAL_AUTH_STRENGTHS
        ):
            violations.append(
                "GAEP_BREAK_GLASS_AUTH_STRENGTH must be sso or webauthn when "
                "break-glass is enabled"
            )
        if settings.break_glass_required_approvals < _MIN_BREAK_GLASS_APPROVALS:
            violations.append(
                "GAEP_BREAK_GLASS_REQUIRED_APPROVALS must be at least "
                f"{_MIN_BREAK_GLASS_APPROVALS} when break-glass is enabled, a "
                "stronger quorum than the two-person production approval"
            )
    return violations
