"""Application configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class TokenPrincipal:
    """Configured API token principal."""

    token: str
    actor_id: str
    roles: tuple[str, ...]
    auth_strength: str = "api_token"


DEFAULT_REVIEW_SESSION_SECRET = "gaep-review-local-dev-secret"
ALLOWED_AUTH_STRENGTHS: frozenset[str] = frozenset({"api_token", "sso", "webauthn"})


@dataclass(frozen=True)
class Settings:
    """Static runtime settings sourced from the environment."""

    environment: str = os.environ.get("GAEP_ENV", "development")
    database_path: Path = Path(os.environ.get("GAEP_DB_PATH", "gaep.db"))
    repo_allowlist: tuple[Path, ...] = ()
    filesystem_allowlist: tuple[Path, ...] = ()
    protected_branches: tuple[str, ...] = ("main", "master")
    app_name: str = "GAEP"
    policy_version: str = "gaep-policy-v0.1"
    protocol_version: str = "gaep/v0.1"
    policy_provider: str = "local"
    require_signed_policy_bundle: bool = (
        os.environ.get("GAEP_REQUIRE_SIGNED_POLICY_BUNDLE", "0") == "1"
    )
    policy_bundle_path: Path | None = None
    policy_bundle_manifest_path: Path | None = None
    policy_bundle_signing_secret: str | None = None
    auth_enabled: bool = os.environ.get("GAEP_AUTH_ENABLED", "0") == "1"
    api_tokens: tuple[TokenPrincipal, ...] = ()
    external_policy_url: str | None = None
    external_policy_timeout_seconds: float = 5.0
    opa_url: str | None = None
    opa_policy_path: str = "/v1/data/gaep/decision"
    review_session_secret: str = os.environ.get(
        "GAEP_REVIEW_SESSION_SECRET", DEFAULT_REVIEW_SESSION_SECRET
    )
    review_session_ttl_seconds: int = int(
        os.environ.get("GAEP_REVIEW_SESSION_TTL_SECONDS", "28800")
    )
    ledger_signing_enabled: bool = (
        os.environ.get("GAEP_LEDGER_SIGNING_ENABLED", "0") == "1"
    )
    ledger_signing_secret: str | None = None
    ledger_anchor_path: Path | None = None
    ledger_anchor_url: str | None = None
    ledger_anchor_timeout_seconds: float = 5.0
    ledger_anchor_token: str | None = None
    postgres_catalog_path: Path | None = None
    backup_evidence_catalog_path: Path | None = None
    postgres_catalog_max_age_minutes: int = 60
    postgres_discovery_dsn: str | None = None
    postgres_proxy_url: str | None = None
    postgres_proxy_timeout_seconds: float = 10.0
    postgres_proxy_token: str | None = None
    postgres_proxy_dsn: str | None = None
    postgres_bypass_detection_dsn: str | None = None
    postgres_allowed_execution_roles: tuple[str, ...] = ("gaep_proxy",)
    postgres_writer_roles: tuple[str, ...] = ("gaep_writer",)
    postgres_bypass_scan_interval_seconds: float = 0.0
    postgres_lockdown_dsn: str | None = None
    postgres_lockdown_scan_interval_seconds: float = 0.0
    break_glass_enabled: bool = os.environ.get("GAEP_BREAK_GLASS_ENABLED", "0") == "1"
    break_glass_required_approvals: int = 3
    break_glass_ttl_seconds: int = 900
    break_glass_policy_version: str = "gaep-break-glass-v0.1"
    production_approval_auth_strength: str = "api_token"
    break_glass_auth_strength: str = "api_token"
    credential_lease_ttl_seconds: int = 300
    global_kill_switch_enabled: bool = (
        os.environ.get("GAEP_GLOBAL_KILL_SWITCH", "0") == "1"
    )
    proposal_rate_limit_per_minute: int = 0
    execution_rate_limit_per_minute: int = 0
    allow_protected_branch_writes: bool = (
        os.environ.get("GAEP_ALLOW_PROTECTED_BRANCH_WRITES", "0") == "1"
    )
    fail_on_ledger_integrity_error: bool = (
        os.environ.get("GAEP_FAIL_ON_LEDGER_ERROR", "1") == "1"
    )

    @classmethod
    def from_env(cls) -> "Settings":
        allowlist = tuple(
            Path(part).expanduser().resolve()
            for part in os.environ.get("GAEP_REPO_ALLOWLIST", "").split(":")
            if part.strip()
        )
        filesystem_allowlist = tuple(
            Path(part).expanduser().resolve()
            for part in os.environ.get("GAEP_FILESYSTEM_ALLOWLIST", "").split(":")
            if part.strip()
        )
        protected_branches = tuple(
            part.strip()
            for part in os.environ.get("GAEP_PROTECTED_BRANCHES", "main:master").split(":")
            if part.strip()
        )
        database_path = Path(os.environ.get("GAEP_DB_PATH", "gaep.db")).expanduser()
        external_policy_url = _clean_optional_env(os.environ.get("GAEP_EXTERNAL_POLICY_URL"))
        policy_provider = (
            _clean_optional_env(os.environ.get("GAEP_POLICY_PROVIDER"))
            or ("http" if external_policy_url else "local")
        )
        return cls(
            environment=os.environ.get("GAEP_ENV", "development"),
            database_path=database_path,
            repo_allowlist=allowlist,
            filesystem_allowlist=filesystem_allowlist,
            protected_branches=protected_branches,
            app_name=os.environ.get("GAEP_APP_NAME", "GAEP"),
            policy_version=os.environ.get("GAEP_POLICY_VERSION", "gaep-policy-v0.1"),
            protocol_version=os.environ.get("GAEP_PROTOCOL_VERSION", "gaep/v0.1"),
            policy_provider=policy_provider,
            require_signed_policy_bundle=(
                os.environ.get("GAEP_REQUIRE_SIGNED_POLICY_BUNDLE", "0") == "1"
            ),
            policy_bundle_path=(
                Path(bundle_path).expanduser()
                if (
                    bundle_path := _clean_optional_env(
                        os.environ.get("GAEP_POLICY_BUNDLE_PATH")
                    )
                )
                else None
            ),
            policy_bundle_manifest_path=(
                Path(manifest_path).expanduser()
                if (
                    manifest_path := _clean_optional_env(
                        os.environ.get("GAEP_POLICY_BUNDLE_MANIFEST_PATH")
                    )
                )
                else None
            ),
            policy_bundle_signing_secret=_clean_optional_env(
                os.environ.get("GAEP_POLICY_BUNDLE_SIGNING_SECRET")
            ),
            auth_enabled=os.environ.get("GAEP_AUTH_ENABLED", "0") == "1",
            api_tokens=_parse_api_tokens(os.environ.get("GAEP_API_TOKENS", "")),
            external_policy_url=external_policy_url,
            external_policy_timeout_seconds=float(
                os.environ.get("GAEP_EXTERNAL_POLICY_TIMEOUT_SECONDS", "5.0")
            ),
            opa_url=_clean_optional_env(os.environ.get("GAEP_OPA_URL")),
            opa_policy_path=(
                _clean_optional_env(os.environ.get("GAEP_OPA_POLICY_PATH"))
                or "/v1/data/gaep/decision"
            ),
            review_session_secret=os.environ.get(
                "GAEP_REVIEW_SESSION_SECRET", "gaep-review-local-dev-secret"
            ),
            review_session_ttl_seconds=int(
                os.environ.get("GAEP_REVIEW_SESSION_TTL_SECONDS", "28800")
            ),
            ledger_signing_enabled=(
                os.environ.get("GAEP_LEDGER_SIGNING_ENABLED", "0") == "1"
            ),
            ledger_signing_secret=_clean_optional_env(
                os.environ.get("GAEP_LEDGER_SIGNING_SECRET")
            ),
            ledger_anchor_path=(
                Path(anchor_path).expanduser()
                if (anchor_path := _clean_optional_env(os.environ.get("GAEP_LEDGER_ANCHOR_PATH")))
                else None
            ),
            ledger_anchor_url=_clean_optional_env(
                os.environ.get("GAEP_LEDGER_ANCHOR_URL")
            ),
            ledger_anchor_timeout_seconds=float(
                os.environ.get("GAEP_LEDGER_ANCHOR_TIMEOUT_SECONDS", "5.0")
            ),
            ledger_anchor_token=_clean_optional_env(
                os.environ.get("GAEP_LEDGER_ANCHOR_TOKEN")
            ),
            postgres_catalog_path=(
                Path(catalog_path).expanduser()
                if (
                    catalog_path := _clean_optional_env(
                        os.environ.get("GAEP_POSTGRES_CATALOG_PATH")
                    )
                )
                else None
            ),
            backup_evidence_catalog_path=(
                Path(backup_catalog_path).expanduser()
                if (
                    backup_catalog_path := _clean_optional_env(
                        os.environ.get("GAEP_BACKUP_EVIDENCE_CATALOG_PATH")
                    )
                )
                else None
            ),
            postgres_catalog_max_age_minutes=int(
                os.environ.get("GAEP_POSTGRES_CATALOG_MAX_AGE_MINUTES", "60")
            ),
            postgres_discovery_dsn=_clean_optional_env(
                os.environ.get("GAEP_POSTGRES_DISCOVERY_DSN")
            ),
            postgres_proxy_url=_clean_optional_env(
                os.environ.get("GAEP_POSTGRES_PROXY_URL")
            ),
            postgres_proxy_timeout_seconds=float(
                os.environ.get("GAEP_POSTGRES_PROXY_TIMEOUT_SECONDS", "10.0")
            ),
            postgres_proxy_token=_clean_optional_env(
                os.environ.get("GAEP_POSTGRES_PROXY_TOKEN")
            ),
            postgres_proxy_dsn=_clean_optional_env(
                os.environ.get("GAEP_POSTGRES_PROXY_DSN")
            ),
            postgres_bypass_detection_dsn=(
                _clean_optional_env(os.environ.get("GAEP_POSTGRES_BYPASS_DETECTION_DSN"))
                or _clean_optional_env(os.environ.get("GAEP_POSTGRES_DISCOVERY_DSN"))
            ),
            postgres_allowed_execution_roles=_parse_csv_tuple(
                os.environ.get("GAEP_POSTGRES_ALLOWED_EXECUTION_ROLES", "gaep_proxy")
            ),
            postgres_writer_roles=_parse_csv_tuple(
                os.environ.get("GAEP_POSTGRES_WRITER_ROLES", "gaep_writer")
            ),
            postgres_bypass_scan_interval_seconds=float(
                os.environ.get("GAEP_POSTGRES_BYPASS_SCAN_INTERVAL_SECONDS", "0")
            ),
            postgres_lockdown_dsn=(
                _clean_optional_env(os.environ.get("GAEP_POSTGRES_LOCKDOWN_DSN"))
                or _clean_optional_env(os.environ.get("GAEP_POSTGRES_DISCOVERY_DSN"))
            ),
            postgres_lockdown_scan_interval_seconds=float(
                os.environ.get("GAEP_POSTGRES_LOCKDOWN_SCAN_INTERVAL_SECONDS", "0")
            ),
            break_glass_enabled=os.environ.get("GAEP_BREAK_GLASS_ENABLED", "0") == "1",
            break_glass_required_approvals=int(
                os.environ.get("GAEP_BREAK_GLASS_REQUIRED_APPROVALS", "3")
            ),
            break_glass_ttl_seconds=int(
                os.environ.get("GAEP_BREAK_GLASS_TTL_SECONDS", "900")
            ),
            break_glass_policy_version=os.environ.get(
                "GAEP_BREAK_GLASS_POLICY_VERSION",
                "gaep-break-glass-v0.1",
            ),
            production_approval_auth_strength=os.environ.get(
                "GAEP_PRODUCTION_APPROVAL_AUTH_STRENGTH",
                "api_token",
            ),
            break_glass_auth_strength=os.environ.get(
                "GAEP_BREAK_GLASS_AUTH_STRENGTH",
                os.environ.get("GAEP_PRODUCTION_APPROVAL_AUTH_STRENGTH", "api_token"),
            ),
            credential_lease_ttl_seconds=int(
                os.environ.get("GAEP_CREDENTIAL_LEASE_TTL_SECONDS", "300")
            ),
            global_kill_switch_enabled=(
                os.environ.get("GAEP_GLOBAL_KILL_SWITCH", "0") == "1"
            ),
            proposal_rate_limit_per_minute=int(
                os.environ.get("GAEP_PROPOSAL_RATE_LIMIT_PER_MINUTE", "0")
            ),
            execution_rate_limit_per_minute=int(
                os.environ.get("GAEP_EXECUTION_RATE_LIMIT_PER_MINUTE", "0")
            ),
            allow_protected_branch_writes=(
                os.environ.get("GAEP_ALLOW_PROTECTED_BRANCH_WRITES", "0") == "1"
            ),
            fail_on_ledger_integrity_error=(
                os.environ.get("GAEP_FAIL_ON_LEDGER_ERROR", "1") == "1"
            ),
        )


def _clean_optional_env(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _parse_api_tokens(raw_value: str) -> tuple[TokenPrincipal, ...]:
    principals: list[TokenPrincipal] = []
    seen_tokens: set[str] = set()
    for raw_entry in raw_value.split(";"):
        entry = raw_entry.strip()
        if not entry:
            continue
        parts = [part.strip() for part in entry.split("|")]
        if len(parts) == 2:
            raise ValueError(
                "GAEP_API_TOKENS entries require a roles field: "
                "token|actor_id|role1,role2[|auth_strength]"
            )
        if len(parts) not in (3, 4):
            raise ValueError(
                "GAEP_API_TOKENS entries must have 3 or 4 fields: "
                "token|actor_id|role1,role2[|auth_strength]"
            )
        token, actor_id, raw_roles = parts[0], parts[1], parts[2]
        if not token or not actor_id:
            raise ValueError("GAEP_API_TOKENS entries require token and actor_id")
        if token in seen_tokens:
            raise ValueError("GAEP_API_TOKENS contains duplicate token entries")
        seen_tokens.add(token)
        roles = tuple(role.strip() for role in raw_roles.split(",") if role.strip())
        if not roles:
            raise ValueError("GAEP_API_TOKENS entries must include at least one role")
        if len(parts) == 4:
            auth_strength = parts[3].strip().lower()
            if auth_strength not in ALLOWED_AUTH_STRENGTHS:
                allowed = ", ".join(sorted(ALLOWED_AUTH_STRENGTHS))
                raise ValueError(
                    f"GAEP_API_TOKENS auth_strength must be one of: {allowed}"
                )
        else:
            auth_strength = "api_token"
        principals.append(
            TokenPrincipal(
                token=token,
                actor_id=actor_id,
                roles=roles,
                auth_strength=auth_strength,
            )
        )
    return tuple(principals)


def _parse_csv_tuple(raw_value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in raw_value.split(",") if part.strip())
