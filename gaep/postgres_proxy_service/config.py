"""Configuration for the standalone PostgreSQL proxy service."""

from __future__ import annotations

import os
from dataclasses import dataclass

from gaep.app.utils.env import env_environment


@dataclass(frozen=True)
class PostgresProxyServiceSettings:
    """Runtime settings for the PostgreSQL proxy service."""

    app_name: str = "GAEP PostgreSQL Proxy"
    postgres_dsn: str | None = None
    postgres_writer_dsn: str | None = None
    allowed_execution_roles: tuple[str, ...] = ("gaep_proxy",)
    api_token: str | None = None
    environment: str = "development"

    @classmethod
    def from_env(cls) -> "PostgresProxyServiceSettings":
        roles = tuple(
            role.strip()
            for role in os.environ.get(
                "GAEP_POSTGRES_ALLOWED_EXECUTION_ROLES", "gaep_proxy"
            ).split(",")
            if role.strip()
        )
        return cls(
            app_name=os.environ.get("GAEP_POSTGRES_PROXY_APP_NAME", cls.app_name),
            postgres_dsn=_clean_optional_env(os.environ.get("GAEP_POSTGRES_PROXY_DSN")),
            postgres_writer_dsn=_clean_optional_env(
                os.environ.get("GAEP_POSTGRES_PROXY_WRITER_DSN")
            ),
            allowed_execution_roles=roles or cls.allowed_execution_roles,
            api_token=_clean_optional_env(os.environ.get("GAEP_POSTGRES_PROXY_TOKEN")),
            environment=env_environment(),
        )


def _clean_optional_env(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None
