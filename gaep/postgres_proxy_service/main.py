"""FastAPI entrypoint for the standalone PostgreSQL statement proxy."""

from __future__ import annotations

from contextlib import asynccontextmanager
import hmac
import logging

from fastapi import Depends, FastAPI, HTTPException, Request

from gaep import __version__
from gaep.app.errors import ExecutionError, status_code_for_error
from gaep.app.services.postgres_proxy import (
    PostgresProxyExecuteRequest,
    PostgresProxyExecuteResponse,
    PostgresStatementProxy,
    PsycopgStatementExecutor,
)
from gaep.app.utils.env import is_production
from gaep.postgres_proxy_service.config import PostgresProxyServiceSettings

LOGGER = logging.getLogger(__name__)


def create_app(settings: PostgresProxyServiceSettings | None = None) -> FastAPI:
    """Create and configure the PostgreSQL proxy service."""

    app_settings = settings or PostgresProxyServiceSettings.from_env()
    if app_settings.postgres_dsn and not app_settings.api_token:
        raise RuntimeError(
            "GAEP_POSTGRES_PROXY_TOKEN must be set when "
            "GAEP_POSTGRES_PROXY_DSN is configured"
        )
    if not app_settings.postgres_dsn and (
        app_settings.postgres_writer_dsn or is_production(app_settings.environment)
    ):
        raise RuntimeError(
            "GAEP_POSTGRES_PROXY_DSN must be set in production, or when "
            "GAEP_POSTGRES_PROXY_WRITER_DSN is: without it the proxy runs no SQL"
        )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if not app_settings.api_token:
            LOGGER.warning(
                "GAEP PostgreSQL proxy starting in reference mode, which runs no SQL, without "
                "GAEP_POSTGRES_PROXY_TOKEN; requests will not be authenticated"
            )
        app.state.settings = app_settings
        app.state.proxy = PostgresStatementProxy()
        if app_settings.postgres_dsn and not app_settings.postgres_writer_dsn:
            LOGGER.warning(
                "GAEP_POSTGRES_PROXY_WRITER_DSN is not set; the proxy will refuse "
                "non-destructive writes, because running them as the allowlisted "
                "proxy role would let SQL inside them unlock the lockdown guards"
            )
        app.state.statement_executor = (
            PsycopgStatementExecutor(
                app_settings.postgres_dsn,
                writer_dsn=app_settings.postgres_writer_dsn,
                allowed_execution_roles=app_settings.allowed_execution_roles,
            )
            if app_settings.postgres_dsn
            else None
        )
        yield

    app = FastAPI(title=app_settings.app_name, version=__version__, lifespan=lifespan)

    @app.get("/health")
    def health(request: Request) -> dict[str, str]:
        executor = request.app.state.statement_executor
        return {
            "status": "ok",
            "execution_mode": "psycopg" if executor is not None else "reference",
        }

    @app.post("/execute", response_model=PostgresProxyExecuteResponse)
    def execute(
        payload: PostgresProxyExecuteRequest,
        request: Request,
        _: None = Depends(_require_proxy_auth),
    ) -> PostgresProxyExecuteResponse:
        proxy: PostgresStatementProxy = request.app.state.proxy
        statement_executor = request.app.state.statement_executor
        current_structural_fingerprint = payload.current_structural_fingerprint
        try:
            if statement_executor is not None:
                current_structural_fingerprint = (
                    statement_executor.current_structural_fingerprint(
                        payload.lease.preflight_result
                    )
                )
            result = proxy.execute(
                lease=payload.lease,
                approved_statement_hashes=payload.approved_statement_hashes,
                requested_statements=payload.requested_statements,
                current_structural_fingerprint=current_structural_fingerprint,
                approved_structural_fingerprint=payload.approved_structural_fingerprint,
                statement_executor=statement_executor,
            )
        except ExecutionError as error:
            raise HTTPException(
                status_code=status_code_for_error(error),
                detail=error.to_dict(),
            ) from error
        return PostgresProxyExecuteResponse(
            proxy_session_id=result.proxy_session_id,
            status=result.status,
            executed_statement_hashes=result.executed_statement_hashes,
            details=result.details,
        )

    return app


def _require_proxy_auth(request: Request) -> None:
    settings: PostgresProxyServiceSettings = request.app.state.settings
    expected_token = settings.api_token
    if not expected_token:
        return
    header_value = request.headers.get("Authorization", "")
    scheme, _, token = header_value.partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(
        token.encode("utf-8"), expected_token.encode("utf-8")
    ):
        raise HTTPException(
            status_code=401,
            detail="invalid postgres proxy token",
            headers={"WWW-Authenticate": "Bearer"},
        )


app = create_app()
