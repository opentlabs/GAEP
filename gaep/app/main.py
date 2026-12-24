"""FastAPI application entrypoint."""

from __future__ import annotations

import asyncio
import logging
import secrets
from logging import INFO
from uuid import uuid4
from contextlib import asynccontextmanager
from typing import cast

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, JSONResponse
from pydantic import ValidationError as PydanticValidationError

from gaep import __version__
from gaep.app.api.audit import router as audit_router
from gaep.app.api.review import router as review_router
from gaep.app.api.transactions import router as transactions_router
from gaep.app.auth import website_refusal
from gaep.app.config import (
    DEFAULT_REVIEW_SESSION_SECRET,
    Settings,
    is_placeholder_secret,
)
from gaep.app.errors import (
    AuthorizationError,
    GAEPError,
    LedgerIntegrityError,
    status_code_for_error,
)
from gaep.app.models.api import ErrorResponse, ValidationErrorResponse
from gaep.app.observability import (
    MetricsCollector,
    bind_request_id,
    log_event,
    reset_request_id,
)
from gaep.app.services.policy_bundle import verify_required_policy_bundle
from gaep.app.services.production_readiness import assert_production_ready
from gaep.app.services.transaction_service import TransactionService

LOGGER = logging.getLogger(__name__)
REQUEST_ID_HEADER = "X-Request-ID"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI app."""

    app_settings = settings or Settings.from_env()
    assert_production_ready(app_settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = app_settings
        app.state.metrics = MetricsCollector()
        app.state.review_session_key = _review_session_key(app_settings)
        if not app_settings.auth_enabled:
            LOGGER.warning(
                "GAEP is running without login: anyone who can reach this server, "
                "including an agent, can approve and undo changes. Set "
                "GAEP_AUTH_ENABLED=1 to require tokens."
            )
        app.state.policy_bundle = verify_required_policy_bundle(app_settings)
        bypass_scanner_task: asyncio.Task[None] | None = None
        lockdown_scanner_task: asyncio.Task[None] | None = None
        try:
            app.state.transaction_service = TransactionService(
                app_settings, metrics=app.state.metrics
            )
        except LedgerIntegrityError:
            if app_settings.fail_on_ledger_integrity_error:
                raise
            app.state.transaction_service = TransactionService(
                app_settings,
                verify_ledger=False,
                metrics=app.state.metrics,
            )
        if app_settings.postgres_bypass_scan_interval_seconds > 0:
            bypass_scanner_task = asyncio.create_task(_postgres_bypass_scanner_loop(app))
        if app_settings.postgres_lockdown_scan_interval_seconds > 0:
            lockdown_scanner_task = asyncio.create_task(
                _postgres_lockdown_scanner_loop(app)
            )
        try:
            yield
        finally:
            for task in (bypass_scanner_task, lockdown_scanner_task):
                if task is None:
                    continue
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

    app = FastAPI(title="GAEP", version=__version__, lifespan=lifespan)

    @app.middleware("http")
    async def request_observability_middleware(request: Request, call_next):
        request_id = _resolve_request_id(request)
        request.state.request_id = request_id
        token = bind_request_id(request_id)
        metrics = cast(MetricsCollector, request.app.state.metrics)
        started_at = metrics.mark_request_started()
        refusal = None if app_settings.auth_enabled else website_refusal(request)
        try:
            response = (
                _error_response(AuthorizationError(refusal))
                if refusal
                else await call_next(request)
            )
        except Exception as exc:
            route = _route_label(request)
            duration_ms = metrics.observe_http_request(
                method=request.method,
                route=route,
                status_code=500,
                started_at=started_at,
            )
            log_event(
                "http_request_failed",
                level=INFO,
                method=request.method,
                path=request.url.path,
                route=route,
                status_code=500,
                duration_ms=duration_ms,
                error_type=type(exc).__name__,
            )
            reset_request_id(token)
            raise
        route = _route_label(request)
        duration_ms = metrics.observe_http_request(
            method=request.method,
            route=route,
            status_code=response.status_code,
            started_at=started_at,
        )
        response.headers[REQUEST_ID_HEADER] = request_id
        log_event(
            "http_request_completed",
            level=INFO,
            method=request.method,
            path=request.url.path,
            route=route,
            status_code=response.status_code,
            duration_ms=duration_ms,
        )
        reset_request_id(token)
        return response

    app.include_router(transactions_router)
    app.include_router(review_router)
    app.include_router(audit_router)

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse(url="/review", status_code=307)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/metrics")
    def metrics(request: Request) -> dict[str, object]:
        return cast(MetricsCollector, request.app.state.metrics).snapshot()

    @app.exception_handler(GAEPError)
    async def gaep_error_handler(_: Request, exc: GAEPError) -> JSONResponse:
        return _error_response(exc)

    @app.exception_handler(PydanticValidationError)
    async def pydantic_error_handler(
        _: Request, exc: PydanticValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content=ValidationErrorResponse(
                code="validation_error",
                message="request validation failed",
                details=exc.errors(),
            ).model_dump(mode="json"),
        )

    return app


def _review_session_key(settings: Settings) -> bytes:
    """Return the key that signs reviewer sessions.

    Anyone who knows the key can sign in as a reviewer, so a missing, default or
    example secret is replaced by a random one. Sessions then end on a restart.
    """

    secret = settings.review_session_secret.strip()
    if secret not in ("", DEFAULT_REVIEW_SESSION_SECRET) and not is_placeholder_secret(
        secret
    ):
        return secret.encode()
    if settings.auth_enabled:
        LOGGER.warning(
            "GAEP_REVIEW_SESSION_SECRET is not set to a secret of your own: "
            "reviewers must sign in again after each restart."
        )
    return secrets.token_bytes(32)


def _error_response(error: GAEPError) -> JSONResponse:
    return JSONResponse(
        status_code=status_code_for_error(error),
        content=ErrorResponse(**error.to_dict()).model_dump(mode="json"),
        headers=(
            {"WWW-Authenticate": "Bearer"}
            if error.code == "authentication_error"
            else None
        ),
    )


def _resolve_request_id(request: Request) -> str:
    incoming = (request.headers.get(REQUEST_ID_HEADER) or "").strip()
    if incoming and len(incoming) <= 128 and "\n" not in incoming and "\r" not in incoming:
        return incoming
    return str(uuid4())


def _route_label(request: Request) -> str:
    route = request.scope.get("route")
    return getattr(route, "path", request.url.path)


async def _postgres_lockdown_scanner_loop(app: FastAPI) -> None:
    settings = cast(Settings, app.state.settings)
    interval = settings.postgres_lockdown_scan_interval_seconds
    while True:
        await asyncio.sleep(interval)
        try:
            await asyncio.to_thread(
                app.state.transaction_service.verify_postgres_lockdown
            )
        except Exception as error:
            cast(MetricsCollector, app.state.metrics).record_operation(
                "postgres_lockdown.background_scan",
                "failure",
            )
            log_event(
                "postgres_lockdown_background_scan_failed",
                error_type=type(error).__name__,
            )
        else:
            cast(MetricsCollector, app.state.metrics).record_operation(
                "postgres_lockdown.background_scan",
                "success",
            )


async def _postgres_bypass_scanner_loop(app: FastAPI) -> None:
    settings = cast(Settings, app.state.settings)
    interval = settings.postgres_bypass_scan_interval_seconds
    while True:
        await asyncio.sleep(interval)
        try:
            await asyncio.to_thread(
                app.state.transaction_service.scan_postgres_bypass_alerts
            )
        except Exception as error:
            cast(MetricsCollector, app.state.metrics).record_operation(
                "postgres_bypass.background_scan",
                "failure",
            )
            log_event(
                "postgres_bypass_background_scan_failed",
                error_type=type(error).__name__,
            )
        else:
            cast(MetricsCollector, app.state.metrics).record_operation(
                "postgres_bypass.background_scan",
                "success",
            )


app = create_app()
