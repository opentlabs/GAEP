"""FastAPI entrypoint for the reference HTTP anchor service."""

from __future__ import annotations

from contextlib import asynccontextmanager
import hmac
import logging

from fastapi import Depends, FastAPI, HTTPException, Request, status

from gaep import __version__
from gaep.anchor_service.config import AnchorServiceSettings
from gaep.app.errors import ProductionReadinessError
from gaep.app.services.anchor_store import FileAnchorStore, LedgerAnchorRecord
from gaep.app.utils.env import is_production

LOGGER = logging.getLogger(__name__)


def create_app(settings: AnchorServiceSettings | None = None) -> FastAPI:
    """Create and configure the anchor service app."""

    app_settings = settings or AnchorServiceSettings.from_env()
    if (
        is_production(app_settings.environment)
        and not app_settings.api_token
    ):
        raise ProductionReadinessError(
            "GAEP_ENV=production requires GAEP_ANCHOR_API_TOKEN to be set",
            details={
                "violations": [
                    "GAEP_ANCHOR_API_TOKEN must be set when GAEP_ENV=production"
                ]
            },
        )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if not app_settings.api_token:
            LOGGER.warning(
                "GAEP anchor service starting without GAEP_ANCHOR_API_TOKEN; "
                "requests will not be authenticated"
            )
        app.state.settings = app_settings
        app.state.anchor_store = FileAnchorStore(app_settings.log_path)
        yield

    app = FastAPI(title=app_settings.app_name, version=__version__, lifespan=lifespan)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/anchor", status_code=status.HTTP_201_CREATED)
    def create_anchor(
        anchor: LedgerAnchorRecord,
        request: Request,
        _: None = Depends(_require_anchor_auth),
    ) -> LedgerAnchorRecord:
        store: FileAnchorStore = request.app.state.anchor_store
        return store.append_record(anchor)

    @app.get("/anchor")
    def get_latest_anchor(
        request: Request,
        _: None = Depends(_require_anchor_auth),
    ) -> LedgerAnchorRecord:
        store: FileAnchorStore = request.app.state.anchor_store
        anchor = store.latest()
        if anchor is None:
            raise HTTPException(status_code=404, detail="anchor not found")
        return anchor

    return app


def _require_anchor_auth(request: Request) -> None:
    settings: AnchorServiceSettings = request.app.state.settings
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
            detail="invalid anchor service token",
            headers={"WWW-Authenticate": "Bearer"},
        )


app = create_app()
