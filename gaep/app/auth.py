"""Authentication and authorization helpers."""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from ipaddress import ip_address
from typing import Annotated, Optional

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from gaep.app.config import Settings
from gaep.app.errors import AuthenticationError, AuthorizationError, ValidationError
from gaep.app.models.auth import AuthenticatedActor

bearer_scheme = HTTPBearer(auto_error=False)

_HOST_HEADER = re.compile(r"(\[(?P<ipv6>[0-9a-f:.]+)\]|(?P<name>[a-z0-9._-]+))(:[0-9]+)?")
# Names that no public website can have.
_PRIVATE_NAME_SUFFIXES = (".localhost", ".local", ".internal", ".test", ".home.arpa")


def _settings_from_request(request: Request) -> Settings:
    return request.app.state.settings


def authenticate_token(settings: Settings, token: str) -> AuthenticatedActor | None:
    """Return the actor associated with a configured API token."""

    for principal in settings.api_tokens:
        if secrets.compare_digest(principal.token.encode(), token.encode()):
            return AuthenticatedActor(
                actor_id=principal.actor_id,
                roles=principal.roles,
                auth_strength=principal.auth_strength,
            )
    return None


def get_authenticated_actor(
    request: Request,
    credentials: Annotated[
        Optional[HTTPAuthorizationCredentials], Depends(bearer_scheme)
    ] = None,
) -> AuthenticatedActor | None:
    """Authenticate the request if token auth is enabled."""

    settings = _settings_from_request(request)
    if not settings.auth_enabled:
        return None
    if credentials is None:
        raise AuthenticationError("missing bearer token")
    actor = authenticate_token(settings, credentials.credentials)
    if actor is None:
        raise AuthenticationError("invalid bearer token")
    return actor


def website_refusal(request: Request) -> str | None:
    """Return why a request that needs no login looks like it came from a website.

    With login off, whoever reaches the server can approve changes. A page open
    in the user's browser can reach it too: it can post to a local address, or
    point its own domain name at one. A browser gives both away in its headers.
    """

    host = request.headers.get("host", "")
    if not _is_private_host(host):
        return "without login, GAEP answers only to an IP address or a private name"
    origin = request.headers.get("origin")
    if (
        origin is not None
        and request.method not in {"GET", "HEAD", "OPTIONS"}
        and origin.lower() not in {f"http://{host.lower()}", f"https://{host.lower()}"}
    ):
        return "without login, GAEP refuses changes sent from another website"
    return None


def _is_private_host(host: str) -> bool:
    match = _HOST_HEADER.fullmatch(host.lower())
    if match is None:
        return False
    name = match["ipv6"] or match["name"]
    try:
        ip_address(name)
    except ValueError:
        return "." not in name or name.endswith(_PRIVATE_NAME_SUFFIXES)
    return True


def require_roles(*roles: str) -> Callable[[AuthenticatedActor | None], AuthenticatedActor | None]:
    """Build a dependency enforcing one of the supplied roles when auth is enabled."""

    def dependency(
        actor: Annotated[Optional[AuthenticatedActor], Depends(get_authenticated_actor)],
    ) -> AuthenticatedActor | None:
        if actor is None:
            return None
        if not actor.has_any_role(*roles):
            raise AuthorizationError(
                "actor is not authorized for this operation",
                details={"required_roles": list(roles), "actor_roles": list(actor.roles)},
            )
        return actor

    return dependency


def resolve_actor_id(
    actor: AuthenticatedActor | None,
    provided_actor_id: str | None,
    *,
    field_name: str,
    required_when_unauthenticated: bool,
) -> str | None:
    """Resolve the effective actor id for the request."""

    normalized_actor_id = provided_actor_id.strip() if provided_actor_id else None
    if actor is not None:
        if normalized_actor_id and normalized_actor_id != actor.actor_id:
            raise AuthorizationError(
                f"{field_name} must match the authenticated actor",
                details={"field_name": field_name, "authenticated_actor": actor.actor_id},
            )
        return actor.actor_id
    if normalized_actor_id:
        return normalized_actor_id
    if required_when_unauthenticated:
        raise ValidationError(f"{field_name} is required when authentication is disabled")
    return None
