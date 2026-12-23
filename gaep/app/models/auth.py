"""Authentication models."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class AuthenticatedActor(BaseModel):
    """Authenticated caller metadata."""

    model_config = ConfigDict(extra="forbid")

    actor_id: str
    roles: tuple[str, ...]
    auth_strength: str = "api_token"

    def has_any_role(self, *required_roles: str) -> bool:
        if "admin" in self.roles:
            return True
        return any(role in self.roles for role in required_roles)
