"""Configuration for the reference HTTP anchor service."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AnchorServiceSettings:
    """Runtime settings for the anchor service."""

    app_name: str = "GAEP Anchor Service"
    log_path: Path = Path("./tmp/gaep-anchor.jsonl")
    api_token: str | None = None
    environment: str = "development"

    @classmethod
    def from_env(cls) -> "AnchorServiceSettings":
        return cls(
            app_name=os.environ.get("GAEP_ANCHOR_APP_NAME", "GAEP Anchor Service"),
            log_path=Path(
                os.environ.get("GAEP_ANCHOR_LOG_PATH", "./tmp/gaep-anchor.jsonl")
            ).expanduser(),
            api_token=_clean_optional_env(os.environ.get("GAEP_ANCHOR_API_TOKEN")),
            environment=os.environ.get("GAEP_ENV", "development"),
        )


def _clean_optional_env(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None
