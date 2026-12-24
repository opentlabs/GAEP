"""Strict parsing of environment settings.

A value that GAEP cannot read stops the server. It never means "off", because a
misspelt switch would then disable the protection it was meant to enable. An
empty value means the setting is not set.
"""

from __future__ import annotations

import math
import os

PRODUCTION_ENVIRONMENTS = frozenset({"prod", "production", "prd", "live"})

OTHER_ENVIRONMENTS = frozenset(
    {"development", "dev", "local", "test", "testing", "ci", "qa", "uat"}
    | {"staging", "stage", "demo", "sandbox", "preview"}
)

_ON = frozenset({"1", "true", "yes", "on"})
_OFF = frozenset({"0", "false", "no", "off"})


def is_production(environment: str) -> bool:
    """Return whether an environment name means production."""

    return environment.strip().lower() in PRODUCTION_ENVIRONMENTS


def env_environment() -> str:
    """Return ``GAEP_ENV``, refusing a name that may be a misspelt "production"."""

    known = PRODUCTION_ENVIRONMENTS | OTHER_ENVIRONMENTS
    return env_choice("GAEP_ENV", "development", known)


def env_text(name: str) -> str | None:
    """Return a setting without surrounding whitespace, or ``None`` if empty."""

    return os.environ.get(name, "").strip() or None


def env_flag(name: str, default: bool = False) -> bool:
    value = env_text(name)
    if value is None:
        return default
    if value.lower() in _ON:
        return True
    if value.lower() in _OFF:
        return False
    raise ValueError(f"{name} must be 1 or 0, not {value!r}")


def env_int(name: str, default: int, *, minimum: int) -> int:
    value = env_text(name)
    if value is None:
        return default
    try:
        number = int(value)
    except ValueError:
        number = None
    if number is None or number < minimum:
        raise ValueError(
            f"{name} must be a whole number of at least {minimum}, not {value!r}"
        )
    return number


def env_seconds(name: str, default: float, *, allow_zero: bool = False) -> float:
    value = env_text(name)
    if value is None:
        return default
    try:
        number = float(value)
    except ValueError:
        number = math.nan
    if not math.isfinite(number) or number < 0 or (number == 0 and not allow_zero):
        wanted = "zero or more" if allow_zero else "more than zero"
        raise ValueError(f"{name} must be a number of seconds, {wanted}, not {value!r}")
    return number


def env_choice(name: str, default: str, choices: frozenset[str]) -> str:
    value = (env_text(name) or default).lower()
    if value not in choices:
        raise ValueError(
            f"{name} must be one of {', '.join(sorted(choices))}, not {value!r}"
        )
    return value
