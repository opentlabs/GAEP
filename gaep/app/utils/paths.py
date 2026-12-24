"""Path checks shared by the adapters that change files."""

from __future__ import annotations

from pathlib import Path

from gaep.app.errors import ValidationError
from gaep.app.models.transaction import TransactionEnvelope


def resolve_path(path: str | Path) -> Path | None:
    """Return the absolute path without symlinks, or ``None`` if there is none.

    A NUL character, a symlink loop and an unknown ``~user`` have no real path.
    """

    try:
        return Path(path).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return None


def allowed_target_path(
    transaction: TransactionEnvelope,
    field: str,
    allowlist: tuple[Path, ...],
    *,
    setting: str,
    outside_message: str,
) -> Path:
    """Return the one path that every action targets, if the allowlist covers it.

    The answer for a path outside the allowlist is the same whatever is there,
    and it repeats the path as it was submitted, not where it leads.
    """

    requested = [action.target.get(field) for action in transaction.actions]
    if not all(isinstance(path, str) and path for path in requested):
        raise ValidationError(
            f"every {transaction.adapter_type} action requires a target {field}",
            transaction_id=transaction.transaction_id,
        )
    if not allowlist:
        raise ValidationError(
            f"the {transaction.adapter_type} adapter refuses every change until "
            f"{setting} is set",
            transaction_id=transaction.transaction_id,
            details={field: requested[0]},
        )
    paths: set[Path] = set()
    for submitted in requested:
        path = resolve_path(submitted)
        if path is None or not any(path.is_relative_to(item) for item in allowlist):
            raise ValidationError(
                outside_message,
                transaction_id=transaction.transaction_id,
                details={field: submitted},
            )
        paths.add(path)
    if len(paths) != 1:
        raise ValidationError(
            f"every {transaction.adapter_type} action in a transaction must have "
            f"the same target {field}",
            transaction_id=transaction.transaction_id,
        )
    return paths.pop()
