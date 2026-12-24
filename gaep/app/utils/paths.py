"""Path checks shared by the adapters that change files."""

from __future__ import annotations

import os
import unicodedata
from pathlib import Path

import gaep
from gaep.app.config import Settings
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


def refuse_own_file(
    path: Path, settings: Settings, transaction: TransactionEnvelope
) -> None:
    """Refuse a change to the files that GAEP itself depends on.

    They hold the approvals, the ledger and the evidence that decisions rest on.
    An agent that could write them could approve its own work.
    """

    resolved = resolve_path(path)
    if resolved is None or any(
        _is_same_or_inside(resolved, own) for own in _own_paths(settings)
    ):
        raise ValidationError(
            "GAEP does not change its own database, ledger, catalog, policy or code",
            transaction_id=transaction.transaction_id,
            details={"path": str(path)},
        )


def _own_paths(settings: Settings) -> list[Path]:
    database = settings.database_path
    candidates = [
        database,
        *(Path(f"{database}{suffix}") for suffix in ("-wal", "-shm", "-journal")),
        settings.ledger_anchor_path,
        settings.postgres_catalog_path,
        settings.backup_evidence_catalog_path,
        settings.policy_bundle_path,
        settings.policy_bundle_manifest_path,
        Path(gaep.__file__).parent,
    ]
    resolved = (resolve_path(path) for path in candidates if path is not None)
    return [path for path in resolved if path is not None]


def _is_same_or_inside(path: Path, own: Path) -> bool:
    # Some disks ignore case and Unicode form, so compare without them.
    path_parts, own_parts = (
        [unicodedata.normalize("NFKC", part).casefold() for part in item.parts]
        for item in (path, own)
    )
    if path_parts[: len(own_parts)] == own_parts:
        return True
    try:
        return os.path.samefile(path, own)
    except OSError:
        return False
