"""Path checks shared by the adapters that change files."""

from __future__ import annotations

import os
import unicodedata
from collections.abc import Iterable
from pathlib import Path

import gaep
from gaep.app.config import Settings
from gaep.app.errors import ValidationError
from gaep.app.models.transaction import TransactionEnvelope
from gaep.app.services.policy_bundle import resolve_manifest_path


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


def refuse_own_files(
    paths: Iterable[Path], settings: Settings, transaction: TransactionEnvelope
) -> None:
    """Refuse a change to the files that GAEP itself depends on.

    They hold the approvals, the ledger and the evidence that decisions rest on.
    An agent that could write them could approve its own work.
    """

    own_paths = _own_paths(settings)
    own_names = [_comparable_parts(own) for own in own_paths]
    own_ids = _ids_of_everything_in(own_paths)
    for path in paths:
        resolved = resolve_path(path)
        if resolved is not None:
            parts = _comparable_parts(resolved)
            by_name = any(parts[: len(own)] == own for own in own_names)
            # A hard link or a second mount gives the same file another name.
            by_id = any(
                _disk_id(item) in own_ids for item in (resolved, *resolved.parents)
            )
            if not by_name and not by_id:
                continue
        raise ValidationError(
            "GAEP does not change its own database, ledger, catalog, policy or code",
            transaction_id=transaction.transaction_id,
            details={"path": str(path)},
        )


def _own_paths(settings: Settings) -> list[Path]:
    # SQLite follows a symlink and keeps its other files beside the real database.
    databases = {settings.database_path, resolve_path(settings.database_path)} - {None}
    bundle = settings.policy_bundle_path and resolve_path(settings.policy_bundle_path)
    candidates = [
        *(
            Path(f"{database}{suffix}")
            for database in databases
            for suffix in ("", "-wal", "-shm", "-journal")
        ),
        settings.ledger_anchor_path,
        settings.postgres_catalog_path,
        settings.backup_evidence_catalog_path,
        bundle,
        bundle and resolve_manifest_path(bundle, settings.policy_bundle_manifest_path),
        Path(gaep.__file__).parent,
    ]
    resolved = (resolve_path(path) for path in candidates if path is not None)
    return [path for path in resolved if path is not None]


def _comparable_parts(path: Path) -> list[str]:
    # Some disks ignore case and Unicode form, so compare without them.
    return [unicodedata.normalize("NFKC", part).casefold() for part in path.parts]


def _ids_of_everything_in(paths: list[Path]) -> set[tuple[int, int]]:
    ids = {_disk_id(path) for path in paths}
    for path in paths:
        for folder, folders, files in os.walk(path):
            ids.update(_disk_id(Path(folder, name)) for name in (*folders, *files))
    return {item for item in ids if item is not None}


def _disk_id(path: Path) -> tuple[int, int] | None:
    try:
        status = path.stat()
    except OSError:
        return None
    return status.st_dev, status.st_ino
