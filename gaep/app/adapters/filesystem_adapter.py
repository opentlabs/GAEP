"""Filesystem-backed reference adapter."""

from __future__ import annotations

import base64
from pathlib import Path, PurePosixPath

from gaep.app.adapters.base import Adapter
from gaep.app.config import Settings
from gaep.app.errors import CompensationError, ValidationError
from gaep.app.models.compensation import CompensationRecord, CompensationStatus
from gaep.app.models.execution import ExecutionRecord, ExecutionStatus
from gaep.app.models.simulation import (
    ActionSimulationResult,
    SimulationReport,
    SimulationStatus,
)
from gaep.app.models.transaction import TransactionEnvelope
from gaep.app.utils.git import is_git_dir_name


class FilesystemAdapter(Adapter):
    """Adapter for governed writes within an allowlisted directory."""

    SUPPORTED_ACTION_TYPE = "write_file"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def simulate_transaction(self, transaction: TransactionEnvelope) -> SimulationReport:
        root_path = self._transaction_root_path(transaction)
        action_results: list[ActionSimulationResult] = []
        paths_touched: list[str] = []
        bytes_written = 0
        created_files = 0
        updated_files = 0
        for action in transaction.actions:
            relative_path, content = self._extract_write(action.payload)
            target_path = self._resolve_target_path(root_path, relative_path)
            existed_before = target_path.exists()
            if existed_before:
                updated_files += 1
            else:
                created_files += 1
            encoded_size = len(content.encode("utf-8"))
            bytes_written += encoded_size
            paths_touched.append(relative_path.as_posix())
            action_results.append(
                ActionSimulationResult(
                    action_id=action.action_id,
                    status=SimulationStatus.SUCCESS,
                    summary="write is valid within governed filesystem scope",
                    details={
                        "path": relative_path.as_posix(),
                        "root_path": str(root_path),
                        "exists_before": existed_before,
                        "bytes_written": encoded_size,
                    },
                )
            )
        return SimulationReport(
            transaction_id=transaction.transaction_id,
            simulation_status=SimulationStatus.SUCCESS,
            summary="filesystem writes validated successfully",
            impact_metrics={
                "files_changed": len(paths_touched),
                "bytes_written": bytes_written,
                "created_files": created_files,
                "updated_files": updated_files,
                "paths_touched": paths_touched,
                "risk_score": min(1.0, len(paths_touched) / 50 if paths_touched else 0.0),
            },
            action_results=action_results,
        )

    def execute_transaction(self, transaction: TransactionEnvelope) -> ExecutionRecord:
        root_path = self._transaction_root_path(transaction)
        adapter_results: list[dict[str, object]] = []
        for action in transaction.actions:
            relative_path, content = self._extract_write(action.payload)
            target_path = self._resolve_target_path(root_path, relative_path)
            existed_before = target_path.exists()
            previous_content = target_path.read_bytes() if existed_before else b""
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(content, encoding="utf-8")
            adapter_results.append(
                {
                    "root_path": str(root_path),
                    "path": relative_path.as_posix(),
                    "existed_before": existed_before,
                    "previous_content_b64": base64.b64encode(previous_content).decode(
                        "ascii"
                    ),
                    "bytes_written": len(content.encode("utf-8")),
                }
            )
        return ExecutionRecord(
            transaction_id=transaction.transaction_id,
            execution_status=ExecutionStatus.SUCCESS,
            adapter_results=adapter_results,
        )

    def compensate_transaction(
        self, transaction: TransactionEnvelope, execution: ExecutionRecord
    ) -> CompensationRecord:
        root_path = self._transaction_root_path(transaction)
        restored_paths: list[str] = []
        deleted_paths: list[str] = []
        # Undo in reverse order so repeated writes to one path restore the
        # state from before the first write.
        for result in reversed(execution.adapter_results):
            raw_path = result.get("path")
            if not isinstance(raw_path, str):
                raise CompensationError(
                    "execution record is missing filesystem path metadata",
                    transaction_id=transaction.transaction_id,
                )
            relative_path = self._normalize_relative_path(raw_path)
            target_path = self._resolve_target_path(root_path, relative_path)
            existed_before = bool(result.get("existed_before"))
            if existed_before:
                previous_content_b64 = result.get("previous_content_b64")
                if not isinstance(previous_content_b64, str):
                    raise CompensationError(
                        "execution record is missing previous content metadata",
                        transaction_id=transaction.transaction_id,
                    )
                previous_content = base64.b64decode(previous_content_b64.encode("ascii"))
                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.write_bytes(previous_content)
                restored_paths.append(relative_path.as_posix())
            elif target_path.exists():
                target_path.unlink()
                deleted_paths.append(relative_path.as_posix())
        return CompensationRecord(
            transaction_id=transaction.transaction_id,
            compensation_status=CompensationStatus.SUCCESS,
            details={
                "root_path": str(root_path),
                "restored_paths": restored_paths,
                "deleted_paths": deleted_paths,
            },
        )

    def _transaction_root_path(self, transaction: TransactionEnvelope) -> Path:
        root_paths = {
            Path(action.target.get("root_path", "")).expanduser().resolve()
            for action in transaction.actions
        }
        if len(root_paths) != 1:
            raise ValidationError(
                "filesystem adapter requires all actions to target one root path",
                transaction_id=transaction.transaction_id,
            )
        root_path = next(iter(root_paths))
        if not root_path.exists():
            raise ValidationError(
                "filesystem root path does not exist",
                transaction_id=transaction.transaction_id,
                details={"root_path": str(root_path)},
            )
        if not root_path.is_dir():
            raise ValidationError(
                "filesystem root path must be a directory",
                transaction_id=transaction.transaction_id,
                details={"root_path": str(root_path)},
            )
        if self.settings.filesystem_allowlist and not any(
            self._path_is_within(root_path, allowed)
            for allowed in self.settings.filesystem_allowlist
        ):
            raise ValidationError(
                "filesystem root is outside the configured allowlist",
                transaction_id=transaction.transaction_id,
                details={"root_path": str(root_path)},
            )
        for action in transaction.actions:
            if action.action_type != self.SUPPORTED_ACTION_TYPE:
                raise ValidationError(
                    "unsupported action type for filesystem adapter",
                    transaction_id=transaction.transaction_id,
                    details={"action_type": action.action_type},
                )
        return root_path

    def _extract_write(self, payload: dict[str, object]) -> tuple[PurePosixPath, str]:
        raw_path = payload.get("path")
        content = payload.get("content")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValidationError("filesystem actions require a non-empty path payload")
        if not isinstance(content, str):
            raise ValidationError("filesystem actions require string content")
        return self._normalize_relative_path(raw_path), content

    def _normalize_relative_path(self, raw_path: str) -> PurePosixPath:
        relative_path = PurePosixPath(raw_path)
        if relative_path.is_absolute():
            raise ValidationError("filesystem paths must be relative")
        if any(
            part == ".." or is_git_dir_name(part) for part in relative_path.parts
        ):
            raise ValidationError("filesystem paths may not traverse or touch .git")
        return relative_path

    def _resolve_target_path(self, root_path: Path, relative_path: PurePosixPath) -> Path:
        target_path = (root_path / Path(*relative_path.parts)).resolve()
        if not self._path_is_within(target_path, root_path):
            raise ValidationError("filesystem path escaped the declared root")
        return target_path

    @staticmethod
    def _path_is_within(path: Path, parent: Path) -> bool:
        try:
            path.relative_to(parent)
            return True
        except ValueError:
            return False
