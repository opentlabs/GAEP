"""Git-backed reference adapter."""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path
from pathlib import PurePosixPath

from gaep.app.adapters.base import Adapter
from gaep.app.config import Settings
from gaep.app.errors import (
    CompensationError,
    ExecutionError,
    GAEPError,
    SimulationError,
    ValidationError,
)
from gaep.app.models.compensation import CompensationRecord, CompensationStatus
from gaep.app.models.execution import ExecutionRecord, ExecutionStatus
from gaep.app.models.simulation import (
    ActionSimulationResult,
    SimulationReport,
    SimulationStatus,
)
from gaep.app.models.transaction import TransactionEnvelope
from gaep.app.utils.git import (
    current_branch,
    git_config_value,
    head_sha,
    is_git_dir_name,
    is_repo_clean,
    run_git,
)
from gaep.app.utils.paths import allowed_target_path, refuse_own_files
from gaep.app.utils.sandbox import temporary_clone_path


class GitAdapter(Adapter):
    """Reference adapter for Git-backed file changes."""

    SUPPORTED_ACTION_TYPE = "apply_unified_diff"
    _RENAME_OR_COPY_PREFIXES = (
        "rename from ",
        "rename to ",
        "copy from ",
        "copy to ",
    )
    _SYMLINK_MODE_TOKEN_LINES = (
        ["new", "file", "mode", "120000"],
        ["new", "mode", "120000"],
        ["old", "mode", "120000"],
    )

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def simulate_transaction(self, transaction: TransactionEnvelope) -> SimulationReport:
        repo_path = self._transaction_repo_path(transaction)
        with temporary_clone_path() as tmpdir:
            clone_path = tmpdir / "repo"
            self._clone_repo(repo_path, clone_path)
            action_results = []
            for action in transaction.actions:
                diff_text = self._extract_diff(action.payload)
                self._git_apply(clone_path, diff_text, check_only=True)
                self._git_apply(clone_path, diff_text, check_only=False)
                action_results.append(
                    ActionSimulationResult(
                        action_id=action.action_id,
                        status=SimulationStatus.SUCCESS,
                        summary="diff applies cleanly in sandbox",
                    )
                )
            impact_metrics = self._collect_impact_metrics(clone_path)
            changed = [repo_path / path for path in self._changed_paths(clone_path)]
            refuse_own_files(changed, self.settings, transaction)
        return SimulationReport(
            transaction_id=transaction.transaction_id,
            simulation_status=SimulationStatus.SUCCESS,
            summary="transaction applies cleanly in sandbox",
            impact_metrics=impact_metrics,
            action_results=action_results,
        )

    def execute_transaction(self, transaction: TransactionEnvelope) -> ExecutionRecord:
        repo_path = self._transaction_repo_path(transaction)
        if not is_repo_clean(repo_path):
            raise ExecutionError(
                message="target repository must be clean before execution",
                transaction_id=transaction.transaction_id,
                details={"repo_path": str(repo_path)},
            )
        branch = self._validate_branch_constraints(transaction, repo_path)
        self._ensure_commit_identity(repo_path, transaction.transaction_id)
        self.simulate_transaction(transaction)
        head_before = head_sha(repo_path)
        with temporary_clone_path() as tmpdir:
            clone_path = tmpdir / "repo"
            self._clone_repo(repo_path, clone_path)
            self._seed_commit_identity(repo_path, clone_path, transaction.transaction_id)
            for action in transaction.actions:
                diff_text = self._extract_diff(action.payload)
                self._git_apply(clone_path, diff_text, check_only=False)
            run_git(clone_path, ["add", "-A"], check=True)
            commit_message = "GAEP transaction {transaction_id}".format(
                transaction_id=transaction.transaction_id
            )
            run_git(clone_path, ["commit", "-m", commit_message], check=True)
            prepared_commit_sha = head_sha(clone_path)
            patch_text = run_git(
                clone_path,
                ["format-patch", "--stdout", "-1", prepared_commit_sha],
                check=True,
            ).stdout
            if not is_repo_clean(repo_path):
                raise ExecutionError(
                    message="target repository changed after simulation",
                    transaction_id=transaction.transaction_id,
                    details={"repo_path": str(repo_path)},
                )
            live_head = head_sha(repo_path)
            if live_head != head_before:
                raise ExecutionError(
                    message="target repository head changed after simulation",
                    transaction_id=transaction.transaction_id,
                    details={
                        "repo_path": str(repo_path),
                        "head_before": head_before,
                        "head_now": live_head,
                    },
                )
            self._git_am(repo_path, patch_text, transaction.transaction_id)
        return ExecutionRecord(
            transaction_id=transaction.transaction_id,
            execution_status=ExecutionStatus.SUCCESS,
            adapter_results=[
                {
                    "repo_path": str(repo_path),
                    "branch": branch,
                    "head_before": head_before,
                    "prepared_commit_sha": prepared_commit_sha,
                    "commit_sha": head_sha(repo_path),
                }
            ],
        )

    def compensate_transaction(
        self, transaction: TransactionEnvelope, execution: ExecutionRecord
    ) -> CompensationRecord:
        repo_path = self._transaction_repo_path(transaction)
        if not is_repo_clean(repo_path):
            raise CompensationError(
                message="target repository must be clean before compensation",
                transaction_id=transaction.transaction_id,
                details={"repo_path": str(repo_path)},
            )
        self._validate_branch_constraints(transaction, repo_path)
        self._ensure_commit_identity(repo_path, transaction.transaction_id)
        commit_sha = self._executed_commit(transaction, execution)
        changed = self._paths_changed_by_revert(transaction, repo_path, commit_sha)
        refuse_own_files(changed, self.settings, transaction)
        self._git_revert(repo_path, commit_sha, transaction.transaction_id)
        return CompensationRecord(
            transaction_id=transaction.transaction_id,
            compensation_status=CompensationStatus.SUCCESS,
            details={
                "repo_path": str(repo_path),
                "reverted_commit_sha": commit_sha,
                "compensation_commit_sha": head_sha(repo_path),
            },
        )

    def check_target_allowed(self, transaction: TransactionEnvelope) -> None:
        repo_path = self._allowed_repo_path(transaction)
        if repo_path.is_dir():
            named = [
                repo_path / path
                for action in transaction.actions
                for path in self._paths_named_in_diff(
                    repo_path, self._extract_diff(action.payload)
                )
            ]
            refuse_own_files(named, self.settings, transaction)

    def check_compensation_allowed(
        self, transaction: TransactionEnvelope, execution: ExecutionRecord
    ) -> None:
        self._allowed_repo_path(transaction)
        try:
            repo_path = self._transaction_repo_path(transaction)
            commit_sha = self._executed_commit(transaction, execution)
            changed = self._paths_changed_by_revert(transaction, repo_path, commit_sha)
        except GAEPError:
            return  # The undo fails in the same way, and records why.
        refuse_own_files(changed, self.settings, transaction)

    @staticmethod
    def _executed_commit(
        transaction: TransactionEnvelope, execution: ExecutionRecord
    ) -> str:
        commit_sha = execution.adapter_results[0].get("commit_sha")
        if not commit_sha:
            raise CompensationError(
                message="execution record does not include commit sha",
                transaction_id=transaction.transaction_id,
            )
        return str(commit_sha)

    def _paths_changed_by_revert(
        self, transaction: TransactionEnvelope, repo_path: Path, commit_sha: str
    ) -> list[Path]:
        """Return what an undo changes, by trying it in a clone.

        Git follows renames, so these need not be the paths in the diff. An undo
        that conflicts with a later change fails here, not in the repository.
        """

        with temporary_clone_path() as tmpdir:
            clone_path = tmpdir / "repo"
            self._clone_repo(repo_path, clone_path)
            self._seed_commit_identity(
                repo_path, clone_path, transaction.transaction_id
            )
            self._git_revert(clone_path, commit_sha, transaction.transaction_id)
            names = self._git_names(
                clone_path,
                ["diff", "--name-only", "--no-renames", "-z", "HEAD~1", "HEAD"],
            )
        return [repo_path / name for name in names]

    def _allowed_repo_path(self, transaction: TransactionEnvelope) -> Path:
        return allowed_target_path(
            transaction,
            "repo_path",
            self.settings.repo_allowlist,
            setting="GAEP_REPO_ALLOWLIST",
            outside_message="target repository is outside the configured allowlist",
        )

    def _transaction_repo_path(self, transaction: TransactionEnvelope) -> Path:
        repo_path = self._allowed_repo_path(transaction)
        if not repo_path.exists():
            raise ValidationError(
                "target repository path does not exist",
                transaction_id=transaction.transaction_id,
                details={"repo_path": str(repo_path)},
            )
        if not (repo_path / ".git").exists():
            raise ValidationError(
                "target path is not a git repository",
                transaction_id=transaction.transaction_id,
                details={"repo_path": str(repo_path)},
            )
        for action in transaction.actions:
            if action.action_type != self.SUPPORTED_ACTION_TYPE:
                raise ValidationError(
                    "unsupported action type for git adapter",
                    transaction_id=transaction.transaction_id,
                    details={"action_type": action.action_type},
                )
        return repo_path

    def _extract_diff(self, payload: dict[str, object]) -> str:
        diff_text = payload.get("diff")
        if not isinstance(diff_text, str) or not diff_text.strip():
            raise ValidationError("git actions require a non-empty diff payload")
        self._validate_diff_paths(diff_text)
        return diff_text

    def _validate_branch_constraints(
        self, transaction: TransactionEnvelope, repo_path: Path
    ) -> str:
        branch = current_branch(repo_path)
        if branch == "HEAD":
            raise ValidationError(
                "detached HEAD repositories are not valid execution targets",
                transaction_id=transaction.transaction_id,
                details={"repo_path": str(repo_path)},
            )
        expected_branches = {
            str(action.target.get("branch")).strip()
            for action in transaction.actions
            if action.target.get("branch")
        }
        if len(expected_branches) > 1:
            raise ValidationError(
                "git adapter requires all actions to target the same branch",
                transaction_id=transaction.transaction_id,
                details={"branches": sorted(expected_branches)},
            )
        if expected_branches:
            expected_branch = next(iter(expected_branches))
            if branch != expected_branch:
                raise ValidationError(
                    "target branch does not match the current repository branch",
                    transaction_id=transaction.transaction_id,
                    details={
                        "repo_path": str(repo_path),
                        "current_branch": branch,
                        "expected_branch": expected_branch,
                    },
                )
        if (
            # A case-insensitive disk lets HEAD name the branch in any case.
            branch.casefold()
            in {name.casefold() for name in self.settings.protected_branches}
            and not self.settings.allow_protected_branch_writes
        ):
            raise ValidationError(
                "writes to protected branches are disabled",
                transaction_id=transaction.transaction_id,
                details={"repo_path": str(repo_path), "branch": branch},
            )
        return branch

    def _ensure_commit_identity(self, repo_path: Path, transaction_id: str) -> None:
        if not git_config_value(repo_path, "user.name") or not git_config_value(
            repo_path, "user.email"
        ):
            raise ValidationError(
                "git user.name and user.email must be configured for execution",
                transaction_id=transaction_id,
                details={"repo_path": str(repo_path)},
            )

    def _validate_diff_paths(self, diff_text: str) -> None:
        self._reject_symlink_diff_entries(diff_text)
        touched_paths = self._extract_paths_from_diff(diff_text)
        if not touched_paths:
            raise ValidationError("git diff did not include any file paths")
        for path in touched_paths:
            pure_path = PurePosixPath(path)
            if pure_path.is_absolute():
                raise ValidationError("absolute paths are not allowed in diffs")
            if any(part == ".." for part in pure_path.parts):
                raise ValidationError("path traversal is not allowed in diffs")
            if any(is_git_dir_name(part) for part in pure_path.parts):
                raise ValidationError("diffs may not modify files under .git")

    def _reject_symlink_diff_entries(self, diff_text: str) -> None:
        for line in diff_text.splitlines():
            if not line or line[0] in (" ", "+", "-"):
                continue
            tokens = line.split()
            if not tokens:
                continue
            if tokens in self._SYMLINK_MODE_TOKEN_LINES or (
                line.startswith("index ") and tokens[-1] == "120000"
            ):
                raise ValidationError("symlinks are not allowed in diffs")

    def _extract_paths_from_diff(self, diff_text: str) -> list[str]:
        touched_paths: list[str] = []
        for line in diff_text.splitlines():
            if line.startswith("--- ") or line.startswith("+++ "):
                raw_path = self._unquote_git_path(line[4:].strip())
                if raw_path == "/dev/null":
                    continue
                if raw_path.startswith(("a/", "b/")):
                    raw_path = raw_path[2:]
                if raw_path:
                    touched_paths.append(raw_path)
                continue
            if line.startswith("diff --git "):
                rest = line[len("diff --git ") :].strip()
                if '"' not in rest and rest.startswith("a/") and rest.count(" b/") == 1:
                    left, right = rest.split(" b/", 1)
                    raw_paths = [left, "b/" + right]
                else:
                    try:
                        raw_paths = shlex.split(rest)
                    except ValueError:
                        raw_paths = rest.split()
                for item in raw_paths:
                    raw_path = self._unquote_git_path(item)
                    if raw_path == "/dev/null":
                        continue
                    if raw_path.startswith(("a/", "b/")):
                        raw_path = raw_path[2:]
                    if raw_path:
                        touched_paths.append(raw_path)
                continue
            for prefix in self._RENAME_OR_COPY_PREFIXES:
                if line.startswith(prefix):
                    raw_path = self._unquote_git_path(line[len(prefix) :].strip())
                    if raw_path:
                        touched_paths.append(raw_path)
                    break
        return touched_paths

    @staticmethod
    def _unquote_git_path(raw_path: str) -> str:
        if len(raw_path) >= 2 and raw_path[0] == '"' and raw_path[-1] == '"':
            try:
                parts = shlex.split(raw_path)
            except ValueError:
                return raw_path[1:-1]
            return parts[0] if parts else raw_path[1:-1]
        return raw_path

    def _clone_repo(self, source_repo: Path, clone_path: Path) -> None:
        process = subprocess.run(
            ["git", "clone", "--quiet", str(source_repo), str(clone_path)],
            text=True,
            capture_output=True,
            check=False,
        )
        if process.returncode != 0:
            raise SimulationError(
                message="failed to clone repository for simulation",
                details={
                    "repo_path": str(source_repo),
                    "stdout": process.stdout,
                    "stderr": process.stderr,
                },
            )

    def _seed_commit_identity(
        self, source_repo: Path, clone_path: Path, transaction_id: str
    ) -> None:
        name = git_config_value(source_repo, "user.name")
        email = git_config_value(source_repo, "user.email")
        if not name or not email:
            raise ValidationError(
                "git user.name and user.email must be configured for execution",
                transaction_id=transaction_id,
                details={"repo_path": str(source_repo)},
            )
        run_git(clone_path, ["config", "user.name", name], check=True)
        run_git(clone_path, ["config", "user.email", email], check=True)

    def _git_apply(self, repo_path: Path, diff_text: str, *, check_only: bool) -> None:
        args = ["apply"]
        if check_only:
            args.append("--check")
        process = run_git(repo_path, args + ["-"], check=False, input_text=diff_text)
        if process.returncode != 0:
            error_cls = SimulationError if check_only else ExecutionError
            raise error_cls(
                message="git apply failed",
                details={
                    "repo_path": str(repo_path),
                    "stdout": process.stdout,
                    "stderr": process.stderr,
                },
            )

    def _git_revert(self, repo_path: Path, commit_sha: str, transaction_id: str) -> None:
        try:
            run_git(repo_path, ["revert", "--no-edit", commit_sha], check=True)
        except ExecutionError as error:
            raise CompensationError(
                message="git revert failed",
                transaction_id=transaction_id,
                details=error.details,
            ) from error

    def _git_am(self, repo_path: Path, patch_text: str, transaction_id: str) -> None:
        process = run_git(repo_path, ["am", "--3way"], check=False, input_text=patch_text)
        if process.returncode == 0:
            return
        run_git(repo_path, ["am", "--abort"], check=False)
        raise ExecutionError(
            message="failed to apply prepared commit to target repository",
            transaction_id=transaction_id,
            details={
                "repo_path": str(repo_path),
                "stdout": process.stdout,
                "stderr": process.stderr,
            },
        )

    def _changed_paths(self, repo_path: Path) -> list[str]:
        """Return the changed paths as Git names them, not as the diff does."""

        entries = self._git_names(
            repo_path, ["status", "--porcelain", "-z", "--no-renames", "-uall"]
        )
        return [entry[3:] for entry in entries]

    def _paths_named_in_diff(self, repo_path: Path, diff_text: str) -> list[str]:
        """Return the paths in a diff as Git reads them, without applying it."""

        # Git lists the new name of a renamed file, and with -R the old one.
        return [
            entry.split("\t", 2)[2]
            for direction in ([], ["-R"])
            for entry in self._git_names(
                repo_path, ["apply", "--numstat", "-z", *direction, "-"], diff_text
            )
        ]

    @staticmethod
    def _git_names(
        repo_path: Path, args: list[str], input_text: str = ""
    ) -> list[str]:
        """Return the entries of a git command that separates them with NUL."""

        process = subprocess.run(
            ["git", *args],
            cwd=str(repo_path),
            input=input_text.encode("utf-8"),
            capture_output=True,
            check=False,
        )
        if process.returncode != 0:
            raise ExecutionError(
                message="git command failed",
                details={
                    "args": args,
                    "stderr": process.stderr.decode("utf-8", "replace"),
                    "returncode": process.returncode,
                },
            )
        # A file name need not be valid UTF-8.
        entries = process.stdout.decode("utf-8", "surrogateescape").split("\0")
        return [entry for entry in entries if entry]

    def _collect_impact_metrics(self, repo_path: Path) -> dict[str, object]:
        run_git(repo_path, ["add", "-N", "."], check=True)
        numstat = run_git(repo_path, ["diff", "--numstat"], check=True)
        status = run_git(repo_path, ["status", "--porcelain"], check=True)
        files_changed = 0
        insertions = 0
        deletions = 0
        paths_touched = []
        for line in numstat.stdout.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) != 3:
                continue
            added, removed, path = parts
            files_changed += 1
            insertions += int(added) if added.isdigit() else 0
            deletions += int(removed) if removed.isdigit() else 0
            paths_touched.append(path)
        status_paths = []
        for line in status.stdout.splitlines():
            if not line.strip():
                continue
            status_paths.append(line[3:].strip())
        if status_paths:
            paths_touched = sorted(set(paths_touched) | set(status_paths))
            files_changed = len(paths_touched)
        return {
            "files_changed": files_changed,
            "insertions": insertions,
            "deletions": deletions,
            "paths_touched": paths_touched,
            "risk_score": min(1.0, files_changed / 50 if files_changed else 0.0),
        }
