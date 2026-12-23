"""Git command helpers."""

from __future__ import annotations

import subprocess
import unicodedata
from pathlib import Path

from gaep.app.errors import ExecutionError


def run_git(
    repo_path: Path,
    args: list[str],
    *,
    check: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a git command inside a repository and return the completed process."""

    process = subprocess.run(
        ["git"] + args,
        cwd=str(repo_path),
        text=True,
        input=input_text,
        capture_output=True,
        check=False,
    )
    if check and process.returncode != 0:
        raise ExecutionError(
            message="git command failed",
            details={
                "args": args,
                "stdout": process.stdout,
                "stderr": process.stderr,
                "returncode": process.returncode,
            },
        )
    return process


def is_repo_clean(repo_path: Path) -> bool:
    """Return whether the working tree is clean."""

    process = run_git(repo_path, ["status", "--porcelain"], check=True)
    return process.stdout.strip() == ""


def current_branch(repo_path: Path) -> str:
    """Return the current branch name."""

    process = run_git(repo_path, ["rev-parse", "--abbrev-ref", "HEAD"], check=True)
    return process.stdout.strip()


def head_sha(repo_path: Path) -> str:
    """Return the current HEAD commit sha."""

    process = run_git(repo_path, ["rev-parse", "HEAD"], check=True)
    return process.stdout.strip()


def git_config_value(repo_path: Path, key: str) -> str | None:
    """Return a git config value if it exists."""

    process = run_git(repo_path, ["config", "--get", key], check=False)
    if process.returncode != 0:
        return None
    value = process.stdout.strip()
    return value or None


def is_git_dir_name(part: str) -> bool:
    """Return whether a path component may resolve to `.git` on some filesystem.

    Case-insensitive filesystems (macOS, Windows) match `.GIT`; Windows drops
    trailing dots and spaces and has the 8.3 short name `GIT~1`; HFS+ ignores
    zero-width characters. These are the variants Git itself rejects.
    """

    normalized = unicodedata.normalize("NFKC", part)
    normalized = "".join(
        char for char in normalized if unicodedata.category(char) != "Cf"
    )
    normalized = normalized.casefold().rstrip(" .")
    return normalized in {".git", "git~1"}
