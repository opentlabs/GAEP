"""Shared test helpers."""

from __future__ import annotations

import difflib
import tempfile
from pathlib import Path
from typing import Any

# Test repositories and folders are all created below this folder.
TEST_ALLOWLIST = (Path(tempfile.gettempdir()).resolve(),)


def unified_diff_for_file(path: str, before: str, after: str) -> str:
    """Create a git-apply compatible unified diff for an existing file."""

    diff_lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile="a/" + path,
        tofile="b/" + path,
    )
    return "".join(diff_lines)


def unified_add_file_diff(path: str, contents: str) -> str:
    """Create a git-apply compatible unified diff for a new file."""

    lines = contents.splitlines(keepends=True)
    if not lines:
        lines = [""]
    if len(lines) == 1:
        header = "@@ -0,0 +1 @@\n"
    else:
        header = "@@ -0,0 +1,{count} @@\n".format(count=len(lines))
    body = "".join(
        "+" + (line if line.endswith("\n") else line + "\n") for line in lines
    )
    return "--- /dev/null\n+++ b/{path}\n{header}{body}".format(
        path=path, header=header, body=body
    )


def multi_file_additions_diff(count: int) -> str:
    """Create a diff that adds a numbered set of new files."""

    return "".join(
        unified_add_file_diff("bulk/file_{index:02d}.txt".format(index=index), "file {index}\n".format(index=index))
        for index in range(1, count + 1)
    )


def build_transaction_payload(
    repo_path: Path,
    diff_text: str,
    *,
    confidence_score: float = 1.0,
    idempotency_key: str = "action-key-1",
) -> dict[str, Any]:
    """Build a minimal valid transaction payload."""

    return {
        "adapter_type": "git",
        "submitted_by": "pytest",
        "actions": [
            {
                "action_type": "apply_unified_diff",
                "action_schema_version": "v1",
                "target": {"repo_path": str(repo_path)},
                "payload": {"diff": diff_text},
                "idempotency_key": idempotency_key,
                "meta": {
                    "confidence_score": confidence_score,
                    "proposed_by": "pytest",
                },
            }
        ],
    }


def build_filesystem_transaction_payload(
    root_path: Path,
    relative_path: str,
    content: str,
    *,
    confidence_score: float = 1.0,
    idempotency_key: str = "filesystem-action-1",
) -> dict[str, Any]:
    """Build a minimal filesystem transaction payload."""

    return {
        "adapter_type": "filesystem",
        "submitted_by": "pytest",
        "actions": [
            {
                "action_type": "write_file",
                "action_schema_version": "v1",
                "target": {"root_path": str(root_path)},
                "payload": {"path": relative_path, "content": content},
                "idempotency_key": idempotency_key,
                "meta": {
                    "confidence_score": confidence_score,
                    "proposed_by": "pytest",
                },
            }
        ],
    }
