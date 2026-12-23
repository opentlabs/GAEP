"""Git adapter tests."""

from __future__ import annotations

import pytest

from gaep.app.adapters.git_adapter import GitAdapter
from gaep.app.errors import ValidationError
from gaep.app.models.transaction import TransactionEnvelope
from tests.helpers import build_transaction_payload, unified_diff_for_file


def test_git_adapter_simulation_keeps_worktree_clean(settings, demo_repo) -> None:
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nworld\n")
    payload = build_transaction_payload(demo_repo, diff_text)
    transaction = TransactionEnvelope.model_validate(payload)

    report = GitAdapter(settings).simulate_transaction(transaction)

    assert report.simulation_status.value == "success"
    assert report.impact_metrics["files_changed"] == 1
    assert (demo_repo / "hello.txt").read_text(encoding="utf-8") == before


@pytest.mark.parametrize(
    "header_line",
    [
        "diff --git a/hello.txt b//etc/passwd",
        "diff --git a/hello.txt b/../escape.txt",
        "diff --git a/hello.txt b/.git/hooks/pre-commit",
        "rename from /etc/passwd",
        "rename from ../escape.txt",
        "rename from .git/config",
        "rename to /etc/passwd",
        "rename to ../escape.txt",
        "rename to .git/hooks/post-checkout",
        "copy from /etc/passwd",
        "copy from ../escape.txt",
        "copy from .git/config",
        "copy to /etc/passwd",
        "copy to ../escape.txt",
        "copy to .git/hooks/pre-commit",
    ],
)
def test_git_adapter_rejects_unsafe_paths_in_extended_diff_headers(
    settings, demo_repo, header_line: str
) -> None:
    diff_text = f"{header_line}\n"
    payload = build_transaction_payload(demo_repo, diff_text)
    transaction = TransactionEnvelope.model_validate(payload)

    with pytest.raises(ValidationError):
        GitAdapter(settings).simulate_transaction(transaction)


@pytest.mark.parametrize(
    "symlink_diff",
    [
        (
            "diff --git a/link.txt b/link.txt\n"
            "new file mode 120000\n"
            "index 0000000..1111111\n"
            "--- /dev/null\n"
            "+++ b/link.txt\n"
            "@@ -0,0 +1 @@\n"
            "+/etc/passwd\n"
        ),
        (
            "diff --git a/hello.txt b/hello.txt\n"
            "old mode 100644\n"
            "new mode 120000\n"
            "--- a/hello.txt\n"
            "+++ b/hello.txt\n"
        ),
        (
            "diff --git a/hello.txt b/hello.txt\n"
            "old mode 120000\n"
            "new mode 100644\n"
            "--- a/hello.txt\n"
            "+++ b/hello.txt\n"
        ),
        (
            "diff --git a/hello.txt b/hello.txt\n"
            "index 1111111..2222222 120000\n"
            "--- a/hello.txt\n"
            "+++ b/hello.txt\n"
            "@@ -1 +1 @@\n"
            "-hello\n"
            "+/etc/passwd\n"
        ),
    ],
)
def test_git_adapter_rejects_symlink_diffs(
    settings, demo_repo, symlink_diff: str
) -> None:
    payload = build_transaction_payload(demo_repo, symlink_diff)
    transaction = TransactionEnvelope.model_validate(payload)

    with pytest.raises(ValidationError, match="symlinks are not allowed in diffs"):
        GitAdapter(settings).simulate_transaction(transaction)


def test_git_adapter_accepts_normal_in_repo_rename(settings, demo_repo) -> None:
    rename_diff = (
        "diff --git a/hello.txt b/renamed.txt\n"
        "similarity index 100%\n"
        "rename from hello.txt\n"
        "rename to renamed.txt\n"
    )
    payload = build_transaction_payload(demo_repo, rename_diff)
    transaction = TransactionEnvelope.model_validate(payload)

    report = GitAdapter(settings).simulate_transaction(transaction)

    assert report.simulation_status.value == "success"
    assert (demo_repo / "hello.txt").exists()
    assert not (demo_repo / "renamed.txt").exists()


@pytest.mark.parametrize(
    "name",
    [".git", ".GIT", ".Git", ".git.", ".git ", ".git. .", "GIT~1", ".g‌it"],
)
def test_git_dir_name_variants_are_detected(name: str) -> None:
    from gaep.app.utils.git import is_git_dir_name

    assert is_git_dir_name(name)


@pytest.mark.parametrize("name", [".github", ".gitignore", "git", "src", "..git"])
def test_ordinary_names_are_not_git_dirs(name: str) -> None:
    from gaep.app.utils.git import is_git_dir_name

    assert not is_git_dir_name(name)


def test_git_adapter_rejects_case_variant_git_directory(settings, demo_repo) -> None:
    diff_text = (
        "--- /dev/null\n"
        "+++ b/.GIT/hooks/post-checkout\n"
        "@@ -0,0 +1 @@\n"
        "+echo pwned\n"
    )
    payload = build_transaction_payload(demo_repo, diff_text)
    transaction = TransactionEnvelope.model_validate(payload)

    with pytest.raises(ValidationError, match=r"\.git"):
        GitAdapter(settings).simulate_transaction(transaction)
