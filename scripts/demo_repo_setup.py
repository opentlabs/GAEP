"""Create a temporary demo repository for GAEP tests and demos."""

from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp


def _initialize_repo(repo_path: Path, branch: str) -> None:
    repo_path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=repo_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.name", "GAEP Demo"],
        cwd=repo_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "gaep-demo@example.com"],
        cwd=repo_path,
        check=True,
        capture_output=True,
    )
    file_path = repo_path / "hello.txt"
    file_path.write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "add", "hello.txt"], cwd=repo_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "initial commit"],
        cwd=repo_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "branch", "-M", branch],
        cwd=repo_path,
        check=True,
        capture_output=True,
    )


def create_demo_repo(branch: str = "gaep-demo") -> tuple[TemporaryDirectory, Path]:
    """Create a temporary git repo and return the tempdir handle and repo path."""

    tempdir = TemporaryDirectory(prefix="gaep-demo-")
    repo_path = Path(tempdir.name) / "repo"
    _initialize_repo(repo_path, branch)
    return tempdir, repo_path


def create_persistent_demo_repo(path: Path, branch: str = "gaep-demo") -> Path:
    """Create a persistent demo repo at a user-specified path."""

    if path.exists():
        shutil.rmtree(path)
    _initialize_repo(path, branch)
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Create a GAEP demo repository")
    parser.add_argument(
        "--path",
        help="Persistent output directory for the demo repo. Defaults to a temp path.",
    )
    parser.add_argument(
        "--branch",
        default="gaep-demo",
        help="Branch name for the demo repo",
    )
    args = parser.parse_args()

    if args.path:
        repo = create_persistent_demo_repo(Path(args.path).expanduser().resolve(), args.branch)
        print(repo)
    else:
        repo_root = Path(mkdtemp(prefix="gaep-demo-")).resolve()
        repo = create_persistent_demo_repo(repo_root / "repo", args.branch)
        print(repo)
