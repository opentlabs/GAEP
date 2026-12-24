"""Pytest fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gaep.app.config import Settings
from gaep.app.main import create_app
from gaep.app.services.transaction_service import TransactionService
from scripts.demo_repo_setup import create_demo_repo
from tests.helpers import TEST_ALLOWLIST


@pytest.fixture
def demo_repo():
    tempdir, repo_path = create_demo_repo()
    try:
        yield repo_path
    finally:
        tempdir.cleanup()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        database_path=tmp_path / "gaep.db",
        repo_allowlist=TEST_ALLOWLIST,
        filesystem_allowlist=TEST_ALLOWLIST,
        protected_branches=("main", "master"),
        app_name="GAEP Test",
        policy_version="gaep-policy-test",
        protocol_version="gaep/v0.1",
        allow_protected_branch_writes=False,
        fail_on_ledger_integrity_error=True,
    )


@pytest.fixture
def service(settings: Settings) -> TransactionService:
    return TransactionService(settings)


@pytest.fixture
def client(settings: Settings) -> TestClient:
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client
