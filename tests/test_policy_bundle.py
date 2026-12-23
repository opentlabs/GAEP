"""Signed policy bundle verification tests."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gaep.app.errors import PolicyBundleIntegrityError
from gaep.app.main import create_app
from gaep.app.models.ledger import PolicyDecisionType
from gaep.app.models.simulation import (
    ActionSimulationResult,
    SimulationReport,
    SimulationStatus,
)
from gaep.app.models.transaction import TransactionEnvelope
from gaep.app.services.policy_bundle import (
    verify_policy_bundle,
    write_policy_bundle_manifest,
)
from gaep.app.services.policy_engine import PolicyEngine
from scripts.sign_policy_bundle import main as sign_policy_bundle_main
from tests.helpers import build_transaction_payload


def _write_policy_bundle(tmp_path: Path) -> Path:
    bundle_path = tmp_path / "policy"
    bundle_path.mkdir()
    (bundle_path / "gaep.rego").write_text(
        'package gaep\n\ndefault decision := {"decision": "AUTO_EXECUTE"}\n',
        encoding="utf-8",
    )
    return bundle_path


def _simulation_report(transaction_id: str) -> SimulationReport:
    return SimulationReport(
        transaction_id=transaction_id,
        simulation_status=SimulationStatus.SUCCESS,
        summary="ok",
        impact_metrics={"files_changed": 1},
        action_results=[
            ActionSimulationResult(
                action_id="action-1",
                status=SimulationStatus.SUCCESS,
                summary="ok",
            )
        ],
    )


def test_signed_policy_bundle_verifies_current_files(tmp_path: Path) -> None:
    bundle_path = _write_policy_bundle(tmp_path)
    manifest_path = write_policy_bundle_manifest(
        bundle_path=bundle_path,
        policy_version="gaep-policy-test",
        secret="policy-secret",
    )

    verification = verify_policy_bundle(
        bundle_path=bundle_path,
        policy_version="gaep-policy-test",
        secret="policy-secret",
        manifest_path=manifest_path,
    )

    assert verification.file_count == 1
    assert verification.bundle_hash
    assert verification.manifest_path == manifest_path


def test_sign_policy_bundle_script_writes_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle_path = _write_policy_bundle(tmp_path)
    monkeypatch.setenv("GAEP_POLICY_BUNDLE_SIGNING_SECRET", "policy-secret")

    exit_code = sign_policy_bundle_main(
        [str(bundle_path), "--policy-version", "gaep-policy-test"]
    )

    assert exit_code == 0
    verify_policy_bundle(
        bundle_path=bundle_path,
        policy_version="gaep-policy-test",
        secret="policy-secret",
    )


def test_signed_policy_bundle_rejects_tampered_files(tmp_path: Path) -> None:
    bundle_path = _write_policy_bundle(tmp_path)
    manifest_path = write_policy_bundle_manifest(
        bundle_path=bundle_path,
        policy_version="gaep-policy-test",
        secret="policy-secret",
    )
    (bundle_path / "gaep.rego").write_text(
        'package gaep\n\ndefault decision := {"decision": "REJECT"}\n',
        encoding="utf-8",
    )

    with pytest.raises(PolicyBundleIntegrityError):
        verify_policy_bundle(
            bundle_path=bundle_path,
            policy_version="gaep-policy-test",
            secret="policy-secret",
            manifest_path=manifest_path,
        )


def test_app_startup_fails_when_required_policy_bundle_is_unsigned(
    settings,
    tmp_path: Path,
) -> None:
    bundle_path = _write_policy_bundle(tmp_path)
    signed_settings = replace(
        settings,
        require_signed_policy_bundle=True,
        policy_bundle_path=bundle_path,
        policy_bundle_signing_secret="policy-secret",
    )

    with pytest.raises(PolicyBundleIntegrityError):
        with TestClient(create_app(signed_settings)):
            pass


def test_app_startup_accepts_trusted_policy_bundle(settings, tmp_path: Path) -> None:
    bundle_path = _write_policy_bundle(tmp_path)
    manifest_path = write_policy_bundle_manifest(
        bundle_path=bundle_path,
        policy_version=settings.policy_version,
        secret="policy-secret",
    )
    signed_settings = replace(
        settings,
        require_signed_policy_bundle=True,
        policy_bundle_path=bundle_path,
        policy_bundle_manifest_path=manifest_path,
        policy_bundle_signing_secret="policy-secret",
    )

    with TestClient(create_app(signed_settings)) as client:
        response = client.get("/health")

    assert response.status_code == 200


def test_policy_decision_is_bound_to_signed_bundle_hash(
    settings,
    tmp_path: Path,
    demo_repo,
) -> None:
    bundle_path = _write_policy_bundle(tmp_path)
    manifest_path = write_policy_bundle_manifest(
        bundle_path=bundle_path,
        policy_version=settings.policy_version,
        secret="policy-secret",
    )
    signed_settings = replace(
        settings,
        require_signed_policy_bundle=True,
        policy_bundle_path=bundle_path,
        policy_bundle_manifest_path=manifest_path,
        policy_bundle_signing_secret="policy-secret",
    )
    payload = build_transaction_payload(
        demo_repo,
        "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+signed policy\n",
    )
    transaction = TransactionEnvelope.model_validate(payload)

    decision = PolicyEngine(signed_settings).evaluate(
        transaction,
        _simulation_report(transaction.transaction_id),
    )
    verification = verify_policy_bundle(
        bundle_path=bundle_path,
        policy_version=settings.policy_version,
        secret="policy-secret",
        manifest_path=manifest_path,
    )

    assert decision.decision == PolicyDecisionType.AUTO_EXECUTE
    assert decision.policy_bundle_hash == verification.bundle_hash
