"""Regression coverage for the example OPA policy pack."""

from __future__ import annotations

import json
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
OPA_DIR = REPO_ROOT / "policies" / "opa"


def test_opa_example_pack_files_exist() -> None:
    assert (OPA_DIR / "README.md").exists()
    assert (OPA_DIR / "gaep.rego").exists()
    assert (OPA_DIR / "example_auto_execute_input.json").exists()
    assert (OPA_DIR / "example_require_approval_input.json").exists()
    assert (OPA_DIR / "example_reject_input.json").exists()


def test_opa_rego_pack_declares_expected_contract() -> None:
    rego = (OPA_DIR / "gaep.rego").read_text(encoding="utf-8")

    assert "package gaep" in rego
    assert "default decision" in rego
    assert '"decision": "AUTO_EXECUTE"' in rego
    assert '"decision": "REJECT"' in rego
    assert '"decision": "REQUIRE_APPROVAL"' in rego
    assert "confidence_score" in rego
    assert "paths_touched" in rego
    assert "postgres_missing_safety_evidence" in rego
    assert "postgres_production_destructive" in rego


def test_opa_example_inputs_match_gaep_policy_input_shape() -> None:
    for filename in (
        "example_auto_execute_input.json",
        "example_require_approval_input.json",
        "example_reject_input.json",
    ):
        payload = json.loads((OPA_DIR / filename).read_text(encoding="utf-8"))
        assert set(payload) == {"transaction", "simulation", "context"}
        assert payload["transaction"]["protocol_version"] == "gaep/v0.1"
        assert payload["simulation"]["simulation_status"] == "success"
        assert payload["context"]["policy_provider"] == "opa"
