"""Deterministic v0.1 policy engine."""

from __future__ import annotations

import httpx
from pydantic import ValidationError as PydanticValidationError

from gaep.app.config import Settings
from gaep.app.errors import PolicyBundleIntegrityError, PolicyEvaluationError
from gaep.app.models.ledger import PolicyDecision, PolicyDecisionType
from gaep.app.models.simulation import SimulationReport
from gaep.app.models.transaction import TransactionEnvelope
from gaep.app.services.policy_bundle import verify_required_policy_bundle


class PolicyEngine:
    """Simple rule-based policy evaluation."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def evaluate(
        self, transaction: TransactionEnvelope, simulation: SimulationReport
    ) -> PolicyDecision:
        policy_bundle_hash = self._current_policy_bundle_hash()
        provider = self.settings.policy_provider.strip().lower()
        if provider == "local" and self.settings.external_policy_url:
            provider = "http"
        if provider == "local":
            return self._with_policy_bundle_hash(
                self._evaluate_local(transaction, simulation),
                policy_bundle_hash,
            )
        if provider == "http":
            return self._with_policy_bundle_hash(
                self._evaluate_external(transaction, simulation),
                policy_bundle_hash,
            )
        if provider == "opa":
            return self._with_policy_bundle_hash(
                self._evaluate_opa(transaction, simulation),
                policy_bundle_hash,
            )
        raise PolicyEvaluationError(
            "unknown policy provider configured",
            transaction_id=transaction.transaction_id,
            details={"policy_provider": self.settings.policy_provider},
        )

    def _evaluate_local(
        self, transaction: TransactionEnvelope, simulation: SimulationReport
    ) -> PolicyDecision:
        safety_decision = self._evaluate_safety_gateway(transaction, simulation)
        if safety_decision is not None:
            return safety_decision
        postgres_decision = self._evaluate_postgres(transaction, simulation)
        if postgres_decision is not None:
            return postgres_decision
        confidence_scores = [action.meta.confidence_score for action in transaction.actions]
        min_confidence = min(confidence_scores) if confidence_scores else 1.0
        files_changed = int(simulation.impact_metrics.get("files_changed", 0))
        if min_confidence < 0.5:
            return PolicyDecision(
                decision=PolicyDecisionType.REJECT,
                reason="minimum confidence score is below 0.5",
                policy_version=self.settings.policy_version,
            )
        if files_changed > 50:
            return PolicyDecision(
                decision=PolicyDecisionType.REQUIRE_APPROVAL,
                reason="simulation touched more than 50 files",
                policy_version=self.settings.policy_version,
            )
        return PolicyDecision(
            decision=PolicyDecisionType.AUTO_EXECUTE,
            reason="transaction meets the auto-execute policy",
            policy_version=self.settings.policy_version,
        )

    def _evaluate_safety_gateway(
        self, transaction: TransactionEnvelope, simulation: SimulationReport
    ) -> PolicyDecision | None:
        if transaction.adapter_type != "safety_gateway":
            return None
        metrics = simulation.impact_metrics
        if metrics.get("primary_and_backup_deletion"):
            return PolicyDecision(
                decision=PolicyDecisionType.REJECT,
                reason=(
                    "deleting primary data and backups in one transaction is "
                    "prohibited"
                ),
                policy_version=self.settings.policy_version,
            )
        if int(metrics.get("production_destructive_actions", 0)) > 0:
            return PolicyDecision(
                decision=PolicyDecisionType.REJECT,
                reason="production destructive actions are prohibited by default",
                policy_version=self.settings.policy_version,
            )
        if int(metrics.get("destructive_actions", 0)) > 0:
            return PolicyDecision(
                decision=PolicyDecisionType.REQUIRE_APPROVAL,
                reason="destructive protected-resource actions require approval",
                policy_version=self.settings.policy_version,
            )
        return PolicyDecision(
            decision=PolicyDecisionType.AUTO_EXECUTE,
            reason="non-destructive protected-resource action is allowed",
            policy_version=self.settings.policy_version,
        )

    def _evaluate_postgres(
        self, transaction: TransactionEnvelope, simulation: SimulationReport
    ) -> PolicyDecision | None:
        if transaction.adapter_type != "postgres":
            return None
        gaps = simulation.impact_metrics.get("blocking_evidence_gaps", [])
        if gaps:
            return PolicyDecision(
                decision=PolicyDecisionType.REJECT,
                reason="postgres destructive action is missing required safety evidence",
                policy_version=self.settings.policy_version,
            )
        production_destructive_actions = int(
            simulation.impact_metrics.get("production_destructive_actions", 0)
        )
        destructive_actions = int(simulation.impact_metrics.get("destructive_actions", 0))
        availability_risk_actions = int(
            simulation.impact_metrics.get("availability_risk_actions", 0)
        )
        if production_destructive_actions > 0:
            return PolicyDecision(
                decision=PolicyDecisionType.REQUIRE_APPROVAL,
                reason=(
                    "postgres production destructive actions require two-person "
                    "approval and proxy execution"
                ),
                policy_version=self.settings.policy_version,
            )
        if destructive_actions > 0 or availability_risk_actions > 0:
            return PolicyDecision(
                decision=PolicyDecisionType.REQUIRE_APPROVAL,
                reason="postgres risky actions require review before proxy execution",
                policy_version=self.settings.policy_version,
            )
        return PolicyDecision(
            decision=PolicyDecisionType.AUTO_EXECUTE,
            reason="postgres action is non-destructive",
            policy_version=self.settings.policy_version,
        )

    def _evaluate_external(
        self, transaction: TransactionEnvelope, simulation: SimulationReport
    ) -> PolicyDecision:
        assert self.settings.external_policy_url is not None
        payload = self._policy_input(transaction, simulation)
        try:
            response = httpx.post(
                self.settings.external_policy_url,
                json=payload,
                timeout=self.settings.external_policy_timeout_seconds,
            )
            response.raise_for_status()
            return self._coerce_policy_decision(response.json())
        except (httpx.HTTPError, ValueError, PydanticValidationError) as error:
            raise PolicyEvaluationError(
                "external policy evaluation failed",
                transaction_id=transaction.transaction_id,
                details={"policy_url": self.settings.external_policy_url},
            ) from error

    def _evaluate_opa(
        self, transaction: TransactionEnvelope, simulation: SimulationReport
    ) -> PolicyDecision:
        if not self.settings.opa_url:
            raise PolicyEvaluationError(
                "opa policy provider requires GAEP_OPA_URL",
                transaction_id=transaction.transaction_id,
                details={"policy_provider": self.settings.policy_provider},
            )
        url = self._opa_endpoint()
        try:
            response = httpx.post(
                url,
                json={"input": self._policy_input(transaction, simulation)},
                timeout=self.settings.external_policy_timeout_seconds,
            )
            response.raise_for_status()
            raw_body = response.json()
            raw_result = raw_body.get("result")
            if not isinstance(raw_result, dict):
                raise ValueError("opa response did not include an object result")
            return self._coerce_policy_decision(raw_result)
        except (httpx.HTTPError, ValueError, PydanticValidationError) as error:
            raise PolicyEvaluationError(
                "opa policy evaluation failed",
                transaction_id=transaction.transaction_id,
                details={"policy_url": url},
            ) from error

    def _policy_input(
        self, transaction: TransactionEnvelope, simulation: SimulationReport
    ) -> dict[str, object]:
        return {
            "transaction": transaction.model_dump(mode="json"),
            "simulation": simulation.model_dump(mode="json"),
            "context": {
                "app_name": self.settings.app_name,
                "protocol_version": self.settings.protocol_version,
                "policy_version": self.settings.policy_version,
                "policy_provider": self.settings.policy_provider,
            },
        }

    def _coerce_policy_decision(self, raw_decision: dict[str, object]) -> PolicyDecision:
        normalized = dict(raw_decision)
        decision = normalized.get("decision")
        if isinstance(decision, str):
            normalized["decision"] = decision.upper()
        if "policy_version" not in normalized:
            normalized["policy_version"] = self.settings.policy_version
        return PolicyDecision.model_validate(normalized)

    def _opa_endpoint(self) -> str:
        assert self.settings.opa_url is not None
        return self.settings.opa_url.rstrip("/") + "/" + self.settings.opa_policy_path.lstrip("/")

    def _current_policy_bundle_hash(self) -> str | None:
        try:
            verification = verify_required_policy_bundle(self.settings)
        except PolicyBundleIntegrityError:
            raise
        except Exception as error:
            raise PolicyEvaluationError(
                "signed policy bundle verification failed",
                details={"error_type": type(error).__name__},
            ) from error
        return verification.bundle_hash if verification is not None else None

    @staticmethod
    def _with_policy_bundle_hash(
        decision: PolicyDecision,
        policy_bundle_hash: str | None,
    ) -> PolicyDecision:
        if policy_bundle_hash is None:
            return decision
        return decision.model_copy(update={"policy_bundle_hash": policy_bundle_hash})
