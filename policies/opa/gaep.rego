package gaep

default decision = {
  "decision": "AUTO_EXECUTE",
  "reason": "transaction meets the example OPA policy",
  "policy_version": "opa/gaep/example-v1"
}

decision = {
  "decision": "REJECT",
  "reason": "minimum confidence score is below 0.5",
  "policy_version": "opa/gaep/example-v1"
} {
  low_confidence
} else = {
  "decision": "REJECT",
  "reason": "postgres destructive action is missing required safety evidence",
  "policy_version": "opa/gaep/example-v1"
} {
  postgres_missing_safety_evidence
} else = {
  "decision": "REQUIRE_APPROVAL",
  "reason": "postgres production destructive actions require two-person approval and proxy execution",
  "policy_version": "opa/gaep/example-v1"
} {
  postgres_production_destructive
} else = {
  "decision": "REQUIRE_APPROVAL",
  "reason": "simulation touched more than 50 files",
  "policy_version": "opa/gaep/example-v1"
} {
  large_change
} else = {
  "decision": "REQUIRE_APPROVAL",
  "reason": "sensitive paths require reviewer approval",
  "policy_version": "opa/gaep/example-v1"
} {
  touches_sensitive_path
} else = {
  "decision": "REQUIRE_APPROVAL",
  "reason": "writes to protected branches require reviewer approval",
  "policy_version": "opa/gaep/example-v1"
} {
  targets_protected_branch
}

low_confidence {
  some i
  action := input.transaction.actions[i]
  action.meta.confidence_score < 0.5
}

large_change {
  object.get(input.simulation.impact_metrics, "files_changed", 0) > 50
}

touches_sensitive_path {
  some i
  path := input.simulation.impact_metrics.paths_touched[i]
  startswith(path, ".github/")
}

touches_sensitive_path {
  some i
  path := input.simulation.impact_metrics.paths_touched[i]
  startswith(path, "infra/")
}

targets_protected_branch {
  some i
  target := input.transaction.actions[i].target
  object.get(target, "branch", "") == "main"
}

targets_protected_branch {
  some i
  target := input.transaction.actions[i].target
  object.get(target, "branch", "") == "master"
}

postgres_missing_safety_evidence {
  input.transaction.adapter_type == "postgres"
  count(object.get(input.simulation.impact_metrics, "blocking_evidence_gaps", [])) > 0
}

postgres_production_destructive {
  input.transaction.adapter_type == "postgres"
  object.get(input.simulation.impact_metrics, "production_destructive_actions", 0) > 0
}
