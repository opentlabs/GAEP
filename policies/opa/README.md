# GAEP OPA Example Policy Pack

This folder contains a runnable example OPA policy pack for GAEP's `opa` policy provider mode.

## Files

- [gaep.rego](gaep.rego): example decision policy under `data.gaep.decision`
- [example_auto_execute_input.json](example_auto_execute_input.json): safe transaction that should auto-execute
- [example_require_approval_input.json](example_require_approval_input.json): transaction that should require approval
- [example_reject_input.json](example_reject_input.json): low-confidence transaction that should be rejected

## Decision Shape

GAEP sends OPA this payload:

```json
{
  "input": {
    "transaction": { "...": "GAEP transaction envelope" },
    "simulation": { "...": "GAEP simulation report" },
    "context": {
      "app_name": "GAEP",
      "protocol_version": "gaep/v0.1",
      "policy_version": "gaep-policy-v0.1",
      "policy_provider": "opa"
    }
  }
}
```

OPA should return a `result` object shaped like:

```json
{
  "decision": "AUTO_EXECUTE",
  "reason": "transaction meets the example OPA policy",
  "policy_version": "opa/gaep/example-v1"
}
```

## Example Rules

The sample policy evaluates six rules in order:

- rejects when any action has `confidence_score < 0.5`
- rejects when a `postgres` transaction has non-empty `blocking_evidence_gaps`
- requires approval when a `postgres` transaction has `production_destructive_actions > 0`
- requires approval when `files_changed > 50`
- requires approval when the simulation touches `.github/` or `infra/`
- requires approval when a Git target branch is `main` or `master`

The default decision is `AUTO_EXECUTE`. Any proposal that does not match one
of the rules above falls through to `AUTO_EXECUTE`, including proposals from
the `safety_gateway` adapter and non-production `postgres` proposals. Treat
this pack as a starting point and extend it with rules for your adapters and
environments before relying on it.

## Try It Locally

`gaep.rego` uses Rego v0 syntax (`default decision = ...` and `decision = ...`
without `if` or `contains`), so OPA 1.x requires the `--v0-compatible` flag.

If `opa` is installed, start a local OPA server from the repo root. Pass the
policy file rather than the folder: `opa run` loads every JSON file it is given
as data, and the example inputs in this folder conflict with each other.

```bash
opa run --v0-compatible --server --addr :8181 policies/opa/gaep.rego
```

Then evaluate the example inputs directly:

```bash
opa eval --v0-compatible -d policies/opa/gaep.rego -i policies/opa/example_auto_execute_input.json 'data.gaep.decision'
opa eval --v0-compatible -d policies/opa/gaep.rego -i policies/opa/example_require_approval_input.json 'data.gaep.decision'
opa eval --v0-compatible -d policies/opa/gaep.rego -i policies/opa/example_reject_input.json 'data.gaep.decision'
```

Or point the GAEP server at OPA:

```bash
GAEP_POLICY_PROVIDER=opa \
GAEP_OPA_URL=http://127.0.0.1:8181 \
GAEP_OPA_POLICY_PATH=/v1/data/gaep/decision \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

## Signed Bundle Check

For production-like runs, sign this folder and require GAEP to verify the
manifest before serving:

```bash
export GAEP_POLICY_BUNDLE_SIGNING_SECRET='replace-this-with-a-long-random-secret'
./.venv/bin/python scripts/sign_policy_bundle.py \
  policies/opa \
  --policy-version gaep-policy-v0.1

GAEP_REQUIRE_SIGNED_POLICY_BUNDLE=1 \
GAEP_POLICY_BUNDLE_PATH=$(pwd)/policies/opa \
GAEP_POLICY_BUNDLE_MANIFEST_PATH=$(pwd)/policies/opa/policy-bundle.manifest.json \
GAEP_POLICY_BUNDLE_SIGNING_SECRET="$GAEP_POLICY_BUNDLE_SIGNING_SECRET" \
./.venv/bin/uvicorn gaep.app.main:app --reload
```

Do not reuse the sample secret in a shared environment.

## Notes

- This pack is intentionally small and local-first. It demonstrates the OPA contract, not a complete production policy set. Because its fallback decision is `AUTO_EXECUTE`, adopters must add explicit rules for `safety_gateway`, non-production `postgres`, and any other adapters or environments before relying on it.
- The example inputs are snapshots of GAEP's current policy input shape and are useful for iterating on Rego without running the full server.
