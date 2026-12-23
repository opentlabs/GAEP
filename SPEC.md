# GAEP v0.1: Governed Action Execution Protocol

## Status
Frozen (`gaep/v0.1`) for the v0.1.x release line. See [RELEASE.md](RELEASE.md) for the v0.1 versioning and breaking-change policy.

## Summary
GAEP, the **Governed Action Execution Protocol**, is a simulation-first, policy-gated protocol for safely executing **agent-proposed actions** against real systems.

GAEP does not try to standardize how agents reason, communicate, discover tools, or implement product-specific permission prompts. It standardizes the execution-governance contract between an agent's proposed action and a system's actual side effects.

GAEP is designed for:
- simulation before execution,
- policy-gated execution,
- explicit approval when required,
- auditable event recording,
- deterministic transaction status transitions,
- compensation support where reversibility is possible.

GAEP is **not** a general-purpose distributed transaction protocol and does **not** guarantee ACID semantics across arbitrary external systems.

In v0.1, the reference implementation ships four adapters:
- `git`: git-backed unified diff changes (primary reference adapter)
- `filesystem`: governed file writes inside an allowlisted root
- `postgres`: PostgreSQL protected-operation safety cases and exact-statement proxy execution
- `safety_gateway`: proposal-only classification and fail-closed default denial for protected production resources

---

## 1. Design Goals

GAEP v0.1 exists to give agents a safer path from "proposed action" to "executed action."

### Goals
- Standardize how an agent proposes one or more actions.
- Simulate expected impact before execution.
- Apply policy checks before execution.
- Execute actions through scoped adapters.
- Record a tamper-evident audit trail.
- Support compensation when an executed action needs to be undone.
- Keep the first implementation small, readable, and demoable.

### Non-Goals
- Cross-system distributed ACID transactions.
- Universal rollback guarantees.
- Fully autonomous approval workflows.
- Multi-tenant orchestration platform concerns.
- Production-grade secrets management, scheduling, or queue infrastructure.

---

## 2. Core Principles

1. **Simulation before execution**
   GAEP should estimate impact before attempting to mutate a target system.

2. **Policy before execution**
   GAEP should require a policy decision before an action is executed.

3. **Compensation over rollback**
   GAEP does not assume that all actions are truly reversible. The protocol uses **compensation** as the general abstraction. "Rollback" is a valid implementation of compensation only when the adapter can support it safely.

4. **Transaction-level execution semantics**
   GAEP reasons about execution at the transaction level, not merely the per-action level.

5. **Tamper-evident history**
   GAEP records transaction events in an append-only, hash-chained ledger.

6. **Minimal, explicit state machine**
   Transaction lifecycle states must be deterministic and validated.

---

## 3. Terminology

### Action
A single requested operation against a target system.

### Transaction
A set of one or more actions evaluated and executed together under a single transaction envelope.

### Simulation
A pre-execution step that estimates impact without mutating the target system permanently.

### Policy Decision
A system decision that determines whether a transaction is auto-executable, requires approval, or must be rejected.

### Execution
The act of applying a transaction to the target system.

### Compensation
A follow-up action intended to counteract the effect of a previously executed transaction. Compensation may restore prior state, partially restore prior state, or fail.

### Adapter
A scoped implementation that knows how to simulate, execute, and compensate actions for a specific target system.

---

## 4. Protocol Scope for v0.1

GAEP v0.1 supports:
- one or more actions in a transaction,
- simulation,
- policy evaluation,
- explicit approval state,
- execution through a single adapter family,
- compensation after execution,
- SQLite-backed tamper-evident ledger,
- FastAPI reference implementation,
- bearer-token auth with proposer and reviewer roles,
- optional human review UI for the reference server,
- local, generic HTTP, and OPA-backed policy providers.

GAEP v0.1 does **not** require:
- multiple heterogeneous adapters in one transaction,
- distributed consensus,
- background brokers,
- strong immutability beyond tamper evidence.

---

## 5. Data Model

The names below are protocol-level names. A reference implementation may map them to concrete classes or tables.

### 5.1 ActionRequest
Represents one requested action.

Required fields:
- `action_id`: UUID
- `action_type`: string
- `action_schema_version`: string
- `target`: object describing the target resource
- `payload`: adapter-specific action payload
- `idempotency_key`: string
- `preconditions`: optional list of adapter-specific preconditions
- `can_simulate`: boolean
- `can_compensate`: boolean
- `conflict_scope`: optional string or list used for concurrency control
- `meta`: object

Recommended `meta` fields:
- `confidence_score`: float in `[0, 1]`
- `proposed_by`: string
- `agent_id`: optional string
- `session_id`: optional string
- `timestamp`: RFC3339 timestamp
- `reason`: optional string

### 5.2 TransactionEnvelope
Represents a transaction containing one or more actions.

Required fields:
- `transaction_id`: UUID
- `protocol_version`: string
- `actions`: list of `ActionRequest`
- `status`: transaction status enum
- `created_at`: RFC3339 timestamp
- `submitted_by`: optional string
- `adapter_type`: string

Optional fields:
- `approval_required`: boolean
- `approval_reason`: optional string
- `approved_by`: optional string
- `approved_at`: optional timestamp
- `rejected_by`: optional string
- `rejected_at`: optional timestamp
- `rejection_reason`: optional string
- `correlation_id`: optional string

### 5.3 SimulationReport
Represents the result of a simulation.

Required fields:
- `transaction_id`: UUID
- `simulation_status`: enum
- `summary`: short text summary
- `impact_metrics`: object
- `action_results`: list of per-action simulation results
- `generated_at`: RFC3339 timestamp

Example `impact_metrics`:
- `files_changed`
- `insertions`
- `deletions`
- `paths_touched`
- `risk_score`
- `bytes_written`
- `created_files`
- `updated_files`

### 5.4 PolicyDecision
Represents the policy result for a transaction.

Required fields:
- `decision`: enum: `AUTO_EXECUTE | REQUIRE_APPROVAL | REJECT`
- `reason`: string
- `decided_at`: timestamp
- `policy_version`: string

Optional fields:
- `policy_bundle_hash`: optional string (recorded when signed policy bundle verification is active)

### 5.5 ExecutionRecord
Represents execution output.

Required fields:
- `transaction_id`: UUID
- `execution_status`: enum
- `adapter_results`: list
- `executed_at`: timestamp

### 5.6 CompensationRecord
Represents compensation output.

Required fields:
- `transaction_id`: UUID
- `compensation_status`: enum
- `details`: object
- `attempted_at`: timestamp

### 5.7 LedgerEntry
Represents one append-only ledger event.

Required fields:
- `ledger_entry_id`: UUID
- `transaction_id`: UUID
- `event_type`: string
- `event_payload`: JSON object
- `prev_hash`: string
- `hash`: string
- `timestamp`: timestamp
- `actor_type`: enum: `user | agent | system`
- `actor_id`: optional string
- `request_id`: optional string

Optional fields:
- `signature`: optional string (HMAC-SHA256 signature populated when ledger signing is enabled)

---

## 6. Transaction State Machine

GAEP v0.1 uses the following transaction states:
- `pending`
- `simulated`
- `awaiting_approval`
- `approved`
- `rejected`
- `executing`
- `executed`
- `execution_failed`
- `execution_uncertain`
- `compensating`
- `compensated`
- `compensation_failed`

### Allowed transitions
- `pending -> simulated`
- `pending -> rejected`
- `simulated -> awaiting_approval`
- `simulated -> executing`
- `simulated -> rejected`
- `awaiting_approval -> approved`
- `awaiting_approval -> rejected`
- `approved -> executing`
- `executing -> executed`
- `executing -> execution_failed`
- `executing -> execution_uncertain`
- `executed -> compensating`
- `compensating -> compensated`
- `compensating -> compensation_failed`

Terminal states (`rejected`, `execution_failed`, `execution_uncertain`, `compensated`, `compensation_failed`) have no outgoing transitions, apart from the break-glass override described in the notes below. Any other transition must be rejected.

### Notes
- `approved` is a short-lived state that exists to support explicit approval semantics.
- `execution_uncertain` is reached during startup crash recovery when a previous process exited while a transaction was in `executing`, parking the transaction in a terminal state so retries are refused until an operator investigates.
- Break-glass override: when break-glass is enabled, a `postgres` transaction in `rejected` or `awaiting_approval` moves directly to `approved` once the break-glass quorum is recorded, and then to `executing`. Each break-glass approval and the satisfied quorum are written to the ledger. Each break-glass approval must match the safety case stored for review; if the safety case changed, the server stores the fresh simulation, appends a `safety_case_changed` ledger event and refuses the approval, and reviewers approve the updated safety case. Policy rejection does not block break-glass, since overriding it is the purpose of the path.
- `compensated` does not imply perfect restoration of original state. It means the compensation path completed successfully according to the adapter.

---

## 7. Protocol Flow

### 7.1 Propose
A client submits a `TransactionEnvelope` with one or more actions.

The server must:
1. validate payload shape,
2. validate transaction state is initial,
3. persist an initial transaction record,
4. append a `transaction_proposed` ledger event.

### 7.2 Simulate
The server invokes the adapter in simulation mode.

The server must:
1. simulate all actions in transaction order,
2. collect per-action results,
3. derive transaction-level impact metrics,
4. persist the `SimulationReport`,
5. append a `transaction_simulated` ledger event,
6. transition transaction to `simulated`.

If simulation fails, the server transitions the transaction from `pending` to `rejected`, records the simulation error on the transaction, writes a ledger entry for the failure, and returns the original error to the caller. The same applies when policy evaluation fails (`policy_evaluation_failed`, `rejected_by` `policy_engine`) and when an `AUTO_EXECUTE` transaction is blocked before execution, for example by the kill switch or the execution rate limit (`execution_blocked`, `rejected_by` `execution_preflight`), so no transaction is left in `simulated`.

### 7.3 Evaluate Policy
The policy engine evaluates the simulated transaction.

Possible outcomes:
- `AUTO_EXECUTE`
- `REQUIRE_APPROVAL`
- `REJECT`

The server must persist the decision and append a `policy_decided` ledger event.

### 7.4 Approval
If the policy decision is `REQUIRE_APPROVAL`, the transaction must transition to `awaiting_approval`.

A separate approval action transitions it to `approved`.

For `postgres` transactions the reference implementation re-simulates before recording each approval, and the result must match the safety case and policy decision stored for review. If either changed, the server stores the fresh simulation and decision, appends a `safety_case_changed` ledger event, and refuses the approval with HTTP 403 (`authorization_error`) so reviewers can review the updated safety case and approve again; if policy now rejects the transaction, it moves to `rejected` with HTTP 403 (`policy_rejected`). A simulation error during approval leaves the transaction in `awaiting_approval`. A production-destructive transaction needs two unexpired approvals from distinct reviewers bound to the same safety-case hash and policy hash, so approvals given before a change stop counting, and execution checks the binding again. An approval also counts only while its reviewer authentication strength meets the currently required strength, so raising the requirement discounts weaker approvals already recorded.

Before moving a transaction to `approved`, the server checks that execution is currently allowed (approval binding, kill switch, execution rate limit). If it is not, the approval is refused and the transaction stays in `awaiting_approval`, so the same reviewer can approve again once the block clears. A quorum approval is stored before the server counts approvals, so two reviewers approving at the same moment reach quorum instead of each seeing only their own approval.

The reference implementation also supports explicit **manual rejection** from `awaiting_approval`, recording reviewer identity and rejection reason.

### 7.5 Execute
Execution applies the transaction through the adapter.

For v0.1, execution semantics are **transaction-level best effort with adapter-specific compensation**, not distributed atomic commit.

The server must:
1. validate current state,
2. transition to `executing`,
3. append an `execution_started` ledger event,
4. execute the transaction through the adapter,
5. persist an `ExecutionRecord`,
6. append an `execution_completed` or `execution_failed` event,
7. transition to `executed` or `execution_failed`.

### 7.6 Compensate
Compensation is an explicit follow-up operation after a transaction reaches `executed`.

The server must:
1. validate current state,
2. transition to `compensating`,
3. append a `compensation_started` ledger event,
4. invoke the adapter compensation path,
5. persist a `CompensationRecord`,
6. append a `compensation_completed` or `compensation_failed` event,
7. transition to `compensated` or `compensation_failed`.

### 7.7 Idempotency
- A duplicate `propose` request with the same transaction or action idempotency key must not create duplicate execution.
- A duplicate compensation request after a successful compensation should return the existing compensated state.

---

## 8. Adapter Contract

Each adapter must implement transaction-aware semantics for a constrained target system.

### Required adapter interface

```python
class Adapter:
    def simulate_transaction(self, transaction: TransactionEnvelope) -> SimulationReport:
        ...

    def execute_transaction(self, transaction: TransactionEnvelope) -> ExecutionRecord:
        ...

    def compensate_transaction(self, transaction: TransactionEnvelope, execution: ExecutionRecord) -> CompensationRecord:
        ...
```

### Adapter requirements
An adapter must document:
- supported `action_type` values,
- simulation capabilities and limitations,
- compensation capabilities and limitations,
- side effects,
- conflict scope behavior,
- idempotency behavior.

### Adapter requirements for v0.1
- single adapter family per transaction,
- deterministic action ordering,
- explicit error reporting,
- no silent partial success.

---

## 9. Git Reference Adapter (v0.1)

The git adapter is the reference adapter for GAEP v0.1.

### Supported target
A local git repository path under implementation-defined constraints.

### Supported action type
- `apply_unified_diff`

### Simulation behavior
The adapter should:
1. create a temporary sandbox or git worktree,
2. apply candidate diffs without modifying the primary working tree,
3. inspect resulting file changes,
4. return impact metrics.

### Execution behavior
The adapter should:
1. apply all transaction actions in a sandbox/worktree,
2. validate the combined result,
3. prepare a **single transaction commit** in an isolated clone or worktree,
4. apply that prepared commit back to the target branch only if the live target is still in the expected state,
5. return the resulting commit SHA and execution details.

### Compensation behavior
The adapter should:
1. create a compensating commit, typically via `git revert <transaction_commit_sha>`,
2. record whether compensation succeeded,
3. report conflicts or partial failures explicitly.

### Important note
Git compensation is not equivalent to universal rollback. It is the reference implementation of compensation for a versioned system.

---

## 10. Filesystem Reference Adapter (v0.1)

The filesystem adapter is a secondary reference adapter for GAEP v0.1.

### Supported target
A local directory under an implementation-defined allowlist.

### Supported action type
- `write_file`

### Simulation behavior
The adapter should:
1. validate the target root path,
2. validate that requested relative paths do not escape the governed root,
3. estimate the number of files affected and bytes written,
4. report path-level impact metrics without mutating unrelated files.

### Execution behavior
The adapter should:
1. write the requested files only within the governed root,
2. capture enough prior-state metadata to support compensation,
3. report per-path execution details.

### Compensation behavior
The adapter should:
1. restore prior file contents when they existed,
2. delete newly created files when safe,
3. surface missing metadata or restoration failures explicitly.

---

## 11. Policy Engine

GAEP v0.1 includes a simple built-in rule set and supports pluggable policy providers.

### Initial rules
- If `confidence_score < 0.5`, reject.
- If simulated `files_changed > 50`, require approval.
- Otherwise, auto-execute.

### Supported provider modes in the reference implementation
- `local`: built-in deterministic rules
- `http`: generic external HTTP policy endpoint
- `opa`: OPA/Rego endpoint returning a GAEP-compatible decision object

### Policy output
The policy engine must return a `PolicyDecision` with:
- decision,
- reason,
- policy version,
- timestamp.

### Policy requirements
- deterministic for the same inputs,
- side-effect free,
- serializable for audit.

When using external providers, the request payload should include the transaction, simulation report, and runtime context needed for reproducible policy decisions.

---

## 12. Ledger

GAEP v0.1 uses a SQLite-backed append-only ledger with hash chaining. The reference implementation can also attach an optional HMAC-backed signature to each ledger entry when ledger signing is enabled, and can externally anchor the current ledger head either into a JSONL file outside SQLite or into a remote HTTP anchor sink.

### Guarantees
The ledger is:
- append-only at the application layer,
- tamper-evident,
- locally verifiable.

The ledger is **not** strongly immutable in the cryptographic or distributed-consensus sense. HMAC-backed signatures improve local authenticity guarantees, but they are still trust-rooted in the configured signing secret rather than an external consensus or public-key transparency system.

Without signing or anchoring, tamper evidence covers edits that do not recompute the chain: anyone who can write the ledger database can rewrite it consistently from any entry onward. Signing makes a consistent rewrite require the signing secret, and anchoring makes a rewrite of entries at or before the anchored head detectable. `GAEP_ENV=production` requires both.

### Hash chaining
Each entry computes:

```text
hash = sha256(prev_hash + canonical_json(event_payload_and_metadata))
```

The hashed body covers the ledger entry ID, the timestamp, the transaction ID, the event type, the event payload, the actor type, the actor ID and the request ID, chained through `prev_hash`, so changing any of them breaks verification. When external anchoring is enabled, an entry is committed before it is anchored, so the ledger always records the state change; if the anchor write fails, the error is returned and the next successful append anchors the new head.
### Required events
At minimum:
- `transaction_proposed`
- `transaction_simulated`
- `policy_decided`
- `approval_recorded`
- `execution_started`
- `execution_completed`
- `execution_failed`
- `compensation_started`
- `compensation_completed`
- `compensation_failed`

### Integrity verification
The implementation should expose `verify_ledger_integrity()` and run it on startup.

If ledger signing is enabled, verification should also:
- require a signature on each ledger entry,
- recompute the expected signature from the persisted entry body,
- and fail startup or surface an integrity error when a signature is missing or mismatched.

If external anchoring is enabled, verification should also:
- read the latest external anchor record,
- require the anchored head hash and ledger entry ID to match the current ledger head; with ledger signing enabled, an anchor that lags the head after a failed anchor write is accepted if it matches an earlier entry in the verified chain, because every later entry has passed signature verification (this relies on the signing secret: anyone holding it and able to write the database can append entries that verify, and the anchor does not detect entries appended after it in that case),
- and fail startup or surface an integrity error when the anchor is missing, malformed, or mismatched.

For the HTTP reference backend:
- `POST /anchor` should accept a full anchor record per new ledger head,
- `GET /anchor` should return the latest anchor record as a JSON object,
- and a `404` response on `GET` may be treated as "no anchor exists yet."

---

## 13. API Surface (Reference Implementation)

The protocol does not require HTTP, but the reference implementation exposes HTTP endpoints through FastAPI (`gaep.app.main:app`).

### Transactions (`/transactions`)
- `POST /transactions`: Create a transaction and run validation, simulation, and policy evaluation. Persists the transaction, simulates it, evaluates policy, and returns `awaiting_approval`, returns HTTP 403 (`policy_rejected`) when rejected, or proceeds to execution if auto-executable.
- `GET /transactions`: List recent transactions, most recent first. Supports query parameters `limit` (1 to 200, default 50) and optional `status` filter.
- `GET /transactions/{transaction_id}`: Return current transaction state, transaction envelope, simulation report, policy decision, execution record, and compensation record if present.
- `POST /transactions/{transaction_id}/approve`: Approve an `awaiting_approval` transaction (or record one approval toward two-person quorum where required) and trigger execution once quorum is satisfied.
- `POST /transactions/{transaction_id}/break-glass/approve`: Record an emergency break-glass approval with `incident_reference` and `reason` for a `postgres` transaction in `rejected` or `awaiting_approval` when break-glass is enabled, triggering proxy execution once quorum is satisfied.
- `POST /transactions/{transaction_id}/reject`: Manually reject an `awaiting_approval` transaction and record reviewer identity plus reason.
- `POST /transactions/{transaction_id}/compensate`: Attempt compensation for an `executed` transaction.

### Audit (`/audit`)
- `GET /audit/ledger`: Return ledger signing status, anchor backend, current ledger head, and latest anchor record.
- `GET /audit/ledger/events`: List recent ledger entries in reverse sequence order. Supports query parameters `limit` (1 to 200, default 50) and optional `transaction_id` filter.
- `GET /audit/postgres-lockdown`: Run the PostgreSQL lockdown verifier and return the `LockdownReport`.
- `GET /audit/bypass-alerts`: List PostgreSQL bypass alerts. Supports query parameters `limit` (1 to 200, default 50) and optional `status` filter.
- `POST /audit/bypass-alerts/scan`: Scan `pg_stat_activity` for direct non-proxy PostgreSQL sessions and record any newly detected bypass alerts.
- `POST /audit/bypass-alerts/{alert_id}/acknowledge`: Mark a bypass alert as `acknowledged`.
- `POST /audit/bypass-alerts/{alert_id}/resolve`: Mark a bypass alert as `resolved`.

### Review UI (`/review`)
- `GET /review`: Render the HTML reviewer dashboard (redirects to `/review/login` when authentication is enabled and no valid session cookie is present).
- `GET /review/login`: Render the reviewer login page.
- `POST /review/login`: Validate a reviewer bearer token and issue a signed `gaep_review_session` HttpOnly cookie scoped to `/review`.
- `POST /review/logout`: Clear the review session cookie after CSRF validation.
- `GET /review/{transaction_id}`: Render the HTML detail view for one transaction.
- `POST /review/{transaction_id}/approve`: Submit a browser-based approval for an `awaiting_approval` transaction.
- `POST /review/{transaction_id}/reject`: Submit a browser-based rejection with reason.
- `POST /review/{transaction_id}/compensate`: Trigger compensation from the review UI for an `executed` transaction.
- `POST /review/bypass-alerts/{alert_id}/acknowledge`: Acknowledge a bypass alert from the review dashboard.
- `POST /review/bypass-alerts/{alert_id}/resolve`: Resolve a bypass alert from the review dashboard.

### Service and OpenAPI endpoints
- `GET /`: Redirect (`307`) to `/review`.
- `GET /health`: Return service health (`{"status": "ok"}`).
- `GET /metrics`: Return JSON request and operation metrics collected in-process.
- `GET /openapi.json` (`GET`, `HEAD`): OpenAPI schema document.
- `GET /docs`, `GET /docs/oauth2-redirect`, `GET /redoc` (`GET`, `HEAD`): Interactive API documentation routes.

### Response shape
Each transaction response (`TransactionResponse`) includes:
- `transaction_id`
- `status`
- `message`
- `transaction`
- `simulation_report` if available
- `policy_decision` if available
- `execution_record` if available
- `compensation_record` if available

### Optional auth model in the reference implementation
The current reference server supports:
- bearer-token API auth,
- proposer and reviewer roles,
- an authenticated review UI with signed browser sessions and CSRF checks scoped to `/review`.

---

## 14. Error Model

The reference implementation should use structured errors.

Suggested exception classes:
- `ValidationError`
- `SimulationError`
- `PolicyRejectedError`
- `PolicyEvaluationError`
- `ExecutionError`
- `CompensationError`
- `LedgerIntegrityError`
- `InvalidStateTransitionError`
- `AuthenticationError`
- `AuthorizationError`

Errors should be machine-readable and include:
- error code,
- message,
- transaction ID when available,
- retryability hint,
- adapter details when safe to expose.

---

## 15. Concurrency and Idempotency

GAEP v0.1 should support basic safeguards.

### Idempotency
- require transaction-level or action-level idempotency keys,
- do not execute the same request twice,
- return previously known state for duplicate requests.

### Concurrency
For v0.1, a reference implementation may serialize execution per `conflict_scope`.

For the git adapter, `conflict_scope` may be:
- repository path,
- repository path + file path prefix,
- repository path + branch.

---

## 16. Security and Safety Constraints

GAEP v0.1 should assume untrusted or partially trusted action proposals.

Minimum safeguards:
- validate repository path allowlists,
- validate filesystem root allowlists where applicable,
- restrict action types,
- use sandbox/worktree isolation for simulation,
- avoid arbitrary shell execution from payloads,
- log actor identity and request correlation IDs,
- reject actions that the adapter cannot simulate or compensate when policy requires those capabilities,
- protect authenticated browser review actions with signed sessions and CSRF checks.

---

## 17. Reference Implementation Scope

This section is non-normative. It describes the recommended v0.1 implementation.

### Recommended stack
- Python 3.10+
- FastAPI
- Pydantic v2
- Uvicorn
- SQLite
- Git CLI
- pytest
- httpx

### Recommended execution mode
Use **synchronous request flow** for the initial prototype.

Reason:
- easier correctness,
- simpler debugging,
- fewer moving parts.

An asyncio queue may be introduced in a later iteration when the synchronous path is stable.

### Recommended project structure

```text
gaep/
  app/
    main.py
    config.py
    auth.py
    db.py
    errors.py
    observability.py
    models/
      action.py
      api.py
      auth.py
      compensation.py
      execution.py
      ledger.py
      safety.py
      simulation.py
      transaction.py
    adapters/
      base.py
      filesystem_adapter.py
      git_adapter.py
      postgres_adapter.py
      safety_gateway_adapter.py
    services/
      anchor_store.py
      approval_service.py
      backup_evidence.py
      compensation_service.py
      credential_broker.py
      execution_service.py
      ledger_service.py
      policy_bundle.py
      policy_engine.py
      postgres_bypass.py
      postgres_catalog.py
      postgres_lockdown.py
      postgres_proxy.py
      postgres_sql.py
      production_readiness.py
      self_protection.py
      simulation_service.py
      transaction_service.py
    api/
      audit.py
      review.py
      transactions.py
    utils/
      git.py
      hashing.py
      sandbox.py
  anchor_service/
    main.py
    config.py
  postgres_proxy_service/
    main.py
    config.py
  mcp_server/
    main.py
  tools/
    install_lockdown.py
policies/opa/
schemas/
examples/
scripts/
tests/
gaep_cli.py
pyproject.toml
requirements.txt
compose.yaml
Dockerfile
SPEC.md
README.md
```

---

## 18. Test Plan

A v0.1 implementation should include at least the following tests.

### Model tests
- valid transaction parsing,
- invalid action payload rejection,
- invalid enum/state rejection.

### Policy tests
- low-confidence rejection,
- large-diff approval requirement,
- normal-case auto-execution,
- generic external HTTP provider behavior,
- OPA provider behavior and invalid-result rejection.

### Adapter tests
- simulation against demo repo,
- execution produces one transaction commit,
- compensation creates compensating commit,
- compensation conflict is surfaced clearly,
- filesystem write execution and compensation.

### Transaction flow tests
- propose → simulate → auto-execute,
- propose → simulate → require approval → approve → execute,
- propose → reject,
- executed → compensate,
- duplicate compensation is safe,
- authenticated reviewer login and browser approval flow,
- CSRF rejection for authenticated review actions.

### Correctness tests
- invalid state transitions are rejected,
- duplicate idempotency key does not duplicate execution,
- failed execution does not silently partially apply,
- ledger integrity verification detects tampering,
- startup fails or warns on corrupted ledger according to configuration.

---

## 19. Out of Scope for v0.1

The following should wait until after the first clean implementation:
- multi-adapter transactions,
- external job brokers,
- distributed ledger backends,
- policy DSL,
- remote repo execution,
- autonomous retry orchestration,
- general-purpose plugin marketplace.

---

## 20. Scope Statement

GAEP v0.1 is an open protocol and reference implementation for simulation-first, policy-gated execution of agent-proposed actions.

GAEP defines a governed-execution contract covering simulation, policy decision, approval, execution, compensation, and audit. It does not define agent-to-agent communication or tool discovery.

Avoid describing GAEP v0.1 as:
- universal rollback for AI agents,
- distributed transactions for arbitrary tools,
- guaranteed reversible execution across all systems.

---

## 21. Summary Statement

GAEP v0.1 is a simulation-first, policy-gated protocol for executing agent-proposed actions with explicit approval, auditability, and compensation support.
