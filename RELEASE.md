## GAEP v0.1 Release Policy

This document freezes the expected release discipline for GAEP v0.1.

## Scope

GAEP v0.1 is the narrow, reference implementation of governed agent action execution described in [SPEC.md](SPEC.md).

For v0.1, the source of truth is:
- the lifecycle in the spec,
- the checked-in JSON Schemas in [schemas](schemas),
- the Python reference implementation in [gaep](gaep),
- and the conformance/regression tests in [tests](tests).

## Versioning Policy

### Protocol

- `gaep/v0.1` is the frozen protocol identifier for this release line.
- Any change that alters request validation, response shape, status semantics, error codes, or ledger entry semantics in a non-additive way is a breaking change.
- Additive fields are allowed only if:
  - existing clients can ignore them safely,
  - the checked-in schemas are updated,
  - and the OpenAPI and conformance expectations are updated in the same change.

### Reference Implementation

- Bug fixes, docs fixes, and operational hardening that do not break the frozen protocol may ship within the v0.1 line.
- New core protocol primitives should not land in v0.1 unless they are required to preserve correctness or security.
- New adapters may be added only if they do not alter the frozen lifecycle or schema contract.

## Breaking Change Policy

Treat the following as post-v0.1 unless forced by correctness:
- renaming statuses,
- changing error codes,
- changing required request fields,
- changing response field meanings,
- changing ledger hash inputs,
- changing anchor record semantics,
- changing approval semantics in a way that invalidates prior clients.

If a breaking change is unavoidable:
- document it explicitly,
- add a migration note,
- and move the release line forward instead of calling it a v0.1-compatible patch.

## Release Artifacts

A GAEP v0.1 release should include:
- the frozen spec,
- the README,
- [OPERATIONS.md](OPERATIONS.md),
- [CANONICAL_DEMO.md](CANONICAL_DEMO.md),
- the checked-in JSON Schemas,
- and a passing full test suite.

## Release Check

Before tagging a release:

```bash
make release-check
```

That command should:
- regenerate schemas,
- run the full test suite,
- and leave the repo in a releasable state.

## Tagging Guidance

When GAEP is ready for v0.1, tag from the commit that:
- passes `make release-check`,
- matches the checked-in schemas,
- and matches the frozen spec and README claims.

Suggested tag:

```bash
git tag v0.1.0
```

## Scope Discipline

Changes that do not improve the correctness or security of the frozen protocol should be deferred to v0.2 rather than added to the v0.1 line.
