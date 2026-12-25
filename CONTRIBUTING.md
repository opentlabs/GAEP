# Contributing to GAEP

Issues and pull requests are welcome. GAEP's job is to make a safety boundary
provable, so changes are held to that standard: a claim about what GAEP blocks
needs a test that shows it.

## Before you start

For anything beyond a small fix, open an issue first and describe the problem
and the approach you have in mind. That saves you building something that does
not fit the project's scope.

## Contributor License Agreement

Before your first pull request can be merged, you need to accept the
[Contributor License Agreement](CLA.md). Do it by posting this sentence, exactly
as written, as a comment on your pull request:

> I have read the CLA Document and I hereby sign the CLA

You only need to do this once; it covers all your future contributions.

What it means, in short:

- You keep the copyright in your contributions.
- You give Open T Labs a broad license to use them, including the right to
  distribute them under licenses other than Apache-2.0. Every released version
  of GAEP stays available under the license it was released with.
- If you are contributing as part of your job, check that your employer allows
  it. Accepting the CLA confirms that they do. If your organization needs a
  separate signed corporate agreement, email hello@opentlabs.com.

[CLA.md](CLA.md) is the full text, and it is what applies.

## Development setup

You need Python 3.10 or later. Docker is needed only for the PostgreSQL
lockdown demo and the proxy smoke test.

```bash
make install   # creates .venv and installs GAEP in editable mode with dev deps
make test      # runs the test suite
```

Other useful targets:

- `make schemas` regenerates the checked-in JSON Schemas. Run it whenever you
  change a model, and commit the result.
- `make release-check` regenerates the schemas and runs the full test suite.
- `make lockdown-demo` starts a throwaway PostgreSQL with the lockdown guards
  installed, and `make lockdown-demo-down` removes it.
- `make postgres-smoke` runs the Docker Compose PostgreSQL proxy smoke test.

## Pull requests

- Keep each pull request to one change, and describe the behavior it changes.
- Add or update tests. Show a change to the lockdown guards, the verifier or
  the statement proxy working against a real PostgreSQL instance; an argument
  that it works is not enough. The live tests in `tests/test_postgres_*live.py`
  run when `GAEP_TEST_POSTGRES_ADMIN_DSN` holds a superuser DSN for a scratch
  server; each test module creates and drops its own database and roles.
- If a change moves a security boundary, update
  [docs/SAFETY_INVARIANTS.md](docs/SAFETY_INVARIANTS.md) and
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) in the same pull request.
- CI must pass. It builds the wheel, installs it into a clean virtualenv, runs
  the test suite on every supported Python version, and runs the live tests
  against PostgreSQL 16, 17, 18 and 19.

## Reporting a vulnerability

Please do not open a public issue for a way around the lockdown guards or the
approval flow. [SECURITY.md](SECURITY.md) explains how to report it privately.

## License

GAEP is licensed under the [Apache License 2.0](LICENSE). Contributions are
accepted under the terms of the [Contributor License Agreement](CLA.md).
