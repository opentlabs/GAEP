# Security policy

GAEP exists to enforce a safety boundary, so any way around that boundary is a
vulnerability, even one that needs an unusual configuration.

## Reporting a vulnerability

Please do not report vulnerabilities in public issues, pull requests, or
discussions. Report them privately, in either of these ways:

- **GitHub private vulnerability reporting** (preferred): on the repository's
  **Security** tab, choose **Report a vulnerability**.
- **Email:** hello@opentlabs.com

Include the GAEP version or commit, your PostgreSQL version if it is relevant,
the steps to reproduce, and what you expected GAEP to block.

## What counts

For example:

- a session that did not log in as a role in the GAEP execution allowlist
  running a guarded statement against a protected table while the lockdown
  guards are installed, without superuser privileges;
- SQL that the proxy runs without human approval under the default policy
  unlocking the guards;
- the lockdown verifier reporting `locked_down` while a guard is missing or can
  be skipped;
- a transaction executing without the approvals its policy requires, or
  executing something other than what was approved;
- ledger entries changed without ledger verification detecting it;
- a proposer credential reaching a reviewer-only operation, such as approve,
  reject, break-glass, or compensate.

The known limits listed in
[docs/SAFETY_INVARIANTS.md](docs/SAFETY_INVARIANTS.md), such as `DROP DATABASE`
and single-user mode, are documented rather than new findings. A report that one
of them is worse than documented is still welcome.

## Supported versions

GAEP is at version 0.1. Security fixes go into the latest release.

## After you report

We will confirm that we received your report and keep you updated while we work
on a fix. Please give us a reasonable chance to release the fix before you
disclose the issue publicly.
