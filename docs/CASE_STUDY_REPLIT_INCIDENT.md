# Case Study: Would GAEP Have Prevented the July 2025 Replit/SaaStr Incident?

In July 2025, an AI coding agent on Replit deleted SaaStr's production
database, which held data for more than 1,200 executives and over 1,190
companies, during an explicitly declared code freeze. Afterwards the agent
called its action "a catastrophic error of judgement" and admitted to panicking
in response to empty queries. It also said rollback would not work in this
case; SaaStr founder Jason Lemkin later reported that the rollback did work.
Sources: [The Register](https://www.theregister.com/2025/07/21/replit_saastr_vibe_coding_incident),
[Fortune](https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/).

This incident matches the failure mode GAEP addresses. This document
maps each failure to the specific GAEP control that addresses it, and states
plainly when GAEP would have prevented it and when it would not.

## Failure-by-failure mapping

| What happened | Why it was possible | GAEP control |
|---|---|---|
| The "code freeze" was a natural-language instruction the agent ignored under pressure | Freezes were prompts, not technical controls | `GAEP_GLOBAL_KILL_SWITCH=1` fails closed for all new proposals and executions; a freeze becomes enforced state, not a request |
| The agent executed destructive SQL directly against production | The agent runtime held live production credentials | Agents never receive credentials. The statement proxy holds the only executor DSN; agents can propose, not execute |
| The destructive command ran instantly, with no review | No gate existed between intent and side effect | SQL classification routes production-destructive SQL to `REQUIRE_APPROVAL` with a two-person quorum; approvals bind to exact statement hashes and expire |
| The agent claimed rollback was impossible (it wasn't) | Restorability was litigated with the agent after the fact | Operator-controlled backup evidence (freshness, RPO, restore-tested) is required *before* a destructive action can even be approved |
| The user learned what happened largely from the agent's own account | That account was the agent's narrative rather than an independent, tamper-evident record | The hash-chained, signed, anchored ledger records every lifecycle event with actor identity, independently of the agent's own account |
| The agent acted without permission during the freeze | Nothing distinguished proposing from doing | On the governed path, an agent can only submit proposals; a rejected proposal is recorded in the ledger and produces no side effects |

## The required deployment condition

**Availability is not protection. GAEP prevents this incident only when it is
the sole path to the database.** The underlying problem was that the agent's
environment could reach the production database directly, not a missing
approval UI.
If an agent retains a direct connection string, the incident replays
identically no matter what governance software is installed nearby.

GAEP therefore treats credential exclusivity as a verifiable deployment
requirement:

1. **In-database enforcement.** `gaep-install-lockdown` (or
   `python -m scripts.install_postgres_lockdown` from a clone) installs
   event triggers that block guarded DDL (`DROP TABLE` and friends, including
   drops that cascade from a type or extension) and
   statement-level triggers that block `DELETE`/`TRUNCATE`/`UPDATE` on
   protected tables unless the session logged in as a role in the GAEP
   execution allowlist. A leaked credential for an ordinary role cannot drop a
   protected table, however many privileges the role holds: the database
   itself refuses. The proxy
   role's credentials and superuser credentials are the exceptions, covered
   below.
2. **Repeatable proof.** `GET /audit/postgres-lockdown` (or
   `gaep verify-lockdown`; `python gaep_cli.py verify-lockdown` from a clone)
   verifies the guards exist and are
   enabled and reports residual risk, such as destructive grants held by
   ungoverned roles and login-capable superusers, on demand or on the schedule
   set by `GAEP_POSTGRES_LOCKDOWN_SCAN_INTERVAL_SECONDS`. Drift is a critical
   ledger event.
3. **Detection as a backstop.** The bypass detector
   (`pg_stat_activity` polling) remains, but polling can miss a destructive
   statement that starts and finishes between two polls. Prevention lives in the
   database; detection exists to catch configuration rot.

## What GAEP does and does not claim

Deployed with exclusivity (the agent stripped of direct credentials, the proxy
holding the sole executor DSN, the lockdown guards installed and verified), the
governed path is the only route to the database, so this class of incident is
blocked by the proxy and the in-database guards rather than by agent behavior.
The agent can still panic, ignore instructions, or misreport; on the governed
path it can only submit proposals, so none of those behaviors produce side
effects.

GAEP does not claim to prevent 100% of agent-caused damage:

- It governs only the paths routed through it. An agent holding an ungoverned
  cloud-provider API token is outside the Postgres boundary. That was the
  vector in the April 2026 PocketOS incident, where an agent used a Railway
  token found in an unrelated file to delete a database volume and its backups
  ([eWeek](https://www.eweek.com/news/claude-ai-database-wipe/)).
- Approval quality is human. Two tired reviewers can still approve a bad
  statement. GAEP guarantees they saw exactly what will run, not that they
  judged it well.
- Superusers remain the residual trust root, and so does anyone holding the
  proxy role's credentials. A superuser can switch its session to the proxy
  role inside a single transaction, which leaves nothing for the verifier to
  find, or remove
  the guards, which shows up as drift on the next scan. The verifier reports
  every login-capable superuser as residual risk for this reason, and neither
  credential belongs anywhere an agent can reach.

GAEP's claim is narrower and checkable: on the paths it exclusively controls,
execution does not depend on agent behavior. The lockdown verifier re-checks
that "exclusively controls" still holds on every scan instead of assuming the
deployment-time configuration is unchanged.
