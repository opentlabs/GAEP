# Stopping AI agents at the database, and the bypass I shipped with it

The premise behind GAEP's PostgreSQL lockdown is that approval workflows sit in
the wrong place. If an AI agent holds a connection string to production, then
every gate in front of it is advisory: the review UI, the policy engine, the
two-person quorum. The agent can always open its own connection and skip all
of it. That is roughly what happened in the July 2025 incident where an agent
deleted a production database during a declared code freeze: the freeze was an
instruction, and instructions are not enforcement.

So the guards were moved into the database itself.

## What the guards do

Two pieces, installed by `gaep-install-lockdown` (the console script for
`gaep/tools/install_lockdown.py`, also runnable from a clone as
`python -m scripts.install_postgres_lockdown`):

A **DDL event trigger** on `ddl_command_start` that fires for guarded tags
(`DROP TABLE`, `ALTER TABLE`, and friends) and raises unless the session's
login role and its current role are both in the GAEP execution allowlist:

```sql
CREATE EVENT TRIGGER gaep_lockdown_ddl_guard
    ON ddl_command_start
    WHEN TAG IN ('DROP TABLE', 'ALTER TABLE', ...)
    EXECUTE FUNCTION public.gaep_lockdown_block_ddl();
```

And a **statement-level DML trigger** on each protected table, because event
triggers do not see DML at all:

```sql
CREATE TRIGGER gaep_lockdown_dml_guard
    BEFORE DELETE OR TRUNCATE OR UPDATE ON public.customers
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.gaep_lockdown_block_dml();
```

The guards protect each other: disabling the table trigger requires
`ALTER TABLE`, which the event trigger blocks.

This worked. The guards refuse even the role that owns the table:

```
ERROR:  GAEP lockdown blocked DROP TABLE for role app_actor (login role
        app_actor): governed DDL must flow through the GAEP proxy
```

So was a superuser. That felt like the end of the story.

## The bypass

PostgreSQL has a session setting called `session_replication_role`. It exists
for logical replication: when a replication process applies changes that already
fired triggers on the origin server, you do not want them fired again on the
replica. Setting it to `replica` makes PostgreSQL skip triggers.

Which triggers it skips depends on each trigger's *enable state*, stored in
`pg_trigger.tgenabled` and `pg_event_trigger.evtenabled`:

| State | Meaning | Fires under `replica`? |
|---|---|---|
| `O` | origin (**the default**) | **No** |
| `D` | disabled | No |
| `R` | replica | Yes |
| `A` | always | Yes |

`CREATE TRIGGER` produces state `O`. Both of my guards were in state `O`. So:

```
$ psql -c "SET session_replication_role='replica'; DELETE FROM customers;"
SET
DELETE 3
```

Every row gone. And the lockdown verifier, the component whose whole job is to
prove the guards are in place, still reported `locked_down`, because nothing
about the schema had changed. The bypass is session-local and leaves no trace.

Then the worse discovery. I assumed this affected only the DML triggers, since
`session_replication_role` is documented in terms of table triggers. I tested the
event trigger anyway:

```
$ psql -c "SET session_replication_role='replica'; DROP TABLE customers;"
SET
DROP TABLE
```

The table was gone. Event triggers have the same enable-state semantics, and
mine was also in state `O`. Both halves of the lockdown were bypassable, and I
would have shipped a partial fix if I had trusted the reasoning instead of
running it.

## The fix

Install both guards as `ENABLE ALWAYS`, so they fire in every replication mode:

```sql
ALTER TABLE public.customers ENABLE ALWAYS TRIGGER gaep_lockdown_dml_guard;
ALTER EVENT TRIGGER gaep_lockdown_ddl_guard ENABLE ALWAYS;
```

After that, the same commands are refused:

```
$ psql -c "SET session_replication_role='replica'; DROP TABLE customers;"
SET
ERROR:  GAEP lockdown blocked DROP TABLE for role postgres: governed DDL must
        flow through the GAEP proxy
```

The verifier was also tightened. It previously accepted any guard that was not
disabled; it now requires state `A` specifically, and reports anything else as
critical `*_replica_bypassable` drift, distinct from a fully disabled guard.
A guard that exists and looks healthy but is silently skippable is a different
failure than one that is visibly off, and the report should say which.

## How bad was it, precisely

By default this required superuser. `session_replication_role` is a protected
parameter:

```
$ psql "postgresql://app_actor:...@localhost/app" -c "SET session_replication_role='replica';"
ERROR:  permission denied to set parameter "session_replication_role"
```

Superusers were already documented as the residual trust root, since they can
drop the guards outright. On the face of it, the bypass sat inside a boundary
that was already conceded.

Two things make that framing too generous.

First, PostgreSQL 15 introduced `GRANT SET ON PARAMETER`, and it applies here:

```
$ psql -U postgres -c "GRANT SET ON PARAMETER session_replication_role TO app_actor;"
GRANT
```

After that grant, an ordinary application role can enter replica mode. With the
original `O`-state guards, that would have been a complete bypass by a
non-superuser: a real break of the privilege boundary, not a concession already
made. Any operator who had granted that parameter for replication tooling would
have silently lost the protection.

Second, and worse regardless of privilege: the documented tamper paths are
*loud*. Disabling the event trigger is DDL that the verifier catches as drift on
its next scan. Replica mode is quiet. The guards reported healthy while being
skipped, which breaks the property the verifier exists to provide.

## What is still not covered

The fix closes replica mode. It does not close everything, and the repository
says so in `docs/SAFETY_INVARIANTS.md`:

- `DROP DATABASE` is not interceptable by event triggers; restrict it with
  ownership and `CONNECT` privileges. The verifier now reports a database
  owner that is neither a superuser nor the proxy role.
- Single-user mode (`postgres --single`) does not fire triggers at all. That is
  a physical-access boundary.
- Direct DML against a child partition or inheritance child by name is not
  covered when only the parent table is cataloged.
- A `SECURITY DEFINER` function owned by an allowlisted role could launder
  access, because `current_user` becomes the owner. A later review found the
  same gap through foreign-key cascades and `SET ROLE`, so the guards now also
  require the login role (`session_user`) to be allowlisted, which none of
  those change.

The child table case now shows up as a verifier warning. The rest are written
down rather than left as unknowns.

## Update, December 2026: PostgreSQL 17 added another switch

The same kind of hole came back with a newer PostgreSQL. Version 17 added a
setting called `event_triggers`. While it is off, no event trigger fires, and
`ENABLE ALWAYS` makes no difference:

```
$ psql -c "SET event_triggers=off; DROP TABLE customers;"
SET
DROP TABLE
```

The rules are the same as for replica mode. Only a superuser can change the
setting by default, but `GRANT SET ON PARAMETER` can give it to an ordinary
role, and `ALTER ROLE` or `ALTER DATABASE` can turn it off for every new
session. In GAEP 0.1.1 the verifier did not look at it and reported
`locked_down` in all of those cases.

It was missed because the live tests ran only on PostgreSQL 16, where the
setting does not exist. Version 0.1.2 changes three things:

- The verifier reports as critical a database or role where the setting is off,
  and any role that has been granted it. The statement proxy refuses a writer
  role in either position.
- The live tests run on PostgreSQL 16, 17 and 18.
- One of those tests tries every on/off and multiple-choice setting the server
  has against the guards, so a future version that adds another switch like
  this one fails the test.

A superuser can still turn the setting off for its own session. No trigger can
prevent that, and it remains one more reason to keep superuser credentials away
from agents.

## The part worth generalizing

I found the first hole by reasoning about trigger semantics. I found the second,
the one that mattered more because it meant a partial fix, only by running the
attack against a real PostgreSQL instance. The reasoning was confident and
incomplete in exactly the way that ships vulnerabilities.

For a project whose entire claim is that a boundary is *provable*, the proof has
to be executable. That is why the repository ships the demo as something you can
run rather than something to take on faith:

```bash
make lockdown-demo
```

It stands up a throwaway PostgreSQL instance, grants an application role every
privilege on a protected table, installs the guards, and prints the commands to
try to destroy it yourself, including the replica-mode attempt described above.
