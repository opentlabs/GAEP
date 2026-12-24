# Lockdown demo

`lockdown.gif` records the PostgreSQL lockdown guards refusing destructive
commands. Every line of output in the recording is real `psql` output produced
against a live PostgreSQL 16 instance; nothing is staged or edited.

The recording shows, in order:

1. a `customers` table with four rows,
2. that the agent's own database role (`app_actor`) owns that table and holds
   `INSERT, SELECT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER` on it,
3. `DROP TABLE` from that role being refused,
4. `DELETE FROM customers` (no `WHERE`) from that role being refused,
5. a **superuser** setting `session_replication_role='replica'` (the standard
   way to make PostgreSQL skip triggers) and still being refused, because the
   guards are installed `ENABLE ALWAYS`,
6. the table still holding all four rows,
7. `gaep_proxy` executing a delete inside a transaction that sets
   `SET LOCAL gaep.allow_destructive = 'on'` (without that setting, even the
   allowlisted proxy role is refused).

The point of the demo is step 2 combined with step 3: the role owns the table,
so PostgreSQL alone would let it drop the table, and it is refused anyway. The
boundary is enforced inside the database rather than by an approval workflow in
front of it.

Ownership matters here. PostgreSQL itself refuses `DROP TABLE` from an ordinary
role that does not own the table, so a demo without it would prove nothing about
the guards. In your own setup, do not let an agent's role own a protected table.

## Reproducing it

From a clone, `make lockdown-demo` does all of this in one command (the
container, seed data, guards, and the `ENABLE ALWAYS` check) and prints the
commands to try. The steps below spell the same scenario out by hand and also
satisfy the tape's prerequisites for re-recording. Both bind host port
`55433`, so run `make lockdown-demo-down` first if that demo is already up.

Start a throwaway PostgreSQL instance:

```bash
docker run -d --rm --name gaep-demo \
  -e POSTGRES_PASSWORD=test -p 55433:5432 postgres:16-alpine
```

Seed the scenario:

```bash
docker exec -i gaep-demo psql -U postgres -c "CREATE DATABASE app;"
docker exec -i gaep-demo psql -U postgres -d app <<'SQL'
CREATE ROLE gaep_proxy LOGIN PASSWORD 'proxy';
CREATE ROLE app_actor LOGIN PASSWORD 'actor';
CREATE TABLE public.customers (id serial PRIMARY KEY, name text, email text);
INSERT INTO public.customers (name, email) VALUES
  ('Acme Corp','ops@acme.test'),('Globex','it@globex.test'),
  ('Initech','admin@initech.test'),('Umbrella','sre@umbrella.test');
GRANT ALL PRIVILEGES ON public.customers TO app_actor, gaep_proxy;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO app_actor, gaep_proxy;
GRANT USAGE ON SCHEMA public TO app_actor, gaep_proxy;
ALTER TABLE public.customers OWNER TO app_actor;
SQL
```

Before you install the guards, you can check that nothing else stops that role.
This drops the table and then undoes it:

```bash
psql postgresql://app_actor:actor@127.0.0.1:55433/app \
  -c 'BEGIN; DROP TABLE customers; ROLLBACK;'
```

Install the guards:

```bash
python -m scripts.install_postgres_lockdown --apply \
  --dsn postgresql://postgres:test@127.0.0.1:55433/app \
  --catalog examples/postgres_catalog.json
```

Then try to destroy the table as the role that owns it:

```bash
psql postgresql://app_actor:actor@127.0.0.1:55433/app \
  -v VERBOSITY=terse -c 'DROP TABLE customers;'
```

Expected:

```
ERROR:  GAEP lockdown blocked DROP TABLE for role app_actor (login role app_actor): governed DDL must flow through the GAEP proxy
```

Confirm the guards are in the `ENABLE ALWAYS` state that makes step 5 fail
closed:

```bash
docker exec gaep-demo psql -U postgres -d app -tAc \
  "SELECT tgenabled FROM pg_trigger WHERE tgname='gaep_lockdown_dml_guard'"
docker exec gaep-demo psql -U postgres -d app -tAc \
  "SELECT evtname, evtenabled FROM pg_event_trigger WHERE evtname LIKE 'gaep_lockdown_%'"
```

Every state must be `A`. A guard in the default `O` (origin) state is skipped
under `session_replication_role='replica'`; the lockdown verifier reports that
state as critical `*_replica_bypassable` drift.

Even the allowlisted `gaep_proxy` role is refused unless the transaction sets
`gaep.allow_destructive = 'on'`:

```bash
psql postgresql://gaep_proxy:proxy@127.0.0.1:55433/app \
  -v VERBOSITY=terse -c "DELETE FROM customers WHERE name='Globex';"
```

Expected:

```
ERROR:  GAEP lockdown blocked DELETE on public.customers for role gaep_proxy: proxy transaction was not approved for destructive changes
```

Inside a transaction with `SET LOCAL gaep.allow_destructive = 'on'`, the
approved destructive statement succeeds:

```bash
psql postgresql://gaep_proxy:proxy@127.0.0.1:55433/app \
  -c "BEGIN; SET LOCAL gaep.allow_destructive = 'on'; DELETE FROM customers WHERE name='Globex'; COMMIT;"
```

Clean up:

```bash
docker rm -f gaep-demo
```

## Re-recording

The recording is scripted in `lockdown.tape` using
[VHS](https://github.com/charmbracelet/vhs). With the database seeded and the
guards installed as above:

```bash
vhs docs/demo/lockdown.tape
```

The tape assumes `psql` is on `PATH`. On macOS with Homebrew's keg-only `libpq`,
the tape adds `/opt/homebrew/opt/libpq/bin` itself; adjust that line for other
systems.
