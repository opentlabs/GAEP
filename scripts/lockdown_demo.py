"""Stand up a throwaway PostgreSQL instance with GAEP lockdown guards installed.

The demo exists so the claim in the README can be checked in about a minute:
a database role that owns a table and holds every privilege on it is still
refused when it tries to destroy that table, because the guards run inside the
database rather than in an approval layer in front of it.

Usage:
    python -m scripts.lockdown_demo            # start and seed
    python -m scripts.lockdown_demo --down     # remove the container
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time

import psycopg

from gaep.app.services.postgres_lockdown import (
    install_lockdown,
    render_lockdown_sql,
)

CONTAINER_NAME = "gaep-lockdown-demo"
IMAGE = "postgres:16-alpine"
HOST_PORT = 55433
DATABASE = "app"
SCHEMA_NAME = "public"
TABLE_NAME = "customers"
PROXY_ROLE = "gaep_proxy"
AGENT_ROLE = "app_actor"

ADMIN_DSN = f"postgresql://postgres:test@127.0.0.1:{HOST_PORT}/{DATABASE}"
BOOTSTRAP_DSN = f"postgresql://postgres:test@127.0.0.1:{HOST_PORT}/postgres"
AGENT_DSN = f"postgresql://{AGENT_ROLE}:actor@127.0.0.1:{HOST_PORT}/{DATABASE}"
PROXY_DSN = f"postgresql://{PROXY_ROLE}:proxy@127.0.0.1:{HOST_PORT}/{DATABASE}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--down",
        action="store_true",
        help="Remove the demo container and exit",
    )
    args = parser.parse_args(argv)

    if args.down:
        _run(["docker", "rm", "-f", CONTAINER_NAME], check=False)
        print(f"removed {CONTAINER_NAME}")
        return 0

    if not _docker_available():
        print(
            "docker is required for the lockdown demo but is not available",
            file=sys.stderr,
        )
        return 2

    print(f"[1/5] starting {IMAGE} as {CONTAINER_NAME} on port {HOST_PORT}")
    _run(["docker", "rm", "-f", CONTAINER_NAME], check=False, quiet=True)
    _run(
        [
            "docker", "run", "-d", "--rm",
            "--name", CONTAINER_NAME,
            "-e", "POSTGRES_PASSWORD=test",
            "-p", f"{HOST_PORT}:5432",
            IMAGE,
        ],
        quiet=True,
    )

    print("[2/5] waiting for postgres to accept connections")
    _wait_for_postgres(BOOTSTRAP_DSN)

    print(f"[3/5] seeding {DATABASE}.{SCHEMA_NAME}.{TABLE_NAME} and roles")
    _create_database()
    _seed(ADMIN_DSN)

    print("[4/5] installing lockdown guards")
    sql = render_lockdown_sql(
        [(SCHEMA_NAME, TABLE_NAME)],
        allowed_roles=(PROXY_ROLE,),
    )
    install_lockdown(ADMIN_DSN, sql)

    print("[5/5] verifying the guards are ENABLE ALWAYS")
    states = _guard_states(ADMIN_DSN)
    for guard, state in states.items():
        if state != "A":
            print(
                f"guard {guard} is in state {state!r}, expected 'A' (ENABLE ALWAYS)",
                file=sys.stderr,
            )
            return 1
    print(
        f"      ddl_guard={states['ddl_guard']}  drop_guard={states['drop_guard']}  "
        f"dml_guard={states['dml_guard']}"
    )

    _print_instructions()
    return 0


def _print_instructions() -> None:
    grants = _agent_grants(ADMIN_DSN)
    print(
        f"""
Ready. The {AGENT_ROLE!r} role owns {SCHEMA_NAME}.{TABLE_NAME} and holds these privileges on it:

    {grants}

Without the guards, PostgreSQL would let that role destroy the table. With
them, both of these are refused:

    docker exec {CONTAINER_NAME} psql "{AGENT_DSN.replace('127.0.0.1', 'localhost').replace(str(HOST_PORT), '5432')}" \\
      -v VERBOSITY=terse -c 'DROP TABLE {TABLE_NAME};'

    docker exec {CONTAINER_NAME} psql "{AGENT_DSN.replace('127.0.0.1', 'localhost').replace(str(HOST_PORT), '5432')}" \\
      -v VERBOSITY=terse -c 'DELETE FROM {TABLE_NAME};'

Even a superuser skipping triggers with replica mode is refused:

    docker exec {CONTAINER_NAME} psql -U postgres -d {DATABASE} -v VERBOSITY=terse \\
      -c "SET session_replication_role='replica'; DROP TABLE {TABLE_NAME};"

The allowlisted proxy role is also refused without the per-transaction
destructive-intent setting:

    docker exec {CONTAINER_NAME} psql "{PROXY_DSN.replace('127.0.0.1', 'localhost').replace(str(HOST_PORT), '5432')}" \\
      -v VERBOSITY=terse -c "DELETE FROM {TABLE_NAME} WHERE name='Globex';"

Inside a transaction that sets gaep.allow_destructive = 'on' (as the GAEP
proxy does for approved destructive transactions), it executes normally:

    docker exec {CONTAINER_NAME} psql "{PROXY_DSN.replace('127.0.0.1', 'localhost').replace(str(HOST_PORT), '5432')}" \\
      -c "BEGIN; SET LOCAL gaep.allow_destructive = 'on'; DELETE FROM {TABLE_NAME} WHERE name='Globex'; COMMIT;"

Tear down with:

    make lockdown-demo-down
"""
    )


def _docker_available() -> bool:
    try:
        subprocess.run(
            ["docker", "info"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False


def _run(command: list[str], *, check: bool = True, quiet: bool = False) -> None:
    result = subprocess.run(
        command,
        stdout=subprocess.DEVNULL if quiet else None,
        stderr=subprocess.PIPE if quiet else None,
        text=True,
    )
    if check and result.returncode != 0:
        if result.stderr:
            sys.stderr.write(result.stderr)
        raise SystemExit(f"command failed with exit code {result.returncode}: {' '.join(command)}")


def _wait_for_postgres(dsn: str, *, timeout_seconds: int = 90) -> None:
    deadline = time.monotonic() + timeout_seconds
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(dsn) as connection:
                connection.execute("SELECT 1")
            return
        except Exception as error:
            last_error = error
            time.sleep(1)
    raise RuntimeError(f"postgres did not become ready: {last_error}")


def _create_database() -> None:
    with psycopg.connect(BOOTSTRAP_DSN, autocommit=True) as connection:
        exists = connection.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s", (DATABASE,)
        ).fetchone()
        if not exists:
            connection.execute(f"CREATE DATABASE {DATABASE}")


def _seed(dsn: str) -> None:
    with psycopg.connect(dsn) as connection:
        with connection.transaction():
            for role, password in ((PROXY_ROLE, "proxy"), (AGENT_ROLE, "actor")):
                exists = connection.execute(
                    "SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)
                ).fetchone()
                if not exists:
                    connection.execute(
                        f"CREATE ROLE {role} LOGIN PASSWORD '{password}'"
                    )
            connection.execute(f"DROP TABLE IF EXISTS {SCHEMA_NAME}.{TABLE_NAME}")
            connection.execute(
                f"""
                CREATE TABLE {SCHEMA_NAME}.{TABLE_NAME} (
                    id serial PRIMARY KEY,
                    name text,
                    email text
                )
                """
            )
            connection.execute(
                f"""
                INSERT INTO {SCHEMA_NAME}.{TABLE_NAME} (name, email) VALUES
                    ('Acme Corp', 'ops@acme.test'),
                    ('Globex', 'it@globex.test'),
                    ('Initech', 'admin@initech.test'),
                    ('Umbrella', 'sre@umbrella.test')
                """
            )
            # The agent role is deliberately over-privileged. It owns the table
            # because PostgreSQL itself refuses DROP TABLE from any other
            # ordinary role, which would prove nothing about the guards.
            connection.execute(
                f"ALTER TABLE {SCHEMA_NAME}.{TABLE_NAME} OWNER TO {AGENT_ROLE}"
            )
            connection.execute(
                f"GRANT ALL PRIVILEGES ON {SCHEMA_NAME}.{TABLE_NAME} "
                f"TO {AGENT_ROLE}, {PROXY_ROLE}"
            )
            connection.execute(
                f"GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA {SCHEMA_NAME} "
                f"TO {AGENT_ROLE}, {PROXY_ROLE}"
            )
            connection.execute(
                f"GRANT USAGE ON SCHEMA {SCHEMA_NAME} TO {AGENT_ROLE}, {PROXY_ROLE}"
            )


def _guard_states(dsn: str) -> dict[str, str]:
    with psycopg.connect(dsn) as connection:
        dml = connection.execute(
            "SELECT tgenabled::text FROM pg_trigger WHERE tgname = %s",
            ("gaep_lockdown_dml_guard",),
        ).fetchone()
        ddl = connection.execute(
            "SELECT evtenabled::text FROM pg_event_trigger WHERE evtname = %s",
            ("gaep_lockdown_ddl_guard",),
        ).fetchone()
        drop = connection.execute(
            "SELECT evtenabled::text FROM pg_event_trigger WHERE evtname = %s",
            ("gaep_lockdown_drop_guard",),
        ).fetchone()
    return {
        "dml_guard": dml[0] if dml else "missing",
        "ddl_guard": ddl[0] if ddl else "missing",
        "drop_guard": drop[0] if drop else "missing",
    }


def _agent_grants(dsn: str) -> str:
    with psycopg.connect(dsn) as connection:
        row = connection.execute(
            """
            SELECT string_agg(privilege_type, ', ' ORDER BY privilege_type)
            FROM information_schema.role_table_grants
            WHERE grantee = %s AND table_name = %s
            """,
            (AGENT_ROLE, TABLE_NAME),
        ).fetchone()
    return row[0] if row and row[0] else "(none)"


if __name__ == "__main__":
    sys.exit(main())
