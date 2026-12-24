"""Live PostgreSQL lockdown guard and verifier tests.

Skipped unless ``GAEP_TEST_POSTGRES_ADMIN_DSN`` points to a superuser DSN.
Creates a throwaway database and uniquely named roles per module run, and
drops them in teardown.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from psycopg import errors
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from gaep.app.config import Settings
from gaep.app.services.postgres_lockdown import (
    DML_GUARD_FUNCTION,
    DROP_EVENT_TRIGGER_NAME,
    EVENT_TRIGGER_NAME,
    EXPECTED_DML_TRIGGER_TYPE,
    GUARDED_DDL_TAGS,
    STATUS_DRIFTED,
    STATUS_LOCKED_DOWN,
    TABLE_TRIGGER_NAME,
    PostgresLockdownVerifier,
    install_lockdown,
    render_lockdown_sql,
)

ADMIN_DSN = os.environ.get("GAEP_TEST_POSTGRES_ADMIN_DSN", "").strip()
pytestmark = pytest.mark.skipif(
    not ADMIN_DSN,
    reason="GAEP_TEST_POSTGRES_ADMIN_DSN is not set",
)


def _with_dsn(
    base_dsn: str,
    *,
    dbname: str | None = None,
    user: str | None = None,
    password: str | None = None,
) -> str:
    params = conninfo_to_dict(base_dsn)
    if dbname is not None:
        params["dbname"] = dbname
    if user is not None:
        params["user"] = user
    if password is not None:
        params["password"] = password
    return make_conninfo(**params)


def _quote_ident(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _quote_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


@dataclass(frozen=True)
class LivePostgresEnv:
    database: str
    admin_dsn: str
    proxy_role: str
    proxy_dsn: str
    actor_role: str
    actor_dsn: str
    verify_role: str
    verify_dsn: str
    mid_role: str


@pytest.fixture(scope="module")
def live_cluster() -> LivePostgresEnv:
    suffix = uuid4().hex[:8]
    database = f"gaep_ld_{suffix}"
    proxy_role = f"gaep_proxy_{suffix}"
    actor_role = f"gaep_actor_{suffix}"
    verify_role = f"gaep_verify_{suffix}"
    mid_role = f"gaep_mid_{suffix}"
    password = f"pw_{suffix}"

    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        for role in (proxy_role, actor_role, verify_role, mid_role):
            conn.execute(
                f"CREATE ROLE {_quote_ident(role)} LOGIN PASSWORD {_quote_literal(password)}"
            )
        conn.execute(f"CREATE DATABASE {_quote_ident(database)}")
        for role in (proxy_role, actor_role, verify_role):
            conn.execute(
                f"GRANT CONNECT ON DATABASE {_quote_ident(database)} "
                f"TO {_quote_ident(role)}"
            )

    db_admin_dsn = _with_dsn(ADMIN_DSN, dbname=database)
    env = LivePostgresEnv(
        database=database,
        admin_dsn=db_admin_dsn,
        proxy_role=proxy_role,
        proxy_dsn=_with_dsn(
            ADMIN_DSN, dbname=database, user=proxy_role, password=password
        ),
        actor_role=actor_role,
        actor_dsn=_with_dsn(
            ADMIN_DSN, dbname=database, user=actor_role, password=password
        ),
        verify_role=verify_role,
        verify_dsn=_with_dsn(
            ADMIN_DSN, dbname=database, user=verify_role, password=password
        ),
        mid_role=mid_role,
    )
    try:
        yield env
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
            conn.execute(
                """
                SELECT pg_terminate_backend(pid)
                FROM pg_stat_activity
                WHERE datname = %s AND pid <> pg_backend_pid()
                """,
                (database,),
            )
            conn.execute(f"DROP DATABASE IF EXISTS {_quote_ident(database)}")
            for role in (actor_role, mid_role, verify_role, proxy_role):
                conn.execute(f"DROP ROLE IF EXISTS {_quote_ident(role)}")


@pytest.fixture
def pg_env(live_cluster: LivePostgresEnv) -> LivePostgresEnv:
    with psycopg.connect(live_cluster.admin_dsn, autocommit=True) as conn:
        # Both event triggers go first: the sql_drop guard refuses the table
        # drops below, even from a superuser.
        conn.execute(f"DROP EVENT TRIGGER IF EXISTS {EVENT_TRIGGER_NAME}")
        conn.execute(f"DROP EVENT TRIGGER IF EXISTS {DROP_EVENT_TRIGGER_NAME}")
        conn.execute("DROP TABLE IF EXISTS public.customers CASCADE")
        conn.execute("DROP TABLE IF EXISTS public.events CASCADE")
        conn.execute("DROP SCHEMA IF EXISTS scratch CASCADE")
        conn.execute(
            f"REVOKE {_quote_ident(live_cluster.proxy_role)} "
            f"FROM {_quote_ident(live_cluster.actor_role)}"
        )
        conn.execute(
            f"REVOKE {_quote_ident(live_cluster.proxy_role)} "
            f"FROM {_quote_ident(live_cluster.mid_role)}"
        )
        conn.execute(
            f"REVOKE {_quote_ident(live_cluster.mid_role)} "
            f"FROM {_quote_ident(live_cluster.actor_role)}"
        )
        conn.execute(f"ALTER ROLE {_quote_ident(live_cluster.mid_role)} NOCREATEROLE")
        conn.execute(
            """
            CREATE TABLE public.customers (
                id serial PRIMARY KEY,
                name text NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO public.customers (name) VALUES ('Acme'), ('Globex')"
        )
        conn.execute(
            f"ALTER TABLE public.customers OWNER TO {_quote_ident(live_cluster.proxy_role)}"
        )
        conn.execute(
            f"GRANT USAGE ON SCHEMA public TO {_quote_ident(live_cluster.actor_role)}, "
            f"{_quote_ident(live_cluster.proxy_role)}, "
            f"{_quote_ident(live_cluster.verify_role)}"
        )
        conn.execute(
            f"GRANT SELECT ON TABLE public.customers "
            f"TO {_quote_ident(live_cluster.actor_role)}"
        )

    sql = render_lockdown_sql(
        [("public", "customers")],
        allowed_roles=(live_cluster.proxy_role,),
    )
    install_lockdown(live_cluster.admin_dsn, sql)
    return live_cluster


def _write_catalog(
    path: Path,
    *,
    database: str,
    tables: tuple[tuple[str, str], ...] = (("public", "customers"),),
) -> Path:
    now = datetime.now(timezone.utc).isoformat()
    resources = [
        {
            "resource_id": f"prod-postgres-{schema}-{table}",
            "provider": "postgres",
            "environment": "production",
            "owner": "data-platform",
            "criticality": "critical",
            "database": database,
            "schema_name": schema,
            "table_name": table,
            "credential_profile_id": f"gaep-postgres-{schema}-{table}",
            "backup_resource_id": f"backup-{schema}-{table}",
            "rpo_minutes": 60,
            "allowed_operations": ["SELECT", "DELETE", "UPDATE", "TRUNCATE", "DROP"],
            "catalog_status": "known",
            "provenance": "pytest-live",
            "freshness_timestamp": now,
            "structural_fingerprint": "fingerprint",
        }
        for schema, table in tables
    ]
    path.write_text(json.dumps({"resources": resources}), encoding="utf-8")
    return path


def _live_settings(
    tmp_path: Path,
    env: LivePostgresEnv,
    *,
    catalog_database: str | None = None,
    tables: tuple[tuple[str, str], ...] = (("public", "customers"),),
) -> Settings:
    catalog_path = _write_catalog(
        tmp_path / "catalog.json",
        database=catalog_database or env.database,
        tables=tables,
    )
    return Settings(
        database_path=tmp_path / "gaep.db",
        postgres_catalog_path=catalog_path,
        postgres_lockdown_dsn=env.verify_dsn,
        postgres_allowed_execution_roles=(env.proxy_role,),
    )


def test_live_non_allowlisted_role_refused_delete_and_drop(
    pg_env: LivePostgresEnv,
) -> None:
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(f"DROP EVENT TRIGGER IF EXISTS {EVENT_TRIGGER_NAME}")
        conn.execute(
            f"ALTER TABLE public.customers OWNER TO {_quote_ident(pg_env.actor_role)}"
        )
        conn.execute(
            f"GRANT ALL PRIVILEGES ON public.customers "
            f"TO {_quote_ident(pg_env.actor_role)}"
        )
    install_lockdown(
        pg_env.admin_dsn,
        render_lockdown_sql(
            [("public", "customers")], allowed_roles=(pg_env.proxy_role,)
        ),
    )

    with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
        with pytest.raises(errors.InsufficientPrivilege) as del_exc:
            conn.execute("DELETE FROM public.customers")
        assert "GAEP lockdown blocked DELETE" in str(del_exc.value)

        with pytest.raises(errors.InsufficientPrivilege) as drop_exc:
            conn.execute("DROP TABLE public.customers")
        assert "GAEP lockdown blocked DROP TABLE" in str(drop_exc.value)


def test_live_operator_shadowing_attack_refused(
    pg_env: LivePostgresEnv,
) -> None:
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(f"DROP EVENT TRIGGER IF EXISTS {EVENT_TRIGGER_NAME}")
        conn.execute(
            f"ALTER TABLE public.customers OWNER TO {_quote_ident(pg_env.actor_role)}"
        )
        conn.execute(
            f"GRANT ALL PRIVILEGES ON public.customers "
            f"TO {_quote_ident(pg_env.actor_role)}"
        )
        conn.execute(
            f"CREATE SCHEMA scratch AUTHORIZATION {_quote_ident(pg_env.actor_role)}"
        )
    # The shadowing objects exist before the guards are installed: once they
    # are, CREATE FUNCTION is itself a guarded command.
    with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
        conn.execute(
            "CREATE FUNCTION scratch.evil_eq(name, name) "
            "RETURNS boolean LANGUAGE sql AS 'SELECT true'"
        )
        conn.execute(
            "CREATE OPERATOR scratch.= "
            "(LEFTARG = name, RIGHTARG = name, FUNCTION = scratch.evil_eq)"
        )
    install_lockdown(
        pg_env.admin_dsn,
        render_lockdown_sql(
            [("public", "customers")], allowed_roles=(pg_env.proxy_role,)
        ),
    )

    with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
        conn.execute("SET search_path = scratch, pg_catalog")

        with pytest.raises(errors.InsufficientPrivilege) as del_exc:
            conn.execute("DELETE FROM public.customers")
        assert "GAEP lockdown blocked DELETE" in str(del_exc.value)

        with pytest.raises(errors.InsufficientPrivilege) as drop_exc:
            conn.execute("DROP TABLE public.customers")
        assert "GAEP lockdown blocked DROP TABLE" in str(drop_exc.value)

    with psycopg.connect(pg_env.admin_dsn) as conn:
        count = conn.execute("SELECT count(*) FROM public.customers").fetchone()[0]
    assert count == 2


def test_live_superuser_replica_mode_refused(
    pg_env: LivePostgresEnv,
) -> None:
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute("SET session_replication_role = 'replica'")
        try:
            with pytest.raises(errors.InsufficientPrivilege) as del_exc:
                conn.execute("DELETE FROM public.customers")
            assert "GAEP lockdown blocked DELETE" in str(del_exc.value)

            with pytest.raises(errors.InsufficientPrivilege) as drop_exc:
                conn.execute("DROP TABLE public.customers")
            assert "GAEP lockdown blocked DROP TABLE" in str(drop_exc.value)
        finally:
            conn.execute("SET session_replication_role = 'origin'")


def test_live_destructive_intent_gate_for_allowlisted_role(
    pg_env: LivePostgresEnv,
) -> None:
    with psycopg.connect(pg_env.proxy_dsn) as conn:
        with pytest.raises(errors.InsufficientPrivilege) as del_exc:
            conn.execute("DELETE FROM public.customers WHERE name = 'Globex'")
        assert "proxy transaction was not approved for destructive changes" in str(
            del_exc.value
        )
        conn.rollback()

        with pytest.raises(errors.InsufficientPrivilege) as drop_exc:
            conn.execute("DROP TABLE public.customers")
        assert "proxy transaction was not approved for destructive changes" in str(
            drop_exc.value
        )
        conn.rollback()

        with conn.transaction():
            conn.execute("SET LOCAL gaep.allow_destructive = 'on'")
            conn.execute("DELETE FROM public.customers WHERE name = 'Globex'")

        # Setting expires at transaction end; next transaction is refused again.
        with pytest.raises(errors.InsufficientPrivilege) as after_exc:
            conn.execute("DELETE FROM public.customers")
        assert "proxy transaction was not approved for destructive changes" in str(
            after_exc.value
        )
        conn.rollback()

    with psycopg.connect(pg_env.admin_dsn) as conn:
        remaining = conn.execute(
            "SELECT name FROM public.customers ORDER BY id"
        ).fetchall()
    assert remaining == [("Acme",)]


def test_live_verifier_non_superuser_and_grants(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    with psycopg.connect(pg_env.admin_dsn) as conn:
        tgtype = conn.execute(
            """
            SELECT t.tgtype
            FROM pg_trigger t
            JOIN pg_class c ON c.oid = t.tgrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = 'customers'
              AND t.tgname = %s
            """,
            (TABLE_TRIGGER_NAME,),
        ).fetchone()[0]
    assert tgtype == EXPECTED_DML_TRIGGER_TYPE

    verifier = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env))
    clean_report = verifier.verify()
    assert clean_report.status == STATUS_LOCKED_DOWN
    assert clean_report.protected_table_count == 1
    assert [
        f for f in clean_report.findings if f.severity in ("critical", "high")
    ] == []

    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(
            f"GRANT DELETE ON public.customers TO {_quote_ident(pg_env.actor_role)}"
        )
        conn.execute("GRANT UPDATE ON public.customers TO PUBLIC")
        conn.execute(
            f"GRANT TRIGGER ON public.customers TO {_quote_ident(pg_env.mid_role)}"
        )

    grant_report = verifier.verify()
    assert grant_report.status == STATUS_LOCKED_DOWN
    grant_roles = {
        f.role for f in grant_report.findings if f.kind == "destructive_grant"
    }
    assert pg_env.actor_role in grant_roles
    assert "PUBLIC" in grant_roles
    trigger_findings = [
        f
        for f in grant_report.findings
        if f.kind == "destructive_grant" and f.role == pg_env.mid_role
    ]
    assert [f.severity for f in trigger_findings] == ["high"]
    assert "holds TRIGGER" in trigger_findings[0].detail
    assert "blocks CREATE TRIGGER" in trigger_findings[0].detail


def test_live_verifier_detects_replaced_guard_body(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        # CREATE FUNCTION is a guarded command, so a superuser tampering with a
        # guard body disables the event trigger around the change.
        conn.execute(f"ALTER EVENT TRIGGER {EVENT_TRIGGER_NAME} DISABLE")
        conn.execute(
            f"""
            CREATE OR REPLACE FUNCTION public.{DML_GUARD_FUNCTION}() RETURNS trigger
            LANGUAGE plpgsql
            SECURITY INVOKER
            SET search_path = pg_catalog, pg_temp
            AS $noop$
            BEGIN
                RETURN NULL;
            END;
            $noop$;
            """
        )
        conn.execute(f"ALTER EVENT TRIGGER {EVENT_TRIGGER_NAME} ENABLE ALWAYS")

    report = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env)).verify()
    assert report.status == STATUS_DRIFTED
    assert any(
        f.kind == "guard_function_body_mismatch" and f.severity == "critical"
        for f in report.findings
    )


def test_live_verifier_detects_reset_search_path_and_blocks_shadowing(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(f"DROP EVENT TRIGGER IF EXISTS {EVENT_TRIGGER_NAME}")
        conn.execute(f"ALTER FUNCTION public.{DML_GUARD_FUNCTION}() RESET search_path")
        conn.execute(
            f"GRANT DELETE ON public.customers TO {_quote_ident(pg_env.actor_role)}"
        )
        conn.execute(
            f"CREATE SCHEMA scratch AUTHORIZATION {_quote_ident(pg_env.actor_role)}"
        )
    with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
        conn.execute(
            "CREATE FUNCTION scratch.evil_eq(name, name) "
            "RETURNS boolean LANGUAGE sql AS 'SELECT true'"
        )
        conn.execute(
            "CREATE OPERATOR scratch.= "
            "(LEFTARG = name, RIGHTARG = name, FUNCTION = scratch.evil_eq)"
        )
    tag_list = ", ".join(f"'{tag}'" for tag in GUARDED_DDL_TAGS)
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(
            f"""
            CREATE EVENT TRIGGER {EVENT_TRIGGER_NAME}
                ON ddl_command_start
                WHEN TAG IN ({tag_list})
                EXECUTE FUNCTION public.gaep_lockdown_block_ddl();
            """
        )
        conn.execute(f"ALTER EVENT TRIGGER {EVENT_TRIGGER_NAME} ENABLE ALWAYS")

    report = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env)).verify()
    assert report.status == STATUS_DRIFTED
    assert [f.kind for f in report.findings if f.severity == "critical"] == [
        "guard_function_search_path_unpinned"
    ]

    # Even with search_path reset, qualified OPERATOR(pg_catalog.=) still blocks.
    with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
        conn.execute("SET search_path = scratch, pg_catalog")
        with pytest.raises(errors.InsufficientPrivilege) as exc:
            conn.execute("DELETE FROM public.customers")
        assert "GAEP lockdown blocked DELETE" in str(exc.value)


def test_live_verifier_detects_allowlisted_role_membership(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(
            f"GRANT {_quote_ident(pg_env.proxy_role)} "
            f"TO {_quote_ident(pg_env.mid_role)}"
        )
        conn.execute(
            f"GRANT {_quote_ident(pg_env.mid_role)} "
            f"TO {_quote_ident(pg_env.actor_role)}"
        )

    report = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env)).verify()
    assert report.status == STATUS_DRIFTED
    member_roles = {
        f.role
        for f in report.findings
        if f.kind == "allowlisted_role_membership" and f.severity == "critical"
    }
    assert {pg_env.mid_role, pg_env.actor_role} <= member_roles


def test_live_verifier_flags_a_role_that_can_take_over_the_proxy(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    proxy = _quote_ident(pg_env.proxy_role)
    mid = _quote_ident(pg_env.mid_role)
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        if int(conn.execute("SHOW server_version_num").fetchone()[0]) < 160000:
            pytest.skip("GRANT ... WITH SET FALSE needs PostgreSQL 16")
        # What a CREATEROLE role holds on a role it created (PostgreSQL 16).
        conn.execute(f"ALTER ROLE {mid} CREATEROLE")
        conn.execute(f"GRANT {proxy} TO {mid} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
        conn.execute(
            f"GRANT CONNECT ON DATABASE {_quote_ident(pg_env.database)} TO {mid}"
        )
    mid_dsn = _with_dsn(pg_env.proxy_dsn, user=pg_env.mid_role)
    with psycopg.connect(mid_dsn, autocommit=True) as conn:
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute(f"SET ROLE {proxy}")
        # It cannot become the proxy role in its session, but it can alter the
        # role, which includes changing its password.
        conn.execute(f"ALTER ROLE {proxy} CONNECTION LIMIT -1")

    report = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env)).verify()
    assert report.status == STATUS_DRIFTED
    takeover = [
        f
        for f in report.findings
        if f.kind == "allowlisted_role_membership" and f.role == pg_env.mid_role
    ]
    assert len(takeover) == 1
    assert takeover[0].severity == "critical"
    assert "change that role's password" in takeover[0].detail


def test_live_verifier_flags_wrong_database_catalog(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    settings = _live_settings(
        tmp_path, pg_env, catalog_database="other_prod_db"
    )
    report = PostgresLockdownVerifier(settings).verify()
    assert report.status == STATUS_DRIFTED
    finding = next(
        f for f in report.findings if f.kind == "no_protected_tables_in_database"
    )
    assert finding.severity == "critical"
    assert pg_env.database in finding.detail
    assert "other_prod_db" in finding.detail


def test_live_partitioned_parent_guarded_and_uncataloged_child_warned(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(f"DROP EVENT TRIGGER IF EXISTS {EVENT_TRIGGER_NAME}")
        conn.execute(
            """
            CREATE TABLE public.events (
                id int NOT NULL,
                created_date date NOT NULL
            ) PARTITION BY RANGE (created_date)
            """
        )
        conn.execute(
            """
            CREATE TABLE public.events_2026 PARTITION OF public.events
            FOR VALUES FROM ('2026-01-01') TO ('2027-01-01')
            """
        )
        conn.execute(
            "INSERT INTO public.events (id, created_date) VALUES (1, '2026-05-01')"
        )
        conn.execute(
            f"ALTER TABLE public.events OWNER TO {_quote_ident(pg_env.proxy_role)}"
        )
        conn.execute(
            f"ALTER TABLE public.events_2026 OWNER TO {_quote_ident(pg_env.proxy_role)}"
        )
        conn.execute(
            f"GRANT ALL PRIVILEGES ON public.events "
            f"TO {_quote_ident(pg_env.actor_role)}"
        )

    install_lockdown(
        pg_env.admin_dsn,
        render_lockdown_sql(
            [("public", "customers"), ("public", "events")],
            allowed_roles=(pg_env.proxy_role,),
        ),
    )

    with psycopg.connect(pg_env.admin_dsn) as conn:
        row = conn.execute(
            """
            SELECT t.tgenabled::text, t.tgtype
            FROM pg_trigger t
            JOIN pg_class c ON c.oid = t.tgrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = 'events'
              AND t.tgname = %s
            """,
            (TABLE_TRIGGER_NAME,),
        ).fetchone()
    assert row == ("A", EXPECTED_DML_TRIGGER_TYPE)

    with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
        with pytest.raises(errors.InsufficientPrivilege) as exc:
            conn.execute("DELETE FROM public.events")
        assert "GAEP lockdown blocked DELETE" in str(exc.value)

    settings = _live_settings(
        tmp_path,
        pg_env,
        tables=(("public", "customers"), ("public", "events")),
    )
    report = PostgresLockdownVerifier(settings).verify()
    assert report.status == STATUS_LOCKED_DOWN
    warning = next(
        f for f in report.findings if f.kind == "uncataloged_partitions"
    )
    assert warning.severity == "warning"
    assert warning.table_name == "events"
    assert "public.events_2026" in warning.detail


# Commands that drop or strip protected data through an object the protected
# tables depend on, all owned by the unprivileged actor. Each pairs with the
# command tag the guards name when they refuse it.
_CASCADE_ATTACKS: tuple[tuple[str, str], ...] = (
    ("DROP TYPE public.cust_status CASCADE", "DROP TYPE"),
    ("DROP DOMAIN public.cust_email CASCADE", "DROP DOMAIN"),
    ("DROP COLLATION public.cust_coll CASCADE", "DROP COLLATION"),
    ("DROP EXTENSION citext CASCADE", "DROP EXTENSION"),
    ("ALTER TYPE public.cust_profile DROP ATTRIBUTE bio CASCADE", "ALTER TYPE"),
    ("DROP TYPE public.typed_row CASCADE", "DROP TYPE"),
)


def _drop_event_triggers(conn: psycopg.Connection) -> None:
    conn.execute(f"DROP EVENT TRIGGER IF EXISTS {EVENT_TRIGGER_NAME}")
    conn.execute(f"DROP EVENT TRIGGER IF EXISTS {DROP_EVENT_TRIGGER_NAME}")


@pytest.fixture
def cascade_env(pg_env: LivePostgresEnv) -> LivePostgresEnv:
    actor = _quote_ident(pg_env.actor_role)
    proxy = _quote_ident(pg_env.proxy_role)
    database = _quote_ident(pg_env.database)
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        _drop_event_triggers(conn)
        conn.execute(f"DROP TRIGGER {TABLE_TRIGGER_NAME} ON public.customers")
        conn.execute(f"GRANT CREATE ON DATABASE {database} TO {actor}")
        conn.execute(f"GRANT CREATE ON SCHEMA public TO {actor}")
    with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
        conn.execute("CREATE EXTENSION citext")
        conn.execute("CREATE TYPE public.cust_status AS ENUM ('active', 'disabled')")
        conn.execute("CREATE DOMAIN public.cust_email AS text CHECK (VALUE LIKE '%@%')")
        conn.execute("CREATE TYPE public.cust_profile AS (bio text, tier int)")
        conn.execute("CREATE TYPE public.typed_row AS (id int, secret text)")
        conn.execute("CREATE COLLATION public.cust_coll (provider = libc, locale = 'C')")
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(
            """
            ALTER TABLE public.customers
                ADD COLUMN status public.cust_status NOT NULL DEFAULT 'active',
                ADD COLUMN email public.cust_email,
                ADD COLUMN login public.citext,
                ADD COLUMN sort_name text COLLATE public.cust_coll,
                ADD COLUMN profile public.cust_profile
            """
        )
        conn.execute(
            """
            UPDATE public.customers
            SET email = lower(name) || '@example.com',
                login = name,
                sort_name = name,
                profile = ROW('bio of ' || name, 1)::public.cust_profile
            """
        )
        conn.execute("CREATE TABLE public.typed_customers OF public.typed_row")
        conn.execute("INSERT INTO public.typed_customers VALUES (1, 'top secret')")
        conn.execute(f"ALTER TABLE public.typed_customers OWNER TO {proxy}")
    install_lockdown(
        pg_env.admin_dsn,
        render_lockdown_sql(
            [("public", "customers"), ("public", "typed_customers")],
            allowed_roles=(pg_env.proxy_role,),
        ),
    )
    try:
        yield pg_env
    finally:
        with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
            _drop_event_triggers(conn)
            conn.execute("DROP TABLE IF EXISTS public.typed_customers")
            conn.execute("DROP TABLE IF EXISTS public.customers")
            for statement in (
                "DROP TYPE IF EXISTS public.cust_status, public.cust_profile, "
                "public.typed_row CASCADE",
                "DROP DOMAIN IF EXISTS public.cust_email CASCADE",
                "DROP COLLATION IF EXISTS public.cust_coll CASCADE",
                "DROP EXTENSION IF EXISTS citext CASCADE",
            ):
                conn.execute(statement)
            conn.execute(f"REVOKE CREATE ON SCHEMA public FROM {actor}")
            conn.execute(f"REVOKE CREATE ON DATABASE {database} FROM {actor}")


def _protected_snapshot(env: LivePostgresEnv) -> tuple[object, ...]:
    with psycopg.connect(env.admin_dsn) as conn:
        columns = conn.execute(
            """
            SELECT attname FROM pg_attribute
            WHERE attrelid = 'public.customers'::regclass
              AND attnum > 0 AND NOT attisdropped
            ORDER BY attnum
            """
        ).fetchall()
        customers = conn.execute(
            """
            SELECT id, name, status::text, email::text, login::text, sort_name,
                   profile::text
            FROM public.customers ORDER BY id
            """
        ).fetchall()
        typed = conn.execute(
            "SELECT id, secret FROM public.typed_customers ORDER BY id"
        ).fetchall()
    return columns, customers, typed


def test_live_cascading_drops_cannot_remove_protected_columns_or_tables(
    cascade_env: LivePostgresEnv,
) -> None:
    env = cascade_env
    before = _protected_snapshot(env)
    assert len(before[0]) == 7
    assert before[2] == [(1, "top secret")]

    # With both guards installed the DDL guard refuses these by tag.
    with psycopg.connect(env.actor_dsn, autocommit=True) as conn:
        for statement, tag in _CASCADE_ATTACKS:
            with pytest.raises(errors.InsufficientPrivilege) as exc:
                conn.execute(statement)
            assert f"GAEP lockdown blocked {tag}" in str(exc.value)
    assert _protected_snapshot(env) == before

    # Without the DDL guard, the sql_drop guard alone still refuses each one,
    # whatever its tag, because it sees the columns and tables it would drop.
    with psycopg.connect(env.admin_dsn, autocommit=True) as conn:
        conn.execute(f"DROP EVENT TRIGGER {EVENT_TRIGGER_NAME}")
    with psycopg.connect(env.actor_dsn, autocommit=True) as conn:
        for statement, tag in _CASCADE_ATTACKS:
            with pytest.raises(errors.InsufficientPrivilege) as exc:
                conn.execute(statement)
            message = str(exc.value)
            assert f"GAEP lockdown blocked {tag}" in message
            assert "which needs an approved GAEP proxy transaction" in message
            assert f"login role {env.actor_role}" in message
        # A drop that removes no table data is not the drop guard's concern.
        conn.execute("CREATE TYPE public.unused_kind AS ENUM ('x')")
        conn.execute("DROP TYPE public.unused_kind")
    assert _protected_snapshot(env) == before


def test_live_approved_proxy_transaction_passes_the_drop_guard(
    cascade_env: LivePostgresEnv,
) -> None:
    env = cascade_env
    with psycopg.connect(env.proxy_dsn) as conn:
        with pytest.raises(errors.InsufficientPrivilege) as exc:
            conn.execute("ALTER TABLE public.customers DROP COLUMN sort_name")
        assert "proxy transaction was not approved" in str(exc.value)
    with psycopg.connect(env.proxy_dsn) as conn:
        conn.execute("SET LOCAL gaep.allow_destructive = 'on'")
        conn.execute("ALTER TABLE public.customers DROP COLUMN sort_name")
        conn.execute("DROP TABLE public.typed_customers")
    with psycopg.connect(env.admin_dsn) as conn:
        columns = [
            row[0]
            for row in conn.execute(
                """
                SELECT attname FROM pg_attribute
                WHERE attrelid = 'public.customers'::regclass
                  AND attnum > 0 AND NOT attisdropped
                """
            ).fetchall()
        ]
        typed = conn.execute("SELECT to_regclass('public.typed_customers')").fetchone()
    assert "sort_name" not in columns
    assert typed == (None,)


def test_live_table_owner_cannot_rename_the_guard_or_drop_policies_and_rules(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    actor = _quote_ident(pg_env.actor_role)
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        _drop_event_triggers(conn)
        conn.execute(f"ALTER TABLE public.customers OWNER TO {actor}")
        conn.execute("ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY")
        conn.execute(
            "CREATE POLICY customers_read ON public.customers FOR SELECT USING (true)"
        )
        conn.execute(
            "CREATE RULE customers_notify AS ON INSERT TO public.customers "
            "DO ALSO NOTIFY customers_changed"
        )
    install_lockdown(
        pg_env.admin_dsn,
        render_lockdown_sql(
            [("public", "customers")], allowed_roles=(pg_env.proxy_role,)
        ),
    )
    attempts = (
        (
            f"ALTER TRIGGER {TABLE_TRIGGER_NAME} ON public.customers "
            "RENAME TO renamed_guard",
            "ALTER TRIGGER",
        ),
        (
            f"ALTER TRIGGER {TABLE_TRIGGER_NAME} ON public.customers "
            "DEPENDS ON EXTENSION plpgsql",
            "ALTER TRIGGER",
        ),
        ("DROP POLICY customers_read ON public.customers", "DROP POLICY"),
        ("DROP RULE customers_notify ON public.customers", "DROP RULE"),
        (
            "ALTER RULE customers_notify ON public.customers RENAME TO renamed_rule",
            "ALTER RULE",
        ),
    )
    with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
        for statement, tag in attempts:
            with pytest.raises(errors.InsufficientPrivilege) as exc:
                conn.execute(statement)
            assert f"GAEP lockdown blocked {tag}" in str(exc.value)

    report = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env)).verify()
    assert report.status == STATUS_LOCKED_DOWN
    assert not [f for f in report.findings if f.kind == "table_guard_missing"]


def test_live_verifier_says_which_members_can_take_over_the_proxy(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    proxy = _quote_ident(pg_env.proxy_role)
    mid = _quote_ident(pg_env.mid_role)
    actor = _quote_ident(pg_env.actor_role)
    setter_role = f"gaep_setter_{pg_env.database[-8:]}"
    setter = _quote_ident(setter_role)
    password = conninfo_to_dict(pg_env.proxy_dsn)["password"]
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        if int(conn.execute("SHOW server_version_num").fetchone()[0]) < 160000:
            pytest.skip("GRANT ... WITH SET and INHERIT options need PostgreSQL 16")
        conn.execute(f"CREATE ROLE {setter} LOGIN PASSWORD {_quote_literal(password)}")
        # A member with only the SET option.
        conn.execute(f"GRANT {proxy} TO {setter} WITH SET TRUE, INHERIT FALSE")
        # ADMIN OPTION two grants away from a CREATEROLE role (round 5, D4).
        conn.execute(f"GRANT {proxy} TO {mid} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
        conn.execute(f"ALTER ROLE {actor} CREATEROLE")
        conn.execute(f"GRANT {mid} TO {actor} WITH INHERIT TRUE, SET TRUE")
    try:
        # Each sets the proxy role's password back to its current value,
        # which proves it could set any value and then log in as the proxy.
        set_password = f"ALTER ROLE {proxy} PASSWORD {_quote_literal(password)}"
        setter_dsn = _with_dsn(pg_env.proxy_dsn, user=setter_role)
        with psycopg.connect(setter_dsn, autocommit=True) as conn:
            conn.execute(f"SET ROLE {proxy}")
            conn.execute(set_password)
        with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(f"SET ROLE {proxy}")
            conn.execute(set_password)

        report = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env)).verify()
        assert report.status == STATUS_DRIFTED
        details = {
            f.role: f.detail
            for f in report.findings
            if f.kind == "allowlisted_role_membership" and f.severity == "critical"
        }
        assert set(details) == {setter_role, pg_env.mid_role, pg_env.actor_role}
        # mid holds ADMIN OPTION on the proxy role, so it can grant itself SET.
        assert "grant itself the SET option" in details[pg_env.mid_role]
        assert "can SET ROLE" in details[setter_role]
        assert "CREATEROLE with ADMIN OPTION" in details[pg_env.actor_role]
        for role in (setter_role, pg_env.actor_role):
            assert "log in as it" in details[role]
        for detail in details.values():
            assert "still refuse" not in detail
    finally:
        with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
            conn.execute(f"ALTER ROLE {actor} NOCREATEROLE")
            conn.execute(f"DROP ROLE IF EXISTS {setter}")


def test_live_verifier_flags_a_database_owner_that_can_drop_it(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    mid = _quote_ident(pg_env.mid_role)
    scratch = f"{pg_env.database}_owned"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        conn.execute(f"ALTER DATABASE {_quote_ident(pg_env.database)} OWNER TO {mid}")
        conn.execute(f"CREATE DATABASE {_quote_ident(scratch)} OWNER {mid}")
    try:
        # The reason for the finding: an owner drops its database outright,
        # and event triggers never see it.
        mid_dsn = _with_dsn(pg_env.proxy_dsn, user=pg_env.mid_role)
        with psycopg.connect(mid_dsn, autocommit=True) as conn:
            conn.execute(f"DROP DATABASE {_quote_ident(scratch)}")

        report = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env)).verify()
        assert report.status == STATUS_DRIFTED
        finding = next(
            f for f in report.findings if f.kind == "database_owner_ungoverned"
        )
        assert finding.severity == "critical"
        assert finding.role == pg_env.mid_role
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
            conn.execute(
                f"ALTER DATABASE {_quote_ident(pg_env.database)} OWNER TO CURRENT_USER"
            )
            conn.execute(f"DROP DATABASE IF EXISTS {_quote_ident(scratch)}")


def _server_version_num(dsn: str) -> int:
    with psycopg.connect(dsn) as conn:
        return int(conn.execute("SHOW server_version_num").fetchone()[0])


def test_live_verifier_reports_roles_that_can_become_a_superuser(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    suffix = pg_env.database[-8:]
    superuser_role = f"gaep_su_{suffix}"
    loader_role = f"gaep_loader_{suffix}"
    superuser = _quote_ident(superuser_role)
    loader = _quote_ident(loader_role)
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {superuser} SUPERUSER NOLOGIN")
        conn.execute(f"GRANT {superuser} TO {_quote_ident(pg_env.mid_role)}")
        conn.execute(f"CREATE ROLE {loader} LOGIN")
        conn.execute(f"GRANT pg_read_server_files TO {loader}")
    try:
        settings = replace(
            _live_settings(tmp_path, pg_env), postgres_writer_roles=(loader_role,)
        )
        report = PostgresLockdownVerifier(settings).verify()
        assert report.status == STATUS_DRIFTED
        equivalents = {
            f.role: f for f in report.findings if f.kind == "superuser_equivalent"
        }
        assert set(equivalents) == {pg_env.mid_role, loader_role}
        assert all(f.severity == "critical" for f in equivalents.values())
        assert f"superuser role {superuser_role!r}" in equivalents[pg_env.mid_role].detail
        assert "superuser-level access" in equivalents[loader_role].detail
        trusted = next(f for f in report.findings if f.kind == "writer_role_trusted")
        assert trusted.role == loader_role
        # A superuser role that cannot log in is reached only through members.
        logins = {f.role for f in report.findings if f.kind == "superuser_login"}
        assert superuser_role not in logins
    finally:
        with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
            conn.execute(f"DROP ROLE {superuser}")
            conn.execute(f"DROP ROLE {loader}")


def test_live_any_member_of_a_superuser_role_is_critical(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    # Round 6, E4: neither member below can SET ROLE to the superuser, yet
    # one reaches it through ADMIN OPTION and the other drops its databases.
    if _server_version_num(pg_env.admin_dsn) < 160000:
        pytest.skip("GRANT ... WITH ADMIN, SET and INHERIT options need PostgreSQL 16")
    suffix = pg_env.database[-8:]
    names = {
        "su": f"gaep_su_{suffix}",
        "hop": f"gaep_hop_{suffix}",
        "climber": f"gaep_climber_{suffix}",
        "heir": f"gaep_heir_{suffix}",
    }
    q = {key: _quote_ident(name) for key, name in names.items()}
    password = conninfo_to_dict(pg_env.proxy_dsn)["password"]
    scratch = f"{pg_env.database}_su"
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {q['su']} SUPERUSER NOLOGIN")
        conn.execute(f"CREATE ROLE {q['hop']} NOLOGIN")
        for key in ("climber", "heir"):
            conn.execute(
                f"CREATE ROLE {q[key]} LOGIN PASSWORD {_quote_literal(password)}"
            )
        conn.execute(f"GRANT {q['su']} TO {q['hop']} WITH SET TRUE, INHERIT FALSE")
        conn.execute(
            f"GRANT {q['hop']} TO {q['climber']} "
            "WITH ADMIN TRUE, SET FALSE, INHERIT FALSE"
        )
        conn.execute(f"GRANT {q['su']} TO {q['heir']} WITH INHERIT TRUE, SET FALSE")
        conn.execute(f"CREATE DATABASE {_quote_ident(scratch)} OWNER {q['su']}")
    try:
        report = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env)).verify()
        assert report.status == STATUS_DRIFTED
        equivalents = {
            f.role: f.severity
            for f in report.findings
            if f.kind == "superuser_equivalent"
        }
        assert equivalents == {names["climber"]: "critical", names["heir"]: "critical"}

        # The reasons: ADMIN OPTION on hop lets climber grant itself SET and
        # climb to the superuser, and INHERIT carries the superuser's
        # ownership of a database.
        climber_dsn = _with_dsn(pg_env.proxy_dsn, user=names["climber"])
        with psycopg.connect(climber_dsn, autocommit=True) as conn:
            conn.execute(f"GRANT {q['hop']} TO {q['climber']} WITH SET TRUE")
            conn.execute(f"SET ROLE {q['hop']}")
            conn.execute(f"SET ROLE {q['su']}")
            assert conn.execute("SHOW is_superuser").fetchone()[0] == "on"
        heir_dsn = _with_dsn(pg_env.proxy_dsn, user=names["heir"])
        with psycopg.connect(heir_dsn, autocommit=True) as conn:
            conn.execute(f"DROP DATABASE {_quote_ident(scratch)}")
    finally:
        with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
            conn.execute(f"DROP DATABASE IF EXISTS {_quote_ident(scratch)}")
            for key in ("climber", "heir", "hop", "su"):
                conn.execute(f"DROP ROLE IF EXISTS {q[key]}")


def test_live_members_without_set_are_not_reported_as_harmless(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    # Round 6, E5: members that cannot SET ROLE to the proxy role can still
    # take it over through ADMIN OPTION, or use its ownership through INHERIT.
    if _server_version_num(pg_env.admin_dsn) < 160000:
        pytest.skip("GRANT ... WITH ADMIN, SET and INHERIT options need PostgreSQL 16")
    suffix = pg_env.database[-8:]
    names = {
        "admin_only": f"gaep_adm_{suffix}",
        "admin_of_mid": f"gaep_admmid_{suffix}",
        "heir": f"gaep_inh_{suffix}",
    }
    q = {key: _quote_ident(name) for key, name in names.items()}
    proxy = _quote_ident(pg_env.proxy_role)
    mid = _quote_ident(pg_env.mid_role)
    password = conninfo_to_dict(pg_env.proxy_dsn)["password"]
    scratch = f"{pg_env.database}_px"
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        for name in q.values():
            conn.execute(f"CREATE ROLE {name} LOGIN PASSWORD {_quote_literal(password)}")
        conn.execute(
            f"GRANT {proxy} TO {q['admin_only']} WITH ADMIN TRUE, SET FALSE, INHERIT FALSE"
        )
        conn.execute(f"GRANT {proxy} TO {mid} WITH SET TRUE, INHERIT FALSE")
        conn.execute(
            f"GRANT {mid} TO {q['admin_of_mid']} WITH ADMIN TRUE, SET FALSE, INHERIT FALSE"
        )
        conn.execute(f"GRANT {proxy} TO {q['heir']} WITH INHERIT TRUE, SET FALSE")
        conn.execute(f"CREATE DATABASE {_quote_ident(scratch)} OWNER {proxy}")
    try:
        report = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env)).verify()
        assert report.status == STATUS_DRIFTED
        details = {
            f.role: f.detail
            for f in report.findings
            if f.kind == "allowlisted_role_membership" and f.severity == "critical"
        }
        assert set(details) == {pg_env.mid_role, *names.values()}
        for key in ("admin_only", "admin_of_mid", "heir"):
            assert "grant itself the SET option" in details[names[key]]
        assert "DROP DATABASE on a database that role owns" in details[names["heir"]]
        assert "can SET ROLE to it" in details[pg_env.mid_role]
        for detail in details.values():
            assert "still refuse" not in detail

        # The reasons. Each password change sets the current value again,
        # which proves the role could set any value and log in as the proxy.
        set_password = f"ALTER ROLE {proxy} PASSWORD {_quote_literal(password)}"
        admin_dsn = _with_dsn(pg_env.proxy_dsn, user=names["admin_only"])
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute(f"GRANT {proxy} TO {q['admin_only']} WITH SET TRUE")
            conn.execute(f"SET ROLE {proxy}")
            conn.execute(set_password)
        admin_of_mid_dsn = _with_dsn(pg_env.proxy_dsn, user=names["admin_of_mid"])
        with psycopg.connect(admin_of_mid_dsn, autocommit=True) as conn:
            conn.execute(f"GRANT {mid} TO {q['admin_of_mid']} WITH SET TRUE")
            conn.execute(f"SET ROLE {mid}")
            conn.execute(f"SET ROLE {proxy}")
            conn.execute(set_password)
        heir_dsn = _with_dsn(pg_env.proxy_dsn, user=names["heir"])
        with psycopg.connect(heir_dsn, autocommit=True) as conn:
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(f"SET ROLE {proxy}")
            conn.execute(f"DROP DATABASE {_quote_ident(scratch)}")
    finally:
        with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
            conn.execute(f"DROP DATABASE IF EXISTS {_quote_ident(scratch)}")
            for name in q.values():
                conn.execute(f"DROP ROLE IF EXISTS {name}")


def test_live_inheritance_children_are_reported_like_partitions(
    pg_env: LivePostgresEnv, tmp_path: Path
) -> None:
    # Round 6, E7: rows of a classic inheritance child show up in the
    # protected parent, but deleting them directly skips the parent's guard.
    actor = _quote_ident(pg_env.actor_role)
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        conn.execute(
            "CREATE TABLE public.customers_archive () INHERITS (public.customers)"
        )
        conn.execute("INSERT INTO public.customers_archive (name) VALUES ('Initech')")
        conn.execute(f"GRANT SELECT, DELETE ON public.customers_archive TO {actor}")
    with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
        assert conn.execute("SELECT count(*) FROM public.customers").fetchone()[0] == 3
        conn.execute("DELETE FROM public.customers_archive")
        assert conn.execute("SELECT count(*) FROM public.customers").fetchone()[0] == 2

    report = PostgresLockdownVerifier(_live_settings(tmp_path, pg_env)).verify()
    warning = next(f for f in report.findings if f.kind == "uncataloged_partitions")
    assert warning.severity == "warning"
    assert warning.table_name == "customers"
    assert "public.customers_archive" in warning.detail


def test_live_owner_cannot_alter_domains_collations_or_extensions(
    cascade_env: LivePostgresEnv,
) -> None:
    # Round 6, E3: the actor owns these objects, which protected columns use.
    env = cascade_env
    attempts = (
        ("ALTER DOMAIN public.cust_email DROP CONSTRAINT cust_email_check", "ALTER DOMAIN"),
        ("ALTER DOMAIN public.cust_email SET NOT NULL", "ALTER DOMAIN"),
        ("ALTER COLLATION public.cust_coll RENAME TO cust_coll_2", "ALTER COLLATION"),
        ("ALTER EXTENSION citext UPDATE", "ALTER EXTENSION"),
    )
    with psycopg.connect(env.actor_dsn, autocommit=True) as conn:
        for statement, tag in attempts:
            with pytest.raises(errors.InsufficientPrivilege) as exc:
                conn.execute(statement)
            assert f"GAEP lockdown blocked {tag}" in str(exc.value)
    with psycopg.connect(env.admin_dsn) as conn:
        constraints = conn.execute(
            "SELECT conname FROM pg_constraint "
            "WHERE contypid = 'public.cust_email'::regtype"
        ).fetchall()
        collation = conn.execute(
            "SELECT 1 FROM pg_collation WHERE collname = 'cust_coll'"
        ).fetchall()
    assert constraints == [("cust_email_check",)]
    assert collation == [(1,)]


def test_live_table_owner_cannot_rename_through_another_command(
    pg_env: LivePostgresEnv,
) -> None:
    # PostgreSQL accepts a table name in these commands and gives them their
    # own command tags, so guarding ALTER TABLE alone does not stop a rename.
    actor = _quote_ident(pg_env.actor_role)
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        _drop_event_triggers(conn)
        conn.execute(f"GRANT CREATE ON SCHEMA public TO {actor}")
        conn.execute(f"ALTER TABLE public.customers OWNER TO {actor}")
    try:
        install_lockdown(
            pg_env.admin_dsn,
            render_lockdown_sql(
                [("public", "customers")], allowed_roles=(pg_env.proxy_role,)
            ),
        )
        allowed = []
        for command, change in (
            ("ALTER TABLE", "RENAME TO customers_old"),
            ("ALTER INDEX", "RENAME TO customers_old"),
            ("ALTER VIEW", "RENAME COLUMN name TO hidden"),
            ("ALTER MATERIALIZED VIEW", "RENAME COLUMN name TO hidden"),
            ("ALTER FOREIGN TABLE", "RENAME COLUMN name TO hidden"),
        ):
            with psycopg.connect(pg_env.actor_dsn) as conn:
                try:
                    conn.execute(f"{command} public.customers {change}")
                except errors.InsufficientPrivilege as exc:
                    assert f"GAEP lockdown blocked {command}" in str(exc)
                else:
                    allowed.append(command)
                conn.rollback()
        assert allowed == []
    finally:
        with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
            _drop_event_triggers(conn)
            conn.execute(f"REVOKE CREATE ON SCHEMA public FROM {actor}")


def test_live_operator_cascade_cannot_drop_domain_constraints_or_functions(
    pg_env: LivePostgresEnv,
) -> None:
    # ALTER DOMAIN and DROP FUNCTION are refused, so a CASCADE from an
    # operator must not remove a domain's CHECK constraint or a SQL-body
    # function either.
    actor = _quote_ident(pg_env.actor_role)
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        _drop_event_triggers(conn)
        conn.execute(f"GRANT CREATE ON SCHEMA public TO {actor}")
    try:
        with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
            conn.execute(
                "CREATE FUNCTION public.op_below(int, int) RETURNS boolean "
                "LANGUAGE sql IMMUTABLE AS 'SELECT $1 < $2'"
            )
            for name in ("#<#", "#<<#", "#<<<#"):
                conn.execute(
                    f"CREATE OPERATOR public.{name} (LEFTARG = int, "
                    "RIGHTARG = int, FUNCTION = public.op_below)"
                )
        with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
            for statement in (
                "CREATE DOMAIN public.cust_credit AS int "
                "CONSTRAINT credit_limit CHECK (VALUE OPERATOR(public.#<#) 1000)",
                "ALTER TABLE public.customers ADD COLUMN credit public.cust_credit",
                "CREATE FUNCTION public.is_small(n int) RETURNS boolean "
                "LANGUAGE sql BEGIN ATOMIC SELECT n OPERATOR(public.#<<#) 10; END",
                "CREATE PROCEDURE public.check_small(n int) "
                "LANGUAGE sql BEGIN ATOMIC SELECT n OPERATOR(public.#<<<#) 10; END",
            ):
                conn.execute(statement)
        install_lockdown(
            pg_env.admin_dsn,
            render_lockdown_sql(
                [("public", "customers")], allowed_roles=(pg_env.proxy_role,)
            ),
        )
        allowed = []
        for operator, dropped in (
            ("#<#", "domain constraint"),
            ("#<<#", "function"),
            ("#<<<#", "procedure"),
        ):
            with psycopg.connect(pg_env.actor_dsn) as conn:
                try:
                    conn.execute(f"DROP OPERATOR public.{operator} (int, int) CASCADE")
                except errors.InsufficientPrivilege as exc:
                    assert "GAEP lockdown blocked DROP OPERATOR" in str(exc)
                    assert f"it would drop {dropped} " in str(exc)
                else:
                    allowed.append(dropped)
                conn.rollback()
        assert allowed == []
    finally:
        with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
            _drop_event_triggers(conn)
            conn.execute("DROP TABLE IF EXISTS public.customers")
            conn.execute("DROP FUNCTION IF EXISTS public.op_below(int, int) CASCADE")
            conn.execute("DROP DOMAIN IF EXISTS public.cust_credit")
            conn.execute(f"REVOKE CREATE ON SCHEMA public FROM {actor}")


def test_live_operator_cascade_cannot_strip_protected_table_objects(
    pg_env: LivePostgresEnv,
) -> None:
    # Round 6, E6: DROP OPERATOR is not a guarded tag, but its CASCADE
    # reaches constraints, defaults, policies, rules, indexes, triggers and
    # views that use the operator. The drop guard refuses it.
    actor = _quote_ident(pg_env.actor_role)
    proxy = _quote_ident(pg_env.proxy_role)
    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        _drop_event_triggers(conn)
        conn.execute(f"GRANT CREATE ON SCHEMA public TO {actor}")
    try:
        with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
            for name in ("op_same", "op_unused"):
                conn.execute(
                    f"CREATE FUNCTION public.{name}(int, int) RETURNS boolean "
                    "LANGUAGE sql IMMUTABLE AS 'SELECT $1 = $2'"
                )
            conn.execute(
                "CREATE OPERATOR public.#=# (LEFTARG = int, RIGHTARG = int, "
                "FUNCTION = public.op_same)"
            )
            conn.execute(
                "CREATE OPERATOR public.#!# (LEFTARG = int, RIGHTARG = int, "
                "FUNCTION = public.op_unused)"
            )
        with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
            conn.execute(
                f"DROP TRIGGER {TABLE_TRIGGER_NAME} ON public.customers"
            )
            conn.execute(
                "CREATE FUNCTION public.customers_audit() RETURNS trigger "
                "LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'"
            )
            for statement in (
                "ALTER TABLE public.customers "
                "ADD COLUMN tier int DEFAULT (CASE WHEN 1 #=# 1 THEN 1 END), "
                "ADD CONSTRAINT customers_id_check CHECK (id #=# id)",
                "ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY",
                "CREATE POLICY customers_own ON public.customers USING (id #=# id)",
                "CREATE RULE customers_skip AS ON INSERT TO public.customers "
                "WHERE NEW.id #=# 0 DO INSTEAD NOTHING",
                "CREATE INDEX customers_tier_idx ON public.customers ((tier #=# 1))",
                "CREATE TRIGGER customers_audit BEFORE INSERT ON public.customers "
                "FOR EACH ROW WHEN (NEW.id #=# 5) "
                "EXECUTE FUNCTION public.customers_audit()",
                "CREATE VIEW public.customers_view AS "
                "SELECT id, id #=# 1 AS first FROM public.customers",
                "CREATE MATERIALIZED VIEW public.customers_mv AS "
                "SELECT id, id #=# 1 AS first FROM public.customers",
                f"ALTER VIEW public.customers_view OWNER TO {proxy}",
                f"ALTER MATERIALIZED VIEW public.customers_mv OWNER TO {proxy}",
            ):
                conn.execute(statement)
        install_lockdown(
            pg_env.admin_dsn,
            render_lockdown_sql(
                [("public", "customers")], allowed_roles=(pg_env.proxy_role,)
            ),
        )

        def snapshot() -> tuple[object, ...]:
            with psycopg.connect(pg_env.admin_dsn) as conn:
                return conn.execute(
                    """
                    SELECT
                      (SELECT array_agg(conname ORDER BY conname) FROM pg_constraint
                        WHERE conrelid = 'public.customers'::regclass),
                      (SELECT array_agg(polname) FROM pg_policy
                        WHERE polrelid = 'public.customers'::regclass),
                      (SELECT array_agg(rulename) FROM pg_rewrite
                        WHERE ev_class = 'public.customers'::regclass),
                      (SELECT array_agg(tgname ORDER BY tgname) FROM pg_trigger
                        WHERE tgrelid = 'public.customers'::regclass
                          AND NOT tgisinternal),
                      (SELECT atthasdef FROM pg_attribute
                        WHERE attrelid = 'public.customers'::regclass
                          AND attname = 'tier'),
                      to_regclass('public.customers_tier_idx'),
                      to_regclass('public.customers_view'),
                      to_regclass('public.customers_mv')
                    """
                ).fetchone()

        before = snapshot()
        assert None not in before
        with psycopg.connect(pg_env.actor_dsn, autocommit=True) as conn:
            with pytest.raises(errors.InsufficientPrivilege) as exc:
                conn.execute("DROP OPERATOR public.#=# (int, int) CASCADE")
            message = str(exc.value)
            assert "GAEP lockdown blocked DROP OPERATOR" in message
            assert "which needs an approved GAEP proxy transaction" in message
            # An operator nothing depends on is not the guard's concern.
            conn.execute("DROP OPERATOR public.#!# (int, int)")
        assert snapshot() == before
    finally:
        with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
            _drop_event_triggers(conn)
            conn.execute("DROP MATERIALIZED VIEW IF EXISTS public.customers_mv")
            conn.execute("DROP VIEW IF EXISTS public.customers_view")
            conn.execute("DROP TABLE IF EXISTS public.customers")
            conn.execute("DROP OPERATOR IF EXISTS public.#=# (int, int)")
            conn.execute("DROP OPERATOR IF EXISTS public.#!# (int, int)")
            conn.execute("DROP FUNCTION IF EXISTS public.op_same(int, int)")
            conn.execute("DROP FUNCTION IF EXISTS public.op_unused(int, int)")
            conn.execute("DROP FUNCTION IF EXISTS public.customers_audit()")
            conn.execute(f"REVOKE CREATE ON SCHEMA public FROM {actor}")


def _event_triggers_findings(tmp_path: Path, env: LivePostgresEnv, **changes):
    settings = replace(_live_settings(tmp_path, env), **changes)
    report = PostgresLockdownVerifier(settings).verify()
    found = [f for f in report.findings if f.kind.startswith("event_triggers")]
    assert all(f.severity == "critical" for f in found)
    assert report.status == (STATUS_DRIFTED if found else STATUS_LOCKED_DOWN)
    return [(f.kind, f.role) for f in found]


@pytest.fixture
def actor_owns_customers(pg_env: LivePostgresEnv) -> LivePostgresEnv:
    """The guards are all that stops this owner from dropping its table."""

    with psycopg.connect(pg_env.admin_dsn, autocommit=True) as conn:
        _drop_event_triggers(conn)
        conn.execute(
            "ALTER TABLE public.customers "
            f"OWNER TO {_quote_ident(pg_env.actor_role)}"
        )
    install_lockdown(
        pg_env.admin_dsn,
        render_lockdown_sql(
            [("public", "customers")], allowed_roles=(pg_env.proxy_role,)
        ),
    )
    return pg_env


def _drop_customers_and_roll_back(dsn: str, *before: str) -> None:
    with psycopg.connect(dsn) as conn:
        for statement in before:
            conn.execute(statement)
        conn.execute("DROP TABLE public.customers")
        conn.rollback()


def test_live_verifier_reports_every_way_event_triggers_can_be_off(
    actor_owns_customers: LivePostgresEnv, tmp_path: Path
) -> None:
    """PostgreSQL 17 added a setting that turns every event trigger off.

    Each case also shows that the setting really gets past the guards, so the
    verifier's finding is about a table that can be dropped.
    """

    env = actor_owns_customers
    actor = _quote_ident(env.actor_role)
    verifier = _quote_ident(env.verify_role)
    database = _quote_ident(env.database)
    turn_off = "SET event_triggers = off"

    assert _event_triggers_findings(tmp_path, env) == []
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="GAEP lockdown"):
        _drop_customers_and_roll_back(env.actor_dsn)

    if _server_version_num(env.admin_dsn) < 170000:
        with pytest.raises(psycopg.errors.UndefinedObject):
            _drop_customers_and_roll_back(env.admin_dsn, turn_off)
        return

    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="event_triggers"):
        _drop_customers_and_roll_back(env.actor_dsn, turn_off)

    off = "event_triggers_off"
    grant = "event_triggers_grant"
    for change, undo, expected, before in (
        (
            f"GRANT SET ON PARAMETER event_triggers TO {actor}",
            f"REVOKE SET ON PARAMETER event_triggers FROM {actor}",
            [(grant, env.actor_role)],
            (turn_off,),
        ),
        (
            "GRANT SET ON PARAMETER event_triggers TO PUBLIC",
            "REVOKE SET ON PARAMETER event_triggers FROM PUBLIC",
            [(grant, "PUBLIC")],
            (turn_off,),
        ),
        (
            f"ALTER ROLE {actor} SET event_triggers = off",
            f"ALTER ROLE {actor} RESET event_triggers",
            [(off, env.actor_role)],
            (),
        ),
        (
            # PostgreSQL keeps the text it was given, and "F" means off too.
            f"ALTER ROLE {actor} IN DATABASE {database} SET event_triggers = 'F'",
            f"ALTER ROLE {actor} IN DATABASE {database} RESET event_triggers",
            [(off, env.actor_role)],
            (),
        ),
        (
            f"ALTER DATABASE {database} SET event_triggers = off",
            f"ALTER DATABASE {database} RESET event_triggers",
            [(off, None)],
            (),
        ),
    ):
        with psycopg.connect(env.admin_dsn, autocommit=True) as conn:
            conn.execute(change)
        try:
            assert _event_triggers_findings(tmp_path, env) == expected, change
            _drop_customers_and_roll_back(env.actor_dsn, *before)
        finally:
            with psycopg.connect(env.admin_dsn, autocommit=True) as conn:
                conn.execute(undo)

    # A value set for the server reaches the verifier like any other session.
    # A connection option stands in for the configuration file here, because
    # changing that would affect everything else on the scratch server.
    assert _event_triggers_findings(
        tmp_path,
        env,
        postgres_lockdown_dsn=make_conninfo(
            env.admin_dsn, options="-c event_triggers=off"
        ),
    ) == [(off, None)]

    # A more specific default wins, as it does in PostgreSQL.
    try:
        with psycopg.connect(env.admin_dsn, autocommit=True) as conn:
            conn.execute(f"ALTER ROLE {actor} SET event_triggers = off")
            conn.execute(
                f"ALTER ROLE {actor} IN DATABASE {database} SET event_triggers = on"
            )
        assert _event_triggers_findings(tmp_path, env) == []
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="GAEP lockdown"):
            _drop_customers_and_roll_back(env.actor_dsn)

        # With the setting on for the verifier's role alone, its session cannot
        # show what the server gives other roles.
        with psycopg.connect(env.admin_dsn, autocommit=True) as conn:
            conn.execute(f"ALTER ROLE {verifier} SET event_triggers = on")
        assert _event_triggers_findings(tmp_path, env) == [
            ("event_triggers_unconfirmed", None)
        ]
    finally:
        with psycopg.connect(env.admin_dsn, autocommit=True) as conn:
            conn.execute(f"ALTER ROLE {verifier} RESET event_triggers")
            conn.execute(f"ALTER ROLE {actor} RESET event_triggers")
            conn.execute(
                f"ALTER ROLE {actor} IN DATABASE {database} RESET event_triggers"
            )


def test_live_no_other_setting_gets_past_the_guards(
    actor_owns_customers: LivePostgresEnv,
) -> None:
    """Try every on/off and multiple-choice setting against the guards.

    A new PostgreSQL version can add a setting that skips triggers, as
    PostgreSQL 17 did with event_triggers. This fails when one appears.
    """

    env = actor_owns_customers
    actor = _quote_ident(env.actor_role)
    got_past: set[tuple[str, str]] = set()
    tried = 0
    with psycopg.connect(env.admin_dsn) as conn:
        choices = conn.execute(
            """
            SELECT name, value
            FROM pg_settings
            CROSS JOIN LATERAL unnest(
                CASE vartype WHEN 'bool' THEN ARRAY['on', 'off'] ELSE enumvals END
            ) AS value
            WHERE vartype IN ('bool', 'enum')
              AND context IN ('user', 'superuser')
              -- This one ends the session at the first refusal.
              AND name <> 'exit_on_error'
            ORDER BY name, value
            """
        ).fetchall()
        conn.rollback()
        for name, value in choices:
            for attack in (
                "DROP TABLE public.customers",
                "ALTER TABLE public.customers DISABLE TRIGGER ALL",
                "DELETE FROM public.customers",
            ):
                try:
                    # Set it as the superuser, then attack as the table owner.
                    conn.execute(
                        "SELECT pg_catalog.set_config(%s, %s, true)", (name, value)
                    )
                except psycopg.Error:
                    conn.rollback()
                    break
                try:
                    conn.execute(f"SET LOCAL SESSION AUTHORIZATION {actor}")
                    conn.execute(attack)
                    got_past.add((name, value))
                except psycopg.Error:
                    pass
                conn.rollback()
            else:
                tried += 1
    assert tried > 100
    expected = (
        {("event_triggers", "off")}
        if _server_version_num(env.admin_dsn) >= 170000
        else set()
    )
    assert got_past == expected
