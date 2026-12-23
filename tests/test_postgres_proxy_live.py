"""Live PostgreSQL integration tests for PsycopgStatementExecutor transaction modes."""

from __future__ import annotations

import os
import secrets
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from gaep.app.errors import ExecutionError
from gaep.app.services.postgres_proxy import (
    DESTRUCTIVE_INTENT_SETTING,
    PsycopgStatementExecutor,
)

ADMIN_DSN = os.environ.get("GAEP_TEST_POSTGRES_ADMIN_DSN", "").strip()

pytestmark = pytest.mark.skipif(
    not ADMIN_DSN,
    reason="GAEP_TEST_POSTGRES_ADMIN_DSN is not configured",
)


@pytest.fixture(scope="module")
def live_db() -> dict[str, str]:
    suffix = uuid4().hex[:12]
    db_name = f"gaep_proxy_live_{suffix}"
    writer_role = f"gaep_writer_{suffix}"
    password = secrets.token_hex(16)
    parsed = conninfo_to_dict(ADMIN_DSN)
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin_conn:
        admin_conn.execute(
            sql.SQL("CREATE DATABASE {}").format(sql.Identifier(db_name))
        )
        admin_conn.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(writer_role), sql.Literal(password)
            )
        )
    try:
        yield {
            "dsn": make_conninfo(**{**parsed, "dbname": db_name}),
            "writer_dsn": make_conninfo(
                **{**parsed, "dbname": db_name, "user": writer_role, "password": password}
            ),
            "writer_role": writer_role,
        }
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin_conn:
            admin_conn.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                    sql.Identifier(db_name)
                )
            )
            admin_conn.execute(
                sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(writer_role))
            )


@pytest.fixture(scope="module")
def live_postgres_dsn(live_db: dict[str, str]) -> str:
    return live_db["dsn"]


@pytest.fixture(scope="module")
def writer_dsn(live_db: dict[str, str]) -> str:
    return live_db["writer_dsn"]


@pytest.fixture(autouse=True)
def reset_live_schema(live_db: dict[str, str]) -> None:
    with psycopg.connect(live_db["dsn"], autocommit=True) as conn:
        conn.execute(
            """
            DROP TRIGGER IF EXISTS trg_record_destructive_intent ON public.customers;
            DROP FUNCTION IF EXISTS public.record_destructive_intent();
            DROP FUNCTION IF EXISTS public.purge_customers();
            DROP TABLE IF EXISTS public.intent_observations;
            DROP TABLE IF EXISTS public.customers;
            CREATE TABLE public.customers (
                id integer PRIMARY KEY,
                email text NOT NULL
            );
            INSERT INTO public.customers (id, email)
            VALUES (1, 'alice@example.com'), (2, 'bob@example.com');
            CREATE FUNCTION public.purge_customers() RETURNS integer
            LANGUAGE sql VOLATILE AS $$
                DELETE FROM public.customers;
                SELECT 1;
            $$;
            CREATE TABLE public.intent_observations (
                id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                setting_value text
            );
            CREATE FUNCTION public.record_destructive_intent() RETURNS trigger
            LANGUAGE plpgsql AS $$
            DECLARE
                setting_val text := current_setting('gaep.allow_destructive', true);
            BEGIN
                INSERT INTO public.intent_observations (setting_value)
                VALUES (setting_val);
                IF COALESCE(setting_val, '') <> 'on' THEN
                    RAISE EXCEPTION 'destructive intent setting is not on';
                END IF;
                RETURN OLD;
            END;
            $$;
            CREATE TRIGGER trg_record_destructive_intent
            BEFORE DELETE ON public.customers
            FOR EACH ROW
            EXECUTE FUNCTION public.record_destructive_intent();
            """
        )
        conn.execute(
            sql.SQL(
                "GRANT USAGE ON SCHEMA public TO {role}; "
                "GRANT SELECT, INSERT ON public.customers TO {role}"
            ).format(role=sql.Identifier(live_db["writer_role"]))
        )


def test_live_read_only_refuses_volatile_function_write(live_postgres_dsn: str) -> None:
    executor = PsycopgStatementExecutor(live_postgres_dsn)

    with pytest.raises(ExecutionError) as exc_info:
        executor(["SELECT public.purge_customers();"])

    assert exc_info.value.details["transaction_mode"] == "read_only"
    with psycopg.connect(live_postgres_dsn) as conn:
        count = conn.execute("SELECT count(*) FROM public.customers;").fetchone()[0]
    assert count == 2


def test_live_plain_select_runs_in_read_only_mode(live_postgres_dsn: str) -> None:
    executor = PsycopgStatementExecutor(live_postgres_dsn)

    result = executor(["SELECT count(*) FROM public.customers;"])

    assert result["execution_mode"] == "psycopg"
    assert result["transaction_mode"] == "read_only"
    assert result["database_statement_count"] == 1


def test_live_insert_runs_in_read_write_mode(
    live_postgres_dsn: str, writer_dsn: str
) -> None:
    executor = PsycopgStatementExecutor(live_postgres_dsn, writer_dsn=writer_dsn)

    result = executor(
        ["INSERT INTO public.customers (id, email) VALUES (3, 'carol@example.com');"]
    )

    assert result["execution_mode"] == "psycopg"
    assert result["transaction_mode"] == "read_write"
    assert result["execution_role"] == "writer"
    with psycopg.connect(live_postgres_dsn) as conn:
        row = conn.execute(
            "SELECT email FROM public.customers WHERE id = 3;"
        ).fetchone()
    assert row is not None
    assert row[0] == "carol@example.com"


def test_live_destructive_approved_sets_allow_destructive_in_transaction(
    live_postgres_dsn: str,
) -> None:
    executor = PsycopgStatementExecutor(live_postgres_dsn)

    result = executor(["DELETE FROM public.customers WHERE id = 1;"])

    assert result["execution_mode"] == "psycopg"
    assert result["transaction_mode"] == "destructive_approved"
    with psycopg.connect(live_postgres_dsn) as conn:
        remaining = conn.execute("SELECT id FROM public.customers ORDER BY id;").fetchall()
        observed = conn.execute(
            "SELECT setting_value FROM public.intent_observations;"
        ).fetchall()
        outside_setting = conn.execute(
            "SELECT current_setting(%s, true);",
            (DESTRUCTIVE_INTENT_SETTING,),
        ).fetchone()[0]
    assert remaining == [(2,)]
    assert observed == [("on",)]
    assert outside_setting != "on"


def test_live_failing_statement_rolls_back_whole_transaction(
    live_postgres_dsn: str, writer_dsn: str
) -> None:
    executor = PsycopgStatementExecutor(live_postgres_dsn, writer_dsn=writer_dsn)

    with pytest.raises(ExecutionError) as exc_info:
        executor(
            [
                "INSERT INTO public.customers (id, email) VALUES (3, 'carol@example.com');",
                "INSERT INTO public.customers (id, email) VALUES (1, 'duplicate@example.com');",
            ]
        )

    assert exc_info.value.details["transaction_mode"] == "read_write"
    assert exc_info.value.details["execution_role"] == "writer"
    assert isinstance(exc_info.value.__cause__, psycopg.errors.UniqueViolation)
    with psycopg.connect(live_postgres_dsn) as conn:
        rows = conn.execute("SELECT id FROM public.customers ORDER BY id;").fetchall()
    assert rows == [(1,), (2,)]


def test_live_read_write_without_writer_dsn_is_refused(live_postgres_dsn: str) -> None:
    executor = PsycopgStatementExecutor(live_postgres_dsn)

    with pytest.raises(ExecutionError) as exc_info:
        executor(["INSERT INTO public.customers (id, email) VALUES (3, 'c@example.com');"])

    assert "writer DSN" in exc_info.value.message
    assert exc_info.value.__cause__ is None
    with psycopg.connect(live_postgres_dsn) as conn:
        count = conn.execute("SELECT count(*) FROM public.customers;").fetchone()[0]
    assert count == 2


def test_live_superuser_writer_dsn_is_refused(live_postgres_dsn: str) -> None:
    executor = PsycopgStatementExecutor(live_postgres_dsn, writer_dsn=live_postgres_dsn)

    with pytest.raises(ExecutionError) as exc_info:
        executor(["INSERT INTO public.customers (id, email) VALUES (3, 'c@example.com');"])

    assert "not a superuser" in exc_info.value.message
    with psycopg.connect(live_postgres_dsn) as conn:
        count = conn.execute("SELECT count(*) FROM public.customers;").fetchone()[0]
    assert count == 2
