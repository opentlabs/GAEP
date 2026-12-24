"""Live test of the lockdown guards and the statement proxy working together.

The proxy runs statements it classifies as destructive as an allowlisted role
with the destructive-intent setting, and every other statement as a writer role
the guards do not trust. The guards require both the login role and the current
role to be allowlisted. These tests prove that a delete hidden inside a
statement the proxy runs without review cannot get through, even when that
statement turns the destructive-intent setting on itself, and that roles other
than the proxy cannot borrow its identity through a foreign-key cascade, a
SECURITY DEFINER function, role membership or a planted trigger.
"""

from __future__ import annotations

import os
import secrets
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from gaep.app.errors import ExecutionError
from gaep.app.services.postgres_lockdown import render_lockdown_sql
from gaep.app.services.postgres_proxy import (
    TRANSACTION_MODE_DESTRUCTIVE_APPROVED,
    PsycopgStatementExecutor,
)

ADMIN_DSN = os.environ.get("GAEP_TEST_POSTGRES_ADMIN_DSN", "").strip()

pytestmark = pytest.mark.skipif(
    not ADMIN_DSN,
    reason="GAEP_TEST_POSTGRES_ADMIN_DSN is not configured",
)


@pytest.fixture(scope="module")
def cluster() -> dict[str, str]:
    suffix = uuid4().hex[:10]
    db_name = f"gaep_guard_proxy_{suffix}"
    roles = {
        "proxy_role": f"gaep_proxy_{suffix}",
        "writer_role": f"gaep_writer_{suffix}",
        "actor_role": f"app_actor_{suffix}",
    }
    password = secrets.token_hex(16)
    parsed = conninfo_to_dict(ADMIN_DSN)
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(db_name)))
        for role in roles.values():
            admin.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(password)
                )
            )

    def dsn_for(role: str) -> str:
        return make_conninfo(
            **{**parsed, "dbname": db_name, "user": role, "password": password}
        )

    try:
        yield {
            "admin_dsn": make_conninfo(**{**parsed, "dbname": db_name}),
            "proxy_dsn": dsn_for(roles["proxy_role"]),
            "writer_dsn": dsn_for(roles["writer_role"]),
            "actor_dsn": dsn_for(roles["actor_role"]),
            **roles,
        }
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                    sql.Identifier(db_name)
                )
            )
            for role in roles.values():
                admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))


@pytest.fixture(autouse=True)
def guarded_tables(cluster: dict[str, str]) -> None:
    ids = {
        key: sql.Identifier(cluster[key])
        for key in ("proxy_role", "writer_role", "actor_role")
    }
    with psycopg.connect(cluster["admin_dsn"], autocommit=True) as admin:
        admin.execute("DROP EVENT TRIGGER IF EXISTS gaep_lockdown_ddl_guard")
        admin.execute("DROP EVENT TRIGGER IF EXISTS gaep_lockdown_drop_guard")
        admin.execute(
            "DROP TABLE IF EXISTS public.customers, public.audit_log, public.parent_ref"
        )
        admin.execute("DROP FUNCTION IF EXISTS public.purge_customers()")
        admin.execute("DROP FUNCTION IF EXISTS public.proxy_owned_purge()")
        admin.execute(
            """
            CREATE TABLE public.parent_ref (id integer PRIMARY KEY);
            INSERT INTO public.parent_ref VALUES (1), (2);
            CREATE TABLE public.customers (
                id integer PRIMARY KEY,
                email text NOT NULL,
                parent_id integer REFERENCES public.parent_ref (id) ON DELETE CASCADE
            );
            INSERT INTO public.customers VALUES
                (1, 'alice@example.com', 1), (2, 'bob@example.com', 2);
            CREATE TABLE public.audit_log (n text);
            CREATE FUNCTION public.purge_customers() RETURNS integer
            LANGUAGE sql VOLATILE AS $$ DELETE FROM public.customers; SELECT 1; $$;
            CREATE FUNCTION public.proxy_owned_purge() RETURNS integer
            LANGUAGE plpgsql SECURITY DEFINER AS $$
            BEGIN
                PERFORM pg_catalog.set_config('gaep.allow_destructive', 'on', true);
                DELETE FROM public.customers;
                RETURN 1;
            END;
            $$;
            """
        )
        # The verifier's expected ownership: the proxy role owns the protected
        # table. The unguarded parent table belongs to an ordinary role.
        admin.execute(
            sql.SQL("ALTER TABLE public.customers OWNER TO {}").format(ids["proxy_role"])
        )
        admin.execute(
            sql.SQL("ALTER FUNCTION public.proxy_owned_purge() OWNER TO {}").format(
                ids["proxy_role"]
            )
        )
        admin.execute(
            sql.SQL("ALTER TABLE public.parent_ref OWNER TO {}").format(ids["actor_role"])
        )
        admin.execute(
            sql.SQL("GRANT USAGE, CREATE ON SCHEMA public TO {}").format(ids["actor_role"])
        )
        # The writer gets every table privilege so the tests exercise the
        # guards, not missing grants.
        for key in ("proxy_role", "writer_role"):
            admin.execute(
                sql.SQL(
                    "GRANT USAGE ON SCHEMA public TO {role}; "
                    "GRANT ALL ON public.customers, public.audit_log TO {role}"
                ).format(role=ids[key])
            )
        admin.execute(
            sql.SQL("GRANT TRIGGER ON public.customers TO {}").format(ids["actor_role"])
        )
        admin.execute(
            render_lockdown_sql(
                [("public", "customers")], allowed_roles=(cluster["proxy_role"],)
            )
        )


def _customer_count(cluster: dict[str, str]) -> int:
    with psycopg.connect(cluster["admin_dsn"]) as conn:
        return conn.execute("SELECT count(*) FROM public.customers").fetchone()[0]


def _executor(cluster: dict[str, str]) -> PsycopgStatementExecutor:
    return PsycopgStatementExecutor(
        cluster["proxy_dsn"],
        writer_dsn=cluster["writer_dsn"],
        allowed_execution_roles=(cluster["proxy_role"],),
    )


def _assert_guard_refused(error: BaseException) -> None:
    assert isinstance(error, psycopg.errors.InsufficientPrivilege), repr(error)
    assert "GAEP lockdown blocked" in str(error)


def test_hidden_delete_inside_auto_executed_insert_is_refused(cluster) -> None:
    with pytest.raises(ExecutionError) as excinfo:
        _executor(cluster)(
            ["INSERT INTO public.audit_log (n) SELECT public.purge_customers()"]
        )
    assert excinfo.value.details["transaction_mode"] == "read_write"
    assert excinfo.value.details["execution_role"] == "writer"
    _assert_guard_refused(excinfo.value.__cause__)
    assert _customer_count(cluster) == 2


def test_auto_executed_insert_cannot_turn_on_destructive_intent(cluster) -> None:
    # The statement sets the destructive-intent setting itself before calling
    # a function that deletes. The setting is ordinary SQL state, so only the
    # writer's untrusted login role stops it.
    with pytest.raises(ExecutionError) as excinfo:
        _executor(cluster)(
            [
                "INSERT INTO public.audit_log (n) VALUES "
                "(pg_catalog.set_config('gaep.allow_destructive', 'on', true))",
                "INSERT INTO public.audit_log (n) SELECT public.purge_customers()",
            ]
        )
    assert excinfo.value.details["execution_role"] == "writer"
    _assert_guard_refused(excinfo.value.__cause__)
    assert _customer_count(cluster) == 2


def test_hidden_delete_inside_select_is_refused(cluster) -> None:
    with pytest.raises(ExecutionError) as excinfo:
        _executor(cluster)(["SELECT public.purge_customers()"])
    assert excinfo.value.details["transaction_mode"] == "read_only"
    assert isinstance(excinfo.value.__cause__, psycopg.errors.ReadOnlySqlTransaction)
    assert _customer_count(cluster) == 2


def test_plain_insert_still_runs(cluster) -> None:
    result = _executor(cluster)(["INSERT INTO public.audit_log (n) VALUES ('1')"])
    assert result["transaction_mode"] == "read_write"
    assert result["execution_role"] == "writer"
    assert _customer_count(cluster) == 2


def test_approved_destructive_statement_runs(cluster) -> None:
    result = _executor(cluster)(["DELETE FROM public.customers WHERE id = 1"])
    assert result["transaction_mode"] == TRANSACTION_MODE_DESTRUCTIVE_APPROVED
    assert result["execution_role"] == "proxy"
    assert _customer_count(cluster) == 1


def test_proxy_role_cannot_delete_outside_the_proxy(cluster) -> None:
    with psycopg.connect(cluster["proxy_dsn"]) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM public.customers")
    assert _customer_count(cluster) == 2


def test_foreign_key_cascade_from_unguarded_table_is_refused(cluster) -> None:
    # PostgreSQL runs the cascade as the protected table's owner (the proxy
    # role), so a current_user check alone would let it through.
    with psycopg.connect(cluster["actor_dsn"]) as conn:
        conn.execute("SET LOCAL gaep.allow_destructive = 'on'")
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as excinfo:
            conn.execute("DELETE FROM public.parent_ref WHERE id = 1")
    _assert_guard_refused(excinfo.value)
    assert _customer_count(cluster) == 2


def test_proxy_owned_security_definer_function_is_refused(cluster) -> None:
    with psycopg.connect(cluster["actor_dsn"]) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as excinfo:
            conn.execute("SELECT public.proxy_owned_purge()")
    _assert_guard_refused(excinfo.value)
    assert _customer_count(cluster) == 2


def test_member_of_proxy_role_cannot_unlock_the_guards(cluster) -> None:
    proxy = sql.Identifier(cluster["proxy_role"])
    actor = sql.Identifier(cluster["actor_role"])
    with psycopg.connect(cluster["admin_dsn"], autocommit=True) as admin:
        admin.execute(sql.SQL("GRANT {} TO {}").format(proxy, actor))
    try:
        with psycopg.connect(cluster["actor_dsn"]) as conn:
            conn.execute(sql.SQL("SET LOCAL ROLE {}").format(proxy))
            conn.execute("SET LOCAL gaep.allow_destructive = 'on'")
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as excinfo:
                conn.execute("DELETE FROM public.customers")
        _assert_guard_refused(excinfo.value)
    finally:
        with psycopg.connect(cluster["admin_dsn"], autocommit=True) as admin:
            admin.execute(sql.SQL("REVOKE {} FROM {}").format(proxy, actor))
    assert _customer_count(cluster) == 2


def test_writer_that_can_become_a_superuser_is_refused(cluster) -> None:
    # A writer that is a member of a superuser role can gain its powers, so
    # the proxy treats it like a superuser writer and refuses to run anything.
    superuser = sql.Identifier(f"su_{cluster['writer_role']}")
    writer = sql.Identifier(cluster["writer_role"])
    with psycopg.connect(cluster["admin_dsn"], autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE ROLE {} SUPERUSER NOLOGIN").format(superuser))
        admin.execute(sql.SQL("GRANT {} TO {}").format(superuser, writer))
    try:
        with pytest.raises(ExecutionError) as excinfo:
            _executor(cluster)(
                ["INSERT INTO public.customers (id, email) VALUES (90, 'initech@example.com')"]
            )
        assert "superuser role" in excinfo.value.message
        assert excinfo.value.__cause__ is None
    finally:
        with psycopg.connect(cluster["admin_dsn"], autocommit=True) as admin:
            admin.execute(sql.SQL("DROP ROLE {}").format(superuser))
    assert _customer_count(cluster) == 2


def test_writer_that_can_read_or_write_server_files_is_refused(cluster) -> None:
    # PostgreSQL documents that members of these roles can gain
    # superuser-level access, so the writer check treats them as superusers.
    writer = sql.Identifier(cluster["writer_role"])
    for role in ("pg_read_server_files", "pg_execute_server_program"):
        with psycopg.connect(cluster["admin_dsn"], autocommit=True) as admin:
            admin.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(role), writer))
        try:
            with pytest.raises(ExecutionError) as excinfo:
                _executor(cluster)(
                    ["INSERT INTO public.customers (id, email) VALUES (91, 'hooli@example.com')"]
                )
            assert "superuser-level access" in excinfo.value.message
        finally:
            with psycopg.connect(cluster["admin_dsn"], autocommit=True) as admin:
                admin.execute(
                    sql.SQL("REVOKE {} FROM {}").format(sql.Identifier(role), writer)
                )
    assert _customer_count(cluster) == 2


def test_writer_without_working_event_triggers_is_refused(cluster) -> None:
    # The proxy runs statements nobody reviewed as the writer because the
    # guards refuse it. PostgreSQL 17 added a setting that turns two of the
    # three guards off.
    writer = sql.Identifier(cluster["writer_role"])
    insert = ["INSERT INTO public.customers (id, email) VALUES (92, 'umbrella@example.com')"]
    with psycopg.connect(cluster["admin_dsn"], autocommit=True) as admin:
        has_setting = admin.info.server_version >= 170000
        for change, undo in (
            (
                "ALTER ROLE {} SET event_triggers = off",
                "ALTER ROLE {} RESET event_triggers",
            ),
            (
                "GRANT SET ON PARAMETER event_triggers TO {}",
                "REVOKE SET ON PARAMETER event_triggers FROM {}",
            ),
        ):
            if not has_setting:
                with pytest.raises(psycopg.Error):
                    admin.execute(sql.SQL(change).format(writer))
                continue
            admin.execute(sql.SQL(change).format(writer))
            try:
                with pytest.raises(ExecutionError) as excinfo:
                    _executor(cluster)(insert)
                assert "event_triggers" in excinfo.value.message
                assert excinfo.value.__cause__ is None
            finally:
                admin.execute(sql.SQL(undo).format(writer))
    assert _customer_count(cluster) == 2
    # With the setting as PostgreSQL ships it, the same statement runs.
    _executor(cluster)(insert)
    assert _customer_count(cluster) == 3


def test_trigger_privilege_cannot_plant_code_on_a_protected_table(cluster) -> None:
    with psycopg.connect(cluster["actor_dsn"], autocommit=True) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as trigger_exc:
            conn.execute(
                "CREATE TRIGGER planted BEFORE INSERT ON public.customers "
                "FOR EACH ROW EXECUTE FUNCTION public.purge_customers()"
            )
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as function_exc:
            conn.execute(
                "CREATE OR REPLACE FUNCTION public.planted() RETURNS integer "
                "LANGUAGE sql AS 'SELECT 1'"
            )
    _assert_guard_refused(trigger_exc.value)
    _assert_guard_refused(function_exc.value)


def test_superuser_set_role_is_refused_but_session_authorization_is_trusted(
    cluster,
) -> None:
    # Documents the residual trust root: a superuser can still become the
    # proxy role for the whole session, which SAFETY_INVARIANTS.md describes.
    proxy = sql.Identifier(cluster["proxy_role"])
    with psycopg.connect(cluster["admin_dsn"]) as conn:
        conn.execute(sql.SQL("SET LOCAL ROLE {}").format(proxy))
        conn.execute("SET LOCAL gaep.allow_destructive = 'on'")
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as excinfo:
            conn.execute("DELETE FROM public.customers WHERE id = 1")
    _assert_guard_refused(excinfo.value)
    with psycopg.connect(cluster["admin_dsn"]) as conn:
        conn.execute(sql.SQL("SET LOCAL SESSION AUTHORIZATION {}").format(proxy))
        conn.execute("SET LOCAL gaep.allow_destructive = 'on'")
        conn.execute("DELETE FROM public.customers WHERE id = 1")
    assert _customer_count(cluster) == 1
