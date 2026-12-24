"""PostgreSQL lockdown: in-database enforcement and proof-of-exclusivity checks.

The bypass detector observes activity after the fact; this module makes the
database itself refuse ungoverned destructive commands and proves that the
guards are still in place:

- an event trigger blocks guarded DDL (``DROP TABLE`` and friends, plus the
  commands that plant code, such as ``CREATE TRIGGER`` and ``CREATE FUNCTION``)
  database-wide unless both the login role (``session_user``) and the current
  role are in the GAEP execution allowlist and the transaction sets
  ``gaep.allow_destructive`` to ``on``;
- a second event trigger, on ``sql_drop``, refuses under the same gate any
  command, whatever its tag, that would drop a table, column, composite type
  attribute, view, materialized view, sequence, index, table or domain
  constraint, column default, trigger, rule, policy, function or procedure,
  which covers ``CASCADE`` from objects they depend on (types, domains,
  collations, extensions, operators);
- a statement-level ``BEFORE DELETE OR TRUNCATE OR UPDATE`` trigger on each
  protected table (including partitioned parents) blocks destructive DML under
  the same role and destructive-intent gate (event triggers cannot see DML, so
  DDL and DML need separate guards);
- the guard functions pin ``search_path = pg_catalog, pg_temp`` and qualify
  operators and catalog calls so caller ``search_path`` manipulation cannot
  shadow ``=`` or built-in functions;
- the verifier re-checks guard existence, enable state, exact function bodies
  and configuration, trigger definitions, grants (including ``PUBLIC``),
  allowlisted role memberships, roles that can take over an allowlisted role,
  trusted writer roles, the database owner, login-capable superusers, and
  members of superuser roles or of the predefined roles that can gain
  superuser-level access;
- on PostgreSQL 17 and later the verifier also checks ``event_triggers``, the
  setting that turns every event trigger off: its value, the defaults stored
  for roles and databases, and the roles that may change it.

Superusers remain the residual trust root. Disabling or replacing the guards
shows up as drift on the next scan, but a superuser can also switch its
session to an allowlisted role inside one transaction, or turn
``event_triggers`` off for its own session, which leaves nothing for the
verifier to find.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from gaep.app.config import Settings
from gaep.app.models.safety import LockdownFinding, LockdownReport, ResourceCatalogEntry
from gaep.app.services.postgres_catalog import PostgresResourceCatalog
from gaep.app.utils.hashing import canonical_json, sha256_hex

EVENT_TRIGGER_NAME = "gaep_lockdown_ddl_guard"
DROP_EVENT_TRIGGER_NAME = "gaep_lockdown_drop_guard"
TABLE_TRIGGER_NAME = "gaep_lockdown_dml_guard"
DDL_GUARD_FUNCTION = "gaep_lockdown_block_ddl"
DROP_GUARD_FUNCTION = "gaep_lockdown_block_drop"
DML_GUARD_FUNCTION = "gaep_lockdown_block_dml"
DESTRUCTIVE_INTENT_SETTING = "gaep.allow_destructive"
GUARD_SEARCH_PATH = "pg_catalog, pg_temp"
# Added in PostgreSQL 17. While it is off no event trigger fires, not even an
# ENABLE ALWAYS one, so the DDL guard and the sql_drop guard do nothing. The
# table guards still fire, but nothing then stops ALTER TABLE from disabling
# them. Only a superuser, or a role granted SET on it, can change it.
EVENT_TRIGGERS_SETTING = "event_triggers"

GUARDED_DDL_TAGS: tuple[str, ...] = (
    "DROP TABLE",
    "DROP SCHEMA",
    "DROP VIEW",
    "DROP MATERIALIZED VIEW",
    "DROP SEQUENCE",
    "DROP INDEX",
    "DROP OWNED",
    "DROP TRIGGER",
    "DROP FUNCTION",
    "ALTER TABLE",
    # PostgreSQL also accepts a table name in ALTER INDEX ... RENAME TO and in
    # the RENAME COLUMN form of the other three, under these tags instead of
    # ALTER TABLE.
    "ALTER INDEX",
    "ALTER VIEW",
    "ALTER MATERIALIZED VIEW",
    "ALTER FOREIGN TABLE",
    "ALTER FUNCTION",
    # Commands that remove or change table data or rules through an object
    # the table depends on: CASCADE from a type, domain, collation or
    # extension drops the columns that use it, ALTER TYPE can drop or retype
    # attributes of a composite type stored in a table, and ALTER DOMAIN can
    # drop the constraints a column relies on. The sql_drop guard also
    # refuses any drop of the objects listed in GUARDED_DROP_OBJECT_TYPES
    # whatever the command, so this is a second layer for those. ALTER SCHEMA
    # can rename every table in a schema, which ALTER TABLE would refuse for
    # one table.
    "DROP TYPE",
    "ALTER TYPE",
    "DROP DOMAIN",
    "ALTER DOMAIN",
    "DROP COLLATION",
    "ALTER COLLATION",
    "DROP EXTENSION",
    "ALTER EXTENSION",
    "ALTER SCHEMA",
    # Commands that plant code which would later run inside a proxy
    # transaction with the proxy's identity: a trigger or rule on a protected
    # table, a replaced function body, or a row-level security policy. Their
    # ALTER and DROP forms are guarded too: ALTER TRIGGER can rename a table
    # guard or make it depend on an extension that is then dropped.
    "CREATE TRIGGER",
    "ALTER TRIGGER",
    "CREATE RULE",
    "ALTER RULE",
    "DROP RULE",
    "CREATE FUNCTION",
    "CREATE PROCEDURE",
    "ALTER PROCEDURE",
    "DROP PROCEDURE",
    "ALTER ROUTINE",
    "DROP ROUTINE",
    "CREATE POLICY",
    "ALTER POLICY",
    "DROP POLICY",
)

# Objects the sql_drop guard refuses to drop outside an approved proxy
# transaction, as named by pg_event_trigger_dropped_objects().object_type:
# the kinds of object GUARDED_DDL_TAGS refuses to drop directly that a
# CASCADE from an unguarded command (DROP OPERATOR, DROP CAST, DROP TEXT
# SEARCH CONFIGURATION and so on) can still reach. Types are left out because
# dropping one that a table uses also drops a column. Temporary objects are
# skipped.
GUARDED_DROP_OBJECT_TYPES: tuple[str, ...] = (
    "table",
    "table column",
    "composite type column",
    "view",
    "materialized view",
    "sequence",
    "index",
    "table constraint",
    "domain constraint",
    "default value",
    "trigger",
    "rule",
    "policy",
    "function",
    "procedure",
)

# Predefined roles that PostgreSQL documents as able to gain superuser-level
# access: their members read, write or run anything the server's operating
# system account can.
SUPERUSER_EQUIVALENT_ROLES: tuple[str, ...] = (
    "pg_execute_server_program",
    "pg_read_server_files",
    "pg_write_server_files",
)

GUARDED_DML_EVENTS: tuple[str, ...] = ("DELETE", "TRUNCATE", "UPDATE")

# Bit definitions from PostgreSQL's src/include/catalog/pg_trigger.h (trigger.h):
TRIGGER_TYPE_ROW = 1  # 1 << 0 (0 = FOR EACH STATEMENT, 1 = FOR EACH ROW)
TRIGGER_TYPE_BEFORE = 2  # 1 << 1 (0 = AFTER unless INSTEAD is set)
TRIGGER_TYPE_INSERT = 4  # 1 << 2
TRIGGER_TYPE_DELETE = 8  # 1 << 3
TRIGGER_TYPE_UPDATE = 16  # 1 << 4
TRIGGER_TYPE_TRUNCATE = 32  # 1 << 5
TRIGGER_TYPE_INSTEAD = 64  # 1 << 6

EXPECTED_DML_TRIGGER_TYPE = (
    TRIGGER_TYPE_BEFORE
    | TRIGGER_TYPE_DELETE
    | TRIGGER_TYPE_UPDATE
    | TRIGGER_TYPE_TRUNCATE
)  # 58

STATUS_LOCKED_DOWN = "locked_down"
STATUS_DRIFTED = "drifted"
STATUS_UNCONFIGURED = "unconfigured"

# pg_trigger.tgenabled / pg_event_trigger.evtenabled state codes:
#   "O" origin:   fires in origin/local sessions, SKIPPED under replica mode
#   "D" disabled: never fires
#   "R" replica:  fires only under replica mode
#   "A" always:   fires in every mode, including replica
# The guards must be "A": a superuser can `SET session_replication_role='replica'`
# session-locally (no persistent drift) and silently skip any "O"-state guard.
_ALWAYS_TRIGGER_STATE = "A"
_DISABLED_TRIGGER_STATE = "D"

# pg_settings.source values that say where a setting's value came from. The
# shared ones apply to every role that has no default of its own; the stored
# ones come from ALTER ROLE or ALTER DATABASE and are listed in
# pg_db_role_setting.
_SHARED_SETTING_SOURCES = frozenset(
    {
        "default",
        "environment variable",
        "configuration file",
        "command line",
        "global",
        "database",
    }
)
_STORED_SETTING_SOURCES = frozenset({"global", "database", "user", "database user"})


def render_guard_function_bodies(allowed_roles: Iterable[str]) -> dict[str, str]:
    """Render expected PL/pgSQL bodies for the guard functions.

    Shared between ``render_lockdown_sql`` and ``PostgresLockdownVerifier`` so
    the verifier compares live ``pg_proc.prosrc`` against the exact bodies the
    installer writes.
    """

    normalized_roles = sorted(set(allowed_roles))
    if not normalized_roles:
        raise ValueError("lockdown requires at least one allowed execution role")
    role_array = "ARRAY[{roles}]::name[]".format(
        roles=", ".join(_quote_literal(role) for role in normalized_roles)
    )
    setting_literal = _quote_literal(DESTRUCTIVE_INTENT_SETTING)
    # Both the login role (session_user) and the effective role (current_user)
    # must be allowlisted. current_user alone is not enough: PostgreSQL runs
    # foreign-key cascades as the referencing table's owner and SECURITY
    # DEFINER functions as their owner, and any member of the proxy role can
    # SET ROLE into it. A non-superuser cannot change session_user.
    ddl_body = f"""
BEGIN
    IF session_user OPERATOR(pg_catalog.=) ANY ({role_array})
       AND current_user OPERATOR(pg_catalog.=) ANY ({role_array}) THEN
        IF pg_catalog.current_setting({setting_literal}, true) OPERATOR(pg_catalog.=) 'on' THEN
            RETURN;
        END IF;
        RAISE EXCEPTION USING
            MESSAGE = pg_catalog.format(
                'GAEP lockdown blocked %s for role %s: proxy transaction was not approved for destructive changes',
                TG_TAG, current_user),
            ERRCODE = 'insufficient_privilege';
    END IF;
    RAISE EXCEPTION USING
        MESSAGE = pg_catalog.format(
            'GAEP lockdown blocked %s for role %s (login role %s): governed DDL must flow through the GAEP proxy',
            TG_TAG, current_user, session_user),
        ERRCODE = 'insufficient_privilege';
END;
""".strip()
    dml_body = f"""
BEGIN
    IF session_user OPERATOR(pg_catalog.=) ANY ({role_array})
       AND current_user OPERATOR(pg_catalog.=) ANY ({role_array}) THEN
        IF pg_catalog.current_setting({setting_literal}, true) OPERATOR(pg_catalog.=) 'on' THEN
            RETURN NULL;
        END IF;
        RAISE EXCEPTION USING
            MESSAGE = pg_catalog.format(
                'GAEP lockdown blocked %s on %s.%s for role %s: proxy transaction was not approved for destructive changes',
                TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME, current_user),
            ERRCODE = 'insufficient_privilege';
    END IF;
    RAISE EXCEPTION USING
        MESSAGE = pg_catalog.format(
            'GAEP lockdown blocked %s on %s.%s for role %s (login role %s): protected tables accept destructive DML only through the GAEP proxy',
            TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME, current_user, session_user),
        ERRCODE = 'insufficient_privilege';
END;
""".strip()
    # sql_drop runs after PostgreSQL has worked out everything a command
    # drops, CASCADE included, and before it commits, so raising here rolls
    # the whole command back whatever its tag.
    drop_types = "ARRAY[{types}]::text[]".format(
        types=", ".join(_quote_literal(kind) for kind in GUARDED_DROP_OBJECT_TYPES)
    )
    drop_body = f"""
DECLARE
    dropped record;
BEGIN
    IF session_user OPERATOR(pg_catalog.=) ANY ({role_array})
       AND current_user OPERATOR(pg_catalog.=) ANY ({role_array})
       AND pg_catalog.current_setting({setting_literal}, true) OPERATOR(pg_catalog.=) 'on' THEN
        RETURN;
    END IF;
    SELECT d.object_type, d.object_identity INTO dropped
    FROM pg_catalog.pg_event_trigger_dropped_objects() AS d
    WHERE NOT d.is_temporary
      AND d.object_type OPERATOR(pg_catalog.=) ANY ({drop_types})
    LIMIT 1;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    RAISE EXCEPTION USING
        MESSAGE = pg_catalog.format(
            'GAEP lockdown blocked %s for role %s (login role %s): it would drop %s %s, which needs an approved GAEP proxy transaction',
            TG_TAG, current_user, session_user, dropped.object_type, dropped.object_identity),
        ERRCODE = 'insufficient_privilege';
END;
""".strip()
    return {
        DDL_GUARD_FUNCTION: ddl_body,
        DROP_GUARD_FUNCTION: drop_body,
        DML_GUARD_FUNCTION: dml_body,
    }


def render_lockdown_sql(
    protected_tables: list[tuple[str, str]],
    *,
    allowed_roles: tuple[str, ...],
    guarded_ddl_tags: tuple[str, ...] = GUARDED_DDL_TAGS,
    guarded_dml_events: tuple[str, ...] = GUARDED_DML_EVENTS,
) -> str:
    """Render idempotent lockdown DDL for one database.

    ``protected_tables`` holds ``(schema_name, table_name)`` pairs. The output
    must be executed by a superuser (event triggers require it).
    """

    bodies = render_guard_function_bodies(allowed_roles)
    tag_list = ", ".join(_quote_literal(tag) for tag in guarded_ddl_tags)
    dml_events = " OR ".join(guarded_dml_events)
    # The event triggers guard DROP TRIGGER and refuse dropping a table guard,
    # so they must be dropped first and recreated last or they would block
    # this script's own re-installation.
    statements = [
        f"DROP EVENT TRIGGER IF EXISTS {EVENT_TRIGGER_NAME};",
        f"DROP EVENT TRIGGER IF EXISTS {DROP_EVENT_TRIGGER_NAME};",
    ]
    for function_name, returns in (
        (DDL_GUARD_FUNCTION, "event_trigger"),
        (DROP_GUARD_FUNCTION, "event_trigger"),
        (DML_GUARD_FUNCTION, "trigger"),
    ):
        statements.append(
            f"""
CREATE OR REPLACE FUNCTION public.{function_name}() RETURNS {returns}
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = {GUARD_SEARCH_PATH}
AS $gaep_lockdown$
{bodies[function_name]}
$gaep_lockdown$;
""".strip()
        )
    for schema_name, table_name in protected_tables:
        qualified = f"{_quote_ident(schema_name)}.{_quote_ident(table_name)}"
        statements.append(
            f"DROP TRIGGER IF EXISTS {TABLE_TRIGGER_NAME} ON {qualified};"
        )
        statements.append(
            f"""
CREATE TRIGGER {TABLE_TRIGGER_NAME}
    BEFORE {dml_events} ON {qualified}
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.{DML_GUARD_FUNCTION}();
""".strip()
        )
        # ENABLE ALWAYS so the guard fires even under
        # session_replication_role='replica'. A default ("origin") trigger is
        # silently skipped in replica mode, which a superuser can set
        # session-locally with no persistent drift for the verifier to catch.
        statements.append(
            f"ALTER TABLE {qualified} ENABLE ALWAYS TRIGGER {TABLE_TRIGGER_NAME};"
        )
    statements.append(
        f"""
CREATE EVENT TRIGGER {EVENT_TRIGGER_NAME}
    ON ddl_command_start
    WHEN TAG IN ({tag_list})
    EXECUTE FUNCTION public.{DDL_GUARD_FUNCTION}();
""".strip()
    )
    statements.append(
        f"""
CREATE EVENT TRIGGER {DROP_EVENT_TRIGGER_NAME}
    ON sql_drop
    EXECUTE FUNCTION public.{DROP_GUARD_FUNCTION}();
""".strip()
    )
    # ENABLE ALWAYS so the event triggers fire even under
    # session_replication_role='replica'; like table triggers, a default
    # ("origin") event trigger is silently skipped in replica mode.
    for event_trigger in (EVENT_TRIGGER_NAME, DROP_EVENT_TRIGGER_NAME):
        statements.append(f"ALTER EVENT TRIGGER {event_trigger} ENABLE ALWAYS;")
    return "\n\n".join(statements) + "\n"


def install_lockdown(dsn: str, sql: str) -> None:
    """Execute rendered lockdown DDL against the target database."""

    import psycopg

    with psycopg.connect(dsn) as connection:
        connection.execute(sql)
        connection.commit()


@dataclass(frozen=True)
class LockdownState:
    """Raw catalog/permission state fetched from the target database."""

    database: str
    event_trigger_rows: list[dict[str, Any]] = field(default_factory=list)
    table_rows: list[dict[str, Any]] = field(default_factory=list)
    grant_rows: list[dict[str, Any]] = field(default_factory=list)
    superuser_rows: list[dict[str, Any]] = field(default_factory=list)
    function_rows: list[dict[str, Any]] = field(default_factory=list)
    partition_rows: list[dict[str, Any]] = field(default_factory=list)
    role_membership_rows: list[dict[str, Any]] = field(default_factory=list)
    createrole_rows: list[dict[str, Any]] = field(default_factory=list)
    database_owner_rows: list[dict[str, Any]] = field(default_factory=list)
    # None before PostgreSQL 17, which has no event_triggers setting.
    event_triggers_setting: dict[str, Any] | None = None
    event_triggers_default_rows: list[dict[str, Any]] = field(default_factory=list)
    event_triggers_grant_rows: list[dict[str, Any]] = field(default_factory=list)


class PostgresLockdownVerifier:
    """Prove that protected resources are destroyable only through GAEP."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.catalog = PostgresResourceCatalog.from_path(
            settings.postgres_catalog_path,
            max_age_minutes=settings.postgres_catalog_max_age_minutes,
        )

    def verify(self) -> LockdownReport:
        allowed_roles = list(self.settings.postgres_allowed_execution_roles)
        if not self.settings.postgres_lockdown_dsn or not self.catalog.entries:
            return _build_report(
                status=STATUS_UNCONFIGURED,
                database=None,
                allowed_roles=allowed_roles,
                protected_table_count=len(self.catalog.entries),
                findings=[
                    LockdownFinding(
                        severity="warning",
                        kind="not_configured",
                        detail=(
                            "postgres lockdown verification requires "
                            "GAEP_POSTGRES_LOCKDOWN_DSN and a non-empty "
                            "protected resource catalog"
                        ),
                    )
                ],
            )
        state = self._fetch_state()
        protected = self._protected_tables_for_database(state.database)
        catalog_databases = sorted(
            {entry.database for entry in self.catalog.entries.values()}
        )
        findings = _evaluate_state(
            state,
            protected,
            set(allowed_roles),
            catalog_databases=catalog_databases,
            writer_roles=set(self.settings.postgres_writer_roles),
        )
        status = (
            STATUS_DRIFTED
            if any(finding.severity == "critical" for finding in findings)
            else STATUS_LOCKED_DOWN
        )
        return _build_report(
            status=status,
            database=state.database,
            allowed_roles=allowed_roles,
            protected_table_count=len(protected),
            findings=findings,
        )

    def _protected_tables_for_database(
        self, database: str
    ) -> list[ResourceCatalogEntry]:
        return [
            entry
            for entry in self.catalog.entries.values()
            if entry.database == database
        ]

    def _fetch_state(self) -> LockdownState:
        import psycopg
        from psycopg.rows import dict_row

        assert self.settings.postgres_lockdown_dsn is not None
        allowed_roles = list(self.settings.postgres_allowed_execution_roles)
        with psycopg.connect(
            self.settings.postgres_lockdown_dsn,
            row_factory=dict_row,
        ) as connection:
            database = connection.execute(
                "SELECT current_database() AS database"
            ).fetchone()["database"]
            server_version_num = int(
                connection.execute(
                    "SELECT pg_catalog.current_setting('server_version_num') AS v"
                ).fetchone()["v"]
            )
            # PostgreSQL 16 split membership into INHERIT and SET options and
            # added pg_has_role(..., 'SET'). Before 16, any member could SET
            # ROLE, and CREATEROLE alone let a role alter any non-superuser.
            pre_16 = server_version_num < 160000
            become = "MEMBER" if pre_16 else "SET"
            function_rows = connection.execute(
                """
                SELECT p.oid AS function_oid,
                       n.nspname AS schema_name,
                       p.proname AS function_name,
                       p.prosrc AS body,
                       p.proconfig AS config,
                       p.prosecdef AS security_definer,
                       r.rolname AS owner,
                       r.rolsuper AS owner_is_superuser
                FROM pg_proc p
                JOIN pg_namespace n ON n.oid = p.pronamespace
                JOIN pg_roles r ON r.oid = p.proowner
                WHERE n.nspname = 'public'
                  AND p.proname = ANY (%s)
                  AND p.pronargs = 0
                """,
                ([DDL_GUARD_FUNCTION, DROP_GUARD_FUNCTION, DML_GUARD_FUNCTION],),
            ).fetchall()
            event_trigger_rows = connection.execute(
                """
                SELECT e.evtname,
                       e.evtevent,
                       e.evtenabled::text AS enabled_state,
                       e.evttags,
                       e.evtfoid,
                       fn.nspname AS function_schema,
                       fp.proname AS function_name,
                       fp.pronargs AS function_nargs
                FROM pg_event_trigger e
                LEFT JOIN pg_proc fp ON fp.oid = e.evtfoid
                LEFT JOIN pg_namespace fn ON fn.oid = fp.pronamespace
                WHERE e.evtname = ANY (%s)
                """,
                ([EVENT_TRIGGER_NAME, DROP_EVENT_TRIGGER_NAME],),
            ).fetchall()
            table_rows = connection.execute(
                """
                SELECT n.nspname AS schema_name,
                       c.relname AS table_name,
                       c.relkind::text AS relkind,
                       pg_get_userbyid(c.relowner) AS table_owner,
                       t.tgname AS trigger_name,
                       t.tgenabled::text AS enabled_state,
                       t.tgtype AS trigger_type,
                       t.tgfoid AS trigger_foid,
                       fn.nspname AS trigger_function_schema,
                       fp.proname AS trigger_function_name,
                       fp.pronargs AS trigger_function_nargs
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                LEFT JOIN pg_trigger t
                    ON t.tgrelid = c.oid
                   AND t.tgname = %s
                   AND NOT t.tgisinternal
                LEFT JOIN pg_proc fp ON fp.oid = t.tgfoid
                LEFT JOIN pg_namespace fn ON fn.oid = fp.pronamespace
                WHERE c.relkind IN ('r', 'p')
                """,
                (TABLE_TRIGGER_NAME,),
            ).fetchall()
            grant_rows = connection.execute(
                """
                SELECT DISTINCT
                       n.nspname AS schema_name,
                       c.relname AS table_name,
                       CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                            ELSE pg_get_userbyid(a.grantee)
                       END AS grantee,
                       a.privilege_type::text AS privilege_type
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                CROSS JOIN LATERAL aclexplode(
                    COALESCE(c.relacl, acldefault('r', c.relowner))
                ) AS a
                WHERE c.relkind IN ('r', 'p')
                  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                  AND n.nspname NOT LIKE 'pg_toast%'
                  AND a.privilege_type IN ('DELETE', 'UPDATE', 'TRUNCATE', 'TRIGGER')
                """
            ).fetchall()
            partition_rows = connection.execute(
                """
                WITH RECURSIVE descendants AS (
                    SELECT inh.inhparent AS root_oid, inh.inhrelid AS child_oid
                    FROM pg_inherits inh
                    JOIN pg_class p ON p.oid = inh.inhparent
                    WHERE p.relkind IN ('p', 'r')
                    UNION
                    SELECT d.root_oid, inh.inhrelid
                    FROM descendants d
                    JOIN pg_inherits inh ON inh.inhparent = d.child_oid
                )
                SELECT pn.nspname AS parent_schema,
                       p.relname AS parent_table,
                       cn.nspname AS child_schema,
                       c.relname AS child_table
                FROM descendants d
                JOIN pg_class p ON p.oid = d.root_oid
                JOIN pg_namespace pn ON pn.oid = p.relnamespace
                JOIN pg_class c ON c.oid = d.child_oid
                JOIN pg_namespace cn ON cn.oid = c.relnamespace
                ORDER BY pn.nspname, p.relname, cn.nspname, c.relname
                """
            ).fetchall()
            # Every member of an allowlisted role is reported. These columns
            # only say which takeover routes are certain: SET ROLE to the
            # allowlisted role (a role may change its own password), or
            # becoming a CREATEROLE role that PostgreSQL treats as holding
            # ADMIN OPTION on it through any chain of grants. A member with
            # neither may still get there through ADMIN OPTION on a role along
            # the way, which lets it grant itself the SET option.
            # pg_has_role applies the same rules SET ROLE and ALTER ROLE do.
            role_membership_rows = (
                connection.execute(
                    f"""
                    SELECT m.rolname AS member_role,
                           a.rolname AS allowed_role,
                           pg_has_role(m.oid, a.oid, '{become}') AS can_set_role,
                           pg_has_role(m.oid, a.oid, 'USAGE') AS has_privileges,
                           EXISTS (
                               SELECT 1 FROM pg_roles x
                               WHERE x.rolcreaterole
                                 AND x.oid <> a.oid
                                 AND pg_has_role(m.oid, x.oid, '{become}')
                                 AND ({"true" if pre_16 else "pg_has_role(x.oid, a.oid, 'MEMBER WITH ADMIN OPTION')"})
                           ) AS can_take_over
                    FROM pg_roles m
                    JOIN pg_roles a ON a.rolname = ANY (%s)
                    WHERE m.oid <> a.oid
                      AND NOT m.rolsuper
                      AND pg_has_role(m.oid, a.oid, 'MEMBER')
                    ORDER BY m.rolname, a.rolname
                    """,
                    (allowed_roles,),
                ).fetchall()
                if allowed_roles
                else []
            )
            # Every member of a superuser role is reported, whatever the grant
            # options: SET reaches the superuser, INHERIT carries its ownership
            # rights (DROP DATABASE among them), and ADMIN OPTION anywhere
            # along the chain lets a member grant itself SET. So are members
            # of the predefined roles that PostgreSQL documents as able to
            # gain superuser-level access.
            superuser_rows = connection.execute(
                """
                SELECT r.rolname,
                       r.rolsuper AS is_superuser,
                       v.via_role,
                       v.via_superuser
                FROM pg_roles r
                LEFT JOIN LATERAL (
                    SELECT s.rolname AS via_role, s.rolsuper AS via_superuser
                    FROM pg_roles s
                    WHERE s.oid <> r.oid
                      AND (s.rolsuper OR s.rolname = ANY (%s))
                      AND pg_has_role(r.oid, s.oid, 'MEMBER')
                    ORDER BY s.rolsuper DESC, s.rolname
                    LIMIT 1
                ) v ON NOT r.rolsuper
                WHERE r.rolcanlogin
                  AND (r.rolsuper OR v.via_role IS NOT NULL)
                ORDER BY r.rolname
                """,
                (list(SUPERUSER_EQUIVALENT_ROLES),),
            ).fetchall()
            # Before PostgreSQL 16, CREATEROLE lets a role change the password
            # of any role that is not a superuser, the proxy role included, and
            # so does any role that can SET ROLE to it.
            createrole_rows = (
                connection.execute(
                    """
                    SELECT r.rolname
                    FROM pg_roles r
                    WHERE NOT r.rolsuper
                      AND EXISTS (
                          SELECT 1 FROM pg_roles x
                          WHERE x.rolcreaterole
                            AND NOT x.rolsuper
                            AND pg_has_role(r.oid, x.oid, 'MEMBER')
                      )
                    ORDER BY r.rolname
                    """
                ).fetchall()
                if pre_16
                else []
            )
            # The owner of the database can DROP DATABASE, which event
            # triggers cannot see.
            database_owner_rows = connection.execute(
                """
                SELECT r.rolname AS owner, r.rolsuper AS owner_is_superuser
                FROM pg_database d
                JOIN pg_roles r ON r.oid = d.datdba
                WHERE d.datname = current_database()
                """
            ).fetchall()
            event_triggers_setting = connection.execute(
                "SELECT setting, source FROM pg_settings WHERE name = %s",
                (EVENT_TRIGGERS_SETTING,),
            ).fetchone()
            event_triggers_default_rows: list[dict[str, Any]] = []
            event_triggers_grant_rows: list[dict[str, Any]] = []
            if event_triggers_setting is not None:
                # A default stored for this database wins over one stored for
                # every database, so keep one row per role. setrole 0 is a
                # default for all roles, and its role is NULL here.
                event_triggers_default_rows = connection.execute(
                    """
                    SELECT DISTINCT ON (s.setrole)
                           pg_get_userbyid(NULLIF(s.setrole, 0)) AS role,
                           s.setdatabase <> 0 AS this_database_only,
                           split_part(entry, '=', 2)::boolean AS enabled
                    FROM pg_db_role_setting s
                    CROSS JOIN LATERAL unnest(s.setconfig) AS entry
                    WHERE split_part(entry, '=', 1) = %s
                      AND s.setdatabase IN (
                          0,
                          (SELECT d.oid FROM pg_database d
                           WHERE d.datname = current_database())
                      )
                    ORDER BY s.setrole, s.setdatabase DESC
                    """,
                    (EVENT_TRIGGERS_SETTING,),
                ).fetchall()
                event_triggers_grant_rows = connection.execute(
                    """
                    SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                                ELSE pg_get_userbyid(a.grantee)
                           END AS grantee,
                           array_agg(DISTINCT a.privilege_type::text) AS privileges
                    FROM pg_parameter_acl p
                    CROSS JOIN LATERAL aclexplode(p.paracl) AS a
                    LEFT JOIN pg_roles r ON r.oid = a.grantee
                    WHERE p.parname = %s
                      AND r.rolsuper IS NOT TRUE
                    GROUP BY a.grantee
                    ORDER BY 1
                    """,
                    (EVENT_TRIGGERS_SETTING,),
                ).fetchall()
        return LockdownState(
            database=database,
            event_trigger_rows=list(event_trigger_rows),
            table_rows=list(table_rows),
            grant_rows=list(grant_rows),
            superuser_rows=list(superuser_rows),
            function_rows=list(function_rows),
            partition_rows=list(partition_rows),
            role_membership_rows=list(role_membership_rows),
            createrole_rows=list(createrole_rows),
            database_owner_rows=list(database_owner_rows),
            event_triggers_setting=event_triggers_setting,
            event_triggers_default_rows=list(event_triggers_default_rows),
            event_triggers_grant_rows=list(event_triggers_grant_rows),
        )


def _has_pinned_search_path(config: list[str] | None) -> bool:
    """Return True if proconfig pins search_path to pg_catalog, pg_temp."""

    if not config:
        return False
    search_path_value: str | None = None
    for entry in config:
        if entry.startswith("search_path="):
            search_path_value = entry.split("=", 1)[1]
    if search_path_value is None:
        return False
    parts = [part.strip() for part in search_path_value.split(",") if part.strip()]
    return parts == ["pg_catalog", "pg_temp"]


def _guard_state_findings(
    enabled_state: str,
    *,
    disabled_kind: str,
    bypassable_kind: str,
    subject: str,
    consequence: str,
) -> list[LockdownFinding]:
    """Flag a guard whose enable state is anything other than ALWAYS."""

    if enabled_state == _ALWAYS_TRIGGER_STATE:
        return []
    if enabled_state == _DISABLED_TRIGGER_STATE:
        return [
            LockdownFinding(
                severity="critical",
                kind=disabled_kind,
                detail=f"{subject} exists but is disabled; {consequence}",
            )
        ]
    return [
        LockdownFinding(
            severity="critical",
            kind=bypassable_kind,
            detail=(
                f"{subject} is not ENABLE ALWAYS (state={enabled_state!r}); it is "
                "skipped under session_replication_role='replica', so a superuser "
                f"can bypass it with no persistent drift and {consequence}. "
                "Re-install the lockdown to set ENABLE ALWAYS."
            ),
        )
    ]


def _event_triggers_setting_findings(state: LockdownState) -> list[LockdownFinding]:
    """Flag every way event_triggers is, or could be, off in this database.

    Turning it off changes nothing about the guards themselves, so without
    these checks they look healthy while two of the three never fire.
    """

    if state.event_triggers_setting is None:
        return []
    consequence = (
        "neither the DDL guard nor the sql_drop guard fires, and a table owner "
        "can disable the table guards"
    )
    findings: list[LockdownFinding] = []
    off_rows = [row for row in state.event_triggers_default_rows if not row["enabled"]]
    for row in off_rows:
        role = row["role"]
        who = f"role {role!r}" if role is not None else "all roles"
        where = "in this database" if row["this_database_only"] else "in every database"
        findings.append(
            LockdownFinding(
                severity="critical",
                kind="event_triggers_off",
                detail=(
                    f"event_triggers is off by default for {who} {where}. In "
                    f"those sessions {consequence}. Reset it with ALTER ROLE or "
                    "ALTER DATABASE ... RESET event_triggers"
                ),
                role=role,
            )
        )
    source = state.event_triggers_setting["source"]
    if state.event_triggers_setting["setting"] != "on":
        # A stored default is already reported above, with the role it names.
        if not (off_rows and source in _STORED_SETTING_SOURCES):
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="event_triggers_off",
                    detail=(
                        f"event_triggers is off (source: {source}). In sessions "
                        f"with this value {consequence}. Turn it on where it "
                        "was set"
                    ),
                )
            )
    elif source not in _SHARED_SETTING_SOURCES and not any(
        row["role"] is None for row in state.event_triggers_default_rows
    ):
        findings.append(
            LockdownFinding(
                severity="critical",
                kind="event_triggers_unconfirmed",
                detail=(
                    "the verifier's own session has event_triggers turned on "
                    f"just for itself (source: {source}), which hides the value "
                    "other roles get; remove that so the verifier can check it"
                ),
            )
        )
    for row in state.event_triggers_grant_rows:
        grantee = row["grantee"]
        who = (
            "every role"
            if grantee == "PUBLIC"
            else f"role {grantee!r}, and any role that is a member of it,"
        )
        privileges = ", ".join(sorted(row["privileges"]))
        findings.append(
            LockdownFinding(
                severity="critical",
                kind="event_triggers_grant",
                detail=(
                    f"{who} can turn event_triggers off, because of a grant of "
                    f"{privileges} on that parameter. In a session where it is "
                    f"off {consequence}. Revoke the grant with REVOKE "
                    f"{privileges} ON PARAMETER event_triggers"
                ),
                role=grantee,
            )
        )
    return findings


def _evaluate_guard_functions(
    function_rows: list[dict[str, Any]],
    allowed_roles: set[str],
) -> tuple[list[LockdownFinding], dict[str, dict[str, Any]]]:
    """Verify guard functions exist with expected body, config, and owner."""

    findings: list[LockdownFinding] = []
    expected_bodies = (
        render_guard_function_bodies(allowed_roles) if allowed_roles else {}
    )
    functions_by_name: dict[str, dict[str, Any]] = {
        row["function_name"]: row
        for row in function_rows
        if row.get("schema_name", "public") == "public"
    }
    for function_name in (DDL_GUARD_FUNCTION, DROP_GUARD_FUNCTION, DML_GUARD_FUNCTION):
        fn_row = functions_by_name.get(function_name)
        if fn_row is None:
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="guard_function_missing",
                    detail=(
                        f"guard function public.{function_name}() is missing; "
                        "lockdown guards cannot enforce policy"
                    ),
                    schema_name="public",
                )
            )
            continue
        expected_body = expected_bodies.get(function_name)
        actual_body = (fn_row.get("body") or "").strip()
        if expected_body is not None and actual_body != expected_body.strip():
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="guard_function_body_mismatch",
                    detail=(
                        f"guard function public.{function_name}() body differs "
                        "from the expected lockdown definition"
                    ),
                    schema_name="public",
                )
            )
        if not _has_pinned_search_path(fn_row.get("config")):
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="guard_function_search_path_unpinned",
                    detail=(
                        f"guard function public.{function_name}() does not pin "
                        f"search_path to {GUARD_SEARCH_PATH}"
                    ),
                    schema_name="public",
                )
            )
        if bool(fn_row.get("security_definer")):
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="guard_function_security_definer",
                    detail=(
                        f"guard function public.{function_name}() is marked "
                        "SECURITY DEFINER; guards must execute as SECURITY INVOKER"
                    ),
                    schema_name="public",
                )
            )
        if not bool(fn_row.get("owner_is_superuser")):
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="guard_function_owner_not_superuser",
                    detail=(
                        f"guard function public.{function_name}() is owned by "
                        "a non-superuser who can replace it"
                    ),
                    schema_name="public",
                    role=fn_row.get("owner"),
                )
            )
    return findings, functions_by_name


@dataclass(frozen=True)
class _EventTriggerSpec:
    name: str
    event: str
    tags: tuple[str, ...]
    function_name: str
    missing: str
    consequence: str


_EVENT_TRIGGER_SPECS: tuple[_EventTriggerSpec, ...] = (
    _EventTriggerSpec(
        name=EVENT_TRIGGER_NAME,
        event="ddl_command_start",
        tags=GUARDED_DDL_TAGS,
        function_name=DDL_GUARD_FUNCTION,
        missing="ungoverned roles can drop protected relations",
        consequence="ungoverned DDL is not being blocked",
    ),
    _EventTriggerSpec(
        name=DROP_EVENT_TRIGGER_NAME,
        event="sql_drop",
        tags=(),
        function_name=DROP_GUARD_FUNCTION,
        missing=(
            "commands outside the guarded DDL list can drop tables and "
            "columns through CASCADE"
        ),
        consequence="drops of tables and columns through CASCADE are not being blocked",
    ),
)


def _evaluate_state(
    state: LockdownState,
    protected: list[ResourceCatalogEntry],
    allowed_roles: set[str],
    *,
    catalog_databases: list[str] | None = None,
    writer_roles: set[str] | None = None,
) -> list[LockdownFinding]:
    findings: list[LockdownFinding] = []
    superusers = {row["rolname"]: row for row in state.superuser_rows}
    for writer_role in sorted(writer_roles or ()):
        if writer_role in allowed_roles or writer_role in superusers:
            if writer_role in allowed_roles:
                reason = "also an allowlisted execution role"
            else:
                reason = _superuser_reason(superusers[writer_role])
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="writer_role_trusted",
                    detail=(
                        f"writer role {writer_role!r} is {reason}; SQL inside "
                        "auto-executed statements could unlock the guards"
                    ),
                    role=writer_role,
                )
            )
    for row in state.database_owner_rows:
        owner = row["owner"]
        if row.get("owner_is_superuser") or owner in allowed_roles:
            continue
        findings.append(
            LockdownFinding(
                severity="critical",
                kind="database_owner_ungoverned",
                detail=(
                    f"database {state.database!r} is owned by non-superuser role "
                    f"{owner!r}, which (like any role that can act as it) can "
                    "DROP DATABASE; event triggers cannot intercept that, so "
                    "transfer ownership to a superuser or the proxy role"
                ),
                role=owner,
            )
        )
    if not protected and catalog_databases:
        covered = ", ".join(catalog_databases)
        findings.append(
            LockdownFinding(
                severity="critical",
                kind="no_protected_tables_in_database",
                detail=(
                    f"connected database {state.database!r} has no entries in "
                    f"the protected resource catalog (catalog covers: {covered})"
                ),
            )
        )
    function_findings, functions_by_name = _evaluate_guard_functions(
        state.function_rows,
        allowed_roles,
    )
    findings.extend(function_findings)

    dml_fn = functions_by_name.get(DML_GUARD_FUNCTION)
    expected_dml_oid = dml_fn.get("function_oid") if dml_fn is not None else None

    event_triggers_by_name: dict[str, dict[str, Any]] = {
        row["evtname"]: row for row in state.event_trigger_rows
    }
    for spec in _EVENT_TRIGGER_SPECS:
        name = spec.name
        guard_fn = functions_by_name.get(spec.function_name)
        expected_oid = guard_fn.get("function_oid") if guard_fn is not None else None
        row = event_triggers_by_name.get(name)
        if row is None:
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="event_trigger_missing",
                    detail=f"event trigger {name} is not installed; {spec.missing}",
                )
            )
            continue
        findings.extend(
            _guard_state_findings(
                row["enabled_state"],
                disabled_kind="event_trigger_disabled",
                bypassable_kind="event_trigger_replica_bypassable",
                subject=f"event trigger {name}",
                consequence=spec.consequence,
            )
        )
        if row.get("evtevent") != spec.event:
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="event_trigger_event_mismatch",
                    detail=(
                        f"event trigger {name} listens on "
                        f"{row.get('evtevent')!r}, expected {spec.event!r}"
                    ),
                )
            )
        # The sql_drop guard must have no tag filter: any filter narrows the
        # commands whose drops it inspects.
        actual_tags = set(row.get("evttags") or ())
        if actual_tags != set(spec.tags):
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="event_trigger_tags_mismatch",
                    detail=(
                        f"event trigger {name} tags do not match the expected "
                        + (
                            "guarded DDL tags"
                            if spec.tags
                            else "empty tag filter (it must inspect every command)"
                        )
                    ),
                )
            )
        evtfoid = row.get("evtfoid")
        oid_mismatch = (
            expected_oid is not None and evtfoid is not None and evtfoid != expected_oid
        )
        if (
            row.get("function_schema") != "public"
            or row.get("function_name") != spec.function_name
            or row.get("function_nargs") != 0
            or oid_mismatch
        ):
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="event_trigger_function_mismatch",
                    detail=(
                        f"event trigger {name} does not point to "
                        f"public.{spec.function_name}()"
                    ),
                )
            )

    findings.extend(_event_triggers_setting_findings(state))

    tables_by_key: dict[tuple[str, str], dict[str, Any]] = {
        (row["schema_name"], row["table_name"]): row for row in state.table_rows
    }
    partitions_by_parent: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for part_row in state.partition_rows:
        parent_key = (part_row["parent_schema"], part_row["parent_table"])
        child_key = (part_row["child_schema"], part_row["child_table"])
        partitions_by_parent.setdefault(parent_key, []).append(child_key)

    protected_keys = {(entry.schema_name, entry.table_name) for entry in protected}
    for entry in protected:
        key = (entry.schema_name, entry.table_name)
        row = tables_by_key.get(key)
        if row is None:
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="protected_table_missing",
                    detail=(
                        "protected table does not exist in the target database; "
                        "catalog and database have drifted"
                    ),
                    schema_name=entry.schema_name,
                    table_name=entry.table_name,
                )
            )
            continue
        if row["trigger_name"] is None:
            findings.append(
                LockdownFinding(
                    severity="critical",
                    kind="table_guard_missing",
                    detail=(
                        f"trigger {TABLE_TRIGGER_NAME} is not installed; "
                        "destructive DML from ungoverned roles is not blocked"
                    ),
                    schema_name=entry.schema_name,
                    table_name=entry.table_name,
                )
            )
        else:
            for finding in _guard_state_findings(
                row["enabled_state"],
                disabled_kind="table_guard_disabled",
                bypassable_kind="table_guard_replica_bypassable",
                subject=f"trigger {TABLE_TRIGGER_NAME}",
                consequence="destructive DML from ungoverned roles is not blocked",
            ):
                findings.append(
                    finding.model_copy(
                        update={
                            "schema_name": entry.schema_name,
                            "table_name": entry.table_name,
                        }
                    )
                )
            if row.get("trigger_type") != EXPECTED_DML_TRIGGER_TYPE:
                findings.append(
                    LockdownFinding(
                        severity="critical",
                        kind="table_guard_type_mismatch",
                        detail=(
                            f"trigger {TABLE_TRIGGER_NAME} has tgtype="
                            f"{row.get('trigger_type')!r}, expected "
                            f"{EXPECTED_DML_TRIGGER_TYPE} "
                            "(BEFORE DELETE OR UPDATE OR TRUNCATE FOR EACH STATEMENT)"
                        ),
                        schema_name=entry.schema_name,
                        table_name=entry.table_name,
                    )
                )
            tgfoid = row.get("trigger_foid")
            tg_oid_mismatch = (
                expected_dml_oid is not None
                and tgfoid is not None
                and tgfoid != expected_dml_oid
            )
            if (
                row.get("trigger_function_schema") != "public"
                or row.get("trigger_function_name") != DML_GUARD_FUNCTION
                or row.get("trigger_function_nargs") != 0
                or tg_oid_mismatch
            ):
                findings.append(
                    LockdownFinding(
                        severity="critical",
                        kind="table_guard_function_mismatch",
                        detail=(
                            f"trigger {TABLE_TRIGGER_NAME} does not point to "
                            f"public.{DML_GUARD_FUNCTION}()"
                        ),
                        schema_name=entry.schema_name,
                        table_name=entry.table_name,
                    )
                )
        if row["table_owner"] not in allowed_roles:
            findings.append(
                LockdownFinding(
                    severity="high",
                    kind="table_owner_ungoverned",
                    detail=(
                        "table owner is outside the GAEP execution allowlist; "
                        "owners can drop guard triggers if DDL guards are ever "
                        "disabled"
                    ),
                    schema_name=entry.schema_name,
                    table_name=entry.table_name,
                    role=row["table_owner"],
                )
            )
        uncataloged_children = sorted(
            f"{child_schema}.{child_table}"
            for child_schema, child_table in partitions_by_parent.get(key, [])
            if (child_schema, child_table) not in protected_keys
        )
        if uncataloged_children:
            findings.append(
                LockdownFinding(
                    severity="warning",
                    kind="uncataloged_partitions",
                    detail=(
                        "protected table has partitions or inheritance children "
                        "not in the catalog; direct DML against a child "
                        "bypasses the parent statement trigger: "
                        + ", ".join(uncataloged_children)
                    ),
                    schema_name=entry.schema_name,
                    table_name=entry.table_name,
                )
            )
    for row in state.grant_rows:
        key = (row["schema_name"], row["table_name"])
        if key not in protected_keys:
            continue
        if row["grantee"] in allowed_roles:
            continue
        findings.append(
            LockdownFinding(
                severity="high",
                kind="destructive_grant",
                detail=(
                    f"role holds {row['privilege_type']} on a protected table; "
                    + (
                        "the DDL guard blocks CREATE TRIGGER today"
                        if row["privilege_type"] == "TRIGGER"
                        else "the DML guard blocks it today"
                    )
                    + ", but the grant should be revoked for defense in depth"
                ),
                schema_name=row["schema_name"],
                table_name=row["table_name"],
                role=row["grantee"],
            )
        )
    for row in state.role_membership_rows:
        member_role = row["member_role"]
        if member_role in allowed_roles or row.get("is_superuser"):
            continue
        allowed_role = row["allowed_role"]
        detail = (
            f"non-superuser role {member_role!r} is a member of allowlisted "
            f"role {allowed_role!r}"
        )
        if row.get("can_set_role"):
            detail += (
                " and can SET ROLE to it; a role may change its own password, "
                "so it can set a new password for that role and log in as it"
            )
        elif row.get("can_take_over"):
            detail += (
                " and holds CREATEROLE with ADMIN OPTION on it, possibly "
                "through other roles, so it can change that role's password "
                "and log in as it"
            )
        else:
            detail += (
                " and cannot SET ROLE to it directly, but ADMIN OPTION on that "
                "role or on any role between them, held directly or through "
                "roles it can act as, lets it grant itself the SET option and "
                "then change the role's password, so treat it as able to take "
                "that role over"
            )
        if row.get("has_privileges"):
            detail += (
                "; it also holds that role's privileges without SET ROLE, "
                "such as DROP DATABASE on a database that role owns"
            )
        detail += (
            "; the guards cannot refuse a login as that role, so revoke the "
            "membership"
        )
        findings.append(
            LockdownFinding(
                severity="critical",
                kind="allowlisted_role_membership",
                detail=detail,
                role=member_role,
            )
        )
    for row in state.createrole_rows:
        if row["rolname"] in allowed_roles:
            continue
        findings.append(
            LockdownFinding(
                severity="critical",
                kind="createrole_can_take_over",
                detail=(
                    "before PostgreSQL 16, a role with CREATEROLE, or one that can "
                    "SET ROLE to such a role, can change the password of the "
                    "allowlisted proxy role and log in as it; the guards cannot "
                    "refuse that login"
                ),
                role=row["rolname"],
            )
        )
    for row in state.superuser_rows:
        if row["rolname"] in allowed_roles:
            continue
        if row.get("is_superuser", True):
            findings.append(
                LockdownFinding(
                    severity="warning",
                    kind="superuser_login",
                    detail=(
                        "login-capable superuser can disable GAEP guards; "
                        "superusers are the residual trust root and their "
                        "sessions should be audited"
                    ),
                    role=row["rolname"],
                )
            )
            continue
        findings.append(
            LockdownFinding(
                severity="critical",
                kind="superuser_equivalent",
                detail=(
                    f"non-superuser login role {row['rolname']!r} is "
                    f"{_superuser_reason(row)}; treat it as a superuser that "
                    "can disable GAEP guards and drop databases, and revoke "
                    "the membership"
                ),
                role=row["rolname"],
            )
        )
    return findings


def _superuser_reason(row: dict[str, Any]) -> str:
    """Say why a role from LockdownState.superuser_rows has superuser powers."""
    if row.get("is_superuser", True):
        return "a login-capable superuser"
    via_role = row.get("via_role")
    if row.get("via_superuser", True):
        return (
            f"a member of superuser role {via_role!r}, directly or through "
            "other roles, so depending on the grant options it can act as "
            "that role (SET), use its privileges (INHERIT), or grant itself "
            "the SET option (ADMIN OPTION along the way)"
        )
    return (
        f"a member of {via_role!r}, directly or through other roles, which "
        "PostgreSQL documents as able to gain superuser-level access"
    )


def _build_report(
    *,
    status: str,
    database: str | None,
    allowed_roles: list[str],
    protected_table_count: int,
    findings: list[LockdownFinding],
) -> LockdownReport:
    fingerprint_payload = {
        "status": status,
        "database": database,
        "findings": sorted(
            (finding.model_dump(mode="json") for finding in findings),
            key=canonical_json,
        ),
    }
    return LockdownReport(
        status=status,
        database=database,
        allowed_roles=allowed_roles,
        protected_table_count=protected_table_count,
        findings=findings,
        fingerprint=sha256_hex(canonical_json(fingerprint_payload)),
    )


def _quote_ident(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _quote_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"
