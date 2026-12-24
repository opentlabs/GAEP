"""Postgres lockdown rendering and verification tests."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from gaep.app.models.safety import ResourceCatalogEntry
from gaep.app.services.postgres_lockdown import (
    DDL_GUARD_FUNCTION,
    DESTRUCTIVE_INTENT_SETTING,
    DML_GUARD_FUNCTION,
    DROP_EVENT_TRIGGER_NAME,
    DROP_GUARD_FUNCTION,
    EVENT_TRIGGER_NAME,
    EXPECTED_DML_TRIGGER_TYPE,
    GUARD_SEARCH_PATH,
    GUARDED_DDL_TAGS,
    GUARDED_DROP_OBJECT_TYPES,
    STATUS_DRIFTED,
    STATUS_LOCKED_DOWN,
    STATUS_UNCONFIGURED,
    TABLE_TRIGGER_NAME,
    LockdownState,
    PostgresLockdownVerifier,
    _evaluate_state,
    render_guard_function_bodies,
    render_lockdown_sql,
)


def _write_catalog(path: Path) -> None:
    path.write_text(
        json.dumps(
            {
                "resources": [
                    {
                        "resource_id": "prod-postgres-public-customers",
                        "provider": "postgres",
                        "environment": "production",
                        "owner": "data-platform",
                        "criticality": "critical",
                        "database": "app",
                        "schema_name": "public",
                        "table_name": "customers",
                        "credential_profile_id": "gaep-postgres-prod-customers",
                        "backup_resource_id": "prod-postgres-public-customers-backups",
                        "rpo_minutes": 60,
                        "allowed_operations": ["SELECT", "DROP"],
                        "catalog_status": "known",
                        "provenance": "pytest",
                        "freshness_timestamp": datetime.now(timezone.utc).isoformat(),
                        "structural_fingerprint": "fingerprint",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )


def _lockdown_settings(settings, tmp_path: Path):
    catalog_path = tmp_path / "postgres-catalog.json"
    _write_catalog(catalog_path)
    return replace(
        settings,
        postgres_catalog_path=catalog_path,
        postgres_lockdown_dsn="postgresql://unused",
        postgres_allowed_execution_roles=("gaep_proxy",),
    )


def _healthy_state(allowed_roles: tuple[str, ...] = ("gaep_proxy",)) -> LockdownState:
    # Guards must be ENABLE ALWAYS ("A"); "O" (origin) is replica-bypassable.
    bodies = render_guard_function_bodies(allowed_roles)
    return LockdownState(
        database="app",
        function_rows=[
            {
                "function_oid": 1001,
                "schema_name": "public",
                "function_name": DDL_GUARD_FUNCTION,
                "body": bodies[DDL_GUARD_FUNCTION],
                "config": [f"search_path={GUARD_SEARCH_PATH}"],
                "security_definer": False,
                "owner": "postgres",
                "owner_is_superuser": True,
            },
            {
                "function_oid": 1002,
                "schema_name": "public",
                "function_name": DML_GUARD_FUNCTION,
                "body": bodies[DML_GUARD_FUNCTION],
                "config": [f"search_path={GUARD_SEARCH_PATH}"],
                "security_definer": False,
                "owner": "postgres",
                "owner_is_superuser": True,
            },
            {
                "function_oid": 1003,
                "schema_name": "public",
                "function_name": DROP_GUARD_FUNCTION,
                "body": bodies[DROP_GUARD_FUNCTION],
                "config": [f"search_path={GUARD_SEARCH_PATH}"],
                "security_definer": False,
                "owner": "postgres",
                "owner_is_superuser": True,
            },
        ],
        event_trigger_rows=[
            {
                "evtname": EVENT_TRIGGER_NAME,
                "evtevent": "ddl_command_start",
                "enabled_state": "A",
                "evttags": list(GUARDED_DDL_TAGS),
                "evtfoid": 1001,
                "function_schema": "public",
                "function_name": DDL_GUARD_FUNCTION,
                "function_nargs": 0,
            },
            {
                "evtname": DROP_EVENT_TRIGGER_NAME,
                "evtevent": "sql_drop",
                "enabled_state": "A",
                "evttags": None,
                "evtfoid": 1003,
                "function_schema": "public",
                "function_name": DROP_GUARD_FUNCTION,
                "function_nargs": 0,
            },
        ],
        table_rows=[
            {
                "schema_name": "public",
                "table_name": "customers",
                "relkind": "r",
                "table_owner": "gaep_proxy",
                "trigger_name": TABLE_TRIGGER_NAME,
                "enabled_state": "A",
                "trigger_type": EXPECTED_DML_TRIGGER_TYPE,
                "trigger_foid": 1002,
                "trigger_function_schema": "public",
                "trigger_function_name": DML_GUARD_FUNCTION,
                "trigger_function_nargs": 0,
            }
        ],
        grant_rows=[],
        superuser_rows=[],
        partition_rows=[],
        role_membership_rows=[],
        database_owner_rows=[{"owner": "postgres", "owner_is_superuser": True}],
    )


def test_render_lockdown_sql_covers_ddl_and_dml_guards() -> None:
    sql = render_lockdown_sql(
        [("public", "customers")], allowed_roles=("gaep_proxy",)
    )
    assert "CREATE EVENT TRIGGER gaep_lockdown_ddl_guard" in sql
    assert "'DROP TABLE'" in sql
    assert "BEFORE DELETE OR TRUNCATE OR UPDATE ON \"public\".\"customers\"" in sql
    assert "ARRAY['gaep_proxy']::name[]" in sql
    assert "insufficient_privilege" in sql


def test_render_lockdown_sql_sets_guards_enable_always() -> None:
    # Guards must be ENABLE ALWAYS or a superuser bypasses them by setting
    # session_replication_role='replica' with no persistent drift.
    sql = render_lockdown_sql(
        [("public", "customers")], allowed_roles=("gaep_proxy",)
    )
    assert (
        'ALTER TABLE "public"."customers" '
        "ENABLE ALWAYS TRIGGER gaep_lockdown_dml_guard;" in sql
    )
    assert "ALTER EVENT TRIGGER gaep_lockdown_ddl_guard ENABLE ALWAYS;" in sql


def test_verifier_flags_origin_state_dml_guard_as_replica_bypassable(
    settings, tmp_path, monkeypatch
) -> None:
    state = _healthy_state()
    state.table_rows[0]["enabled_state"] = "O"
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: state
    )
    report = PostgresLockdownVerifier(
        _lockdown_settings(settings, tmp_path)
    ).verify()
    assert report.status == STATUS_DRIFTED
    finding = next(
        f for f in report.findings if f.kind == "table_guard_replica_bypassable"
    )
    assert "replica" in finding.detail


def test_verifier_flags_origin_state_event_trigger_as_replica_bypassable(
    settings, tmp_path, monkeypatch
) -> None:
    state = _healthy_state()
    state.event_trigger_rows[0]["enabled_state"] = "O"
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: state
    )
    report = PostgresLockdownVerifier(
        _lockdown_settings(settings, tmp_path)
    ).verify()
    assert report.status == STATUS_DRIFTED
    assert any(
        f.kind == "event_trigger_replica_bypassable" for f in report.findings
    )


def test_render_lockdown_sql_quotes_identifiers_and_roles() -> None:
    sql = render_lockdown_sql(
        [('sch"ema', "cust'omers")], allowed_roles=("role'x",)
    )
    assert '"sch""ema"' in sql
    assert "'role''x'" in sql


def test_verifier_reports_locked_down_when_guards_present(
    settings, tmp_path, monkeypatch
) -> None:
    lockdown_settings = _lockdown_settings(settings, tmp_path)
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: _healthy_state()
    )
    report = PostgresLockdownVerifier(lockdown_settings).verify()
    assert report.status == STATUS_LOCKED_DOWN
    assert report.protected_table_count == 1
    assert report.findings == []


def test_verifier_flags_missing_event_trigger_as_drift(
    settings, tmp_path, monkeypatch
) -> None:
    state = replace(_healthy_state(), event_trigger_rows=[])
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: state
    )
    report = PostgresLockdownVerifier(
        _lockdown_settings(settings, tmp_path)
    ).verify()
    assert report.status == STATUS_DRIFTED
    assert any(f.kind == "event_trigger_missing" for f in report.findings)


def test_verifier_flags_disabled_table_guard_as_drift(
    settings, tmp_path, monkeypatch
) -> None:
    state = _healthy_state()
    state.table_rows[0]["enabled_state"] = "D"
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: state
    )
    report = PostgresLockdownVerifier(
        _lockdown_settings(settings, tmp_path)
    ).verify()
    assert report.status == STATUS_DRIFTED
    assert any(f.kind == "table_guard_disabled" for f in report.findings)


def test_verifier_flags_missing_protected_table_as_drift(
    settings, tmp_path, monkeypatch
) -> None:
    state = replace(_healthy_state(), table_rows=[])
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: state
    )
    report = PostgresLockdownVerifier(
        _lockdown_settings(settings, tmp_path)
    ).verify()
    assert report.status == STATUS_DRIFTED
    assert any(f.kind == "protected_table_missing" for f in report.findings)


def test_verifier_reports_grants_and_superusers_without_drifting(
    settings, tmp_path, monkeypatch
) -> None:
    state = replace(
        _healthy_state(),
        grant_rows=[
            {
                "schema_name": "public",
                "table_name": "customers",
                "grantee": "app_actor",
                "privilege_type": "DELETE",
            },
            {
                "schema_name": "public",
                "table_name": "unrelated",
                "grantee": "app_actor",
                "privilege_type": "DELETE",
            },
        ],
        superuser_rows=[{"rolname": "postgres"}],
    )
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: state
    )
    report = PostgresLockdownVerifier(
        _lockdown_settings(settings, tmp_path)
    ).verify()
    assert report.status == STATUS_LOCKED_DOWN
    kinds = {f.kind for f in report.findings}
    assert kinds == {"destructive_grant", "superuser_login"}
    grant_findings = [f for f in report.findings if f.kind == "destructive_grant"]
    assert len(grant_findings) == 1
    assert grant_findings[0].role == "app_actor"


def test_verifier_unconfigured_without_dsn_or_catalog(settings) -> None:
    report = PostgresLockdownVerifier(settings).verify()
    assert report.status == STATUS_UNCONFIGURED
    assert report.findings[0].kind == "not_configured"


def test_service_appends_ledger_event_on_drift_once(
    settings, tmp_path, monkeypatch
) -> None:
    from gaep.app.services.transaction_service import TransactionService

    lockdown_settings = _lockdown_settings(settings, tmp_path)
    state = replace(_healthy_state(), event_trigger_rows=[])
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: state
    )
    service = TransactionService(lockdown_settings)

    first = service.verify_postgres_lockdown()
    second = service.verify_postgres_lockdown()
    assert first.status == STATUS_DRIFTED
    assert second.fingerprint == first.fingerprint
    drift_events = [
        entry
        for entry in service.ledger.list_entries(transaction_id="postgres-lockdown")
        if entry.event_type == "postgres_lockdown_drifted"
    ]
    assert len(drift_events) == 1

    # Recovery back to locked_down is also recorded once.
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: _healthy_state()
    )
    recovered = service.verify_postgres_lockdown()
    assert recovered.status == STATUS_LOCKED_DOWN
    verified_events = [
        entry
        for entry in service.ledger.list_entries(transaction_id="postgres-lockdown")
        if entry.event_type == "postgres_lockdown_verified"
    ]
    assert len(verified_events) == 1


def test_lockdown_audit_endpoint(settings, tmp_path, monkeypatch) -> None:
    from fastapi.testclient import TestClient

    from gaep.app.main import create_app

    lockdown_settings = _lockdown_settings(settings, tmp_path)
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: _healthy_state()
    )
    with TestClient(create_app(lockdown_settings)) as client:
        response = client.get("/audit/postgres-lockdown")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["status"] == "locked_down"
    assert payload["protected_table_count"] == 1


def _sample_protected_entry(
    schema_name: str = "public", table_name: str = "customers"
) -> ResourceCatalogEntry:
    return ResourceCatalogEntry(
        resource_id=f"prod-postgres-{schema_name}-{table_name}",
        provider="postgres",
        environment="production",
        owner="data-platform",
        criticality="critical",
        database="app",
        schema_name=schema_name,
        table_name=table_name,
        credential_profile_id="gaep-postgres-prod-customers",
        backup_resource_id="prod-postgres-public-customers-backups",
        rpo_minutes=60,
        allowed_operations=["SELECT", "DROP"],
        provenance="pytest",
    )


def test_render_lockdown_sql_pins_search_path_and_destructive_intent_gate() -> None:
    assert DESTRUCTIVE_INTENT_SETTING == "gaep.allow_destructive"
    sql = render_lockdown_sql(
        [("public", "customers")], allowed_roles=("gaep_proxy",)
    )
    assert sql.count("SET search_path = pg_catalog, pg_temp") == 3
    assert sql.count("SECURITY INVOKER") == 3
    assert "OPERATOR(pg_catalog.=)" in sql
    assert "pg_catalog.format(" in sql
    assert "pg_catalog.current_setting('gaep.allow_destructive', true)" in sql
    assert "proxy transaction was not approved for destructive changes" in sql
    bodies = render_guard_function_bodies(("gaep_proxy",))
    assert bodies[DDL_GUARD_FUNCTION] in sql
    assert bodies[DROP_GUARD_FUNCTION] in sql
    assert bodies[DML_GUARD_FUNCTION] in sql


def test_render_lockdown_sql_installs_the_sql_drop_guard() -> None:
    sql = render_lockdown_sql(
        [("public", "customers")], allowed_roles=("gaep_proxy",)
    )
    # Both event triggers are dropped before anything else and created last,
    # or the old guards would refuse the re-install.
    assert sql.index(f"DROP EVENT TRIGGER IF EXISTS {DROP_EVENT_TRIGGER_NAME};") < sql.index(
        "CREATE OR REPLACE FUNCTION"
    )
    create_drop_guard = (
        f"CREATE EVENT TRIGGER {DROP_EVENT_TRIGGER_NAME}\n"
        "    ON sql_drop\n"
        f"    EXECUTE FUNCTION public.{DROP_GUARD_FUNCTION}();"
    )
    assert create_drop_guard in sql
    assert sql.index(create_drop_guard) > sql.rindex("CREATE TRIGGER")
    assert f"ALTER EVENT TRIGGER {DROP_EVENT_TRIGGER_NAME} ENABLE ALWAYS;" in sql

    body = render_guard_function_bodies(("gaep_proxy",))[DROP_GUARD_FUNCTION]
    assert "pg_catalog.pg_event_trigger_dropped_objects()" in body
    assert "NOT d.is_temporary" in body
    assert (
        "ARRAY['table', 'table column', 'composite type column', 'view', "
        "'materialized view', 'sequence', 'index', 'table constraint', "
        "'domain constraint', 'default value', 'trigger', 'rule', 'policy', "
        "'function', 'procedure']::text[]"
    ) in body
    assert "session_user OPERATOR(pg_catalog.=) ANY (ARRAY['gaep_proxy']::name[])" in body


def test_guarded_ddl_tags_cover_cascading_drops_and_code_planting() -> None:
    for tag in (
        "DROP TYPE",
        "ALTER TYPE",
        "DROP DOMAIN",
        "ALTER DOMAIN",
        "DROP COLLATION",
        "ALTER COLLATION",
        "DROP EXTENSION",
        "ALTER EXTENSION",
        "ALTER SCHEMA",
        "ALTER INDEX",
        "ALTER VIEW",
        "ALTER MATERIALIZED VIEW",
        "ALTER FOREIGN TABLE",
        "ALTER TRIGGER",
        "ALTER RULE",
        "DROP RULE",
        "ALTER ROUTINE",
        "DROP ROUTINE",
        "DROP POLICY",
    ):
        assert tag in GUARDED_DDL_TAGS
    assert len(set(GUARDED_DDL_TAGS)) == len(GUARDED_DDL_TAGS)


def test_drop_guard_covers_every_kind_the_ddl_guard_refuses_to_drop() -> None:
    # A CASCADE from an unguarded command (DROP OPERATOR, DROP CAST) must not
    # remove what the matching DROP or ALTER TABLE command would be refused.
    for kind in (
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
    ):
        assert kind in GUARDED_DROP_OBJECT_TYPES


def test_evaluate_state_flags_a_trusted_writer_role() -> None:
    protected = [_sample_protected_entry()]
    healthy = _healthy_state()
    assert _evaluate_state(healthy, protected, {"gaep_proxy"}, writer_roles={"gaep_writer"}) == []

    allowlisted = _evaluate_state(
        healthy, protected, {"gaep_proxy", "gaep_writer"}, writer_roles={"gaep_writer"}
    )
    superuser = _evaluate_state(
        replace(healthy, superuser_rows=[{"rolname": "gaep_writer"}]),
        protected,
        {"gaep_proxy"},
        writer_roles={"gaep_writer"},
    )
    for findings, reason in (
        (allowlisted, "allowlisted execution role"),
        (superuser, "login-capable superuser"),
    ):
        writer_findings = [f for f in findings if f.kind == "writer_role_trusted"]
        assert [(f.severity, f.role) for f in writer_findings] == [
            ("critical", "gaep_writer")
        ]
        assert reason in writer_findings[0].detail


def _event_triggers_findings(**state) -> list[tuple[str, str, str | None, str]]:
    findings = _evaluate_state(
        replace(_healthy_state(), **state), [_sample_protected_entry()], {"gaep_proxy"}
    )
    return [(f.kind, f.severity, f.role, f.detail) for f in findings]


def test_evaluate_state_accepts_event_triggers_that_are_on() -> None:
    # None is PostgreSQL 16 and earlier, which have no such setting.
    assert _event_triggers_findings(event_triggers_setting=None) == []
    for source in ("default", "configuration file", "command line"):
        assert (
            _event_triggers_findings(
                event_triggers_setting={"setting": "on", "source": source}
            )
            == []
        )
    # Turned on for every role in this database, which is good practice.
    assert (
        _event_triggers_findings(
            event_triggers_setting={"setting": "on", "source": "database"},
            event_triggers_default_rows=[
                {"role": None, "this_database_only": True, "enabled": True}
            ],
        )
        == []
    )


@pytest.mark.parametrize("source", ["configuration file", "command line", "client"])
def test_evaluate_state_flags_event_triggers_off_for_the_server(source: str) -> None:
    [(kind, severity, role, detail)] = _event_triggers_findings(
        event_triggers_setting={"setting": "off", "source": source}
    )
    assert (kind, severity, role) == ("event_triggers_off", "critical", None)
    assert f"source: {source}" in detail


@pytest.mark.parametrize(
    ("row_role", "this_database_only", "expected"),
    [
        ("app_actor", False, "role 'app_actor' in every database"),
        ("app_actor", True, "role 'app_actor' in this database"),
        (None, True, "all roles in this database"),
        (None, False, "all roles in every database"),
    ],
)
def test_evaluate_state_flags_event_triggers_off_by_a_stored_default(
    row_role: str | None, this_database_only: bool, expected: str
) -> None:
    # The verifier's own session has the same value when the default is for all
    # roles. That is the same problem, so it is reported once.
    own_session = (
        {"setting": "on", "source": "default"}
        if row_role
        else {
            "setting": "off",
            "source": "database" if this_database_only else "global",
        }
    )
    [(kind, severity, role, detail)] = _event_triggers_findings(
        event_triggers_setting=own_session,
        event_triggers_default_rows=[
            {
                "role": row_role,
                "this_database_only": this_database_only,
                "enabled": False,
            }
        ],
    )
    assert (kind, severity, role) == ("event_triggers_off", "critical", row_role)
    assert expected in detail


def test_evaluate_state_reports_the_server_value_beside_a_role_default() -> None:
    findings = _event_triggers_findings(
        event_triggers_setting={"setting": "off", "source": "configuration file"},
        event_triggers_default_rows=[
            {"role": "app_actor", "this_database_only": False, "enabled": False}
        ],
    )
    assert [(kind, role) for kind, _, role, _ in findings] == [
        ("event_triggers_off", "app_actor"),
        ("event_triggers_off", None),
    ]


@pytest.mark.parametrize("source", ["user", "database user", "client", "a new source"])
def test_evaluate_state_does_not_trust_a_value_only_the_verifier_has(
    source: str,
) -> None:
    # The verifier's own role has the setting on, so its session cannot show
    # what other roles get. The server could have it off.
    own_row = {"role": "gaep_verify", "this_database_only": False, "enabled": True}
    [(kind, severity, _, detail)] = _event_triggers_findings(
        event_triggers_setting={"setting": "on", "source": source},
        event_triggers_default_rows=[own_row],
    )
    assert (kind, severity) == ("event_triggers_unconfirmed", "critical")
    assert source in detail
    # A default for all roles in the database settles it.
    assert (
        _event_triggers_findings(
            event_triggers_setting={"setting": "on", "source": source},
            event_triggers_default_rows=[
                {"role": None, "this_database_only": True, "enabled": True},
                own_row,
            ],
        )
        == []
    )


def test_evaluate_state_flags_roles_that_can_turn_event_triggers_off() -> None:
    findings = _event_triggers_findings(
        event_triggers_setting={"setting": "on", "source": "default"},
        event_triggers_grant_rows=[
            {"grantee": "PUBLIC", "privileges": ["SET"]},
            {"grantee": "app_actor", "privileges": ["SET", "ALTER SYSTEM"]},
        ],
    )
    assert [(kind, severity, role) for kind, severity, role, _ in findings] == [
        ("event_triggers_grant", "critical", "PUBLIC"),
        ("event_triggers_grant", "critical", "app_actor"),
    ]
    assert findings[0][3].startswith("every role can turn event_triggers off")
    assert "REVOKE ALTER SYSTEM, SET ON PARAMETER event_triggers" in findings[1][3]


def test_evaluate_state_flags_guard_function_anomalies() -> None:
    protected = [_sample_protected_entry()]

    missing = replace(_healthy_state(), function_rows=[])
    findings = _evaluate_state(missing, protected, {"gaep_proxy"})
    assert [f.kind for f in findings if f.kind == "guard_function_missing"] == [
        "guard_function_missing",
        "guard_function_missing",
        "guard_function_missing",
    ]
    assert all(f.severity == "critical" for f in findings)

    whitespace_only = _healthy_state()
    whitespace_only.function_rows[0]["body"] = (
        "\n  " + whitespace_only.function_rows[0]["body"] + "\n"
    )
    assert _evaluate_state(whitespace_only, protected, {"gaep_proxy"}) == []

    body_tampered = _healthy_state()
    body_tampered.function_rows[1]["body"] = "BEGIN RETURN NULL; END;"
    findings = _evaluate_state(body_tampered, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["guard_function_body_mismatch"]
    assert findings[0].severity == "critical"

    for bad_config in (None, [], ["search_path=public, pg_temp"]):
        unpinned = _healthy_state()
        unpinned.function_rows[0]["config"] = bad_config
        findings = _evaluate_state(unpinned, protected, {"gaep_proxy"})
        assert [f.kind for f in findings] == ["guard_function_search_path_unpinned"]
        assert findings[0].severity == "critical"

    secdef = _healthy_state()
    secdef.function_rows[0]["security_definer"] = True
    findings = _evaluate_state(secdef, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["guard_function_security_definer"]
    assert findings[0].severity == "critical"

    non_super_owner = _healthy_state()
    non_super_owner.function_rows[1]["owner"] = "app_actor"
    non_super_owner.function_rows[1]["owner_is_superuser"] = False
    findings = _evaluate_state(non_super_owner, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["guard_function_owner_not_superuser"]
    assert findings[0].severity == "critical"
    assert findings[0].role == "app_actor"


def test_evaluate_state_flags_event_trigger_anomalies() -> None:
    protected = [_sample_protected_entry()]

    reordered_tags = _healthy_state()
    reordered_tags.event_trigger_rows[0]["evttags"] = list(reversed(GUARDED_DDL_TAGS))
    assert _evaluate_state(reordered_tags, protected, {"gaep_proxy"}) == []

    wrong_event = _healthy_state()
    wrong_event.event_trigger_rows[0]["evtevent"] = "ddl_command_end"
    findings = _evaluate_state(wrong_event, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["event_trigger_event_mismatch"]
    assert findings[0].severity == "critical"

    missing_tag = _healthy_state()
    missing_tag.event_trigger_rows[0]["evttags"] = [
        tag for tag in GUARDED_DDL_TAGS if tag != "DROP TABLE"
    ]
    findings = _evaluate_state(missing_tag, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["event_trigger_tags_mismatch"]
    assert findings[0].severity == "critical"

    wrong_fn = _healthy_state()
    wrong_fn.event_trigger_rows[0]["evtfoid"] = 9999
    wrong_fn.event_trigger_rows[0]["function_name"] = "noop_ddl"
    findings = _evaluate_state(wrong_fn, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["event_trigger_function_mismatch"]
    assert findings[0].severity == "critical"


def test_evaluate_state_flags_sql_drop_guard_anomalies() -> None:
    protected = [_sample_protected_entry()]

    missing = _healthy_state()
    del missing.event_trigger_rows[1]
    findings = _evaluate_state(missing, protected, {"gaep_proxy"})
    assert [(f.kind, f.severity) for f in findings] == [
        ("event_trigger_missing", "critical")
    ]
    assert DROP_EVENT_TRIGGER_NAME in findings[0].detail

    # Any tag filter narrows which commands the drop guard inspects.
    filtered = _healthy_state()
    filtered.event_trigger_rows[1]["evttags"] = ["DROP TABLE"]
    findings = _evaluate_state(filtered, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["event_trigger_tags_mismatch"]
    assert "empty tag filter" in findings[0].detail

    wrong_event = _healthy_state()
    wrong_event.event_trigger_rows[1]["evtevent"] = "ddl_command_end"
    findings = _evaluate_state(wrong_event, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["event_trigger_event_mismatch"]

    disabled = _healthy_state()
    disabled.event_trigger_rows[1]["enabled_state"] = "D"
    findings = _evaluate_state(disabled, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["event_trigger_disabled"]

    # Pointing the drop guard at the DDL guard function is a mismatch too.
    swapped = _healthy_state()
    swapped.event_trigger_rows[1]["evtfoid"] = 1001
    swapped.event_trigger_rows[1]["function_name"] = DDL_GUARD_FUNCTION
    findings = _evaluate_state(swapped, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["event_trigger_function_mismatch"]

    tampered = _healthy_state()
    tampered.function_rows[2]["body"] = "BEGIN RETURN; END;"
    findings = _evaluate_state(tampered, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["guard_function_body_mismatch"]
    assert DROP_GUARD_FUNCTION in findings[0].detail


def test_evaluate_state_flags_table_trigger_anomalies() -> None:
    assert EXPECTED_DML_TRIGGER_TYPE == 58
    protected = [_sample_protected_entry()]

    wrong_type = _healthy_state()
    wrong_type.table_rows[0]["trigger_type"] = 26  # missing TRUNCATE (32)
    findings = _evaluate_state(wrong_type, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["table_guard_type_mismatch"]
    assert findings[0].severity == "critical"

    wrong_fn = _healthy_state()
    wrong_fn.table_rows[0]["trigger_foid"] = 9999
    wrong_fn.table_rows[0]["trigger_function_name"] = "noop_dml"
    findings = _evaluate_state(wrong_fn, protected, {"gaep_proxy"})
    assert [f.kind for f in findings] == ["table_guard_function_mismatch"]
    assert findings[0].severity == "critical"


def test_evaluate_state_flags_public_grant_and_role_membership() -> None:
    protected = [_sample_protected_entry()]
    state = replace(
        _healthy_state(),
        grant_rows=[
            {
                "schema_name": "public",
                "table_name": "customers",
                "grantee": "PUBLIC",
                "privilege_type": "DELETE",
            }
        ],
        role_membership_rows=[
            {"member_role": "app_actor", "allowed_role": "gaep_proxy"},
            {
                "member_role": "postgres",
                "allowed_role": "gaep_proxy",
                "is_superuser": True,
            },
            {"member_role": "gaep_proxy", "allowed_role": "gaep_proxy"},
        ],
    )
    findings = _evaluate_state(state, protected, {"gaep_proxy"})
    assert {(f.kind, f.severity, f.role) for f in findings} == {
        ("destructive_grant", "high", "PUBLIC"),
        ("allowlisted_role_membership", "critical", "app_actor"),
    }


def test_evaluate_state_flags_roles_that_can_take_over_the_proxy() -> None:
    protected = [_sample_protected_entry()]
    state = replace(
        _healthy_state(),
        role_membership_rows=[
            {
                "member_role": "role_admin",
                "allowed_role": "gaep_proxy",
                "can_take_over": True,
            },
        ],
        createrole_rows=[{"rolname": "old_admin"}, {"rolname": "gaep_proxy"}],
    )
    findings = _evaluate_state(state, protected, {"gaep_proxy"})
    by_role = {f.role: f for f in findings}
    assert {(f.kind, f.severity, f.role) for f in findings} == {
        ("allowlisted_role_membership", "critical", "role_admin"),
        ("createrole_can_take_over", "critical", "old_admin"),
    }
    assert "change that role's password" in by_role["role_admin"].detail
    assert "before PostgreSQL 16" in by_role["old_admin"].detail


def test_membership_finding_says_what_the_member_can_do() -> None:
    protected = [_sample_protected_entry()]
    state = replace(
        _healthy_state(),
        role_membership_rows=[
            {
                "member_role": "setter",
                "allowed_role": "gaep_proxy",
                "can_set_role": True,
                "can_take_over": False,
            },
            {
                "member_role": "creator",
                "allowed_role": "gaep_proxy",
                "can_set_role": False,
                "can_take_over": True,
            },
            {
                "member_role": "inheritor",
                "allowed_role": "gaep_proxy",
                "can_set_role": False,
                "has_privileges": True,
                "can_take_over": False,
            },
            {
                "member_role": "admin_only",
                "allowed_role": "gaep_proxy",
                "can_set_role": False,
                "has_privileges": False,
                "can_take_over": False,
            },
        ],
    )
    findings = _evaluate_state(state, protected, {"gaep_proxy"})
    assert {(f.kind, f.severity) for f in findings} == {
        ("allowlisted_role_membership", "critical")
    }
    by_role = {f.role: f.detail for f in findings}
    # A role may change its own password, so SET ROLE is a takeover.
    assert "can SET ROLE" in by_role["setter"]
    assert "log in as it" in by_role["setter"]
    assert "CREATEROLE with ADMIN OPTION" in by_role["creator"]
    assert "log in as it" in by_role["creator"]
    # Without SET or CREATEROLE, ADMIN OPTION along the way still lets a
    # member grant itself SET, so no finding may say the guards still hold.
    for role in ("inheritor", "admin_only"):
        assert "grant itself the SET option" in by_role[role]
        assert "treat it as able to take that role over" in by_role[role]
    assert "DROP DATABASE on a database that role owns" in by_role["inheritor"]
    assert "DROP DATABASE" not in by_role["admin_only"]
    for detail in by_role.values():
        assert "still refuse" not in detail
        assert "revoke the membership" in detail


def test_evaluate_state_flags_an_ungoverned_database_owner() -> None:
    protected = [_sample_protected_entry()]
    for owner_row in (
        {"owner": "postgres", "owner_is_superuser": True},
        {"owner": "gaep_proxy", "owner_is_superuser": False},
    ):
        state = replace(_healthy_state(), database_owner_rows=[owner_row])
        assert _evaluate_state(state, protected, {"gaep_proxy"}) == []

    state = replace(
        _healthy_state(),
        database_owner_rows=[{"owner": "app_owner", "owner_is_superuser": False}],
    )
    findings = _evaluate_state(state, protected, {"gaep_proxy"})
    assert [(f.kind, f.severity, f.role) for f in findings] == [
        ("database_owner_ungoverned", "critical", "app_owner")
    ]
    assert "DROP DATABASE" in findings[0].detail


def test_members_of_superuser_roles_count_as_superusers() -> None:
    protected = [_sample_protected_entry()]
    state = replace(
        _healthy_state(),
        superuser_rows=[
            {"rolname": "postgres", "is_superuser": True},
            {
                "rolname": "gaep_writer",
                "is_superuser": False,
                "via_role": "postgres",
                "via_superuser": True,
            },
            {
                "rolname": "file_loader",
                "is_superuser": False,
                "via_role": "pg_write_server_files",
                "via_superuser": False,
            },
        ],
    )
    findings = _evaluate_state(
        state, protected, {"gaep_proxy"}, writer_roles={"gaep_writer"}
    )
    by_kind_role = {(f.kind, f.role): f for f in findings}
    assert {key: f.severity for key, f in by_kind_role.items()} == {
        ("writer_role_trusted", "gaep_writer"): "critical",
        ("superuser_login", "postgres"): "warning",
        ("superuser_equivalent", "gaep_writer"): "critical",
        ("superuser_equivalent", "file_loader"): "critical",
    }
    assert "member of superuser role 'postgres'" in by_kind_role[
        ("writer_role_trusted", "gaep_writer")
    ].detail
    assert "member of superuser role 'postgres'" in by_kind_role[
        ("superuser_equivalent", "gaep_writer")
    ].detail
    assert "superuser-level access" in by_kind_role[
        ("superuser_equivalent", "file_loader")
    ].detail
    assert by_kind_role[("superuser_login", "postgres")].detail.startswith(
        "login-capable superuser"
    )


def test_evaluate_state_warns_on_uncataloged_partitions(
    settings, tmp_path, monkeypatch
) -> None:
    state = replace(
        _healthy_state(),
        table_rows=[
            {
                **_healthy_state().table_rows[0],
                "relkind": "p",
            }
        ],
        partition_rows=[
            {
                "parent_schema": "public",
                "parent_table": "customers",
                "child_schema": "public",
                "child_table": "customers_2026",
            }
        ],
    )
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: state
    )
    report = PostgresLockdownVerifier(
        _lockdown_settings(settings, tmp_path)
    ).verify()
    assert report.status == STATUS_LOCKED_DOWN
    assert len(report.findings) == 1
    assert report.findings[0].kind == "uncataloged_partitions"
    assert report.findings[0].severity == "warning"
    assert "public.customers_2026" in report.findings[0].detail


def test_verifier_flags_wrong_database_as_drift(
    settings, tmp_path, monkeypatch
) -> None:
    state = replace(_healthy_state(), database="wrong_db")
    monkeypatch.setattr(
        PostgresLockdownVerifier, "_fetch_state", lambda self: state
    )
    report = PostgresLockdownVerifier(
        _lockdown_settings(settings, tmp_path)
    ).verify()
    assert report.status == STATUS_DRIFTED
    finding = next(
        f for f in report.findings if f.kind == "no_protected_tables_in_database"
    )
    assert finding.severity == "critical"
    assert "wrong_db" in finding.detail
    assert "app" in finding.detail
