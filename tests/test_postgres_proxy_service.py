"""Regression tests for the standalone PostgreSQL proxy service."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from gaep.app.errors import ExecutionError
from gaep.app.models.safety import ExecutionLease, LeaseStatus
from gaep.app.services.postgres_proxy import (
    DESTRUCTIVE_INTENT_SETTING,
    TRANSACTION_MODE_DESTRUCTIVE_APPROVED,
    TRANSACTION_MODE_READ_ONLY,
    TRANSACTION_MODE_READ_WRITE,
    HttpPostgresStatementProxy,
    PostgresStatementProxy,
    PsycopgStatementExecutor,
    transaction_mode_for,
)
from gaep.app.services.postgres_sql import statement_bundle_hash, statement_hash
from gaep.postgres_proxy_service.config import PostgresProxyServiceSettings
from gaep.postgres_proxy_service.main import create_app


def _approved_hashes() -> list[str]:
    return [statement_hash("DROP TABLE public.customers")]


def _lease(
    *,
    expires_at: datetime | None = ...,  # type: ignore[assignment]
    structural_fingerprint: str | None = "fingerprint",
    lease_id: str | None = None,
) -> ExecutionLease:
    approved_hashes = _approved_hashes()
    resolved_expires_at = (
        datetime.now(timezone.utc) + timedelta(minutes=5)
        if expires_at is ...
        else expires_at
    )
    kwargs: dict = {
        "transaction_id": "tx-postgres",
        "worker_id": "worker-1",
        "lease_status": LeaseStatus.CLAIMED,
        "credential_profile_id": "gaep-postgres-prod-customers",
        "approved_statement_bundle_hash": statement_bundle_hash(approved_hashes),
        "preflight_result": {
            "catalog_hash": "catalog-hash",
            "structural_fingerprint": structural_fingerprint,
        },
        "expires_at": resolved_expires_at,
    }
    if lease_id is not None:
        kwargs["lease_id"] = lease_id
    return ExecutionLease(**kwargs)


def _execute_payload(
    *,
    lease: ExecutionLease | None = None,
    current_structural_fingerprint: str | None = "fingerprint",
    approved_structural_fingerprint: str | None = "fingerprint",
) -> dict:
    return {
        "lease": (lease or _lease()).model_dump(mode="json"),
        "approved_statement_hashes": _approved_hashes(),
        "requested_statements": ["DROP TABLE public.customers"],
        "current_structural_fingerprint": current_structural_fingerprint,
        "approved_structural_fingerprint": approved_structural_fingerprint,
    }


def test_postgres_proxy_service_accepts_valid_reference_execution() -> None:
    settings = PostgresProxyServiceSettings()

    with TestClient(create_app(settings)) as client:
        health = client.get("/health")
        response = client.post("/execute", json=_execute_payload())

    assert health.status_code == 200, health.text
    assert health.json()["execution_mode"] == "reference"
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "accepted"
    assert body["details"]["execution_mode"] == "reference"
    assert body["executed_statement_hashes"] == _approved_hashes()


def test_postgres_proxy_service_rejects_statement_mismatch() -> None:
    settings = PostgresProxyServiceSettings()
    payload = _execute_payload()
    payload["requested_statements"] = ["DROP TABLE public.orders"]

    with TestClient(create_app(settings)) as client:
        response = client.post("/execute", json=payload)

    assert response.status_code == 400, response.text
    assert response.json()["detail"]["code"] == "execution_error"


def test_postgres_proxy_service_uses_proxy_held_fingerprint() -> None:
    class FakeExecutor:
        def current_structural_fingerprint(self, preflight_result: dict) -> str:
            return "drifted-fingerprint"

        def __call__(self, statements: list[str]) -> dict:
            return {"execution_mode": "fake"}

    settings = PostgresProxyServiceSettings(
        postgres_dsn="postgresql://example/app",
        api_token="proxy-token",
    )

    with TestClient(create_app(settings)) as client:
        client.app.state.statement_executor = FakeExecutor()
        response = client.post(
            "/execute",
            json=_execute_payload(),
            headers={"Authorization": "Bearer proxy-token"},
        )

    assert response.status_code == 400, response.text
    body = response.json()["detail"]
    assert body["code"] == "execution_error"
    assert "structural fingerprint mismatch" in body["message"]


def test_postgres_proxy_service_enforces_auth_when_configured() -> None:
    settings = PostgresProxyServiceSettings(api_token="proxy-token")

    with TestClient(create_app(settings)) as client:
        unauthorized = client.post("/execute", json=_execute_payload())
        wrong_token = client.post(
            "/execute",
            json=_execute_payload(),
            headers={"Authorization": "Bearer wrong-token"},
        )
        authorized = client.post(
            "/execute",
            json=_execute_payload(),
            headers={"Authorization": "Bearer proxy-token"},
        )

    assert unauthorized.status_code == 401, unauthorized.text
    assert unauthorized.headers["www-authenticate"] == "Bearer"
    assert wrong_token.status_code == 401, wrong_token.text
    assert wrong_token.headers["www-authenticate"] == "Bearer"
    assert authorized.status_code == 200, authorized.text


def test_postgres_proxy_service_refuses_dsn_without_token() -> None:
    settings = PostgresProxyServiceSettings(
        postgres_dsn="postgresql://example/app",
        api_token=None,
    )

    with pytest.raises(RuntimeError, match="GAEP_POSTGRES_PROXY_TOKEN"):
        create_app(settings)


@pytest.mark.parametrize(
    "settings",
    [
        PostgresProxyServiceSettings(postgres_writer_dsn="postgresql://x/app"),
        PostgresProxyServiceSettings(environment="production", api_token="t"),
        PostgresProxyServiceSettings(environment="prod", api_token="t"),
    ],
)
def test_postgres_proxy_service_refuses_to_start_when_it_would_run_no_sql(
    settings,
) -> None:
    with pytest.raises(RuntimeError, match="runs no SQL"):
        create_app(settings)


def test_postgres_proxy_service_logs_warning_in_reference_mode_without_token(
    caplog,
) -> None:
    settings = PostgresProxyServiceSettings(postgres_dsn=None, api_token=None)

    with caplog.at_level("WARNING"):
        with TestClient(create_app(settings)) as client:
            health = client.get("/health")

    assert health.status_code == 200
    assert any(
        "GAEP_POSTGRES_PROXY_TOKEN" in record.getMessage()
        for record in caplog.records
    )


def test_http_postgres_proxy_client_posts_execute(monkeypatch) -> None:
    class FakeResponse:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {
                "proxy_session_id": "proxy-session",
                "status": "accepted",
                "executed_statement_hashes": _approved_hashes(),
                "details": {"execution_mode": "reference"},
            }

    seen: dict[str, object] = {}

    def fake_post(
        url: str, *, json: dict, timeout: float, headers: dict | None
    ) -> FakeResponse:
        seen["url"] = url
        seen["json"] = json
        seen["timeout"] = timeout
        seen["headers"] = headers
        return FakeResponse()

    monkeypatch.setattr("gaep.app.services.postgres_proxy.httpx.post", fake_post)

    result = HttpPostgresStatementProxy(
        "http://postgres-proxy:8183",
        timeout_seconds=2.0,
        api_token="proxy-token",
    ).execute(
        lease=_lease(),
        approved_statement_hashes=_approved_hashes(),
        requested_statements=["DROP TABLE public.customers"],
        current_structural_fingerprint="fingerprint",
        approved_structural_fingerprint="fingerprint",
    )

    assert seen["url"] == "http://postgres-proxy:8183/execute"
    assert seen["timeout"] == 2.0
    assert seen["headers"] == {"Authorization": "Bearer proxy-token"}
    assert seen["json"]["lease"]["transaction_id"] == "tx-postgres"
    assert result.proxy_session_id == "proxy-session"


def test_transaction_mode_for_classifies_modes_and_fails_closed() -> None:
    assert (
        transaction_mode_for(["SELECT count(*) FROM public.customers"])
        == TRANSACTION_MODE_READ_ONLY
    )
    assert (
        transaction_mode_for(["SELECT public.purge_customers()"])
        == TRANSACTION_MODE_READ_ONLY
    )
    assert (
        transaction_mode_for(["SELECT * FROM public.customers FOR UPDATE"])
        == TRANSACTION_MODE_READ_WRITE
    )
    assert (
        transaction_mode_for(["INSERT INTO public.customers (id) VALUES (1)"])
        == TRANSACTION_MODE_READ_WRITE
    )
    assert (
        transaction_mode_for(["DROP TABLE public.customers"])
        == TRANSACTION_MODE_DESTRUCTIVE_APPROVED
    )
    assert (
        transaction_mode_for(
            [
                "WITH d AS (DELETE FROM public.customers RETURNING *) "
                "SELECT count(*) FROM d"
            ]
        )
        == TRANSACTION_MODE_DESTRUCTIVE_APPROVED
    )
    assert (
        transaction_mode_for(
            [
                "SELECT count(*) FROM public.customers",
                "DELETE FROM public.customers WHERE id = 1",
            ]
        )
        == TRANSACTION_MODE_DESTRUCTIVE_APPROVED
    )

    for invalid in (
        [],
        ["SELECT * FROM"],
        ["DO $$ BEGIN NULL; END $$;"],
        ["CALL public.purge()"],
    ):
        with pytest.raises(ExecutionError):
            transaction_mode_for(invalid)


def test_psycopg_executor_issues_expected_statements_for_each_mode() -> None:
    class FakeTransaction:
        def __init__(self, events: list[tuple[str, str | None]]) -> None:
            self._events = events

        def __enter__(self) -> "FakeTransaction":
            self._events.append(("begin", None))
            return self

        def __exit__(self, exc_type, exc_val, exc_tb) -> None:
            if exc_type is None:
                self._events.append(("commit", None))
            else:
                self._events.append(("rollback", None))

    class FakeCursor:
        def __init__(self, row: tuple[bool, bool] | None) -> None:
            self._row = row

        def fetchone(self) -> tuple[bool, bool] | None:
            return self._row

    # (is_superuser, is_member_of_an_allowlisted_role) for the writer session.
    writer_check_row: list[tuple[bool, bool]] = [(False, False)]
    # The writer session's event_triggers value (None before PostgreSQL 17) and
    # whether the writer may change it.
    event_triggers: dict[str, str | bool | None] = {"value": None, "granted": False}

    class FakeConnection:
        def __init__(self, events: list[tuple[str, str | None]]) -> None:
            self._events = events

        def __enter__(self) -> "FakeConnection":
            return self

        def __exit__(self, exc_type, exc_val, exc_tb) -> None:
            return None

        def transaction(self) -> FakeTransaction:
            return FakeTransaction(self._events)

        def execute(self, sql: str, params: tuple | None = None) -> FakeCursor:
            if "current_setting('event_triggers', true)" in sql:
                return FakeCursor((event_triggers["value"],))
            if "has_parameter_privilege" in sql:
                # The function does not exist before PostgreSQL 15.
                assert event_triggers["value"] is not None
                return FakeCursor((event_triggers["granted"],))
            if "pg_has_role" in sql:
                assert params == (
                    ["gaep_proxy"],
                    [
                        "pg_execute_server_program",
                        "pg_read_server_files",
                        "pg_write_server_files",
                    ],
                )
                self._events.append(("writer_check", None))
                return FakeCursor(writer_check_row[0])
            self._events.append(("execute", sql))
            return FakeCursor(None)

    events: list[tuple[str, str | None]] = []

    def fake_connect(dsn: str) -> FakeConnection:
        events.append(("connect", dsn))
        return FakeConnection(events)

    executor = PsycopgStatementExecutor(
        "postgresql://proxy", writer_dsn="postgresql://writer", connect=fake_connect
    )

    read_only_result = executor(["SELECT count(*) FROM public.customers"])
    assert read_only_result == {
        "execution_mode": "psycopg",
        "transaction_mode": "read_only",
        "execution_role": "writer",
        "database_statement_count": 1,
    }
    assert events == [
        ("connect", "postgresql://writer"),
        ("begin", None),
        ("writer_check", None),
        ("execute", "SET TRANSACTION READ ONLY"),
        ("execute", "SELECT count(*) FROM public.customers"),
        ("commit", None),
    ]

    events.clear()
    read_write_result = executor(["INSERT INTO public.customers (id) VALUES (1)"])
    assert read_write_result == {
        "execution_mode": "psycopg",
        "transaction_mode": "read_write",
        "execution_role": "writer",
        "database_statement_count": 1,
    }
    assert events == [
        ("connect", "postgresql://writer"),
        ("begin", None),
        ("writer_check", None),
        ("execute", "INSERT INTO public.customers (id) VALUES (1)"),
        ("commit", None),
    ]

    events.clear()
    destructive_result = executor(["DELETE FROM public.customers WHERE id = 1"])
    assert destructive_result == {
        "execution_mode": "psycopg",
        "transaction_mode": "destructive_approved",
        "execution_role": "proxy",
        "database_statement_count": 1,
    }
    assert events == [
        ("connect", "postgresql://proxy"),
        ("begin", None),
        ("execute", f"SET LOCAL {DESTRUCTIVE_INTENT_SETTING} = 'on'"),
        ("execute", "DELETE FROM public.customers WHERE id = 1"),
        ("commit", None),
    ]

    # A writer DSN that resolves to a trusted role fails closed before any
    # statement runs.
    for trusted_writer in ((True, False), (False, True)):
        writer_check_row[0] = trusted_writer
        events.clear()
        with pytest.raises(ExecutionError) as excinfo:
            executor(["INSERT INTO public.customers (id) VALUES (1)"])
        assert "not a superuser" in excinfo.value.message
        assert events == [
            ("connect", "postgresql://writer"),
            ("begin", None),
            ("writer_check", None),
            ("rollback", None),
        ]
    writer_check_row[0] = (False, False)

    # So does a writer for which the event trigger guards are off, or could be
    # turned off by the statement itself (PostgreSQL 17 and later).
    for value, granted in (("off", False), ("on", True)):
        event_triggers.update(value=value, granted=granted)
        for statement in (
            "INSERT INTO public.customers (id) VALUES (1)",
            "SELECT count(*) FROM public.customers",
        ):
            events.clear()
            with pytest.raises(ExecutionError) as excinfo:
                executor([statement])
            assert "event_triggers" in excinfo.value.message
            assert excinfo.value.retryable is False
            assert events == [
                ("connect", "postgresql://writer"),
                ("begin", None),
                ("writer_check", None),
                ("rollback", None),
            ]
    event_triggers.update(value="on", granted=False)
    assert executor(["INSERT INTO public.customers (id) VALUES (1)"])[
        "execution_role"
    ] == "writer"

    events.clear()
    with pytest.raises(ExecutionError):
        executor(["DO $$ BEGIN NULL; END $$;"])
    assert events == []

    # Without a writer DSN, reads run on the proxy DSN in a READ ONLY
    # transaction and non-destructive writes are refused without connecting.
    no_writer = PsycopgStatementExecutor("postgresql://proxy", connect=fake_connect)
    events.clear()
    assert no_writer(["SELECT 1"])["execution_role"] == "proxy"
    assert events[2] == ("execute", "SET TRANSACTION READ ONLY")
    events.clear()
    with pytest.raises(ExecutionError) as excinfo:
        no_writer(["INSERT INTO public.customers (id) VALUES (1)"])
    assert "GAEP_POSTGRES_PROXY_WRITER_DSN" in excinfo.value.message
    assert events == []


def test_postgres_proxy_service_returns_transaction_mode_and_rejects_unclassifiable_sql() -> None:
    settings = PostgresProxyServiceSettings()
    bad_statement = "DO $$ BEGIN NULL; END $$"
    bad_hashes = [statement_hash(bad_statement)]
    bad_lease = ExecutionLease(
        transaction_id="tx-bad-sql",
        worker_id="worker-1",
        lease_status=LeaseStatus.CLAIMED,
        credential_profile_id="gaep-postgres-prod-customers",
        approved_statement_bundle_hash=statement_bundle_hash(bad_hashes),
        preflight_result={
            "catalog_hash": "catalog-hash",
            "structural_fingerprint": "fingerprint",
        },
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )

    with TestClient(create_app(settings)) as client:
        ok = client.post("/execute", json=_execute_payload())
        rejected = client.post(
            "/execute",
            json={
                "lease": bad_lease.model_dump(mode="json"),
                "approved_statement_hashes": bad_hashes,
                "requested_statements": [bad_statement],
                "current_structural_fingerprint": "fingerprint",
                "approved_structural_fingerprint": "fingerprint",
            },
        )

    assert ok.status_code == 200, ok.text
    assert ok.json()["details"]["transaction_mode"] == TRANSACTION_MODE_DESTRUCTIVE_APPROVED
    assert rejected.status_code == 400, rejected.text
    assert rejected.json()["detail"]["code"] == "execution_error"


def test_postgres_proxy_refuses_expired_lease() -> None:
    proxy = PostgresStatementProxy()
    expired_lease = _lease(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))

    with pytest.raises(ExecutionError) as exc_info:
        proxy.execute(
            lease=expired_lease,
            approved_statement_hashes=_approved_hashes(),
            requested_statements=["DROP TABLE public.customers"],
            current_structural_fingerprint="fingerprint",
            approved_structural_fingerprint="fingerprint",
        )
    assert exc_info.value.transaction_id == "tx-postgres"
    assert "expired" in exc_info.value.message

    with TestClient(create_app(PostgresProxyServiceSettings())) as client:
        response = client.post(
            "/execute", json=_execute_payload(lease=expired_lease)
        )
    assert response.status_code == 400, response.text
    assert response.json()["detail"]["code"] == "execution_error"
    assert response.json()["detail"]["transaction_id"] == "tx-postgres"


def test_postgres_proxy_refuses_lease_without_expiration() -> None:
    proxy = PostgresStatementProxy()
    unbounded_lease = _lease(expires_at=None)

    with pytest.raises(ExecutionError) as exc_info:
        proxy.execute(
            lease=unbounded_lease,
            approved_statement_hashes=_approved_hashes(),
            requested_statements=["DROP TABLE public.customers"],
            current_structural_fingerprint="fingerprint",
            approved_structural_fingerprint="fingerprint",
        )
    assert exc_info.value.transaction_id == "tx-postgres"
    assert "expiration" in exc_info.value.message


def test_postgres_proxy_refuses_replayed_lease_after_success_and_error() -> None:
    proxy = PostgresStatementProxy()
    lease = _lease()

    first = proxy.execute(
        lease=lease,
        approved_statement_hashes=_approved_hashes(),
        requested_statements=["DROP TABLE public.customers"],
        current_structural_fingerprint="fingerprint",
        approved_structural_fingerprint="fingerprint",
    )
    assert first.status == "accepted"

    with pytest.raises(ExecutionError) as replay_exc:
        proxy.execute(
            lease=lease,
            approved_statement_hashes=_approved_hashes(),
            requested_statements=["DROP TABLE public.customers"],
            current_structural_fingerprint="fingerprint",
            approved_structural_fingerprint="fingerprint",
        )
    assert replay_exc.value.transaction_id == "tx-postgres"
    assert "replayed" in replay_exc.value.message

    calls = 0

    def failing_executor(statements: list[str]) -> dict:
        nonlocal calls
        calls += 1
        raise ExecutionError("database connection lost")

    error_lease = _lease()
    with pytest.raises(ExecutionError):
        proxy.execute(
            lease=error_lease,
            approved_statement_hashes=_approved_hashes(),
            requested_statements=["DROP TABLE public.customers"],
            current_structural_fingerprint="fingerprint",
            approved_structural_fingerprint="fingerprint",
            statement_executor=failing_executor,
        )
    with pytest.raises(ExecutionError) as second_error_exc:
        proxy.execute(
            lease=error_lease,
            approved_statement_hashes=_approved_hashes(),
            requested_statements=["DROP TABLE public.customers"],
            current_structural_fingerprint="fingerprint",
            approved_structural_fingerprint="fingerprint",
            statement_executor=failing_executor,
        )
    assert second_error_exc.value.transaction_id == "tx-postgres"
    assert "replayed" in second_error_exc.value.message
    assert calls == 1

    # Expired recorded entries are pruned when a later fresh lease executes.
    proxy._executed_leases["stale-lease-id"] = (
        datetime.now(timezone.utc) - timedelta(seconds=1)
    )
    fresh_lease = _lease()
    proxy.execute(
        lease=fresh_lease,
        approved_statement_hashes=_approved_hashes(),
        requested_statements=["DROP TABLE public.customers"],
        current_structural_fingerprint="fingerprint",
        approved_structural_fingerprint="fingerprint",
    )
    assert "stale-lease-id" not in proxy._executed_leases

    with TestClient(create_app(PostgresProxyServiceSettings())) as client:
        http_lease = _lease()
        payload = _execute_payload(lease=http_lease)
        first_http = client.post("/execute", json=payload)
        second_http = client.post("/execute", json=payload)
    assert first_http.status_code == 200, first_http.text
    assert second_http.status_code == 400, second_http.text
    assert "replayed" in second_http.json()["detail"]["message"]


def test_postgres_proxy_refuses_empty_or_none_fingerprints() -> None:
    proxy = PostgresStatementProxy()

    for current_fp, approved_fp in (
        (None, None),
        ("", ""),
        ("   ", "   "),
        ("fingerprint", None),
        (None, "fingerprint"),
    ):
        with pytest.raises(ExecutionError) as exc_info:
            proxy.execute(
                lease=_lease(),
                approved_statement_hashes=_approved_hashes(),
                requested_statements=["DROP TABLE public.customers"],
                current_structural_fingerprint=current_fp,
                approved_structural_fingerprint=approved_fp,
            )
        assert exc_info.value.transaction_id == "tx-postgres"

    for empty_lease_fp in (None, "", "   "):
        with pytest.raises(ExecutionError) as exc_info:
            proxy.execute(
                lease=_lease(structural_fingerprint=empty_lease_fp),
                approved_statement_hashes=_approved_hashes(),
                requested_statements=["DROP TABLE public.customers"],
                current_structural_fingerprint="fingerprint",
                approved_structural_fingerprint="fingerprint",
            )
        assert exc_info.value.transaction_id == "tx-postgres"


def test_postgres_proxy_refuses_approved_fingerprint_mismatch_with_lease() -> None:
    proxy = PostgresStatementProxy()

    with pytest.raises(ExecutionError) as exc_info:
        proxy.execute(
            lease=_lease(structural_fingerprint="fingerprint"),
            approved_statement_hashes=_approved_hashes(),
            requested_statements=["DROP TABLE public.customers"],
            current_structural_fingerprint="other-fingerprint",
            approved_structural_fingerprint="other-fingerprint",
        )
    assert exc_info.value.transaction_id == "tx-postgres"
    assert "lease preflight" in exc_info.value.message
