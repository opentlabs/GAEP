"""PostgreSQL scoped statement proxy contract."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import threading
from typing import Any, Callable
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict

from gaep.app.errors import ExecutionError
from gaep.app.models.safety import ExecutionLease, LeaseStatus, Retryability
from gaep.app.services.postgres_catalog import PostgresCatalogDiscovery
from gaep.app.services.postgres_lockdown import (
    DESTRUCTIVE_INTENT_SETTING,
    EVENT_TRIGGERS_SETTING,
    SUPERUSER_EQUIVALENT_ROLES,
)
from gaep.app.services.postgres_sql import (
    PostgresStatementClassifier,
    statement_bundle_hash,
    statement_hash,
)

TRANSACTION_MODE_READ_ONLY = "read_only"
TRANSACTION_MODE_READ_WRITE = "read_write"
TRANSACTION_MODE_DESTRUCTIVE_APPROVED = "destructive_approved"


def transaction_mode_for(
    statements: list[str],
    *,
    classifier: PostgresStatementClassifier | None = None,
) -> str:
    """Derive the PostgreSQL proxy transaction mode from statement classification."""

    if not statements:
        raise ExecutionError(
            "postgres proxy requires at least one statement",
            retryable=False,
        )
    active_classifier = classifier or PostgresStatementClassifier()
    try:
        classifications = [
            active_classifier.classify_statement(statement)
            for statement in statements
        ]
    except Exception as error:
        raise ExecutionError(
            "postgres proxy refused unclassifiable statement",
            retryable=False,
            details={"error_type": type(error).__name__},
        ) from error
    if any(item.destructive for item in classifications):
        return TRANSACTION_MODE_DESTRUCTIVE_APPROVED
    if all(
        item.verb == "SELECT" and not item.destructive and not item.availability_risk
        for item in classifications
    ):
        return TRANSACTION_MODE_READ_ONLY
    return TRANSACTION_MODE_READ_WRITE


@dataclass(frozen=True)
class ProxyExecutionResult:
    """Result emitted by the PostgreSQL statement proxy."""

    proxy_session_id: str
    status: str
    executed_statement_hashes: list[str]
    details: dict[str, Any]


class PostgresProxyExecuteRequest(BaseModel):
    """HTTP request accepted by the standalone PostgreSQL proxy service."""

    model_config = ConfigDict(extra="forbid")

    lease: ExecutionLease
    approved_statement_hashes: list[str]
    requested_statements: list[str]
    current_structural_fingerprint: str | None
    approved_structural_fingerprint: str | None


class PostgresProxyExecuteResponse(BaseModel):
    """HTTP response emitted by the standalone PostgreSQL proxy service."""

    model_config = ConfigDict(extra="forbid")

    proxy_session_id: str
    status: str
    executed_statement_hashes: list[str]
    details: dict[str, Any]


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class PostgresStatementProxy:
    """Proxy that only accepts exact statements approved by GAEP."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._executed_leases: dict[str, datetime] = {}

    def execute(
        self,
        *,
        lease: ExecutionLease,
        approved_statement_hashes: list[str],
        requested_statements: list[str],
        current_structural_fingerprint: str | None,
        approved_structural_fingerprint: str | None,
        statement_executor: Callable[[list[str]], dict[str, Any]] | None = None,
    ) -> ProxyExecutionResult:
        if lease.lease_status == LeaseStatus.UNCERTAIN:
            raise ExecutionError(
                "postgres proxy refuses retry after uncertain execution",
                transaction_id=lease.transaction_id,
                details={"retryability": Retryability.CANNOT_RETRY.value},
            )
        if lease.lease_status != LeaseStatus.CLAIMED:
            raise ExecutionError(
                "postgres proxy requires a claimed execution lease",
                transaction_id=lease.transaction_id,
                details={"lease_status": lease.lease_status.value},
            )
        if not lease.credential_profile_id:
            raise ExecutionError(
                "postgres proxy requires a credential profile on the lease",
                transaction_id=lease.transaction_id,
            )
        if not lease.lease_id or not lease.lease_id.strip():
            raise ExecutionError(
                "postgres proxy requires a lease id",
                transaction_id=lease.transaction_id,
            )
        if lease.expires_at is None:
            raise ExecutionError(
                "postgres proxy requires an execution lease expiration",
                transaction_id=lease.transaction_id,
            )
        now = datetime.now(timezone.utc)
        expires_at = _as_utc(lease.expires_at)
        if expires_at <= now:
            raise ExecutionError(
                "postgres proxy refused expired execution lease",
                transaction_id=lease.transaction_id,
                details={"expires_at": expires_at.isoformat()},
            )
        if not lease.preflight_result.get("catalog_hash"):
            raise ExecutionError(
                "postgres proxy requires catalog preflight evidence",
                transaction_id=lease.transaction_id,
            )
        lease_fingerprint = lease.preflight_result.get("structural_fingerprint")
        if not isinstance(lease_fingerprint, str) or not lease_fingerprint.strip():
            raise ExecutionError(
                "postgres proxy requires structural preflight evidence",
                transaction_id=lease.transaction_id,
            )
        if (
            not isinstance(approved_structural_fingerprint, str)
            or not approved_structural_fingerprint.strip()
        ):
            raise ExecutionError(
                "postgres proxy requires an approved structural fingerprint",
                transaction_id=lease.transaction_id,
            )
        if (
            not isinstance(current_structural_fingerprint, str)
            or not current_structural_fingerprint.strip()
        ):
            raise ExecutionError(
                "postgres proxy requires a current structural fingerprint",
                transaction_id=lease.transaction_id,
            )
        if approved_structural_fingerprint != lease_fingerprint:
            raise ExecutionError(
                "postgres proxy refused approved structural fingerprint mismatch with lease preflight",
                transaction_id=lease.transaction_id,
                details={
                    "approved_structural_fingerprint": approved_structural_fingerprint,
                    "lease_structural_fingerprint": lease_fingerprint,
                },
            )
        if lease.approved_statement_bundle_hash != statement_bundle_hash(
            approved_statement_hashes
        ):
            raise ExecutionError(
                "postgres proxy refused statement bundle hash mismatch",
                transaction_id=lease.transaction_id,
                details={
                    "lease_statement_bundle_hash": lease.approved_statement_bundle_hash,
                    "approved_statement_bundle_hash": statement_bundle_hash(
                        approved_statement_hashes
                    ),
                },
            )
        requested_hashes = [statement_hash(statement) for statement in requested_statements]
        if requested_hashes != approved_statement_hashes:
            raise ExecutionError(
                "postgres proxy refused statement hash mismatch",
                transaction_id=lease.transaction_id,
                details={
                    "approved_statement_hashes": approved_statement_hashes,
                    "requested_statement_hashes": requested_hashes,
                },
            )
        if approved_structural_fingerprint != current_structural_fingerprint:
            raise ExecutionError(
                "postgres proxy refused structural fingerprint mismatch",
                transaction_id=lease.transaction_id,
                details={
                    "approved_structural_fingerprint": approved_structural_fingerprint,
                    "current_structural_fingerprint": current_structural_fingerprint,
                },
            )
        try:
            transaction_mode = transaction_mode_for(requested_statements)
        except ExecutionError as error:
            raise ExecutionError(
                error.message,
                transaction_id=lease.transaction_id,
                retryable=error.retryable,
                details=error.details,
            ) from error
        with self._lock:
            expired_ids = [
                seen_id
                for seen_id, seen_expires_at in self._executed_leases.items()
                if seen_expires_at <= now
            ]
            for seen_id in expired_ids:
                del self._executed_leases[seen_id]
            if lease.lease_id in self._executed_leases:
                raise ExecutionError(
                    "postgres proxy refused replayed execution lease",
                    transaction_id=lease.transaction_id,
                    details={
                        "lease_id": lease.lease_id,
                        "retryability": Retryability.CANNOT_RETRY.value,
                    },
                )
            self._executed_leases[lease.lease_id] = expires_at
        executor_details: dict[str, Any] = {
            "execution_mode": "reference",
            "transaction_mode": transaction_mode,
        }
        if statement_executor is not None:
            executor_details = {
                "transaction_mode": transaction_mode,
                **statement_executor(requested_statements),
            }
        return ProxyExecutionResult(
            proxy_session_id=str(uuid4()),
            status="accepted",
            executed_statement_hashes=requested_hashes,
            details={
                "executed_at": datetime.now(timezone.utc).isoformat(),
                "lease_id": lease.lease_id,
                "statement_count": len(requested_statements),
                **executor_details,
            },
        )


class HttpPostgresStatementProxy:
    """HTTP client for a standalone PostgreSQL statement proxy service."""

    def __init__(
        self,
        url: str,
        *,
        timeout_seconds: float = 10.0,
        api_token: str | None = None,
    ) -> None:
        self.url = url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.api_token = api_token

    def execute(
        self,
        *,
        lease: ExecutionLease,
        approved_statement_hashes: list[str],
        requested_statements: list[str],
        current_structural_fingerprint: str | None,
        approved_structural_fingerprint: str | None,
    ) -> ProxyExecutionResult:
        payload = PostgresProxyExecuteRequest(
            lease=lease,
            approved_statement_hashes=approved_statement_hashes,
            requested_statements=requested_statements,
            current_structural_fingerprint=current_structural_fingerprint,
            approved_structural_fingerprint=approved_structural_fingerprint,
        )
        try:
            response = httpx.post(
                f"{self.url}/execute",
                json=payload.model_dump(mode="json"),
                timeout=self.timeout_seconds,
                headers=(
                    {"Authorization": f"Bearer {self.api_token}"}
                    if self.api_token
                    else None
                ),
            )
            response.raise_for_status()
            body = PostgresProxyExecuteResponse.model_validate(response.json())
        except (httpx.HTTPError, ValueError) as error:
            details: dict[str, Any] = {
                "proxy_url": self.url,
                "error_type": type(error).__name__,
            }
            if isinstance(error, httpx.HTTPStatusError):
                details["status_code"] = error.response.status_code
                try:
                    details["response"] = error.response.json()
                except ValueError:
                    details["response_text"] = error.response.text
            raise ExecutionError(
                "postgres proxy request failed",
                transaction_id=lease.transaction_id,
                details=details,
            ) from error
        return ProxyExecutionResult(
            proxy_session_id=body.proxy_session_id,
            status=body.status,
            executed_statement_hashes=body.executed_statement_hashes,
            details=body.details,
        )


EXECUTION_ROLE_PROXY = "proxy"
EXECUTION_ROLE_WRITER = "writer"

# Fails closed unless the writer session is neither a superuser nor a member of
# an allowlisted role (pg_has_role MEMBER is also true for the role itself).
# The writer must not be trusted by the guards in any way: not a superuser,
# not a member of a superuser role or of a predefined role that PostgreSQL
# documents as able to gain superuser-level access, and not a member of an
# allowlisted role (any of these memberships can lead to that role's powers
# or its password, whatever the grant options).
_WRITER_ROLE_CHECK_SQL = (
    "SELECT r.rolsuper, EXISTS ("
    "SELECT 1 FROM pg_catalog.pg_roles a "
    "WHERE (a.rolname OPERATOR(pg_catalog.=) ANY (%s::pg_catalog.name[]) "
    "OR a.rolsuper "
    "OR a.rolname OPERATOR(pg_catalog.=) ANY (%s::pg_catalog.name[])) "
    "AND pg_catalog.pg_has_role(session_user, a.oid, 'MEMBER')) "
    "FROM pg_catalog.pg_roles r "
    "WHERE r.rolname OPERATOR(pg_catalog.=) session_user"
)

# The writer is safe because the guards refuse it, so the guards have to fire
# in its session. PostgreSQL 17 added event_triggers, which turns the two event
# trigger guards off; the value is NULL on older versions.
_WRITER_EVENT_TRIGGERS_SQL = (
    f"SELECT pg_catalog.current_setting('{EVENT_TRIGGERS_SETTING}', true)"
)
# SQL inside a statement could turn the setting off if the writer, or a role it
# is a member of, was granted the parameter.
_WRITER_EVENT_TRIGGERS_GRANT_SQL = (
    "SELECT EXISTS ("
    "SELECT 1 FROM pg_catalog.pg_roles a "
    "WHERE pg_catalog.pg_has_role(session_user, a.oid, 'MEMBER') "
    "AND pg_catalog.has_parameter_privilege("
    f"a.oid, '{EVENT_TRIGGERS_SETTING}', 'SET, ALTER SYSTEM'))"
)


class PsycopgStatementExecutor:
    """Execute already-approved statements through PostgreSQL.

    Two identities keep the lockdown guards meaningful. Bundles classified as
    destructive run as the allowlisted proxy role (``dsn``) with the
    destructive-intent setting. Every other bundle runs as a writer role
    (``writer_dsn``) that the guards do not trust, so SQL inside an
    auto-executed statement cannot unlock them: the setting is ordinary SQL
    state that any statement can change, but the login role is not. Without a
    writer DSN, read-only bundles run on the proxy DSN in a READ ONLY
    transaction and read-write bundles are refused.
    """

    def __init__(
        self,
        dsn: str,
        *,
        writer_dsn: str | None = None,
        allowed_execution_roles: tuple[str, ...] = ("gaep_proxy",),
        connect: Callable[[str], Any] | None = None,
        classifier: PostgresStatementClassifier | None = None,
    ) -> None:
        self.dsn = dsn
        self.writer_dsn = writer_dsn
        self.allowed_execution_roles = tuple(allowed_execution_roles)
        self._connect = connect
        self._classifier = classifier or PostgresStatementClassifier()

    def current_structural_fingerprint(
        self, preflight_result: dict[str, Any]
    ) -> str:
        schema_name = preflight_result.get("schema_name")
        table_name = preflight_result.get("table_name")
        if not isinstance(schema_name, str) or not isinstance(table_name, str):
            raise ExecutionError(
                "postgres proxy requires schema/table preflight identity",
                details={"preflight_result": preflight_result},
            )
        resource = PostgresCatalogDiscovery(self.dsn).discover_relation(
            schema_name=schema_name,
            table_name=table_name,
        )
        if resource is None:
            raise ExecutionError(
                "postgres proxy could not discover approved relation before execution",
                details={"schema_name": schema_name, "table_name": table_name},
            )
        fingerprint = resource.get("structural_fingerprint")
        if not isinstance(fingerprint, str) or not fingerprint:
            raise ExecutionError(
                "postgres proxy discovered relation without structural fingerprint",
                details={"schema_name": schema_name, "table_name": table_name},
            )
        return fingerprint

    def __call__(self, statements: list[str]) -> dict[str, Any]:
        transaction_mode = transaction_mode_for(
            statements, classifier=self._classifier
        )
        if transaction_mode == TRANSACTION_MODE_DESTRUCTIVE_APPROVED:
            dsn, execution_role = self.dsn, EXECUTION_ROLE_PROXY
        elif self.writer_dsn:
            dsn, execution_role = self.writer_dsn, EXECUTION_ROLE_WRITER
        elif transaction_mode == TRANSACTION_MODE_READ_ONLY:
            dsn, execution_role = self.dsn, EXECUTION_ROLE_PROXY
        else:
            raise ExecutionError(
                "postgres proxy refuses non-destructive writes without a writer "
                "DSN; set GAEP_POSTGRES_PROXY_WRITER_DSN to a role the lockdown "
                "guards do not trust",
                retryable=False,
                details={"transaction_mode": transaction_mode},
            )
        try:
            connect_fn = self._connect
            if connect_fn is None:
                import psycopg

                connect_fn = psycopg.connect

            with connect_fn(dsn) as connection:
                with connection.transaction():
                    if execution_role == EXECUTION_ROLE_WRITER:
                        self._assert_untrusted_writer(connection, transaction_mode)
                    if transaction_mode == TRANSACTION_MODE_READ_ONLY:
                        connection.execute("SET TRANSACTION READ ONLY")
                    elif transaction_mode == TRANSACTION_MODE_DESTRUCTIVE_APPROVED:
                        connection.execute(
                            f"SET LOCAL {DESTRUCTIVE_INTENT_SETTING} = 'on'"
                        )
                    for statement in statements:
                        connection.execute(statement)
        except ExecutionError:
            raise
        except Exception as error:
            raise ExecutionError(
                "postgres proxy database execution failed",
                retryable=False,
                details={
                    "error_type": type(error).__name__,
                    "transaction_mode": transaction_mode,
                    "execution_role": execution_role,
                },
            ) from error
        return {
            "execution_mode": "psycopg",
            "transaction_mode": transaction_mode,
            "execution_role": execution_role,
            "database_statement_count": len(statements),
        }

    def _assert_untrusted_writer(self, connection: Any, transaction_mode: str) -> None:
        row = connection.execute(
            _WRITER_ROLE_CHECK_SQL,
            (
                list(self.allowed_execution_roles),
                list(SUPERUSER_EQUIVALENT_ROLES),
            ),
        ).fetchone()
        if row is None or row[0] or row[1]:
            raise ExecutionError(
                "postgres proxy writer DSN must use a role that is not a superuser, "
                "not a member of an allowlisted execution role and not a member "
                "of a superuser role or of a role that can gain superuser-level "
                "access",
                retryable=False,
                details={"transaction_mode": transaction_mode},
            )
        event_triggers = connection.execute(_WRITER_EVENT_TRIGGERS_SQL).fetchone()
        if event_triggers is None or event_triggers[0] is None:
            return
        if (
            event_triggers[0] != "on"
            or connection.execute(_WRITER_EVENT_TRIGGERS_GRANT_SQL).fetchone()[0]
        ):
            raise ExecutionError(
                "postgres proxy writer DSN must use a role that has the "
                "event_triggers setting on and cannot turn it off, because the "
                "lockdown guards depend on it",
                retryable=False,
                details={"transaction_mode": transaction_mode},
            )
