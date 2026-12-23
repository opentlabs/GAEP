"""PostgreSQL bypass detection for protected resources."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from gaep.app.config import Settings
from gaep.app.models.safety import BypassAlert, ResourceCatalogEntry
from gaep.app.services.postgres_catalog import PostgresResourceCatalog
from gaep.app.services.postgres_sql import referenced_relation_refs, statement_verbs
from gaep.app.utils.hashing import canonical_json, sha256_hex


@dataclass(frozen=True)
class PostgresActivity:
    """One pg_stat_activity row relevant to bypass detection."""

    backend_pid: int | None
    role: str
    database: str
    source: str | None
    application_name: str | None
    activity_state: str | None
    query: str
    query_start: Any | None


class PostgresBypassDetector:
    """Detect protected-resource access by roles outside GAEP proxy paths."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.catalog = PostgresResourceCatalog.from_path(
            settings.postgres_catalog_path,
            max_age_minutes=settings.postgres_catalog_max_age_minutes,
        )

    def scan(self) -> list[BypassAlert]:
        if not self.settings.postgres_bypass_detection_dsn:
            return []
        protected = self._protected_relation_index()
        if not protected:
            return []
        activities = self._load_activity()
        alerts: list[BypassAlert] = []
        # The proxy's two identities: the allowlisted role and the writer role.
        allowed_roles = set(self.settings.postgres_allowed_execution_roles) | set(
            self.settings.postgres_writer_roles
        )
        for activity in activities:
            if activity.role in allowed_roles:
                continue
            if not activity.query.strip() or activity.query.strip() == "<insufficient privilege>":
                continue
            for entry in self._matched_entries(activity.database, activity.query, protected):
                alerts.append(self._alert_for_activity(activity, entry))
        return alerts

    def _protected_relation_index(
        self,
    ) -> dict[tuple[str, str, str], ResourceCatalogEntry]:
        return {
            (entry.database, entry.schema_name, entry.table_name): entry
            for entry in self.catalog.entries.values()
        }

    def _matched_entries(
        self,
        database_name: str,
        query: str,
        protected: dict[tuple[str, str, str], ResourceCatalogEntry],
    ) -> list[ResourceCatalogEntry]:
        try:
            refs = referenced_relation_refs(query)
        except Exception:
            return []
        matches: list[ResourceCatalogEntry] = []
        seen_resource_ids: set[str] = set()
        for ref in refs:
            schema_name = ref.get("schema_name")
            table_name = ref["table_name"]
            for (database, protected_schema, protected_table), entry in protected.items():
                if (
                    database == database_name
                    and protected_table == table_name
                    and (schema_name is None or protected_schema == schema_name)
                ):
                    if entry.resource_id in seen_resource_ids:
                        continue
                    seen_resource_ids.add(entry.resource_id)
                    matches.append(entry)
        return matches

    def _alert_for_activity(
        self,
        activity: PostgresActivity,
        entry: ResourceCatalogEntry,
    ) -> BypassAlert:
        query_class = self._query_class(activity.query)
        fingerprint_payload = {
            "provider": "postgres",
            "resource_id": entry.resource_id,
            "role": activity.role,
            "database": activity.database,
            "query": activity.query,
            "query_start": (
                activity.query_start.isoformat()
                if hasattr(activity.query_start, "isoformat")
                else activity.query_start
            ),
            "backend_pid": activity.backend_pid,
        }
        return BypassAlert(
            alert_fingerprint=sha256_hex(canonical_json(fingerprint_payload)),
            resource_id=entry.resource_id,
            severity=self._severity_for_query_class(query_class),
            database=activity.database or entry.database,
            schema_name=entry.schema_name,
            table_name=entry.table_name,
            role=activity.role,
            source=activity.source,
            application_name=activity.application_name,
            query_class=query_class,
            query=activity.query,
            backend_pid=activity.backend_pid,
            activity_state=activity.activity_state,
            query_start=activity.query_start,
        )

    @staticmethod
    def _query_class(query: str) -> str:
        try:
            verbs = statement_verbs(query)
        except Exception:
            return "UNKNOWN"
        return "+".join(verbs) if verbs else "UNKNOWN"

    @staticmethod
    def _severity_for_query_class(query_class: str) -> str:
        verbs = set(query_class.split("+"))
        if verbs & {"DROP", "TRUNCATE", "DELETE", "UPDATE", "ALTER"}:
            return "critical"
        return "high"

    def _load_activity(self) -> list[PostgresActivity]:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError:
            return []
        assert self.settings.postgres_bypass_detection_dsn is not None
        with psycopg.connect(
            self.settings.postgres_bypass_detection_dsn,
            row_factory=dict_row,
        ) as connection:
            rows = connection.execute(PG_STAT_ACTIVITY_SQL).fetchall()
        return [
            PostgresActivity(
                backend_pid=row.get("pid"),
                role=row["usename"],
                database=row["datname"],
                source=str(row["client_addr"]) if row.get("client_addr") else None,
                application_name=row.get("application_name") or None,
                activity_state=row.get("state") or None,
                query=row.get("query") or "",
                query_start=row.get("query_start"),
            )
            for row in rows
        ]


PG_STAT_ACTIVITY_SQL = """
SELECT
    pid,
    usename,
    datname,
    client_addr,
    application_name,
    state,
    query,
    query_start
FROM pg_stat_activity
WHERE datname IS NOT NULL
  AND query IS NOT NULL
  AND state IN ('active', 'idle in transaction')
ORDER BY query_start NULLS LAST, pid
"""
