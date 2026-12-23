"""PostgreSQL protected-resource catalog and reconciliation helpers."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from gaep.app.errors import ValidationError
from gaep.app.models.safety import (
    CatalogSource,
    CatalogStatus,
    ResourceCatalogEntry,
)
from gaep.app.services.postgres_sql import structural_fingerprint
from gaep.app.utils.hashing import canonical_json, sha256_hex


class PostgresResourceCatalog:
    """Security-critical catalog for PostgreSQL protected resources."""

    def __init__(
        self,
        entries: list[ResourceCatalogEntry] | None = None,
        *,
        max_age_minutes: int = 60,
    ) -> None:
        self.entries = {entry.resource_id: entry for entry in entries or []}
        self.max_age_minutes = max_age_minutes

    @classmethod
    def from_path(
        cls, path: Path | None, *, max_age_minutes: int = 60
    ) -> "PostgresResourceCatalog":
        if path is None:
            return cls(max_age_minutes=max_age_minutes)
        if not path.exists():
            raise ValidationError(
                "postgres catalog file does not exist",
                details={"catalog_path": str(path)},
            )
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            raw_entries = raw.get("resources", [])
        else:
            raw_entries = raw
        if not isinstance(raw_entries, list):
            raise ValidationError("postgres catalog must contain a resource list")
        entries = [ResourceCatalogEntry.model_validate(item) for item in raw_entries]
        return cls(entries, max_age_minutes=max_age_minutes)

    def lookup(self, resource_id: str) -> ResourceCatalogEntry | None:
        entry = self.entries.get(resource_id)
        if entry is None:
            return None
        if self._is_stale(entry):
            return entry.model_copy(update={"catalog_status": CatalogStatus.STALE})
        return entry

    def require_known(self, resource_id: str) -> ResourceCatalogEntry:
        entry = self.lookup(resource_id)
        if entry is None:
            raise ValidationError(
                "postgres resource is unknown to the protected catalog",
                details={"resource_id": resource_id},
            )
        if entry.catalog_status != CatalogStatus.KNOWN:
            raise ValidationError(
                "postgres resource catalog state is not executable",
                details={
                    "resource_id": resource_id,
                    "catalog_status": entry.catalog_status.value,
                },
            )
        return entry

    def reconcile(self, discovered: list[dict[str, Any]]) -> list[CatalogSource]:
        results: list[CatalogSource] = []
        seen: set[str] = set()
        for resource in discovered:
            resource_id = str(resource.get("resource_id") or "").strip()
            entry = self.lookup(resource_id) if resource_id else None
            if entry is None:
                entry = self._lookup_by_relation_identity(resource)
                if entry is not None:
                    resource_id = entry.resource_id
            if not resource_id:
                resource_id = self._discovered_resource_id(resource)
            seen.add(resource_id)
            if entry is None:
                status = CatalogStatus.UNKNOWN
            elif self._discovered_drifted(entry, resource):
                status = CatalogStatus.DRIFTED
            else:
                status = entry.catalog_status
            results.append(
                CatalogSource(
                    resource_id=resource_id,
                    discovered_resource=resource,
                    catalog_status=status,
                    provenance=str(resource.get("provenance") or "pg_catalog"),
                )
            )
        for resource_id, entry in self.entries.items():
            if resource_id not in seen and entry.catalog_status == CatalogStatus.KNOWN:
                results.append(
                    CatalogSource(
                        resource_id=resource_id,
                        discovered_resource={},
                        catalog_status=CatalogStatus.DRIFTED,
                        provenance="catalog_missing_from_discovery",
                    )
                )
        return results

    def with_reconciliation(
        self, discovered: list[dict[str, Any]]
    ) -> tuple["PostgresResourceCatalog", list[CatalogSource]]:
        results = self.reconcile(discovered)
        entries = dict(self.entries)
        for result in results:
            entry = entries.get(result.resource_id)
            if entry is None:
                continue
            entries[result.resource_id] = entry.model_copy(
                update={"catalog_status": result.catalog_status}
            )
        return (
            PostgresResourceCatalog(
                list(entries.values()),
                max_age_minutes=self.max_age_minutes,
            ),
            results,
        )

    def catalog_hash(self) -> str:
        payload = [
            entry.model_dump(mode="json")
            for entry in sorted(self.entries.values(), key=lambda item: item.resource_id)
        ]
        return sha256_hex(canonical_json(payload))

    def _is_stale(self, entry: ResourceCatalogEntry) -> bool:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=self.max_age_minutes)
        freshness = entry.freshness_timestamp
        if freshness.tzinfo is None:
            freshness = freshness.replace(tzinfo=timezone.utc)
        return freshness < cutoff

    @staticmethod
    def _discovered_drifted(
        entry: ResourceCatalogEntry, discovered: dict[str, Any]
    ) -> bool:
        checks = {
            "database": entry.database,
            "schema_name": entry.schema_name,
            "table_name": entry.table_name,
            "owner": entry.owner,
        }
        for key, expected in checks.items():
            actual = discovered.get(key)
            if actual is not None and str(actual) != str(expected):
                return True
        fingerprint = discovered.get("structural_fingerprint")
        return bool(
            fingerprint
            and entry.structural_fingerprint
            and fingerprint != entry.structural_fingerprint
        )

    def _lookup_by_relation_identity(
        self, discovered: dict[str, Any]
    ) -> ResourceCatalogEntry | None:
        database = str(discovered.get("database") or "").strip()
        schema_name = str(discovered.get("schema_name") or "").strip()
        table_name = str(discovered.get("table_name") or "").strip()
        if not database or not schema_name or not table_name:
            return None
        for entry in self.entries.values():
            if (
                entry.database == database
                and entry.schema_name == schema_name
                and entry.table_name == table_name
            ):
                return self.lookup(entry.resource_id)
        return None

    @staticmethod
    def _discovered_resource_id(resource: dict[str, Any]) -> str:
        database = str(resource.get("database") or "").strip()
        schema_name = str(resource.get("schema_name") or "").strip()
        table_name = str(resource.get("table_name") or "").strip()
        if not database or not schema_name or not table_name:
            raise ValidationError(
                "discovered postgres resources require resource_id or database/schema/table identity"
            )
        return f"postgres:{database}:{schema_name}.{table_name}"


class PostgresCatalogDiscovery:
    """Discover PostgreSQL table metadata from pg_catalog."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def discover(self) -> list[dict[str, Any]]:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as error:
            raise ValidationError(
                "postgres discovery requires psycopg",
                details={"dependency": "psycopg[binary]>=3.2,<4.0"},
            ) from error
        with psycopg.connect(self.dsn, row_factory=dict_row) as connection:
            rows = connection.execute(PG_CATALOG_DISCOVERY_SQL).fetchall()
        return [self._resource_from_row(dict(row)) for row in rows]

    def discover_relation(
        self, *, schema_name: str, table_name: str
    ) -> dict[str, Any] | None:
        for resource in self.discover():
            if (
                resource.get("schema_name") == schema_name
                and resource.get("table_name") == table_name
            ):
                return resource
        return None

    @staticmethod
    def _resource_from_row(row: dict[str, Any]) -> dict[str, Any]:
        structure = {
            "table_oid": str(row["table_oid"]),
            "schema_name": row["schema_name"],
            "table_name": row["table_name"],
            "columns": row.get("columns") or [],
            "constraints": row.get("constraints") or [],
            "indexes": row.get("indexes") or [],
            "owner": row["owner"],
            "partition_children": row.get("partition_children") or [],
            "privileges": row.get("privileges") or [],
        }
        return {
            "resource_id": row.get("resource_id"),
            "database": row["database"],
            "schema_name": row["schema_name"],
            "table_name": row["table_name"],
            "owner": row["owner"],
            "structural_fingerprint": structural_fingerprint(structure),
            "structure": structure,
            "provenance": "pg_catalog",
        }


PG_CATALOG_DISCOVERY_SQL = """
SELECT
    current_database() AS database,
    c.oid::text AS table_oid,
    n.nspname AS schema_name,
    c.relname AS table_name,
    pg_get_userbyid(c.relowner) AS owner,
    COALESCE((
        SELECT json_agg(
            json_build_object(
                'name', a.attname,
                'type', format_type(a.atttypid, a.atttypmod),
                'default', pg_get_expr(ad.adbin, ad.adrelid),
                'nullable', NOT a.attnotnull
            )
            ORDER BY a.attnum
        )
        FROM pg_attribute a
        LEFT JOIN pg_attrdef ad
          ON ad.adrelid = a.attrelid
         AND ad.adnum = a.attnum
        WHERE a.attrelid = c.oid
          AND a.attnum > 0
          AND NOT a.attisdropped
    ), '[]'::json) AS columns,
    COALESCE((
        SELECT json_agg(con.conname || ':' || pg_get_constraintdef(con.oid) ORDER BY con.conname)
        FROM pg_constraint con
        WHERE con.conrelid = c.oid
    ), '[]'::json) AS constraints,
    COALESCE((
        SELECT json_agg(idx.relname || ':' || pg_get_indexdef(idx.oid) ORDER BY idx.relname)
        FROM pg_index i
        JOIN pg_class idx ON idx.oid = i.indexrelid
        WHERE i.indrelid = c.oid
    ), '[]'::json) AS indexes,
    COALESCE((
        SELECT json_agg(child_ns.nspname || '.' || child.relname ORDER BY child_ns.nspname, child.relname)
        FROM pg_inherits inh
        JOIN pg_class child ON child.oid = inh.inhrelid
        JOIN pg_namespace child_ns ON child_ns.oid = child.relnamespace
        WHERE inh.inhparent = c.oid
    ), '[]'::json) AS partition_children,
    COALESCE((
        SELECT json_agg(privilege_type || ':' || grantee ORDER BY privilege_type, grantee)
        FROM (
            SELECT
                privilege_type::text AS privilege_type,
                pg_get_userbyid(grantee) AS grantee
            FROM aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner)))
        ) grants
    ), '[]'::json) AS privileges
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_toast%'
ORDER BY n.nspname, c.relname
"""
