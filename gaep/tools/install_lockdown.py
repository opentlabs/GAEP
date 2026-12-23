"""Install GAEP lockdown guards into a protected PostgreSQL database.

Renders and (optionally) applies the event trigger and per-table DML guards
that make the database itself refuse destructive commands from roles outside
the GAEP execution allowlist, and from allowlisted roles unless the transaction
sets ``gaep.allow_destructive`` to ``on``. Must run with superuser credentials
because event triggers require them.

Usage:
    gaep-install-lockdown --print-sql --database app
    gaep-install-lockdown --apply \
        --dsn postgresql://postgres:...@db.internal/app
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from gaep.app.services.postgres_catalog import PostgresResourceCatalog
from gaep.app.services.postgres_lockdown import install_lockdown, render_lockdown_sql


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dsn",
        default=os.environ.get("GAEP_POSTGRES_LOCKDOWN_DSN"),
        help="Superuser DSN for the target database (env: GAEP_POSTGRES_LOCKDOWN_DSN)",
    )
    parser.add_argument(
        "--catalog",
        default=os.environ.get("GAEP_POSTGRES_CATALOG_PATH"),
        help="Path to the protected resource catalog (env: GAEP_POSTGRES_CATALOG_PATH)",
    )
    parser.add_argument(
        "--allowed-roles",
        default=os.environ.get("GAEP_POSTGRES_ALLOWED_EXECUTION_ROLES", "gaep_proxy"),
        help="Comma-separated roles allowed to execute governed statements",
    )
    parser.add_argument(
        "--database",
        help="Catalog database name to render guards for (required with --print-sql)",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--print-sql",
        action="store_true",
        help="Print the lockdown SQL without connecting to any database",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Connect with --dsn and execute the lockdown SQL",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.catalog:
        print("a protected resource catalog is required (--catalog)", file=sys.stderr)
        return 2
    catalog = PostgresResourceCatalog.from_path(Path(args.catalog))
    if not catalog.entries:
        print("catalog contains no protected resources; nothing to do", file=sys.stderr)
        return 2
    allowed_roles = tuple(
        role.strip() for role in args.allowed_roles.split(",") if role.strip()
    )
    if not allowed_roles:
        print(
            "--allowed-roles must name at least one execution role",
            file=sys.stderr,
        )
        return 2

    if args.print_sql:
        if not args.database:
            print("--print-sql requires --database", file=sys.stderr)
            return 2
        database = args.database
    else:
        if not args.dsn:
            print("--apply requires --dsn", file=sys.stderr)
            return 2
        import psycopg

        with psycopg.connect(args.dsn) as connection:
            database = connection.execute(
                "SELECT current_database()"
            ).fetchone()[0]

    protected_tables = sorted(
        {
            (entry.schema_name, entry.table_name)
            for entry in catalog.entries.values()
            if entry.database == database
        }
    )
    if not protected_tables:
        print(
            f"catalog has no protected resources for database {database!r}",
            file=sys.stderr,
        )
        return 2
    sql = render_lockdown_sql(list(protected_tables), allowed_roles=allowed_roles)

    if args.print_sql:
        print(sql)
        return 0
    install_lockdown(args.dsn, sql)
    print(
        "installed lockdown guards for {count} protected table(s) in {database}".format(
            count=len(protected_tables), database=database
        )
    )
    print("verify with: gaep verify-lockdown")
    return 0


if __name__ == "__main__":
    sys.exit(main())
