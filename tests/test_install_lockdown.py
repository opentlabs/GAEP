"""CLI tests for the PostgreSQL lockdown installer."""

from __future__ import annotations

from pathlib import Path

from gaep.tools.install_lockdown import main

CATALOG = Path(__file__).resolve().parents[1] / "examples" / "postgres_catalog.json"


def test_empty_allowed_roles_is_a_usage_error(capsys) -> None:
    exit_code = main(
        [
            "--catalog",
            str(CATALOG),
            "--allowed-roles",
            " , ",
            "--print-sql",
            "--database",
            "app",
        ]
    )

    assert exit_code == 2
    assert "--allowed-roles must name at least one execution role" in (
        capsys.readouterr().err
    )


def test_print_sql_renders_guards_for_the_allowed_roles(capsys) -> None:
    exit_code = main(
        [
            "--catalog",
            str(CATALOG),
            "--allowed-roles",
            "gaep_proxy",
            "--print-sql",
            "--database",
            "app",
        ]
    )

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "gaep_lockdown_dml_guard" in output
    assert "gaep_proxy" in output
