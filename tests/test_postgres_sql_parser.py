"""The SQL that is classified, approved, hashed and executed must be the same."""

from __future__ import annotations

import pytest

from gaep.app.errors import ValidationError
from gaep.app.services import postgres_sql
from gaep.app.services.postgres_sql import (
    PostgresStatementClassifier,
    parse_postgres_statements,
    referenced_relation_refs,
    statement_hash,
    statement_verbs,
)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE public.customers SET note = 'line one\nline two' WHERE id = 1",
        "UPDATE public.customers SET note = 'two  spaces\tand a tab' WHERE id = 1",
        "UPDATE public.customers SET note = ' ends with a semicolon; ' WHERE id = 1",
        'DELETE FROM public."customer  archive" WHERE id = 1',
    ],
)
def test_whitespace_inside_literals_and_identifiers_is_executed_unchanged(sql) -> None:
    assert PostgresStatementClassifier().classify_script(sql)[0].statement == sql


def test_statements_that_differ_only_inside_quotes_have_different_hashes() -> None:
    assert statement_hash("DELETE FROM public.t WHERE a = 'x  y'") != statement_hash(
        "DELETE FROM public.t WHERE a = 'x y'"
    )
    assert statement_hash('DROP TABLE public."a  b"') != statement_hash(
        'DROP TABLE public."a b"'
    )


@pytest.mark.parametrize("character", ["\u00a0", "\u2003", "\u3000", "\x85", "\x1c"])
def test_only_sql_whitespace_is_trimmed_from_a_statement(character: str) -> None:
    # PostgreSQL reads most of these as part of the table name.
    approved = "DROP TABLE public.customers"
    assert statement_hash(f" \n{approved} ;\t;\n") == statement_hash(approved)
    assert statement_hash(approved + character) != statement_hash(approved)

    try:
        refs = PostgresStatementClassifier().classify_script(approved + character)[
            0
        ].object_refs
    except ValidationError:
        return
    assert refs == [{"schema_name": "public", "table_name": "customers" + character}]


def test_comments_and_layout_outside_quotes_are_normalized() -> None:
    parsed = parse_postgres_statements(
        "delete   from public.customers -- all of them\n where id = 1 /* one */ ;"
    )
    assert [item.normalized_sql for item in parsed] == [
        "DELETE FROM public.customers WHERE id = 1"
    ]


@pytest.mark.parametrize(
    "rewritten",
    [
        "DELETE FROM public.customers",
        "DELETE FROM public.orders WHERE id = 1",
        "DELETE FROM public.customers WHERE id = 1; DROP TABLE public.customers",
        "",
    ],
)
def test_statement_is_refused_when_normalizing_changes_its_meaning(
    monkeypatch, rewritten: str
) -> None:
    monkeypatch.setattr(postgres_sql.postgast, "deparse", lambda tree: rewritten)

    with pytest.raises(ValidationError, match="changed meaning"):
        PostgresStatementClassifier().classify_script(
            "DELETE FROM public.customers WHERE id = 1"
        )


def test_nul_character_cannot_hide_the_rest_of_a_script() -> None:
    with pytest.raises(ValidationError, match="failed to parse"):
        PostgresStatementClassifier().classify_script(
            "SELECT 1\x00; DROP TABLE public.customers"
        )
    with pytest.raises(ValidationError, match="failed to parse"):
        referenced_relation_refs("SELECT 1\x00; DROP TABLE public.customers")


@pytest.mark.parametrize(
    ("sql", "object_type"),
    [
        ("DROP SCHEMA customers", "OBJECT_SCHEMA"),
        ("DROP TYPE public.customers", "OBJECT_TYPE"),
        ("DROP FUNCTION public.customers()", "OBJECT_FUNCTION"),
        # A trigger is named after its table, so (table, trigger) must not be
        # read as (schema, table).
        ("DROP TRIGGER customers ON other.public", "OBJECT_TRIGGER"),
        ("DROP POLICY customers ON other.public", "OBJECT_POLICY"),
    ],
)
def test_drop_of_other_objects_is_refused(sql: str, object_type: str) -> None:
    with pytest.raises(ValidationError, match="DROP is supported only for") as exc_info:
        PostgresStatementClassifier().classify_script(sql)
    assert exc_info.value.details == {"object_type": object_type}


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("WITH t AS (SELECT * FROM a.source) SELECT * FROM t", {("a", "source")}),
        # The target of a write is always a table, even next to a CTE of the
        # same name.
        ("WITH t AS (SELECT 1) DELETE FROM t", {(None, "t")}),
        ("WITH t AS (SELECT 1) INSERT INTO t SELECT * FROM t", {(None, "t")}),
        # Without RECURSIVE, a CTE does not see its own name or later ones.
        ("WITH t AS (SELECT * FROM t) SELECT * FROM t", {(None, "t")}),
        ("WITH x AS (SELECT * FROM y), y AS (SELECT 1) SELECT * FROM x", {(None, "y")}),
        ("WITH RECURSIVE t AS (SELECT 1 UNION SELECT * FROM t) SELECT * FROM t", set()),
        # A CTE in a subquery does not hide the outer table.
        (
            "SELECT * FROM t WHERE EXISTS (WITH t AS (SELECT 1) SELECT * FROM t)",
            {(None, "t")},
        ),
        ("SELECT * FROM a.t AS x FOR UPDATE OF x", {("a", "t")}),
        ("DROP TABLE a.t, u", {("a", "t"), (None, "u")}),
        ("DROP TRIGGER guard ON a.t", {("a", "t")}),
        ("DROP CAST (int4 AS text)", set()),
    ],
)
def test_referenced_relations_follow_cte_scope(sql: str, expected: set) -> None:
    refs = referenced_relation_refs(sql)
    assert {(ref.get("schema_name"), ref["table_name"]) for ref in refs} == expected


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM public.customers WHERE note = " + " || ".join(["'x'"] * 400),
        "SELECT * FROM " + "(SELECT * FROM " * 100 + "public.customers" + " x)" * 100,
    ],
)
def test_deeply_nested_sql_is_refused_but_still_seen_by_bypass_detection(sql) -> None:
    with pytest.raises(ValidationError, match="failed to parse"):
        PostgresStatementClassifier().classify_script(sql)
    assert referenced_relation_refs(sql) == [
        {"schema_name": "public", "table_name": "customers"}
    ]


def test_sql_that_does_not_parse_is_refused_everywhere() -> None:
    for function in (
        PostgresStatementClassifier().classify_script,
        referenced_relation_refs,
        statement_verbs,
    ):
        with pytest.raises(ValidationError, match="failed to parse"):
            function("DELETE FORM public.customers")


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        # A CTE inside a subquery does not hide a table that is locked outside.
        (
            "SELECT 1 FROM public.customers, secret "
            "WHERE EXISTS (WITH secret AS (SELECT 1) SELECT 1) FOR UPDATE",
            {("public", "customers"), (None, "secret")},
        ),
        # Row locks do not reach into a CTE.
        ("WITH c AS (SELECT * FROM public.customers) SELECT * FROM c FOR UPDATE", set()),
        (
            "SELECT * FROM (WITH c AS (SELECT 1) SELECT * FROM c, a.t) x FOR UPDATE",
            {("a", "t")},
        ),
        (
            "WITH c AS (SELECT * FROM a.t FOR UPDATE) SELECT * FROM c",
            {("a", "t")},
        ),
    ],
)
def test_locking_select_targets_follow_cte_scope(sql: str, expected: set) -> None:
    refs = PostgresStatementClassifier().classify_script(sql)[0].object_refs
    assert {(ref.get("schema_name"), ref["table_name"]) for ref in refs} == expected


@pytest.mark.parametrize(
    "sql",
    [
        "ALTER TABLE a.t ATTACH PARTITION b.other FOR VALUES FROM (1) TO (9)",
        "ALTER TABLE a.t ATTACH PARTITION b.other DEFAULT",
        "ALTER TABLE a.t DETACH PARTITION b.other",
        "ALTER TABLE a.t DETACH PARTITION b.other CONCURRENTLY",
        "ALTER INDEX a.t ATTACH PARTITION b.other",
        "ALTER TABLE a.t INHERIT b.other",
        "ALTER TABLE a.t NO INHERIT b.other",
        "ALTER TABLE a.t ADD CONSTRAINT f FOREIGN KEY (c) REFERENCES b.other (id)",
        "ALTER TABLE a.t ADD COLUMN c int REFERENCES b.other",
        "ALTER TABLE a.t ADD COLUMN x int, ADD COLUMN c int REFERENCES b.other",
        "CREATE TABLE a.t PARTITION OF b.other FOR VALUES FROM (1) TO (9)",
        "CREATE TABLE a.t () INHERITS (b.other)",
        "CREATE TABLE a.t (c int REFERENCES b.other)",
        "CREATE TABLE a.t (c int, FOREIGN KEY (c) REFERENCES b.other (id))",
    ],
)
def test_second_table_of_create_and_alter_is_a_target(sql: str) -> None:
    refs = PostgresStatementClassifier().classify_script(sql)[0].object_refs
    assert refs == [
        {"schema_name": "a", "table_name": "t"},
        {"schema_name": "b", "table_name": "other"},
    ]


@pytest.mark.parametrize(
    "sql",
    [
        # LIKE copies the definition, so it only reads the other table.
        "CREATE TABLE a.t (LIKE b.other INCLUDING ALL)",
        "CREATE TABLE a.t (id int PRIMARY KEY, parent int REFERENCES a.t (id))",
        "ALTER TABLE a.t ADD CONSTRAINT f FOREIGN KEY (parent) REFERENCES a.t (id)",
    ],
)
def test_reads_and_self_references_add_no_target(sql: str) -> None:
    refs = PostgresStatementClassifier().classify_script(sql)[0].object_refs
    assert refs == [{"schema_name": "a", "table_name": "t"}]


def test_a_location_that_is_text_counts_when_statements_are_compared() -> None:
    first, second = postgres_sql._parse(
        "CREATE TABLESPACE s LOCATION '/a'; CREATE TABLESPACE s LOCATION '/b'"
    )
    assert not postgres_sql._same_statement(first, second)
