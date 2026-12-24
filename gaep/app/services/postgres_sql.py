"""Fail-closed PostgreSQL SQL classification and fingerprinting."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import postgast
from postgast import pg_query_pb2 as pg

from gaep.app.errors import ValidationError
from gaep.app.utils.hashing import canonical_json, sha256_hex

UNSUPPORTED_PATTERNS = (
    r"\bDO\s+\$",
    r"\bEXECUTE\s+",
    r"\bPREPARE\s+",
    r"\bCOPY\s+.*\bPROGRAM\b",
)

DESTRUCTIVE_VERBS = {
    "DROP",
    "TRUNCATE",
    "DELETE",
    "UPDATE",
    "ALTER",
    "REVOKE",
    "GRANT",
}

AVAILABILITY_RISK_VERBS = {
    "CREATE",
    "ALTER",
    "REINDEX",
    "VACUUM",
    "CLUSTER",
}

NESTED_DATA_MODIFYING_NODES = {"DeleteStmt", "UpdateStmt", "InsertStmt", "MergeStmt"}

NESTED_DATA_LOSS_NODES = {"DeleteStmt", "UpdateStmt", "MergeStmt"}

# DROP is classified only for relations. The parser describes other objects
# (types, functions, schemas) in other shapes, and a trigger, rule or policy by
# the table it is on, so their names must not be read as table names.
DROPPABLE_RELATIONS = {
    pg.OBJECT_TABLE,
    pg.OBJECT_FOREIGN_TABLE,
    pg.OBJECT_VIEW,
    pg.OBJECT_MATVIEW,
    pg.OBJECT_INDEX,
    pg.OBJECT_SEQUENCE,
}

DROPPED_WITH_TABLE_NAME = {pg.OBJECT_TRIGGER, pg.OBJECT_RULE, pg.OBJECT_POLICY}

# What PostgreSQL skips between tokens. Python's own idea of whitespace is wider:
# a no-break space, for one, is part of a name in SQL.
SQL_WHITESPACE = " \t\n\r\f"

# Offsets into the SQL text. They change when a statement is rewritten, and
# they carry no meaning.
POSITION_FIELDS = {
    "arg_location",
    "conninfo_location",
    "list_end",
    "list_start",
    "location",
    "name_location",
    "payload_location",
    "rexpr_list_end",
    "rexpr_list_start",
    "stmt_len",
    "stmt_location",
}


@dataclass(frozen=True)
class PostgresStatementClassification:
    """Classification for one approved PostgreSQL statement."""

    statement: str
    statement_hash: str
    verb: str
    destructive: bool
    availability_risk: bool
    data_loss_risk: bool
    object_refs: list[dict[str, str]] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def model_dump(self) -> dict[str, Any]:
        return {
            "statement": self.statement,
            "statement_hash": self.statement_hash,
            "verb": self.verb,
            "destructive": self.destructive,
            "availability_risk": self.availability_risk,
            "data_loss_risk": self.data_loss_risk,
            "object_refs": self.object_refs,
            "reasons": self.reasons,
        }


class PostgresStatementClassifier:
    """libpg_query-backed PostgreSQL statement classifier.

    The classifier rejects ambiguous or unsupported statement forms rather than
    inferring intent. The proxy contract binds execution to the exact
    statement hashes produced here, so unsupported SQL must not slip through.
    """

    def classify_script(self, sql: str) -> list[PostgresStatementClassification]:
        statements = parse_postgres_statements(sql)
        if not statements:
            raise ValidationError("postgres action requires at least one SQL statement")
        if len(statements) > 1:
            raise ValidationError(
                "multi-statement postgres scripts are not supported yet",
                details={"statement_count": len(statements)},
            )
        return [self._classify_parsed_statement(statements[0])]

    def classify_statement(self, statement: str) -> PostgresStatementClassification:
        statements = parse_postgres_statements(statement)
        if len(statements) != 1:
            raise ValidationError(
                "postgres statement classifier requires exactly one statement",
                details={"statement_count": len(statements)},
            )
        return self._classify_parsed_statement(statements[0])

    def _classify_parsed_statement(
        self, parsed: "ParsedPostgresStatement"
    ) -> PostgresStatementClassification:
        normalized = parsed.normalized_sql
        _reject_unsupported(normalized)
        _reject_cascade(parsed.node)
        verb = _statement_verb(parsed.node)
        if verb is None:
            raise ValidationError(
                "unsupported postgres SQL statement type",
                details={"node_type": _type_name(parsed.node)},
            )
        nested_dml, unexpected_nested_stmts = _nested_statement_nodes(parsed.node)
        has_locking_clause = _has_locking_clause(parsed.node)
        object_refs = _extract_object_refs(
            parsed.node,
            verb,
            nested_dml=nested_dml,
            has_locking_clause=has_locking_clause,
        )
        reasons = _classification_reasons(
            parsed.node,
            normalized,
            verb,
            nested_dml=nested_dml,
            unexpected_nested_stmts=unexpected_nested_stmts,
            has_locking_clause=has_locking_clause,
        )
        destructive = verb in DESTRUCTIVE_VERBS or any(
            reason.startswith("destructive:") for reason in reasons
        )
        availability_risk = verb in AVAILABILITY_RISK_VERBS or any(
            reason.startswith("availability:") for reason in reasons
        )
        data_loss_risk = (
            any(
                reason.startswith("destructive:")
                and reason != "destructive:nested_data_modifying_statement"
                for reason in reasons
            )
            or any(_type_name(item) in NESTED_DATA_LOSS_NODES for item in nested_dml)
            or bool(unexpected_nested_stmts)
        )
        return PostgresStatementClassification(
            statement=normalized,
            statement_hash=statement_hash(normalized),
            verb=verb,
            destructive=destructive,
            availability_risk=availability_risk,
            data_loss_risk=data_loss_risk,
            object_refs=object_refs,
            reasons=reasons,
        )


@dataclass(frozen=True)
class ParsedPostgresStatement:
    """One parsed PostgreSQL statement with normalized SQL text."""

    normalized_sql: str
    node: Any


def parse_postgres_statements(sql: str) -> list[ParsedPostgresStatement]:
    """Parse SQL using PostgreSQL grammar and return normalized statements.

    The normalized text is what gets approved, hashed and executed, so it must
    mean exactly what was classified. Each statement is written back from its
    parse tree and parsed again, and it is refused if the two trees differ.
    """

    statements: list[ParsedPostgresStatement] = []
    for raw_statement in _parse(sql):
        try:
            normalized = normalize_sql_statement(
                postgast.deparse(pg.ParseResult(stmts=[raw_statement]))
            )
        except Exception as error:
            raise ValidationError(
                "postgres SQL could not be normalized",
                details={"error_type": type(error).__name__},
            ) from error
        reparsed = _parse(normalized)
        if len(reparsed) != 1 or not _same_statement(raw_statement, reparsed[0]):
            raise ValidationError(
                "postgres SQL changed meaning when normalized",
                details={"node_type": _type_name(_unwrap(raw_statement.stmt))},
            )
        statements.append(
            ParsedPostgresStatement(
                normalized_sql=normalized, node=_unwrap(raw_statement.stmt)
            )
        )
    return statements


def _parse(sql: str) -> list[Any]:
    """Return the raw parse tree of every statement in ``sql``."""

    stripped = sql.strip(SQL_WHITESPACE)
    if not stripped:
        return []
    if "\x00" in stripped:
        # The parser is a C library that stops reading at a NUL character.
        raise ValidationError(
            "postgres SQL failed to parse",
            details={"error_type": "NulCharacter"},
        )
    try:
        return list(postgast.parse(stripped).stmts)
    except Exception as error:
        raise ValidationError(
            "postgres SQL failed to parse",
            details={"error_type": type(error).__name__},
        ) from error


def _same_statement(left: Any, right: Any) -> bool:
    return _without_positions(left) == _without_positions(right)


def _without_positions(message: Any) -> Any:
    copy = type(message)()
    copy.CopyFrom(message)
    pending = [copy]
    while pending:
        current = pending.pop()
        for descriptor, value in current.ListFields():
            if descriptor.message_type is not None:
                pending.extend(_as_messages(value))
            elif (
                descriptor.name in POSITION_FIELDS
                and descriptor.type == descriptor.TYPE_INT32
            ):
                current.ClearField(descriptor.name)
    return copy


def normalize_sql_statement(statement: str) -> str:
    """Trim a statement without changing anything inside it.

    Whitespace within a statement is left alone, because it can be part of a
    literal or a quoted identifier.
    """

    return statement.strip(SQL_WHITESPACE).rstrip(";" + SQL_WHITESPACE)


def statement_hash(statement: str) -> str:
    """Hash the exact normalized statement approved for proxy execution."""

    return sha256_hex(normalize_sql_statement(statement))


def statement_bundle_hash(statement_hashes: list[str]) -> str:
    """Hash an ordered bundle of approved statement hashes."""

    return sha256_hex(canonical_json(statement_hashes))


def structural_fingerprint(structure: dict[str, Any]) -> str:
    """Hash the stable structural fields used to bind approval to objects."""

    allowed = {
        "table_oid": structure.get("table_oid"),
        "schema_name": structure.get("schema_name"),
        "table_name": structure.get("table_name"),
        "columns": structure.get("columns", []),
        "constraints": structure.get("constraints", []),
        "indexes": structure.get("indexes", []),
        "owner": structure.get("owner"),
        "partition_children": structure.get("partition_children", []),
        "privileges": structure.get("privileges", []),
    }
    return sha256_hex(canonical_json(allowed))


def _reject_unsupported(statement: str) -> None:
    for pattern in UNSUPPORTED_PATTERNS:
        if re.search(pattern, statement, flags=re.IGNORECASE | re.DOTALL):
            raise ValidationError(
                "unsupported postgres SQL construct",
                details={"pattern": pattern},
            )


def _reject_cascade(root: Any) -> None:
    for node in _walk_ast_nodes(root):
        if getattr(node, "behavior", None) == pg.DROP_CASCADE:
            raise ValidationError(
                "CASCADE is not allowed because it can affect objects the "
                "reviewer does not see; dependent objects must be dropped "
                "or truncated explicitly",
                details={"node_type": _type_name(node)},
            )


def _type_name(node: Any) -> str:
    return node.DESCRIPTOR.name if node is not None else "None"


def _unwrap(message: Any) -> Any:
    """Return the message inside a generic ``Node`` wrapper."""

    if message.DESCRIPTOR.name != "Node":
        return message
    kind = message.WhichOneof("node")
    return getattr(message, kind) if kind else None


def _as_messages(value: Any) -> list[Any]:
    return [value] if hasattr(value, "DESCRIPTOR") else list(value)


def _child(node: Any, name: str) -> Any:
    """Return an optional child, or ``None`` when the statement has none."""

    return _unwrap(getattr(node, name)) if node.HasField(name) else None


def _children(node: Any, name: str) -> list[Any]:
    return [
        child
        for child in (_unwrap(item) for item in getattr(node, name))
        if child is not None
    ]


def _statement_verb(node: Any) -> str | None:
    kind = _type_name(node)
    if kind == "GrantStmt":
        return "GRANT" if node.is_grant else "REVOKE"
    if kind == "SelectStmt":
        return "CREATE" if _into_clauses(node) else "SELECT"
    return {
        "DropStmt": "DROP",
        "TruncateStmt": "TRUNCATE",
        "DeleteStmt": "DELETE",
        "UpdateStmt": "UPDATE",
        "AlterTableStmt": "ALTER",
        "InsertStmt": "INSERT",
        "CreateStmt": "CREATE",
        "CreateTableAsStmt": "CREATE",
        "IndexStmt": "CREATE",
        "ReindexStmt": "REINDEX",
        "VacuumStmt": "VACUUM",
        "ClusterStmt": "CLUSTER",
    }.get(kind)


def _walk_ast_nodes(root: Any, *, skip: str | None = None) -> list[Any]:
    """Return ``root`` and every message below it, without ``Node`` wrappers.

    Messages of the type ``skip`` are left out with everything below them.
    """

    nodes: list[Any] = []
    pending = [root]
    while pending:
        current = pending.pop()
        if current is None or _type_name(current) == skip:
            continue
        nodes.append(current)
        children = [
            _unwrap(item)
            for descriptor, value in current.ListFields()
            if descriptor.message_type is not None
            for item in _as_messages(value)
        ]
        pending.extend(reversed(children))
    return nodes


def _nested_statement_nodes(root: Any) -> tuple[list[Any], list[Any]]:
    nested_dml: list[Any] = []
    unexpected_nested_stmts: list[Any] = []
    for node in _walk_ast_nodes(root)[1:]:
        kind = _type_name(node)
        if kind in NESTED_DATA_MODIFYING_NODES:
            nested_dml.append(node)
        elif kind.endswith("Stmt") and kind != "SelectStmt":
            unexpected_nested_stmts.append(node)
    return nested_dml, unexpected_nested_stmts


def _nodes_of_type(root: Any, kind: str) -> list[Any]:
    return [item for item in _walk_ast_nodes(root) if _type_name(item) == kind]


def _into_clauses(node: Any) -> list[Any]:
    return _nodes_of_type(node, "IntoClause")


def _has_on_conflict_update(node: Any) -> bool:
    # INSERT ... ON CONFLICT DO UPDATE overwrites existing rows, like UPDATE.
    return any(
        item.action == pg.ONCONFLICT_UPDATE
        for item in _nodes_of_type(node, "OnConflictClause")
    )


def _has_locking_clause(node: Any) -> bool:
    return bool(_nodes_of_type(node, "LockingClause"))


def _cte_scopes(
    node: Any, ctes: frozenset[str]
) -> tuple[list[tuple[Any, frozenset[str]]], frozenset[str]]:
    """Return the CTEs of ``node`` and the CTE names its other parts can see.

    ``ctes`` holds the names visible outside ``node``. Each CTE comes with the
    names it can see itself: the earlier ones, or all with ``RECURSIVE``.
    """

    if "with_clause" not in node.DESCRIPTOR.fields_by_name or not node.HasField(
        "with_clause"
    ):
        return [], ctes
    expressions = _children(node.with_clause, "ctes")
    if node.with_clause.recursive:
        ctes = ctes | {item.ctename for item in expressions}
    scoped = []
    for item in expressions:
        scoped.append((item, ctes))
        ctes = ctes | {item.ctename}
    return scoped, ctes


def _child_messages(node: Any) -> Iterator[tuple[Any, bool]]:
    """Yield the messages directly below ``node``, except its CTEs.

    The flag is true for a child in a generic ``Node`` wrapper.
    """

    for descriptor, value in node.ListFields():
        if descriptor.message_type is None or descriptor.name == "with_clause":
            continue
        for item in _as_messages(value):
            child = _unwrap(item)
            if child is not None:
                yield child, child is not item


def _collect_from_clause_range_vars(
    item: Any, ctes: frozenset[str]
) -> list[tuple[str, dict[str, str]]]:
    kind = _type_name(item)
    if kind == "RangeVar":
        if not item.schemaname and item.relname in ctes:
            return []
        return [(item.alias.aliasname or item.relname, _range_var_ref(item))]
    if kind == "JoinExpr":
        return _collect_from_clause_range_vars(
            _child(item, "larg"), ctes
        ) + _collect_from_clause_range_vars(_child(item, "rarg"), ctes)
    if kind == "RangeSubselect":
        subquery = _child(item, "subquery")
        if _type_name(subquery) != "SelectStmt":
            return []
        _, ctes = _cte_scopes(subquery, ctes)
        inner: list[tuple[str, dict[str, str]]] = []
        for sub_item in _children(subquery, "from_clause"):
            for sub_key, sub_ref in _collect_from_clause_range_vars(sub_item, ctes):
                inner.append((sub_key, sub_ref))
                if item.alias.aliasname:
                    inner.append((item.alias.aliasname, sub_ref))
        return inner
    return []


def _collect_select_from_refs(
    select_node: Any, ctes: frozenset[str]
) -> list[tuple[str, dict[str, str]]]:
    _, ctes = _cte_scopes(select_node, ctes)
    refs: list[tuple[str, dict[str, str]]] = []
    for from_item in _children(select_node, "from_clause"):
        refs.extend(_collect_from_clause_range_vars(from_item, ctes))
    for side in ("larg", "rarg"):
        branch = _child(select_node, side)
        if branch is not None:
            refs.extend(_collect_select_from_refs(branch, ctes))
    return refs


def _selects_with_ctes(
    node: Any, ctes: frozenset[str]
) -> Iterator[tuple[Any, frozenset[str]]]:
    if _type_name(node) == "SelectStmt":
        yield node, ctes
    expressions, ctes = _cte_scopes(node, ctes)
    for item, visible in expressions:
        yield from _selects_with_ctes(item, visible)
    for child, _ in _child_messages(node):
        yield from _selects_with_ctes(child, ctes)


def _locking_select_object_refs(root: Any) -> list[dict[str, str]]:
    refs: list[dict[str, str]] = []
    for node, ctes in _selects_with_ctes(root, frozenset()):
        clauses = _children(node, "locking_clause")
        if not clauses:
            continue
        from_refs = _collect_select_from_refs(node, ctes)
        for clause in clauses:
            locked_rels = _children(clause, "locked_rels")
            if not locked_rels:
                refs.extend(ref for _, ref in from_refs)
                continue
            for locked_rel in locked_rels:
                matched = [
                    ref
                    for key, ref in from_refs
                    if (
                        key == locked_rel.relname
                        or ref["table_name"] == locked_rel.relname
                    )
                    and (
                        not locked_rel.schemaname
                        or ref.get("schema_name") == locked_rel.schemaname
                    )
                ]
                if matched:
                    refs.extend(matched)
                else:
                    refs.append(_range_var_ref(locked_rel))
    return _dedupe_refs(refs)


def _extract_object_refs_single(node: Any) -> list[dict[str, str]]:
    kind = _type_name(node)
    if kind == "DropStmt":
        if node.remove_type not in DROPPABLE_RELATIONS:
            raise ValidationError(
                "DROP is supported only for tables, views, indexes and sequences",
                details={"object_type": pg.ObjectType.Name(node.remove_type)},
            )
        return [_object_name_ref(item) for item in _children(node, "objects")]
    if kind == "TruncateStmt":
        return [_range_var_ref(item) for item in _children(node, "relations")]
    if kind in {
        "DeleteStmt",
        "UpdateStmt",
        "InsertStmt",
        "MergeStmt",
        "IndexStmt",
        "ReindexStmt",
        "ClusterStmt",
    }:
        relation = _child(node, "relation")
        return [_range_var_ref(relation)] if relation is not None else []
    if kind in {"CreateStmt", "AlterTableStmt"}:
        # These can change or lock a second table: a partition, a parent, or the
        # table a foreign key references. LIKE only reads the table it names.
        return [
            _range_var_ref(item)
            for item in _walk_ast_nodes(node, skip="TableLikeClause")
            if _type_name(item) == "RangeVar"
        ]
    if kind in {"CreateTableAsStmt", "SelectStmt"}:
        into_clauses = (
            [_child(node, "into")]
            if kind == "CreateTableAsStmt"
            else _into_clauses(node)
        )
        return [
            _range_var_ref(into.rel)
            for into in into_clauses
            if into is not None and into.HasField("rel")
        ]
    if kind == "GrantStmt":
        return [
            _range_var_ref(item)
            for item in _children(node, "objects")
            if _type_name(item) == "RangeVar"
        ]
    if kind == "VacuumStmt":
        return [
            _range_var_ref(item.relation)
            for item in _children(node, "rels")
            if item.HasField("relation")
        ]
    return []


def _extract_object_refs(
    node: Any,
    verb: str,
    *,
    nested_dml: list[Any] | None = None,
    has_locking_clause: bool = False,
) -> list[dict[str, str]]:
    refs = _extract_object_refs_single(node)
    for nested in nested_dml or []:
        refs.extend(_extract_object_refs_single(nested))
    if has_locking_clause:
        refs.extend(_locking_select_object_refs(node))
    return _dedupe_refs(refs)


def _classification_reasons(
    node: Any,
    statement: str,
    verb: str,
    *,
    nested_dml: list[Any] | None = None,
    unexpected_nested_stmts: list[Any] | None = None,
    has_locking_clause: bool = False,
) -> list[str]:
    upper = statement.upper()
    reasons: list[str] = []
    if verb in {"DROP", "TRUNCATE"}:
        reasons.append(f"destructive:{verb.lower()}")
    if verb == "DELETE":
        reasons.append("destructive:delete")
        if _child(node, "where_clause") is None:
            reasons.append("destructive:broad_delete_without_where")
    if verb == "UPDATE":
        if _child(node, "where_clause") is None:
            reasons.append("destructive:broad_update_without_where")
        else:
            reasons.append("destructive:update")
    if verb == "ALTER":
        for command in _children(node, "cmds"):
            if command.subtype in {pg.AT_DropColumn, pg.AT_DropConstraint}:
                reasons.append("destructive:alter_drop")
            if command.subtype == pg.AT_ChangeOwner:
                reasons.append("destructive:ownership_change")
            if command.subtype == pg.AT_AddColumn and _column_rewrite_risk(
                _child(command, "def")
            ):
                reasons.append("availability:table_rewrite_risk")
        if re.search(
            r"\bADD\s+COLUMN\b.*\bNOT\s+NULL\b.*\bDEFAULT\b", upper, flags=re.DOTALL
        ):
            reasons.append("availability:table_rewrite_risk")
        reasons.append("availability:blocking_ddl")
    if verb in {"GRANT", "REVOKE"}:
        reasons.append("destructive:privilege_change")
    if verb in {"REINDEX", "VACUUM", "CLUSTER"}:
        reasons.append("availability:maintenance_lock_risk")
    if _has_on_conflict_update(node):
        reasons.append("destructive:insert_on_conflict_update")
    if nested_dml:
        reasons.append("destructive:nested_data_modifying_statement")
    if unexpected_nested_stmts:
        reasons.append("destructive:nested_statement")
    if has_locking_clause:
        reasons.append("availability:row_locking_select")
    return list(dict.fromkeys(reasons))


def _range_var_ref(relation: Any) -> dict[str, str]:
    ref = {"table_name": relation.relname}
    if relation.schemaname:
        ref["schema_name"] = relation.schemaname
    return ref


def _object_name_ref(name: Any) -> dict[str, str]:
    return _name_parts_ref([part.sval for part in _children(name, "items")])


def _name_parts_ref(parts: list[str]) -> dict[str, str]:
    if len(parts) == 1:
        return {"table_name": parts[0]}
    return {"schema_name": parts[-2], "table_name": parts[-1]}


def _column_rewrite_risk(column: Any) -> bool:
    kinds = {item.contype for item in _children(column, "constraints")}
    has_not_null = column.is_not_null or pg.CONSTR_NOTNULL in kinds
    return has_not_null and pg.CONSTR_DEFAULT in kinds


def referenced_relation_refs(sql: str) -> list[dict[str, str]]:
    """Return relation references using PostgreSQL parser semantics."""

    try:
        statements = _parse(sql)
    except ValidationError:
        if "\x00" in sql:
            raise
        # A parse tree nested about 100 levels deep cannot be loaded, so such a
        # statement is never approved. Bypass detection still has to see it, and
        # the parser's own flat summary names its tables.
        return _summarized_relation_refs(sql)
    refs: list[dict[str, str]] = []
    for statement in statements:
        refs.extend(_relation_refs(_unwrap(statement.stmt), frozenset()))
    return _dedupe_refs(refs)


def _summarized_relation_refs(sql: str) -> list[dict[str, str]]:
    try:
        tables = postgast.summary(sql).tables
    except Exception as error:
        raise ValidationError(
            "postgres SQL failed to parse",
            details={"error_type": type(error).__name__},
        ) from error
    return _dedupe_refs(
        [
            _name_parts_ref([part for part in (item.schema_name, item.table_name) if part])
            for item in tables
        ]
    )


def _relation_refs(node: Any, ctes: frozenset[str]) -> Iterator[dict[str, str]]:
    """Yield every relation below ``node``, leaving out names that are CTEs.

    ``ctes`` holds the CTE names visible at this point. Only a relation that is
    read (a ``FROM`` item) can name a CTE. The target of a write never does, so
    ``WITH t AS (...) DELETE FROM t`` refers to the table ``t``.
    """

    kind = _type_name(node)
    if kind == "DropStmt":
        on_table = node.remove_type in DROPPED_WITH_TABLE_NAME
        if on_table or node.remove_type in DROPPABLE_RELATIONS:
            for item in _children(node, "objects"):
                parts = [part.sval for part in _children(item, "items")]
                yield _name_parts_ref(parts[:-1] if on_table else parts)
        return
    if kind == "LockingClause":
        # FOR UPDATE OF names items already listed in FROM, often by alias.
        return
    expressions, ctes = _cte_scopes(node, ctes)
    for item, visible in expressions:
        yield from _relation_refs(item, visible)
    for child, is_wrapped in _child_messages(node):
        if _type_name(child) != "RangeVar":
            yield from _relation_refs(child, ctes)
        elif not is_wrapped or child.schemaname or child.relname not in ctes:
            yield _range_var_ref(child)


def statement_verbs(sql: str) -> list[str]:
    """Return normalized statement verbs for audit classification."""

    verbs: list[str] = []
    for statement in _parse(sql):
        verb = _statement_verb(_unwrap(statement.stmt))
        if verb is not None:
            verbs.append(verb)
    return verbs


def _dedupe_refs(refs: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str | None, str]] = set()
    result: list[dict[str, str]] = []
    for ref in refs:
        key = (ref.get("schema_name"), ref["table_name"])
        if key in seen:
            continue
        seen.add(key)
        result.append(ref)
    return result
