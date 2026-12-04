"""Leak guard: refuse anything that is not a single read-only SELECT, and refuse queries that use
hidden columns where masking cannot protect them (filters, joins, ordering, grouping, windows,
value-revealing aggregates).

Everything here fails closed: when in doubt, refuse with a clear reason.
"""

from __future__ import annotations

from dataclasses import dataclass

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError, TokenError

from maskgate.rewriter.masks import SENTINELS


class Refusal(Exception):
    """The query is refused. ``str(exc)`` is the human-readable reason."""


# Node types that must never appear anywhere in a query (data modification, DDL, procedures,
# session changes, locking, bind parameters).
_FORBIDDEN_NAMES = [
    "Insert", "Update", "Delete", "Merge", "Create", "Drop", "Alter", "AlterTable", "TruncateTable", "Command",
    "Into", "Lock", "Placeholder", "Parameter", "Set", "Pragma", "Use", "Transaction", "Commit", "Rollback",
    "LoadData", "Copy", "Grant", "Revoke", "Analyze", "Describe", "Show", "Kill", "Execute", "Cache", "Uncache",
    "Refresh",
]
FORBIDDEN_NODES: tuple[type[exp.Expression], ...] = tuple(
    t for t in (getattr(exp, n, None) for n in _FORBIDDEN_NAMES) if isinstance(t, type)
)

# Functions that read files, sleep, change settings, run SQL strings or leave the database.
DENIED_FUNCTIONS = {
    "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file", "pg_sleep", "pg_sleep_for",
    "pg_sleep_until", "pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf", "set_config",
    "current_setting", "nextval", "setval", "lo_import", "lo_export", "lo_get", "lo_open", "loread",
    "dblink", "dblink_exec", "dblink_connect", "query_to_xml", "query_to_xmlschema", "query_to_xml_and_xmlschema",
    "cursor_to_xml", "table_to_xml", "table_to_xmlschema", "table_to_xml_and_xmlschema", "schema_to_xml",
    "database_to_xml", "row_to_json", "to_json", "to_jsonb", "json_agg", "jsonb_agg", "json_object_agg",
    "load_file", "sleep", "benchmark", "get_lock", "release_lock", "sys_exec", "sys_eval", "load_extension",
    "readfile", "writefile", "edit", "fts3_tokenizer", "mg_hmac", "mg_redact_pii",
}
DENIED_PREFIXES = ("pg_", "lo_", "dblink", "sys_", "xml", "json")

# Functions sqlglot does not model (exp.Anonymous) that are still safe to allow.
ALLOWED_ANONYMOUS = {
    "strpos", "char_length", "character_length", "locate", "instr", "lpad", "rpad", "initcap", "ifnull",
    "nvl", "format", "date_format", "to_char", "extract", "age", "datediff", "timestampdiff", "printf",
    "replace", "reverse", "split_part", "translate", "btrim", "ltrim", "rtrim", "abs", "ceil", "floor",
    "greatest", "least", "julianday", "strftime", "date", "datetime", "time", "year", "month", "day",
}

# Actions that generalise a value (no exact value survives), so GROUP BY on the masked value is safe.
GROUPABLE_ACTIONS = {"bucket", "bucket_score", "year_only"}

CLAUSE_NAMES = {
    "where": "WHERE",
    "joins": "JOIN ON",
    "group": "GROUP BY",
    "having": "HAVING",
    "order": "ORDER BY",
    "qualify": "QUALIFY",
    "distinct": "DISTINCT ON",
    "limit": "LIMIT",
    "offset": "OFFSET",
    "from": "FROM",
    "connect": "CONNECT BY",
    "prewhere": "PREWHERE",
}


def parse_single_select(sql: str, dialect: str) -> exp.Expression:
    """Parse ``sql`` and return the single SELECT statement, or raise :class:`Refusal`."""
    lowered = sql.lower()
    if any(s in lowered for s in SENTINELS) or "__mg_" in lowered:
        raise Refusal("query uses a reserved MaskGate identifier")
    try:
        statements = [s for s in sqlglot.parse(sql, read=dialect) if s is not None]
    except (ParseError, TokenError) as e:
        raise Refusal(f"could not parse the query ({str(e).splitlines()[0][:160]})") from e
    except Exception as e:  # any parser crash -> refuse
        raise Refusal(f"could not parse the query ({type(e).__name__})") from e
    if len(statements) != 1:
        raise Refusal(f"only a single statement is allowed (got {len(statements)})")
    tree = statements[0]
    if not isinstance(tree, exp.Select | exp.SetOperation):
        raise Refusal(f"only SELECT queries are allowed (got {tree.key.upper()})")
    for node in tree.walk():
        if isinstance(node, FORBIDDEN_NODES):
            raise Refusal(f"{node.key.upper()} is not allowed in a read-only query")
        if isinstance(node, exp.Select) and (node.args.get("into") or node.args.get("locks")):
            raise Refusal("SELECT ... INTO and locking clauses (FOR UPDATE / FOR SHARE) are not allowed")
    check_functions(tree)
    return tree


def function_name(f: exp.Func) -> str:
    """Lower-case SQL name of a function node."""
    if isinstance(f, exp.Anonymous):
        return str(f.name).lower()
    return f.sql_name().lower()


def check_functions(tree: exp.Expression) -> None:
    """Refuse denied functions and any function sqlglot does not know unless it is allow-listed."""
    for f in tree.find_all(exp.Func):
        name = function_name(f)
        if name in DENIED_FUNCTIONS or name.startswith(DENIED_PREFIXES):
            raise Refusal(f"function {name.upper()} is not allowed")
        if isinstance(f, exp.Anonymous) and name not in ALLOWED_ANONYMOUS:
            raise Refusal(f"function {name.upper()} is not on the allow-list")


def check_tables(tree: exp.Expression, schema: dict[str, dict[str, str]], dialect: str) -> None:
    """Every table must be a known base table or a CTE defined in the query.

    Also refuses whole-row references such as PostgreSQL ``SELECT c FROM cards c`` or
    ``row_to_json(c)``, which would return every raw column of the row.
    """
    for node in tree.find_all(exp.TableColumn):
        raise Refusal(f"whole-row reference {node.sql(dialect=dialect)!r} is not allowed; list the columns")
    ctes = {c.alias_or_name.lower() for c in tree.find_all(exp.CTE)}
    for t in tree.find_all(exp.Table):
        if not isinstance(t.this, exp.Identifier):
            raise Refusal(f"table functions are not allowed ({t.this.sql(dialect=dialect)[:60]})")
        name = t.name.lower()
        db = (t.db or "").lower()
        if t.catalog or (db and not (dialect == "postgres" and db == "public")):
            raise Refusal(f"schema-qualified table {t.sql(dialect=dialect)} is not allowed")
        if name in ctes and not db:
            continue
        if name not in schema:
            raise Refusal(f"unknown table {name!r}")


@dataclass
class Context:
    """Where a column sits inside its own SELECT."""

    clause: str  # projection | where | joins | group | having | order | ...
    in_window: bool
    aggregate: str | None  # name of a value-revealing aggregate above the column, if any
    in_predicate: bool  # inside a FILTER (WHERE ...) or similar nested predicate


def column_context(col: exp.Column, scope_expr: exp.Expression) -> Context:
    """Classify the position of ``col`` relative to the SELECT (or UNION) it belongs to."""
    node: exp.Expression = col
    in_window = False
    agg: str | None = None
    in_pred = False
    while node.parent is not None and node.parent is not scope_expr:
        node = node.parent
        if isinstance(node, exp.Window):
            in_window = True
        elif isinstance(node, exp.AggFunc) and not isinstance(node, exp.Count):
            agg = function_name(node).upper()
        elif isinstance(node, exp.Where | exp.Having | exp.Filter):
            in_pred = True
    if node.parent is None:
        return Context("unknown", in_window, agg, in_pred)
    key = node.arg_key
    return Context("projection" if key == "expressions" else key, in_window, agg, in_pred)


def clause_label(clause: str) -> str:
    """Display name of a clause key."""
    return CLAUSE_NAMES.get(clause, clause.upper())
