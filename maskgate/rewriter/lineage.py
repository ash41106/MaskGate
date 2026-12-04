"""Column lineage on a qualified sqlglot tree.

For any column reference we find the set of **base** ``(table, column)`` pairs it depends on,
following table aliases, CTEs, derived tables, subqueries, UNION branches and correlated
references. Columns that are the direct argument of ``COUNT`` are ignored: a count reveals
nothing about the values.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlglot import exp
from sqlglot.optimizer.scope import Scope, traverse_scope

Base = tuple[str, str]  # (table, column), lower-case

MAX_DEPTH = 32


class LineageError(Exception):
    """Lineage could not be resolved. The caller must refuse the query (fail closed)."""


def is_null_test(col: exp.Column) -> bool:
    """True for ``col IS NULL`` / ``col IS NOT NULL``: masks keep NULLs, so this reveals nothing new."""
    p = col.parent
    return isinstance(p, exp.Is) and p.this is col and isinstance(p.expression, exp.Null)


def is_count_argument(col: exp.Column) -> bool:
    """True if ``col`` is directly ``COUNT(col)`` or ``COUNT(DISTINCT col)``."""
    p = col.parent
    if isinstance(p, exp.Distinct):
        p = p.parent
    return isinstance(p, exp.Count)


@dataclass
class Analysis:
    """Scopes of a qualified query plus a map from each column node to its own scope."""

    tree: exp.Expression
    scopes: list[Scope]
    by_expr: dict[int, Scope] = field(default_factory=dict)

    @property
    def root(self) -> Scope:
        return self.scopes[-1]

    def scope_of(self, node: exp.Expression) -> Scope:
        """The innermost scope that syntactically contains ``node``."""
        cur = node.parent
        while cur is not None:
            sc = self.by_expr.get(id(cur))
            if sc is not None:
                return sc
            cur = cur.parent
        raise LineageError(f"no scope for {node.sql()}")

    def columns(self) -> list[exp.Column]:
        """Every column node in the query, once."""
        return list(self.tree.find_all(exp.Column))


def analyse(tree: exp.Expression) -> Analysis:
    """Build scopes for a qualified tree."""
    scopes = traverse_scope(tree)
    if not scopes:
        raise LineageError("query has no SELECT scope")
    a = Analysis(tree, scopes)
    for sc in scopes:
        a.by_expr[id(sc.expression)] = sc
    return a


def _named_selects(e: exp.Expression) -> list[str]:
    return [n.lower() for n in e.named_selects]


def projection_alias(scope: Scope, name: str) -> exp.Expression | None:
    """The projection of ``scope`` whose output name is ``name`` (for ORDER BY alias refs)."""
    e = scope.expression
    if isinstance(e, exp.Select):
        for p in e.expressions:
            if p.alias_or_name.lower() == name.lower():
                return p
    return None


def _branch_scopes(scope: Scope) -> list[Scope]:
    """Leaf SELECT scopes of a UNION / INTERSECT / EXCEPT scope."""
    if isinstance(scope.expression, exp.SetOperation):
        out: list[Scope] = []
        for child in scope.set_operation_scopes:
            out.extend(_branch_scopes(child))
        return out
    return [scope]


class Resolver:
    """Resolves columns and expressions to base columns, with memoisation and a depth limit."""

    def __init__(self, analysis: Analysis) -> None:
        self.a = analysis

    def column(self, col: exp.Column, scope: Scope | None = None, depth: int = 0) -> set[Base]:
        """Base columns behind one column reference."""
        if depth > MAX_DEPTH:
            raise LineageError("lineage too deep (recursive query?)")
        scope = scope or self.a.scope_of(col)
        name = col.name.lower()
        if not col.table:
            # Only ORDER BY may use an output alias; anything else is a whole-row reference
            # (e.g. PostgreSQL `SELECT c FROM cards c`) or unresolved: refuse.
            if col.find_ancestor(exp.Order) is not None:
                target = scope
                if isinstance(scope.expression, exp.SetOperation):
                    return self.output_by_name(scope, name, depth + 1)
                proj = projection_alias(target, name)
                if proj is not None:
                    return self.expression(proj, target, depth + 1)
            raise LineageError(f"unqualified reference {col.sql()!r} (whole-row or unknown column)")
        src = None
        s: Scope | None = scope
        while s is not None:
            src = s.sources.get(col.table)
            if src is not None:
                break
            s = s.parent
        if src is None:
            raise LineageError(f"cannot resolve source {col.table!r} for {col.sql()!r}")
        if isinstance(src, exp.Table):
            return {(src.name.lower(), name)}
        if isinstance(src, Scope):
            return self.output_by_name(src, name, depth + 1)
        raise LineageError(f"unsupported source for {col.sql()!r}")

    def output_by_name(self, scope: Scope, name: str, depth: int = 0) -> set[Base]:
        """Base columns behind the output column ``name`` of a derived scope (CTE, subquery, union)."""
        if depth > MAX_DEPTH:
            raise LineageError("lineage too deep (recursive query?)")
        e = scope.expression
        if isinstance(e, exp.Lateral):
            # LATERAL (subquery) is a UDTF scope wrapping the subquery's own scope
            inner = [s for s in scope.sources.values() if isinstance(s, Scope)
                     and isinstance(s.expression, exp.Select | exp.SetOperation)]
            if len(inner) != 1:
                raise LineageError("unsupported LATERAL form")
            return self.output_by_name(inner[0], name, depth + 1)
        names = _named_selects(e)
        if name not in names:
            raise LineageError(f"derived table has no column {name!r}")
        return self.output_by_index(scope, names.index(name), depth)

    def output_by_index(self, scope: Scope, idx: int, depth: int = 0) -> set[Base]:
        """Base columns behind the ``idx``-th output of a scope (all UNION branches)."""
        out: set[Base] = set()
        for br in _branch_scopes(scope):
            projs = br.expression.expressions
            if idx >= len(projs):
                raise LineageError("UNION branches have different widths")
            out |= self.expression(projs[idx], br, depth + 1)
        return out

    def expression(self, node: exp.Expression, scope: Scope, depth: int = 0) -> set[Base]:
        """Base columns any part of ``node`` depends on (nested subqueries included)."""
        if depth > MAX_DEPTH:
            raise LineageError("lineage too deep (recursive query?)")
        out: set[Base] = set()
        cols = [node] if isinstance(node, exp.Column) else list(node.find_all(exp.Column))
        for c in cols:
            if is_count_argument(c):
                continue
            sc = self.a.scope_of(c) if c is not node else scope
            out |= self.column(c, sc, depth + 1)
        return out
