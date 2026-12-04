"""Query rewriter: ``(sql, role, dialect) -> masked SQL + per-column decisions``, or a refusal.

Pipeline (fail closed at every step)::

    parse (single SELECT only) -> qualify against the schema -> table checks
    -> lineage for every column reference -> leak guard -> mask at source -> wrap derived outputs

**Mask at source.** Every reference to a sensitive base column that feeds a projection is replaced
by its masked form *inside* the query (also inside CTEs, subqueries and UNION branches). Derived
expressions are therefore computed from masked values only: ``SUBSTR(card_no, 5, 8)`` becomes
``SUBSTR(<partial_card(card_no)>, 5, 8)`` and cannot expose the middle digits.

**Strictest wins.** When a derived output (``CONCAT``, ``CASE``, arithmetic ...) depends on several
sensitive columns, the strictest action among them is reported, and if it is ``hmac``, ``redact``
or ``null`` the whole derived output is wrapped in it as well.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field

from sqlglot import exp
from sqlglot.optimizer.qualify import qualify
from sqlglot.optimizer.scope import Scope

from maskgate.policy import Policy, strictest
from maskgate.rewriter import guard
from maskgate.rewriter.guard import GROUPABLE_ACTIONS, Refusal
from maskgate.rewriter.lineage import (
    Analysis,
    Base,
    LineageError,
    Resolver,
    analyse,
    is_count_argument,
    is_null_test,
)
from maskgate.rewriter.masks import display_sql, mask_expression
from maskgate.tagger.tagger import ColumnTag

WRAP_ACTIONS = {"hmac", "redact", "null"}


@dataclass
class Catalog:
    """What the rewriter knows about the database: tables/columns and their tags."""

    schema: dict[str, dict[str, str]]
    tags: dict[str, ColumnTag]

    @classmethod
    def from_engine(cls, eng, tags: dict[str, ColumnTag]) -> Catalog:  # noqa: ANN001
        """Read table and column names from the live database (types are not needed)."""
        from maskgate.db import schema_columns

        cols = schema_columns(eng)
        schema = {t.lower(): {c.lower(): "TEXT" for c, _ in cs} for t, cs in cols.items()}
        return cls(schema, tags)

    def tag_of(self, base: Base) -> ColumnTag | None:
        return self.tags.get(f"{base[0]}.{base[1]}")


@dataclass
class ColumnDecision:
    """How one output column was treated."""

    output: str
    sources: list[str]
    tag: str
    pii_type: str | None
    action: str
    reason: str


@dataclass
class RewriteResult:
    """Outcome of :func:`rewrite`. ``sql`` is display-safe (no key material)."""

    ok: bool
    role: str
    dialect: str
    original_sql: str
    sql: str | None = None
    decisions: list[ColumnDecision] = field(default_factory=list)
    refusal: str | None = None
    rewrite_ms: float = 0.0
    uses_hmac: bool = False
    _raw_sql: str | None = None  # with sentinels, for the gateway's binder

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("_raw_sql", None)
        return d


class _Rewriter:
    def __init__(self, sql: str, role: str, dialect: str, catalog: Catalog, policy: Policy) -> None:
        self.sql, self.role, self.dialect, self.catalog, self.policy = sql, role, dialect, catalog, policy

    # -------------------------------------------------------------- helpers

    def action_for(self, base: Base) -> tuple[str, str, str | None, str]:
        """(action, tag, pii_type, reason) for one base column."""
        t = self.catalog.tag_of(base)
        if t is None:
            action, why = self.policy.action(self.role, None, None)
            return action, "UNTAGGED", None, why
        action, why = self.policy.action(self.role, t.tag, t.pii_type)
        return action, t.tag, t.pii_type, why

    def hidden(self, bases: set[Base]) -> dict[Base, str]:
        out = {}
        for b in bases:
            a = self.action_for(b)[0]
            if a != "raw":
                out[b] = a
        return out

    @staticmethod
    def direct_base(col: exp.Column, scope: Scope) -> bool:
        """True if ``col`` reads a base table directly (not a CTE or derived table)."""
        s: Scope | None = scope
        while s is not None:
            src = s.sources.get(col.table)
            if src is not None:
                return isinstance(src, exp.Table)
            s = s.parent
        return False

    # -------------------------------------------------------------- main

    def run(self) -> RewriteResult:
        t0 = time.perf_counter()
        res = RewriteResult(False, self.role, self.dialect, self.sql)
        try:
            if self.role not in self.policy.roles:
                raise Refusal(f"unknown role {self.role!r}")
            tree = guard.parse_single_select(self.sql, self.dialect)
            if self.dialect == "mysql":
                # MySQL column names are case-insensitive; normalise so `CARD_NO` resolves to card_no.
                for c in tree.find_all(exp.Column):
                    c.this.set("this", c.name.lower())
            try:
                tree = qualify(tree, schema=self.catalog.schema, dialect=self.dialect, identify=False,
                               validate_qualify_columns=True)
            except Exception as e:
                raise Refusal(f"could not resolve columns against the schema ({str(e).splitlines()[0][:160]})") \
                    from e
            guard.check_tables(tree, self.catalog.schema, self.dialect)
            analysis = analyse(tree)
            resolver = Resolver(analysis)
            decisions = self._decisions(analysis, resolver)
            col_masks, wraps, group_masks = self._plan(analysis, resolver)
            self._apply(col_masks, wraps, group_masks)
            raw_sql = tree.sql(dialect=self.dialect)
            res.ok, res._raw_sql, res.sql, res.decisions = True, raw_sql, display_sql(raw_sql), decisions
            res.uses_hmac = raw_sql != res.sql
        except Refusal as e:
            res.refusal = str(e)
        except LineageError as e:
            res.refusal = f"could not trace column lineage ({e})"
        except Exception as e:  # anything unexpected -> refuse, never pass the SQL through
            res.refusal = f"internal error while rewriting ({type(e).__name__}: {str(e)[:120]})"
        res.rewrite_ms = (time.perf_counter() - t0) * 1000
        return res

    def _decisions(self, a: Analysis, r: Resolver) -> list[ColumnDecision]:
        root = a.root
        names = list(root.expression.named_selects)
        out = []
        for i, name in enumerate(names):
            bases = r.output_by_index(root, i)
            first = self._first_branch(root).expression.expressions[i]
            derived = not isinstance(first.unalias(), exp.Column)
            per = {b: self.action_for(b) for b in bases}
            if not per:
                out.append(ColumnDecision(name, [], "PUBLIC", None, "raw", "no column data (literal or COUNT)"))
                continue
            action = strictest([p[0] for p in per.values()])
            sensitive = {b: p for b, p in per.items() if p[1] != "PUBLIC"}
            if not sensitive:
                out.append(ColumnDecision(name, sorted(f"{t}.{c}" for t, c in bases), "PUBLIC", None, "raw",
                                          "public column(s)"))
                continue
            # the tag/type reported is the one that drove the strictest action
            b_win = max(sensitive, key=lambda b: (sensitive[b][0] == action, b))
            _act, tag, pii, why = sensitive[b_win]
            acts = {p[0] for p in per.values()}
            if len(bases) == 1 and not derived:
                reason = f"{why}: {action} for {self.role}"
            elif action in WRAP_ACTIONS or len(acts) == 1:
                reason = f"derived from {len(bases)} column(s); strictest action wins ({action})"
            else:
                reason = f"derived from {len(bases)} column(s); each masked at source (strictest: {action})"
            out.append(ColumnDecision(name, sorted(f"{t}.{c}" for t, c in bases), tag, pii, action, reason))
        return out

    @staticmethod
    def _first_branch(scope: Scope) -> Scope:
        while isinstance(scope.expression, exp.SetOperation):
            scope = scope.set_operation_scopes[0]
        return scope

    def _plan(self, a: Analysis, r: Resolver):
        col_masks: list[tuple[exp.Column, str]] = []
        group_masks: list[tuple[exp.Column, str]] = []
        for col in a.columns():
            if is_count_argument(col) or is_null_test(col):
                continue
            scope = a.scope_of(col)
            bases = r.column(col, scope)
            hidden = self.hidden(bases)
            if not hidden:
                continue
            ctx = guard.column_context(col, scope.expression)
            what = ", ".join(f"{t}.{c} ({act})" for (t, c), act in sorted(hidden.items()))
            if ctx.in_window:
                raise Refusal(f"{self.role} cannot see {what} raw; it may not be used in a window function")
            if ctx.aggregate:
                raise Refusal(f"{self.role} cannot see {what} raw; {ctx.aggregate}() over it would reveal values "
                              f"(only COUNT is allowed)")
            if ctx.in_predicate:
                raise Refusal(f"{self.role} cannot see {what} raw; it may not be used in a filter")
            if ctx.clause == "projection":
                if self.direct_base(col, scope):
                    (base,) = bases
                    col_masks.append((col, hidden[base]))
                continue
            if ctx.clause == "group" and set(hidden.values()) <= GROUPABLE_ACTIONS:
                if self.direct_base(col, scope):
                    (base,) = bases
                    group_masks.append((col, hidden[base]))
                continue
            raise Refusal(f"{self.role} cannot see {what} raw; it may not be used in "
                          f"{guard.clause_label(ctx.clause)} (that could reveal it)")

        # ordinal GROUP BY 1 / ORDER BY 1 refer to projections
        for sc in a.scopes:
            e = sc.expression
            if not isinstance(e, exp.Select):
                continue
            items = []
            if e.args.get("group"):
                items += [("group", g) for g in e.args["group"].expressions]
            if e.args.get("order"):
                items += [("order", o.this) for o in e.args["order"].expressions]
            for clause, item in items:
                if isinstance(item, exp.Literal) and item.is_int:
                    idx = int(item.this) - 1
                    if 0 <= idx < len(e.expressions):
                        hidden = self.hidden(r.expression(e.expressions[idx], sc))
                        if hidden and not (clause == "group" and set(hidden.values()) <= GROUPABLE_ACTIONS):
                            raise Refusal(f"{self.role} cannot see {', '.join(f'{t}.{c}' for t, c in hidden)} raw; "
                                          f"it may not be used in {guard.clause_label(clause)}")

        # Strictest wins for derived outputs.
        #  * computed expressions (CONCAT, CASE, SUBSTR ...): wrap if the strictest action is hmac/redact/null
        #  * bare references through a CTE / derived table, and UNION positions: wrap only when the sources
        #    carry *different* actions (otherwise masking at source already applied the same action)
        wraps: list[tuple[exp.Expression, str]] = []
        seen: set[int] = set()

        def add(proj: exp.Expression, act: str) -> None:
            if id(proj) not in seen:
                seen.add(id(proj))
                wraps.append((proj, act))

        for sc in a.scopes:
            e = sc.expression
            if isinstance(e, exp.SetOperation):
                branches = [b for b in self._branches(sc)]
                width = len(branches[0].expression.expressions)
                for i in range(width):
                    per_branch = [(b.expression.expressions[i], self.actions_of(r.expression(
                        b.expression.expressions[i], b))) for b in branches]
                    all_acts = set().union(*(acts for _p, acts in per_branch))
                    act = strictest(list(all_acts))
                    if len(all_acts) > 1 and act in WRAP_ACTIONS:
                        for proj, acts in per_branch:
                            if acts != {act}:
                                add(proj, act)
                continue
            if not isinstance(e, exp.Select):
                continue
            for proj in e.expressions:
                inner = proj.unalias()
                if isinstance(inner, exp.Subquery):
                    continue
                if isinstance(inner, exp.Column):
                    if self.direct_base(inner, sc):
                        continue
                    acts = self.actions_of(r.expression(inner, sc))
                    act = strictest(list(acts))
                    if len(acts) > 1 and act in WRAP_ACTIONS:
                        add(proj, act)
                    continue
                acts = self.actions_of(r.expression(inner, sc))
                act = strictest(list(acts))
                if act in WRAP_ACTIONS:
                    add(proj, act)
        return col_masks, wraps, group_masks

    def actions_of(self, bases: set[Base]) -> set[str]:
        """Actions (including 'raw') that apply to a set of base columns."""
        return {self.action_for(b)[0] for b in bases}

    @staticmethod
    def _branches(scope: Scope) -> list[Scope]:
        if isinstance(scope.expression, exp.SetOperation):
            out: list[Scope] = []
            for child in scope.set_operation_scopes:
                out.extend(_Rewriter._branches(child))
            return out
        return [scope]

    def _apply(self, col_masks, wraps, group_masks) -> None:
        for col, action in col_masks + group_masks:
            masked = mask_expression(action, self.dialect, col.copy())
            if isinstance(col.parent, exp.Select):
                masked = exp.alias_(masked, col.name)
            col.replace(masked)
        for proj, action in wraps:
            if isinstance(proj, exp.Alias):
                proj.set("this", mask_expression(action, self.dialect, proj.this))
            else:
                proj.replace(exp.alias_(mask_expression(action, self.dialect, proj), proj.alias_or_name))


def rewrite(sql: str, role: str, dialect: str, catalog: Catalog, policy: Policy) -> RewriteResult:
    """Rewrite ``sql`` for ``role`` in ``dialect``; never returns the original SQL unmasked."""
    return _Rewriter(sql, role, dialect, catalog, policy).run()
