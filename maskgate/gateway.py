"""The gateway: rewrite -> execute (read-only session) -> audit. One call per user query."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any

from maskgate.audit import AuditSink, default_sink, sql_fingerprint
from maskgate.config import BACKENDS, DIALECTS, PATHS, KeyProvider, key_provider
from maskgate.db import engine, readonly_engine
from maskgate.policy import Policy, default_policy
from maskgate.rewriter.masks import bind_sql
from maskgate.rewriter.rewrite import Catalog, ColumnDecision, rewrite
from maskgate.tagger.tagger import ColumnTag, load_tags

MAX_ROWS = 1000


@dataclass
class QueryResult:
    """Everything a client needs to show a query result and explain it."""

    ok: bool
    user: str
    role: str
    backend: str
    columns: list[str] = field(default_factory=list)
    rows: list[list[Any]] = field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    decisions: list[ColumnDecision] = field(default_factory=list)
    rewritten_sql: str | None = None
    refusal: str | None = None
    error: str | None = None
    rewrite_ms: float = 0.0
    db_ms: float = 0.0
    total_ms: float = 0.0
    audit_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["rows"] = [[_jsonable(v) for v in r] for r in self.rows]
        return d


def _jsonable(v: Any) -> Any:
    from decimal import Decimal

    if v is None or isinstance(v, bool | int | float | str):
        return v
    if isinstance(v, Decimal):
        return float(v)
    if hasattr(v, "isoformat"):
        return v.isoformat()
    return str(v)


class Gateway:
    """Rewrites, executes and audits queries. Thread-safe for concurrent requests."""

    def __init__(
        self,
        policy: Policy | None = None,
        tags: dict[str, ColumnTag] | None = None,
        sink: AuditSink | None = None,
        keys: KeyProvider | None = None,
    ) -> None:
        self.policy = policy or default_policy()
        self._tags = tags
        self.sink = sink or default_sink()
        self.keys = keys or key_provider()
        self._catalogs: dict[str, Catalog] = {}

    @property
    def tags(self) -> dict[str, ColumnTag]:
        if self._tags is None:
            if not PATHS.tags.exists():
                raise RuntimeError("no tags yet: run `maskgate tag` first")
            self._tags = load_tags(PATHS.tags)
        return self._tags

    def reload(self) -> None:
        """Drop cached tags and schema (after re-tagging or re-seeding)."""
        self._tags = None
        self._catalogs.clear()

    def catalog(self, backend: str) -> Catalog:
        if backend not in self._catalogs:
            self._catalogs[backend] = Catalog.from_engine(engine(backend), self.tags)
        return self._catalogs[backend]

    def rewrite_only(self, sql: str, role: str, backend: str):  # noqa: ANN201
        """Rewrite without executing (used by the benchmark to time the gateway alone)."""
        return rewrite(sql, role, DIALECTS[backend], self.catalog(backend), self.policy)

    def execute(self, sql: str, role: str, backend: str, user: str = "demo", max_rows: int = MAX_ROWS,
                audit: bool = True) -> QueryResult:
        """Rewrite ``sql`` for ``role``, run it on ``backend`` (read-only) and append an audit entry."""
        t0 = time.perf_counter()
        res = QueryResult(False, user, role, backend)
        if backend not in BACKENDS:
            res.error = f"unknown backend {backend!r}"
            return res
        try:
            rw = self.rewrite_only(sql, role, backend)
        except Exception as e:  # catalog/tag problems -> refuse, fail closed
            res.refusal = f"gateway not ready ({type(e).__name__}: {str(e)[:150]})"
            rw = None
        if rw is not None:
            res.rewrite_ms = rw.rewrite_ms
            res.decisions = rw.decisions
            res.rewritten_sql = rw.sql
            res.refusal = rw.refusal
        if rw is not None and rw.ok:
            try:
                exec_sql, params = bind_sql(rw._raw_sql or "", backend,
                                            self.keys.hmac_key() if rw.uses_hmac else None)
                t1 = time.perf_counter()
                with readonly_engine(backend).connect() as conn:
                    cur = conn.exec_driver_sql(exec_sql, params) if params is not None else conn.exec_driver_sql(
                        exec_sql)
                    res.columns = list(cur.keys())
                    fetched = cur.fetchmany(max_rows + 1)
                    conn.rollback()
                res.db_ms = (time.perf_counter() - t1) * 1000
                res.truncated = len(fetched) > max_rows
                res.rows = [list(r) for r in fetched[:max_rows]]
                res.row_count = len(res.rows)
                res.ok = True
            except Exception as e:
                res.error = f"database error: {str(e).splitlines()[0][:300]}"
        res.total_ms = (time.perf_counter() - t0) * 1000
        if audit:
            entry = self.sink.append({
                "user": user,
                "role": role,
                "backend": backend,
                "sql_sha256": sql_fingerprint(sql),
                "rewritten_sql": res.rewritten_sql if res.ok or res.error else None,
                "decisions": [{"output": d.output, "sources": d.sources, "tag": d.tag, "action": d.action}
                              for d in res.decisions],
                "row_count": res.row_count,
                "outcome": "ok" if res.ok else ("refused" if res.refusal else "error"),
                "reason": res.refusal or res.error,
                "rewrite_ms": round(res.rewrite_ms, 3),
                "db_ms": round(res.db_ms, 3),
            })
            res.audit_hash = entry["entry_hash"]
        return res


_DEFAULT: Gateway | None = None


def default_gateway() -> Gateway:
    """Process-wide gateway using the repository's policy, tags and audit file."""
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = Gateway()
    return _DEFAULT
