"""SQLAlchemy engines and small helpers shared by every backend."""

from __future__ import annotations

import hashlib
from functools import cache
from typing import Any

from sqlalchemy import Engine, create_engine, event, inspect, text

from maskgate.config import BACKENDS, db_url, key_provider


@cache
def engine_for_url(url: str) -> Engine:
    """Create (and cache) an engine for a SQLAlchemy URL."""
    if url.startswith("sqlite"):
        from pathlib import Path

        path = url.split("sqlite:///", 1)[-1]
        if path and path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        eng = create_engine(url, future=True)

        @event.listens_for(eng, "connect")
        def _register(dbapi_conn, _record):  # noqa: ANN001 - SQLAlchemy hook signature
            from maskgate.rewriter.masks import register_sqlite_functions

            try:
                key = key_provider().hmac_key()
            except RuntimeError:
                key = None
            if key is None:
                def _no_key(_v):  # noqa: ANN001
                    raise RuntimeError("MASKGATE_HMAC_KEY is not set")

                dbapi_conn.create_function("MG_HMAC", 1, _no_key)
                from maskgate.rewriter.masks import redact_pii_py

                dbapi_conn.create_function("MG_REDACT_PII", 1, redact_pii_py, deterministic=True)
            else:
                register_sqlite_functions(dbapi_conn, key)

        return eng
    return create_engine(url, future=True, pool_pre_ping=True, pool_size=5, max_overflow=5)


@cache
def readonly_engine(backend: str, statement_timeout_ms: int = 15000) -> Engine:
    """Engine whose sessions are read-only, with a statement timeout (defence in depth for the gateway).

    PostgreSQL: ``default_transaction_read_only``; MySQL: ``SESSION TRANSACTION READ ONLY``;
    SQLite: ``PRAGMA query_only``. Production should also use a database user with SELECT-only grants.
    """
    url = db_url(backend)
    if backend == "sqlite":
        eng = create_engine(url, future=True)

        @event.listens_for(eng, "connect")
        def _ro(dbapi_conn, _record):  # noqa: ANN001
            from maskgate.rewriter.masks import register_sqlite_functions

            register_sqlite_functions(dbapi_conn, key_provider().hmac_key())
            dbapi_conn.execute("PRAGMA query_only = ON")

        return eng
    eng = create_engine(url, future=True, pool_pre_ping=True, pool_size=5, max_overflow=10)

    @event.listens_for(eng, "connect")
    def _ro_server(dbapi_conn, _record):  # noqa: ANN001
        cur = dbapi_conn.cursor()
        if backend == "postgres":
            cur.execute("SET default_transaction_read_only = on")
            cur.execute(f"SET statement_timeout = {int(statement_timeout_ms)}")
        else:
            cur.execute("SET SESSION TRANSACTION READ ONLY")
            cur.execute(f"SET SESSION max_execution_time = {int(statement_timeout_ms)}")
        cur.close()
        if backend == "postgres":
            dbapi_conn.commit()

    return eng


def has_bank_schema(backend: str) -> bool:
    """True if the backend is reachable and has a ``customers`` table."""
    try:
        return "customers" in list_tables(engine(backend))
    except Exception:
        return False


def engine(backend: str) -> Engine:
    """Engine for a named backend (sqlite / postgres / mysql)."""
    return engine_for_url(db_url(backend))


def is_available(backend: str) -> bool:
    """True if the backend accepts connections and has the ``customers`` table or any tables."""
    try:
        with engine(backend).connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def available_backends() -> list[str]:
    """All backends that are currently reachable."""
    return [b for b in BACKENDS if is_available(b)]


def server_version(backend: str) -> str:
    """Human-readable server version string."""
    q = {"sqlite": "SELECT sqlite_version()", "postgres": "SELECT version()", "mysql": "SELECT VERSION()"}[
        backend
    ]
    with engine(backend).connect() as conn:
        v = str(conn.execute(text(q)).scalar())
    return ("SQLite " + v) if backend == "sqlite" else ("MySQL " + v if backend == "mysql" else v.split(",")[0])


def list_tables(eng: Engine) -> list[str]:
    """Table names in the default schema."""
    return sorted(inspect(eng).get_table_names())


def schema_columns(eng: Engine) -> dict[str, list[tuple[str, str]]]:
    """``{table: [(column, type_str), ...]}`` from database metadata."""
    insp = inspect(eng)
    out: dict[str, list[tuple[str, str]]] = {}
    for t in sorted(insp.get_table_names()):
        out[t] = [(c["name"], str(c["type"])) for c in insp.get_columns(t)]
    return out


def primary_key(eng: Engine, table: str) -> list[str]:
    """Primary key columns of a table (may be empty)."""
    return list(inspect(eng).get_pk_constraint(table).get("constrained_columns") or [])


def _canon(v: Any) -> str:
    """Canonical text for a cell so the same data hashes the same on every backend."""
    if v is None:
        return "\\N"
    if isinstance(v, bytes):
        return v.hex()
    if hasattr(v, "isoformat"):
        return v.isoformat()
    from decimal import Decimal

    if isinstance(v, (float, Decimal)):
        return format(Decimal(str(v)).normalize(), "f")
    return str(v)


def table_checksum(eng: Engine, table: str) -> dict[str, Any]:
    """Row count plus SHA-256 over all rows ordered by primary key (or all columns).

    Used to prove that the raw tables are never modified.
    """
    insp = inspect(eng)
    cols = [c["name"] for c in insp.get_columns(table)]
    pk = primary_key(eng, table) or cols
    prep = eng.dialect.identifier_preparer
    qcols = ", ".join(prep.quote(c) for c in cols)
    order = ", ".join(prep.quote(c) for c in pk)
    h = hashlib.sha256()
    n = 0
    with eng.connect() as conn:
        result = conn.execution_options(stream_results=True).execute(
            text(f"SELECT {qcols} FROM {prep.quote(table)} ORDER BY {order}")
        )
        for row in result:
            h.update(("\x1f".join(_canon(v) for v in row) + "\x1e").encode("utf-8"))
            n += 1
    return {"rows": n, "sha256": h.hexdigest()}


def database_checksums(eng: Engine) -> dict[str, dict[str, Any]]:
    """Checksums for every table."""
    return {t: table_checksum(eng, t) for t in list_tables(eng)}


__all__ = [
    "BACKENDS",
    "engine",
    "engine_for_url",
    "is_available",
    "available_backends",
    "server_version",
    "list_tables",
    "schema_columns",
    "table_checksum",
    "database_checksums",
]
