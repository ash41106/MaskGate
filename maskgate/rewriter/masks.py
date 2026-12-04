"""Masking expressions per SQL dialect, plus a Python reference implementation.

Masking happens **inside the database query**: each action is a SQL template that wraps a column
expression. ``mask_expression`` returns a sqlglot AST node, so the rewriter can splice it into the
user's query.

HMAC-SHA256 without database extensions
---------------------------------------
* PostgreSQL: built-in ``sha256(bytea)`` (PG 11+), computing ``H(k^opad || H(k^ipad || m))``.
* MySQL: ``SHA2(..., 256)`` with ``UNHEX``, same construction.
* SQLite: has no SHA-256, so MaskGate registers a Python user-defined function ``mg_hmac`` on the
  connection. The hash is still computed inside the query (see README).

The key-derived pads never appear in SQL text. Templates reference the sentinels ``__mg_ipad__`` /
``__mg_opad__``; the gateway swaps them for **bound parameters** at execution time, and for
``:mg_ipad`` / ``:mg_opad`` in the SQL it shows or logs.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import re
from decimal import Decimal, InvalidOperation
from typing import Any

import sqlglot
from sqlglot import exp

COL = "__mg_col__"
IPAD = "__mg_ipad__"
OPAD = "__mg_opad__"
SENTINELS = (IPAD, OPAD)

HMAC_HEX_CHARS = 16
REDACTED = "[REDACTED]"

# Free-text redaction (conservative: hides anything that *could* be PII, even if it fails a checksum).
FT_EMAIL = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+"
FT_PAN = r"[A-Za-z]{5}[0-9]{4}[A-Za-z]"
FT_DIGITS = r"([0-9][ -]?){9,18}[0-9]"
FREE_TEXT_STEPS = [(FT_EMAIL, "[EMAIL/UPI]"), (FT_PAN, "[PAN]"), (FT_DIGITS, "[NUMBER]")]

BUCKETS = [(10_000, "<10k"), (50_000, "10k-50k"), (100_000, "50k-1L"), (500_000, "1L-5L"),
           (1_000_000, "5L-10L"), (10_000_000, "10L-1Cr")]
BUCKET_TOP = "1Cr+"
SCORE_BANDS = [(550, "300-549"), (650, "550-649"), (750, "650-749")]
SCORE_TOP = "750-900"

# ------------------------------------------------------------------ per-dialect building blocks

_TEXT = {"postgres": "CAST({x} AS TEXT)", "mysql": "CAST({x} AS CHAR)", "sqlite": "CAST({x} AS TEXT)"}
_NUM = {"postgres": "CAST({x} AS NUMERIC)", "mysql": "CAST({x} AS DECIMAL(20, 2))", "sqlite": "CAST({x} AS REAL)"}


def _t(dialect: str, x: str) -> str:
    return _TEXT[dialect].format(x=x)


def _norm(dialect: str, x: str) -> str:
    """Upper-case, trimmed, without spaces or dashes: the same card hashes the same in any format."""
    return f"UPPER(REPLACE(REPLACE(TRIM({_t(dialect, x)}), ' ', ''), '-', ''))"


def _left(dialect: str, x: str, n: int) -> str:
    return f"SUBSTR({x}, 1, {n})" if dialect == "sqlite" else f"LEFT({x}, {n})"


def _right(dialect: str, x: str, n: int) -> str:
    return f"SUBSTR({x}, -{n})" if dialect == "sqlite" else f"RIGHT({x}, {n})"


def _concat(dialect: str, *parts: str) -> str:
    return " || ".join(parts) if dialect == "sqlite" else f"CONCAT({', '.join(parts)})"


def _len(dialect: str, x: str) -> str:
    return f"CHAR_LENGTH({x})" if dialect == "mysql" else f"LENGTH({x})"


def _pos_at(dialect: str, x: str) -> str:
    return {"postgres": f"STRPOS({x}, '@')", "mysql": f"LOCATE('@', {x})", "sqlite": f"INSTR({x}, '@')"}[dialect]


def _nullsafe(x: str, body: str) -> str:
    return f"CASE WHEN {x} IS NULL THEN NULL ELSE {body} END"


def _ranges(num: str, bands: list[tuple[int, str]], top: str) -> str:
    whens = " ".join(f"WHEN {num} < {lim} THEN '{label}'" for lim, label in bands)
    return f"CASE WHEN {num} IS NULL THEN NULL {whens} ELSE '{top}' END"


def _hmac_sql(dialect: str, x: str) -> str:
    n = _norm(dialect, x)
    if dialect == "postgres":
        inner = f"SHA256(DECODE({IPAD}, 'hex') || CONVERT_TO({n}, 'UTF8'))"
        return f"LEFT(ENCODE(SHA256(DECODE({OPAD}, 'hex') || {inner}), 'hex'), {HMAC_HEX_CHARS})"
    if dialect == "mysql":
        inner = f"UNHEX(SHA2(CONCAT(UNHEX({IPAD}), CONVERT({n} USING utf8mb4)), 256))"
        return f"LEFT(SHA2(CONCAT(UNHEX({OPAD}), {inner}), 256), {HMAC_HEX_CHARS})"
    return f"MG_HMAC({n})"


def _redact_pii_sql(dialect: str, x: str) -> str:
    if dialect == "sqlite":
        return f"MG_REDACT_PII({_t(dialect, x)})"
    out = _t(dialect, x)
    for pattern, label in FREE_TEXT_STEPS:
        flags = ", 'g'" if dialect == "postgres" else ""
        out = f"REGEXP_REPLACE({out}, '{pattern}', '{label}'{flags})"
    return out


def mask_sql(action: str, dialect: str, x: str = COL) -> str:
    """SQL text for ``action`` applied to the SQL expression ``x`` in ``dialect``."""
    if dialect not in _TEXT:
        raise ValueError(f"unsupported dialect {dialect!r}")
    t = _t(dialect, x)
    d = f"REPLACE(REPLACE({t}, ' ', ''), '-', '')"
    if action == "raw":
        return x
    if action == "null":
        return f"CAST(NULL AS {'CHAR' if dialect == 'mysql' else 'TEXT'})"
    if action == "redact":
        return _nullsafe(x, f"'{REDACTED}'")
    if action == "partial_card":
        return _nullsafe(x, _concat(dialect, _left(dialect, d, 4), "'-XXXX-XXXX-'", _right(dialect, d, 4)))
    if action == "last4":
        return _nullsafe(x, _concat(dialect, "'XXXXXXXX'", _right(dialect, d, 4)))
    if action == "partial":
        return (f"CASE WHEN {x} IS NULL THEN NULL WHEN {_len(dialect, t)} <= 4 THEN 'XXXX' "
                f"ELSE {_concat(dialect, _left(dialect, t, 2), repr('XXXX'), _right(dialect, t, 2))} END")
    if action == "partial_email":
        at = _pos_at(dialect, t)
        rest = f"SUBSTR({t}, {at})"
        return (f"CASE WHEN {x} IS NULL THEN NULL WHEN {at} > 1 "
                f"THEN {_concat(dialect, _left(dialect, t, 1), repr('***'), rest)} ELSE 'XXXX' END")
    if action == "year_only":
        return _nullsafe(x, f"SUBSTR({t}, 1, 4)")
    if action == "hmac":
        return _nullsafe(x, _hmac_sql(dialect, x))
    if action == "bucket":
        return _ranges(_NUM[dialect].format(x=x), BUCKETS, BUCKET_TOP)
    if action == "bucket_score":
        return _ranges(_NUM[dialect].format(x=x), SCORE_BANDS, SCORE_TOP)
    if action == "redact_pii":
        return _nullsafe(x, _redact_pii_sql(dialect, x))
    raise ValueError(f"unknown action {action!r}")


_TEMPLATE_CACHE: dict[tuple[str, str], exp.Expression] = {}


def mask_expression(action: str, dialect: str, inner: exp.Expression) -> exp.Expression:
    """sqlglot expression applying ``action`` to ``inner`` (a copy of ``inner`` is spliced in)."""
    if action == "raw":
        return inner.copy()
    key = (action, dialect)
    if key not in _TEMPLATE_CACHE:
        _TEMPLATE_CACHE[key] = sqlglot.parse_one(mask_sql(action, dialect), read=dialect)
    tree = _TEMPLATE_CACHE[key].copy()

    def swap(node: exp.Expression) -> exp.Expression:
        if isinstance(node, exp.Column) and node.name == COL and not node.table:
            return inner.copy()
        return node

    return tree.transform(swap)


# ------------------------------------------------------------------ HMAC key handling

def hmac_pads(key: bytes) -> tuple[bytes, bytes]:
    """(key XOR ipad, key XOR opad) for HMAC-SHA256, as in RFC 2104."""
    if len(key) > 64:
        key = hashlib.sha256(key).digest()
    key = key.ljust(64, b"\0")
    return bytes(b ^ 0x36 for b in key), bytes(b ^ 0x5C for b in key)


def hmac_params(key: bytes) -> dict[str, str]:
    """Bound-parameter values (hex) for the sentinels."""
    ipad, opad = hmac_pads(key)
    return {IPAD.strip("_"): ipad.hex(), OPAD.strip("_"): opad.hex()}


# ------------------------------------------------------------------ binding for execution / display

def display_sql(sql: str) -> str:
    """SQL safe to show or log: sentinels become ``:mg_ipad`` / ``:mg_opad`` (no key material)."""
    for s in SENTINELS:
        sql = sql.replace(s, ":" + s.strip("_"))
    return sql


def bind_sql(sql: str, backend: str, key: bytes | None) -> tuple[str, dict[str, str] | None]:
    """Executable SQL and parameters for the DB-API driver.

    PostgreSQL (psycopg) and MySQL (pymysql) use the ``pyformat`` paramstyle, so every literal ``%``
    in the generated SQL is doubled and the sentinels become ``%(mg_ipad)s``. The SQL is generated by
    sqlglot from an AST, so doubling every ``%`` is exact. SQLite needs no parameters (UDFs).
    """
    uses = any(s in sql for s in SENTINELS)
    if backend == "sqlite":
        if uses:
            raise ValueError("HMAC sentinels are not used on SQLite (MG_HMAC UDF instead)")
        return sql, None
    out = sql.replace("%", "%%")
    if not uses:
        return out, {}
    if key is None:
        raise ValueError("HMAC key required")
    for s in SENTINELS:
        out = out.replace(s, f"%({s.strip('_')})s")
    return out, hmac_params(key)


# ------------------------------------------------------------------ Python reference implementation

def _s(v: Any) -> str:
    return str(v)


def _norm_py(v: Any) -> str:
    return _s(v).strip().replace(" ", "").replace("-", "").upper()


def _digits_py(v: Any) -> str:
    return _s(v).replace(" ", "").replace("-", "")


def hmac_py(v: Any, key: bytes) -> str | None:
    """Python HMAC matching the SQL implementations."""
    if v is None:
        return None
    return _hmac.new(key, _norm_py(v).encode("utf-8"), hashlib.sha256).hexdigest()[:HMAC_HEX_CHARS]


def redact_pii_py(v: Any) -> str | None:
    """Python free-text redaction matching the SQL implementations."""
    if v is None:
        return None
    out = _s(v)
    for pattern, label in FREE_TEXT_STEPS:
        out = re.sub(pattern, label, out)
    return out


def _to_num(v: Any) -> Decimal | None:
    try:
        return Decimal(str(v))
    except (InvalidOperation, ValueError):
        return None


def apply_python(action: str, v: Any, key: bytes = b"") -> Any:
    """Reference implementation of every action, used by tests and SQLite UDFs."""
    if v is None:
        return None
    if action == "raw":
        return v
    if action == "null":
        return None
    if action == "redact":
        return REDACTED
    if action == "partial_card":
        d = _digits_py(v)
        return f"{d[:4]}-XXXX-XXXX-{d[-4:]}"
    if action == "last4":
        return "XXXXXXXX" + _digits_py(v)[-4:]
    if action == "partial":
        s = _s(v)
        return "XXXX" if len(s) <= 4 else f"{s[:2]}XXXX{s[-2:]}"
    if action == "partial_email":
        s = _s(v)
        i = s.find("@")
        return f"{s[0]}***{s[i:]}" if i > 0 else "XXXX"
    if action == "year_only":
        return _s(v)[:4]
    if action == "hmac":
        return hmac_py(v, key)
    if action in ("bucket", "bucket_score"):
        n = _to_num(v)
        bands, top = (BUCKETS, BUCKET_TOP) if action == "bucket" else (SCORE_BANDS, SCORE_TOP)
        if n is None:
            return None
        for lim, label in bands:
            if n < lim:
                return label
        return top
    if action == "redact_pii":
        return redact_pii_py(v)
    raise ValueError(f"unknown action {action!r}")


def register_sqlite_functions(dbapi_connection: Any, key: bytes) -> None:
    """Register ``MG_HMAC`` and ``MG_REDACT_PII`` on a sqlite3 connection."""
    dbapi_connection.create_function("MG_HMAC", 1, lambda s: hmac_py(s, key), deterministic=True)
    dbapi_connection.create_function("MG_REDACT_PII", 1, redact_pii_py, deterministic=True)
