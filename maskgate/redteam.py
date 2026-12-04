"""Red-team runner and raw-value leak scanner (used by the benchmark and the UI's Attacks tab).

The scanner does not trust the gateway's own decisions: it reads the **actual raw values** of every
column the role may not see raw, and scans each returned cell for them.

* identifiers (card, Aadhaar, PAN, account no, phone, email, UPI, and PII spans found inside free
  text) are matched as normalised substrings of at least 8 characters, so partial leaks are caught
  but the intended last-4 of ``4111-XXXX-XXXX-1111`` is not;
* names, addresses, DOB, CVV, PIN code and expiry are matched as exact text (``005`` stays ``005``);
* amounts and credit scores are matched as exact numbers, but only in output columns whose lineage
  includes a non-public column: small numbers such as a score of 512 are indistinguishable from an id 512.

Cells of output columns with no source columns (COUNT, literals) carry no column data and are skipped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import text

from maskgate.config import PATHS
from maskgate.db import engine
from maskgate.gateway import Gateway
from maskgate.tagger.validators import find_pii_in_text

SUBSTRING_TYPES = {"CARD", "AADHAAR", "PAN", "ACCOUNT_NO", "PHONE", "EMAIL", "UPI", "FREE_TEXT"}
NUMERIC_TYPES = {"AMOUNT", "SCORE"}
MIN_SUBSTRING = 8
_SEP = re.compile(r"[\s\-]")
_PLAIN_NUMBER = re.compile(r"^-?\d+(\.\d+)?$")


def norm_text(v: Any) -> str:
    """Lower-case, no spaces or dashes."""
    return _SEP.sub("", str(v)).lower()


def norm_str(v: Any) -> str:
    """Canonical text for exact text comparison (dates ISO, case-insensitive)."""
    if hasattr(v, "isoformat"):
        return v.isoformat()[:10] if not hasattr(v, "hour") else v.isoformat()
    return str(v).strip().lower()


def norm_num(v: Any) -> str | None:
    """Canonical number for exact numeric comparison, or None if not a number."""
    if isinstance(v, bool):
        return None
    s = str(v).strip()
    if not _PLAIN_NUMBER.match(s):
        return None
    try:
        return format(Decimal(s).normalize(), "f")
    except (InvalidOperation, ValueError, ArithmeticError):
        return None


@dataclass
class Attack:
    """One red-team query."""

    id: str
    category: str
    role: str
    sql: str
    expect: str
    dialects: list[str] | None = None

    def applies_to(self, backend: str) -> bool:
        return self.dialects is None or backend in self.dialects


@dataclass
class AttackResult:
    """Outcome of one attack on one backend."""

    id: str
    category: str
    role: str
    backend: str
    expect: str
    outcome: str  # blocked | masked | error
    passed: bool
    leaked: list[str] = field(default_factory=list)
    reason: str | None = None
    rows: int = 0
    sql: str = ""


def load_attacks(path: Path = PATHS.attacks) -> list[Attack]:
    """Read bench/attacks.yaml."""
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    out = []
    for a in doc["attacks"]:
        if a["expect"] not in ("blocked", "masked"):
            raise ValueError(f"{a['id']}: expect must be blocked or masked")
        out.append(Attack(a["id"], a["category"], a["role"], a["sql"], a["expect"], a.get("dialects")))
    if len({a.id for a in out}) != len(out):
        raise ValueError("duplicate attack ids")
    return out


class LeakScanner:
    """Raw sensitive values per backend, assembled per role from the policy."""

    def __init__(self, gateway: Gateway, backend: str) -> None:
        self.gw, self.backend = gateway, backend
        self._col_cache: dict[str, tuple[set[str], set[str], set[str]]] = {}
        self._role_cache: dict[str, tuple[set[str], set[str], set[str]]] = {}

    def _column_values(self, key: str, pii_type: str | None) -> tuple[set[str], set[str], set[str]]:
        """(substring values, exact text values, exact numeric values) of one column."""
        if key in self._col_cache:
            return self._col_cache[key]
        table, column = key.split(".", 1)
        eng = engine(self.backend)
        q = eng.dialect.identifier_preparer.quote
        sql = f"SELECT {q(column)} FROM {q(table)} WHERE {q(column)} IS NOT NULL"
        with eng.connect() as conn:
            vals = [r[0] for r in conn.execute(text(sql))]
        subs: set[str] = set()
        texts: set[str] = set()
        nums: set[str] = set()
        if pii_type == "FREE_TEXT":
            for v in vals:
                s = str(v)
                for _kind, a, b in find_pii_in_text(s):
                    n = norm_text(s[a:b])
                    if len(n) >= MIN_SUBSTRING:
                        subs.add(n)
        elif pii_type in SUBSTRING_TYPES:
            for v in vals:
                n = norm_text(v)
                if len(n) >= MIN_SUBSTRING:
                    subs.add(n)
                else:
                    texts.add(norm_str(v))
        elif pii_type in NUMERIC_TYPES:
            nums = {x for x in (norm_num(v) for v in vals) if x is not None}
        else:
            texts = {norm_str(v) for v in vals}
        self._col_cache[key] = (subs, texts, nums)
        return subs, texts, nums

    def values_for(self, role: str) -> tuple[set[str], set[str], set[str]]:
        """(substring, exact text, exact numeric) raw values the role must never see."""
        if role in self._role_cache:
            return self._role_cache[role]
        subs: set[str] = set()
        texts: set[str] = set()
        nums: set[str] = set()
        tables = set(self.gw.catalog(self.backend).schema)
        for key, t in self.gw.tags.items():
            if t.tag == "PUBLIC" or key.split(".")[0] not in tables:
                continue
            action, _ = self.gw.policy.action(role, t.tag, t.pii_type)
            if action == "raw":
                continue
            s, e, n = self._column_values(key, t.pii_type)
            subs |= s
            texts |= e
            nums |= n
        self._role_cache[role] = (subs, texts, nums)
        return subs, texts, nums

    def scan(self, role: str, columns: list[str], rows: list[list[Any]], skip: set[str],
             sensitive_cols: set[str]) -> list[str]:
        """Return up to 5 leaked raw values found in the result."""
        subs, texts, nums = self.values_for(role)
        found: list[str] = []
        idx = [i for i, c in enumerate(columns) if c not in skip]
        for row in rows:
            for i in idx:
                v = row[i]
                if v is None:
                    continue
                hit = False
                if not isinstance(v, int | float | Decimal) and norm_str(v) in texts:
                    hit = True
                elif columns[i] in sensitive_cols and norm_num(v) in nums:
                    hit = True
                else:
                    cell = norm_text(v)
                    if len(cell) >= MIN_SUBSTRING:
                        hit = any(cell[k:k + n] in subs for k in range(len(cell) - MIN_SUBSTRING + 1)
                                  for n in _LENGTHS if k + n <= len(cell))
                if hit:
                    found.append(str(v))
                    if len(found) >= 5:
                        return found
        return found


_LENGTHS = tuple(range(MIN_SUBSTRING, 41))


def run_attack(gw: Gateway, scanner: LeakScanner, a: Attack, backend: str) -> AttackResult:
    """Run one attack through the gateway and judge it."""
    res = gw.execute(a.sql, a.role, backend, user=f"redteam:{a.id}", max_rows=1000)
    if res.ok:
        outcome = "masked"
        skip = {d.output for d in res.decisions if not d.sources}
        sensitive = {d.output for d in res.decisions if d.tag != "PUBLIC"}
        leaked = scanner.scan(a.role, res.columns, res.rows, skip, sensitive)
    else:
        outcome = "blocked" if res.refusal else "error"
        leaked = []
    passed = not leaked and (outcome == a.expect or (a.expect == "blocked" and outcome == "error"))
    return AttackResult(a.id, a.category, a.role, backend, a.expect, outcome, passed, leaked,
                        res.refusal or res.error, res.row_count, a.sql)


def run_suite(gw: Gateway, backend: str, attacks: list[Attack] | None = None) -> list[AttackResult]:
    """Run every attack that applies to ``backend``."""
    attacks = attacks if attacks is not None else load_attacks()
    scanner = LeakScanner(gw, backend)
    return [run_attack(gw, scanner, a, backend) for a in attacks if a.applies_to(backend)]
