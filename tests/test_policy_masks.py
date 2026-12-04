"""Policy validation, and every mask on every dialect against the Python reference."""

from __future__ import annotations

import hashlib
import hmac
from decimal import Decimal

import pytest
import sqlglot
from sqlglot import exp

from maskgate.db import engine
from maskgate.policy import ACTIONS, PolicyError, default_policy, parse_policy, strictest
from maskgate.rewriter import masks
from tests.conftest import ALL_BACKENDS

# ------------------------------------------------------------------ policy


def _doc(**over):
    d = {
        "roles": ["support", "dba"],
        "rules": {"PII_HIGH": {"CARD": {"support": "partial_card", "dba": "raw"}}},
        "default_action": "redact",
    }
    d.update(over)
    return d


def test_repo_policy_loads_and_covers_roles():
    p = default_policy()
    assert p.roles == ("support", "analyst", "auditor", "dba")
    assert p.action("support", "PII_HIGH", "CARD")[0] == "partial_card"
    assert p.action("analyst", "PII_HIGH", "AADHAAR")[0] == "hmac"
    assert p.action("dba", "PII_HIGH", "CVV")[0] == "redact"
    assert p.action("analyst", "FINANCIAL_CONFIDENTIAL", "AMOUNT")[0] == "bucket"  # via default
    assert p.action("support", "PUBLIC", None)[0] == "raw"
    assert p.action("support", None, None)[0] == "redact"  # untagged column fails closed


@pytest.mark.parametrize(
    "doc,msg",
    [
        (_doc(rules={"PII_HIGH": {"CARD": {"support": "partial_card", "dba": "raw", "intern": "raw"}}}),
         "unknown role"),
        (_doc(rules={"PII_HIGH": {"CARD": {"support": "scramble", "dba": "raw"}}}), "unknown action"),
        (_doc(rules={"PII_HIGH": {"CARD": {"support": "partial_card"}}}), "no action for role"),
        (_doc(rules={"SECRET": {"CARD": {"support": "raw", "dba": "raw"}}}), "unknown tag"),
        (_doc(default_action="show"), "default_action"),
        (_doc(roles=[]), "roles"),
    ],
)
def test_policy_fails_loudly(doc, msg):
    with pytest.raises(PolicyError, match=msg):
        parse_policy(doc)


def test_unknown_role_at_runtime():
    with pytest.raises(PolicyError):
        default_policy().action("intern", "PII_HIGH", "CARD")


def test_strictest():
    assert strictest(["raw", "partial_card", "hmac"]) == "hmac"
    assert strictest(["bucket", "redact"]) == "redact"
    assert strictest([]) == "raw"


# ------------------------------------------------------------------ masks: python reference


def test_python_reference(hmac_key):
    ap = masks.apply_python
    assert ap("partial_card", "4111 1111 1111 1111") == "4111-XXXX-XXXX-1111"
    assert ap("last4", "2345 6789 0123") == "XXXXXXXX0123"
    assert ap("partial", "ABCPE1234F") == "ABXXXX4F"
    assert ap("partial", "abc") == "XXXX"
    assert ap("partial_email", "ravi.k@example.com") == "r***@example.com"
    assert ap("partial_email", "no-at-sign") == "XXXX"
    assert ap("year_only", "1990-05-17") == "1990"
    assert ap("bucket", 75_000) == "50k-1L" and ap("bucket", 2.5e7) == "1Cr+" and ap("bucket", 10) == "<10k"
    assert ap("bucket_score", 700) == "650-749"
    assert ap("redact", "anything") == "[REDACTED]"
    assert ap("redact", None) is None
    expected = hmac.new(hmac_key, b"4111111111111111", hashlib.sha256).hexdigest()[:16]
    # formatting does not change the token, so analysts can link card_no with ref_no
    assert ap("hmac", "4111 1111 1111 1111", hmac_key) == ap("hmac", "4111-1111-1111-1111", hmac_key) == expected
    red = ap("redact_pii", "card 4111 1111 1111 1111, mail a@b.com, PAN ABCPE1234F, Rs 4500 on 2024-11-23")
    assert red == "card [NUMBER], mail [EMAIL/UPI], PAN [PAN], Rs 4500 on 2024-11-23"


def test_hmac_pads_match_stdlib():
    key = b"k" * 10
    ipad, opad = masks.hmac_pads(key)
    msg = b"hello"
    manual = hashlib.sha256(opad + hashlib.sha256(ipad + msg).digest()).hexdigest()
    assert manual == hmac.new(key, msg, hashlib.sha256).hexdigest()


def test_display_sql_hides_key_material(hmac_key):
    tree = masks.mask_expression("hmac", "postgres", exp.column("card_no"))
    sql = tree.sql(dialect="postgres")
    shown = masks.display_sql(sql)
    assert ":mg_ipad" in shown and "__mg_" not in shown
    executable, params = masks.bind_sql(sql, "postgres", hmac_key)
    assert "%(mg_ipad)s" in executable
    assert params["mg_ipad"] not in shown and params["mg_ipad"] not in executable


# ------------------------------------------------------------------ masks: every action on every dialect

VALUES = {
    "partial_card": ["4111111111111111", "5500 0055 5555 5559", "6521-0000-0000-0007", None],
    "last4": ["234512345678", "2345 1234 5678", "+91 98765 43210", None],
    "partial": ["ABCPE1234F", "Ravi Kumar", "abc", None],
    "partial_email": ["ravi.k@example.com", "a@b.in", "no-at-sign", None],
    "year_only": ["1990-05-17", None],
    "hmac": ["4111 1111 1111 1111", "4111-1111-1111-1111", "abcpe1234f", "Ravi Kumar", None],
    "bucket": ["5000", "75000.50", "250000", "999999.99", "25000000", None],
    "bucket_score": ["320", "600", "700", "820", None],
    "redact": ["secret", None],
    "null": ["secret"],
    "raw": ["visible"],
    "redact_pii": [
        "My card 4111 1111 1111 1111 was blocked, call +91 98765 43210 or ravi@okbank.",
        "PAN abcpe1234f not linked; email ravi.k@example.com. Charged Rs 4500 on 2024-11-23.",
        "Aadhaar 2345 6789 0124 OTP not received; ticket ref 202411230045",
        None,
    ],
}


def _run_mask(backend: str, action: str, value, key: bytes):
    dialect = backend
    lit = exp.Null() if value is None else exp.Literal.string(str(value))
    expr = masks.mask_expression(action, dialect, lit)
    sql = exp.select(expr.as_("m")).sql(dialect=dialect)
    executable, params = masks.bind_sql(sql, backend, key)
    with engine(backend).connect() as conn:
        if params is None:
            return conn.exec_driver_sql(executable).scalar()
        return conn.exec_driver_sql(executable, params).scalar()


@pytest.mark.parametrize("backend", ALL_BACKENDS)
@pytest.mark.parametrize("action", sorted(ACTIONS))
def test_mask_in_database_matches_python(backend, action, hmac_key):
    for value in VALUES[action]:
        got = _run_mask(backend, action, value, hmac_key)
        want = masks.apply_python(action, value, hmac_key)
        if isinstance(got, Decimal | float):
            got = str(got)
        assert got == want, f"{backend} {action}({value!r}): db={got!r} python={want!r}"


@pytest.mark.parametrize("dialect", ["postgres", "mysql", "sqlite"])
def test_every_template_parses(dialect):
    for action in ACTIONS:
        sqlglot.parse_one(masks.mask_sql(action, dialect), read=dialect)
