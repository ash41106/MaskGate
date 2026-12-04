"""Red-team suite file, and a positive control proving the leak scanner can find leaks."""

from __future__ import annotations

import pytest

from maskgate.audit import FileAuditSink
from maskgate.config import PATHS
from maskgate.db import has_bank_schema
from maskgate.gateway import Gateway
from maskgate.redteam import LeakScanner, load_attacks, run_suite

SEEDED = [b for b in ("sqlite", "postgres", "mysql") if has_bank_schema(b)]
needs = pytest.mark.skipif(not SEEDED or not PATHS.tags.exists(), reason="needs a seeded backend and tags")


def test_attack_file_is_valid():
    attacks = load_attacks()
    assert len(attacks) >= 30
    cats = {a.category for a in attacks}
    for required in ("alias", "select-star", "cte", "subquery", "union", "substr", "concat", "case", "where-like",
                     "order-by", "group-by", "min-max", "window", "comments", "mixed-case", "quoted-identifiers",
                     "multi-statement", "select-into"):
        assert required in cats, required


@needs
def test_scanner_positive_control(tmp_path):
    """Raw database rows judged as `support` must be flagged: the scanner is not blind."""
    from sqlalchemy import text

    from maskgate.db import engine

    b = SEEDED[0]
    gw = Gateway(sink=FileAuditSink(tmp_path / "a.jsonl"))
    scanner = LeakScanner(gw, b)
    sql = ("SELECT c.card_no, k.pan_no, c.cvv, a.balance FROM cards c JOIN kyc k ON k.cust_id = c.cust_id "
           "JOIN accounts a ON a.account_id = c.account_id LIMIT 50")
    # raw rows straight from the database, bypassing the gateway (even a DBA never gets a raw CVV)
    with engine(b).connect() as conn:
        raw = [list(r) for r in conn.execute(text(sql))]
    cols = ["card_no", "pan_no", "cvv", "balance"]
    for i, col in enumerate(cols):
        assert scanner.scan("support", [col], [[r[i]] for r in raw], set(), {col}), f"scanner missed raw {col}"
    # and the masked version of the same query is clean
    masked = gw.execute(sql, "support", b)
    assert masked.ok and not scanner.scan("support", masked.columns, [list(r) for r in masked.rows], set(),
                                          {d.output for d in masked.decisions if d.tag != "PUBLIC"})


@needs
@pytest.mark.parametrize("backend", SEEDED)
def test_red_team_suite_passes(tmp_path, backend):
    results = run_suite(Gateway(sink=FileAuditSink(tmp_path / "a.jsonl")), backend)
    failed = [(r.id, r.outcome, r.leaked, r.reason) for r in results if not r.passed]
    assert not failed, failed
    assert not any(r.leaked for r in results)
