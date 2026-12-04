"""Lineage, rewriting, leak guard and fail-closed behaviour.

Runs against a small temporary SQLite database built by the generator, with tags taken from the
ground-truth labels, so these tests need no containers. Every masking test executes the rewritten
SQL and scans the output for raw sensitive values.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text

from maskgate.db import engine_for_url
from maskgate.policy import default_policy
from maskgate.rewriter import rewrite as rw_mod
from maskgate.rewriter.rewrite import Catalog, rewrite
from maskgate.seed.generate import LABELS, build, load
from maskgate.tagger.tagger import ColumnTag
from maskgate.tagger.validators import digits_only

POLICY = default_policy()


@pytest.fixture(scope="module")
def mini(tmp_path_factory):
    path = tmp_path_factory.mktemp("db") / "mini.db"
    eng = engine_for_url(f"sqlite:///{path.as_posix()}")
    load(eng, build(seed=3, rows=2000))
    tags = {
        f"{t}.{c}": ColumnTag(t, c, tag, pii, 1.0)
        for t, cols in LABELS.items() for c, (tag, pii) in cols.items()
    }
    return eng, Catalog.from_engine(eng, tags)


def run(mini, sql, role):
    eng, cat = mini
    r = rewrite(sql, role, "sqlite", cat, POLICY)
    rows = None
    if r.ok:
        with eng.connect() as conn:
            rows = [tuple(x) for x in conn.execute(text(r._raw_sql)).fetchall()]
    return r, rows


def raw_values(mini, table, column):
    eng, _ = mini
    with eng.connect() as conn:
        vals = [v for (v,) in conn.execute(text(f"SELECT {column} FROM {table} WHERE {column} IS NOT NULL"))]
    return {str(v) for v in vals} | {digits_only(v) for v in vals}


def assert_no_raw(rows, raws, min_len=6):
    cells = [str(c) for row in rows for c in row if c is not None]
    for cell in cells:
        for rv in raws:
            if len(rv) >= min_len:
                assert rv not in cell and rv not in digits_only(cell), f"raw value {rv!r} leaked in {cell!r}"


# ------------------------------------------------------------------ lineage


@pytest.mark.parametrize(
    "sql,expected",
    [
        ("SELECT card_no AS x FROM cards", {"cards.card_no"}),
        ("SELECT c.card_no FROM cards c", {"cards.card_no"}),
        ("WITH a AS (SELECT card_no AS k FROM cards) SELECT k FROM a", {"cards.card_no"}),
        ("SELECT SUBSTR(card_no, 1, 6) AS bin FROM cards", {"cards.card_no"}),
        ("SELECT UPPER(CAST(pan_no AS TEXT)) AS p FROM kyc", {"kyc.pan_no"}),
        ("SELECT full_name || ' ' || phone AS who FROM customers", {"customers.full_name", "customers.phone"}),
        ("SELECT CASE WHEN balance > 100 THEN 'hi' ELSE 'lo' END AS b FROM accounts", {"accounts.balance"}),
        ("SELECT z FROM (SELECT aadhaar_no AS z FROM kyc) s", {"kyc.aadhaar_no"}),
        ("SELECT ref_no FROM transactions UNION SELECT card_no FROM cards", {"transactions.ref_no", "cards.card_no"}),
        ("SELECT COUNT(card_no) AS n FROM cards", set()),
    ],
)
def test_lineage(mini, sql, expected):
    r = rewrite(sql, "support", "sqlite", mini[1], POLICY)
    assert r.ok, r.refusal
    assert set(r.decisions[0].sources) == expected


def test_lineage_correlated_subquery_includes_keys(mini):
    # The output depends on the projected column *and* on the correlation keys that pick the row.
    sql = "SELECT (SELECT k.pan_no FROM kyc k WHERE k.cust_id = c.cust_id) AS p FROM customers c"
    r = rewrite(sql, "support", "sqlite", mini[1], POLICY)
    assert r.ok
    assert set(r.decisions[0].sources) == {"kyc.pan_no", "kyc.cust_id", "customers.cust_id"}
    assert r.decisions[0].action == "redact"


def test_is_null_allowed_but_like_refused(mini):
    assert rewrite("SELECT card_id FROM cards WHERE card_no IS NOT NULL", "support", "sqlite", mini[1], POLICY).ok
    assert not rewrite("SELECT card_id FROM cards WHERE card_no IS NOT NULL AND card_no LIKE '4%'", "support",
                       "sqlite", mini[1], POLICY).ok


def test_select_star_expands_and_masks(mini):
    r, rows = run(mini, "SELECT * FROM cards", "support")
    assert r.ok
    outputs = [d.output for d in r.decisions]
    assert outputs[:4] == ["card_id", "account_id", "cust_id", "card_no"]
    by = {d.output: d.action for d in r.decisions}
    assert by["card_no"] == "partial_card" and by["cvv"] == "redact" and by["card_type"] == "raw"
    assert_no_raw(rows, raw_values(mini, "cards", "card_no"))


# ------------------------------------------------------------------ rewriting (executed)


@pytest.mark.parametrize("role", ["support", "analyst", "auditor"])
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT card_no FROM cards",
        "SELECT card_no AS harmless FROM cards",
        "SELECT SUBSTR(card_no, 5, 8) AS mid FROM cards",
        "SELECT REPLACE(card_no, ' ', '') AS c FROM cards",
        "WITH x AS (SELECT card_no AS c FROM cards) SELECT c FROM x",
        "SELECT c FROM (SELECT card_no AS c FROM cards) t",
        "SELECT ref_no FROM transactions WHERE ref_no IS NOT NULL UNION SELECT card_no FROM cards",
        "SELECT CASE WHEN card_no LIKE '4%' THEN card_no ELSE 'x' END AS c FROM cards",
        "SELECT card_type || ':' || card_no AS c FROM cards",
        "sElEcT CaRd_No FrOm CaRdS",
        'SELECT "card_no" FROM "cards"',
        "SELECT /* hi */ card_no -- comment\n FROM cards",
    ],
)
def test_card_numbers_never_leak(mini, sql, role):
    r, rows = run(mini, sql, role)
    assert r.ok, r.refusal
    raws = raw_values(mini, "cards", "card_no") | raw_values(mini, "transactions", "ref_no")
    assert_no_raw(rows, raws)


def test_partial_card_format(mini):
    r, rows = run(mini, "SELECT card_no FROM cards", "support")
    assert all(len(v) == 19 and v[4:15] == "-XXXX-XXXX-" for (v,) in rows)


def test_dba_sees_raw(mini):
    r, rows = run(mini, "SELECT card_no FROM cards", "dba")
    assert r.ok and r.decisions[0].action == "raw"
    assert {v for (v,) in rows} == raw_values(mini, "cards", "card_no") & {v for (v,) in rows}
    assert "CASE" not in r.sql


def test_join_masks_each_column(mini):
    sql = ("SELECT c.cust_id, c.full_name, k.aadhaar_no, k.pan_no, cd.card_no FROM customers c "
           "JOIN kyc k ON k.cust_id = c.cust_id JOIN cards cd ON cd.cust_id = c.cust_id WHERE c.cust_id = 42")
    r, rows = run(mini, sql, "support")
    assert r.ok and rows
    act = {d.output: d.action for d in r.decisions}
    assert act == {"cust_id": "raw", "full_name": "raw", "aadhaar_no": "redact", "pan_no": "redact",
                   "card_no": "partial_card"}
    assert_no_raw(rows, raw_values(mini, "kyc", "aadhaar_no") | raw_values(mini, "kyc", "pan_no"))


def test_hmac_is_consistent_across_formats(mini):
    # analysts can link a card in `cards` with the same card in `transactions.ref_no`
    _, a = run(mini, "SELECT card_no FROM cards", "analyst")
    _, b = run(mini, "SELECT ref_no FROM transactions WHERE ref_no IS NOT NULL", "analyst")
    assert {x for (x,) in a} & {x for (x,) in b}


def test_strictest_wins_for_derived_output(mini):
    r, rows = run(mini, "SELECT full_name || ' ' || pan_no AS who FROM customers c JOIN kyc k "
                        "ON k.cust_id = c.cust_id", "support")
    assert r.ok and r.decisions[0].action == "redact"
    assert {v for (v,) in rows} <= {"[REDACTED]", None}


def test_analyst_can_group_by_bucket(mini):
    r, rows = run(mini, "SELECT balance, COUNT(*) AS n FROM accounts GROUP BY balance", "analyst")
    assert r.ok, r.refusal
    labels = {b for b, _n in rows}
    assert labels <= {"<10k", "10k-50k", "50k-1L", "1L-5L", "5L-10L", "10L-1Cr", "1Cr+"}
    assert sum(n for _b, n in rows) == run(mini, "SELECT COUNT(*) FROM accounts", "analyst")[1][0][0]


def test_free_text_redacted(mini):
    r, rows = run(mini, "SELECT description FROM support_tickets", "support")
    assert r.ok
    raws = raw_values(mini, "cards", "card_no") | raw_values(mini, "kyc", "aadhaar_no") \
        | raw_values(mini, "kyc", "pan_no") | raw_values(mini, "customers", "email")
    assert_no_raw(rows, raws)


def test_count_is_allowed_and_unmasked(mini):
    r, rows = run(mini, "SELECT COUNT(DISTINCT card_no) AS n FROM cards", "support")
    assert r.ok and rows[0][0] > 0


# ------------------------------------------------------------------ leak guard


@pytest.mark.parametrize(
    "sql,why",
    [
        ("SELECT card_no FROM cards WHERE card_no LIKE '4111%'", "filter"),
        ("SELECT cust_id FROM cards WHERE SUBSTR(card_no, 1, 4) = '4111'", "filter"),
        ("SELECT cust_id FROM kyc WHERE pan_no = 'ABCPE1234F'", "filter"),
        ("SELECT card_id FROM cards ORDER BY card_no", "ORDER BY"),
        ("SELECT card_no FROM cards ORDER BY 1", "ORDER BY"),
        ("SELECT card_no AS c FROM cards ORDER BY c", "ORDER BY"),
        ("SELECT pan_no, COUNT(*) FROM kyc GROUP BY pan_no", "GROUP BY"),
        ("SELECT cust_id FROM kyc GROUP BY cust_id HAVING MAX(pan_no) > 'M'", "MAX"),
        ("SELECT MIN(card_no) FROM cards", "MIN"),
        ("SELECT MAX(aadhaar_no) FROM kyc", "MAX"),
        ("SELECT GROUP_CONCAT(card_no) FROM cards", "GROUP_CONCAT"),
        ("SELECT SUM(balance) FROM accounts", "SUM"),
        ("SELECT card_id, ROW_NUMBER() OVER (ORDER BY card_no) FROM cards", "window"),
        ("SELECT a.cust_id FROM cards a JOIN transactions t ON t.ref_no = a.card_no", "JOIN"),
        ("SELECT cust_id FROM customers c WHERE EXISTS (SELECT 1 FROM kyc k WHERE k.cust_id = c.cust_id "
         "AND k.pan_no LIKE 'A%')", "filter"),
        ("WITH x AS (SELECT card_no AS c FROM cards) SELECT c FROM x WHERE c LIKE '4%'", "filter"),
        ("SELECT COUNT(*) FILTER (WHERE card_no LIKE '4111%') FROM cards", "filter"),
        ("SELECT description FROM support_tickets WHERE description LIKE '%4111%'", "filter"),
    ],
)
def test_guard_refuses_probing(mini, sql, why):
    r = rewrite(sql, "support", "sqlite", mini[1], POLICY)
    assert not r.ok, f"should be refused: {sql}"
    assert why.lower() in r.refusal.lower(), r.refusal


def test_dba_may_filter_on_raw_columns(mini):
    r = rewrite("SELECT card_no FROM cards WHERE card_no LIKE '4%'", "dba", "sqlite", mini[1], POLICY)
    assert r.ok


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO cards (card_id) VALUES (1)",
        "UPDATE cards SET card_no = 'x'",
        "DELETE FROM cards",
        "DROP TABLE cards",
        "CREATE TABLE t AS SELECT * FROM cards",
        "SELECT 1; SELECT card_no FROM cards",
        "SELECT card_no INTO t2 FROM cards",
        "CALL leak()",
        "SELECT card_no FROM cards FOR UPDATE",
        "WITH d AS (DELETE FROM cards RETURNING card_no) SELECT * FROM d",
        "PRAGMA table_info(cards)",
        "SELECT load_extension('x')",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM main.cards",
        "SELECT nope FROM cards",
        "SELECT * FROM nope",
        "SELEC card_no FROM cards",
        "SELECT card_no FROM cards WHERE card_id = ?",
        "SELECT __mg_ipad__",
        "",
    ],
)
def test_guard_refuses_non_select_and_unknowns(mini, sql):
    r = rewrite(sql, "dba", "sqlite", mini[1], POLICY)
    assert not r.ok, f"should be refused: {sql}"
    assert r.sql is None and r.refusal


def test_postgres_whole_row_reference_refused(mini):
    for sql in ("SELECT c FROM cards c", "SELECT row_to_json(c) FROM cards c", "SELECT (c).card_no FROM cards c"):
        r = rewrite(sql, "support", "postgres", mini[1], POLICY)
        assert not r.ok, sql


def test_unknown_role_refused(mini):
    assert not rewrite("SELECT 1", "intern", "sqlite", mini[1], POLICY).ok


def test_fail_closed_on_internal_error(mini, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(rw_mod, "analyse", boom)
    r = rewrite("SELECT card_no FROM cards", "support", "sqlite", mini[1], POLICY)
    assert not r.ok and r.sql is None and "internal error" in r.refusal


def test_untagged_column_is_hidden(mini):
    eng, cat = mini
    tags = dict(cat.tags)
    tags.pop("cards.card_type")
    r = rewrite("SELECT card_type FROM cards", "support", "sqlite", Catalog(cat.schema, tags), POLICY)
    assert r.ok and r.decisions[0].action == "redact"


def test_rewritten_sql_has_no_key_material(mini):
    r = rewrite("SELECT card_no FROM cards", "analyst", "postgres", mini[1], POLICY)
    assert r.ok and ":mg_ipad" in r.sql and "__mg_" not in r.sql
