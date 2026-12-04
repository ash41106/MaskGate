"""The generator is deterministic and its data honours the checksum/decoy rules."""

from __future__ import annotations

import json

import pytest

from maskgate.config import PATHS
from maskgate.seed.generate import LABELS, TABLE_ORDER, build
from maskgate.tagger import validators as v


@pytest.fixture(scope="module")
def data():
    return build(seed=7, rows=3000)


def col(data, table, name):
    cols, rows = data[table]
    i = cols.index(name)
    return [r[i] for r in rows]


def test_deterministic():
    a = build(seed=7, rows=500)
    b = build(seed=7, rows=500)
    assert a == b
    assert build(seed=8, rows=500) != a


def test_nine_tables_and_labels_cover_every_column(data):
    assert list(data) == TABLE_ORDER and len(TABLE_ORDER) == 9
    for t, (cols, _rows) in data.items():
        assert set(cols) == set(LABELS[t]), t


def test_cards_pass_luhn_and_type_matches_prefix(data):
    nums = col(data, "cards", "card_no")
    types = col(data, "cards", "card_type")
    assert all(v.is_card(n) for n in nums)
    for n, t in zip(nums, types, strict=True):
        first = v.digits_only(n)[0]
        assert {"4": "VISA", "5": "MASTERCARD", "6": "RUPAY"}[first] == t
    assert any(" " in n for n in nums) and any("-" in n for n in nums)


def test_ref_no_holds_cards(data):
    refs = [x for x in col(data, "transactions", "ref_no") if x is not None]
    assert refs and all(v.is_card(x) for x in refs)


def test_aadhaar_and_pan(data):
    aad = [x for x in col(data, "kyc", "aadhaar_no") if x is not None]
    assert all(v.is_aadhaar(x) for x in aad)
    assert all(v.digits_only(x)[0] not in "01" for x in aad)
    pans = [x for x in col(data, "kyc", "pan_no") if x is not None]
    assert all(v.is_pan(x) for x in pans)
    assert any(p != p.upper() for p in pans), "expected a few lowercase PANs"


def test_decoys_fail_checksums(data):
    assert not any(v.is_aadhaar(x) for x in col(data, "transactions", "txn_reference"))
    orders = [x for x in col(data, "transactions", "order_id") if x is not None]
    assert orders and not any(v.luhn_ok(x) for x in orders)
    assert not any(v.is_phone(x) for x in col(data, "branches", "contact_phone"))


def test_phones_ifsc_upi(data):
    phones = [x for x in col(data, "customers", "phone") if x is not None]
    assert all(v.is_phone(x) for x in phones)
    assert any(x.startswith("+91") for x in phones)
    assert all(v.is_ifsc(x) for x in col(data, "accounts", "ifsc"))
    upis = [x for x in col(data, "beneficiaries", "upi_id") if x is not None]
    assert all(v.is_upi(x) for x in upis)


def test_free_text_has_embedded_pii(data):
    desc = col(data, "support_tickets", "description")
    with_pii = [d for d in desc if v.find_pii_in_text(d)]
    assert 0.25 < len(with_pii) / len(desc) < 0.6


def test_customer_42_has_card_and_kyc(data):
    assert 42 in col(data, "cards", "cust_id")
    assert 42 in col(data, "kyc", "cust_id")


def test_labels_file_matches_generator():
    labels = json.loads(PATHS.labels.read_text(encoding="utf-8"))
    assert labels["hand_checked"] is True
    expected = {f"{t}.{c}": tag for t, cols in LABELS.items() for c, (tag, _p) in cols.items()}
    assert {k: x["tag"] for k, x in labels["columns"].items()} == expected
