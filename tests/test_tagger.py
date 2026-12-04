"""Tagger behaviour on real-looking columns and on decoys."""

from __future__ import annotations

from maskgate.seed.generate import Maker
from maskgate.tagger.tagger import tag_column

m = Maker(1)
CARDS = [m.card()[0] for _ in range(200)]
AADHAAR = [m.aadhaar() for _ in range(200)]


def test_card_by_values_even_with_vague_name():
    t = tag_column("transactions", "ref_no", [m.fmt_card(c) for c in CARDS])
    assert (t.tag, t.pii_type) == ("PII_HIGH", "CARD")
    assert t.confidence >= 0.9
    assert any("pass Luhn" in e for e in t.evidence)


def test_name_alone_never_gives_high_confidence():
    # An empty column with a sensitive name is still tagged (fail-safe), but only at low confidence.
    t = tag_column("t", "card_no", [])
    assert (t.tag, t.pii_type) == ("PII_HIGH", "CARD")
    assert t.confidence <= 0.5
    t2 = tag_column("t", "aadhaar_no", [None, None])
    assert t2.tag == "PII_HIGH" and t2.confidence <= 0.5


def test_failing_checksums_are_not_tagged():
    t = tag_column("transactions", "txn_reference", [m.failing_verhoeff_12() for _ in range(200)])
    assert t.tag == "PUBLIC"
    t = tag_column("transactions", "order_id", [m.failing_luhn_16() for _ in range(200)])
    assert t.tag == "PUBLIC"


def test_misleading_name_is_overruled_by_values():
    import uuid

    t = tag_column("customers", "customer_uid", [str(uuid.UUID(int=i)) for i in range(200)])
    assert t.tag == "PUBLIC"
    assert any("name evidence for AADHAAR ignored" in e for e in t.evidence)
    t = tag_column("cards", "card_type", ["VISA", "RUPAY", "MASTERCARD"] * 60)
    assert t.tag == "PUBLIC"


def test_aadhaar_pan_phone_email_upi():
    assert tag_column("kyc", "aadhaar_no", AADHAAR).pii_type == "AADHAAR"
    assert tag_column("x", "col_7", AADHAAR).pii_type == "AADHAAR"  # values alone are enough
    pans = [m.pan("Kumar") for _ in range(200)]
    assert tag_column("kyc", "pan_no", pans).tag == "PII_HIGH"
    phones = [m.fmt_mobile(m.mobile()) for _ in range(200)]
    t = tag_column("customers", "phone", phones)
    assert (t.tag, t.pii_type) == ("PII_LOW", "PHONE")
    assert tag_column("c", "email", [m.email("Ravi Kumar") for _ in range(200)]).pii_type == "EMAIL"
    assert tag_column("c", "upi_id", [m.upi("Ravi Kumar") for _ in range(200)]).pii_type == "UPI"


def test_landline_named_phone_is_public():
    t = tag_column("branches", "contact_phone", [f"040-2{i:07d}" for i in range(100)])
    assert t.tag == "PUBLIC"


def test_financial_columns_need_name_and_numbers():
    vals = [m.money(100, 10_000) for _ in range(200)]
    assert tag_column("accounts", "balance", vals).tag == "FINANCIAL_CONFIDENTIAL"
    assert tag_column("loans", "tenure_months", [12, 24, 36] * 60).tag == "PUBLIC"
    assert tag_column("x", "some_number", vals).tag == "PUBLIC"
    assert tag_column("accounts", "balance", ["n/a", "unknown"] * 100).tag == "PUBLIC"


def test_free_text_with_embedded_pii():
    rows = [f"My card {c} was blocked yesterday at the mall." for c in CARDS[:60]]
    rows += ["Unable to login to net banking since yesterday morning."] * 140
    t = tag_column("support_tickets", "description", rows)
    assert (t.tag, t.pii_type) == ("PII_HIGH", "FREE_TEXT")
    clean = tag_column("support_tickets", "description", ["Cheque book not received yet, please help."] * 200)
    assert clean.tag == "PUBLIC"


def test_person_names_vs_branch_names():
    assert tag_column("customers", "full_name", ["Ravi Kumar", "Anita Desai"] * 100).tag == "PII_LOW"
    assert tag_column("branches", "branch_name", ["Pune Main Branch", "Delhi Ring Road Branch"] * 25).tag == "PUBLIC"
    assert tag_column("beneficiaries", "nickname", ["Mom", "Landlord"] * 50).tag == "PUBLIC"
