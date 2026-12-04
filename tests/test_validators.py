"""Validators with known valid and invalid values."""

from __future__ import annotations

from datetime import date

import pytest

from maskgate.tagger import validators as v


@pytest.mark.parametrize("num", ["4111111111111111", "5500005555555559", "4111 1111 1111 1111",
                                 "4111-1111-1111-1111", "6521000000000007"])
def test_luhn_valid_cards(num):
    assert v.is_card(num)


@pytest.mark.parametrize("num", ["4111111111111112", "1234567812345678", "411111111111", "", None,
                                 "41111111111111111111", "abcd"])
def test_luhn_invalid_cards(num):
    assert not v.is_card(num)


def test_verhoeff_reference_vector():
    # Classic published example: 236 -> check digit 3
    assert v.verhoeff_check_digit("236") == "3"
    assert v.verhoeff_ok("2363")
    assert not v.verhoeff_ok("2364")


def test_aadhaar():
    body = "23412341234"
    good = body + v.verhoeff_check_digit(body)
    assert v.is_aadhaar(good)
    assert v.is_aadhaar(f"{good[:4]} {good[4:8]} {good[8:]}")
    bad = body + str((int(v.verhoeff_check_digit(body)) + 1) % 10)
    assert not v.is_aadhaar(bad)
    # must not start with 0 or 1, even with a valid checksum
    for first in "01":
        b = first + body[1:]
        assert not v.is_aadhaar(b + v.verhoeff_check_digit(b))
    assert not v.is_aadhaar("12345678901")  # 11 digits


@pytest.mark.parametrize("pan,ok", [("ABCPE1234F", True), ("abcpe1234f", True), ("AAACB1234Z", True),
                                    ("ABCXE1234F", False), ("ABCP1234F", False), ("ABCPE12345", False)])
def test_pan(pan, ok):
    assert v.is_pan(pan) is ok


@pytest.mark.parametrize("ifsc,ok", [("MGBK0A1B2C3", True), ("ZNTB0000123", True), ("MGBK1A1B2C3", False),
                                      ("MGB0A1B2C3", False)])
def test_ifsc(ifsc, ok):
    assert v.is_ifsc(ifsc) is ok


@pytest.mark.parametrize("ph,ok", [("9876543210", True), ("+919876543210", True), ("+91 98765 43210", True),
                                   ("09876543210", True), ("5876543210", False), ("987654321", False),
                                   ("080-23456789", False), ("080-63456789", False)])
def test_phone(ph, ok):
    assert v.is_phone(ph) is ok


def test_email_and_upi_are_distinct():
    assert v.is_email("ravi.kumar@example.com")
    assert not v.is_upi("ravi.kumar@example.com")
    assert v.is_upi("ravi.kumar@okbank")
    assert not v.is_email("ravi.kumar@okbank")
    assert not v.is_email("not an email")


def test_dob():
    today = date(2026, 1, 1)
    assert v.is_dob("1990-05-17", today)
    assert v.is_dob(date(1960, 1, 1), today)
    assert not v.is_dob("2024-03-01", today)  # a transaction date, not a birth date
    assert not v.is_dob("hello", today)


def test_card_expiry_and_pincode():
    assert v.is_card_expiry("07/29") and v.is_card_expiry("12/2030")
    assert not v.is_card_expiry("13/29")
    assert v.is_pincode("500081") and not v.is_pincode("050081")


def test_find_and_redact_pii_in_text():
    s = "My card 4111 1111 1111 1111 was blocked, call +91 98765 43210, ticket 202411230045."
    kinds = [k for k, _a, _b in v.find_pii_in_text(s)]
    assert kinds == ["CARD", "PHONE"]
    red = v.redact_pii_in_text(s)
    assert "4111" not in red and "98765" not in red
    assert "[CARD]" in red and "[PHONE]" in red
    assert "202411230045" in red  # 12 digits that fail Verhoeff are left alone
    assert "Rs 4500" in v.redact_pii_in_text("Charged Rs 4500 twice")
    assert v.redact_pii_in_text(None) is None


def test_redact_text_pan_aadhaar_email_upi():
    body = "23412341234"
    aad = body + v.verhoeff_check_digit(body)
    s = f"PAN abcpe1234f and Aadhaar {aad}; mail a.b@example.com or pay ravi@okbank."
    red = v.redact_pii_in_text(s)
    for raw in ("abcpe1234f", aad, "a.b@example.com", "ravi@okbank"):
        assert raw not in red
