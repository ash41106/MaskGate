"""Column-name rules and the PII-type -> sensitivity-tag mapping.

Name evidence is deliberately capped (max weight 0.5) so a column name alone never produces a
high-confidence tag. Value evidence (checksums, formats) does the heavy lifting.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

PII_HIGH = "PII_HIGH"
PII_LOW = "PII_LOW"
FINANCIAL = "FINANCIAL_CONFIDENTIAL"
PUBLIC = "PUBLIC"
TAGS = (PII_HIGH, FINANCIAL, PII_LOW, PUBLIC)

TYPE_TO_TAG: dict[str, str] = {
    "CARD": PII_HIGH,
    "CVV": PII_HIGH,
    "CARD_EXPIRY": PII_HIGH,
    "AADHAAR": PII_HIGH,
    "PAN": PII_HIGH,
    "ACCOUNT_NO": PII_HIGH,
    "FREE_TEXT": PII_HIGH,
    "NAME": PII_LOW,
    "EMAIL": PII_LOW,
    "PHONE": PII_LOW,
    "DOB": PII_LOW,
    "ADDRESS": PII_LOW,
    "PINCODE": PII_LOW,
    "UPI": PII_LOW,
    "AMOUNT": FINANCIAL,
    "SCORE": FINANCIAL,
    "IFSC": PUBLIC,  # bank branch codes are published; detected only to explain the decision
}

# How much a 100% validator pass rate is worth on its own.
#   strong: checksum or highly specific format -> can tag on values alone
#   medium: specific format but collides with other data
#   weak:   any number / any digit string -> needs a name match to cross the threshold
VALUE_STRENGTH: dict[str, float] = {
    "CARD": 0.95,
    "AADHAAR": 0.95,
    "PAN": 0.95,
    "EMAIL": 0.95,
    "UPI": 0.9,
    "IFSC": 0.9,
    "PHONE": 0.8,
    "CARD_EXPIRY": 0.6,
    "DOB": 0.5,
    "PINCODE": 0.3,
    "CVV": 0.3,
    "ACCOUNT_NO": 0.3,
    "AMOUNT": 0.3,
    "SCORE": 0.3,
    "NAME": 0.3,
    "ADDRESS": 0.3,
}

# Types whose name evidence is discarded when sampled values clearly contradict it.
CONTRADICTABLE = {"CARD", "AADHAAR", "PAN", "PHONE", "EMAIL", "UPI", "IFSC", "DOB", "CARD_EXPIRY",
                  "ACCOUNT_NO", "AMOUNT", "SCORE", "CVV", "PINCODE"}

TAG_THRESHOLD = 0.5
NAME_ONLY_CAP = 0.5
NAME_ONLY_THRESHOLD = 0.45  # empty columns: tag on a strong name match (over-mask rather than leak)


def _tok(pattern: str) -> str:
    """Match ``pattern`` as whole underscore-separated tokens."""
    return rf"(?:^|_)(?:{pattern})(?:_|$)"


@dataclass(frozen=True)
class NameRule:
    """A weighted regex on the lower-cased column name."""

    pii_type: str
    pattern: str
    weight: float
    exclude: str | None = None

    def match(self, column: str) -> bool:
        c = column.lower()
        if self.exclude and re.search(self.exclude, c):
            return False
        return re.search(self.pattern, c) is not None

    def token(self, column: str) -> str:
        """The part of the column name that matched, for evidence strings."""
        m = re.search(self.pattern, column.lower())
        return m.group(0).strip("_") if m else column


NAME_RULES: list[NameRule] = [
    NameRule("AADHAAR", _tok(r"aadhaa?r|aadhar|uidai|uid"), 0.45),
    NameRule("PAN", _tok(r"pan") + r"|pan_?(no|num|number|card)$", 0.45),
    NameRule("CARD", r"card_?(no|num|number)$|(^|_)cc_?(no|num)$|ccnum|(^|_)card$", 0.45),
    NameRule("CARD", _tok("card"), 0.15),
    NameRule("CVV", _tok(r"cvv|cvc|cvv2|security_code"), 0.5),
    NameRule("CARD_EXPIRY", r"expir|exp_date|valid_thru", 0.45),
    NameRule("PHONE", _tok(r"phone|mobile|mob|cell|msisdn|contact_no|phone_no|mobile_no"), 0.45),
    NameRule("EMAIL", _tok(r"e?mail|email_id|email_address"), 0.45),
    NameRule("DOB", _tok(r"dob|birth|date_of_birth|birth_date|birthdate"), 0.5),
    NameRule("ADDRESS", _tok(r"address|addr|street|locality|address_line\d?"), 0.5),
    NameRule("PINCODE", _tok(r"pin_?code|zip|zipcode|postal|postcode"), 0.5),
    NameRule(
        "NAME",
        r"(full|first|last|middle|cust(omer)?|nominee|beneficiary|holder|father|mother|spouse|guardian|payee)_?name"
        r"|^name$",
        0.5,
        exclude=r"branch|bank|merchant|nick|user|file|product|company|scheme|host",
    ),
    NameRule("UPI", _tok(r"upi|vpa|upi_id"), 0.45),
    NameRule("ACCOUNT_NO", r"(acc(oun)?t|acct|a_c)_?(no|num|number)$", 0.5),
    NameRule("IFSC", _tok("ifsc"), 0.45),
    NameRule(
        "AMOUNT",
        _tok(r"balance|salary|income|amount|amt|limit|emi|principal|outstanding|turnover|net_?worth|premium|"
             r"overdraft|credit_limit"),
        0.5,
    ),
    NameRule("SCORE", _tok(r"cibil|credit_score|risk_score"), 0.5),
    NameRule("SCORE", _tok("score"), 0.35),
]


def name_matches(column: str) -> list[NameRule]:
    """Every name rule that fires on a column name; only the strongest per type is kept."""
    best: dict[str, NameRule] = {}
    for rule in NAME_RULES:
        if rule.match(column) and (rule.pii_type not in best or rule.weight > best[rule.pii_type].weight):
            best[rule.pii_type] = rule
    return list(best.values())
