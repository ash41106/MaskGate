"""Value validators for Indian banking PII. Pure functions, no I/O, no ML.

Every validator takes a raw cell value (any type) and returns ``True`` only when the value,
after normalisation, is a well-formed instance of that PII type (checksums included).
"""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import Any

# ---------------------------------------------------------------- checksums

_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def luhn_ok(digits: str) -> bool:
    """Luhn (mod 10) check over a string of digits."""
    if not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(partial: str) -> str:
    """Digit that makes ``partial + digit`` pass Luhn."""
    for d in "0123456789":
        if luhn_ok(partial + d):
            return d
    raise AssertionError("unreachable")


def verhoeff_ok(digits: str) -> bool:
    """Verhoeff check (used by Aadhaar) over a string of digits."""
    if not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(partial: str) -> str:
    """Digit that makes ``partial + digit`` pass Verhoeff."""
    c = 0
    for i, ch in enumerate(reversed(partial)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


# ---------------------------------------------------------------- normalisation

_SEP = re.compile(r"[\s\-./()]")


def text(v: Any) -> str:
    """Cell value as stripped text ('' for None)."""
    return "" if v is None else str(v).strip()


def digits_only(v: Any) -> str:
    """Remove spaces, dashes, dots and brackets; keep the rest."""
    return _SEP.sub("", text(v))


def normalise_phone(v: Any) -> str:
    """Strip separators and an Indian country/trunk prefix (+91, 91, 0)."""
    s = digits_only(v)
    if s.startswith("+91"):
        s = s[3:]
    elif s.startswith("0091"):
        s = s[4:]
    elif len(s) == 12 and s.startswith("91"):
        s = s[2:]
    elif len(s) == 11 and s.startswith("0"):
        s = s[1:]
    return s


# ---------------------------------------------------------------- validators

PAN_RE = re.compile(r"^[A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z]$")
IFSC_RE = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")
PHONE_RE = re.compile(r"^[6-9][0-9]{9}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$")
UPI_RE = re.compile(r"^[A-Za-z0-9._\-]{2,256}@[A-Za-z][A-Za-z0-9]{1,63}$")
EXPIRY_RE = re.compile(r"^(0[1-9]|1[0-2])/?([0-9]{2}|20[0-9]{2})$")
PINCODE_RE = re.compile(r"^[1-9][0-9]{5}$")


def is_card(v: Any) -> bool:
    """13-19 digit number with a known network prefix that passes Luhn."""
    s = digits_only(v)
    return 13 <= len(s) <= 19 and s.isdigit() and s[0] in "23456" and luhn_ok(s)


def is_aadhaar(v: Any) -> bool:
    """12 digits, not starting with 0 or 1, passes Verhoeff."""
    s = digits_only(v)
    return len(s) == 12 and s.isdigit() and s[0] not in "01" and verhoeff_ok(s)


def is_pan(v: Any) -> bool:
    """PAN: AAAPA9999A with a valid 4th-character holder type. Case-insensitive."""
    return bool(PAN_RE.match(text(v).upper()))


def is_ifsc(v: Any) -> bool:
    """IFSC: 4 letters, a zero, 6 alphanumerics."""
    return bool(IFSC_RE.match(text(v).upper()))


LANDLINE_RE = re.compile(r"^0[1-9][0-9]{1,3}[- ][2-9][0-9]{5,7}$")


def is_phone(v: Any) -> bool:
    """Indian mobile number, optionally with +91 / 0 prefix and separators.

    Numbers written in the landline form ``0STD-LOCAL`` (e.g. ``080-23456789``) are not mobiles.
    """
    if LANDLINE_RE.match(text(v)):
        return False
    return bool(PHONE_RE.match(normalise_phone(v)))


def is_email(v: Any) -> bool:
    """Plain email address."""
    return bool(EMAIL_RE.match(text(v)))


def is_upi(v: Any) -> bool:
    """UPI virtual payment address, e.g. ``ravi.k@okbank`` (handle has no dot)."""
    s = text(v)
    return bool(UPI_RE.match(s)) and not is_email(s)


def _as_date(v: Any) -> date | None:
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    s = text(v)
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%Y/%m/%d", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s[:19] if " " in s else s, fmt).date()
        except ValueError:
            continue
    return None


def is_dob(v: Any, today: date | None = None) -> bool:
    """A calendar date that is plausibly a customer's date of birth (age 18-100)."""
    d = _as_date(v)
    if d is None:
        return False
    today = today or date.today()
    age = (today - d).days / 365.25
    return 18 <= age <= 100


def is_card_expiry(v: Any) -> bool:
    """Card expiry such as ``07/29`` or ``07/2029``."""
    return bool(EXPIRY_RE.match(text(v)))


def is_pincode(v: Any) -> bool:
    """Indian 6-digit PIN code."""
    return bool(PINCODE_RE.match(text(v)))


def is_cvv(v: Any) -> bool:
    """3 or 4 digit security code."""
    s = text(v)
    return s.isdigit() and len(s) in (3, 4)


def is_account_no(v: Any) -> bool:
    """9-18 digit bank account number (weak on its own; needs name evidence)."""
    s = digits_only(v)
    return s.isdigit() and 9 <= len(s) <= 18


def is_amount(v: Any) -> bool:
    """Numeric value (weak on its own; needs name evidence)."""
    if isinstance(v, bool):
        return False
    if isinstance(v, (int, float)):
        return True
    try:
        float(text(v))
        return True
    except ValueError:
        return False


_NAME_WORD = re.compile(r"^(?:[A-Z][a-z]+\.?|[A-Z]\.)$")
_ADDR_HINT = re.compile(r"\b(road|rd|street|st|nagar|colony|lane|marg|chowk|sector|block|apt|flat|house|"
                        r"h\.?no|layout|cross|main|circle|ganj|pur|abad|path|vihar)\b", re.I)


def is_person_name(v: Any) -> bool:
    """2-4 capitalised alphabetic words (weak: branch names look like this too)."""
    words = text(v).split()
    return 2 <= len(words) <= 4 and all(_NAME_WORD.match(w) for w in words)


def is_address(v: Any) -> bool:
    """Contains a house/street number and a street-like word or a comma (weak)."""
    s = text(v)
    return bool(re.search(r"\d", s)) and (bool(_ADDR_HINT.search(s)) or "," in s) and len(s) >= 10


def is_score(v: Any) -> bool:
    """Integer in the CIBIL range 300-900 (weak)."""
    try:
        f = float(text(v))
    except ValueError:
        return False
    return f.is_integer() and 300 <= f <= 900


VALIDATORS = {
    "CARD": is_card,
    "AADHAAR": is_aadhaar,
    "PAN": is_pan,
    "IFSC": is_ifsc,
    "PHONE": is_phone,
    "EMAIL": is_email,
    "UPI": is_upi,
    "DOB": is_dob,
    "CARD_EXPIRY": is_card_expiry,
    "PINCODE": is_pincode,
    "CVV": is_cvv,
    "ACCOUNT_NO": is_account_no,
    "AMOUNT": is_amount,
    "SCORE": is_score,
    "NAME": is_person_name,
    "ADDRESS": is_address,
}

CHECK_LABEL = {
    "CARD": "pass Luhn (13-19 digits)",
    "AADHAAR": "pass Verhoeff (12-digit Aadhaar)",
    "PAN": "match the PAN format",
    "IFSC": "match the IFSC format",
    "PHONE": "are Indian mobile numbers",
    "EMAIL": "are email addresses",
    "UPI": "are UPI IDs",
    "DOB": "are plausible birth dates (age 18-100)",
    "CARD_EXPIRY": "look like card expiry MM/YY",
    "PINCODE": "are 6-digit PIN codes",
    "CVV": "are 3-4 digit codes",
    "ACCOUNT_NO": "are 9-18 digit numbers",
    "AMOUNT": "are numeric",
    "SCORE": "are integers in 300-900",
    "NAME": "look like person names",
    "ADDRESS": "look like street addresses",
}

# ---------------------------------------------------------------- free-text scanning

# Patterns used to find PII *inside* free text. Candidates are confirmed with the
# validators above (checksums), so random digit runs are not flagged.
CARD_IN_TEXT = re.compile(r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])")
AADHAAR_IN_TEXT = re.compile(r"(?<![0-9])[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}(?![0-9])")
PAN_IN_TEXT = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{3}[PCHFATBLJGpchfatbljg][A-Za-z][0-9]{4}[A-Za-z](?![A-Za-z0-9])")
PHONE_IN_TEXT = re.compile(r"(?<![0-9])(?:\+91[ -]?|0)?[6-9][0-9]{4}[ -]?[0-9]{5}(?![0-9])")
EMAIL_IN_TEXT = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
UPI_IN_TEXT = re.compile(r"(?<![A-Za-z0-9._\-])[A-Za-z0-9._\-]{2,}@[A-Za-z][A-Za-z0-9]{1,63}"
                         r"(?![A-Za-z0-9@]|\.[A-Za-z0-9])")

TEXT_SCANNERS: list[tuple[str, re.Pattern[str], Any]] = [
    ("CARD", CARD_IN_TEXT, is_card),
    ("AADHAAR", AADHAAR_IN_TEXT, is_aadhaar),
    ("PAN", PAN_IN_TEXT, is_pan),
    ("EMAIL", EMAIL_IN_TEXT, is_email),
    ("UPI", UPI_IN_TEXT, is_upi),
    ("PHONE", PHONE_IN_TEXT, is_phone),
]


def find_pii_in_text(s: Any) -> list[tuple[str, int, int]]:
    """Find embedded PII spans in free text: ``[(pii_type, start, end), ...]``, non-overlapping."""
    t = text(s)
    spans: list[tuple[str, int, int]] = []
    taken: list[tuple[int, int]] = []
    for kind, rx, ok in TEXT_SCANNERS:
        for m in rx.finditer(t):
            a, b = m.span()
            if any(a < y and x < b for x, y in taken):
                continue
            if ok(m.group(0)):
                spans.append((kind, a, b))
                taken.append((a, b))
    return sorted(spans, key=lambda x: x[1])


def redact_pii_in_text(s: Any, placeholder: str = "[{kind}]") -> Any:
    """Replace every embedded PII span with ``[CARD]``, ``[AADHAAR]`` ... Non-strings pass through."""
    if s is None:
        return None
    t = str(s)
    out, last = [], 0
    for kind, a, b in find_pii_in_text(t):
        out.append(t[last:a])
        out.append(placeholder.format(kind=kind))
        last = b
    out.append(t[last:])
    return "".join(out)
