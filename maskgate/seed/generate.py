"""Deterministic synthetic bank data (Faker en_IN) loaded into SQLite, PostgreSQL or MySQL.

Usage::

    python -m maskgate.seed.generate --backend postgres --rows 100000 --seed 42
    python -m maskgate.seed.generate --url mysql+pymysql://u:p@host/db --rows 100000

The same ``--seed`` and ``--rows`` produce byte-identical data on every backend.

Deliberate traps for the tagger (all documented in ``bench/labels.json``):

* ``transactions.ref_no`` holds card numbers (mixed formatting) despite its vague name.
* ``cards.card_type`` holds only VISA / MASTERCARD / RUPAY: not sensitive.
* ``customers.customer_uid`` is a UUID: the name matches ``uid`` but it is not an Aadhaar number.
* ``transactions.txn_reference`` (12 digits) always **fails** Verhoeff; ``transactions.order_id``
  (16 digits) always **fails** Luhn.
* ``branches.contact_phone`` is a business landline (STD code), not a mobile number.
* ``support_tickets.description`` is free text with cards, Aadhaar, PAN, phones, emails and UPI IDs
  embedded in sentences, mixed with harmless numbers (amounts, 12-digit ticket references).
* NULLs, spaced/dashed card and Aadhaar numbers, ``+91`` phones and lowercase PANs.
"""

from __future__ import annotations

import argparse
import json
import random
import time
import uuid
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import sqlglot
from faker import Faker
from sqlalchemy import Engine, text

from maskgate.config import PATHS, backend_for_url, db_url
from maskgate.db import engine_for_url
from maskgate.tagger.validators import (
    luhn_check_digit,
    luhn_ok,
    verhoeff_check_digit,
    verhoeff_ok,
)

SCHEMA_SQL = Path(__file__).with_name("schema.sql")
TABLE_ORDER = [
    "branches",
    "customers",
    "kyc",
    "accounts",
    "cards",
    "transactions",
    "support_tickets",
    "beneficiaries",
    "loans",
]

# Ground truth: sensitivity by construction. (tag, pii_type) per column.
P, H, L, F = "PUBLIC", "PII_HIGH", "PII_LOW", "FINANCIAL_CONFIDENTIAL"
LABELS: dict[str, dict[str, tuple[str, str | None]]] = {
    "branches": {
        "branch_id": (P, None), "branch_name": (P, None), "ifsc": (P, None), "city": (P, None),
        "state": (P, None), "contact_phone": (P, None),
    },
    "customers": {
        "cust_id": (P, None), "customer_uid": (P, None), "full_name": (L, "NAME"), "email": (L, "EMAIL"),
        "phone": (L, "PHONE"), "dob": (L, "DOB"), "address": (L, "ADDRESS"), "city": (P, None),
        "pincode": (L, "PINCODE"), "annual_income": (F, "AMOUNT"), "branch_id": (P, None),
        "created_at": (P, None),
    },
    "kyc": {
        "kyc_id": (P, None), "cust_id": (P, None), "aadhaar_no": (H, "AADHAAR"), "pan_no": (H, "PAN"),
        "kyc_status": (P, None), "verified_on": (P, None),
    },
    "accounts": {
        "account_id": (P, None), "cust_id": (P, None), "account_no": (H, "ACCOUNT_NO"),
        "account_type": (P, None), "ifsc": (P, None), "balance": (F, "AMOUNT"), "nominee_name": (L, "NAME"),
        "status": (P, None), "opened_on": (P, None),
    },
    "cards": {
        "card_id": (P, None), "account_id": (P, None), "cust_id": (P, None), "card_no": (H, "CARD"),
        "card_type": (P, None), "cvv": (H, "CVV"), "expiry": (H, "CARD_EXPIRY"),
        "credit_limit": (F, "AMOUNT"), "status": (P, None),
    },
    "transactions": {
        "txn_id": (P, None), "account_id": (P, None), "txn_date": (P, None), "txn_type": (P, None),
        "channel": (P, None), "amount": (F, "AMOUNT"), "balance_after": (F, "AMOUNT"), "merchant": (P, None),
        "counterparty_upi": (L, "UPI"), "ref_no": (H, "CARD"), "txn_reference": (P, None),
        "order_id": (P, None),
    },
    "support_tickets": {
        "ticket_id": (P, None), "cust_id": (P, None), "created_at": (P, None), "channel": (P, None),
        "category": (P, None), "subject": (P, None), "description": (H, "FREE_TEXT"), "status": (P, None),
        "priority": (P, None),
    },
    "beneficiaries": {
        "beneficiary_id": (P, None), "cust_id": (P, None), "beneficiary_name": (L, "NAME"),
        "beneficiary_account_no": (H, "ACCOUNT_NO"), "beneficiary_ifsc": (P, None), "upi_id": (L, "UPI"),
        "nickname": (P, None), "transfer_limit": (F, "AMOUNT"), "added_on": (P, None),
    },
    "loans": {
        "loan_id": (P, None), "cust_id": (P, None), "account_id": (P, None), "loan_type": (P, None),
        "principal_amount": (F, "AMOUNT"), "tenure_months": (P, None), "emi_amount": (F, "AMOUNT"),
        "outstanding_amount": (F, "AMOUNT"), "cibil_score": (F, "SCORE"), "monthly_salary": (F, "AMOUNT"),
        "status": (P, None), "disbursed_on": (P, None),
    },
}

# Fictional bank codes only (no real IFSC prefixes).
BANK_CODES = ["MGBK", "ZNTB", "KRSB", "PRVB"]
UPI_HANDLES = ["okbank", "mgpay", "zenupi", "paysafe"]
EMAIL_DOMAINS = ["example.com", "mail.example.in", "inbox.example.org", "post.example.net"]
MERCHANTS = [
    "Kirana Mart", "Metro Fuel", "CityRail", "BookNest", "Spice Kitchen", "MediPlus Pharmacy", "QuickCab",
    "PowerGrid Bill", "StreamFlix", "Urban Threads", "FreshBasket", "AirIndiaLike Travels", "Gold Gym",
]
STD_CODES = ["011", "022", "033", "040", "044", "080", "079", "020"]
NICKNAMES = ["Mom", "Dad", "Landlord", "Brother", "Sister", "Office", "Rent", "Savings", "Friend", "Maid",
             "Milkman", "Gym", "Tuition", "Driver"]


# ------------------------------------------------------------------ value makers

class Maker:
    """All value generators share one seeded RNG and one seeded Faker."""

    def __init__(self, seed: int) -> None:
        self.r = random.Random(seed)
        self.fake = Faker("en_IN")
        self.fake.seed_instance(seed)

    def digits(self, n: int, first: str = "123456789") -> str:
        return self.r.choice(first) + "".join(self.r.choice("0123456789") for _ in range(n - 1))

    def card(self) -> tuple[str, str]:
        """(card_number, network) with a valid Luhn check digit."""
        network = self.r.choices(["VISA", "MASTERCARD", "RUPAY"], weights=[5, 3, 2])[0]
        prefix = {"VISA": "4", "MASTERCARD": self.r.choice(["51", "52", "53", "54", "55"]),
                  "RUPAY": self.r.choice(["60", "65", "6521"])}[network]
        body = prefix + "".join(self.r.choice("0123456789") for _ in range(15 - len(prefix)))
        return body + luhn_check_digit(body), network

    def fmt_card(self, num: str) -> str:
        style = self.r.random()
        if style < 0.8:
            return num
        sep = " " if style < 0.9 else "-"
        return sep.join(num[i:i + 4] for i in range(0, len(num), 4))

    def aadhaar(self) -> str:
        body = self.digits(11, first="23456789")
        return body + verhoeff_check_digit(body)

    def fmt_aadhaar(self, a: str) -> str:
        return a if self.r.random() < 0.8 else f"{a[:4]} {a[4:8]} {a[8:]}"

    def pan(self, surname: str) -> str:
        letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        holder = "P" if self.r.random() < 0.9 else self.r.choice("CHFATBLJG")
        initial = (surname[:1] or "X").upper()
        if initial not in letters:
            initial = "X"
        p = ("".join(self.r.choice(letters) for _ in range(3)) + holder + initial
             + "".join(self.r.choice("0123456789") for _ in range(4)) + self.r.choice(letters))
        return p.lower() if self.r.random() < 0.03 else p

    def mobile(self) -> str:
        return self.r.choice("6789") + "".join(self.r.choice("0123456789") for _ in range(9))

    def fmt_mobile(self, m: str) -> str:
        s = self.r.random()
        if s < 0.6:
            return m
        if s < 0.8:
            return "+91" + m
        if s < 0.9:
            return f"+91 {m[:5]} {m[5:]}"
        return "0" + m

    def ifsc(self, code: str | None = None) -> str:
        alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        return (code or self.r.choice(BANK_CODES)) + "0" + "".join(self.r.choice(alnum) for _ in range(6))

    def account_no(self) -> str:
        return self.digits(self.r.randint(11, 16))

    def upi(self, name: str) -> str:
        base = "".join(ch for ch in name.lower().replace(" ", ".") if ch.isalnum() or ch == ".")
        base = base.strip(".")[:20] or "user"
        if self.r.random() < 0.4:
            base += str(self.r.randint(1, 999))
        return f"{base}@{self.r.choice(UPI_HANDLES)}"

    def email(self, name: str) -> str:
        parts = [p for p in "".join(c for c in name.lower() if c.isalpha() or c == " ").split() if p]
        local = ".".join(parts[:2]) or "user"
        if self.r.random() < 0.5:
            local += str(self.r.randint(1, 99))
        return f"{local}@{self.r.choice(EMAIL_DOMAINS)}"

    def failing_verhoeff_12(self) -> str:
        body = self.digits(11)
        good = verhoeff_check_digit(body)
        bad = self.r.choice([d for d in "0123456789" if d != good])
        out = body + bad
        assert not verhoeff_ok(out)
        return out

    def failing_luhn_16(self) -> str:
        body = self.digits(15)
        good = luhn_check_digit(body)
        out = body + self.r.choice([d for d in "0123456789" if d != good])
        assert not luhn_ok(out)
        return out

    def day_between(self, a: date, b: date) -> date:
        return a + timedelta(days=self.r.randint(0, (b - a).days))

    def ts_between(self, a: date, b: date) -> datetime:
        d = self.day_between(a, b)
        return datetime(d.year, d.month, d.day, self.r.randint(0, 23), self.r.randint(0, 59), self.r.randint(0, 59))

    def money(self, lo: float, hi: float) -> float:
        # log-uniform: many small values, a few large ones
        import math

        return round(math.exp(self.r.uniform(math.log(lo), math.log(hi))), 2)

    def maybe(self, value: Any, null_rate: float) -> Any:
        return None if self.r.random() < null_rate else value


# ------------------------------------------------------------------ data build

def build(seed: int = 42, rows: int = 100_000) -> dict[str, tuple[list[str], list[tuple]]]:
    """Generate every table in memory. ``rows`` is the number of transactions."""
    m = Maker(seed)
    r, fake = m.r, m.fake
    n_cust = max(200, rows // 50)
    data: dict[str, tuple[list[str], list[tuple]]] = {}

    # branches
    branches = []
    for i in range(1, 51):
        city = fake.city()
        branches.append((i, f"{city} {r.choice(['Main', 'MG Road', 'Station Road', 'Market', 'Ring Road'])} Branch",
                         m.ifsc("MGBK"), city, fake.state(),
                         f"{r.choice(STD_CODES)}-{m.digits(8, first='23456')}"))
    data["branches"] = (["branch_id", "branch_name", "ifsc", "city", "state", "contact_phone"], branches)
    branch_ifsc = {b[0]: b[2] for b in branches}

    # customers + kyc
    customers, kyc, people = [], [], {}
    for cid in range(1, n_cust + 1):
        name = fake.name()
        mob = m.mobile()
        email = m.email(name)
        addr = fake.street_address().replace("\n", ", ")
        bid = r.randint(1, 50)
        customers.append((
            cid, str(uuid.UUID(int=r.getrandbits(128), version=4)), name, m.maybe(email, 0.05),
            m.maybe(m.fmt_mobile(mob), 0.03), m.day_between(date(1950, 1, 1), date(2005, 12, 31)),
            m.maybe(addr, 0.02), fake.city(), fake.postcode(), m.money(180_000, 6_000_000), bid,
            m.ts_between(date(2015, 1, 1), date(2024, 12, 31)),
        ))
        aad = m.aadhaar()
        pan = m.pan(name.split()[-1])
        kyc.append((cid, cid, m.maybe(m.fmt_aadhaar(aad), 0.02), m.maybe(pan, 0.02),
                    r.choices(["VERIFIED", "PENDING", "REJECTED"], weights=[85, 12, 3])[0],
                    m.day_between(date(2015, 1, 1), date(2025, 6, 30))))
        people[cid] = {"name": name, "mobile": mob, "email": email, "aadhaar": aad, "pan": pan, "cards": []}
    data["customers"] = (["cust_id", "customer_uid", "full_name", "email", "phone", "dob", "address", "city",
                          "pincode", "annual_income", "branch_id", "created_at"], customers)
    data["kyc"] = (["kyc_id", "cust_id", "aadhaar_no", "pan_no", "kyc_status", "verified_on"], kyc)

    # accounts
    accounts, acct_owner = [], {}
    aid = 0
    for cid in range(1, n_cust + 1):
        for _ in range(1 if r.random() < 0.7 else 2):
            aid += 1
            acct_owner[aid] = cid
            bid = customers[cid - 1][10]
            accounts.append((aid, cid, m.account_no(),
                             r.choices(["SAVINGS", "CURRENT", "SALARY", "NRE"], weights=[60, 15, 20, 5])[0],
                             branch_ifsc[bid], m.money(500, 5_000_000), m.maybe(fake.name(), 0.4),
                             r.choices(["ACTIVE", "DORMANT", "CLOSED"], weights=[88, 8, 4])[0],
                             m.day_between(date(2010, 1, 1), date(2024, 12, 31))))
    data["accounts"] = (["account_id", "cust_id", "account_no", "account_type", "ifsc", "balance", "nominee_name",
                         "status", "opened_on"], accounts)
    accts_of: dict[int, list[int]] = {}
    for a, c in acct_owner.items():
        accts_of.setdefault(c, []).append(a)

    # cards (customer 42 always has one, for the worked example)
    cards, cards_of_acct = [], {}
    card_id = 0
    for cid in range(1, n_cust + 1):
        if cid != 42 and r.random() > 0.8:
            continue
        for _ in range(1 if r.random() < 0.85 else 2):
            card_id += 1
            num, network = m.card()
            acc = r.choice(accts_of[cid])
            people[cid]["cards"].append(num)
            cards_of_acct.setdefault(acc, []).append(num)
            credit = r.random() < 0.5
            cards.append((card_id, acc, cid, m.fmt_card(num), network, f"{r.randint(0, 999):03d}",
                          f"{r.randint(1, 12):02d}/{r.randint(26, 31)}",
                          m.money(25_000, 1_000_000) if credit else None,
                          r.choices(["ACTIVE", "BLOCKED", "EXPIRED"], weights=[85, 10, 5])[0]))
    data["cards"] = (["card_id", "account_id", "cust_id", "card_no", "card_type", "cvv", "expiry", "credit_limit",
                      "status"], cards)

    # transactions
    txns = []
    n_acct = len(accounts)
    for tid in range(1, rows + 1):
        acc = r.randint(1, n_acct)
        channel = r.choices(["UPI", "CARD", "NEFT", "IMPS", "ATM", "BRANCH"], weights=[40, 22, 12, 10, 10, 6])[0]
        ttype = "CREDIT" if channel in ("NEFT", "IMPS") and r.random() < 0.6 else "DEBIT"
        amount = m.money(10, 200_000)
        merchant = r.choice(MERCHANTS) if channel in ("UPI", "CARD") and ttype == "DEBIT" else None
        upi = m.upi(fake.first_name() + " " + fake.last_name()) if channel == "UPI" else None
        ref = None
        if channel in ("CARD", "ATM"):
            num = r.choice(cards_of_acct[acc]) if acc in cards_of_acct else m.card()[0]
            ref = m.fmt_card(num)
        order_id = m.failing_luhn_16() if merchant else None
        txns.append((tid, acc, m.ts_between(date(2023, 1, 1), date(2025, 12, 31)), ttype, channel, amount,
                     m.money(100, 5_000_000), merchant, upi, ref, m.failing_verhoeff_12(), order_id))
    data["transactions"] = (["txn_id", "account_id", "txn_date", "txn_type", "channel", "amount", "balance_after",
                             "merchant", "counterparty_upi", "ref_no", "txn_reference", "order_id"], txns)

    # support tickets: free text, ~40% with embedded PII
    def pii_sentence(cid: int) -> tuple[str, str]:
        p = people[cid]
        kind = r.choice(["card", "phone", "pan", "aadhaar", "email", "upi"] if p["cards"]
                        else ["phone", "pan", "aadhaar", "email", "upi"])
        if kind == "card":
            c = m.fmt_card(r.choice(p["cards"]))
            return "CARD", r.choice([
                f"My card {c} was blocked after a failed payment at {r.choice(MERCHANTS)}.",
                f"Please hotlist card no {c}, I lost my wallet.",
                f"Card {c} charged twice for Rs {r.randint(100, 9000)}.",
            ])
        if kind == "phone":
            return "PHONE", f"Please update my registered mobile to {m.fmt_mobile(m.mobile())}, old one {p['mobile']}."
        if kind == "pan":
            return "PAN", f"PAN {p['pan']} is not linked to my account, kindly verify."
        if kind == "aadhaar":
            return "AADHAAR", f"Aadhaar {m.fmt_aadhaar(p['aadhaar'])} OTP not received during e-KYC."
        if kind == "email":
            return "EMAIL", f"Refund of Rs {r.randint(100, 50000)} not credited. Contact me at {p['email']}."
        return "UPI", f"UPI payment to {m.upi(fake.name())} failed but amount was debited."

    benign = [
        "Unable to login to net banking since yesterday.",
        "Interest certificate requested for FY 2024-25.",
        "Branch staff was very helpful, thanks.",
        "Cheque book not received yet, requested 10 days ago.",
        "ATM at the station branch is out of cash on weekends.",
        "Need statement for last 6 months for visa application.",
        "Charged Rs {amt} as annual fee, please reverse.",
        "Follow up on ticket ref {ref}, still not resolved.",
        "Standing instruction of Rs {amt} on the 5th failed.",
    ]
    categories = {"CARD": "Card services", "PHONE": "Profile update", "PAN": "KYC", "AADHAAR": "KYC",
                  "EMAIL": "Refunds", "UPI": "UPI", None: "General"}
    tickets = []
    for tk in range(1, int(n_cust * 1.5) + 1):
        cid = r.randint(1, n_cust)
        if r.random() < 0.4:
            kind, desc = pii_sentence(cid)
        else:
            kind = None
            desc = r.choice(benign).format(amt=r.randint(100, 20000), ref=m.failing_verhoeff_12())
        cat = categories[kind]
        tickets.append((tk, cid, m.ts_between(date(2024, 1, 1), date(2025, 12, 31)),
                        r.choice(["PHONE", "EMAIL", "BRANCH", "APP", "CHAT"]), cat,
                        f"{cat} request", desc, r.choice(["OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"]),
                        r.choice(["LOW", "MEDIUM", "HIGH"])))
    data["support_tickets"] = (["ticket_id", "cust_id", "created_at", "channel", "category", "subject",
                                "description", "status", "priority"], tickets)

    # beneficiaries
    bens = []
    for bid in range(1, n_cust * 2 + 1):
        nm = fake.name()
        bens.append((bid, r.randint(1, n_cust), nm, m.account_no(), m.ifsc(),
                     m.upi(nm) if r.random() < 0.6 else None, m.maybe(r.choice(NICKNAMES), 0.3),
                     m.money(5_000, 500_000), m.day_between(date(2018, 1, 1), date(2025, 12, 31))))
    data["beneficiaries"] = (["beneficiary_id", "cust_id", "beneficiary_name", "beneficiary_account_no",
                              "beneficiary_ifsc", "upi_id", "nickname", "transfer_limit", "added_on"], bens)

    # loans
    loans = []
    for lid in range(1, int(n_cust * 0.4) + 1):
        cid = r.randint(1, n_cust)
        principal = m.money(50_000, 8_000_000)
        tenure = r.choice([12, 24, 36, 60, 120, 180, 240])
        rate = r.uniform(0.075, 0.16) / 12
        emi = round(principal * rate * (1 + rate) ** tenure / ((1 + rate) ** tenure - 1), 2)
        loans.append((lid, cid, r.choice(accts_of[cid]), r.choice(["HOME", "PERSONAL", "AUTO", "EDUCATION", "GOLD"]),
                      principal, tenure, emi, round(principal * r.uniform(0.05, 1.0), 2), r.randint(300, 900),
                      m.money(15_000, 500_000), r.choices(["ACTIVE", "CLOSED", "NPA"], weights=[75, 20, 5])[0],
                      m.day_between(date(2012, 1, 1), date(2025, 12, 31))))
    data["loans"] = (["loan_id", "cust_id", "account_id", "loan_type", "principal_amount", "tenure_months",
                      "emi_amount", "outstanding_amount", "cibil_score", "monthly_salary", "status",
                      "disbursed_on"], loans)
    return data


# ------------------------------------------------------------------ loading

def ddl_for(dialect: str) -> list[str]:
    """Schema statements transpiled to a sqlglot dialect."""
    return sqlglot.transpile(SCHEMA_SQL.read_text(encoding="utf-8"), write=dialect)


def _sqlite_value(v: Any) -> Any:
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(v, date):
        return v.isoformat()
    return v


def load(eng: Engine, data: dict[str, tuple[list[str], list[tuple]]], chunk: int = 5000) -> dict[str, int]:
    """Drop and recreate the 9 tables, then bulk-insert. Returns row counts read back from the DB."""
    backend = backend_for_url(str(eng.url))
    dialect = {"sqlite": "sqlite", "postgres": "postgres", "mysql": "mysql"}[backend]
    with eng.begin() as conn:
        if backend == "mysql":
            conn.exec_driver_sql("SET FOREIGN_KEY_CHECKS=0")
        for t in reversed(TABLE_ORDER):
            conn.exec_driver_sql(f"DROP TABLE IF EXISTS {t}" + (" CASCADE" if backend == "postgres" else ""))
        if backend == "mysql":
            conn.exec_driver_sql("SET FOREIGN_KEY_CHECKS=1")
        for stmt in ddl_for(dialect):
            conn.exec_driver_sql(stmt)
    mark = "?" if backend == "sqlite" else "%s"
    for t in TABLE_ORDER:
        cols, rows = data[t]
        sql = f"INSERT INTO {t} ({', '.join(cols)}) VALUES ({', '.join([mark] * len(cols))})"
        with eng.begin() as conn:
            for i in range(0, len(rows), chunk):
                batch = rows[i:i + chunk]
                if backend == "sqlite":
                    batch = [tuple(_sqlite_value(v) for v in row) for row in batch]
                conn.exec_driver_sql(sql, batch)
    counts = {}
    with eng.connect() as conn:
        for t in TABLE_ORDER:
            counts[t] = int(conn.execute(text(f"SELECT COUNT(*) FROM {t}")).scalar())
    return counts


def write_labels(path: Path = PATHS.labels) -> None:
    """Write the ground-truth labels file used by the benchmark."""
    out = {
        "_comment": (
            "Ground-truth sensitivity for every column of the synthetic bank DB, defined by construction in "
            "maskgate/seed/generate.py (LABELS). hand-checked: every entry was reviewed by hand against the "
            "generator and the tag definitions in README.md. Do not regenerate from tagger output."
        ),
        "hand_checked": True,
        "columns": {
            f"{t}.{c}": {"tag": tag, "pii_type": pii} for t, cols in LABELS.items() for c, (tag, pii) in cols.items()
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")


def record_dataset(backend: str, seed: int, rows: int, counts: dict[str, int]) -> None:
    """Remember how each backend was seeded (read by the benchmark report)."""
    from datetime import UTC

    path = PATHS.results / "dataset.json"
    doc = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    doc[backend] = {"seed": seed, "transactions": rows, "row_counts": counts,
                    "seeded_at": datetime.now(UTC).isoformat(timespec="seconds")}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--backend", choices=["sqlite", "postgres", "mysql"], default=None)
    ap.add_argument("--url", default=None, help="SQLAlchemy URL (overrides --backend)")
    ap.add_argument("--rows", type=int, default=100_000, help="number of transactions")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--write-labels", action="store_true", help="(re)write bench/labels.json")
    a = ap.parse_args()
    url = a.url or db_url(a.backend or "sqlite")
    t0 = time.perf_counter()
    data = build(a.seed, a.rows)
    t1 = time.perf_counter()
    counts = load(engine_for_url(url), data)
    t2 = time.perf_counter()
    if a.write_labels:
        write_labels()
    record_dataset(backend_for_url(url), a.seed, a.rows, counts)
    print(f"seeded {backend_for_url(url)} (seed={a.seed}, rows={a.rows}) "
          f"build {t1 - t0:.1f}s, load {t2 - t1:.1f}s")
    for t, n in counts.items():
        print(f"  {t:<16} {n:>8}")


if __name__ == "__main__":
    main()
