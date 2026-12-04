# MaskGate: progress and handover

This file tracks what is done and what is left. If you are picking up this work, read it first.
Each step lists what was built, how it was verified, and any open issues. All numbers here come from running
the code; anything not yet measured says so.

## Local setup (Windows dev machine)

- Python 3.12 virtualenv in `.venv/` (`python -m venv .venv`, then `.venv/Scripts/pip install -e ".[dev]"`).
- `make` is not installed on Windows, so `tasks.py` mirrors every Makefile target: `python tasks.py demo`.
- Docker ports: PostgreSQL on **55432**, MySQL on **33306** (5432 was already in use on the dev machine).
  Override with `PG_PORT` / `MYSQL_PORT` and the URLs in `.env`.
- Copy `.env.example` to `.env` and set `MASKGATE_HMAC_KEY` to a long random value.

## Steps

| # | Step | Status |
|---|------|--------|
| 1 | Scaffold, Docker Compose, config; both databases start | Done |
| 2 | Schema and generator; seed all three backends | Done |
| 3 | Validators and tagger, with tests | Done |
| 4 | Policy loader and masks, tests per dialect | Done |
| 5 | Lineage, rewriter, guard, with tests | To do |
| 6 | Audit log with tamper test | To do |
| 7 | Gateway, CLI, API, Postman collection | To do |
| 8 | Streamlit UI | To do |
| 9 | Benchmark, report, worked example | To do |
| 10 | README | To do |

## Step log

### Step 1: scaffold (done)
- Added `pyproject.toml`, `docker-compose.yml` (postgres:16, mysql:8.4, both with healthchecks),
  `maskgate/config.py` (DB URLs from env, paths, `KeyProvider` interface), `maskgate/db.py` (engines,
  table checksums), `Makefile`, `tasks.py`, `.env.example`.
- Verified: both containers report `healthy`; connected to SQLite 3.49.1, PostgreSQL 16.16, MySQL 8.4.13.
- Tests: none yet in this step.

### Step 2: schema and generator (done)
- `maskgate/seed/schema.sql`: 9 tables (branches, customers, kyc, accounts, cards, transactions, support_tickets,
  beneficiaries, loans) with FKs on `cust_id` / `account_id`; transpiled per dialect with sqlglot.
- `maskgate/seed/generate.py`: deterministic Faker `en_IN` data. `--seed`, `--rows`, `--backend` or `--url`.
  Luhn-valid cards (4/5/6 prefixes), Verhoeff-valid Aadhaar, PAN with valid holder type, IFSC, +91 phones, UPI IDs.
- Traps: `transactions.ref_no` holds cards; `cards.card_type` is harmless; `customers.customer_uid` is a UUID;
  `txn_reference` (12 digits) always fails Verhoeff; `order_id` (16 digits) always fails Luhn;
  `branches.contact_phone` is a landline; `support_tickets.description` has PII inside sentences (~40% of rows);
  NULLs, spaced/dashed numbers, lowercase PANs.
- `bench/labels.json`: ground truth for all 84 columns, written from the hand-written `LABELS` dict in
  `generate.py` and reviewed by hand (`"hand_checked": true`).
- Seeded with `--seed 42 --rows 100000` on SQLite, PostgreSQL and MySQL. Row counts identical on all three:
  branches 50, customers 2000, kyc 2000, accounts 2574, cards 1805, transactions 100000, support_tickets 3000,
  beneficiaries 4000, loans 800.
- Tests: `tests/test_seed.py`, 10 passed. One initial failure was real: STD landlines such as `080-6xxxxxxx`
  normalise to a mobile-looking number. Fixed in the validator (explicit `0STD-LOCAL` form is not a mobile);
  the test was not changed.

### Step 3: validators and tagger (done)
- `maskgate/tagger/validators.py`: Luhn, Verhoeff, Aadhaar, PAN, IFSC, Indian mobile (rejects `0STD-LOCAL`
  landlines), email, UPI, DOB, card expiry, PIN code, CVV, account no, amount; plus free-text PII finders
  (`find_pii_in_text`, `redact_pii_in_text`) that confirm every candidate with the checksum validators.
- `maskgate/tagger/rules.py`: weighted column-name rules (max weight 0.5) and the PII type -> tag mapping.
- `maskgate/tagger/tagger.py`: noisy-OR of name and value evidence; name evidence is discarded when sampled
  values contradict it (`customer_uid`, `card_type`, `contact_phone`). Columns with no values are tagged on a
  strong name match at capped confidence (fail-safe). Output: `results/tags.json` (never the DB).
- `python -m maskgate.tagger --backend postgres` prints the rich table.
- Measured: 84/84 columns tagged correctly on SQLite, PostgreSQL and MySQL against `bench/labels.json`.
  Caveat: we wrote both the generator and the rules, so this score is optimistic. The benchmark (step 9) will also
  run a held-out check with obfuscated column names, and the real test is the organisers' database.
- Tests: 56 passed (`test_validators.py`, `test_tagger.py`, `test_seed.py`).
  Failures found and fixed on the way: UPI at the end of a sentence was not redacted (regex bug); one invented
  RuPay test number was not Luhn-valid (fixture replaced with a computed valid number); empty sensitive-named
  columns were tagged PUBLIC (now tagged at capped confidence; the test was made stricter, not weaker);
  a float rounding error at the threshold.

### Step 4: policy and masks (done)
- `policy.yaml`: roles support / analyst / auditor / dba; rules per tag and PII type, written for non-programmers.
  Notable choices: CVV is redacted even for DBAs; support sees customer names raw (needed to serve them) but card
  numbers only as `4111-XXXX-XXXX-1111`; analysts get HMAC tokens, amount buckets, credit-score bands and birth year.
- `maskgate/policy.py`: validates at load and fails loudly on unknown roles, actions or tags, or on a mapping that
  misses a role. Untagged columns get `default_action: redact` (fail closed). `strictest()` ranks actions.
- `maskgate/rewriter/masks.py`: SQL templates per dialect for raw, redact, partial_card, last4, partial,
  partial_email, year_only, hmac, bucket, bucket_score, redact_pii and null, returned as sqlglot ASTs.
  - HMAC-SHA256 runs inside PostgreSQL (`sha256()`, no extension) and MySQL (`SHA2`) as
    `H(k^opad || H(k^ipad || m))`. **The key pads are bound parameters**, never literals; `display_sql()` shows
    `:mg_ipad` / `:mg_opad` so the UI and the audit log never contain key material.
  - SQLite has no SHA-256, so `MG_HMAC` and `MG_REDACT_PII` are Python UDFs registered on each connection
    (`db.py`). This differs from the brief's "apply HMAC in Python after fetching": with a UDF the hash is still
    computed inside the query, so it composes with subqueries and CTEs like the other dialects.
  - Free-text redaction in SQL is conservative (`REGEXP_REPLACE`): any 10-19 digit run, PAN-shaped token or
    `x@y` is replaced. It over-redacts on purpose (e.g. 12-digit ticket references). The tagger's checksum-exact
    finder is used only for detection.
- Tests: `tests/test_policy_masks.py` 51 passed. Every action is executed **inside each database** (SQLite,
  PostgreSQL, MySQL) and compared with the Python reference. Full suite: 107 passed.
