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
| 5 | Lineage, rewriter, guard, with tests | Done |
| 6 | Audit log with tamper test | Done |
| 7 | Gateway, CLI, API, Postman collection | Done |
| 8 | Streamlit UI | Done |
| 9 | Benchmark, report, worked example | Done |
| 10 | README | Done |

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

### Step 5: lineage, rewriter, leak guard (done)
- `rewriter/guard.py`: single statement only; root must be SELECT / UNION / INTERSECT / EXCEPT; the whole tree is
  walked for DML/DDL/CALL/SET/PRAGMA/locks/bind parameters (catches `WITH d AS (DELETE ...)`), `SELECT INTO` and
  `FOR UPDATE`. Function denylist (file access, sleep, settings, SQL-string executors such as `query_to_xml`,
  `row_to_json`) plus an allow-list for functions sqlglot does not model. Unknown tables, table functions and
  schema-qualified tables (e.g. `sqlite_master`, `information_schema.*`) are refused. **Whole-row references**
  (PostgreSQL `SELECT c FROM cards c`, `row_to_json(c)`, `(c).card_no`) are refused: sqlglot qualifies them
  without error, so this needed an explicit check (`exp.TableColumn`).
- `rewriter/lineage.py`: resolves every column to base `(table, column)` pairs through aliases, CTEs, derived
  tables, UNION branches (by position) and correlated subqueries; `COUNT(col)` arguments are ignored.
- `rewriter/rewrite.py`: parse -> qualify (`SELECT *` expansion) -> table checks -> lineage -> guard -> **mask at
  source** -> **strictest wins** wrapping. Hidden columns may not appear in WHERE / JOIN ON / GROUP BY / HAVING /
  ORDER BY (incl. ordinals and aliases) / window functions / FILTER, or under MIN/MAX/SUM/AVG/GROUP_CONCAT/
  STRING_AGG/ARRAY_AGG; COUNT is allowed. Two deliberate refinements:
  - `IS [NOT] NULL` on a hidden column is allowed (masks keep NULLs, so it reveals nothing new).
  - GROUP BY on a column whose action is `bucket` / `bucket_score` / `year_only` is rewritten to group by the
    masked value (this is how "analysts can still aggregate"). Hashed and redacted columns stay refused in GROUP BY.
  - MySQL column names are lower-cased before qualification (MySQL columns are case-insensitive).
- Any exception anywhere -> refusal; the original SQL is never passed through.
- Verified by hand: the customer-42 join returns identical masked rows on SQLite, PostgreSQL and MySQL for all
  four roles, with identical HMAC tokens across backends.
- Tests: `tests/test_rewriter.py` (lineage, executed masking with a raw-value scan, guard refusals, fail-closed,
  untagged columns, key material). Full suite: 208 passed.
  Fixed on the way: sqlglot 30 renamed `Scope.union_scopes` to `set_operation_scopes`; a test expectation for
  correlated-subquery lineage was wrong (lineage correctly includes the correlation keys).

### Step 6: audit log (done)
- `maskgate/audit.py`: append-only JSONL; `entry_hash = SHA-256(prev_hash + canonical JSON)`, genesis = 64 zeros.
  Stores a SHA-256 of the user's SQL (not the SQL itself, which may contain PII literals), the rewritten SQL,
  per-column decisions, row count and outcome. `verify()` walks the chain and reports the first broken line
  and why (edited / deleted or reordered / not JSON). `AuditSink` is an interface (S3 Object Lock later).
- Cross-process safe: an exclusively created lock file plus an in-process lock.
- Tests: `tests/test_audit.py` 7 passed: an edit in a **copy** of the file is caught at the right line while the
  original still verifies; an edit with a recomputed hash is still caught (next link breaks); deletion is caught;
  100 threaded appends and 80 appends from 4 separate processes keep a valid chain. Full suite: 215 passed.
  Found on the way: on Windows a lock file being deleted raises `PermissionError` (not `FileExistsError`), which
  lost appends under contention. The chain stayed valid but entries were dropped; fixed by retrying.

### Step 7: gateway, CLI, API, Postman (done)
- `maskgate/gateway.py`: rewrite -> bind (HMAC pads as parameters) -> execute on a **read-only session** ->
  audit every outcome (ok / refused / error). Reports rewrite time and DB time separately. Max 1000 rows.
- `db.readonly_engine()`: PostgreSQL `default_transaction_read_only` + `statement_timeout`; MySQL
  `SESSION TRANSACTION READ ONLY` + `max_execution_time`; SQLite `PRAGMA query_only`. Verified that a DELETE is
  rejected by the database itself on all three (defence in depth behind the rewriter).
- `maskgate/auth.py`: `AuthProvider` interface; `DemoHeaderAuth` reads `X-Role` / `X-User` (demo only).
- `maskgate/cli.py` (Typer): `tag`, `query`, `audit verify`, `audit tail`, `checksum`, `bench`, `roles`.
- `maskgate/api.py` (FastAPI): `POST /query` (403 when refused, 401 without a valid role, 502 on DB error),
  `GET /tags`, `GET /audit?limit=`, `GET /audit/verify`, `GET /health`.
- `postman/maskgate.postman_collection.json` (built by `postman/build_collection.py`): health, tags, one query per
  role, 3 attacks, audit, verify. `postman/run_collection.py` replays it: **11/11 passed on PostgreSQL, MySQL and
  SQLite** against a live uvicorn server.
- Tests: `tests/test_gateway_api_cli.py` 12 passed (four roles per backend, refusals audited, raw-table checksums
  unchanged, read-only sessions, API status codes, CLI). Full suite: 227 passed.
- Dependency issue found: `opentelemetry-api` 1.46.0 breaks FastAPI 0.165.1 (every request raised a TypeError in
  FastAPI's telemetry). Pinned `opentelemetry-api<1.46` in `pyproject.toml`.

### Step 8: Streamlit UI (done)
- `ui/app.py` + `.streamlit/config.toml` (light theme). Sidebar: backend (only seeded ones), 9 preset queries
  (join for customer 42, simple, `SELECT *`, alias + SUBSTR trick, CTE, analyst aggregate by score band, free
  text, two attacks), editable SQL, "Run for all four roles".
- Role view: a **"Same record, four roles"** comparison table (field x role) and four colour-coded role cards
  (support blue, analyst violet, auditor amber, dba slate). Masked cells are tinted by family (hidden / partial /
  HMAC token / generalised) with a legend. Each card has an expander with the rewritten SQL and the decision table.
  First version showed 10-column results in narrow cards (only 3 fields visible); fixed with the comparison table
  and transposed cards for results of 3 rows or fewer.
- Tabs: Tagging (counts, agreement with ground truth, confidence bars, evidence), Attacks (live red-team run:
  passed / blocked / masked / leaks), Audit (latest 50 + Verify chain), Proof (raw table checksums: session
  baseline vs re-check).
- Pulled forward from step 9 because the Attacks tab needs them: `bench/attacks.yaml` (60 attacks, 52-56 apply per
  backend) and `maskgate/redteam.py` (runner + raw-value leak scanner).
  - Scanner fixes found on the way: CVV `005` was normalised to `5` and matched ids and counts (false positives);
    numbers and scores are now only matched in columns with sensitive lineage, and text values as text.
    HMAC tokens such as `..e5..` overflowed `Decimal`.
  - LATERAL subqueries failed closed (refused) because lineage did not step through sqlglot's UDTF scope; fixed.
  - Positive control test: the scanner flags raw card / PAN / CVV / balance values read straight from the DB.
- Red-team (run live in the UI, PostgreSQL): 56/56 passed, 32 blocked, 24 ran masked, 0 leaks.
- `bench/screenshots.py` (Playwright + Chromium) saves `results/screenshots/*.png`; `tests/test_ui.py` runs the
  app headlessly with Streamlit's AppTest. Full suite: 233 passed.
- Run: `python tasks.py ui` (or `streamlit run ui/app.py`).

### Step 9: benchmark, report, worked example (done)
- `bench/run_bench.py` writes `results/metrics.json` + `results/report.md` (and `results/bench_audit.jsonl`,
  gitignored). Options: `--backends sqlite,postgres`, `--latency-n 1000`, `--skip-tests`, `--render-only`
  (re-renders the report from the existing metrics.json, measures nothing). The full run takes ~10 min on this laptop.
  - Tagging P/R/F1 per tag + sensitive-vs-public, and a held-out run with every column renamed `col_<n>`.
  - Red team plus scanner positive control (6 raw columns read straight from the DB must be flagged).
  - Row count + SHA-256 of every table before and after the whole run.
  - Latency: 1,000 mixed queries per role and backend (10 shapes, seed 7); gateway overhead, DB time, audit
    append and end-to-end p50/p95, no rewrite cache.
  - Audit verify on the full chain plus a tamper test on a copy. Runs pytest last.
  - Limitations are partly derived from the data (failures, skipped backends, types missed in the held-out run).
- Schema got 9 foreign-key indexes; `generate.py` records seed/size in `results/dataset.json` for the report.
- Full run, 2026-12-04, dataset seed 42 (116,229 rows, 100k transactions), all three backends:
  - Tagging accuracy 1.000 on 84 columns everywhere. Held-out (names hidden): P 1.000 / R 0.367 / F1 0.537;
    names, amounts, account numbers, CVV, address, pincode, score are not found from values alone.
  - Red team: SQLite 52/52, PostgreSQL 56/56, MySQL 53/53, 0 leaks; scanner control 6/6 on each.
  - Raw tables unchanged on all three backends.
  - Gateway overhead p50/p95: SQLite 6.24/13.21 ms, PostgreSQL 2.83/8.65, MySQL 3.96/11.06. Audit append
    (fsync, Windows) p50 9-22 ms dominates end-to-end (14-29 ms p50).
  - Audit chain: 12,161 entries verified; tamper on line 6081 detected at line 6081. pytest: 233 passed.
- `bench/worked_example.py` writes `results/worked_example.md`: customer 42, customers + kyc + cards join, the
  rewritten SQL for support, the decisions table and the real rows for all four roles (MySQL 8.4.13), plus a
  refused filter-on-hidden-column probe.
- `deploy/aws/README.md`: AWS design only (KMS, S3 Object Lock, Cognito, Secrets Manager, RDS, ECS), marked not
  deployed and not tested.

### Step 10: README (done)
- `README.md`: animated SVG banner (`docs/assets/banner.svg`: the same row flips between the dba and support
  views), badges with the measured results, jump-nav, a "one record, four roles" table built from the real
  customer-42 output in `results/worked_example.md`, feature cards, styled Mermaid flowchart + sequence diagram,
  a policy table, quick start, results table, collapsible CLI / API / UI / organisers'-database sections,
  a screenshot gallery, AWS mapping, limitations and FAQ.
- The badge numbers are hand-copied from `results/report.md` (2026-12-04 run). **If you rerun the benchmark, update the
  badges and the results table** (or check that they still match).

## Handover: what a collaborator could do next
- Run `maskgate tag --url ...` on the organisers' database and review `results/tags.json`; add labels if you want a
  tagging score there.
- Ideas not built: NER for free text, a concurrency/throughput test, the AWS adapters in `deploy/aws/README.md`,
  letting support look customers up by an HMAC of the phone number instead of refusing the filter.

### UI refresh (after step 10)
- Streamlit app restyled (warm cream / coral theme, Instrument Serif + Manrope via Google Fonts with system
  fallbacks): a hero with an animated iridescent gradient, a serif/sans headline and three glass stat cards (the
  middle one highlighted, "+" shows a tooltip). The stat numbers are read live from `results/metrics.json`
  (red-team totals, gateway p50 for the selected backend) and `results/tags.json`; a card says so when the data
  is missing. Tabs are a pill switcher, buttons are dark pills, role cards are gradient chips, tables are rounded.
- Only CSS/HTML changed; tab names and button labels are unchanged, so `tests/test_ui.py` and
  `bench/screenshots.py` still work (screenshot viewport is now 1700x1500). Screenshots retaken.
- Streamlit 1.68 tabs are react-aria: style `[role="tablist"]` / `[data-testid="stTab"]`, not `data-baseweb`.
