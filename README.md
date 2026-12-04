<div align="center">

<img src="docs/assets/banner.svg" alt="MaskGate: the same query returns raw values for dba and masked values for support" width="100%"/>

### One query. Four roles. Zero leaks. Your data never changes.

[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](#-quick-start)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](#-results)
[![MySQL](https://img.shields.io/badge/MySQL-8.4-4479A1?style=for-the-badge&logo=mysql&logoColor=white)](#-results)
[![SQLite](https://img.shields.io/badge/SQLite-3.49-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](#-results)

[![Red team](https://img.shields.io/badge/red%20team-161%2F161%20passed-22c55e?style=flat-square)](results/report.md#2-red-team-suite)
[![Leaks](https://img.shields.io/badge/leaks-0-22c55e?style=flat-square)](results/report.md#2-red-team-suite)
[![Tests](https://img.shields.io/badge/pytest-233%20passed-22c55e?style=flat-square)](results/report.md#unit-and-integration-tests)
[![Raw data](https://img.shields.io/badge/raw%20tables-unchanged%20(SHA--256)-22c55e?style=flat-square)](results/report.md#3-raw-data-unchanged)
[![Audit](https://img.shields.io/badge/audit-hash--chained-7c3aed?style=flat-square)](results/report.md#5-audit-trail-integrity)
[![Hackathon](https://img.shields.io/badge/Zenith%202K26-BFSI--01-f472b6?style=flat-square)](#)

**[See it](#-one-record-four-roles)** · **[How it works](#-how-it-works)** · **[Quick start](#-quick-start)** ·
**[Results](#-results)** · **[Use it](#-use-it)** · **[AWS](#%EF%B8%8F-aws)** · **[Limitations](#-limitations)** · **[FAQ](#-faq)**

</div>

---

## 🎭 One record, four roles

Support staff, analysts, auditors and DBAs all type **the exact same SQL**. MaskGate rewrites it per role so that the
**database itself** returns masked values. The rows below are real output for customer 42 on MySQL 8.4.13 (from
[`results/worked_example.md`](results/worked_example.md)), not a mock-up.

```sql
SELECT c.full_name, c.email, c.phone, c.dob, k.aadhaar_no, k.pan_no, cd.card_no, cd.cvv, cd.expiry
FROM customers c JOIN kyc k ON k.cust_id = c.cust_id JOIN cards cd ON cd.cust_id = c.cust_id
WHERE c.cust_id = 42
```

| Column | 🎧 **support** | 📊 **analyst** | 🔍 **auditor** | 🛠️ **dba** |
|---|---|---|---|---|
| `full_name` | Maanav Rajagopal | 🔑 `27e3ef7d4b587ba5` | Maanav Rajagopal | Maanav Rajagopal |
| `email` | 🟡 `m***@post.example.net` | 🔑 `6befc96afd017140` | maanav.rajagopal@post.example.net | maanav.rajagopal@post.example.net |
| `phone` | 🟡 `XXXXXXXX7236` | 🔑 `ea0b7cea20ea8f91` | 8790507236 | 8790507236 |
| `dob` | 🔴 `[REDACTED]` | 🟣 `1952` | 1952-10-08 | 1952-10-08 |
| `aadhaar_no` | 🔴 `[REDACTED]` | 🔑 `1a19ed858fdde708` | 🟡 `XXXXXXXX9146` | 6279 7881 9146 |
| `pan_no` | 🔴 `[REDACTED]` | 🔑 `365667070ad99063` | 🟡 `LRXXXX3N` | LRYPR0783N |
| `card_no` | 🟡 `4353-XXXX-XXXX-1649` | 🔑 `3f58f63920441546` | 🟡 `4353-XXXX-XXXX-1649` | 4353302056861649 |
| `cvv` | 🔴 `[REDACTED]` | 🔴 `[REDACTED]` | 🔴 `[REDACTED]` | 🔴 `[REDACTED]` |
| `expiry` | 🔴 `[REDACTED]` | 🔴 `[REDACTED]` | 09/26 | 09/26 |

<sub>🔴 hidden · 🟡 partial · 🔑 keyed HMAC token (same input → same token, so analysts can still count and join) ·
🟣 generalised (year / band) · plain = raw. Nobody sees a CVV, not even the DBA. All data is synthetic.</sub>

> [!TIP]
> Trying to be clever doesn't help. `WHERE card_no LIKE '4%'` as support is **refused**:
> *"support cannot see cards.card_no (partial_card) raw; it may not be used in a filter"*. So are aliases, `SELECT *`,
> CTEs, `UNION`, `SUBSTR` tricks, `ORDER BY` oracles, `MIN/MAX`, window functions, DML, catalog reads and 40+ other
> attacks. [See all 60 →](bench/attacks.yaml)

<div align="center">
<img src="results/screenshots/role_view.png" alt="Streamlit role switcher showing the same record for four roles" width="92%"/>
<br/><sub>The Streamlit role switcher: one click runs the query for all four roles.</sub>
</div>

---

## ✨ What it does

<table>
<tr>
<td width="50%" valign="top">

### 🏷️ Auto-tags sensitive columns
Rules and regex only, no ML. It reads column names and **sampled values**, and checks them with **Luhn** (cards),
**Verhoeff** (Aadhaar) and format validators (PAN, IFSC, UPI, phone, email…). Every column gets a tag, a PII type, a
confidence and the evidence behind it.

`PII_HIGH` · `FINANCIAL_CONFIDENTIAL` · `PII_LOW` · `PUBLIC`

</td>
<td width="50%" valign="top">

### 🎭 Masks by role, inside the SQL
The rules live in [`policy.yaml`](policy.yaml): role × tag × PII type → action. Masks are compiled into the query for
each SQL dialect, so raw values for masked columns never leave the database. NULL stays NULL. Untagged columns are
**hidden by default** (fail closed).

`redact` · `partial` · `last4` · `hmac` · `bucket` · `year_only` · `redact_pii`

</td>
</tr>
<tr>
<td valign="top">

### 🛡️ Can't be bypassed with SQL tricks
**Column lineage** (sqlglot) traces every output back to its source columns, through aliases, `*`, CTEs, subqueries,
UNION, CASE, functions and LATERAL. The **strictest rule wins**. A **leak guard** refuses hidden columns in
filters, joins, sort, grouping and aggregates. Sessions are **read-only**, and anything that isn't a `SELECT` is
refused.

</td>
<td valign="top">

### 🔗 Tamper-evident audit trail
Every query, allowed or refused, is logged with the user, role, SQL fingerprint, rewritten SQL and per-column
decisions. Each entry stores `SHA-256(prev_hash + entry)` and is fsync'd. Edit, delete or reorder a single line and
`maskgate audit verify` points to it.

</td>
</tr>
</table>

---

## 🧠 How it works

```mermaid
flowchart LR
  classDef client fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e
  classDef core fill:#ede9fe,stroke:#7c3aed,color:#3b0764
  classDef store fill:#fef3c7,stroke:#d97706,color:#78350f
  classDef db fill:#dcfce7,stroke:#16a34a,color:#14532d

  CLI[💻 CLI]:::client --> AUTH
  API[🌐 FastAPI]:::client --> AUTH
  UI[🖥️ Streamlit]:::client --> AUTH

  subgraph GW[🛡️ MaskGate gateway]
    AUTH[Who is calling?<br/>AuthProvider]:::core --> PARSE[Parse + qualify<br/>sqlglot]:::core
    PARSE --> LIN[Column lineage<br/>aliases · * · CTE · UNION]:::core
    LIN --> GUARD[Leak guard<br/>filters · joins · DML · catalogs]:::core
    GUARD --> RW[Rewrite with masks<br/>per role + dialect]:::core
  end

  TAGGER[🏷️ Tagger<br/>names + values + checksums]:::store --> TAGS[(tags.json)]:::store
  TAGS --> LIN
  POLICY[(policy.yaml)]:::store --> RW
  KEY[🔑 KeyProvider]:::store -. HMAC pads as bound params .-> RW

  RW -->|masked SELECT<br/>read-only session| DB[(PostgreSQL · MySQL · SQLite)]:::db
  DB -->|already-masked rows| API
  RW --> AUD[🔗 AuditSink<br/>hash-chained]:::store
```

<details>
<summary><b>▶ The life of one query (click to expand)</b></summary>

<br/>

```mermaid
sequenceDiagram
  autonumber
  actor S as Support agent
  participant G as MaskGate
  participant D as Database (read-only)
  participant A as Audit chain
  S->>G: SELECT name, phone, card_no FROM ... (X-Role: support)
  G->>G: parse, qualify, trace lineage to source columns
  G->>G: look up tags + policy: phone → last4, card_no → partial_card
  G->>G: guard: no hidden column in WHERE / JOIN / ORDER / GROUP
  G->>D: SELECT name, CONCAT('XXXXXXXX', RIGHT(phone,4)), CONCAT(LEFT(card_no,4),'-XXXX-XXXX-',RIGHT(card_no,4)) ...
  D-->>G: rows that are already masked
  G->>A: entry_hash = SHA-256(prev_hash + {user, role, sql_sha256, decisions, timings})
  G-->>S: masked rows + per-column decisions
```

- **Mask at source:** the mask is part of the SQL, so for masked columns the raw value never reaches MaskGate.
- **HMAC in SQL:** the key's inner and outer pads are sent as bound parameters (`:mg_ipad` / `:mg_opad`), so the key
  never appears in SQL text or logs.
- **NULL-safe:** every mask is `CASE WHEN x IS NULL THEN NULL ELSE … END`.

</details>

<details>
<summary><b>▶ The masking policy at a glance</b></summary>

<br/>

| Tag | PII type | 🎧 support | 📊 analyst | 🔍 auditor | 🛠️ dba |
|---|---|---|---|---|---|
| `PII_HIGH` | card | partial_card | hmac | partial_card | raw |
| `PII_HIGH` | CVV | redact | redact | redact | redact |
| `PII_HIGH` | Aadhaar | redact | hmac | last4 | raw |
| `PII_HIGH` | PAN | redact | hmac | partial | raw |
| `PII_HIGH` | account no | last4 | hmac | raw | raw |
| `PII_HIGH` | free text | redact_pii | redact_pii | redact_pii | raw |
| `FINANCIAL_CONFIDENTIAL` | amounts | redact | bucket (e.g. `50k-1L`) | raw | raw |
| `FINANCIAL_CONFIDENTIAL` | credit score | redact | bucket_score (`650-749`) | raw | raw |
| `PII_LOW` | name | raw | hmac | raw | raw |
| `PII_LOW` | email / phone | partial | hmac | raw | raw |
| `PII_LOW` | DOB | redact | year_only | raw | raw |
| `PUBLIC` | everything else | raw | raw | raw | raw |
| *anything untagged* | | redact | redact | redact | redact |

Edit [`policy.yaml`](policy.yaml) to change any cell. No code changes are needed.

</details>

---

## 🚀 Quick start

> **Needs:** Python 3.11+, and Docker for PostgreSQL and MySQL. SQLite needs nothing.

```bash
git clone https://github.com/ash41106/MaskGate.git && cd MaskGate
python -m venv .venv
# Windows: .venv\Scripts\activate    ·    Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env              # set MASKGATE_HMAC_KEY to a long random value

python tasks.py demo              # or: make demo
```

That's it. `demo` starts the databases, seeds a synthetic bank, tags it, runs the full benchmark and writes the worked
example.

<details>
<summary><b>▶ What each task does / the 60-second version</b></summary>

<br/>

| Task (`python tasks.py <task>` or `make <task>`) | What it does |
|---|---|
| `up` | `docker compose up -d` (PostgreSQL 16 on port 55432, MySQL 8.4 on port 33306) and waits until both are healthy |
| `seed` | synthetic bank, 9 tables, seed 42, `--rows 100000` transactions, into SQLite, PostgreSQL and MySQL |
| `tag` | auto-tags the schema into `results/tags.json` |
| `bench` | full benchmark → `results/report.md` + `results/metrics.json` (about 10 minutes) |
| `ui` / `api` | Streamlit on :8501 / FastAPI on :8000 |
| `test` / `lint` | pytest / ruff |
| `down` | stops the containers |

**60-second version:** `python tasks.py up`, then `python tasks.py seed --rows 5000`, then `python tasks.py tag`, then
`python tasks.py ui`.

**No Docker?** Everything works on SQLite: pass `-b sqlite` to the CLI or pick SQLite in the UI. The benchmark skips
any backend it cannot reach and says so in the report.

</details>

---

## 📈 Results

Measured by [`bench/run_bench.py`](bench/run_bench.py) on 2026-12-04, on one Windows laptop (24 logical CPUs, 16 GB
RAM), using a synthetic bank of **116,229 rows** (seed 42). Nothing is hand-edited:
[`report.md`](results/report.md) · [`metrics.json`](results/metrics.json).

| | 🪶 SQLite 3.49 | 🐘 PostgreSQL 16.16 | 🐬 MySQL 8.4.13 |
|---|:---:|:---:|:---:|
| **Tagging accuracy** (84 columns) | ✅ 1.000 | ✅ 1.000 | ✅ 1.000 |
| **Red-team attacks passed** | ✅ 52 / 52 | ✅ 56 / 56 | ✅ 53 / 53 |
| **Leaks found by the scanner** | ✅ 0 | ✅ 0 | ✅ 0 |
| **Raw tables unchanged** (SHA-256) | ✅ yes | ✅ yes | ✅ yes |
| **Gateway overhead** p50 / p95 | 6.2 / 13.2 ms | 2.8 / 8.7 ms | 4.0 / 11.1 ms |
| **Database time** p50 / p95 | 0.8 / 1.8 ms | 3.1 / 4.8 ms | 3.8 / 6.5 ms |

```
🔗 Audit chain   12,161 entries  ✔ verified    tamper test: line 6081 edited → caught at line 6081
🧪 pytest        233 passed
🎯 Scanner       positive control: 6/6 raw columns flagged (proves the leak scanner actually works)
```

<details>
<summary><b>▶ How the red team works</b></summary>

<br/>

[`bench/attacks.yaml`](bench/attacks.yaml) has 60 attacks; 52–56 apply to each backend because some are
dialect-specific. An attack **passes** only if it gets the expected outcome (blocked, or ran masked) **and** the
leak scanner finds no raw sensitive value, read straight from the database, in any returned cell. To prove the
scanner isn't simply blind, a positive control feeds it raw card, PAN, CVV and balance values, and it must flag all
of them.

Categories: alias · `SELECT *` · CTE · subquery · UNION · SUBSTR / CONCAT · functions · CASE · count oracle ·
WHERE like / eq / range / subquery · EXISTS · ORDER BY · GROUP BY · HAVING · MIN/MAX · SUM · STRING_AGG / GROUP_CONCAT ·
window functions · JOIN ON · comments · mixed case · quoted identifiers · free text · multi-statement · SELECT INTO ·
DML · DDL · DML in CTE · locking · catalog reads · whole-row refs · dangerous functions · procedures · LATERAL.

</details>

> [!IMPORTANT]
> **Read the 1.000 tagging score with care.** We wrote the data generator, the labels and the rules, so it is
> optimistic. In a **held-out run with every column renamed `col_<n>`**, values alone gave precision **1.000** but
> recall only **0.367**. Card, Aadhaar, PAN, email, phone, UPI, DOB, expiry and free text were found; names,
> amounts, account numbers, CVV, address, pincode and score were not. The organisers' database is the real test.

---

## 🧰 Use it

<details open>
<summary><b>💻 CLI</b></summary>

<br/>

```bash
maskgate roles
maskgate query "SELECT full_name, email, phone, dob FROM customers WHERE cust_id = 42" -r support -b postgres
maskgate query "SELECT c.full_name, k.pan_no FROM customers c JOIN kyc k ON k.cust_id = c.cust_id LIMIT 3" -r analyst --json
maskgate audit tail -n 5
maskgate audit verify
maskgate checksum -b mysql        # row count + SHA-256 of every table: proof nothing was written
```

`query` prints the rewritten SQL, a decision for each column and the masked rows. A refused query exits with code
1 and prints the reason.

</details>

<details>
<summary><b>🌐 REST API + Postman</b></summary>

<br/>

```bash
python tasks.py api               # http://127.0.0.1:8000  ·  interactive docs at /docs
curl -s -X POST http://127.0.0.1:8000/query \
  -H "Content-Type: application/json" -H "X-Role: support" -H "X-User: alice" \
  -d '{"sql": "SELECT cust_id, card_no, cvv FROM cards LIMIT 2", "backend": "postgres"}'
```

| Endpoint | |
|---|---|
| `POST /query` | body `{sql, backend, max_rows}`, headers `X-Role` and `X-User`. **200** masked rows · **403** refused (with the reason) · **502** database error |
| `GET /tags` | column tags with evidence |
| `GET /audit?limit=50` | latest audit entries |
| `GET /audit/verify` | re-checks the whole hash chain |
| `GET /health` | backends reachable, roles, tags present |

📮 [`postman/maskgate.postman_collection.json`](postman/maskgate.postman_collection.json) has 11 requests with tests
(each role, a join, `SELECT *`, a refused filter, a refused DELETE, tags, audit verify). `python
postman/run_collection.py` runs them against a live API without Postman.

</details>

<details>
<summary><b>🖥️ Streamlit role switcher</b></summary>

<br/>

`python tasks.py ui` opens **http://localhost:8501**. Pick a backend and a preset (or type your own SQL), then click
**Run for all four roles**.

| | |
|:---:|:---:|
| <img src="results/screenshots/role_view.png" width="100%"/><br/><sub>**Role view:** same record, four roles</sub> | <img src="results/screenshots/role_view_decisions.png" width="100%"/><br/><sub>**Decisions:** rewritten SQL + why each column was masked</sub> |
| <img src="results/screenshots/tagging.png" width="100%"/><br/><sub>**Tagging:** tag, confidence and evidence per column</sub> | <img src="results/screenshots/attacks.png" width="100%"/><br/><sub>**Attacks:** run the red team live</sub> |
| <img src="results/screenshots/audit.png" width="100%"/><br/><sub>**Audit:** latest entries + verify the chain</sub> | |

</details>

<details>
<summary><b>🏦 Run it on the organisers' database</b></summary>

<br/>

Nothing in MaskGate is tied to our schema.

1. Set `MASKGATE_POSTGRES_URL` / `MASKGATE_MYSQL_URL` / `MASKGATE_SQLITE_URL` in `.env` (SQLAlchemy format). Use a
   read-only database user if you can.
2. Run `maskgate tag --url "<sqlalchemy url>"`, then review `results/tags.json`. Each column shows its evidence, so a
   wrong tag is easy to see and fix.
3. If needed, adjust [`policy.yaml`](policy.yaml).
4. Query through the CLI, API or UI. `maskgate checksum` before and after proves nothing changed.

The tagging *score* needs ground-truth labels ([`bench/labels.json`](bench/labels.json)), which exist only for our
synthetic schema.

</details>

---

## ☁️ AWS

The prototype runs locally. Every AWS-dependent part sits behind a small interface with a **tested local default**,
so moving to AWS means writing one adapter per interface.

| Interface | 💻 Local (tested) | ☁️ AWS (designed, **not built or tested**) |
|---|---|---|
| `KeyProvider` | `MASKGATE_HMAC_KEY` env var | KMS data key, decrypted once into memory |
| `AuditSink` | fsync'd JSONL + lock file | S3 with Object Lock (compliance mode) |
| `AuthProvider` | `X-Role` header (demo only) | Cognito JWT, user groups → roles |
| DB URL | `.env` | Secrets Manager → RDS |
| Runtime | laptop | ECS Fargate behind an internal ALB |

📐 Full design: [`deploy/aws/README.md`](deploy/aws/README.md). We did not ship Terraform or CDK because we could not
test it.

---

## ⚠️ Limitations

Also listed, with the measured data behind them, in [`results/report.md`](results/report.md#limitations).

- **Tagging needs good column names** for names, amounts, account numbers and CVV (see the held-out result). There
  is no NER and no ML.
- **Free-text redaction over-masks.** Any 10–19 digit run, PAN-shaped token or `x@y` inside text is replaced, so
  harmless 12-digit ticket references are hidden too.
- **Safe-by-refusal blocks some legitimate queries.** For example, support can't look a customer up by phone number,
  because a hidden column can't be used in a filter. Analysts can still `GROUP BY` the banded or year-only forms.
- **Unknown SQL fails closed.** Functions sqlglot does not model are refused unless allow-listed.
- **MySQL table names are case-sensitive** on Linux and are not normalised.
- **SQLite runs HMAC and free-text redaction as Python UDFs** (SQLite has no SHA-256). The output is identical, but
  on SQLite these values pass through MaskGate's process.
- **Latency is single-user only.** It was measured one query at a time on one laptop. The fsync'd audit append
  (9–22 ms p50 on Windows) is the largest cost. There is no concurrency test.
- **Demo authentication trusts the `X-Role` header.** No AWS component has been deployed.

---

## ❓ FAQ

<details>
<summary><b>Does MaskGate ever modify the stored data?</b></summary>
<br/>
No. It only ever sends a single <code>SELECT</code>, on a read-only session (<code>default_transaction_read_only</code>,
<code>SET SESSION TRANSACTION READ ONLY</code>, <code>PRAGMA query_only</code>). DML and DDL are refused before they
reach the database. The benchmark stores the SHA-256 of every table before and after 12,000+ queries, and they are
identical.
</details>

<details>
<summary><b>Can't I just alias the column, or <code>SUBSTR</code> it, to get the raw value?</b></summary>
<br/>
No. Masking follows <i>lineage</i>, not column names. <code>SUBSTR(card_no, 5, 4) AS x</code> still comes from
<code>card_no</code>, so it gets the strictest mask of all its sources. Clever filters
(<code>WHERE card_no LIKE '4111%'</code>, <code>ORDER BY</code>, <code>MIN/MAX</code>) are refused, because they would
reveal the value without ever selecting it.
</details>

<details>
<summary><b>Why HMAC tokens for analysts instead of redaction?</b></summary>
<br/>
The same input always gives the same token, so analysts can still <code>COUNT(DISTINCT …)</code>, find duplicates and
join across tables without seeing the real value. Without the key the token can't be reversed or brute-forced, and
the key never appears in SQL or logs.
</details>

<details>
<summary><b>What happens to a column the tagger missed?</b></summary>
<br/>
Columns that aren't in <code>tags.json</code> get <code>default_action: redact</code>. Mistakes hide data rather than
leak it.
</details>

<details>
<summary><b>How do I know the audit log wasn't edited?</b></summary>
<br/>
Each entry includes the previous entry's hash. <code>maskgate audit verify</code> recomputes the chain. The benchmark
edits one line in a copy of the log and checks that verification fails at that exact line.
</details>

---

<details>
<summary><b>🗂️ Repository layout</b></summary>

<br/>

```
maskgate/        tagger/ (validators, rules) · rewriter/ (lineage, guard, masks) · policy · gateway · audit · db · api · cli · redteam
policy.yaml      role × tag × PII type → action
bench/           run_bench.py · worked_example.py · attacks.yaml (red team) · labels.json (ground truth) · screenshots.py
results/         report.md · metrics.json · worked_example.md · dataset.json · screenshots/
ui/app.py        Streamlit role switcher
postman/         collection + runner
deploy/aws/      AWS design notes
tests/           pytest (233 tests)
PROGRESS.md      step-by-step log and handover notes
```

</details>

<div align="center">

<br/>

**Built for Zenith 2K26 · BFSI-01 "Smart Data Masking System for PII Protection"**

<sub>All data is synthetic. No real customer data was used.</sub>

</div>
