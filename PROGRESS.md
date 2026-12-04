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
| 2 | Schema and generator; seed all three backends | To do |
| 3 | Validators and tagger, with tests | To do |
| 4 | Policy loader and masks, tests per dialect | To do |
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
