"""Gateway end to end on each seeded backend, plus the API and the CLI. Uses a temporary audit file."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from typer.testing import CliRunner

from maskgate import gateway as gw_mod
from maskgate.audit import FileAuditSink
from maskgate.config import PATHS
from maskgate.db import database_checksums, engine, has_bank_schema, readonly_engine
from maskgate.gateway import Gateway
from maskgate.tagger.validators import digits_only

SEEDED = [pytest.param(b, marks=pytest.mark.skipif(not has_bank_schema(b), reason=f"{b} not seeded"), id=b)
          for b in ("sqlite", "postgres", "mysql")]
needs_tags = pytest.mark.skipif(not PATHS.tags.exists(), reason="run `maskgate tag` first")

JOIN_42 = ("SELECT c.cust_id, c.full_name, k.aadhaar_no, k.pan_no, cd.card_no FROM customers c "
           "JOIN kyc k ON k.cust_id = c.cust_id JOIN cards cd ON cd.cust_id = c.cust_id WHERE c.cust_id = 42")


@pytest.fixture
def gw(tmp_path):
    return Gateway(sink=FileAuditSink(tmp_path / "audit.jsonl"))


def _raw(backend, sql):
    with engine(backend).connect() as conn:
        return [tuple(r) for r in conn.execute(text(sql))]


@needs_tags
@pytest.mark.parametrize("backend", SEEDED)
def test_same_query_four_roles(gw, backend):
    raw = _raw(backend, "SELECT k.aadhaar_no, k.pan_no, cd.card_no FROM kyc k JOIN cards cd ON cd.cust_id = k.cust_id "
                        "WHERE k.cust_id = 42")[0]
    results = {role: gw.execute(JOIN_42, role, backend) for role in ("support", "analyst", "auditor", "dba")}
    assert all(r.ok for r in results.values()), {k: r.refusal or r.error for k, r in results.items()}
    sup = results["support"].rows[0]
    assert sup[2] == "[REDACTED]" and sup[3] == "[REDACTED]" and sup[4].endswith(digits_only(raw[2])[-4:])
    for role in ("support", "analyst"):
        cells = " ".join(str(v) for v in results[role].rows[0])
        for rv in raw:
            assert digits_only(rv) not in digits_only(cells)
    assert results["dba"].rows[0][4] == raw[2]
    # every query was audited and the chain verifies
    assert gw.sink.verify().ok and gw.sink.verify().entries == 4


@needs_tags
@pytest.mark.parametrize("backend", SEEDED)
def test_refusals_are_audited_and_data_unchanged(gw, backend):
    before = database_checksums(engine(backend))
    for sql in ("DELETE FROM cards", "UPDATE kyc SET pan_no = NULL", "DROP TABLE loans",
                "SELECT card_no FROM cards WHERE card_no LIKE '4%'"):
        r = gw.execute(sql, "support", backend)
        assert not r.ok and r.refusal
    assert database_checksums(engine(backend)) == before
    entries = list(gw.sink.entries())
    assert [e["outcome"] for e in entries] == ["refused"] * 4
    # only a fingerprint of the user's SQL is stored, never the text itself
    assert "sql_sha256" in entries[0] and "DELETE FROM cards" not in json.dumps(entries[0])


@pytest.mark.parametrize("backend", SEEDED)
def test_readonly_session_blocks_writes(backend):
    with readonly_engine(backend).connect() as conn, pytest.raises(Exception):  # noqa: B017
        conn.exec_driver_sql("DELETE FROM branches WHERE branch_id = -1")


# ------------------------------------------------------------------ API


@pytest.fixture
def client(gw, monkeypatch):
    monkeypatch.setattr(gw_mod, "_DEFAULT", gw)
    from maskgate.api import app

    return TestClient(app)


def _first_seeded():
    for b in ("postgres", "mysql", "sqlite"):
        if has_bank_schema(b):
            return b
    pytest.skip("no seeded backend")


@needs_tags
def test_api_query_roles_and_attacks(client):
    b = _first_seeded()
    ok = client.post("/query", json={"sql": JOIN_42, "backend": b}, headers={"X-Role": "support"})
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["columns"] == ["cust_id", "full_name", "aadhaar_no", "pan_no", "card_no"]
    assert {d["output"]: d["action"] for d in body["decisions"]}["card_no"] == "partial_card"
    assert ":mg_" not in body["rewritten_sql"] or "mg_ipad" in body["rewritten_sql"]

    bad = client.post("/query", json={"sql": "DELETE FROM cards", "backend": b}, headers={"X-Role": "dba"})
    assert bad.status_code == 403 and "only SELECT" in bad.json()["refusal"]

    assert client.post("/query", json={"sql": "SELECT 1", "backend": b}).status_code == 401
    assert client.post("/query", json={"sql": "SELECT 1", "backend": b},
                       headers={"X-Role": "intern"}).status_code == 401
    assert client.post("/query", json={"sql": "SELECT 1", "backend": "oracle"},
                       headers={"X-Role": "dba"}).status_code == 400

    v = client.get("/audit/verify").json()
    assert v["ok"] and v["entries"] == 2  # 401/400 never reach the gateway
    assert len(client.get("/audit?limit=1").json()) == 1


def test_api_health_and_tags(client):
    h = client.get("/health").json()
    assert h["roles"] == ["support", "analyst", "auditor", "dba"]
    r = client.get("/tags")
    assert r.status_code in (200, 404)


# ------------------------------------------------------------------ CLI


@needs_tags
def test_cli_query_and_verify(gw, monkeypatch):
    monkeypatch.setattr(gw_mod, "_DEFAULT", gw)
    from maskgate.cli import app

    b = _first_seeded()
    runner = CliRunner()
    r = runner.invoke(app, ["query", "--role", "support", "--backend", b, "--json",
                            "SELECT card_no FROM cards LIMIT 2"])
    assert r.exit_code == 0, r.output
    data = json.loads(r.output)
    assert all("-XXXX-XXXX-" in row[0] for row in data["rows"])
    r = runner.invoke(app, ["query", "--role", "support", "--backend", b, "DELETE FROM cards"])
    assert r.exit_code == 1 and "REFUSED" in r.output
    r = runner.invoke(app, ["roles"])
    assert "support" in r.output
