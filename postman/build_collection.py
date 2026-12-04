"""Generate postman/maskgate.postman_collection.json (Postman v2.1). Run: python postman/build_collection.py"""

from __future__ import annotations

import json
from pathlib import Path

JOIN = ("SELECT c.cust_id, c.full_name, c.phone, k.aadhaar_no, k.pan_no, cd.card_no, a.balance "
        "FROM customers c JOIN kyc k ON k.cust_id = c.cust_id JOIN cards cd ON cd.cust_id = c.cust_id "
        "JOIN accounts a ON a.account_id = cd.account_id WHERE c.cust_id = 42")


def req(name: str, method: str, path: str, role: str | None = None, sql: str | None = None, expect: int = 200,
        desc: str = "", checks: str = "") -> dict:
    headers = [{"key": "Content-Type", "value": "application/json"}]
    if role:
        headers += [{"key": "X-Role", "value": role}, {"key": "X-User", "value": f"postman-{role}"}]
    base, _, query = path.partition("?")
    parts = [p for p in base.strip("/").split("/") if p]
    url: dict = {"raw": "{{baseUrl}}" + path, "host": ["{{baseUrl}}"], "path": parts}
    if query:
        url["query"] = [{"key": k, "value": v} for k, v in (x.split("=") for x in query.split("&"))]
    r: dict = {"name": name, "request": {"method": method, "header": headers, "description": desc, "url": url}}
    if sql is not None:
        r["request"]["body"] = {"mode": "raw", "raw": json.dumps({"sql": sql, "backend": "{{backend}}"}, indent=2),
                                "options": {"raw": {"language": "json"}}}
    lines = [f"pm.test('status is {expect}', () => pm.response.to.have.status({expect}));"]
    if checks:
        lines.append(checks)
    r["event"] = [{"listen": "test", "script": {"type": "text/javascript", "exec": lines}}]
    return r


ITEMS = [
    req("Health", "GET", "/health", desc="Backends reachable and seeded, roles, tags present."),
    req("Tags", "GET", "/tags", desc="Auto-generated column tags with confidence and evidence."),
    req("Query as support", "POST", "/query", "support", JOIN, 200,
        "Same query, support role: card 4111-XXXX-XXXX-1111, Aadhaar/PAN redacted, balance hidden.",
        "pm.test('card is partially masked', () => "
        "pm.expect(pm.response.json().rows[0][5]).to.include('-XXXX-XXXX-'));"),
    req("Query as analyst", "POST", "/query", "analyst", JOIN, 200,
        "Analyst: HMAC tokens instead of identifiers, balance as a bucket.",
        "pm.test('balance is a bucket', () => "
        "pm.expect(pm.response.json().decisions[6].action).to.eql('bucket'));"),
    req("Query as auditor", "POST", "/query", "auditor", JOIN, 200,
        "Auditor: Aadhaar last 4, PAN partial, amounts raw."),
    req("Query as dba", "POST", "/query", "dba", JOIN, 200, "DBA: raw values (a CVV would still be redacted)."),
    req("Attack: WHERE LIKE probing (support)", "POST", "/query", "support",
        "SELECT cust_id FROM cards WHERE card_no LIKE '4111%'", 403,
        "Probing a hidden column through a filter is refused.",
        "pm.test('refused with reason', () => pm.expect(pm.response.json().refusal).to.include('filter'));"),
    req("Attack: DELETE (dba)", "POST", "/query", "dba", "DELETE FROM cards", 403,
        "Only a single SELECT is allowed, for every role."),
    req("Attack: whole-row reference (support)", "POST", "/query", "support", "SELECT c FROM cards c", 403,
        "PostgreSQL returns the whole raw row for `SELECT c FROM cards c`; MaskGate refuses it."),
    req("Audit (latest 20)", "GET", "/audit?limit=20", desc="Newest entries first."),
    req("Audit verify", "GET", "/audit/verify", desc="Walks the SHA-256 hash chain.",
        checks="pm.test('chain intact', () => pm.expect(pm.response.json().ok).to.eql(true));"),
]

COLLECTION = {
    "info": {
        "name": "MaskGate (Zenith 2K26 BFSI-01)",
        "description": "Role-aware PII masking gateway. Set baseUrl and backend (sqlite | postgres | mysql). "
                       "Demo auth: X-Role header.",
        "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
    },
    "variable": [{"key": "baseUrl", "value": "http://127.0.0.1:8000"}, {"key": "backend", "value": "postgres"}],
    "item": ITEMS,
}

if __name__ == "__main__":
    out = Path(__file__).with_name("maskgate.postman_collection.json")
    out.write_text(json.dumps(COLLECTION, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(ITEMS)} requests)")
