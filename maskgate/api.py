"""FastAPI gateway.

    POST /query          {"sql": "...", "backend": "postgres"}   headers: X-Role (demo auth), X-User (optional)
    GET  /tags
    GET  /audit?limit=50
    GET  /audit/verify
    GET  /health

Run: ``uvicorn maskgate.api:app --port 8000``
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from maskgate.auth import AuthError, DemoHeaderAuth
from maskgate.config import BACKENDS, PATHS
from maskgate.db import has_bank_schema
from maskgate.gateway import default_gateway

app = FastAPI(
    title="MaskGate",
    version="0.1.0",
    description="Role-aware PII masking gateway: same query, masked per role, raw tables untouched.",
)


class QueryIn(BaseModel):
    """Body of POST /query."""

    sql: str = Field(..., max_length=20_000, description="a single SELECT statement")
    backend: str = Field("postgres", description="sqlite | postgres | mysql")
    max_rows: int = Field(200, ge=1, le=1000)


def _auth(request: Request):  # noqa: ANN202
    gw = default_gateway()
    try:
        return DemoHeaderAuth(gw.policy.roles).authenticate(dict(request.headers))
    except AuthError as e:
        raise HTTPException(status_code=401, detail=str(e)) from e


@app.post("/query")
def post_query(body: QueryIn, request: Request,
               x_role: str | None = Header(None, description="demo auth: support | analyst | auditor | dba"),
               x_user: str | None = Header(None)) -> JSONResponse:
    """Rewrite, run and audit one query. 403 if the query is refused; 502 on a database error."""
    principal = _auth(request)
    if body.backend not in BACKENDS:
        raise HTTPException(400, f"backend must be one of {list(BACKENDS)}")
    res = default_gateway().execute(body.sql, principal.role, body.backend, user=principal.user,
                                    max_rows=body.max_rows)
    status = 200 if res.ok else (403 if res.refusal else 502)
    return JSONResponse(res.to_dict(), status_code=status)


@app.get("/tags")
def get_tags() -> dict[str, Any]:
    """Column tags from results/tags.json."""
    import json

    if not PATHS.tags.exists():
        raise HTTPException(404, "no tags yet: run `maskgate tag`")
    return json.loads(PATHS.tags.read_text(encoding="utf-8"))


@app.get("/audit")
def get_audit(limit: int = Query(50, ge=1, le=1000)) -> list[dict[str, Any]]:
    """Newest audit entries first."""
    return default_gateway().sink.tail(limit)


@app.get("/audit/verify")
def get_audit_verify() -> dict[str, Any]:
    """Walk the hash chain."""
    return default_gateway().sink.verify().to_dict()


@app.get("/health")
def health() -> dict[str, Any]:
    """Backends reachable and seeded, policy roles, tags present."""
    gw = default_gateway()
    return {
        "status": "ok",
        "backends": {b: has_bank_schema(b) for b in BACKENDS},
        "roles": list(gw.policy.roles),
        "tags_present": PATHS.tags.exists(),
    }
