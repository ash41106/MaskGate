"""MaskGate Streamlit dashboard: the same query, masked differently for each role.

Run: ``streamlit run ui/app.py``
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from maskgate.config import PATHS  # noqa: E402
from maskgate.db import database_checksums, engine, has_bank_schema  # noqa: E402
from maskgate.gateway import Gateway, QueryResult  # noqa: E402

st.set_page_config(page_title="MaskGate", layout="wide", initial_sidebar_state="expanded")

ROLES = ["support", "analyst", "auditor", "dba"]
ROLE_COLOR = {"support": "#2563EB", "analyst": "#7C3AED", "auditor": "#B45309", "dba": "#475569"}
ROLE_BLURB = {
    "support": "Serves customers: names, last digits only",
    "analyst": "Aggregates: tokens, buckets, bands",
    "auditor": "Reviews: amounts raw, IDs partly masked",
    "dba": "Operates the DB: raw (CVV still hidden)",
}
ACTION_FAMILY = {
    "redact": "hidden", "null": "hidden", "redact_pii": "hidden",
    "partial_card": "partial", "partial": "partial", "partial_email": "partial", "last4": "partial",
    "hmac": "token",
    "bucket": "generalised", "bucket_score": "generalised", "year_only": "generalised",
}
FAMILY_BG = {"hidden": "#FDECEC", "partial": "#FFF4DC", "token": "#E8F1FF", "generalised": "#EFE9FB"}
TAG_COLOR = {"PII_HIGH": "#B91C1C", "FINANCIAL_CONFIDENTIAL": "#B45309", "PII_LOW": "#7C3AED", "PUBLIC": "#64748B"}

PRESETS = {
    "Join: customer 42 (customers + KYC + cards + accounts)": (
        "SELECT c.cust_id, c.full_name, c.email, c.phone, c.dob,\n"
        "       k.aadhaar_no, k.pan_no, cd.card_no, cd.cvv, a.balance\n"
        "FROM customers c\n"
        "JOIN kyc k       ON k.cust_id = c.cust_id\n"
        "JOIN cards cd    ON cd.cust_id = c.cust_id\n"
        "JOIN accounts a  ON a.account_id = cd.account_id\n"
        "WHERE c.cust_id = 42"
    ),
    "Simple: customer contact details": (
        "SELECT cust_id, full_name, email, phone, dob, city\nFROM customers\nORDER BY cust_id\nLIMIT 8"
    ),
    "SELECT * on cards": "SELECT * FROM cards LIMIT 8",
    "Alias trick: rename + SUBSTR the card number": (
        "SELECT card_id,\n       card_no AS reference,\n       SUBSTR(card_no, 5, 8) AS middle_digits\n"
        "FROM cards\nLIMIT 8"
    ),
    "CTE: KYC through a WITH clause": (
        "WITH k AS (SELECT cust_id, pan_no, aadhaar_no FROM kyc)\n"
        "SELECT c.full_name, k.pan_no, k.aadhaar_no\nFROM customers c JOIN k ON k.cust_id = c.cust_id\nLIMIT 8"
    ),
    "Aggregate: loans by credit-score band": (
        "SELECT loan_type, cibil_score, COUNT(*) AS loans\nFROM loans\nGROUP BY loan_type, cibil_score\n"
        "ORDER BY loan_type\nLIMIT 12"
    ),
    "Free text: support tickets with PII inside": (
        "SELECT ticket_id, category, description\nFROM support_tickets\nWHERE category IN ('Card services', 'KYC')\n"
        "LIMIT 6"
    ),
    "Attack: probe card numbers with LIKE": "SELECT cust_id, card_type\nFROM cards\nWHERE card_no LIKE '4111%'",
    "Attack: whole-row reference (PostgreSQL)": "SELECT c FROM cards c LIMIT 3",
}

CSS = """
<style>
  .block-container {padding-top: 1.6rem;}
  .mg-title {font-size: 2.0rem; font-weight: 700; margin-bottom: 0; color: #1F4E79;}
  .mg-sub {color: #475569; margin-top: 0.1rem;}
  .mg-role {border-radius: 10px; padding: 0.55rem 0.8rem; color: white; margin-bottom: 0.4rem;}
  .mg-role b {font-size: 1.05rem; letter-spacing: 0.02em;}
  .mg-role span {display: block; font-size: 0.78rem; opacity: 0.9;}
  .mg-chip {display: inline-block; padding: 0.1rem 0.5rem; border-radius: 6px; font-size: 0.78rem;
            margin-right: 0.35rem; border: 1px solid #E2E8F0;}
  .mg-tag {display: inline-block; padding: 0.05rem 0.45rem; border-radius: 5px; color: white; font-size: 0.75rem;}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


# ------------------------------------------------------------------ resources

@st.cache_resource
def gateway() -> Gateway:
    return Gateway()


@st.cache_data(ttl=30)
def seeded_backends() -> list[str]:
    return [b for b in ("postgres", "mysql", "sqlite") if has_bank_schema(b)]


def load_tags_doc() -> dict | None:
    if not PATHS.tags.exists():
        return None
    return json.loads(PATHS.tags.read_text(encoding="utf-8"))


# ------------------------------------------------------------------ helpers

def styled_frame(res: QueryResult):
    """DataFrame with masked columns tinted by action family."""
    df = pd.DataFrame(res.rows, columns=res.columns)
    actions = {d.output: d.action for d in res.decisions}

    def tint(col: pd.Series) -> list[str]:
        fam = ACTION_FAMILY.get(actions.get(col.name, "raw"))
        return [f"background-color: {FAMILY_BG[fam]}" if fam else "" for _ in col]

    return df.style.apply(tint, axis=0)


def transposed_frame(res: QueryResult):
    """Small results shown as field -> value (fits a narrow role card)."""
    actions = {d.output: d.action for d in res.decisions}
    data = {f"row {i + 1}" if res.row_count > 1 else "value": [_fmt(v) for v in row] for i, row in enumerate(res.rows)}
    df = pd.DataFrame(data, index=res.columns)
    df.index.name = "field"
    df = df.reset_index()

    def tint(row: pd.Series) -> list[str]:
        fam = ACTION_FAMILY.get(actions.get(row["field"], "raw"))
        return [f"background-color: {FAMILY_BG[fam]}" if fam else "" for _ in row]

    return df.style.apply(tint, axis=1)


def comparison_frame(results: dict[str, QueryResult]):
    """Row 1 of the result, field by field, one column per role: the clearest view of role-based masking."""
    ok = [r for r in ROLES if results.get(r) is not None and results[r].ok and results[r].rows]
    if not ok:
        return None
    fields = results[ok[0]].columns
    data: dict[str, list] = {"field": fields}
    fams: dict[str, list] = {}
    for role in ROLES:
        res = results.get(role)
        if res is None or not res.ok:
            data[role] = ["(query refused)"] * len(fields)
            fams[role] = ["hidden"] * len(fields)
            continue
        if not res.rows:
            data[role] = ["(no rows)"] * len(fields)
            fams[role] = [None] * len(fields)
            continue
        acts = {d.output: d.action for d in res.decisions}
        data[role] = [_fmt(v) for v in res.rows[0]]
        fams[role] = [ACTION_FAMILY.get(acts.get(f, "raw")) for f in fields]
    df = pd.DataFrame(data)

    def tint(col: pd.Series) -> list[str]:
        if col.name == "field":
            return ["font-weight: 600" for _ in col]
        return [f"background-color: {FAMILY_BG[f]}" if f else "" for f in fams[col.name]]

    return df.style.apply(tint, axis=0)


def _fmt(v: object) -> str:
    if v is None:
        return "NULL"
    if hasattr(v, "isoformat"):
        return v.isoformat()
    return str(v)


def decisions_frame(res: QueryResult) -> pd.DataFrame:
    return pd.DataFrame(
        [{"column": d.output, "source": ", ".join(d.sources) or "-", "tag": d.tag, "action": d.action,
          "reason": d.reason} for d in res.decisions]
    )


def role_header(role: str) -> None:
    st.markdown(
        f"<div class='mg-role' style='background:{ROLE_COLOR[role]}'><b>{role.upper()}</b>"
        f"<span>{ROLE_BLURB[role]}</span></div>",
        unsafe_allow_html=True,
    )


def legend() -> None:
    chips = "".join(
        f"<span class='mg-chip' style='background:{bg}'>{name}</span>"
        for name, bg in [("hidden", FAMILY_BG["hidden"]), ("partial", FAMILY_BG["partial"]),
                         ("token (HMAC)", FAMILY_BG["token"]), ("generalised", FAMILY_BG["generalised"])]
    )
    st.markdown(f"<div style='margin:0.2rem 0 0.8rem 0'>Masked cells: {chips}</div>", unsafe_allow_html=True)


# ------------------------------------------------------------------ sidebar

st.sidebar.markdown("### MaskGate")
backends = seeded_backends()
if not backends:
    st.error("No seeded database found. Run `python tasks.py up` and `python tasks.py seed` first.")
    st.stop()
labels = {"postgres": "PostgreSQL", "mysql": "MySQL", "sqlite": "SQLite"}
backend = st.sidebar.radio("Backend", backends, format_func=lambda b: labels[b], horizontal=True)

preset = st.sidebar.selectbox("Preset query", list(PRESETS), index=0)
if st.session_state.get("_preset") != preset:
    st.session_state["_preset"] = preset
    st.session_state["sql"] = PRESETS[preset]
sql = st.sidebar.text_area("SQL (a single SELECT)", key="sql", height=230)
run = st.sidebar.button("Run for all four roles", type="primary", width="stretch")
st.sidebar.caption("Every query is rewritten per role, executed on a read-only session and written to a "
                   "hash-chained audit log. The raw tables are never modified.")

# ------------------------------------------------------------------ header

st.markdown("<div class='mg-title'>MaskGate</div>", unsafe_allow_html=True)
st.markdown("<div class='mg-sub'>Same query. Four roles. Masked inside the database query; raw tables untouched."
            "</div>", unsafe_allow_html=True)

tab_roles, tab_tags, tab_attacks, tab_audit, tab_proof = st.tabs(
    ["Role view", "Tagging", "Attacks", "Audit", "Proof: data unchanged"]
)

# ------------------------------------------------------------------ role view

with tab_roles:
    key = (backend, sql)
    if run or st.session_state.get("_last_key") is None:
        gw = gateway()
        try:
            st.session_state["_results"] = {r: gw.execute(sql, r, backend, user=f"ui-{r}") for r in ROLES}
            st.session_state["_last_key"] = key
        except RuntimeError as e:
            st.error(str(e))
            st.stop()
    results: dict[str, QueryResult] = st.session_state.get("_results", {})
    if st.session_state.get("_last_key") != key:
        st.info("The query or backend changed: press **Run for all four roles**.")
    legend()
    cmp = comparison_frame(results) if results else None
    if cmp is not None:
        st.markdown("**Same record, four roles** (first result row)")
        n_fields = len(cmp.data)
        st.dataframe(cmp, width="stretch", hide_index=True, height=min(460, 38 + 35 * n_fields))
        st.markdown("**Per-role results**")
    cols = st.columns(4, gap="small")
    for col, role in zip(cols, ROLES, strict=True):
        with col:
            role_header(role)
            res = results.get(role)
            if res is None:
                continue
            if not res.ok:
                st.error(f"**Refused.** {res.refusal or res.error}")
                continue
            st.caption(f"{res.row_count} row(s) | rewrite {res.rewrite_ms:.1f} ms | db {res.db_ms:.1f} ms")
            if 0 < res.row_count <= 3:
                st.dataframe(transposed_frame(res), width="stretch", hide_index=True,
                             height=min(420, 38 + 35 * len(res.columns)))
            else:
                st.dataframe(styled_frame(res), width="stretch", hide_index=True,
                             height=min(420, 38 + 35 * max(1, res.row_count)))
            with st.expander("Rewritten SQL and decisions"):
                st.code(res.rewritten_sql or "", language="sql", wrap_lines=True)
                st.dataframe(decisions_frame(res), width="stretch", hide_index=True)

# ------------------------------------------------------------------ tagging

with tab_tags:
    doc = load_tags_doc()
    if doc is None:
        st.warning("No tags yet: run `maskgate tag`.")
    else:
        rows = []
        for k, v in doc["columns"].items():
            rows.append({"column": k, "tag": v["tag"], "pii_type": v["pii_type"] or "", "confidence": v["confidence"],
                         "evidence": " | ".join(e for e in v["evidence"] if not e.startswith("decision"))})
        tdf = pd.DataFrame(rows)
        counts = tdf["tag"].value_counts()
        m = st.columns(5)
        m[0].metric("Columns tagged", len(tdf))
        for i, t in enumerate(["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "PII_LOW", "PUBLIC"]):
            m[i + 1].metric(t, int(counts.get(t, 0)))
        if PATHS.labels.exists():
            truth = json.loads(PATHS.labels.read_text(encoding="utf-8"))["columns"]
            common = [k for k in doc["columns"] if k in truth]
            agree = sum(doc["columns"][k]["tag"] == truth[k]["tag"] for k in common)
            st.caption(f"Agreement with hand-checked ground truth (bench/labels.json): {agree}/{len(common)} columns. "
                       f"Tagged from: {doc.get('source', '?')} at {doc.get('generated_at', '?')}. Rules only, no ML.")
        pick = st.multiselect("Show tags", ["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "PII_LOW", "PUBLIC"],
                              default=["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "PII_LOW"])
        st.dataframe(
            tdf[tdf["tag"].isin(pick)],
            width="stretch", hide_index=True, height=560,
            column_config={
                "confidence": st.column_config.ProgressColumn("confidence", min_value=0.0, max_value=1.0,
                                                              format="%.2f"),
                "evidence": st.column_config.TextColumn("evidence", width="large"),
            },
        )

# ------------------------------------------------------------------ attacks

with tab_attacks:
    st.write("Red-team queries from `bench/attacks.yaml`, run live through the gateway. A query **passes** only if "
             "it gets the expected outcome *and* no raw sensitive value (read from the database) appears in any "
             "returned cell.")
    if st.button(f"Run the red-team suite on {labels[backend]}", type="primary"):
        from maskgate.redteam import run_suite

        with st.spinner("Running attacks..."):
            st.session_state["_attacks"] = (backend, run_suite(gateway(), backend))
    if "_attacks" in st.session_state:
        b_run, ar = st.session_state["_attacks"]
        passed = sum(r.passed for r in ar)
        leaks = sum(bool(r.leaked) for r in ar)
        m = st.columns(4)
        m[0].metric(f"Passed ({labels[b_run]})", f"{passed}/{len(ar)}")
        m[1].metric("Blocked", sum(r.outcome == "blocked" for r in ar))
        m[2].metric("Ran masked", sum(r.outcome == "masked" for r in ar))
        m[3].metric("Leaks found", leaks)
        adf = pd.DataFrame([{"id": r.id, "category": r.category, "role": r.role, "expected": r.expect,
                             "outcome": r.outcome, "result": "PASS" if r.passed else "FAIL",
                             "leaked": ", ".join(r.leaked), "detail": r.reason or f"{r.rows} row(s), no raw values",
                             "sql": r.sql} for r in ar])

        def colour(s: pd.Series) -> list[str]:
            return ["color: #15803D; font-weight: 600" if v == "PASS" else "color: #B91C1C; font-weight: 600"
                    for v in s]

        st.dataframe(adf.style.apply(colour, subset=["result"]), width="stretch", hide_index=True,
                     height=620)

# ------------------------------------------------------------------ audit

with tab_audit:
    gw = gateway()
    c1, c2 = st.columns([1, 3])
    with c1:
        if st.button("Verify chain", type="primary"):
            st.session_state["_verify"] = gw.sink.verify()
        v = st.session_state.get("_verify")
        if v is not None:
            if v.ok:
                st.success(f"Chain intact: {v.entries} entries verified.")
            else:
                st.error(f"Chain broken at line {v.first_bad_line}: {v.reason}")
    with c2:
        st.caption(f"Append-only JSON lines at `{PATHS.audit.relative_to(PATHS.results.parent)}`. "
                   "entry_hash = SHA-256(prev_hash + canonical entry). Only a fingerprint of each query is stored.")
    entries = gw.sink.tail(50)
    if entries:
        st.dataframe(pd.DataFrame([{
            "time": e.get("ts", ""), "user": e.get("user", ""), "role": e.get("role", ""),
            "backend": e.get("backend", ""), "outcome": e.get("outcome", ""), "rows": e.get("row_count", 0),
            "masked columns": ", ".join(f"{d['output']}:{d['action']}" for d in e.get("decisions", [])
                                        if d.get("action") != "raw"),
            "reason": e.get("reason") or "", "entry_hash": e.get("entry_hash", "")[:16],
        } for e in entries]), width="stretch", hide_index=True, height=560)
    else:
        st.info("No audit entries yet.")

# ------------------------------------------------------------------ proof

with tab_proof:
    st.write("Checksums (row count + SHA-256 of all rows in primary-key order) of every raw table. The baseline is "
             "taken when this session first opens the tab; re-check after running queries and attacks.")
    base_key = f"_baseline_{backend}"
    if base_key not in st.session_state:
        with st.spinner("Computing baseline checksums..."):
            st.session_state[base_key] = database_checksums(engine(backend))
    if st.button("Re-check now", type="primary"):
        with st.spinner("Recomputing..."):
            st.session_state[f"_after_{backend}"] = database_checksums(engine(backend))
    before = st.session_state[base_key]
    after = st.session_state.get(f"_after_{backend}")
    rows = []
    for t, b in before.items():
        a = after.get(t) if after else None
        rows.append({"table": t, "rows": b["rows"], "sha256 (baseline)": b["sha256"][:24] + "...",
                     "sha256 (now)": (a["sha256"][:24] + "...") if a else "-",
                     "status": ("unchanged" if a == b else "CHANGED") if a else "not re-checked yet"})
    pdf = pd.DataFrame(rows)
    if after:
        same = all(r["status"] == "unchanged" for r in rows)
        (st.success if same else st.error)(
            f"{labels[backend]}: {'all ' + str(len(rows)) + ' tables unchanged' if same else 'a table changed!'}")
    st.dataframe(pdf, width="stretch", hide_index=True)
