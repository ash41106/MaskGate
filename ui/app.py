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
ROLE_COLOR = {"support": "linear-gradient(135deg,#E46F6F 0%,#F2A08F 100%)",
              "analyst": "linear-gradient(135deg,#9A6BD6 0%,#CDA2EE 100%)",
              "auditor": "linear-gradient(135deg,#D98B3A 0%,#F2BE7E 100%)",
              "dba": "linear-gradient(135deg,#241B1A 0%,#4B3A36 100%)"}
ROLE_ICON = {"support": "🎧", "analyst": "📊", "auditor": "🔍", "dba": "🛠️"}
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
FAMILY_BG = {"hidden": "#FBD9D6", "partial": "#FCEACB", "token": "#E7DEFA", "generalised": "#F8DDEB"}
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
  @import url('https://fonts.googleapis.com/css2?family=Instrument+Serif:ital@0;1&family=Manrope:wght@300;400;500;600;700;800&display=swap');

  :root {
    --mg-ink: #1E1715; --mg-ink-soft: #5B4B46; --mg-cream: #FBF4EE; --mg-coral: #E46F6F;
    --mg-glass: rgba(255, 250, 246, 0.62); --mg-line: rgba(120, 80, 70, 0.14);
    --mg-serif: 'Instrument Serif', 'Playfair Display', Georgia, 'Times New Roman', serif;
    --mg-sans: 'Manrope', 'Segoe UI', -apple-system, 'Helvetica Neue', Arial, sans-serif;
  }
  html, body, .stApp, .stMarkdown, p, li, label, input, textarea, button, select,
  [data-baseweb="tab"], [data-testid="stMetricValue"], [data-testid="stMetricLabel"] {
    font-family: var(--mg-sans) !important;
  }
  .stApp {
    background:
      radial-gradient(900px 520px at 88% -8%, rgba(244, 166, 150, 0.45), transparent 60%),
      radial-gradient(700px 480px at -5% 30%, rgba(250, 214, 190, 0.55), transparent 60%),
      linear-gradient(180deg, #FBF4EE 0%, #F6E7DC 100%);
    background-attachment: fixed;
  }
  [data-testid="stHeader"] {background: transparent;}
  .block-container {padding-top: 1.2rem; max-width: 1500px;}

  /* ---------- hero ---------- */
  .mg-hero {
    position: relative; overflow: hidden; border-radius: 34px; padding: 3.1rem 2rem 2.2rem 2rem;
    background: linear-gradient(180deg, rgba(255,251,247,0.96), rgba(253,241,233,0.9));
    border: 1px solid rgba(255,255,255,0.8);
    box-shadow: 0 30px 80px -40px rgba(160, 80, 60, 0.45), inset 0 1px 0 rgba(255,255,255,0.9);
    text-align: center; margin-bottom: 1.4rem;
  }
  .mg-blob {
    position: absolute; width: 900px; height: 520px; right: -160px; top: -120px; border-radius: 50%;
    background:
      conic-gradient(from 210deg at 50% 50%, #F9C7B5, #F3A0A6, #F7D49A, #C9E3D2, #F4B6C8, #F9C7B5);
    filter: blur(60px) saturate(1.15); opacity: 0.55; transform: rotate(-18deg);
    animation: mg-drift 16s ease-in-out infinite alternate; pointer-events: none;
  }
  .mg-blob.two {left: -260px; right: auto; top: 160px; width: 700px; height: 360px; opacity: 0.38;
                animation-duration: 21s;}
  .mg-ribbon {
    position: absolute; left: -10%; right: -10%; top: 52%; height: 180px; pointer-events: none;
    background: linear-gradient(100deg, transparent 5%, rgba(255,190,170,0.55) 30%, rgba(247,160,170,0.6) 48%,
                rgba(250,215,150,0.5) 62%, rgba(200,225,210,0.35) 72%, transparent 90%);
    filter: blur(18px); border-radius: 50%; transform: rotate(-9deg);
    animation: mg-wave 12s ease-in-out infinite alternate;
  }
  @keyframes mg-drift {from {transform: rotate(-18deg) translate(0,0);}
                       to {transform: rotate(-4deg) translate(-60px,30px);}}
  @keyframes mg-wave {from {transform: rotate(-9deg) translateY(0);} to {transform: rotate(-5deg) translateY(-24px);}}
  .mg-hero > *:not(.mg-blob):not(.mg-ribbon) {position: relative;}
  .mg-eyebrow {
    display: inline-flex; gap: 0.5rem; align-items: center; padding: 0.35rem 0.9rem; border-radius: 999px;
    background: rgba(255,255,255,0.7); border: 1px solid var(--mg-line); font-size: 0.8rem; color: var(--mg-ink-soft);
    font-weight: 600; letter-spacing: 0.02em; backdrop-filter: blur(8px);
  }
  .mg-eyebrow b {width: 8px; height: 8px; border-radius: 50%; background: #3FB37F;
      box-shadow: 0 0 0 4px rgba(63,179,127,0.18);}
  .mg-headline {
    font-family: var(--mg-sans); font-weight: 300; color: var(--mg-ink); letter-spacing: -0.035em;
    font-size: clamp(2.6rem, 5.2vw, 4.9rem); line-height: 1.02; margin: 1.1rem 0 0.9rem 0;
  }
  .mg-headline em {font-family: var(--mg-serif); font-style: normal; font-weight: 400; letter-spacing: -0.01em;}
  .mg-headline em.it {font-style: italic;}
  .mg-lede {color: var(--mg-ink-soft); font-size: 1.08rem; max-width: 760px; margin: 0 auto 1.4rem auto;
      line-height: 1.55;}
  .mg-pills {display: flex; gap: 0.55rem; justify-content: center; flex-wrap: wrap; margin-bottom: 2.1rem;}
  .mg-pill {padding: 0.6rem 1.25rem; border-radius: 999px; font-size: 0.88rem; font-weight: 600;
            background: #241B1A; color: #FBF4EE; box-shadow: 0 10px 24px -12px rgba(36,27,26,0.8);}
  .mg-pill.ghost {background: rgba(255,255,255,0.75); color: var(--mg-ink); border: 1px solid var(--mg-line);
      box-shadow: none;}

  /* ---------- stat cards ---------- */
  .mg-stats {display: grid; grid-template-columns: 1fr 1.08fr 1fr; gap: 0; align-items: center;
             max-width: 1180px; margin: 0 auto;}
  .mg-stat {
    position: relative; text-align: left; padding: 1.5rem 1.6rem 1.6rem 1.6rem; min-height: 176px;
    background: var(--mg-glass); backdrop-filter: blur(18px) saturate(1.2);
    border: 1px solid rgba(255,255,255,0.85); border-radius: 30px;
    box-shadow: 0 24px 50px -34px rgba(120, 60, 50, 0.55);
    transition: transform .25s ease, box-shadow .25s ease;
  }
  .mg-stat:hover {transform: translateY(-4px); box-shadow: 0 30px 60px -30px rgba(120, 60, 50, 0.6);}
  .mg-stat.hot {
    z-index: 2; min-height: 208px; margin: 0 -14px; color: #FFF8F4;
    background: linear-gradient(135deg, rgba(228,111,111,0.96) 0%, rgba(232,136,128,0.92) 55%,
                                rgba(214,160,160,0.9) 100%);
    border: 1px solid rgba(255,255,255,0.35); box-shadow: 0 34px 70px -30px rgba(200, 80, 80, 0.75);
  }
  .mg-stat .num {font-family: var(--mg-sans); font-size: 2.9rem; font-weight: 600; letter-spacing: -0.04em;
      line-height: 1;}
  .mg-stat .num small {font-size: 1.3rem; font-weight: 500; letter-spacing: -0.01em; margin-left: 0.15rem;}
  .mg-stat .txt {margin-top: 0.85rem; font-size: 0.98rem; line-height: 1.45; color: var(--mg-ink-soft);
      max-width: 78%;}
  .mg-stat.hot .txt {color: rgba(255,248,244,0.92);}
  .mg-plus {
    position: absolute; right: 1.2rem; bottom: 1.2rem; width: 46px; height: 46px; border-radius: 50%;
    display: grid; place-items: center; background: #241B1A; color: #F4A99A; font-size: 1.6rem; font-weight: 300;
    cursor: help; transition: transform .25s ease;
  }
  .mg-stat.hot .mg-plus {background: #FFF8F4; color: var(--mg-coral);}
  .mg-plus:hover {transform: rotate(90deg);}
  .mg-tip {
    position: absolute; right: 0.8rem; bottom: 4.4rem; width: 260px; padding: 0.8rem 0.95rem; border-radius: 16px;
    background: #241B1A; color: #FBF4EE; font-size: 0.8rem; line-height: 1.45; opacity: 0; transform: translateY(6px);
    pointer-events: none; transition: all .2s ease; z-index: 5; text-align: left;
  }
  .mg-plus:hover + .mg-tip {opacity: 1; transform: translateY(0);}
  .mg-source {margin-top: 1.3rem; font-size: 0.76rem; color: #9A8580;}

  /* ---------- section headings ---------- */
  .mg-h2 {font-weight: 300; font-size: 1.9rem; letter-spacing: -0.03em; color: var(--mg-ink); margin: 0.6rem 0 0 0;}
  .mg-h2 em {font-family: var(--mg-serif); font-style: italic; font-weight: 400;}
  .mg-h2-sub {color: #9A8580; font-size: 0.85rem; margin-bottom: 0.6rem;}

  /* ---------- tabs as a pill switcher ---------- */
  .stTabs [role="tablist"] {
    gap: 0.3rem; background: rgba(255,255,255,0.62); padding: 0.35rem; border-radius: 999px; width: fit-content;
    border: 1px solid var(--mg-line) !important; box-shadow: 0 14px 30px -24px rgba(120,60,50,0.6);
    backdrop-filter: blur(10px); margin-bottom: 0.9rem;
  }
  .stTabs [data-testid="stTab"] {
    height: auto; padding: 0.55rem 1.2rem; border-radius: 999px; color: var(--mg-ink-soft);
    background: transparent; transition: background .2s ease, color .2s ease; border: none !important;
  }
  .stTabs [data-testid="stTab"]:hover {background: rgba(36,27,26,0.06);}
  .stTabs [data-testid="stTab"] p {font-size: 0.92rem; font-weight: 600; margin: 0;}
  .stTabs [data-testid="stTab"][aria-selected="true"] {
    background: #241B1A !important; box-shadow: 0 10px 22px -12px rgba(36,27,26,0.9);
  }
  .stTabs [data-testid="stTab"][aria-selected="true"] p {color: #FBF4EE !important;}
  .stTabs .react-aria-SelectionIndicator {display: none !important;}

  /* ---------- buttons ---------- */
  .stButton > button, [data-testid="stBaseButton-primary"], [data-testid="stBaseButton-secondary"] {
    border-radius: 999px !important; font-weight: 600 !important; padding: 0.55rem 1.3rem !important;
    transition: transform .15s ease, box-shadow .15s ease !important;
  }
  [data-testid="stBaseButton-primary"] {
    background: #241B1A !important; border: none !important; color: #FBF4EE !important;
    box-shadow: 0 12px 26px -14px rgba(36,27,26,0.9) !important;
  }
  [data-testid="stBaseButton-primary"]:hover {transform: translateY(-1px); background: #3A2C2A !important;}

  /* ---------- sidebar ---------- */
  [data-testid="stSidebar"] {
    background: linear-gradient(180deg, rgba(255,250,246,0.92), rgba(248,229,218,0.92)) !important;
    border-right: 1px solid var(--mg-line);
  }
  .mg-side-brand {font-weight: 300; font-size: 2rem; letter-spacing: -0.04em; color: var(--mg-ink); line-height: 1;}
  .mg-side-brand em {font-family: var(--mg-serif); font-style: italic; font-weight: 400;}
  .mg-side-sub {color: #9A8580; font-size: 0.8rem; margin: 0.2rem 0 0.8rem 0; letter-spacing: 0.08em;
      text-transform: uppercase;}
  [data-testid="stSidebar"] textarea {
    font-family: 'Cascadia Code', 'SFMono-Regular', Consolas, monospace !important; font-size: 0.82rem !important;
    background: #241B1A !important; color: #F8E7DE !important; border-radius: 16px !important;
  }
  [data-baseweb="select"] > div, [data-baseweb="textarea"] {border-radius: 14px !important;}

  /* ---------- role cards, legend, tables ---------- */
  .mg-role {
    display: flex; gap: 0.7rem; align-items: center; border-radius: 22px; padding: 0.8rem 0.95rem; color: white;
    margin-bottom: 0.55rem; box-shadow: 0 18px 34px -22px rgba(90, 40, 30, 0.7);
  }
  .mg-role-icon {width: 40px; height: 40px; border-radius: 50%; display: grid; place-items: center; flex: none;
                 background: rgba(255,255,255,0.22); font-size: 1.15rem;}
  .mg-role b {font-size: 1.08rem; letter-spacing: -0.01em;}
  .mg-role span {display: block; font-size: 0.76rem; opacity: 0.9; line-height: 1.3;}
  .mg-legend {display: flex; gap: 0.45rem; align-items: center; flex-wrap: wrap; margin: 0.3rem 0 0.9rem 0;}
  .mg-legend-label {font-size: 0.78rem; color: #9A8580; text-transform: uppercase; letter-spacing: 0.08em;
      margin-right: 0.3rem;}
  .mg-chip {display: inline-flex; align-items: center; gap: 0.4rem; padding: 0.28rem 0.75rem; border-radius: 999px;
            font-size: 0.8rem; font-weight: 600; background: rgba(255,255,255,0.75);
                border: 1px solid var(--mg-line);}
  .mg-chip i {width: 11px; height: 11px; border-radius: 50%; display: inline-block;
      border: 1px solid rgba(0,0,0,0.08);}
  [data-testid="stDataFrame"] {
    border-radius: 20px; overflow: hidden; border: 1px solid rgba(255,255,255,0.9);
    box-shadow: 0 20px 44px -34px rgba(120, 60, 50, 0.6); background: rgba(255,255,255,0.7);
  }
  [data-testid="stMetric"] {
    background: var(--mg-glass); border: 1px solid rgba(255,255,255,0.85); border-radius: 24px;
    padding: 1rem 1.2rem; box-shadow: 0 20px 40px -32px rgba(120, 60, 50, 0.55); backdrop-filter: blur(12px);
  }
  [data-testid="stMetricValue"] {font-weight: 600; letter-spacing: -0.03em;}
  [data-testid="stExpander"] details {border-radius: 18px !important; background: rgba(255,255,255,0.6);
                                      border: 1px solid var(--mg-line) !important;}
  [data-testid="stAlert"] {border-radius: 18px;}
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
        f"<div class='mg-role' style='background:{ROLE_COLOR[role]}'><div class='mg-role-icon'>{ROLE_ICON[role]}</div>"
        f"<div><b>{'DBA' if role == 'dba' else role.title()}</b><span>{ROLE_BLURB[role]}</span></div></div>",
        unsafe_allow_html=True,
    )


def legend() -> None:
    chips = "".join(
        f"<span class='mg-chip'><i style='background:{bg}'></i>{name}</span>"
        for name, bg in [("hidden", FAMILY_BG["hidden"]), ("partial", FAMILY_BG["partial"]),
                         ("token (HMAC)", FAMILY_BG["token"]), ("generalised", FAMILY_BG["generalised"])]
    )
    st.markdown(f"<div class='mg-legend'><span class='mg-legend-label'>Masked cells</span>{chips}</div>",
                unsafe_allow_html=True)


# ------------------------------------------------------------------ sidebar

st.sidebar.markdown("<div class='mg-side-brand'>Mask<em>Gate</em></div>"
                    "<div class='mg-side-sub'>Query console</div>", unsafe_allow_html=True)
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

def _hero_stats(backend: str) -> list[tuple[str, str, str, str, bool]]:
    """(number, unit, text, tooltip, highlighted) for the hero cards. Measured numbers only: from the last
    benchmark (results/metrics.json) and the live tags file; a card says so when its data is missing."""
    mpath = PATHS.results / "metrics.json"
    m = json.loads(mpath.read_text(encoding="utf-8")) if mpath.exists() else None
    cards: list[tuple[str, str, str, str, bool]] = []
    if m and m.get("backends"):
        bk = m["backends"]
        passed = sum(v["redteam"]["passed"] for v in bk.values())
        total = sum(v["redteam"]["total"] for v in bk.values())
        leaks = sum(v["redteam"]["leaks"] for v in bk.values())
        cards.append((f"{passed}/{total}", "", f"Red-team attacks stopped across {len(bk)} databases, "
                      f"with {leaks} leak{'s' if leaks != 1 else ''}.",
                      "Aliases, SELECT *, CTEs, UNION, SUBSTR tricks, ORDER BY / MIN-MAX oracles, DML and catalog "
                      "reads. A pass needs the expected outcome and no raw value in any returned cell.", False))
        lat = bk.get(backend, {}).get("latency_all", {}).get("gateway_overhead", {})
        if lat.get("p50_ms") is not None:
            cards.append((f"{lat['p50_ms']:.1f}", "ms", f"Median gateway overhead on {labels[backend]}: parse, "
                          "trace lineage, guard and rewrite.",
                          f"p95 {lat['p95_ms']:.1f} ms over {lat['n']:,} queries, no caching. The mask itself runs "
                          "inside the database.", True))
    else:
        cards.append(("—", "", "Red-team results appear after `python tasks.py bench`.", "No metrics.json yet.", False))
    if len(cards) < 2:
        cards.append(("—", "", f"Gateway latency for {labels[backend]} appears after the benchmark.",
                      "No latency measured for this backend yet.", True))
    tdoc = load_tags_doc()
    if tdoc:
        cols = tdoc["columns"].values()
        sens = sum(c["tag"] != "PUBLIC" for c in cols)
        cards.append((f"{sens}/{len(tdoc['columns'])}", "", "Columns auto-tagged as sensitive, from names and "
                      "sampled values. Rules only, no ML.",
                      "Luhn for cards, Verhoeff for Aadhaar, format checks for PAN, IFSC, UPI, phone and email. "
                      "Untagged columns are hidden by default.", False))
    else:
        cards.append(("—", "", "Run `maskgate tag` to auto-tag the schema.", "No tags.json yet.", False))
    src = f"Measured by bench/run_bench.py · {m['date'][:10]}" if m else "No benchmark run yet"
    return cards, src


def hero(backend: str) -> None:
    cards, src = _hero_stats(backend)
    stats = "".join(
        f"<div class='mg-stat{' hot' if hot else ''}'><div class='num'>{num}<small>{unit}</small></div>"
        f"<div class='txt'>{txt}</div><div class='mg-plus'>+</div><div class='mg-tip'>{tip}</div></div>"
        for num, unit, txt, tip, hot in cards
    )
    st.markdown(
        "<div class='mg-hero'><div class='mg-blob'></div><div class='mg-blob two'></div><div class='mg-ribbon'></div>"
        "<div class='mg-eyebrow'><b></b>Live on " + labels[backend] + " · read-only session</div>"
        "<div class='mg-headline'>Your data, <em class='it'>masked</em><br/>for <em>Every Role</em></div>"
        "<div class='mg-lede'>MaskGate rewrites each SELECT so the database itself returns only what a role may see. "
        "Raw tables are never touched, and every query lands on a hash-chained audit trail.</div>"
        "<div class='mg-pills'><span class='mg-pill'>Same query, four roles</span>"
        "<span class='mg-pill ghost'>PostgreSQL · MySQL · SQLite</span></div>"
        f"<div class='mg-stats'>{stats}</div><div class='mg-source'>{src}</div></div>",
        unsafe_allow_html=True,
    )


hero(backend)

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
        st.markdown("<div class='mg-h2'>Same record, <em>four roles</em></div>"
                    "<div class='mg-h2-sub'>First result row, field by field</div>", unsafe_allow_html=True)
        n_fields = len(cmp.data)
        st.dataframe(cmp, width="stretch", hide_index=True, height=min(460, 38 + 35 * n_fields))
        st.markdown("<div class='mg-h2'>Per-role <em>results</em></div>", unsafe_allow_html=True)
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
