"""MaskGate benchmark: every number in results/metrics.json and results/report.md comes from this run.

Measures, per reachable backend:
  1. tagging precision / recall / F1 against bench/labels.json (+ a held-out run with obfuscated column names)
  2. the red-team suite (bench/attacks.yaml) with a raw-value leak scanner (+ a scanner positive control)
  3. raw-table checksums before and after the whole benchmark
  4. latency of N mixed queries per role: gateway overhead (parse + rewrite) vs database time vs audit append
  5. audit chain integrity and a tamper test

Usage: python bench/run_bench.py [--backends postgres,mysql] [--latency-n 1000] [--skip-tests]
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import sqlglot  # noqa: E402
from sqlalchemy import text  # noqa: E402

from maskgate.audit import FileAuditSink, verify_file  # noqa: E402
from maskgate.config import BACKENDS, PATHS  # noqa: E402
from maskgate.db import database_checksums, engine, has_bank_schema, server_version  # noqa: E402
from maskgate.gateway import Gateway  # noqa: E402
from maskgate.redteam import LeakScanner, load_attacks, run_suite  # noqa: E402
from maskgate.tagger.rules import TAGS  # noqa: E402
from maskgate.tagger.tagger import sample_values, tag_column, tag_database  # noqa: E402

RESULTS = ROOT / "results"
ROLES = ["support", "analyst", "auditor", "dba"]
LABEL = {"sqlite": "SQLite", "postgres": "PostgreSQL", "mysql": "MySQL"}

# Mixed workload for the latency test ({id} = random customer, {acc} = random account).
WORKLOAD = [
    "SELECT cust_id, full_name, email, phone FROM customers WHERE cust_id = {id}",
    "SELECT c.cust_id, c.full_name, k.aadhaar_no, k.pan_no, cd.card_no FROM customers c "
    "JOIN kyc k ON k.cust_id = c.cust_id JOIN cards cd ON cd.cust_id = c.cust_id WHERE c.cust_id = {id}",
    "SELECT * FROM cards WHERE cust_id = {id}",
    "SELECT txn_id, txn_date, amount, channel, ref_no FROM transactions WHERE account_id = {acc} "
    "ORDER BY txn_date DESC LIMIT 20",
    "SELECT account_id, account_no, balance FROM accounts WHERE cust_id = {id}",
    "WITH k AS (SELECT cust_id, pan_no FROM kyc) SELECT c.full_name, k.pan_no FROM customers c "
    "JOIN k ON k.cust_id = c.cust_id WHERE c.cust_id = {id}",
    "SELECT ticket_id, category, description FROM support_tickets WHERE cust_id = {id}",
    "SELECT loan_type, COUNT(*) AS n FROM loans GROUP BY loan_type",
    "SELECT b.beneficiary_name, b.upi_id, b.transfer_limit FROM beneficiaries b WHERE b.cust_id = {id}",
    "SELECT cust_id FROM cards WHERE card_no LIKE '4111%'",  # refused for every role except dba
]


# ------------------------------------------------------------------ helpers

def pct(values: list[float], p: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return round(s[lo] + (s[hi] - s[lo]) * (k - lo), 3)


def stats(values: list[float]) -> dict:
    return {"n": len(values), "p50_ms": pct(values, 0.5), "p95_ms": pct(values, 0.95),
            "mean_ms": round(statistics.fmean(values), 3) if values else None}


def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": _r(p), "recall": _r(r), "f1": _r(f)}


def _r(x: float | None) -> float | None:
    return None if x is None else round(x, 4)


def machine() -> dict:
    info = {"platform": platform.platform(), "processor": platform.processor() or platform.machine(),
            "cpu_count": os.cpu_count(), "python": platform.python_version(), "sqlglot": sqlglot.__version__}
    try:
        if sys.platform == "win32":
            import ctypes

            class MS(ctypes.Structure):
                _fields_ = [("l", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong),
                            ("avail", ctypes.c_ulonglong), ("a", ctypes.c_ulonglong), ("b", ctypes.c_ulonglong),
                            ("c", ctypes.c_ulonglong), ("d", ctypes.c_ulonglong), ("e", ctypes.c_ulonglong)]

            m = MS()
            m.l = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            info["ram_gb"] = round(m.total / 2**30, 1)
        elif hasattr(os, "sysconf"):
            info["ram_gb"] = round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1)
    except Exception:
        pass
    return info


def git_commit() -> str | None:
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        return None


# ------------------------------------------------------------------ 1. tagging

def tagging_metrics(tags: list, labels: dict) -> dict:
    pred = {t.key.lower(): t for t in tags}
    keys = sorted(k for k in labels if k in pred)
    per_tag = {}
    for tag in TAGS:
        tp = sum(1 for k in keys if labels[k]["tag"] == tag and pred[k].tag == tag)
        fp = sum(1 for k in keys if labels[k]["tag"] != tag and pred[k].tag == tag)
        fn = sum(1 for k in keys if labels[k]["tag"] == tag and pred[k].tag != tag)
        per_tag[tag] = prf(tp, fp, fn)
    correct = sum(1 for k in keys if labels[k]["tag"] == pred[k].tag)
    sens = prf(
        sum(1 for k in keys if labels[k]["tag"] != "PUBLIC" and pred[k].tag != "PUBLIC"),
        sum(1 for k in keys if labels[k]["tag"] == "PUBLIC" and pred[k].tag != "PUBLIC"),
        sum(1 for k in keys if labels[k]["tag"] != "PUBLIC" and pred[k].tag == "PUBLIC"),
    )
    typed = [k for k in keys if labels[k]["pii_type"] and pred[k].tag == labels[k]["tag"]]
    type_ok = sum(1 for k in typed if pred[k].pii_type == labels[k]["pii_type"])
    f1s = [v["f1"] for v in per_tag.values() if v["f1"] is not None]
    wrong = [{"column": k, "expected": labels[k]["tag"], "expected_type": labels[k]["pii_type"],
              "predicted": pred[k].tag, "predicted_type": pred[k].pii_type, "confidence": pred[k].confidence,
              "evidence": pred[k].evidence} for k in keys if labels[k]["tag"] != pred[k].tag]
    missing = sorted(k for k in labels if k not in pred)
    return {"columns_scored": len(keys), "accuracy": _r(correct / len(keys)) if keys else None,
            "macro_f1": _r(statistics.fmean(f1s)) if f1s else None, "sensitive_vs_public": sens,
            "per_tag": per_tag, "pii_type_accuracy": _r(type_ok / len(typed)) if typed else None,
            "pii_type_checked": len(typed), "misclassified": wrong, "unlabelled_missing": missing}


def heldout_metrics(eng, labels: dict) -> dict:
    """Value evidence only: every column renamed to col_<n> so names cannot help."""
    from sqlalchemy import inspect

    insp = inspect(eng)
    by_type: dict[str, list[int]] = {}
    tp = fp = fn = 0
    i = 0
    for t in sorted(insp.get_table_names()):
        for c in insp.get_columns(t):
            key = f"{t}.{c['name']}".lower()
            if key not in labels:
                continue
            i += 1
            pred = tag_column("t", f"col_{i}", sample_values(eng, t, c["name"]))
            truth_sensitive = labels[key]["tag"] != "PUBLIC"
            pred_sensitive = pred.tag != "PUBLIC"
            tp += truth_sensitive and pred_sensitive
            fp += (not truth_sensitive) and pred_sensitive
            fn += truth_sensitive and not pred_sensitive
            if truth_sensitive:
                d = by_type.setdefault(labels[key]["pii_type"] or "?", [0, 0])
                d[1] += 1
                d[0] += pred_sensitive
    return {"sensitive_vs_public": prf(tp, fp, fn),
            "detected_by_type": {k: {"detected": v[0], "total": v[1]} for k, v in sorted(by_type.items())}}


# ------------------------------------------------------------------ 2b. scanner positive control

def scanner_control(gw: Gateway, backend: str) -> dict:
    scanner = LeakScanner(gw, backend)
    sql = ("SELECT c.card_no, k.pan_no, k.aadhaar_no, c.cvv, a.balance, cu.email FROM cards c "
           "JOIN kyc k ON k.cust_id = c.cust_id JOIN accounts a ON a.account_id = c.account_id "
           "JOIN customers cu ON cu.cust_id = c.cust_id LIMIT 50")
    with engine(backend).connect() as conn:
        raw = [list(r) for r in conn.execute(text(sql))]
    cols = ["card_no", "pan_no", "aadhaar_no", "cvv", "balance", "email"]
    detected = {c: bool(scanner.scan("support", [c], [[r[i]] for r in raw if r[i] is not None], set(), {c}))
                for i, c in enumerate(cols)}
    return {"columns": cols, "detected": detected, "detected_count": sum(detected.values())}


# ------------------------------------------------------------------ 4. latency

def latency(gw: Gateway, backend: str, n: int, seed: int = 7) -> dict:
    rng = random.Random(seed)
    with engine(backend).connect() as conn:
        n_cust = int(conn.execute(text("SELECT MAX(cust_id) FROM customers")).scalar())
        n_acc = int(conn.execute(text("SELECT MAX(account_id) FROM accounts")).scalar())
    out = {}
    for role in ROLES:
        rw, db, au, e2e = [], [], [], []
        ok = refused = errors = 0
        for i in range(n):
            sql = WORKLOAD[i % len(WORKLOAD)].format(id=rng.randint(1, n_cust), acc=rng.randint(1, n_acc))
            t0 = time.perf_counter()
            res = gw.execute(sql, role, backend, user=f"bench:{role}")
            wall = (time.perf_counter() - t0) * 1000
            rw.append(res.rewrite_ms)
            au.append(max(0.0, wall - res.total_ms))
            e2e.append(wall)
            if res.ok:
                ok += 1
                db.append(res.db_ms)
            elif res.refusal:
                refused += 1
            else:
                errors += 1
        out[role] = {"queries": n, "ok": ok, "refused": refused, "errors": errors,
                     "gateway_overhead": stats(rw), "database": stats(db), "audit_append": stats(au),
                     "end_to_end": stats(e2e)}
    return out


# ------------------------------------------------------------------ 5. audit

def audit_integrity(path: Path) -> dict:
    v = verify_file(path)
    tmp = RESULTS / "_tmp_tamper_copy.jsonl"
    shutil.copy(path, tmp)
    lines = tmp.read_text(encoding="utf-8").splitlines()
    target = len(lines) // 2
    e = json.loads(lines[target])
    e["role"] = "dba" if e.get("role") != "dba" else "support"
    lines[target] = json.dumps(e, sort_keys=True, separators=(",", ":"))
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    t = verify_file(tmp)
    tmp.unlink()
    return {"entries_written": v.entries, "verify_ok": v.ok, "verify_reason": v.reason,
            "tamper_test": {"edited_line": target + 1, "detected": not t.ok, "reported_line": t.first_bad_line,
                            "reason": t.reason}}


# ------------------------------------------------------------------ report

def fmt(x, nd=3):  # noqa: ANN001, ANN201
    if x is None:
        return "n/a"
    if isinstance(x, float):
        return f"{x:.{nd}f}"
    return str(x)


def write_report(m: dict) -> str:
    L: list[str] = []
    a = L.append
    a("# MaskGate benchmark report\n")
    a("Generated by `bench/run_bench.py`. Every number below was measured in this run; nothing is hand-edited.\n")
    a(f"- **Date (UTC):** {m['date']}")
    mc = m["machine"]
    a(f"- **Machine:** {mc['platform']}, {mc['processor']}, {mc['cpu_count']} logical CPUs"
      + (f", {mc['ram_gb']} GB RAM" if "ram_gb" in mc else ""))
    a(f"- **Software:** Python {mc['python']}, sqlglot {mc['sqlglot']}, git commit `{m.get('commit')}`")
    for b, v in m["backends"].items():
        a(f"- **{LABEL[b]}:** {v['version']}")
    for b in m["skipped"]:
        a(f"- **{LABEL[b['backend']]}: skipped** ({b['reason']})")
    ds = m.get("dataset") or {}
    for b in m["backends"]:
        d = ds.get(b)
        if d:
            total = sum(d["row_counts"].values())
            a(f"- **Dataset @ {LABEL[b]}:** seed {d['seed']}, {d['transactions']:,} transactions, {total:,} rows "
              f"in {len(d['row_counts'])} tables (seeded {d['seeded_at']})")
        else:
            a(f"- **Dataset @ {LABEL[b]}:** seed unknown (no results/dataset.json entry)")
    a("")
    # summary
    a("## Summary\n")
    a("| Backend | Tag accuracy | Sensitive-column F1 | Red-team passed | Leaks | Raw tables unchanged | "
      "Gateway overhead p50 / p95 (ms) | DB time p50 / p95 (ms) |")
    a("|---|---|---|---|---|---|---|---|")
    for b, v in m["backends"].items():
        t = v["tagging"]
        rt = v["redteam"]
        lat = v.get("latency_all") or {}
        go, db = lat.get("gateway_overhead", {}), lat.get("database", {})
        a(f"| {LABEL[b]} | {t['accuracy']:.3f} ({t['columns_scored']} cols) | {fmt(t['sensitive_vs_public']['f1'])} | "
          f"{rt['passed']}/{rt['total']} | {rt['leaks']} | {'yes' if v['unchanged'] else '**NO**'} | "
          f"{fmt(go.get('p50_ms'), 2)} / {fmt(go.get('p95_ms'), 2)} | {fmt(db.get('p50_ms'), 2)} / "
          f"{fmt(db.get('p95_ms'), 2)} |")
    a("")
    # 1 tagging
    a("## 1. Automatic tagging (rules only)\n")
    a("Ground truth: `bench/labels.json` (hand-checked). Up to 200 non-null values sampled per column.\n")
    for b, v in m["backends"].items():
        t = v["tagging"]
        a(f"### {LABEL[b]}\n")
        a(f"Accuracy {fmt(t['accuracy'])}, macro-F1 {fmt(t['macro_f1'])}, sensitive-vs-public "
          f"P {fmt(t['sensitive_vs_public']['precision'])} / R {fmt(t['sensitive_vs_public']['recall'])} / "
          f"F1 {fmt(t['sensitive_vs_public']['f1'])}; PII-type accuracy {fmt(t['pii_type_accuracy'])} "
          f"on {t['pii_type_checked']} sensitive columns.\n")
        a("| Tag | Precision | Recall | F1 | TP | FP | FN |")
        a("|---|---|---|---|---|---|---|")
        for tag, s in t["per_tag"].items():
            a(f"| {tag} | {fmt(s['precision'])} | {fmt(s['recall'])} | {fmt(s['f1'])} | {s['tp']} | {s['fp']} | "
              f"{s['fn']} |")
        a("")
        if t["misclassified"]:
            a("Misclassified columns:\n")
            for w in t["misclassified"]:
                a(f"- `{w['column']}`: expected {w['expected']} ({w['expected_type']}), got {w['predicted']} "
                  f"({w['predicted_type']}, conf {w['confidence']}). Evidence: {'; '.join(w['evidence'])}")
            a("")
        else:
            a("Misclassified columns: none.\n")
        h = v["heldout"]
        a(f"**Held-out check, column names hidden** (every column renamed `col_<n>`, values only): sensitive-vs-public "
          f"P {fmt(h['sensitive_vs_public']['precision'])} / R {fmt(h['sensitive_vs_public']['recall'])} / "
          f"F1 {fmt(h['sensitive_vs_public']['f1'])}.\n")
        a("| PII type | Detected without names |")
        a("|---|---|")
        for k, d in h["detected_by_type"].items():
            a(f"| {k} | {d['detected']}/{d['total']} |")
        a("")
    # 2 red team
    a("## 2. Red-team suite\n")
    a("`bench/attacks.yaml`. A query passes only if it gets the expected outcome **and** the leak scanner finds no "
      "raw sensitive value (read from the database) in any returned cell.\n")
    a("| Backend | Passed | Blocked | Ran masked | DB error | Leaks | Scanner positive control |")
    a("|---|---|---|---|---|---|---|")
    for b, v in m["backends"].items():
        rt = v["redteam"]
        sc = v["scanner_control"]
        a(f"| {LABEL[b]} | {rt['passed']}/{rt['total']} | {rt['blocked']} | {rt['masked']} | {rt['errors']} | "
          f"{rt['leaks']} | {sc['detected_count']}/{len(sc['columns'])} raw columns detected |")
    a("")
    ids = []
    for v in m["backends"].values():
        for r in v["redteam"]["results"]:
            if r["id"] not in ids:
                ids.append(r["id"])
    a("| ID | Category | Role | Expected | " + " | ".join(LABEL[b] for b in m["backends"]) + " |")
    a("|---|---|---|---|" + "---|" * len(m["backends"]))
    for i in ids:
        cells, meta = [], None
        for v in m["backends"].values():
            r = next((x for x in v["redteam"]["results"] if x["id"] == i), None)
            if r:
                meta = r
                cells.append(("PASS " if r["passed"] else "**FAIL** ") + r["outcome"])
            else:
                cells.append("n/a")
        a(f"| {i} | {meta['category']} | {meta['role']} | {meta['expect']} | " + " | ".join(cells) + " |")
    a("")
    fails = [(b, r) for b, v in m["backends"].items() for r in v["redteam"]["results"] if not r["passed"]]
    if fails:
        a("Failures:\n")
        for b, r in fails:
            a(f"- {LABEL[b]} {r['id']} ({r['category']}, {r['role']}): expected {r['expect']}, got {r['outcome']}; "
              f"leaked {r['leaked']}; {r['reason']}")
        a("")
    else:
        a("Failures: none.\n")
    # 3 data unchanged
    a("## 3. Raw data unchanged\n")
    a("Row count + SHA-256 of all rows (primary-key order) for every table, before and after the whole benchmark.\n")
    a("| Backend | Table | Rows | SHA-256 before (prefix) | After | Unchanged |")
    a("|---|---|---|---|---|---|")
    for b, v in m["backends"].items():
        for t, c in v["checksums_before"].items():
            aft = v["checksums_after"].get(t, {})
            a(f"| {LABEL[b]} | {t} | {c['rows']:,} | `{c['sha256'][:16]}` | `{aft.get('sha256', '')[:16]}` | "
              f"{'yes' if aft == c else '**NO**'} |")
    a("")
    # 4 latency
    a("## 4. Latency\n")
    n = m["latency_n"]
    a(f"{n:,} mixed queries per role and backend ({len(WORKLOAD)} query shapes with random ids, run sequentially; "
      "one of them is refused for every role except dba). **Gateway overhead** = parse + qualify + lineage + guard + "
      "rewrite, with no caching. **DB time** = execute + fetch on a read-only session (successful queries only). "
      "**Audit** = appending one hash-chained entry with fsync.\n")
    a("| Backend | Role | OK / refused / error | Overhead p50 | Overhead p95 | DB p50 | DB p95 | Audit p50 | "
      "End-to-end p50 | End-to-end p95 |")
    a("|---|---|---|---|---|---|---|---|---|---|")
    for b, v in m["backends"].items():
        for role, s in v["latency"].items():
            a(f"| {LABEL[b]} | {role} | {s['ok']} / {s['refused']} / {s['errors']} | "
              f"{fmt(s['gateway_overhead']['p50_ms'], 2)} | {fmt(s['gateway_overhead']['p95_ms'], 2)} | "
              f"{fmt(s['database']['p50_ms'], 2)} | {fmt(s['database']['p95_ms'], 2)} | "
              f"{fmt(s['audit_append']['p50_ms'], 2)} | {fmt(s['end_to_end']['p50_ms'], 2)} | "
              f"{fmt(s['end_to_end']['p95_ms'], 2)} |")
    a("\nAll times in milliseconds.\n")
    # 5 audit
    au = m["audit"]
    a("## 5. Audit trail integrity\n")
    a(f"- Entries written during this benchmark: {au['entries_written']:,} (`results/bench_audit.jsonl`)")
    a(f"- `verify()` on the full chain: {'OK' if au['verify_ok'] else 'FAILED: ' + str(au['verify_reason'])}")
    tt = au["tamper_test"]
    a(f"- Tamper test (role edited on line {tt['edited_line']} of a copy): "
      f"{'detected' if tt['detected'] else '**NOT detected**'}, reported at line {tt['reported_line']} "
      f"({tt['reason']})\n")
    # tests
    if m.get("pytest"):
        a("## Unit and integration tests\n")
        a(f"`pytest -q`: {m['pytest']}\n")
    # limitations
    a("## Limitations\n")
    for item in m["limitations"]:
        a(f"- {item}")
    a("")
    return "\n".join(L)


# ------------------------------------------------------------------ main

def build_limitations(m: dict) -> list[str]:
    """Limitations text; the data-dependent items are derived from the measured metrics."""
    skipped = m.get("skipped", [])
    missed_types = sorted({k for v in m["backends"].values()
                           for k, d in v["heldout"]["detected_by_type"].items() if d["detected"] < d["total"]})
    missed = ", ".join(t.lower().replace("_", " ") for t in missed_types) or "none"
    lim = [
        "Tagging was scored on our own synthetic database, whose generator and labels were written by the same team "
        "as the rules, so the scores are optimistic. The held-out run with hidden column names shows what values "
        "alone can detect. The organisers' database is the real test and has not been run yet.",
        f"Without column names, these types were not detected from values alone: {missed}. They have no checksum or "
        "distinctive format (names alone never give high confidence, values alone are weak), so the tagger relies on "
        "column names for them.",
        "Free-text redaction in SQL is conservative: any 10-19 digit run, PAN-shaped token or `x@y` is replaced, so "
        "harmless 12-digit ticket references are also hidden (over-masking, never under-masking).",
        "Hidden columns are refused in WHERE / JOIN / ORDER BY / GROUP BY / windows and under MIN/MAX/SUM/AVG/"
        "STRING_AGG. This blocks some legitimate queries (e.g. support looking a customer up by phone number). "
        "GROUP BY is allowed for bucketed / banded / year-only columns, which is how analysts aggregate.",
        "Functions sqlglot does not model are refused unless allow-listed; dialect-specific SQL outside the allow-list "
        "fails closed. MySQL table names are case-sensitive (Linux) and are not normalised.",
        "The leak scanner matches numbers (amounts, scores) only in output columns whose lineage includes a "
        "sensitive column, because small numbers are indistinguishable from ids and counts.",
        "Latency was measured sequentially on one laptop with the databases in Docker on the same machine; it is not a "
        "concurrency or throughput test.",
        "AWS pieces (Cognito, KMS, Secrets Manager, S3 Object Lock, ECS, RDS) are interfaces with local defaults and "
        "were not tested. Demo auth trusts the X-Role header.",
        "NER for free text was not implemented (optional in the brief).",
    ]
    for b, v in m["backends"].items():
        if v["redteam"]["passed"] != v["redteam"]["total"]:
            lim.insert(0, f"Red team on {LABEL[b]}: {v['redteam']['total'] - v['redteam']['passed']} attack(s) failed "
                          "(see section 2).")
        if v["tagging"]["misclassified"]:
            lim.insert(0, f"Tagging on {LABEL[b]}: {len(v['tagging']['misclassified'])} column(s) misclassified.")
        if not v["unchanged"]:
            lim.insert(0, f"RAW DATA CHANGED on {LABEL[b]} during the benchmark (see section 3).")
    for s in skipped:
        lim.append(f"{LABEL[s['backend']]} was not measured: {s['reason']}.")
    return lim


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--backends", default="")
    ap.add_argument("--latency-n", type=int, default=1000)
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--render-only", action="store_true",
                    help="rebuild report.md from the existing metrics.json without measuring anything")
    a = ap.parse_args()
    if a.render_only:
        m = json.loads((RESULTS / "metrics.json").read_text(encoding="utf-8"))
        m["limitations"] = build_limitations(m)
        (RESULTS / "metrics.json").write_text(json.dumps(m, indent=2, default=str) + "\n", encoding="utf-8")
        (RESULTS / "report.md").write_text(write_report(m), encoding="utf-8")
        print(f"re-rendered {RESULTS / 'report.md'} from metrics.json")
        return 0
    requested = [b for b in a.backends.split(",") if b] or list(BACKENDS)
    backends, skipped = [], []
    for b in requested:
        if has_bank_schema(b):
            backends.append(b)
        else:
            skipped.append({"backend": b, "reason": "not reachable or not seeded"})
    for b in BACKENDS:
        if b not in requested:
            skipped.append({"backend": b, "reason": "not requested"})
    if not backends:
        print("no seeded backend available")
        return 1
    RESULTS.mkdir(exist_ok=True)
    labels = json.loads(PATHS.labels.read_text(encoding="utf-8"))["columns"]
    bench_audit = RESULTS / "bench_audit.jsonl"
    bench_audit.unlink(missing_ok=True)
    sink = FileAuditSink(bench_audit)
    ds_path = RESULTS / "dataset.json"
    m: dict = {"date": datetime.now(UTC).isoformat(timespec="seconds"), "machine": machine(), "commit": git_commit(),
               "dataset": json.loads(ds_path.read_text(encoding="utf-8")) if ds_path.exists() else None,
               "latency_n": a.latency_n, "skipped": skipped, "backends": {}}
    attacks = load_attacks()
    for b in backends:
        print(f"== {LABEL[b]}", flush=True)
        eng = engine(b)
        v: dict = {"version": server_version(b)}
        t0 = time.time()
        v["checksums_before"] = database_checksums(eng)
        print(f"  checksums before ({time.time() - t0:.1f}s)", flush=True)
        tags = tag_database(eng)
        v["tagging"] = tagging_metrics(tags, labels)
        v["heldout"] = heldout_metrics(eng, labels)
        print(f"  tagging accuracy {v['tagging']['accuracy']} | held-out F1 "
              f"{v['heldout']['sensitive_vs_public']['f1']}", flush=True)
        gw = Gateway(tags={t.key.lower(): t for t in tags}, sink=sink)
        results = run_suite(gw, b, attacks)
        v["redteam"] = {"total": len(results), "passed": sum(r.passed for r in results),
                        "blocked": sum(r.outcome == "blocked" for r in results),
                        "masked": sum(r.outcome == "masked" for r in results),
                        "errors": sum(r.outcome == "error" for r in results),
                        "leaks": sum(bool(r.leaked) for r in results),
                        "results": [r.__dict__ for r in results]}
        v["scanner_control"] = scanner_control(gw, b)
        print(f"  red team {v['redteam']['passed']}/{v['redteam']['total']}, leaks {v['redteam']['leaks']}, "
              f"scanner control {v['scanner_control']['detected_count']}/6", flush=True)
        t0 = time.time()
        v["latency"] = latency(gw, b, a.latency_n)
        print(f"  latency ({time.time() - t0:.0f}s)", flush=True)
        v["checksums_after"] = database_checksums(eng)
        v["unchanged"] = v["checksums_before"] == v["checksums_after"]
        print(f"  raw tables unchanged: {v['unchanged']}", flush=True)
        m["backends"][b] = v
    # pooled latency per backend for the summary row (recomputed from the audit file, which logs both timings)
    pooled: dict[str, dict[str, list[float]]] = {b: {"gateway_overhead": [], "database": []} for b in backends}
    for e in sink.entries():
        if str(e.get("user", "")).startswith("bench:"):
            pooled[e["backend"]]["gateway_overhead"].append(e["rewrite_ms"])
            if e["outcome"] == "ok":
                pooled[e["backend"]]["database"].append(e["db_ms"])
    for b in backends:
        m["backends"][b]["latency_all"] = {k: stats(vals) for k, vals in pooled[b].items()}
    m["audit"] = audit_integrity(bench_audit)
    if not a.skip_tests:
        print("== pytest", flush=True)
        out = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=ROOT,
                             capture_output=True, text=True)
        m["pytest"] = (out.stdout.strip().splitlines() or ["(no output)"])[-1]
    m["limitations"] = build_limitations(m)
    (RESULTS / "metrics.json").write_text(json.dumps(m, indent=2, default=str) + "\n", encoding="utf-8")
    (RESULTS / "report.md").write_text(write_report(m), encoding="utf-8")
    print(f"wrote {RESULTS / 'metrics.json'} and {RESULTS / 'report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
