"""Rule-based sensitivity tagger: combines column-name evidence with sampled-value evidence.

No ML and no LLMs: just weighted regexes on names and validator pass rates on values.
Confidence for a candidate PII type is a noisy-OR of the two evidence sources::

    confidence = 1 - (1 - value_score) * (1 - name_score)

Names are capped at 0.5, so a name alone never reaches high confidence. If the sampled values
clearly contradict a name (e.g. a column called ``customer_uid`` whose values fail the Aadhaar
checksum), the name evidence is discarded.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, inspect, text

from maskgate.config import PATHS
from maskgate.tagger import rules
from maskgate.tagger.validators import CHECK_LABEL, VALIDATORS, find_pii_in_text

SAMPLE_SIZE = 200
MIN_SAMPLES_TO_CONTRADICT = 10


@dataclass
class ColumnTag:
    """Tagging decision for one column."""

    table: str
    column: str
    tag: str
    pii_type: str | None
    confidence: float
    evidence: list[str] = field(default_factory=list)
    sql_type: str | None = None
    sampled: int = 0

    @property
    def key(self) -> str:
        return f"{self.table}.{self.column}"


def _pass_rate(kind: str, values: list[Any]) -> tuple[int, float]:
    ok = VALIDATORS[kind]
    n = sum(1 for v in values if ok(v))
    return n, (n / len(values) if values else 0.0)


def _free_text_score(values: list[Any]) -> tuple[float, list[str]]:
    """Score for 'free text with embedded PII'. Returns (score, evidence)."""
    strs = [v for v in values if isinstance(v, str)]
    if len(strs) < max(1, len(values) // 2):
        return 0.0, []
    avg_len = sum(len(s) for s in strs) / len(strs)
    avg_words = sum(len(s.split()) for s in strs) / len(strs)
    if avg_len < 30 or avg_words < 5:
        return 0.0, []
    kinds: dict[str, int] = {}
    hits = 0
    for s in strs:
        found = find_pii_in_text(s)
        if found:
            hits += 1
            for k, _a, _b in found:
                kinds[k] = kinds.get(k, 0) + 1
    share = hits / len(strs)
    if share < 0.05:
        return 0.0, [f"free text (avg {avg_words:.0f} words) but only {hits}/{len(strs)} values contain PII"]
    detail = ", ".join(f"{k} x{n}" for k, n in sorted(kinds.items(), key=lambda x: -x[1]))
    return min(0.95, 0.6 + share), [
        f"free text: {hits}/{len(strs)} values contain embedded PII ({detail})"
    ]


def tag_column(table: str, column: str, values: list[Any], sql_type: str | None = None) -> ColumnTag:
    """Tag one column from its name and a sample of its non-null values."""
    values = [v for v in values if v is not None and str(v).strip() != ""]
    evidence: list[str] = []
    scores: dict[str, float] = {}

    name_hits = {r.pii_type: r for r in rules.name_matches(column)}
    pass_info: dict[str, tuple[int, float]] = {k: _pass_rate(k, values) for k in VALIDATORS} if values else {}

    for kind in set(rules.VALUE_STRENGTH) | set(name_hits):
        n_score = name_hits[kind].weight if kind in name_hits else 0.0
        v_score = 0.0
        if values and kind in pass_info:
            hits, rate = pass_info[kind]
            strength = rules.VALUE_STRENGTH.get(kind, 0.3)
            v_score = strength * (rate if rate >= 0.8 else rate * 0.5)
            if kind in name_hits and kind in rules.CONTRADICTABLE and len(values) >= MIN_SAMPLES_TO_CONTRADICT \
                    and rate < 0.3:
                evidence.append(
                    f"name matches '{name_hits[kind].token(column)}' but only {hits}/{len(values)} values "
                    f"{CHECK_LABEL[kind]}: name evidence for {kind} ignored"
                )
                n_score = 0.0
        if not values:
            n_score = min(n_score, rules.NAME_ONLY_CAP)
        conf = round(1 - (1 - v_score) * (1 - n_score), 6)
        if conf > 0:
            scores[kind] = conf

    ft_score, ft_evidence = _free_text_score(values)
    if ft_score:
        scores["FREE_TEXT"] = ft_score
    evidence.extend(ft_evidence)

    best_kind, best = (max(scores.items(), key=lambda kv: kv[1]) if scores else (None, 0.0))

    # Human-readable evidence for the winning type (and the runner-up when it is close)
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])[:2]
    for kind, _s in ranked:
        if kind in name_hits and not any(e.startswith("name matches") and kind in e for e in evidence):
            rule = name_hits[kind]
            evidence.insert(0, f"name matches '{rule.token(column)}' ({kind}, weight {rule.weight})")
        if kind in pass_info:
            hits, rate = pass_info[kind]
            if hits:
                evidence.append(f"{hits}/{len(values)} values {CHECK_LABEL[kind]}")
    if not values:
        evidence.append("no non-null values to sample: name evidence only (capped)")

    # With nothing to sample, a strong name match is enough to tag (fail-safe), at capped confidence.
    threshold = rules.NAME_ONLY_THRESHOLD if not values else rules.TAG_THRESHOLD
    if best_kind and best >= threshold:
        tag = rules.TYPE_TO_TAG[best_kind]
        conf = best
        pii_type: str | None = best_kind
        evidence.append(f"decision: {best_kind} -> {tag} (confidence {best:.2f})")
    else:
        tag, pii_type, conf = rules.PUBLIC, None, 1 - best
        why = f"best candidate {best_kind} at {best:.2f}" if best_kind else "no name or value evidence"
        evidence.append(f"decision: PUBLIC ({why}, below threshold {rules.TAG_THRESHOLD})")
    return ColumnTag(table, column, tag, pii_type, round(conf, 3), evidence, sql_type, len(values))


def sample_values(eng: Engine, table: str, column: str, n: int = SAMPLE_SIZE) -> list[Any]:
    """Up to ``n`` non-null values of a column (read-only SELECT)."""
    q = eng.dialect.identifier_preparer.quote
    sql = f"SELECT {q(column)} FROM {q(table)} WHERE {q(column)} IS NOT NULL LIMIT {int(n)}"
    with eng.connect() as conn:
        return [r[0] for r in conn.execute(text(sql))]


def tag_database(eng: Engine, sample_size: int = SAMPLE_SIZE) -> list[ColumnTag]:
    """Tag every column of every table. Only reads; never writes to the database."""
    insp = inspect(eng)
    out: list[ColumnTag] = []
    for t in sorted(insp.get_table_names()):
        for c in insp.get_columns(t):
            vals = sample_values(eng, t, c["name"], sample_size)
            out.append(tag_column(t, c["name"], vals, str(c["type"])))
    return out


def save_tags(tags: list[ColumnTag], source: str, path: Path = PATHS.tags) -> Path:
    """Write tags to JSON (never to the database)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "source": source,
        "columns": {t.key: {k: v for k, v in asdict(t).items() if k not in ("table", "column")} for t in tags},
    }
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path


def load_tags(path: Path = PATHS.tags) -> dict[str, ColumnTag]:
    """Read tags written by :func:`save_tags`, keyed by ``table.column`` (lower-case)."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    out = {}
    for key, d in doc["columns"].items():
        table, column = key.split(".", 1)
        out[key.lower()] = ColumnTag(table=table, column=column, **d)
    return out


def safe_url(url: str) -> str:
    """URL with the password removed, for logs and reports."""
    from sqlalchemy.engine import make_url

    return make_url(url).render_as_string(hide_password=True)
