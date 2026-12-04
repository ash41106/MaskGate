"""``python -m maskgate.tagger [--backend B | --url URL]``: tag a database and print a table."""

from __future__ import annotations

import argparse

from rich.console import Console
from rich.table import Table

from maskgate.config import db_url
from maskgate.db import engine_for_url
from maskgate.tagger.tagger import ColumnTag, safe_url, save_tags, tag_database

TAG_STYLE = {"PII_HIGH": "bold red", "FINANCIAL_CONFIDENTIAL": "yellow", "PII_LOW": "magenta", "PUBLIC": "dim"}


def render(tags: list[ColumnTag], console: Console | None = None) -> None:
    """Print tags as a rich table."""
    console = console or Console()
    table = Table(title="MaskGate column tags", show_lines=False)
    for col in ("column", "tag", "pii_type", "conf", "evidence"):
        table.add_column(col, overflow="fold")
    for t in tags:
        style = TAG_STYLE.get(t.tag, "")
        ev = "; ".join(e for e in t.evidence if not e.startswith("decision"))
        table.add_row(t.key, f"[{style}]{t.tag}[/]", t.pii_type or "", f"{t.confidence:.2f}", ev)
    console.print(table)


def run(url: str) -> list[ColumnTag]:
    """Tag the database at ``url``, save results/tags.json and print the table."""
    tags = tag_database(engine_for_url(url))
    path = save_tags(tags, safe_url(url))
    render(tags)
    counts: dict[str, int] = {}
    for t in tags:
        counts[t.tag] = counts.get(t.tag, 0) + 1
    Console().print(f"wrote {path} | " + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
    return tags


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default="postgres")
    ap.add_argument("--url", default=None)
    a = ap.parse_args()
    run(a.url or db_url(a.backend))
