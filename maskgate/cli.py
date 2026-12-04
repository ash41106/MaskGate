"""MaskGate command line.

    maskgate tag --backend postgres            # or --url <SQLAlchemy URL>
    maskgate query --role support --backend postgres "SELECT * FROM cards LIMIT 5"
    maskgate audit verify | maskgate audit tail -n 20
    maskgate checksum --backend mysql
    maskgate bench
"""

from __future__ import annotations

import json
import subprocess
import sys

import typer
from rich.console import Console
from rich.table import Table

from maskgate.config import BACKENDS, ROOT, db_url

app = typer.Typer(add_completion=False, help="Role-aware PII masking gateway (Zenith 2K26, BFSI-01).")
audit_app = typer.Typer(help="Audit trail commands.")
app.add_typer(audit_app, name="audit")
console = Console()

ACTION_STYLE = {"raw": "", "redact": "red", "hmac": "cyan", "partial_card": "yellow", "last4": "yellow",
                "partial": "yellow", "partial_email": "yellow", "bucket": "magenta", "bucket_score": "magenta",
                "year_only": "magenta", "redact_pii": "red", "null": "red"}


@app.command()
def tag(
    backend: str = typer.Option("postgres", help="sqlite | postgres | mysql"),
    url: str | None = typer.Option(None, help="SQLAlchemy URL; overrides --backend"),
) -> None:
    """Auto-tag every column (rules only) and write results/tags.json."""
    from maskgate.tagger.__main__ import run

    run(url or db_url(backend))


@app.command()
def query(
    sql: str = typer.Argument(..., help="a single SELECT statement"),
    role: str = typer.Option(..., "--role", "-r", help="support | analyst | auditor | dba"),
    backend: str = typer.Option("postgres", "--backend", "-b"),
    user: str = typer.Option("cli", help="user name for the audit trail"),
    show_sql: bool = typer.Option(True, help="print the rewritten SQL"),
    as_json: bool = typer.Option(False, "--json", help="print the full result as JSON"),
) -> None:
    """Run a query through the gateway as a role."""
    from maskgate.gateway import default_gateway

    if backend not in BACKENDS:
        raise typer.BadParameter(f"backend must be one of {BACKENDS}")
    res = default_gateway().execute(sql, role, backend, user=user)
    if as_json:
        console.print_json(json.dumps(res.to_dict(), default=str))
        raise typer.Exit(0 if res.ok else 1)
    if not res.ok:
        console.print(f"[bold red]REFUSED[/] {res.refusal or res.error}")
        raise typer.Exit(1)
    actions = {d.output: d.action for d in res.decisions}
    t = Table(title=f"{role} @ {backend}: {res.row_count} row(s){' (truncated)' if res.truncated else ''}")
    for c in res.columns:
        a = actions.get(c, "raw")
        t.add_column(c if a == "raw" else f"{c}\n[{ACTION_STYLE.get(a, '')}]{a}[/]")
    for row in res.rows[:50]:
        t.add_row(*["NULL" if v is None else str(v) for v in row])
    console.print(t)
    d = Table(title="column decisions")
    for c in ("output", "sources", "tag", "action", "reason"):
        d.add_column(c, overflow="fold")
    for x in res.decisions:
        d.add_row(x.output, ", ".join(x.sources), x.tag, x.action, x.reason)
    console.print(d)
    if show_sql:
        console.print(f"[dim]{res.rewritten_sql}[/]")
    console.print(f"[dim]rewrite {res.rewrite_ms:.1f} ms | db {res.db_ms:.1f} ms | audit {res.audit_hash[:12]}[/]")


@audit_app.command("verify")
def audit_verify() -> None:
    """Walk the hash chain and report the first broken entry."""
    from maskgate.audit import default_sink

    r = default_sink().verify()
    if r.ok:
        console.print(f"[bold green]OK[/] chain intact ({r.entries} entries)")
    else:
        console.print(f"[bold red]BROKEN[/] at line {r.first_bad_line}: {r.reason}")
        raise typer.Exit(1)


@audit_app.command("tail")
def audit_tail(n: int = typer.Option(20, "-n")) -> None:
    """Show the newest audit entries."""
    from maskgate.audit import default_sink

    t = Table()
    for c in ("ts", "user", "role", "backend", "outcome", "rows", "reason"):
        t.add_column(c, overflow="fold")
    for e in default_sink().tail(n):
        t.add_row(e.get("ts", ""), e.get("user", ""), e.get("role", ""), e.get("backend", ""), e.get("outcome", ""),
                  str(e.get("row_count", "")), (e.get("reason") or "")[:80])
    console.print(t)


@app.command()
def checksum(backend: str = typer.Option("postgres", "--backend", "-b")) -> None:
    """Row count + SHA-256 of every raw table (proves the data is unchanged)."""
    from maskgate.db import database_checksums, engine

    t = Table(title=f"raw table checksums @ {backend}")
    for c in ("table", "rows", "sha256"):
        t.add_column(c)
    for name, v in database_checksums(engine(backend)).items():
        t.add_row(name, str(v["rows"]), v["sha256"])
    console.print(t)


@app.command()
def bench(backends: str = typer.Option("", help="comma-separated; default = all reachable")) -> None:
    """Run the benchmark; writes results/metrics.json and results/report.md."""
    args = [sys.executable, str(ROOT / "bench" / "run_bench.py")]
    if backends:
        args += ["--backends", backends]
    raise typer.Exit(subprocess.call(args, cwd=ROOT))


@app.command()
def roles() -> None:
    """List roles from policy.yaml."""
    from maskgate.policy import default_policy

    console.print(", ".join(default_policy().roles))


if __name__ == "__main__":
    app()
