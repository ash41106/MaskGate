"""Cross-platform task runner (Windows has no ``make``). Mirrors the Makefile targets.

Usage: python tasks.py <up|down|seed|tag|test|bench|ui|api|demo|lint> [--rows N]
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable


def run(*args: str) -> None:
    print("+", " ".join(args), flush=True)
    subprocess.run(args, cwd=ROOT, check=True)


def wait_healthy(timeout: int = 180) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Health.Status}}", "maskgate-postgres", "maskgate-mysql"],
            capture_output=True,
            text=True,
        ).stdout.split()
        if out == ["healthy", "healthy"]:
            return
        time.sleep(3)
    print("warning: databases did not become healthy in time", file=sys.stderr)


def main(argv: list[str]) -> None:
    if not argv:
        print(__doc__)
        return
    task, rest = argv[0], argv[1:]
    rows = rest[rest.index("--rows") + 1] if "--rows" in rest else "100000"
    if task == "up":
        run("docker", "compose", "up", "-d")
        wait_healthy()
    elif task == "down":
        run("docker", "compose", "down")
    elif task == "seed":
        for b in ("sqlite", "postgres", "mysql"):
            run(PY, "-m", "maskgate.seed.generate", "--backend", b, "--rows", rows, "--seed", "42")
    elif task == "tag":
        run(PY, "-m", "maskgate.cli", "tag", "--backend", "postgres")
    elif task == "test":
        run(PY, "-m", "pytest", "-q")
    elif task == "lint":
        run(PY, "-m", "ruff", "check", ".")
    elif task == "bench":
        run(PY, "bench/run_bench.py")
    elif task == "ui":
        run(PY, "-m", "streamlit", "run", "ui/app.py")
    elif task == "api":
        run(PY, "-m", "uvicorn", "maskgate.api:app", "--port", "8000")
    elif task == "demo":
        main(["up"])
        main(["seed", "--rows", rows])
        main(["tag"])
        main(["bench"])
        run(PY, "bench/worked_example.py")
    else:
        sys.exit(f"unknown task {task!r}")


if __name__ == "__main__":
    main(sys.argv[1:])
