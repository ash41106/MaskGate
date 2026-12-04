"""Save screenshots of the Streamlit UI to results/screenshots/ (needs `pip install playwright` and
`python -m playwright install chromium`).

Usage: python bench/screenshots.py [--backend postgres] [--port 8599]
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results" / "screenshots"
LABEL = {"postgres": "PostgreSQL", "mysql": "MySQL", "sqlite": "SQLite"}


def wait_for(url: str, timeout: float = 60) -> None:
    import httpx

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if httpx.get(url, timeout=2).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    raise TimeoutError(url)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default="postgres")
    ap.add_argument("--port", type=int, default=8599)
    a = ap.parse_args()
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("playwright not installed: pip install playwright && python -m playwright install chromium")
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [sys.executable, "-m", "streamlit", "run", str(ROOT / "ui" / "app.py"), "--server.port", str(a.port),
         "--server.headless", "true"],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        url = f"http://127.0.0.1:{a.port}"
        wait_for(url + "/_stcore/health")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1800, "height": 1050}, device_scale_factor=1)
            page.goto(url)
            page.get_by_text("Rewritten SQL and decisions").first.wait_for(timeout=90_000)
            if a.backend != "postgres":
                page.get_by_text(LABEL[a.backend], exact=True).click()
                page.get_by_role("button", name="Run for all four roles").click()
                time.sleep(4)
            time.sleep(2)
            page.screenshot(path=str(OUT / "role_view.png"), full_page=False)
            page.get_by_text("Rewritten SQL and decisions").first.click()
            time.sleep(1.5)
            page.screenshot(path=str(OUT / "role_view_decisions.png"), full_page=False)
            page.get_by_role("tab", name="Attacks").click()
            page.get_by_role("button", name=f"Run the red-team suite on {LABEL[a.backend]}").click()
            page.get_by_text("Leaks found").wait_for(timeout=180_000)
            time.sleep(2)
            page.screenshot(path=str(OUT / "attacks.png"), full_page=False)
            page.get_by_role("tab", name="Tagging").click()
            time.sleep(2)
            page.screenshot(path=str(OUT / "tagging.png"), full_page=False)
            page.get_by_role("tab", name="Audit").click()
            page.get_by_role("button", name="Verify chain").click()
            page.get_by_text("Chain intact").wait_for(timeout=60_000)
            time.sleep(1)
            page.screenshot(path=str(OUT / "audit.png"), full_page=False)
            browser.close()
        print(f"saved screenshots to {OUT}")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
