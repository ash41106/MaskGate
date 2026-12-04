"""Replay the Postman collection against a running API and check each request's expected status.

Usage: python postman/run_collection.py [--base http://127.0.0.1:8000] [--backend postgres]
(Equivalent to `newman run postman/maskgate.postman_collection.json` for the status checks.)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import httpx

COLLECTION = Path(__file__).with_name("maskgate.postman_collection.json")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--backend", default="postgres")
    a = ap.parse_args()
    coll = json.loads(COLLECTION.read_text(encoding="utf-8"))
    failures = 0
    for item in coll["item"]:
        req = item["request"]
        url = req["url"]["raw"].replace("{{baseUrl}}", a.base)
        headers = {h["key"]: h["value"] for h in req.get("header", [])}
        body = req.get("body", {}).get("raw")
        if body:
            body = body.replace("{{backend}}", a.backend)
        expect = int(re.search(r"status\((\d+)\)", item["event"][0]["script"]["exec"][0]).group(1))
        r = httpx.request(req["method"], url, headers=headers, content=body, timeout=60)
        ok = r.status_code == expect
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'} {r.status_code} (want {expect}) {item['name']}")
    print(f"{len(coll['item']) - failures}/{len(coll['item'])} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
