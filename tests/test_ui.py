"""Headless smoke test of the Streamlit app (no browser): every tab renders without exceptions."""

from __future__ import annotations

import pytest

from maskgate.config import PATHS
from maskgate.db import has_bank_schema


@pytest.mark.skipif(not PATHS.tags.exists() or not any(has_bank_schema(b) for b in ("sqlite", "postgres", "mysql")),
                    reason="needs tags and a seeded backend")
def test_app_renders(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest

    from maskgate import gateway
    from maskgate.audit import FileAuditSink

    monkeypatch.setattr(gateway, "default_sink", lambda: FileAuditSink(tmp_path / "ui_audit.jsonl"))
    at = AppTest.from_file("../ui/app.py", default_timeout=180).run()
    assert not at.exception, [e.value for e in at.exception]
    assert len(at.dataframe) >= 5  # comparison + 4 role cards (+ tags, audit)
    next(b for b in at.button if b.label == "Verify chain").click().run()
    assert not at.exception
