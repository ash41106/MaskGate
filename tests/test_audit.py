"""Audit chain: append, verify, and tamper detection on a copy of the file."""

from __future__ import annotations

import json
import shutil
import threading

from maskgate.audit import GENESIS, FileAuditSink, verify_file


def _fill(path, n=5):
    sink = FileAuditSink(path)
    for i in range(n):
        sink.append({"user": "u", "role": "support", "backend": "sqlite", "sql_sha256": f"{i:064x}",
                     "outcome": "ok", "row_count": i, "decisions": [{"output": "card_no", "action": "partial_card"}]})
    return sink


def test_chain_links_and_verifies(tmp_path):
    sink = _fill(tmp_path / "a.jsonl")
    entries = list(sink.entries())
    assert entries[0]["prev_hash"] == GENESIS
    for a, b in zip(entries, entries[1:], strict=False):
        assert b["prev_hash"] == a["entry_hash"]
    r = sink.verify()
    assert r.ok and r.entries == 5


def test_tamper_edit_is_caught_on_a_copy(tmp_path):
    original = tmp_path / "a.jsonl"
    _fill(original)
    copy = tmp_path / "tampered.jsonl"
    shutil.copy(original, copy)
    lines = copy.read_text(encoding="utf-8").splitlines()
    e = json.loads(lines[2])
    e["role"] = "dba"  # someone tries to hide who ran a query
    lines[2] = json.dumps(e, sort_keys=True, separators=(",", ":"))
    copy.write_text("\n".join(lines) + "\n", encoding="utf-8")
    r = verify_file(copy)
    assert not r.ok and r.first_bad_line == 3 and "edited" in r.reason
    assert verify_file(original).ok  # the original is untouched


def test_tamper_rehash_is_still_caught(tmp_path):
    # Recomputing the edited entry's own hash breaks the next entry's prev_hash link.
    from maskgate.audit import entry_hash

    p = tmp_path / "a.jsonl"
    _fill(p)
    lines = p.read_text(encoding="utf-8").splitlines()
    e = json.loads(lines[1])
    e["row_count"] = 999
    e["entry_hash"] = entry_hash(e["prev_hash"], {k: v for k, v in e.items() if k != "entry_hash"})
    lines[1] = json.dumps(e)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    r = verify_file(p)
    assert not r.ok and r.first_bad_line == 3 and "prev_hash" in r.reason


def test_deletion_is_caught(tmp_path):
    p = tmp_path / "a.jsonl"
    _fill(p)
    lines = p.read_text(encoding="utf-8").splitlines()
    del lines[1]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    r = verify_file(p)
    assert not r.ok and r.first_bad_line == 2


def test_concurrent_appends_keep_the_chain(tmp_path):
    p = tmp_path / "c.jsonl"
    sink = FileAuditSink(p)

    def work():
        for _ in range(25):
            sink.append({"user": "t", "outcome": "ok"})

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    r = verify_file(p)
    assert r.ok and r.entries == 100


def test_tail_newest_first(tmp_path):
    sink = _fill(tmp_path / "a.jsonl")
    t = sink.tail(2)
    assert [e["row_count"] for e in t] == [4, 3]


def test_concurrent_processes_keep_the_chain(tmp_path):
    import subprocess
    import sys

    p = tmp_path / "proc.jsonl"
    code = ("import sys; from maskgate.audit import FileAuditSink; s = FileAuditSink(sys.argv[1]);\n"
            "[s.append({'user': 'p', 'outcome': 'ok'}) for _ in range(20)]")
    procs = [subprocess.Popen([sys.executable, "-c", code, str(p)]) for _ in range(4)]
    assert all(pr.wait(timeout=120) == 0 for pr in procs)
    r = verify_file(p)
    assert r.ok and r.entries == 80
