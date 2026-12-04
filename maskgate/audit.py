"""Hash-chained, append-only audit log.

Each line is one JSON entry::

    entry_hash = SHA-256(prev_hash + canonical_json(entry without entry_hash))

so editing, deleting or reordering any line breaks the chain from that point on, and
:func:`verify` reports the first broken entry.

The sink is an interface: :class:`FileAuditSink` (local JSONL) now; an S3 Object Lock sink later
(see ``deploy/aws/README.md``). Only a SHA-256 of the user's SQL is stored, because the SQL itself
may contain sensitive literals.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from maskgate.config import PATHS

GENESIS = "0" * 64


def canonical(entry: dict[str, Any]) -> str:
    """Canonical JSON: sorted keys, no whitespace, UTF-8 kept."""
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def entry_hash(prev_hash: str, body: dict[str, Any]) -> str:
    """Hash of one entry given the previous entry's hash."""
    return hashlib.sha256((prev_hash + canonical(body)).encode("utf-8")).hexdigest()


def sql_fingerprint(sql: str) -> str:
    """SHA-256 of the original SQL text."""
    return hashlib.sha256(sql.encode("utf-8")).hexdigest()


@dataclass
class VerifyResult:
    """Outcome of walking the chain."""

    ok: bool
    entries: int
    first_bad_line: int | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


class AuditSink(Protocol):
    """Where audit entries go. Local file now; S3 Object Lock in production."""

    def append(self, body: dict[str, Any]) -> dict[str, Any]: ...  # pragma: no cover

    def entries(self) -> Iterator[dict[str, Any]]: ...  # pragma: no cover


class _FileLock:
    """Tiny cross-process lock using an exclusively created lock file (works on Windows and POSIX)."""

    def __init__(self, path: Path, timeout: float = 10.0, stale: float = 30.0) -> None:
        self.path, self.timeout, self.stale = path, timeout, stale

    def __enter__(self) -> _FileLock:
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(fd)
                return self
            except (FileExistsError, PermissionError):
                # PermissionError: Windows reports a lock file that is being deleted this way
                try:
                    if time.time() - self.path.stat().st_mtime > self.stale:
                        self.path.unlink(missing_ok=True)  # a crashed writer left it behind
                        continue
                except FileNotFoundError:
                    continue
                if time.monotonic() > deadline:
                    raise TimeoutError(f"could not lock {self.path}") from None
                time.sleep(0.005)

    def __exit__(self, *_exc: object) -> None:
        self.path.unlink(missing_ok=True)


class FileAuditSink:
    """Append-only JSON-lines file with a hash chain."""

    def __init__(self, path: Path | str = PATHS.audit) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = _FileLock(self.path.with_name(self.path.name + ".lock"))
        self._thread_lock = threading.Lock()

    def _last_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return GENESIS
        with self.path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            block = min(size, 65536)
            while True:
                f.seek(size - block)
                tail = f.read(block)
                lines = [ln for ln in tail.splitlines() if ln.strip()]
                if len(lines) >= 2 or block == size:
                    break
                block = min(size, block * 2)
        return json.loads(lines[-1])["entry_hash"]

    def append(self, body: dict[str, Any]) -> dict[str, Any]:
        """Add an entry; returns it with ``prev_hash`` and ``entry_hash`` filled in."""
        body = {k: v for k, v in body.items() if k not in ("prev_hash", "entry_hash")}
        body.setdefault("ts", datetime.now(UTC).isoformat(timespec="milliseconds"))
        with self._thread_lock, self._lock:
            prev = self._last_hash()
            full = dict(body, prev_hash=prev)
            full["entry_hash"] = entry_hash(prev, {k: v for k, v in full.items() if k != "entry_hash"})
            with self.path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(canonical(full) + "\n")
                f.flush()
                os.fsync(f.fileno())
        return full

    def entries(self) -> Iterator[dict[str, Any]]:
        """All entries, oldest first."""
        if not self.path.exists():
            return
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)

    def tail(self, limit: int = 50) -> list[dict[str, Any]]:
        """The newest ``limit`` entries, newest first."""
        from collections import deque

        return list(reversed(deque(self.entries(), maxlen=limit)))

    def verify(self) -> VerifyResult:
        """Walk the chain; see :func:`verify_file`."""
        return verify_file(self.path)


def verify_file(path: Path | str) -> VerifyResult:
    """Check every entry's ``prev_hash`` link and recomputed ``entry_hash``. Reports the first broken line."""
    p = Path(path)
    if not p.exists():
        return VerifyResult(True, 0)
    prev = GENESIS
    n = 0
    with p.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            n += 1
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                return VerifyResult(False, n, lineno, "line is not valid JSON")
            if e.get("prev_hash") != prev:
                return VerifyResult(False, n, lineno, "prev_hash does not match the previous entry (deleted/reordered)")
            want = entry_hash(prev, {k: v for k, v in e.items() if k != "entry_hash"})
            if e.get("entry_hash") != want:
                return VerifyResult(False, n, lineno, "entry_hash mismatch (entry was edited)")
            prev = e["entry_hash"]
    return VerifyResult(True, n)


def default_sink() -> FileAuditSink:
    """The configured audit sink (local file in the prototype)."""
    return FileAuditSink(PATHS.audit)
