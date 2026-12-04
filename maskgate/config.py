"""Configuration: database URLs, roles, file paths and the key provider.

Everything is read from environment variables (optionally a ``.env`` file) so the same
code can be pointed at the organisers' database without changes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

BACKENDS = ("sqlite", "postgres", "mysql")
# sqlglot dialect name for each backend
DIALECTS = {"sqlite": "sqlite", "postgres": "postgres", "mysql": "mysql"}

DEFAULT_URLS = {
    "sqlite": f"sqlite:///{(ROOT / 'data' / 'bank.db').as_posix()}",
    "postgres": "postgresql+psycopg://maskgate:maskgate@127.0.0.1:55432/bank",
    "mysql": "mysql+pymysql://maskgate:maskgate@127.0.0.1:33306/bank",
}


def _resolve(path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else ROOT / p


def db_url(backend: str) -> str:
    """Return the SQLAlchemy URL for a backend, from ``MASKGATE_<BACKEND>_URL`` or the default."""
    if backend not in BACKENDS:
        raise ValueError(f"unknown backend {backend!r}; expected one of {BACKENDS}")
    url = os.environ.get(f"MASKGATE_{backend.upper()}_URL") or DEFAULT_URLS[backend]
    if url.startswith("sqlite:///"):
        rel = url[len("sqlite:///"):]
        if rel and rel != ":memory:" and not Path(rel).is_absolute() and not rel.startswith("/"):
            # relative sqlite path -> relative to the repo root, not the current directory
            url = f"sqlite:///{_resolve(rel).as_posix()}"
    return url


def backend_for_url(url: str) -> str:
    """Infer the backend name from a SQLAlchemy URL."""
    u = url.lower()
    if u.startswith("sqlite"):
        return "sqlite"
    if u.startswith("postgres"):
        return "postgres"
    if u.startswith("mysql") or u.startswith("mariadb"):
        return "mysql"
    raise ValueError(f"cannot infer backend from URL {url!r}")


@dataclass(frozen=True)
class Paths:
    """Filesystem locations used by MaskGate."""

    policy: Path = _resolve(os.environ.get("MASKGATE_POLICY_PATH", "policy.yaml"))
    tags: Path = _resolve(os.environ.get("MASKGATE_TAGS_PATH", "results/tags.json"))
    audit: Path = _resolve(os.environ.get("MASKGATE_AUDIT_PATH", "results/audit.jsonl"))
    results: Path = ROOT / "results"
    labels: Path = ROOT / "bench" / "labels.json"
    attacks: Path = ROOT / "bench" / "attacks.yaml"


PATHS = Paths()


class KeyProvider(Protocol):
    """Supplies the secret used for keyed hashing (HMAC). Local env var now, AWS KMS later."""

    def hmac_key(self) -> bytes:  # pragma: no cover - protocol
        ...


class EnvKeyProvider:
    """Reads the HMAC key from ``MASKGATE_HMAC_KEY``. Fails loudly if it is missing."""

    def __init__(self, var: str = "MASKGATE_HMAC_KEY") -> None:
        self.var = var

    def hmac_key(self) -> bytes:
        key = os.environ.get(self.var)
        if not key:
            raise RuntimeError(
                f"{self.var} is not set. Copy .env.example to .env and set a long random secret."
            )
        return key.encode("utf-8")


def key_provider() -> KeyProvider:
    """Return the configured key provider (only the env provider exists in the prototype)."""
    return EnvKeyProvider()
