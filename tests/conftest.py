"""Shared fixtures: which backends are reachable, the HMAC key."""

from __future__ import annotations

import os

import pytest

os.environ.setdefault("MASKGATE_HMAC_KEY", "test-key-for-pytest-only")

from maskgate.config import key_provider  # noqa: E402
from maskgate.db import engine, is_available  # noqa: E402

_AVAILABLE = {b: is_available(b) for b in ("sqlite", "postgres", "mysql")}


def backend_param(backend: str):
    """pytest.param that skips when the backend is not running."""
    return pytest.param(
        backend,
        marks=pytest.mark.skipif(not _AVAILABLE[backend], reason=f"{backend} not reachable"),
        id=backend,
    )


ALL_BACKENDS = [backend_param(b) for b in ("sqlite", "postgres", "mysql")]


@pytest.fixture(scope="session")
def hmac_key() -> bytes:
    return key_provider().hmac_key()


@pytest.fixture
def eng():
    return engine
