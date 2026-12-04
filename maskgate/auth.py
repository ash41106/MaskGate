"""Who is asking. Demo auth reads the role from a header; Cognito JWT verification replaces it on AWS."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class Principal:
    """An authenticated caller."""

    user: str
    role: str


class AuthError(Exception):
    """Missing or invalid credentials."""


class AuthProvider(Protocol):
    """Turns request headers into a :class:`Principal`."""

    def authenticate(self, headers: dict[str, str]) -> Principal: ...  # pragma: no cover


class DemoHeaderAuth:
    """DEMO ONLY: trusts ``X-Role`` (and optional ``X-User``). Never expose this to untrusted clients.

    On AWS, a Cognito provider verifies the ``Authorization: Bearer <JWT>`` signature against the user
    pool's JWKS and maps the ``cognito:groups`` claim to a MaskGate role.
    """

    def __init__(self, roles: tuple[str, ...]) -> None:
        self.roles = roles

    def authenticate(self, headers: dict[str, str]) -> Principal:
        h = {k.lower(): v for k, v in headers.items()}
        role = (h.get("x-role") or "").strip().lower()
        if not role:
            raise AuthError("missing X-Role header")
        if role not in self.roles:
            raise AuthError(f"unknown role {role!r}; expected one of {list(self.roles)}")
        user = (h.get("x-user") or f"demo-{role}").strip()[:64]
        return Principal(user=user, role=role)
