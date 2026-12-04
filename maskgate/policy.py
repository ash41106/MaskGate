"""Load and validate ``policy.yaml`` (tag x pii_type x role -> mask action)."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from maskgate.config import PATHS
from maskgate.tagger.rules import TAGS

# Strictness rank: higher hides more. When several actions apply, the highest rank wins.
ACTION_RANK: dict[str, int] = {
    "raw": 0,
    "redact_pii": 1,
    "bucket": 2,
    "bucket_score": 2,
    "year_only": 2,
    "partial_card": 3,
    "last4": 3,
    "partial": 3,
    "partial_email": 3,
    "hmac": 4,
    "redact": 5,
    "null": 6,
}
ACTIONS = frozenset(ACTION_RANK)


class PolicyError(ValueError):
    """The policy file is malformed. Raised at startup so problems are loud."""


@dataclass(frozen=True)
class Policy:
    """Validated policy."""

    roles: tuple[str, ...]
    rules: dict[str, dict[str, dict[str, str]]]
    default_action: str

    def action(self, role: str, tag: str | None, pii_type: str | None) -> tuple[str, str]:
        """Action for a role on a column, plus a short reason string."""
        if role not in self.roles:
            raise PolicyError(f"unknown role {role!r}")
        if tag is None:
            return self.default_action, "column not tagged: default_action"
        by_type = self.rules.get(tag)
        if by_type is None:
            return self.default_action, f"no rule for tag {tag}: default_action"
        if pii_type and pii_type in by_type:
            return by_type[pii_type][role], f"{tag}/{pii_type} rule"
        if "default" in by_type:
            return by_type["default"][role], f"{tag}/default rule"
        return self.default_action, f"no rule for {tag}/{pii_type}: default_action"


def strictest(actions: list[str]) -> str:
    """Most restrictive of several actions ('raw' if none)."""
    return max(actions, key=lambda a: ACTION_RANK[a], default="raw")


def parse_policy(doc: dict) -> Policy:
    """Validate a parsed YAML document and build a :class:`Policy`."""
    if not isinstance(doc, dict):
        raise PolicyError("policy must be a mapping")
    roles = doc.get("roles")
    if not roles or not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
        raise PolicyError("'roles' must be a non-empty list of names")
    if len(set(roles)) != len(roles):
        raise PolicyError("duplicate role names")
    default = doc.get("default_action")
    if default not in ACTIONS:
        raise PolicyError(f"default_action {default!r} is not a known action; known: {sorted(ACTIONS)}")
    raw_rules = doc.get("rules")
    if not isinstance(raw_rules, dict):
        raise PolicyError("'rules' must be a mapping of TAG -> PII_TYPE -> role -> action")
    rules: dict[str, dict[str, dict[str, str]]] = {}
    for tag, by_type in raw_rules.items():
        if tag not in TAGS:
            raise PolicyError(f"unknown tag {tag!r}; known: {list(TAGS)}")
        if not isinstance(by_type, dict) or not by_type:
            raise PolicyError(f"rules.{tag} must map PII types to role actions")
        rules[tag] = {}
        for pii_type, mapping in by_type.items():
            where = f"rules.{tag}.{pii_type}"
            if not isinstance(mapping, dict):
                raise PolicyError(f"{where} must map roles to actions")
            unknown_roles = set(mapping) - set(roles)
            if unknown_roles:
                raise PolicyError(f"{where}: unknown role(s) {sorted(unknown_roles)}")
            missing = set(roles) - set(mapping)
            if missing:
                raise PolicyError(f"{where}: no action for role(s) {sorted(missing)}")
            for role, action in mapping.items():
                if action not in ACTIONS:
                    raise PolicyError(f"{where}.{role}: unknown action {action!r}; known: {sorted(ACTIONS)}")
            rules[tag][str(pii_type)] = dict(mapping)
    return Policy(tuple(roles), rules, default)


def load_policy(path: Path | str = PATHS.policy) -> Policy:
    """Read and validate a policy file. Raises :class:`PolicyError` on any problem."""
    p = Path(path)
    try:
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise PolicyError(f"policy file not found: {p}") from e
    except yaml.YAMLError as e:
        raise PolicyError(f"policy file is not valid YAML: {e}") from e
    return parse_policy(doc)


@lru_cache(maxsize=1)
def default_policy() -> Policy:
    """The repository's policy.yaml, loaded once."""
    return load_policy(PATHS.policy)
