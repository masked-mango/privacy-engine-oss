"""Typed extraction from a Check's `config: dict[str, object]`.

Shared so a missing or wrong-shaped key produces the same clear error
across all five checks (and validate/gate.py) instead of five
independently hand-rolled dict.get() calls. The config dict is
engine-assembled wiring, not user-facing YAML -- a missing or
wrong-typed key here is a genuine engine bug, so these raise rather
than silently default (CLAUDE.md section 5's "the registry never
contains defensive guessing").
"""

from __future__ import annotations


def require_bool(config: dict[str, object], key: str) -> bool:
    if key not in config:
        raise KeyError(f"check config missing required key {key!r}")
    value = config[key]
    if not isinstance(value, bool):
        raise TypeError(f"check config key {key!r} must be bool, got {type(value).__name__}")
    return value


def optional_int(config: dict[str, object], key: str) -> int | None:
    if key not in config or config[key] is None:
        return None
    value = config[key]
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"check config key {key!r} must be int, got {type(value).__name__}")
    return value


def require_str_list(config: dict[str, object], key: str) -> list[str]:
    if key not in config:
        raise KeyError(f"check config missing required key {key!r}")
    value = config[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise TypeError(f"check config key {key!r} must be list[str], got {type(value).__name__}")
    return value
