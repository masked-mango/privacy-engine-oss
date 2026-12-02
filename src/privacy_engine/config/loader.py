"""Explicit, testable configuration precedence.

Precedence, low to high: Settings field defaults < an optional --config
YAML file < PRIVACY_ENGINE_* environment variables < cli_overrides (only
keys the caller actually passed -- never a CLI framework's filled-in
defaults, or they would wrongly outrank the env/file layers).

This is deliberately NOT delegated to pydantic-settings' automatic env
absorption: passing YAML file values as `Settings(**yaml_dict)` would rank
them as explicit constructor kwargs, which pydantic-settings ranks ABOVE
environment variables -- silently inverting the intended file < env order.
resolve_settings() is the single source of truth for precedence; nothing
else in the codebase should construct Settings directly.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from privacy_engine.config.settings import Settings
from privacy_engine.core.errors import ConfigurationError

_ENV_PREFIX = "PRIVACY_ENGINE_"


def _env_only_values() -> dict[str, Any]:
    """Only keys actually present as PRIVACY_ENGINE_* env vars for a known
    Settings field -- never a class default -- so this layer can never mask
    the file layer beneath it with an absent value."""
    values: dict[str, Any] = {}
    for field_name in Settings.model_fields:
        env_var = f"{_ENV_PREFIX}{field_name.upper()}"
        if env_var in os.environ:
            values[field_name] = os.environ[env_var]
    return values


def _load_config_file(config_file: Path) -> dict[str, Any]:
    loaded = yaml.safe_load(config_file.read_text())
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ConfigurationError(
            key=str(config_file), reason="config file must contain a YAML mapping"
        )
    return loaded


def resolve_settings(
    *,
    config_file: Path | None = None,
    cli_overrides: dict[str, Any] | None = None,
) -> Settings:
    """Resolve Settings through the documented precedence chain.

    Raises ConfigurationError, naming the offending key, on any validation
    failure -- never a raw pydantic.ValidationError or traceback.
    """
    cli_overrides = cli_overrides or {}
    file_values = _load_config_file(config_file) if config_file is not None else {}
    merged: dict[str, Any] = {**file_values, **_env_only_values(), **cli_overrides}

    try:
        return Settings(**merged)
    except ValidationError as exc:
        first = exc.errors()[0]
        key = ".".join(str(part) for part in first["loc"]) or "<settings>"
        raise ConfigurationError(key=key, reason=first["msg"]) from exc
