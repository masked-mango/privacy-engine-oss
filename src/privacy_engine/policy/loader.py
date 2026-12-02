"""Loading and validating domains/<pack>/policy.yaml.

Mirrors classify/taxonomy.py's loading pattern: yaml.safe_load only, every
failure wrapped as PolicyError so callers only ever catch
PrivacyEngineError subclasses, never a raw yaml.YAMLError or
pydantic.ValidationError.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from privacy_engine.core.errors import PolicyError
from privacy_engine.policy.schema import Policy


def load_policy(path: Path) -> Policy:
    try:
        raw = path.read_text()
    except OSError as exc:
        raise PolicyError(reason=f"could not read file: {exc}", path=str(path)) from exc

    try:
        loaded = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise PolicyError(reason=f"malformed YAML: {exc}", path=str(path)) from exc

    if not isinstance(loaded, dict):
        raise PolicyError(reason="policy file must contain a YAML mapping", path=str(path))

    try:
        return Policy.model_validate(loaded)
    except ValidationError as exc:
        raise PolicyError(reason=str(exc), path=str(path)) from exc
