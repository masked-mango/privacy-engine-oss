"""The single source of truth mapping an action name to a Transform
implementation (CLAUDE.md section 5). orchestrator.py never contains
`if action == ...` for dispatch -- it looks up REGISTRY[action] via
get_transform().
"""

from __future__ import annotations

import polars as pl

from privacy_engine.core.errors import TransformResolutionError
from privacy_engine.core.models import Classification
from privacy_engine.core.types import Transform
from privacy_engine.transforms.generalise import (
    GeneraliseAgeTransform,
    GeneraliseDateTransform,
    GeneraliseNumericBandTransform,
    GeneraliseStructuredCodeTransform,
)
from privacy_engine.transforms.pseudonymise import PseudonymiseTransform
from privacy_engine.transforms.redact import RedactFreeTextTransform
from privacy_engine.transforms.suppress import SuppressColumnTransform
from privacy_engine.transforms.tokenize import ReversibleEncryptTransform


class _PassthroughTransform:
    """Identity transform for non_sensitive fields. Trivial enough (no
    logic beyond returning the frame unchanged) that a dedicated module
    would be pure indirection -- defined here, next to its only
    registration."""

    @property
    def name(self) -> str:
        return "passthrough"

    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame:
        return data


REGISTRY: dict[str, Transform] = {
    "pseudonymise": PseudonymiseTransform(),
    "generalise_age": GeneraliseAgeTransform(),
    "generalise_numeric_band": GeneraliseNumericBandTransform(),
    "generalise_structured_code": GeneraliseStructuredCodeTransform(),
    "generalise_date": GeneraliseDateTransform(),
    "redact_free_text": RedactFreeTextTransform(),
    "reversible_encrypt": ReversibleEncryptTransform(),
    "suppress_column": SuppressColumnTransform(),
    "passthrough": _PassthroughTransform(),
}


def get_transform(action: str) -> Transform:
    try:
        return REGISTRY[action]
    except KeyError as exc:
        raise TransformResolutionError(action=action) from exc
