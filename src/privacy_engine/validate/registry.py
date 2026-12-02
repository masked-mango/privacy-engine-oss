"""The single source of truth mapping a check name to a Check
implementation -- exactly transforms/registry.py's pattern (CLAUDE.md
section 5). Nothing that runs checks contains `if check_name == ...`.
"""

from __future__ import annotations

from privacy_engine.core.errors import CheckResolutionError
from privacy_engine.core.types import Check
from privacy_engine.validate.journalist_risk import JournalistRiskCheck
from privacy_engine.validate.k_anonymity import KAnonymityCheck
from privacy_engine.validate.l_diversity import LDiversityCheck
from privacy_engine.validate.marketer_risk import MarketerRiskCheck
from privacy_engine.validate.prosecutor_risk import ProsecutorRiskCheck
from privacy_engine.validate.uniqueness import UniquenessCheck

REGISTRY: dict[str, Check] = {
    "k_anonymity": KAnonymityCheck(),
    "uniqueness": UniquenessCheck(),
    "prosecutor_risk": ProsecutorRiskCheck(),
    "marketer_risk": MarketerRiskCheck(),
    "journalist_risk": JournalistRiskCheck(),
    "l_diversity": LDiversityCheck(),
}


def get_check(name: str) -> Check:
    try:
        return REGISTRY[name]
    except KeyError as exc:
        raise CheckResolutionError(check_name=name) from exc
