import pytest

from privacy_engine.core.errors import CheckResolutionError
from privacy_engine.validate.journalist_risk import JournalistRiskCheck
from privacy_engine.validate.k_anonymity import KAnonymityCheck
from privacy_engine.validate.l_diversity import LDiversityCheck
from privacy_engine.validate.marketer_risk import MarketerRiskCheck
from privacy_engine.validate.prosecutor_risk import ProsecutorRiskCheck
from privacy_engine.validate.registry import REGISTRY, get_check
from privacy_engine.validate.uniqueness import UniquenessCheck


def test_registry_has_all_six_locked_checks() -> None:
    assert set(REGISTRY.keys()) == {
        "k_anonymity",
        "uniqueness",
        "prosecutor_risk",
        "marketer_risk",
        "journalist_risk",
        "l_diversity",
    }


@pytest.mark.parametrize(
    ("name", "expected_type"),
    [
        ("k_anonymity", KAnonymityCheck),
        ("uniqueness", UniquenessCheck),
        ("prosecutor_risk", ProsecutorRiskCheck),
        ("marketer_risk", MarketerRiskCheck),
        ("journalist_risk", JournalistRiskCheck),
        ("l_diversity", LDiversityCheck),
    ],
)
def test_get_check_returns_the_right_implementation(name: str, expected_type: type) -> None:
    check = get_check(name)
    assert isinstance(check, expected_type)
    assert check.name == name


def test_get_check_unknown_name_raises_naming_it() -> None:
    with pytest.raises(CheckResolutionError, match="not_a_real_check"):
        get_check("not_a_real_check")
