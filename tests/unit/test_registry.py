import pytest

from privacy_engine.core.errors import TransformResolutionError
from privacy_engine.core.types import Transform
from privacy_engine.transforms.registry import REGISTRY, get_transform


@pytest.mark.parametrize(
    "action",
    [
        "pseudonymise",
        "generalise_age",
        "generalise_numeric_band",
        "generalise_structured_code",
        "generalise_date",
        "suppress_column",
        "passthrough",
    ],
)
def test_every_expected_action_resolves(action: str) -> None:
    transform = get_transform(action)
    assert transform.name == action
    assert isinstance(transform, Transform)


def test_unknown_action_raises_transform_resolution_error() -> None:
    with pytest.raises(TransformResolutionError) as exc_info:
        get_transform("does_not_exist")
    assert exc_info.value.action == "does_not_exist"


def test_registry_keys_match_names() -> None:
    for action, transform in REGISTRY.items():
        assert transform.name == action
