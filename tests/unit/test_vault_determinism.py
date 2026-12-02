"""verify_convergent_v3_or_vestigial -- docs/adr/0026's startup check.
Both verified-safe values (3 and -1) must pass; every other value, and a
non-convergent/non-derived key, must fail closed."""

from __future__ import annotations

import pytest

from privacy_engine.core.errors import VaultKeyConfigurationError
from privacy_engine.core.models import VaultKeyConfig
from privacy_engine.vault.determinism import verify_convergent_v3_or_vestigial


def _config(**overrides: object) -> VaultKeyConfig:
    base: dict[str, object] = dict(
        name="k1",
        convergent_encryption=True,
        derived=True,
        convergent_encryption_version=-1,
        latest_version=1,
        min_decryption_version=1,
        min_encryption_version=0,
        min_available_version=0,
    )
    base.update(overrides)
    return VaultKeyConfig(**base)


def test_accepts_version_negative_one() -> None:
    verify_convergent_v3_or_vestigial(_config(convergent_encryption_version=-1))  # must not raise


def test_accepts_version_three() -> None:
    verify_convergent_v3_or_vestigial(_config(convergent_encryption_version=3))  # must not raise


@pytest.mark.parametrize("version", [0, 1, 2, 4, 5, -2])
def test_rejects_every_other_version(version: int) -> None:
    with pytest.raises(VaultKeyConfigurationError, match=str(version)):
        verify_convergent_v3_or_vestigial(_config(convergent_encryption_version=version))


def test_rejects_convergent_encryption_disabled() -> None:
    with pytest.raises(VaultKeyConfigurationError, match="convergent_encryption"):
        verify_convergent_v3_or_vestigial(_config(convergent_encryption=False))


def test_rejects_derived_disabled() -> None:
    with pytest.raises(VaultKeyConfigurationError, match="derived"):
        verify_convergent_v3_or_vestigial(_config(derived=False))


def test_error_names_the_key() -> None:
    with pytest.raises(VaultKeyConfigurationError) as exc_info:
        verify_convergent_v3_or_vestigial(
            _config(name="subject-42", convergent_encryption_version=1)
        )
    assert exc_info.value.key_name == "subject-42"
