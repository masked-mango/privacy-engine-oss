"""derive_subject_key_name -- deterministic, key-separating, non-reversible
subject id -> Vault key name derivation (docs/adr/0027). Also
verify_subject_key_naming_scheme_version() -- the rollback-safety check
docs/adr/0037 adds."""

from __future__ import annotations

import pytest

from privacy_engine.core.errors import ConfigurationError
from privacy_engine.vault.subject_keys import (
    SUBJECT_KEY_NAMING_SCHEME_VERSION,
    derive_subject_key_name,
    verify_subject_key_naming_scheme_version,
)

_KEY = b"test-key-not-a-secret-subject-naming"
_OTHER_KEY = b"test-key-not-a-secret-subject-naming-2"


def test_deterministic_for_the_same_subject_and_key() -> None:
    a = derive_subject_key_name("subject-42", key=_KEY)
    b = derive_subject_key_name("subject-42", key=_KEY)
    assert a == b


def test_key_separating() -> None:
    a = derive_subject_key_name("subject-42", key=_KEY)
    b = derive_subject_key_name("subject-42", key=_OTHER_KEY)
    assert a != b


def test_different_subjects_produce_different_names() -> None:
    a = derive_subject_key_name("subject-42", key=_KEY)
    b = derive_subject_key_name("subject-43", key=_KEY)
    assert a != b


def test_canonicalisation_matches_across_case_and_whitespace() -> None:
    a = derive_subject_key_name("Subject-42", key=_KEY)
    b = derive_subject_key_name("  subject-42  ", key=_KEY)
    assert a == b


def test_name_has_a_stable_recognisable_prefix() -> None:
    name = derive_subject_key_name("subject-42", key=_KEY)
    assert name.startswith("subject-")


def test_name_does_not_contain_the_raw_subject_id() -> None:
    name = derive_subject_key_name("a-very-distinctive-subject-id-123", key=_KEY)
    assert "a-very-distinctive-subject-id-123" not in name


@pytest.mark.parametrize("blank", ["", "   ", "\t\n"])
def test_blank_subject_id_is_rejected(blank: str) -> None:
    with pytest.raises(ValueError, match="empty"):
        derive_subject_key_name(blank, key=_KEY)


# --- verify_subject_key_naming_scheme_version (docs/adr/0037) ---


def test_raises_when_env_var_is_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", raising=False)
    with pytest.raises(ConfigurationError, match="required"):
        verify_subject_key_naming_scheme_version()


def test_raises_when_env_var_is_not_an_integer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", "not-a-number")
    with pytest.raises(ConfigurationError, match="must be an integer"):
        verify_subject_key_naming_scheme_version()


def test_raises_when_declared_version_does_not_match(monkeypatch: pytest.MonkeyPatch) -> None:
    """The security-relevant case: a declared version different from
    this build's actual scheme version -- exactly what a rollback (or a
    roll-forward) across a naming-scheme change would look like."""
    wrong_version = SUBJECT_KEY_NAMING_SCHEME_VERSION + 1
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", str(wrong_version))
    with pytest.raises(ConfigurationError, match="does not match"):
        verify_subject_key_naming_scheme_version()


def test_passes_when_declared_version_matches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION",
        str(SUBJECT_KEY_NAMING_SCHEME_VERSION),
    )
    verify_subject_key_naming_scheme_version()  # must not raise
