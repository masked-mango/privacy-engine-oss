"""ReversibleEncryptTransform -- the reversible_encrypt Transform-protocol
adapter, against FakeVaultClient. Exercises the struct+map_batches shape
directly (transforms/tokenize.py's module docstring), not through the
full orchestrator -- orchestrator wiring (subject-id sidecar capture,
config injection) is covered separately once that's built."""

from __future__ import annotations

import polars as pl
import pytest

from privacy_engine.core.models import Category, Classification
from privacy_engine.transforms._quarantine import quarantine_column_name
from privacy_engine.transforms.tokenize import ReversibleEncryptTransform
from privacy_engine.vault.fake import FakeVaultClient

_NAMING_KEY = b"test-key-not-a-secret-tokenize-naming"


def _classification(field_name: str) -> Classification:
    return Classification(
        field_name=field_name,
        categories=[Category.DIRECT_IDENTIFIER],
        matched_rules=["some_rule"],
        matched_patterns=["some_pattern"],
        domain_pack="test",
        confidence=1.0,
    )


def _config(client: FakeVaultClient, *, subject_id_column: str = "subject_id") -> dict[str, object]:
    return {"client": client, "naming_key": _NAMING_KEY, "subject_id_column": subject_id_column}


def test_round_trips_via_the_same_client() -> None:
    client = FakeVaultClient()
    frame = pl.DataFrame({"subject_id": ["s1", "s2"], "ssn": ["111-22-3333", "444-55-6666"]}).lazy()
    result = (
        ReversibleEncryptTransform()
        .apply(frame, classifications=[_classification("ssn")], config=_config(client))
        .collect()
    )

    ciphertexts = result["ssn"].to_list()
    assert all(ct.startswith("vault:v1:") for ct in ciphertexts)

    from privacy_engine.vault.subject_keys import derive_subject_key_name

    pt1 = client.decrypt_batch(
        name=derive_subject_key_name("s1", key=_NAMING_KEY),
        ciphertexts=[ciphertexts[0]],
        context=b"ssn",
    )
    pt2 = client.decrypt_batch(
        name=derive_subject_key_name("s2", key=_NAMING_KEY),
        ciphertexts=[ciphertexts[1]],
        context=b"ssn",
    )
    assert pt1 == [b"111-22-3333"]
    assert pt2 == [b"444-55-6666"]


def test_same_subject_same_value_is_deterministic() -> None:
    """The documented equality leak (docs/adr/0026): same subject, same
    field, same value -> identical ciphertext."""
    client = FakeVaultClient()
    frame = pl.DataFrame({"subject_id": ["s1", "s1"], "ssn": ["111-22-3333", "111-22-3333"]}).lazy()
    result = (
        ReversibleEncryptTransform()
        .apply(frame, classifications=[_classification("ssn")], config=_config(client))
        .collect()
    )
    ciphertexts = result["ssn"].to_list()
    assert ciphertexts[0] == ciphertexts[1]


def test_different_subjects_same_value_produce_different_ciphertext() -> None:
    client = FakeVaultClient()
    frame = pl.DataFrame({"subject_id": ["s1", "s2"], "ssn": ["111-22-3333", "111-22-3333"]}).lazy()
    result = (
        ReversibleEncryptTransform()
        .apply(frame, classifications=[_classification("ssn")], config=_config(client))
        .collect()
    )
    ciphertexts = result["ssn"].to_list()
    assert ciphertexts[0] != ciphertexts[1]


def test_null_value_is_null_out_with_no_quarantine_reason() -> None:
    client = FakeVaultClient()
    frame = pl.DataFrame(
        {"subject_id": ["s1"], "ssn": [None]}, schema={"subject_id": pl.Utf8, "ssn": pl.Utf8}
    ).lazy()
    result = (
        ReversibleEncryptTransform()
        .apply(frame, classifications=[_classification("ssn")], config=_config(client))
        .collect()
    )
    assert result["ssn"].to_list() == [None]
    assert result[quarantine_column_name("ssn")].to_list() == [None]


def test_missing_subject_id_is_quarantined_not_sent_to_vault() -> None:
    client = FakeVaultClient()
    frame = pl.DataFrame(
        {"subject_id": [None, "  ", "s1"], "ssn": ["111-22-3333", "444-55-6666", "777-88-9999"]}
    ).lazy()
    result = (
        ReversibleEncryptTransform()
        .apply(frame, classifications=[_classification("ssn")], config=_config(client))
        .collect()
    )
    assert result["ssn"].to_list() == [None, None, result["ssn"].to_list()[2]]
    assert result[quarantine_column_name("ssn")].to_list() == [
        "missing_subject_id",
        "missing_subject_id",
        None,
    ]
    assert result["ssn"].to_list()[2] is not None


def test_numeric_subject_id_column_is_coerced_like_pseudonymise() -> None:
    client = FakeVaultClient()
    frame = pl.DataFrame({"subject_id": [42], "ssn": ["111-22-3333"]}).lazy()
    result = (
        ReversibleEncryptTransform()
        .apply(frame, classifications=[_classification("ssn")], config=_config(client))
        .collect()
    )
    assert result["ssn"].to_list()[0] is not None
    assert result[quarantine_column_name("ssn")].to_list() == [None]


def test_apply_rejects_a_non_vault_client() -> None:
    frame = pl.DataFrame({"subject_id": ["s1"], "ssn": ["x"]}).lazy()
    config: dict[str, object] = {
        "client": "not-a-client",
        "naming_key": _NAMING_KEY,
        "subject_id_column": "subject_id",
    }
    with pytest.raises(TypeError, match="VaultClient"):
        ReversibleEncryptTransform().apply(
            frame, classifications=[_classification("ssn")], config=config
        )


def test_apply_rejects_a_non_bytes_naming_key() -> None:
    frame = pl.DataFrame({"subject_id": ["s1"], "ssn": ["x"]}).lazy()
    config: dict[str, object] = {
        "client": FakeVaultClient(),
        "naming_key": "not-bytes",
        "subject_id_column": "subject_id",
    }
    with pytest.raises(TypeError, match="naming_key"):
        ReversibleEncryptTransform().apply(
            frame, classifications=[_classification("ssn")], config=config
        )


def test_apply_rejects_a_non_str_subject_id_column() -> None:
    frame = pl.DataFrame({"subject_id": ["s1"], "ssn": ["x"]}).lazy()
    config: dict[str, object] = {
        "client": FakeVaultClient(),
        "naming_key": _NAMING_KEY,
        "subject_id_column": 123,
    }
    with pytest.raises(TypeError, match="subject_id_column"):
        ReversibleEncryptTransform().apply(
            frame, classifications=[_classification("ssn")], config=config
        )


def test_apply_rejects_a_non_bytes_context() -> None:
    client = FakeVaultClient()
    frame = pl.DataFrame({"subject_id": ["s1"], "ssn": ["x"]}).lazy()
    config: dict[str, object] = {
        "client": client,
        "naming_key": _NAMING_KEY,
        "subject_id_column": "subject_id",
        "context": "not-bytes",
    }
    with pytest.raises(TypeError, match="context"):
        ReversibleEncryptTransform().apply(
            frame, classifications=[_classification("ssn")], config=config
        )


def test_same_subject_repeated_rows_reuses_one_vault_key() -> None:
    """Batching: many rows sharing a subject must not each recreate the
    key from scratch -- ensure_subject_key's no-op-on-existing behaviour
    means this passes correctly only if the transform actually groups by
    subject rather than calling create per row with fresh state."""
    client = FakeVaultClient()
    frame = pl.DataFrame({"subject_id": ["s1", "s1", "s1"], "ssn": ["a", "b", "c"]}).lazy()
    result = (
        ReversibleEncryptTransform()
        .apply(frame, classifications=[_classification("ssn")], config=_config(client))
        .collect()
    )
    ciphertexts = result["ssn"].to_list()
    assert len(set(ciphertexts)) == 3  # different values -> different ciphertext
    from privacy_engine.vault.subject_keys import derive_subject_key_name

    key_name = derive_subject_key_name("s1", key=_NAMING_KEY)
    assert client.read_key_config(name=key_name).latest_version == 1
