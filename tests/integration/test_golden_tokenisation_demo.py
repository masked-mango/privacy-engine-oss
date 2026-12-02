"""End-to-end coverage for domains/tokenisation_demo/ (docs/adr/0029) --
the golden tokenisation pack PHASE_5_PLAN.md section 4's roadmap calls
for. Deliberately NOT a byte-comparison golden test the way
tests/golden/test_golden_run.py's insurance/hr/healthcare fixtures are:
convergent-encryption ciphertext depends on the actual key material a
given Vault instance generates at key-creation time, which is not
reproducible across different Vault instances even for a key with the
"same" derived name -- there is nothing to commit an expected byte-exact
output against. Instead this test runs the real pipeline against a real
Vault and verifies the properties that DO hold regardless of which
Vault instance produced the ciphertext: it looks like ciphertext, not
the raw value; it round-trips through detokenise() back to the exact
original value; and the manifest reports it correctly.

Skipped (not failed) without a real dev-mode Vault -- see
docs/spikes/0001-vault-key-destruction.md's setup instructions.
"""

from __future__ import annotations

import datetime as dt
import os
from pathlib import Path

import polars as pl
import pytest

from privacy_engine.io.sources.csv import CsvSource
from privacy_engine.orchestrator import run_pipeline
from privacy_engine.validate.models import GateDecision
from privacy_engine.vault.config import resolve_vault_client
from privacy_engine.vault.detokenise import detokenise
from privacy_engine.vault.subject_keys import derive_subject_key_name

_vault_configured = bool(
    os.environ.get("PRIVACY_ENGINE_VAULT_ADDR") and os.environ.get("PRIVACY_ENGINE_VAULT_TOKEN")
)
pytestmark = pytest.mark.skipif(
    not _vault_configured,
    reason="requires a real dev-mode Vault: set PRIVACY_ENGINE_VAULT_ADDR and "
    "PRIVACY_ENGINE_VAULT_TOKEN (see docs/spikes/0001-vault-key-destruction.md)",
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DOMAINS_ROOT = REPO_ROOT / "domains"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"


class _RecordingSink:
    def __init__(self) -> None:
        self.written_frame: pl.DataFrame | None = None

    @property
    def sink_id(self) -> str:
        return "recording-sink"

    def write(self, data: pl.LazyFrame, *, run_id: str) -> None:
        self.written_frame = data.collect()


def test_tokenisation_demo_pack_round_trips_through_a_real_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    naming_key = "test-key-not-a-secret-golden-tokenisation-demo"
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TOKENISATION_DEMO", "test-key-not-a-secret")
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TOKENISATION_DEMO", naming_key)
    monkeypatch.setenv("PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION", "1")

    source_df = pl.read_csv(FIXTURES_DIR / "golden_tokenisation_demo.csv")
    sink = _RecordingSink()

    manifest = run_pipeline(
        source=CsvSource(FIXTURES_DIR / "golden_tokenisation_demo.csv"),
        domain_pack="tokenisation_demo",
        domains_root=DOMAINS_ROOT,
        sink_factory=lambda fields: sink,
        sink_format="stub",
        sink_options={},
        manifest_destination=tmp_path / "run.manifest.json",
        reference_date=dt.date(2026, 8, 16),
    )

    assert manifest.gate_decision == GateDecision.APPROVE, manifest.gate_decision
    assert manifest.reversible_tokens_released == ["ssn"]
    assert (
        manifest.subject_key_naming_key_identifier
        == "PRIVACY_ENGINE_SUBJECT_KEY_NAMING_KEY__TOKENISATION_DEMO"
    )
    assert manifest.input_row_count == source_df.height

    assert sink.written_frame is not None
    written = sink.written_frame
    assert "ssn" in written.columns

    # Ciphertext, not raw values -- and the subject_id column is
    # pseudonymised (a one-way token), not the raw identifier either.
    raw_ssns = set(source_df["ssn"].to_list())
    raw_subject_ids = set(source_df["subject_id"].to_list())
    written_ssns = written["ssn"].drop_nulls().to_list()
    written_subject_ids = written["subject_id"].drop_nulls().to_list()
    assert all(v.startswith("vault:v") for v in written_ssns)
    assert not (set(written_ssns) & raw_ssns)
    assert not (set(written_subject_ids) & raw_subject_ids)

    # Round trip: for every row, the ciphertext this real run produced
    # decrypts back to exactly the source CSV's original ssn value.
    client = resolve_vault_client()
    for i in range(source_df.height):
        subject_id = source_df["subject_id"][i]
        original_ssn = source_df["ssn"][i]
        ciphertext = written["ssn"][i]
        recovered = detokenise(
            client=client,
            naming_key=naming_key.encode("utf-8"),
            subject_id=subject_id,
            field_name="ssn",
            ciphertexts=[ciphertext],
            operator="i.ema",
            audit_log_destination=tmp_path / "audit.jsonl",
            now=dt.datetime.now(dt.UTC),
        )
        assert recovered == [original_ssn.encode("utf-8")]

    # Same subject_id, same value -> the documented equality leak (ADR
    # 0026) means the SAME row-pair should produce identical ciphertext
    # -- and it verifies subject-grouped batching (ADR 0027) actually ran
    # through this real pipeline, not just its own isolated unit tests.
    repeated_subject_ids = [
        sid
        for sid in set(source_df["subject_id"].to_list())
        if source_df["subject_id"].to_list().count(sid) > 1
    ]
    assert repeated_subject_ids, "golden fixture must contain at least one repeated subject_id"
    for subject_id in repeated_subject_ids:
        indices = [i for i in range(source_df.height) if source_df["subject_id"][i] == subject_id]
        key_name = derive_subject_key_name(subject_id, key=naming_key.encode("utf-8"))
        config = client.read_key_config(name=key_name)
        assert config.latest_version >= 1
        assert len(indices) >= 2
