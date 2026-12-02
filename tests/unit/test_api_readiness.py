"""api/readiness.py's check_readiness() -- PHASE_6_PLAN.md section 2.4.
Reuses test_orchestrator.py's domain-pack-writing helpers via a local
copy scoped to what this file needs, since importing test helpers across
test modules is not this repo's convention (each test file is
self-contained)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from privacy_engine.api.readiness import check_readiness
from privacy_engine.transforms.recognizers import recognizer_set_hash
from privacy_engine.transforms.redact import DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION

TEST_KEY = "test-key-not-a-secret-and-long-enough"

_BASE_IDENTIFIERS_YAML = "structured_codes: {}\n"

_VALID_TAXONOMY = """
version: 1
domain: test_pack
rules:
  - id: email_exact
    category: direct_identifier
    match_type: exact
    pattern: "email"
    description: "direct identifier"
"""

_VALID_POLICY = """
version: 1
domain: test_pack
rules:
  email_exact:
    levels: [{action: pseudonymise, config: {token_length: 16}}]
category_fallback:
  direct_identifier: {levels: [{action: suppress_column}]}
  quasi_identifier: {levels: [{action: suppress_column}]}
  sensitive_attribute: {levels: [{action: suppress_column}]}
  free_text: {levels: [{action: suppress_column}]}
  special_category: {levels: [{action: suppress_column}]}
  non_sensitive: {levels: [{action: passthrough}]}
  unclassified: {levels: [{action: suppress_column}]}
validation:
  k: 1
  checks:
    k_anonymity: {enabled: true, weight: 1.0}
  thresholds:
    medium: 0.25
    high: 0.5
    critical: 0.75
"""


def _write_pack(domains_root: Path, pack: str, *, taxonomy_yaml: str, policy_yaml: str) -> None:
    (domains_root / "_base").mkdir(parents=True, exist_ok=True)
    (domains_root / "_base" / "identifiers.yaml").write_text(_BASE_IDENTIFIERS_YAML)
    pack_dir = domains_root / pack
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "taxonomy.yaml").write_text(taxonomy_yaml)
    (pack_dir / "policy.yaml").write_text(policy_yaml)


def _write_redaction_benchmark(path: Path) -> None:
    entry = {
        "pack": "test_pack",
        "model_name": DEFAULT_MODEL_NAME,
        "model_version": DEFAULT_MODEL_VERSION,
        "threshold": 0.5,
        "recognizer_set_hash": recognizer_set_hash(None),
        "overall": {"recall": 1.0, "precision": 1.0},
        "per_entity": {},
    }
    path.write_text(json.dumps([entry]))


def test_ready_when_every_pack_is_valid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_pack(domains_root, "test_pack", taxonomy_yaml=_VALID_TAXONOMY, policy_yaml=_VALID_POLICY)
    benchmarks_path = tmp_path / "benchmarks.json"
    _write_redaction_benchmark(benchmarks_path)

    result = check_readiness(domains_root=domains_root, redaction_benchmarks_path=benchmarks_path)

    assert result.status == "ready"
    assert result.reasons == []


def test_not_ready_when_domains_root_is_missing(tmp_path: Path) -> None:
    result = check_readiness(
        domains_root=tmp_path / "does-not-exist",
        redaction_benchmarks_path=tmp_path / "benchmarks.json",
    )
    assert result.status == "not_ready"
    assert "domains_root_missing" in result.reasons


def test_not_ready_when_no_packs_are_configured(tmp_path: Path) -> None:
    domains_root = tmp_path / "domains"
    domains_root.mkdir()
    result = check_readiness(
        domains_root=domains_root, redaction_benchmarks_path=tmp_path / "benchmarks.json"
    )
    assert result.status == "not_ready"
    assert "no_domain_packs_configured" in result.reasons


def test_not_ready_when_a_pack_has_a_malformed_taxonomy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_pack(domains_root, "test_pack", taxonomy_yaml="not: [valid", policy_yaml=_VALID_POLICY)
    benchmarks_path = tmp_path / "benchmarks.json"
    _write_redaction_benchmark(benchmarks_path)

    result = check_readiness(domains_root=domains_root, redaction_benchmarks_path=benchmarks_path)

    assert result.status == "not_ready"
    assert "domain_pack_invalid:test_pack" in result.reasons


def test_not_ready_when_the_hmac_key_is_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", raising=False)
    domains_root = tmp_path / "domains"
    _write_pack(domains_root, "test_pack", taxonomy_yaml=_VALID_TAXONOMY, policy_yaml=_VALID_POLICY)
    benchmarks_path = tmp_path / "benchmarks.json"
    _write_redaction_benchmark(benchmarks_path)

    result = check_readiness(domains_root=domains_root, redaction_benchmarks_path=benchmarks_path)

    assert result.status == "not_ready"
    assert "domain_pack_invalid:test_pack" in result.reasons


def test_not_ready_when_redaction_benchmarks_file_is_malformed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_pack(domains_root, "test_pack", taxonomy_yaml=_VALID_TAXONOMY, policy_yaml=_VALID_POLICY)
    benchmarks_path = tmp_path / "benchmarks.json"
    benchmarks_path.write_text("not valid json")

    result = check_readiness(domains_root=domains_root, redaction_benchmarks_path=benchmarks_path)

    assert result.status == "not_ready"
    assert "redaction_benchmarks_unloadable" in result.reasons


def test_base_pack_directory_is_excluded_from_pack_discovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_base holds cross-domain defaults, not a domain pack -- it must
    never be treated as one, or every server would report "not ready"
    unless someone dropped a taxonomy.yaml into _base too."""
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__TEST_PACK", TEST_KEY)
    domains_root = tmp_path / "domains"
    _write_pack(domains_root, "test_pack", taxonomy_yaml=_VALID_TAXONOMY, policy_yaml=_VALID_POLICY)
    benchmarks_path = tmp_path / "benchmarks.json"
    _write_redaction_benchmark(benchmarks_path)

    result = check_readiness(domains_root=domains_root, redaction_benchmarks_path=benchmarks_path)

    assert not any("_base" in reason for reason in result.reasons)
