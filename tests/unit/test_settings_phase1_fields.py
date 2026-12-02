from pathlib import Path

import pytest
from pydantic import ValidationError

from privacy_engine.config.settings import Settings


def _make_domain_pack(root: Path, name: str) -> None:
    pack_dir = root / "domains" / name
    pack_dir.mkdir(parents=True)
    (pack_dir / "taxonomy.yaml").write_text("version: 1\ndomain: testpack\nrules: []\n")


@pytest.fixture
def base_kwargs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "input.csv").write_text("a,b\n1,2\n")
    _make_domain_pack(tmp_path, "testpack")
    return {"input_path": "input.csv", "domain_pack": "testpack"}


def test_sink_format_defaults_to_parquet(base_kwargs: dict[str, object]) -> None:
    settings = Settings(**base_kwargs)
    assert settings.sink_format == "parquet"


def test_sink_format_accepts_csv(base_kwargs: dict[str, object]) -> None:
    settings = Settings(**base_kwargs, sink_format="csv")
    assert settings.sink_format == "csv"


def test_sink_format_rejects_unsupported_value(base_kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Settings(**base_kwargs, sink_format="json")


def test_output_path_none_by_default(base_kwargs: dict[str, object]) -> None:
    settings = Settings(**base_kwargs)
    assert settings.output_path is None
    assert settings.manifest_path is None


def test_output_path_resolved_when_parent_exists(
    base_kwargs: dict[str, object], tmp_path: Path
) -> None:
    settings = Settings(**base_kwargs, output_path="out.parquet")
    assert settings.output_path == (tmp_path / "out.parquet").resolve()


def test_output_path_rejected_when_parent_missing(base_kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="parent directory"):
        Settings(**base_kwargs, output_path="does_not_exist/out.parquet")


def test_manifest_path_defaults_from_output_path(
    base_kwargs: dict[str, object], tmp_path: Path
) -> None:
    settings = Settings(**base_kwargs, output_path="out.parquet")
    assert settings.manifest_path == (tmp_path / "out.parquet.manifest.json").resolve()


def test_manifest_path_explicit_overrides_default(
    base_kwargs: dict[str, object], tmp_path: Path
) -> None:
    settings = Settings(
        **base_kwargs, output_path="out.parquet", manifest_path="custom.manifest.json"
    )
    assert settings.manifest_path == (tmp_path / "custom.manifest.json").resolve()


def test_manifest_path_rejected_when_parent_missing(base_kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="parent directory"):
        Settings(**base_kwargs, manifest_path="does_not_exist/run.manifest.json")


def test_max_quarantine_rate_default(base_kwargs: dict[str, object]) -> None:
    settings = Settings(**base_kwargs)
    assert settings.max_quarantine_rate == 0.5


def test_audit_log_path_none_by_default(base_kwargs: dict[str, object]) -> None:
    settings = Settings(**base_kwargs)
    assert settings.audit_log_path is None


def test_audit_log_path_not_derived_from_output_path(
    base_kwargs: dict[str, object],
) -> None:
    """Unlike manifest_path, audit_log_path has no auto-derived default --
    it's one shared, cross-run file, not a per-invocation artefact."""
    settings = Settings(**base_kwargs, output_path="out.parquet")
    assert settings.audit_log_path is None


def test_audit_log_path_resolved_when_parent_exists(
    base_kwargs: dict[str, object], tmp_path: Path
) -> None:
    settings = Settings(**base_kwargs, audit_log_path="audit.jsonl")
    assert settings.audit_log_path == (tmp_path / "audit.jsonl").resolve()


def test_audit_log_path_rejected_when_parent_missing(base_kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="parent directory"):
        Settings(**base_kwargs, audit_log_path="does_not_exist/audit.jsonl")


@pytest.mark.parametrize("rate", [-0.1, 1.1])
def test_max_quarantine_rate_out_of_bounds_rejected(
    base_kwargs: dict[str, object], rate: float
) -> None:
    with pytest.raises(ValidationError, match="max_quarantine_rate"):
        Settings(**base_kwargs, max_quarantine_rate=rate)


@pytest.mark.parametrize("rate", [0.0, 1.0, 0.5])
def test_max_quarantine_rate_boundary_values_accepted(
    base_kwargs: dict[str, object], rate: float
) -> None:
    settings = Settings(**base_kwargs, max_quarantine_rate=rate)
    assert settings.max_quarantine_rate == rate


def test_redaction_benchmarks_path_default(base_kwargs: dict[str, object]) -> None:
    settings = Settings(**base_kwargs)
    assert settings.redaction_benchmarks_path == Path("tests/fixtures/redaction_benchmarks.json")


def test_redaction_benchmarks_path_explicit_override(base_kwargs: dict[str, object]) -> None:
    settings = Settings(**base_kwargs, redaction_benchmarks_path=Path("custom/benchmarks.json"))
    assert settings.redaction_benchmarks_path == Path("custom/benchmarks.json")
