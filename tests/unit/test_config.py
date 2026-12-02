from collections.abc import Iterator
from pathlib import Path

import pytest

from privacy_engine.config.loader import resolve_settings
from privacy_engine.core.errors import ConfigurationError


def _make_domain_pack(root: Path, name: str) -> None:
    pack_dir = root / "domains" / name
    pack_dir.mkdir(parents=True)
    (pack_dir / "taxonomy.yaml").write_text("version: 1\ndomain: testpack\nrules: []\n")


@pytest.fixture
def valid_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A tmp_path, chdir'd into, with a real input file and a real domain
    pack -- the minimum viable environment for Settings to validate."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "input.csv").write_text("a,b\n1,2\n")
    _make_domain_pack(tmp_path, "testpack")
    yield tmp_path


def test_missing_required_field_raises_named_configuration_error(valid_env: Path) -> None:
    with pytest.raises(ConfigurationError) as exc_info:
        resolve_settings(cli_overrides={"input_path": "input.csv"})  # domain_pack missing
    assert "domain_pack" in exc_info.value.key


def test_nonexistent_input_path_raises_configuration_error(valid_env: Path) -> None:
    with pytest.raises(ConfigurationError):
        resolve_settings(
            cli_overrides={"input_path": "does_not_exist.csv", "domain_pack": "testpack"}
        )


def test_relative_path_escaping_working_directory_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside.csv"
    outside.write_text("a\n1\n")
    workdir = tmp_path / "workdir"
    workdir.mkdir()
    _make_domain_pack(workdir, "testpack")
    monkeypatch.chdir(workdir)

    with pytest.raises(ConfigurationError):
        resolve_settings(cli_overrides={"input_path": "../outside.csv", "domain_pack": "testpack"})


def test_unsupported_input_format_is_rejected(valid_env: Path) -> None:
    with pytest.raises(ConfigurationError):
        resolve_settings(
            cli_overrides={
                "input_path": "input.csv",
                "domain_pack": "testpack",
                "input_format": "json",
            }
        )


def test_missing_domain_pack_directory_is_rejected(valid_env: Path) -> None:
    with pytest.raises(ConfigurationError):
        resolve_settings(cli_overrides={"input_path": "input.csv", "domain_pack": "nope"})


def test_absolute_input_path_outside_cwd_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The traversal guard only applies to *relative* paths escaping cwd via
    '..' -- an absolute path the caller explicitly provided is trusted."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    input_file = data_dir / "input.csv"
    input_file.write_text("a\n1\n")

    workdir = tmp_path / "workdir"
    workdir.mkdir()
    _make_domain_pack(workdir, "testpack")
    monkeypatch.chdir(workdir)

    settings = resolve_settings(
        cli_overrides={"input_path": str(input_file), "domain_pack": "testpack"}
    )
    assert settings.input_path == input_file.resolve()


def test_precedence_default_below_file_below_env_below_cli(
    valid_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base_overrides = {"input_path": "input.csv", "domain_pack": "testpack"}

    # Nothing set anywhere -> field default.
    settings = resolve_settings(cli_overrides=dict(base_overrides))
    assert settings.log_level == "INFO"

    # Config file sets it -> file beats default.
    config_file = valid_env / "config.yaml"
    config_file.write_text("log_level: WARNING\n")
    settings = resolve_settings(config_file=config_file, cli_overrides=dict(base_overrides))
    assert settings.log_level == "WARNING"

    # Env var also set -> env beats file.
    monkeypatch.setenv("PRIVACY_ENGINE_LOG_LEVEL", "ERROR")
    settings = resolve_settings(config_file=config_file, cli_overrides=dict(base_overrides))
    assert settings.log_level == "ERROR"

    # Explicit CLI override also set -> CLI beats env.
    settings = resolve_settings(
        config_file=config_file,
        cli_overrides={**base_overrides, "log_level": "DEBUG"},
    )
    assert settings.log_level == "DEBUG"


def test_settings_is_frozen(valid_env: Path) -> None:
    from pydantic import ValidationError

    settings = resolve_settings(
        cli_overrides={"input_path": "input.csv", "domain_pack": "testpack"}
    )
    with pytest.raises(ValidationError):
        settings.log_level = "DEBUG"  # type: ignore[misc]
