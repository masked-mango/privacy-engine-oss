"""synth/generator.py -- generate_synthetic_dataset (PHASE_7_PLAN.md
section 1): deterministic, fails closed on a bad provider, never touches
real data."""

from __future__ import annotations

import pytest

from privacy_engine.core.errors import FixtureConfigError
from privacy_engine.synth.config import FieldFakerSpec, FixturesConfig
from privacy_engine.synth.generator import generate_synthetic_dataset


def _config(**overrides: object) -> FixturesConfig:
    defaults: dict[str, object] = {
        "version": 1,
        "locale": "en_GB",
        "row_count": 5,
        "seed": 42,
        "fields": {
            "first_name": FieldFakerSpec(provider="first_name"),
            "age": FieldFakerSpec(provider="random_int", params={"min": 18, "max": 90}),
        },
    }
    defaults.update(overrides)
    return FixturesConfig(**defaults)  # type: ignore[arg-type]


def test_generates_the_declared_columns_and_row_count() -> None:
    df = generate_synthetic_dataset(_config())
    assert set(df.columns) == {"first_name", "age"}
    assert df.height == 5


def test_deterministic_for_the_same_seed() -> None:
    a = generate_synthetic_dataset(_config(seed=7))
    b = generate_synthetic_dataset(_config(seed=7))
    assert a.to_dicts() == b.to_dicts()


def test_different_seeds_produce_different_output() -> None:
    a = generate_synthetic_dataset(_config(seed=1))
    b = generate_synthetic_dataset(_config(seed=2))
    assert a.to_dicts() != b.to_dicts()


def test_provider_params_are_respected() -> None:
    df = generate_synthetic_dataset(_config())
    ages = df["age"].to_list()
    assert all(18 <= age <= 90 for age in ages)


def test_unknown_provider_raises_fixture_config_error() -> None:
    config = _config(fields={"x": FieldFakerSpec(provider="not_a_real_faker_provider_xyz")})
    with pytest.raises(FixtureConfigError, match="no Faker provider"):
        generate_synthetic_dataset(config)


def test_provider_that_is_not_callable_raises() -> None:
    # 'locales' is a real, non-callable attribute on a Faker instance.
    config = _config(fields={"x": FieldFakerSpec(provider="locales")})
    with pytest.raises(FixtureConfigError, match="not callable"):
        generate_synthetic_dataset(config)


def test_invalid_params_raise_fixture_config_error_not_type_error() -> None:
    config = _config(
        fields={"x": FieldFakerSpec(provider="first_name", params={"nonexistent_kwarg": 1})}
    )
    with pytest.raises(FixtureConfigError, match="rejected params"):
        generate_synthetic_dataset(config)


def test_locale_affects_output_shape() -> None:
    """en_GB postcode and en_US zipcode have different, recognisable
    shapes -- confirms the locale parameter actually reaches Faker."""
    gb_config = _config(locale="en_GB", fields={"postcode": FieldFakerSpec(provider="postcode")})
    us_config = _config(locale="en_US", fields={"zipcode": FieldFakerSpec(provider="zipcode")})
    gb_df = generate_synthetic_dataset(gb_config)
    us_df = generate_synthetic_dataset(us_config)

    # UK postcodes contain a space; US zip codes are 5 digits, no space.
    assert all(" " in v for v in gb_df["postcode"].to_list())
    assert all(v.isdigit() and len(v) == 5 for v in us_df["zipcode"].to_list())


def test_output_never_derived_from_a_real_record() -> None:
    """There is no code path in generate_synthetic_dataset that reads a
    file, a database, or any external input -- the function's only
    inputs are the config object itself. This test exists as an explicit,
    permanent statement of that invariant, not merely an implicit
    consequence of reading the source."""
    import inspect

    from privacy_engine.synth import generator as generator_module

    source = inspect.getsource(generator_module)
    for banned in ("open(", "read_text", "read_csv", "read_parquet", "requests.", "urlopen"):
        assert (
            banned not in source
        ), f"generator.py must never read external input ({banned!r} found)"
