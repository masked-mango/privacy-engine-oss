"""validate/l_diversity.py -- LDiversityCheck (PHASE_7_PLAN.md section 4,
docs/adr/0041). Mirrors test_k_anonymity.py's exact shape for the shared
four-state precedence chain, plus l-diversity's own two additional
sensitive-attribute degenerate states."""

from __future__ import annotations

import polars as pl
import pytest

from privacy_engine.core.models import CheckStatus
from privacy_engine.validate.l_diversity import LDiversityCheck

_check = LDiversityCheck()


def _config(**overrides: object) -> dict[str, object]:
    defaults: dict[str, object] = {
        "l": 2,
        "sensitive_attributes": ["diagnosis"],
        "any_quasi_identifiers_declared": True,
        "any_sensitive_attributes_declared": True,
    }
    defaults.update(overrides)
    return defaults


def test_name() -> None:
    assert _check.name == "l_diversity"


def test_empty_output_is_ok_zero_low_with_reason_code() -> None:
    data = pl.DataFrame(
        {"age_band": pl.Series([], dtype=pl.Utf8), "diagnosis": pl.Series([], dtype=pl.Utf8)}
    ).lazy()
    result = _check.run(data, quasi_identifiers=["age_band"], config=_config())
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.reason_code == "empty_output"


def test_no_columns_released_is_ok_zero_low() -> None:
    data = pl.DataFrame({}).lazy()
    result = _check.run(data, quasi_identifiers=[], config=_config())
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.reason_code == "no_columns_released"


def test_no_quasi_identifiers_declared_is_ok_zero_low() -> None:
    data = pl.DataFrame({"diagnosis": ["flu"]}).lazy()
    result = _check.run(
        data, quasi_identifiers=[], config=_config(any_quasi_identifiers_declared=False)
    )
    assert result.reason_code == "no_quasi_identifiers_declared"


def test_no_quasi_identifiers_in_output_is_ok_zero_low() -> None:
    data = pl.DataFrame({"diagnosis": ["flu"]}).lazy()
    result = _check.run(data, quasi_identifiers=[], config=_config())
    assert result.reason_code == "no_quasi_identifiers_in_output"


def test_no_sensitive_attributes_declared_is_ok_zero_low() -> None:
    """l-diversity's own additional degenerate state, checked AFTER the
    shared four -- a valid QI grouping exists, but the taxonomy never
    declared a sensitive attribute to measure diversity over."""
    data = pl.DataFrame({"age_band": ["30-39"], "diagnosis": ["flu"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config=_config(any_sensitive_attributes_declared=False, sensitive_attributes=[]),
    )
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.reason_code == "no_sensitive_attributes_declared"


def test_no_sensitive_attributes_in_output_is_ok_zero_low() -> None:
    """Distinct from the declared-but-absent state above: the taxonomy
    DID declare a SENSITIVE_ATTRIBUTE rule, but nothing it matched
    survived into this run's actual output (suppressed/allowlisted out)."""
    data = pl.DataFrame({"age_band": ["30-39"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config=_config(sensitive_attributes=[]),
    )
    assert result.reason_code == "no_sensitive_attributes_in_output"


def test_l_not_declared_could_not_run() -> None:
    data = pl.DataFrame({"age_band": ["30-39"], "diagnosis": ["flu"]}).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config=_config(l=None),
    )
    assert result.status == CheckStatus.COULD_NOT_RUN
    assert result.score is None
    assert result.reason_code == "l_not_declared"


def test_all_groups_meet_l_scores_zero() -> None:
    # Group "30-39": 3 distinct diagnoses among 3 rows -- diversity 3 >= l=2.
    data = pl.DataFrame(
        {
            "age_band": ["30-39", "30-39", "30-39"],
            "diagnosis": ["flu", "asthma", "migraine"],
        }
    ).lazy()
    result = _check.run(data, quasi_identifiers=["age_band"], config=_config(l=2))
    assert result.status == CheckStatus.OK
    assert result.score == 0.0
    assert result.detail["groups_below_l"] == 0


def test_violating_groups_scored_as_a_rate_of_rows() -> None:
    # "30-39": 3 rows, all diagnosis=flu -> diversity 1, violates l=2.
    # "40-49": 1 row, diagnosis=asthma -> diversity 1, violates l=2.
    data = pl.DataFrame(
        {
            "age_band": ["30-39", "30-39", "30-39", "40-49"],
            "diagnosis": ["flu", "flu", "flu", "asthma"],
        }
    ).lazy()
    result = _check.run(data, quasi_identifiers=["age_band"], config=_config(l=2))
    assert result.status == CheckStatus.OK
    assert result.score == pytest.approx(1.0)  # all 4 rows sit in violating groups
    assert result.detail == {
        "l": 2,
        "groups_total": 2,
        "groups_below_l": 2,
        "min_diversity": 1,
        "rows_in_violating_groups": 4,
        "rows_total": 4,
    }


def test_a_homogeneous_group_that_is_still_k_anonymous_is_caught() -> None:
    """The exact case l-diversity exists to catch: a QI group large
    enough to satisfy k-anonymity, but every member shares the same
    sensitive value -- fully protected on quasi-identifiers, fully
    exposed on the sensitive attribute."""
    data = pl.DataFrame(
        {
            "age_band": ["30-39"] * 5,  # a group of 5 -- would satisfy k=5
            "diagnosis": ["flu"] * 5,  # but diversity is 1
        }
    ).lazy()
    result = _check.run(data, quasi_identifiers=["age_band"], config=_config(l=2))
    assert result.score == 1.0
    assert result.detail["min_diversity"] == 1


def test_multiple_sensitive_attributes_combine_as_a_tuple() -> None:
    """Two sensitive-attribute columns surviving into the output are
    measured as a combined tuple, not just the first one -- a group where
    'diagnosis' alone repeats but 'medication' varies must still count as
    diverse."""
    data = pl.DataFrame(
        {
            "age_band": ["30-39", "30-39", "30-39"],
            "diagnosis": ["flu", "flu", "flu"],
            "medication": ["a", "b", "c"],
        }
    ).lazy()
    result = _check.run(
        data,
        quasi_identifiers=["age_band"],
        config=_config(l=2, sensitive_attributes=["diagnosis", "medication"]),
    )
    assert result.detail["min_diversity"] == 3
    assert result.score == 0.0


def test_score_is_a_rate_not_a_raw_count_comparable_across_dataset_sizes() -> None:
    small = pl.DataFrame({"age_band": ["a", "a", "b", "b"], "diagnosis": ["x"] * 4}).lazy()
    large = pl.DataFrame({"age_band": ["a"] * 100 + ["b"] * 100, "diagnosis": ["x"] * 200}).lazy()
    small_result = _check.run(small, quasi_identifiers=["age_band"], config=_config(l=2))
    large_result = _check.run(large, quasi_identifiers=["age_band"], config=_config(l=2))
    assert small_result.score == large_result.score == 1.0
