import pytest

from privacy_engine.core.models import CheckResult, CheckStatus
from privacy_engine.validate.scorer import compute_composite_score


def _ok(name: str, score: float) -> CheckResult:
    return CheckResult(name=name, status=CheckStatus.OK, score=score)


def _not_configured(name: str) -> CheckResult:
    return CheckResult(name=name, status=CheckStatus.NOT_CONFIGURED, score=None)


def _could_not_run(name: str, reason_code: str = "x") -> CheckResult:
    return CheckResult(
        name=name, status=CheckStatus.COULD_NOT_RUN, score=None, reason_code=reason_code
    )


def test_all_ok_weighted_mean_no_renormalisation() -> None:
    results = [_ok("a", 0.2), _ok("b", 0.8)]
    weights = {"a": 0.5, "b": 0.5}
    report = compute_composite_score(results, weights=weights)
    assert report.composite_score == pytest.approx(0.5)
    assert report.weights_renormalised is False
    assert report.checks_not_configured == []
    assert report.effective_weights == {"a": 0.5, "b": 0.5}


def test_not_configured_excluded_and_remaining_weights_renormalised() -> None:
    results = [_ok("a", 0.4), _ok("b", 0.6), _not_configured("c")]
    weights = {"a": 0.3, "b": 0.3, "c": 0.4}
    report = compute_composite_score(results, weights=weights)
    assert report.weights_renormalised is True
    assert report.checks_not_configured == ["c"]
    # a and b were equal (0.3 each) before renormalisation -> still equal after.
    assert report.effective_weights == pytest.approx({"a": 0.5, "b": 0.5})
    assert report.composite_score == pytest.approx(0.5 * 0.4 + 0.5 * 0.6)


def test_any_could_not_run_blocks_regardless_of_other_scores() -> None:
    """A single COULD_NOT_RUN short-circuits to composite_score=None even
    when every other check scored perfectly (0.0 risk) -- decision 8."""
    results = [_ok("a", 0.0), _ok("b", 0.0), _could_not_run("c")]
    weights = {"a": 0.5, "b": 0.5, "c": 0.0}
    report = compute_composite_score(results, weights=weights)
    assert report.composite_score is None
    assert report.effective_weights == {}


def test_every_check_not_configured_has_nothing_to_average() -> None:
    """Edge case beyond the 14 locked decisions: nothing OK, nothing
    COULD_NOT_RUN either -- there is no measurement, so composite_score
    is None, the same conservative reading as decision 8."""
    results = [_not_configured("a"), _not_configured("b")]
    weights = {"a": 0.5, "b": 0.5}
    report = compute_composite_score(results, weights=weights)
    assert report.composite_score is None
    assert report.checks_not_configured == ["a", "b"]


def test_composite_is_order_independent() -> None:
    weights = {"a": 0.2, "b": 0.3, "c": 0.5}
    forward = [_ok("a", 0.1), _ok("b", 0.4), _ok("c", 0.9)]
    reversed_results = list(reversed(forward))
    forward_report = compute_composite_score(forward, weights=weights)
    reversed_report = compute_composite_score(reversed_results, weights=weights)
    assert forward_report.composite_score == reversed_report.composite_score
    assert forward_report.effective_weights == reversed_report.effective_weights


def test_same_composite_number_over_fewer_checks_is_still_distinguishable() -> None:
    """A composite of 0.5 over two checks must never be mistakable, in
    the recorded metadata, for a composite of 0.5 over four -- even when
    the SCORE happens to coincide, weights_renormalised and
    checks_not_configured differ."""
    two_checks = compute_composite_score(
        [_ok("a", 0.5), _ok("b", 0.5)], weights={"a": 0.5, "b": 0.5}
    )
    four_checks_one_excluded = compute_composite_score(
        [_ok("a", 0.5), _ok("b", 0.5), _not_configured("c")],
        weights={"a": 0.4, "b": 0.4, "c": 0.2},
    )
    assert two_checks.composite_score == four_checks_one_excluded.composite_score == 0.5
    assert two_checks.weights_renormalised != four_checks_one_excluded.weights_renormalised
    assert two_checks.checks_not_configured != four_checks_one_excluded.checks_not_configured


def test_effective_weights_sum_to_one_after_renormalisation() -> None:
    results = [_ok("a", 0.1), _ok("b", 0.2), _ok("c", 0.3), _not_configured("d")]
    weights = {"a": 0.1, "b": 0.2, "c": 0.3, "d": 0.4}
    report = compute_composite_score(results, weights=weights)
    assert sum(report.effective_weights.values()) == pytest.approx(1.0)
