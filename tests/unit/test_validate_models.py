from privacy_engine.validate.models import DegenerateState


def test_degenerate_state_precedence_order_is_fixed() -> None:
    """The four members are declared in the PHASE_3_PLAN.md section 3.3
    precedence order -- group_sizes.py (Step 2) relies on this list order
    for its first-match-wins evaluation, so a reordering here would
    silently change which reason_code a simultaneously-degenerate run
    reports."""
    assert list(DegenerateState) == [
        DegenerateState.NO_COLUMNS_RELEASED,
        DegenerateState.EMPTY_OUTPUT,
        DegenerateState.NO_QUASI_IDENTIFIERS_DECLARED,
        DegenerateState.NO_QUASI_IDENTIFIERS_IN_OUTPUT,
    ]


def test_degenerate_state_values_are_reason_codes() -> None:
    assert DegenerateState.NO_COLUMNS_RELEASED.value == "no_columns_released"
    assert DegenerateState.EMPTY_OUTPUT.value == "empty_output"
    assert DegenerateState.NO_QUASI_IDENTIFIERS_DECLARED.value == "no_quasi_identifiers_declared"
    assert DegenerateState.NO_QUASI_IDENTIFIERS_IN_OUTPUT.value == "no_quasi_identifiers_in_output"
