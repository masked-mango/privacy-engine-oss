import polars as pl
from hypothesis import given
from hypothesis import strategies as st

from privacy_engine.transforms.suppress import suppress_rare

_group_labels = st.sampled_from(["A", "B", "C", "D", "E"])
_frames = st.lists(_group_labels, min_size=0, max_size=60).map(
    lambda labels: pl.DataFrame({"q": labels})
)


@given(df=_frames, k=st.integers(min_value=1, max_value=10))
def test_drop_strategy_output_rows_are_a_subset_of_input(df: pl.DataFrame, k: int) -> None:
    result, report = suppress_rare(df.lazy(), quasi_ids=["q"], k=k, strategy="drop")
    collected = result.collect()
    assert collected.height <= df.height
    assert report.rows_out == collected.height


@given(df=_frames, k=st.integers(min_value=1, max_value=10))
def test_drop_strategy_every_surviving_group_meets_k(df: pl.DataFrame, k: int) -> None:
    result, _ = suppress_rare(df.lazy(), quasi_ids=["q"], k=k, strategy="drop")
    collected = result.collect()
    if collected.height == 0:
        return
    group_sizes = collected.group_by("q").len()
    assert (group_sizes["len"] >= k).all()


@given(df=_frames, k=st.integers(min_value=1, max_value=10))
def test_drop_strategy_is_idempotent(df: pl.DataFrame, k: int) -> None:
    once, _ = suppress_rare(df.lazy(), quasi_ids=["q"], k=k, strategy="drop")
    once_collected = once.collect()
    twice, report_twice = suppress_rare(
        once_collected.lazy(), quasi_ids=["q"], k=k, strategy="drop"
    )
    assert twice.collect().height == once_collected.height
    assert report_twice.rows_suppressed == 0


@given(df=_frames, k=st.integers(min_value=1, max_value=10))
def test_mask_strategy_never_changes_row_count(df: pl.DataFrame, k: int) -> None:
    result, report = suppress_rare(df.lazy(), quasi_ids=["q"], k=k, strategy="mask")
    collected = result.collect()
    assert collected.height == df.height
    assert report.rows_out == report.rows_in


@given(df=_frames, k=st.integers(min_value=1, max_value=10))
def test_mask_strategy_every_non_null_surviving_group_meets_k(df: pl.DataFrame, k: int) -> None:
    result, _ = suppress_rare(df.lazy(), quasi_ids=["q"], k=k, strategy="mask")
    collected = result.collect().drop_nulls("q")
    if collected.height == 0:
        return
    group_sizes = collected.group_by("q").len()
    assert (group_sizes["len"] >= k).all()
