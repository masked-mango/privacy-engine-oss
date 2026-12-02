"""generalise_age, generalise_numeric_band, generalise_structured_code,
generalise_date -- the four column-level generalisation transforms.

Each has three layers (see the module-level design note in
transforms/pseudonymise.py's sibling ADRs, docs/adr/0008):
  1. a scalar reference function -- the trusted oracle, matching
     PHASE_BRIEFS.md's literal signature and TRANSFORM_COVERAGE.md's
     verified worked examples exactly;
  2. a private vectorized expression builder -- the real production path,
     expression-native per CLAUDE.md section 5 (no map_elements);
  3. a thin Transform-protocol adapter class.

Quarantine reason codes are raised as ValueLevelError from the scalar
oracle, and surfaced from the vectorized path via the
transforms/_quarantine.py sidecar-column convention.
"""

from __future__ import annotations

import bisect
import datetime as dt
import re
from typing import Literal

import polars as pl

from privacy_engine.core.errors import ValueLevelError
from privacy_engine.core.models import Classification
from privacy_engine.transforms._quarantine import quarantine_column_name
from privacy_engine.transforms.identifiers import IdentifiersConfig, StructuredCodeFormat

DATE_FORMAT = "%Y-%m-%d"

# --------------------------------------------------------------------------
# generalise_age
# --------------------------------------------------------------------------

DEFAULT_MAX_PLAUSIBLE_AGE = 120


def _whole_years(dob: dt.date, reference_date: dt.date) -> int:
    """Calendar-correct whole years -- never days // 365 (CLAUDE.md section 8)."""
    years = reference_date.year - dob.year
    if (reference_date.month, reference_date.day) < (dob.month, dob.day):
        years -= 1
    return years


def _age_band_label(age: int, band_size: int) -> str:
    """Generated from band_size, never a hand-maintained list (CLAUDE.md section 8)."""
    lo = (age // band_size) * band_size
    return f"{lo}-{lo + band_size - 1}"


def generalise_age(
    dob: str | None,
    *,
    reference_date: dt.date,
    band_size: int,
    max_plausible_age: int = DEFAULT_MAX_PLAUSIBLE_AGE,
) -> str | None:
    """Scalar reference oracle. dob is "YYYY-MM-DD" (matches the golden
    dataset's deliberate string dtype, see Phase 0's
    scripts/generate_golden_dataset.py). Null in, null out.

    Raises ValueLevelError(reason_code=...) on: "unparseable_dob", "future_dob"
    (dob > reference_date), "implausible_age" (whole-years age > max_plausible_age
    or negative). band_size <= 0 is a ValueError -- a config bug, not a
    per-value condition, validated once at config-resolution time, not per row.
    """
    if dob is None:
        return None
    if band_size <= 0:
        raise ValueError(f"band_size must be positive, got {band_size}")
    try:
        parsed = dt.datetime.strptime(dob, DATE_FORMAT).date()
    except ValueError as exc:
        raise ValueLevelError(reason_code="unparseable_dob") from exc
    if parsed > reference_date:
        raise ValueLevelError(reason_code="future_dob")
    age = _whole_years(parsed, reference_date)
    if age < 0 or age > max_plausible_age:
        raise ValueLevelError(reason_code="implausible_age")
    return _age_band_label(age, band_size)


def _generalise_age_exprs(
    column: str, *, reference_date: dt.date, band_size: int, max_plausible_age: int
) -> tuple[pl.Expr, pl.Expr]:
    """Vectorized production path -- no map_elements."""
    parsed = pl.col(column).str.strptime(pl.Date, DATE_FORMAT, strict=False)
    is_null_input = pl.col(column).is_null()
    is_unparseable = parsed.is_null() & ~is_null_input

    ref_month, ref_day = reference_date.month, reference_date.day
    years = reference_date.year - parsed.dt.year()
    birthday_passed = (parsed.dt.month() < ref_month) | (
        (parsed.dt.month() == ref_month) & (parsed.dt.day() <= ref_day)
    )
    age = pl.when(birthday_passed).then(years).otherwise(years - 1)

    is_future = parsed > pl.lit(reference_date)
    is_implausible = (age < 0) | (age > max_plausible_age)

    band_lo = (age // band_size) * band_size
    label = pl.format("{}-{}", band_lo, band_lo + band_size - 1)

    should_quarantine = is_unparseable | is_future | is_implausible
    reason = (
        pl.when(is_unparseable)
        .then(pl.lit("unparseable_dob"))
        .when(is_future)
        .then(pl.lit("future_dob"))
        .when(is_implausible)
        .then(pl.lit("implausible_age"))
        .otherwise(None)
    )
    value_expr = pl.when(is_null_input | should_quarantine).then(None).otherwise(label)
    reason_expr = pl.when(is_null_input).then(None).otherwise(reason)
    return value_expr, reason_expr


class GeneraliseAgeTransform:
    """config: {'band_size': int, 'max_plausible_age': int (optional),
    'reference_date': dt.date (always injected by the orchestrator)}."""

    @property
    def name(self) -> str:
        return "generalise_age"

    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame:
        band_size = config["band_size"]
        if not isinstance(band_size, int):
            raise TypeError(
                f"generalise_age config['band_size'] must be int, got {type(band_size)!r}"
            )
        if band_size <= 0:
            raise ValueError(f"band_size must be positive, got {band_size}")
        max_plausible_age_raw = config.get("max_plausible_age", DEFAULT_MAX_PLAUSIBLE_AGE)
        if not isinstance(max_plausible_age_raw, int):
            raise TypeError(
                f"generalise_age config['max_plausible_age'] must be int, "
                f"got {type(max_plausible_age_raw)!r}"
            )
        max_plausible_age = max_plausible_age_raw
        reference_date = config["reference_date"]
        if not isinstance(reference_date, dt.date):
            raise TypeError("generalise_age config['reference_date'] must be a date")

        exprs: list[pl.Expr] = []
        for c in classifications:
            value_expr, reason_expr = _generalise_age_exprs(
                c.field_name,
                reference_date=reference_date,
                band_size=band_size,
                max_plausible_age=max_plausible_age,
            )
            exprs.append(value_expr.alias(c.field_name))
            exprs.append(reason_expr.alias(quarantine_column_name(c.field_name)))
        return data.with_columns(exprs)


# --------------------------------------------------------------------------
# generalise_numeric_band
# --------------------------------------------------------------------------


def _numeric_band_labels(breaks: list[int]) -> list[str]:
    """Generated from edges, never a parallel list (CLAUDE.md section 8).

    Position 0 is the quarantine-only bottom sentinel (a value below
    breaks[0] never becomes real output); positions 1..n-1 are inner
    half-open bands; the last position is the open-ended top band, which
    IS real, legitimate output (verified against TRANSFORM_COVERAGE.md:
    91500 -> "90000+", not quarantined).
    """
    labels = ["<below-range>"]  # never emitted as output -- see generalise_numeric_band
    labels += [f"{lo}-{hi - 1}" for lo, hi in zip(breaks, breaks[1:], strict=False)]
    labels.append(f"{breaks[-1]}+")
    return labels


def _validate_breaks(breaks: list[int]) -> None:
    if len(breaks) < 2 or list(breaks) != sorted(set(breaks)):
        raise ValueError("breaks must be at least 2 strictly increasing values")


def generalise_numeric_band(value: float | None, *, breaks: list[int]) -> str | None:
    """Scalar reference oracle. General banding transform (CLAUDE.md
    section 2): a salary and an insurance premium share this one function.  # noqa: domain-example
    Never separate functions per field type. Half-open [lo, hi). Null in, null out.

    Only a value BELOW breaks[0] quarantines
    (ValueLevelError(reason_code="out_of_range")) -- a data-quality signal,
    e.g. a negative amount. A value >= breaks[-1] is real, legitimate,
    open-ended output (verified: TRANSFORM_COVERAGE.md's 91500 -> "90000+",
    not quarantined).
    """
    if value is None:
        return None
    _validate_breaks(breaks)
    if value < breaks[0]:
        raise ValueLevelError(reason_code="out_of_range")
    if value >= breaks[-1]:
        return f"{breaks[-1]}+"
    idx = bisect.bisect_right(breaks, value) - 1
    return f"{breaks[idx]}-{breaks[idx + 1] - 1}"


def _generalise_numeric_band_exprs(column: str, *, breaks: list[int]) -> tuple[pl.Expr, pl.Expr]:
    """Verified idiom: pl.col(c).cut(breaks, labels=..., left_closed=True)
    (CLAUDE.md section 8). Only the bottom sentinel label triggers
    quarantine; the top label is real output."""
    labels = _numeric_band_labels(breaks)
    is_null_input = pl.col(column).is_null()
    banded = pl.col(column).cut(breaks, labels=labels, left_closed=True).cast(pl.Utf8)
    is_below_range = banded == labels[0]

    value_expr = pl.when(is_null_input | is_below_range).then(None).otherwise(banded)
    reason_expr = (
        pl.when(is_null_input)
        .then(None)
        .when(is_below_range)
        .then(pl.lit("out_of_range"))
        .otherwise(None)
    )
    return value_expr, reason_expr


class GeneraliseNumericBandTransform:
    """config: {'breaks': list[int]}."""

    @property
    def name(self) -> str:
        return "generalise_numeric_band"

    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame:
        breaks = config["breaks"]
        if not isinstance(breaks, list):
            raise TypeError(
                f"generalise_numeric_band config['breaks'] must be a list, got {type(breaks)!r}"
            )
        _validate_breaks(breaks)

        exprs: list[pl.Expr] = []
        for c in classifications:
            value_expr, reason_expr = _generalise_numeric_band_exprs(c.field_name, breaks=breaks)
            exprs.append(value_expr.alias(c.field_name))
            exprs.append(reason_expr.alias(quarantine_column_name(c.field_name)))
        return data.with_columns(exprs)


# --------------------------------------------------------------------------
# generalise_structured_code
# --------------------------------------------------------------------------


def _normalise_structured_code(value: str, spec_upper: bool, spec_collapse_whitespace: bool) -> str:
    result = value
    if spec_collapse_whitespace:
        result = re.sub(r"\s+", " ", result).strip()
    if spec_upper:
        result = result.upper()
    return result


def generalise_structured_code(
    value: str | None, *, format: StructuredCodeFormat, level: str
) -> str | None:
    """Scalar reference oracle. Null in, null out. level must be a key in
    format.levels (a config bug -- ValueError -- if not; checked once at
    resolution, not per row). Normalise BEFORE validating -- "sw1a1aa" and
    "SW1A 1AA" must both work (verified against TRANSFORM_COVERAGE.md).

    A (normalised) value failing format.pattern is SUPPRESSED
    (ValueLevelError(reason_code="malformed_structured_code")), never
    naively sliced.
    """
    if value is None:
        return None
    if level not in format.levels:
        raise ValueError(f"level {level!r} not defined for this format")
    normalised = _normalise_structured_code(
        value, format.normalise.upper, format.normalise.collapse_whitespace
    )
    if re.fullmatch(format.pattern, normalised) is None:
        raise ValueLevelError(reason_code="malformed_structured_code")
    match = re.match(format.levels[level], normalised)
    if match is None:
        # Defensive: shouldn't happen if pattern validated and levels are
        # proper prefixes of it, but a malformed identifiers.yaml level
        # regex should still quarantine the value, not raise past the caller.
        raise ValueLevelError(reason_code="malformed_structured_code")
    return match.group(1)


def _generalise_structured_code_exprs(
    column: str, *, format: StructuredCodeFormat, level: str, from_integer: bool = False
) -> tuple[pl.Expr, pl.Expr]:
    # A reader infers an integer dtype for an all-digit code column. The
    # conversion is explicit, and a code that lost a leading zero that way
    # then fails the format pattern and is quarantined, never truncated.
    normalised = pl.col(column).cast(pl.String) if from_integer else pl.col(column)
    if format.normalise.collapse_whitespace:
        normalised = normalised.str.replace_all(r"\s+", " ").str.strip_chars()
    if format.normalise.upper:
        normalised = normalised.str.to_uppercase()

    is_null_input = pl.col(column).is_null()
    is_malformed = ~normalised.str.contains(format.pattern) & ~is_null_input
    extracted = normalised.str.extract(format.levels[level], 1)

    value_expr = pl.when(is_null_input | is_malformed).then(None).otherwise(extracted)
    reason_expr = (
        pl.when(is_null_input)
        .then(None)
        .when(is_malformed)
        .then(pl.lit("malformed_structured_code"))
        .otherwise(None)
    )
    return value_expr, reason_expr


class GeneraliseStructuredCodeTransform:
    """config: {'format': str (a key into the loaded
    domains/_base/identifiers.yaml), 'level': str,
    'identifiers': IdentifiersConfig (always injected by the orchestrator)}."""

    @property
    def name(self) -> str:
        return "generalise_structured_code"

    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame:
        format_name = config["format"]
        level = config["level"]
        if not isinstance(format_name, str) or not isinstance(level, str):
            raise TypeError("generalise_structured_code config['format'] and ['level'] must be str")
        identifiers = config["identifiers"]
        if not isinstance(identifiers, IdentifiersConfig):
            raise TypeError(
                f"generalise_structured_code config['identifiers'] must be "
                f"IdentifiersConfig, got {type(identifiers)!r}"
            )
        structured_codes = identifiers.structured_codes
        if format_name not in structured_codes:
            raise ValueError(f"structured code format {format_name!r} is not defined")
        fmt = structured_codes[format_name]
        if level not in fmt.levels:
            raise ValueError(f"level {level!r} not defined for format {format_name!r}")

        schema = data.collect_schema()
        exprs: list[pl.Expr] = []
        for c in classifications:
            value_expr, reason_expr = _generalise_structured_code_exprs(
                c.field_name,
                format=fmt,
                level=level,
                from_integer=schema[c.field_name].is_integer(),
            )
            exprs.append(value_expr.alias(c.field_name))
            exprs.append(reason_expr.alias(quarantine_column_name(c.field_name)))
        return data.with_columns(exprs)


# --------------------------------------------------------------------------
# generalise_date
# --------------------------------------------------------------------------

Granularity = Literal["day", "week", "month", "quarter", "year"]


def _iso_week_label(d: dt.date) -> str:
    """The ISO week-year trap fix (CLAUDE.md section 8, PHASE_BRIEFS.md):
    use isocalendar().year for the year part whenever the week part is
    ISO -- 2026-12-31 and 2027-01-01 both land in ISO 2026-W53."""
    iso_year, iso_week, _ = d.isocalendar()
    return f"{iso_year:04d}-W{iso_week:02d}"


def generalise_date(
    value: str | None,
    *,
    granularity: Granularity,
    valid_range: tuple[dt.date, dt.date] | None = None,
) -> str | None:
    """Scalar reference oracle. Null in, null out. No reference_date --
    calendar-only semantics (2026-07-15 is Q3 2026 regardless of when the
    pipeline runs, CLAUDE.md section 4).

    Raises ValueLevelError("unparseable_date") for an unparseable string or
    an invalid calendar date (e.g. 2023-02-29, which Python's date type
    rejects). Raises ValueLevelError("date_out_of_configured_range") only
    if valid_range is set and violated -- unset by default, so a pre-epoch
    date (a required test case) is NOT quarantined, it generalises like any
    other valid date. Deterministic (no clock, no randomness).
    """
    if value is None:
        return None
    try:
        parsed = dt.datetime.strptime(value, DATE_FORMAT).date()
    except ValueError as exc:
        raise ValueLevelError(reason_code="unparseable_date") from exc
    if valid_range is not None and not (valid_range[0] <= parsed <= valid_range[1]):
        raise ValueLevelError(reason_code="date_out_of_configured_range")

    if granularity == "day":
        return parsed.isoformat()
    if granularity == "week":
        return _iso_week_label(parsed)
    if granularity == "month":
        return f"{parsed.year:04d}-{parsed.month:02d}"
    if granularity == "quarter":
        return f"{parsed.year:04d}-Q{(parsed.month - 1) // 3 + 1}"
    if granularity == "year":
        return f"{parsed.year:04d}"
    raise AssertionError(f"unhandled granularity: {granularity!r}")  # exhaustive Literal


def _generalise_date_exprs(
    column: str, *, granularity: Granularity, valid_range: tuple[dt.date, dt.date] | None
) -> tuple[pl.Expr, pl.Expr]:
    parsed = pl.col(column).str.strptime(pl.Date, DATE_FORMAT, strict=False)
    is_null_input = pl.col(column).is_null()
    is_unparseable = parsed.is_null() & ~is_null_input

    if granularity == "day":
        label = parsed.dt.strftime("%Y-%m-%d")
    elif granularity == "week":
        label = pl.format(
            "{}-W{}", parsed.dt.iso_year(), parsed.dt.week().cast(pl.Utf8).str.zfill(2)
        )
    elif granularity == "month":
        label = parsed.dt.strftime("%Y-%m")
    elif granularity == "quarter":
        label = pl.format("{}-Q{}", parsed.dt.year(), (parsed.dt.month() - 1) // 3 + 1)
    elif granularity == "year":
        label = parsed.dt.year().cast(pl.Utf8)
    else:
        raise AssertionError(f"unhandled granularity: {granularity!r}")

    is_out_of_range = pl.lit(value=False)
    if valid_range is not None:
        is_out_of_range = (parsed < pl.lit(valid_range[0])) | (parsed > pl.lit(valid_range[1]))

    reason = (
        pl.when(is_unparseable)
        .then(pl.lit("unparseable_date"))
        .when(is_out_of_range)
        .then(pl.lit("date_out_of_configured_range"))
        .otherwise(None)
    )
    value_expr = (
        pl.when(is_null_input | is_unparseable | is_out_of_range).then(None).otherwise(label)
    )
    reason_expr = pl.when(is_null_input).then(None).otherwise(reason)
    return value_expr, reason_expr


class GeneraliseDateTransform:
    """config: {'granularity': str, 'valid_range': tuple[date, date] | None (optional)}."""

    @property
    def name(self) -> str:
        return "generalise_date"

    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame:
        granularity = config["granularity"]
        if granularity not in ("day", "week", "month", "quarter", "year"):
            raise ValueError(f"invalid granularity: {granularity!r}")
        valid_range = config.get("valid_range")
        if valid_range is not None and not (
            isinstance(valid_range, tuple)
            and len(valid_range) == 2
            and all(isinstance(d, dt.date) for d in valid_range)
        ):
            raise TypeError(
                "generalise_date config['valid_range'] must be a (date, date) tuple or None"
            )

        exprs: list[pl.Expr] = []
        for c in classifications:
            value_expr, reason_expr = _generalise_date_exprs(
                c.field_name, granularity=granularity, valid_range=valid_range
            )
            exprs.append(value_expr.alias(c.field_name))
            exprs.append(reason_expr.alias(quarantine_column_name(c.field_name)))
        return data.with_columns(exprs)
