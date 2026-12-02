"""Canonical, type-tagged string serialisation of a resolved transform
config, for exact equality comparison -- PHASE_2_PLAN.md section 1.4.

Two configs are "the same policy decision" only if canonical_config(a) ==
canonical_config(b). Comparison happens on canonical strings, not Python
`==`, because `==` conflates values a policy author explicitly wrote as
different: `True == 1` and `5 == 5.0` in Python, but a config author who
wrote `5` did not write `5.0`, and a transform reading a `strict: true`
key may behave differently than one reading `strict: 1`. No float
tolerance is applied anywhere -- CLAUDE.md section 4 requires
byte-identical output from identical config, and an approximate
comparison would let two genuinely different band edges resolve as
"equal" and record one of them arbitrarily in the manifest.
"""

from __future__ import annotations

import datetime as dt

from privacy_engine.core.errors import PolicyError


def canonical_config(config: dict[str, object]) -> str:
    """Recursively canonicalises `config` into a single deterministic
    string. Raises PolicyError for any value of a type outside the
    permitted set (str, int, float, bool, None, datetime.date,
    datetime.datetime, and dict/list of these) -- a config value the
    engine cannot canonicalise is one it cannot audit either."""
    return _canonicalise(config)


def _canonicalise(value: object) -> str:
    if isinstance(value, dict):
        # dict: key-sorted -- key order in YAML is not meaningful.
        items = sorted(value.items(), key=lambda kv: kv[0])
        inner = ",".join(f"{_canonicalise(k)}:{_canonicalise(v)}" for k, v in items)
        return f"{{{inner}}}"
    if isinstance(value, list):
        # list: order preserved -- order IS meaningful (breaks: [0, 10,
        # 20] is not [20, 10, 0]).
        inner = ",".join(_canonicalise(v) for v in value)
        return f"[{inner}]"
    # bool before int: isinstance(True, int) is True in Python, and a
    # naive check would tag True as an int.
    if isinstance(value, bool):
        return f"bool:{value}"
    # datetime before date: datetime.datetime is a subclass of
    # datetime.date, so an isinstance(value, dt.date) check alone would
    # mistag a datetime value as a bare date.
    if isinstance(value, dt.datetime):
        return f"datetime:{value.isoformat()}"
    if isinstance(value, dt.date):
        return f"date:{value.isoformat()}"
    if isinstance(value, str):
        return f"str:{value!r}"
    if isinstance(value, int):
        return f"int:{value}"
    if isinstance(value, float):
        return f"float:{value!r}"
    if value is None:
        return "none:"
    raise PolicyError(
        reason=(
            f"config value of type {type(value).__name__!r} cannot be " f"canonicalised: {value!r}"
        )
    )
