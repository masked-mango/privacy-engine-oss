"""Mechanical enforcement of PHASE_6_PLAN.md section 2.1: "response
models contain no data-bearing field at all... Extend the architecture
test to assert the response models' fields against an allowlist, so
adding a `sample_rows: list[dict]` field to "help debugging" fails CI
rather than review."

Two independent checks, mirroring test_metric_label_allowlist.py's
allowlist-plus-denylist structure applied to a different leak surface:

1. Every field NAME on every api/schemas.py class ending in "Response"
   must be in a closed allowlist.
2. Every field TYPE must be one of a small set of permitted shapes (a
   scalar, a datetime/date, a known enum/Literal-of-strings, or
   list[str]) -- never a dict, bytes, a nested BaseModel, or a Path. This
   is the check that makes the guarantee structural rather than
   name-based: a badly-typed field could pass an allowlist-on-names-only
   test with an innocent name (e.g. `detail: dict[str, Any]`) while still
   smuggling arbitrary data.

Both are pure functions, unit-tested directly below without touching the
real schemas module, matching this repo's established
scan-function-plus-unit-tests shape (test_no_domain_terms_in_core.py,
test_claim_vocabulary.py, test_metric_label_allowlist.py).
"""

from __future__ import annotations

import datetime as dt
import types
from pathlib import Path
from typing import Literal, Union, get_args, get_origin, get_type_hints

from pydantic import BaseModel

from privacy_engine.api import schemas
from privacy_engine.core.models import JobStatus

_UNION_ORIGINS = (Union, types.UnionType)
"""`X | None` (PEP 604) resolves to types.UnionType at runtime, distinct
from typing.Union -- get_origin() returns a different object for each, so
both must be checked or every `| None` field in api/schemas.py (which is
most of them) would be misclassified as an unrecognised, disallowed type."""

_ALLOWED_FIELD_NAMES = frozenset(
    {
        "job_id",
        "domain_pack",
        "status",
        "created_at",
        "started_at",
        "finished_at",
        "gate_decision",
        "failure_kind",
        "risk_level",
        "composite_score",
        "input_row_count",
        "output_row_count",
        "gate_overridden",
        "gate_override_operator",
        "reasons",
    }
)

_ALLOWED_SCALAR_TYPES = (str, int, float, bool, dt.datetime, dt.date, JobStatus)
_ALLOWED_LIST_ELEMENT_TYPES = (str,)


def _is_allowed_type(annotation: object) -> bool:
    origin = get_origin(annotation)
    if origin in _UNION_ORIGINS:
        args = [a for a in get_args(annotation) if a is not type(None)]
        return all(_is_allowed_type(a) for a in args)
    if origin is Literal:
        return all(isinstance(a, str) for a in get_args(annotation))
    if origin is list:
        args = get_args(annotation)
        return len(args) == 1 and args[0] in _ALLOWED_LIST_ELEMENT_TYPES
    return annotation in _ALLOWED_SCALAR_TYPES


def find_response_model_violations(model_classes: list[type[BaseModel]]) -> list[str]:
    """Pure scan function: given a list of pydantic model classes, return
    one violation string per (field name not allowlisted) or (field type
    not allowlisted) hit. Empty list means every field on every class
    passed both checks."""
    violations: list[str] = []
    for cls in model_classes:
        hints = get_type_hints(cls, include_extras=False)
        for field_name in cls.model_fields:
            if field_name not in _ALLOWED_FIELD_NAMES:
                violations.append(f"{cls.__name__}.{field_name}: field name not in allowlist")
                continue
            annotation = hints.get(field_name)
            if not _is_allowed_type(annotation):
                violations.append(
                    f"{cls.__name__}.{field_name}: type {annotation!r} not in the allowed shapes"
                )
    return violations


def _response_model_classes() -> list[type[BaseModel]]:
    return [
        obj
        for name, obj in vars(schemas).items()
        if name.endswith("Response") and isinstance(obj, type) and issubclass(obj, BaseModel)
    ]


def test_no_response_model_field_violates_the_allowlist() -> None:
    violations = find_response_model_violations(_response_model_classes())
    assert not violations, (
        "One or more api/schemas.py Response models carry a field outside "
        "PHASE_6_PLAN.md section 2.1's allowlist. Either the field is a "
        "genuine leak risk (fix it) or belongs in _ALLOWED_FIELD_NAMES / "
        "_is_allowed_type in this test (extend it deliberately).\n\n" + "\n".join(violations)
    )


def test_at_least_one_response_model_is_actually_scanned() -> None:
    """A vacuously-passing test (zero classes found) would be worse than
    no test at all -- confirms the discovery mechanism actually finds
    api/schemas.py's real Response classes."""
    assert len(_response_model_classes()) >= 3


def test_find_response_model_violations_catches_a_disallowed_field_name() -> None:
    class BadResponse(BaseModel):
        sample_rows: str

    hits = find_response_model_violations([BadResponse])
    assert hits == ["BadResponse.sample_rows: field name not in allowlist"]


def test_find_response_model_violations_catches_a_disallowed_field_type() -> None:
    class BadDetailResponse(BaseModel):
        gate_override_operator: dict[str, str]

    hits = find_response_model_violations([BadDetailResponse])
    assert len(hits) == 1
    assert "gate_override_operator" in hits[0]
    assert "not in the allowed shapes" in hits[0]


def test_find_response_model_violations_accepts_a_conforming_model() -> None:
    class GoodResponse(BaseModel):
        job_id: str
        status: JobStatus
        created_at: dt.datetime
        finished_at: dt.datetime | None
        reasons: list[str]

    assert find_response_model_violations([GoodResponse]) == []


def test_find_response_model_violations_rejects_a_path_typed_field() -> None:
    class LeakyResponse(BaseModel):
        gate_decision: Path

    hits = find_response_model_violations([LeakyResponse])
    assert len(hits) == 1
    assert "not in the allowed shapes" in hits[0]
