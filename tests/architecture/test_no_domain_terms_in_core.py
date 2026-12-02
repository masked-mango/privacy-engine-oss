"""Mechanical enforcement of CLAUDE.md section 2 (domain agnosticism) and
section 7 (Polars, not pandas).

Rules that depend on someone noticing get violated in month three -- these
checks fail the build on a hit rather than relying on review.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Terms legal in domains/, in tests, and in docstring examples marked as
# such -- banned only from the four scanned directories below. Add a term
# here the moment a domain pack introduces one that could leak into core/.
BANNED_TERMS = [
    "policy_number",
    "claim_id",
    "nhs_number",
    "national_insurance",
    "employee_id",
    "postcode",
    "salary",
    "premium",
    "policyholder",
    "claimant",
    "department",
    "occupation",
    "patient",
    "diagnosis",
    "medication",
    "blood_type",
    "aadhaar",
    "aadhar",
    "pan_number",
]

SCANNED_DIRS = [
    REPO_ROOT / "src" / "privacy_engine" / "core",
    REPO_ROOT / "src" / "privacy_engine" / "transforms",
    REPO_ROOT / "src" / "privacy_engine" / "validate",
    REPO_ROOT / "src" / "privacy_engine" / "io",
    REPO_ROOT / "src" / "privacy_engine" / "policy",
]

# A line ending in this marker is a deliberate, reviewed docstring example
# (e.g. "a UK postcode is one configuration of this transform") -- exempted
# from the scan. Without this, illustrative prose in transforms/ could
# never use a real-world example, which is worse than the rule it enforces.
DOMAIN_EXAMPLE_MARKER = "# noqa: domain-example"


def _python_files(directories: list[Path]) -> list[Path]:
    files: list[Path] = []
    for directory in directories:
        if directory.exists():
            files.extend(sorted(directory.rglob("*.py")))
    return files


def find_banned_term_hits(text: str, terms: list[str]) -> list[tuple[int, str]]:
    """Pure scan function, unit-tested directly (see below) so the marker
    exemption itself is exercised without depending on the real source tree."""
    hits: list[tuple[int, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if DOMAIN_EXAMPLE_MARKER in line:
            continue
        lowered = line.lower()
        for term in terms:
            if term in lowered:
                hits.append((line_no, term))
    return hits


def test_no_banned_domain_terms_under_core_transforms_validate_io() -> None:
    hits: list[str] = []
    for path in _python_files(SCANNED_DIRS):
        text = path.read_text()
        for line_no, term in find_banned_term_hits(text, BANNED_TERMS):
            hits.append(f"{path.relative_to(REPO_ROOT)}:{line_no}: banned term {term!r}")
    assert not hits, "domain-specific terms found outside domains/:\n" + "\n".join(hits)


def test_find_banned_term_hits_catches_an_unmarked_domain_term() -> None:
    text = 'x = 1\ndef f():\n    """Handles a policy_number like value."""\n'
    hits = find_banned_term_hits(text, ["policy_number"])
    assert hits == [(3, "policy_number")]


def test_find_banned_term_hits_exempts_a_marked_domain_example() -> None:
    text = (
        "def f():\n"
        '    """A UK postcode is one configuration of this."""  # noqa: domain-example\n'
    )
    hits = find_banned_term_hits(text, ["postcode"])
    assert hits == []


def test_find_banned_term_hits_is_case_insensitive() -> None:
    text = "POSTCODE = 1\n"
    hits = find_banned_term_hits(text, ["postcode"])
    assert hits == [(1, "postcode")]


def test_no_pandas_import_anywhere_under_src() -> None:
    src_dir = REPO_ROOT / "src" / "privacy_engine"
    pattern = re.compile(r"^\s*(import pandas|from pandas)\b", re.MULTILINE)
    hits: list[str] = []
    for path in sorted(src_dir.rglob("*.py")):
        text = path.read_text()
        if pattern.search(text):
            hits.append(str(path.relative_to(REPO_ROOT)))
    assert not hits, "pandas import found under src/privacy_engine:\n" + "\n".join(hits)


def test_no_pandas_runtime_dependency_in_pyproject() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
    runtime_deps = pyproject["tool"]["poetry"]["dependencies"]
    assert "pandas" not in {name.lower() for name in runtime_deps}, (
        "pandas must not be a runtime dependency -- CLAUDE.md section 7: "
        "'pandas is not the target engine'"
    )
