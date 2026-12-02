"""Mechanical enforcement of PHASE_7_PLAN.md section 2.1-2.2: the
dashboard is a read-only view over manifests and audit logs, and "does
not become a second place where privacy logic lives."

Two independent, mechanically-checked boundaries, same discipline as
test_no_domain_terms_in_core.py and test_claim_vocabulary.py (CLAUDE.md
section 2: "enforce this mechanically, not by review. Rules that depend
on someone noticing get violated in month three"):

1. **Import boundary (section 2.1).** dashboard/*.py may import
   manifest.py, observability/audit.py, and its own submodules -- never
   validate/, policy/, transforms/, vault/, classify/, or
   orchestrator.py. The moment the dashboard imports validate.scorer "to
   recompute the score for display," privacy logic lives in two places
   and they will disagree.
2. **Data-path boundary (section 2.2).** The dashboard is configured with
   only a manifest root and an audit log path -- it must never reference
   output_path, input_path, or a quarantine location. Without this,
   someone eventually adds a "preview records" widget that looks
   entirely reasonable.

Both are pure scan functions, unit-tested directly below without
depending on the real dashboard/ tree, matching this repo's established
scan-function-plus-unit-tests shape.

ON THE MARKER. Explaining the data-path boundary in a docstring
legitimately needs to name "output_path"/"input_path"/"quarantine" (this
module's own docstring above just did) -- such lines carry
`# noqa: dashboard-boundary`, the same "a human read this and confirmed
it does not violate the rule" record test_claim_vocabulary.py's marker
already establishes for a different concern.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DASHBOARD_DIR = REPO_ROOT / "src" / "privacy_engine" / "dashboard"

FORBIDDEN_IMPORT_MODULES = [
    "privacy_engine.validate",
    "privacy_engine.policy",
    "privacy_engine.transforms",
    "privacy_engine.vault",
    "privacy_engine.classify",
    "privacy_engine.orchestrator",
]

FORBIDDEN_PATH_TERMS = ["output_path", "input_path", "quarantine"]

DASHBOARD_BOUNDARY_MARKER = "# noqa: dashboard-boundary"

_IMPORT_RE = re.compile(r"^\s*(?:import|from)\s+([\w.]+)")


def _python_files(directory: Path) -> list[Path]:
    if not directory.exists():
        return []
    return sorted(p for p in directory.rglob("*.py") if "__pycache__" not in p.parts)


def find_forbidden_import_hits(text: str, forbidden_modules: list[str]) -> list[tuple[int, str]]:
    """Pure scan function: one (line_no, imported_module) hit per import
    statement whose target is, or is a submodule of, a forbidden module.
    `import privacy_engine.validate.models` and
    `from privacy_engine.orchestrator import run_pipeline` both hit;
    `from privacy_engine.manifest import RunManifest` does not."""
    hits: list[tuple[int, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        match = _IMPORT_RE.match(line)
        if match is None:
            continue
        module = match.group(1)
        for forbidden in forbidden_modules:
            if module == forbidden or module.startswith(forbidden + "."):
                hits.append((line_no, module))
    return hits


def find_forbidden_path_term_hits(text: str, terms: list[str]) -> list[tuple[int, str]]:
    """Pure scan function, same shape as find_banned_term_hits in
    test_no_domain_terms_in_core.py, with the marker-escape mechanism
    find_claim_hits already established in test_claim_vocabulary.py."""
    hits: list[tuple[int, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if DASHBOARD_BOUNDARY_MARKER in line:
            continue
        lowered = line.lower()
        for term in terms:
            if term in lowered:
                hits.append((line_no, term))
    return hits


def test_dashboard_package_imports_nothing_from_the_privacy_logic_layers() -> None:
    hits: list[str] = []
    for path in _python_files(DASHBOARD_DIR):
        for line_no, module in find_forbidden_import_hits(
            path.read_text(), FORBIDDEN_IMPORT_MODULES
        ):
            hits.append(f"{path.relative_to(REPO_ROOT)}:{line_no}: forbidden import {module!r}")
    assert not hits, (
        "dashboard/ must import only manifest.py and observability/audit.py from "
        "privacy_engine (PHASE_7_PLAN.md section 2.1) -- found:\n" + "\n".join(hits)
    )


def test_dashboard_package_never_references_raw_run_data_paths() -> None:
    hits: list[str] = []
    for path in _python_files(DASHBOARD_DIR):
        for line_no, term in find_forbidden_path_term_hits(path.read_text(), FORBIDDEN_PATH_TERMS):
            hits.append(f"{path.relative_to(REPO_ROOT)}:{line_no}: forbidden path term {term!r}")
    assert not hits, (
        "dashboard/ must never reference a run's raw output/input/quarantine "
        "location (PHASE_7_PLAN.md section 2.2) -- found:\n" + "\n".join(hits)
    )


def test_dashboard_package_is_actually_scanned() -> None:
    """A vacuously-passing pair of tests above (zero files found) would be
    worse than no test at all -- confirms the discovery mechanism finds
    dashboard/'s real modules."""
    assert len(_python_files(DASHBOARD_DIR)) >= 3


def test_find_forbidden_import_hits_catches_a_direct_forbidden_import() -> None:
    text = "from privacy_engine.orchestrator import run_pipeline\n"
    assert find_forbidden_import_hits(text, FORBIDDEN_IMPORT_MODULES) == [
        (1, "privacy_engine.orchestrator")
    ]


def test_find_forbidden_import_hits_catches_a_forbidden_submodule_import() -> None:
    text = "import privacy_engine.validate.scorer\n"
    assert find_forbidden_import_hits(text, FORBIDDEN_IMPORT_MODULES) == [
        (1, "privacy_engine.validate.scorer")
    ]


def test_find_forbidden_import_hits_allows_manifest_and_audit_imports() -> None:
    text = (
        "from privacy_engine.manifest import RunManifest, read_manifest\n"
        "from privacy_engine.observability.audit import AuditEntry\n"
        "from privacy_engine.dashboard.data import list_manifests\n"
    )
    assert find_forbidden_import_hits(text, FORBIDDEN_IMPORT_MODULES) == []


def test_find_forbidden_path_term_hits_catches_an_unmarked_term() -> None:
    text = "def f(output_path):\n    pass\n"
    assert find_forbidden_path_term_hits(text, FORBIDDEN_PATH_TERMS) == [(1, "output_path")]


def test_find_forbidden_path_term_hits_exempts_a_marked_line() -> None:
    text = 'x = "never receives output_path"  # noqa: dashboard-boundary\n'
    assert find_forbidden_path_term_hits(text, FORBIDDEN_PATH_TERMS) == []


def test_find_forbidden_path_term_hits_is_case_insensitive() -> None:
    text = "QUARANTINE_DIR = None\n"
    assert find_forbidden_path_term_hits(text, FORBIDDEN_PATH_TERMS) == [(1, "quarantine")]
