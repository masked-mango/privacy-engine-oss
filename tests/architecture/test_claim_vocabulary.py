"""Mechanical enforcement of the engine's claim vocabulary.

`CLAUDE.md` rule 1.4 states this once, for one case:

    Pseudonymisation is not anonymisation. [...] Never name a function,
    variable, log line, docstring, column, or report field in a way that
    claims otherwise.

Five phases in, that rule has recurred once per phase, each time about a
different overclaim. Stated as a table:

    Phase   The engine must not falsely claim
    -----   ----------------------------------------------------------
    1-2     Suppressed            != necessarily anonymised
    3       LOW quasi-id risk     != universally safe
    4       Redacted              != 100% PII-free
    5       Deleted mapping       != cryptographic erasure
    5       Reversible            != irreversible pseudonymisation
    7       Synthetic             != non-personal (PHASE_7_PLAN.md section 1)

Phase 7's row is narrower than it looks: Faker-generated data IS non-
personal by construction (pure fabrication, no real record as input) --
that specific claim is reviewed and true, marked wherever synth/ states
it. What must never be claimed is the UNQUALIFIED version -- "synthetic
data is non-personal" stated as though it covered every generation
method this engine might ever support, including a future SDV path
(trained on real data, personal until measured otherwise). The phrases
below catch exactly that unqualified form.

Every row is the same failure: an artefact that measures or removes ONE
thing, described in language that implies it addressed EVERYTHING. Each was
caught in review. `CLAUDE.md` section 2 is explicit that this is not good
enough --

    Enforce this mechanically, not by review. Rules that depend on someone
    noticing get violated in month three.

-- so this test does for claim vocabulary what
`test_no_domain_terms_in_core.py` does for domain terms, deliberately
mirroring its structure, its marker-escape mechanism, and its
pure-scan-function-plus-unit-tests shape.

ON THE MARKER. A qualified, reviewed use is legitimate and common: the
whole point of `pseudonymise.py`'s docstring is to explain that its output
is NOT anonymised. Such lines carry `# noqa: claim-reviewed`. The marker is
not a silencer -- it is the record that a human read the sentence and
decided it does not overclaim. An unmarked hit is an unreviewed claim.

FIRST RUN WILL FAIL, AND THAT IS THE POINT. This test is an audit before it
is a guard. Triage every hit exactly once: either the wording overclaims and
gets fixed, or it is qualified and gets the marker. After that it is cheap
forever.
"""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Absolute-claim vocabulary. Each entry is a phrase the engine cannot
# truthfully assert about its own output without qualification.
#
# Deliberately NOT included: bare "safe" (collides with `yaml.safe_load`,
# `compare_digest` commentary, and ordinary prose) and bare "private".
# Phrases beat words here -- a scanner with false positives gets marker-
# spammed until it means nothing, which is worse than not having it.
CLAIM_PHRASES = [
    "anonymised",
    "anonymized",
    "anonymous",
    "irreversible",
    "irreversibly",
    "pii-free",
    "pii free",
    "no pii",
    "free of pii",
    "fully redacted",
    "completely redacted",
    "cryptographically erased",
    "permanently erased",
    "proven safe",
    "is safe",
    "guaranteed",
    "guarantees",
    "100% ",
    "non-personal",
    "not personal data",
    "no re-identification risk",
]

# Every module that can put a sentence in front of a human or into an
# audit artefact. The manifest and CLI matter most: they are what an
# operator, an auditor, or a regulator actually reads.
SCANNED_DIRS = [
    REPO_ROOT / "src" / "privacy_engine",
]

CLAIM_REVIEWED_MARKER = "# noqa: claim-reviewed"


def _python_files(directories: list[Path]) -> list[Path]:
    files: list[Path] = []
    for directory in directories:
        if directory.exists():
            files.extend(sorted(p for p in directory.rglob("*.py") if "__pycache__" not in p.parts))
    return files


def find_claim_hits(text: str, phrases: list[str]) -> list[tuple[int, str]]:
    """Pure scan function, unit-tested directly below so the marker
    exemption is exercised without depending on the real source tree --
    same shape as find_banned_term_hits in test_no_domain_terms_in_core.py.
    """
    hits: list[tuple[int, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if CLAIM_REVIEWED_MARKER in line:
            continue
        lowered = line.lower()
        for phrase in phrases:
            if phrase in lowered:
                hits.append((line_no, phrase))
    return hits


def test_no_unreviewed_absolute_claims_in_src() -> None:
    hits: list[str] = []
    for path in _python_files(SCANNED_DIRS):
        for line_no, phrase in find_claim_hits(path.read_text(), CLAIM_PHRASES):
            hits.append(f"{path.relative_to(REPO_ROOT)}:{line_no}: unreviewed claim {phrase!r}")
    assert not hits, (
        "Absolute privacy claims found without review.\n"
        "Each line either overclaims (fix the wording) or is qualified "
        f"(append '{CLAIM_REVIEWED_MARKER}').\n"
        "See this module's docstring for the phase-by-phase table.\n\n" + "\n".join(hits)
    )


def test_find_claim_hits_catches_an_unmarked_claim() -> None:
    text = 'def f():\n    """Returns the anonymised value."""\n'
    assert find_claim_hits(text, ["anonymised"]) == [(2, "anonymised")]


def test_find_claim_hits_exempts_a_reviewed_line() -> None:
    text = (
        "def f():\n" '    """Output is pseudonymised, NOT anonymised."""  # noqa: claim-reviewed\n'
    )
    assert find_claim_hits(text, ["anonymised"]) == []


def test_find_claim_hits_is_case_insensitive() -> None:
    assert find_claim_hits("ANONYMISED = True\n", ["anonymised"]) == [(1, "anonymised")]


def test_claim_phrases_avoid_known_false_positive_collisions() -> None:
    """`yaml.safe_load` is used throughout and must not trip the scanner --
    the reason bare 'safe' is excluded from CLAIM_PHRASES."""
    benign = "loaded = yaml.safe_load(raw)\nclient.safe_write(path)\n"
    assert find_claim_hits(benign, CLAIM_PHRASES) == []
