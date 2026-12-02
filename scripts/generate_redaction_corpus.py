"""Generates the labelled free-text corpus used to measure redaction
accuracy (PHASE_4_PLAN.md section 6.1) -- documents composed from
templates with named placeholders, substituted with values drawn from
fixed synthetic lists via a seeded RNG (GOLDEN_DATASET_SEED, matching
scripts/generate_golden_dataset.py's convention). Every substitution's
exact character offset is tracked as it is inserted, so ground-truth
spans are exact, never approximated by a post-hoc search (which could
find the wrong occurrence of a repeated value).

**The spans sidecar is a TEST ASSET, never a runtime artefact**
(CLAUDE.md rule 1 / PHASE_4_PLAN.md section 6.1): committed under
tests/fixtures/, never imported by src/, and this generator is never
imported by src/ either -- consumers (the benchmark sweep script, the
pre-gate redaction-quality leakage scan) read the committed JSON file
directly, the same relationship generate_golden_dataset.py already has
with tests/fixtures/golden_*.csv.

**Entity type labels match Presidio's OWN output vocabulary exactly**
(PERSON, LOCATION, ORGANIZATION, PHONE_NUMBER, EMAIL_ADDRESS) --
verified empirically against a real AnalyzerEngine call using the
pinned en_core_web_sm model, not assumed from spaCy's raw NER labels,
which Presidio's SpacyRecognizer remaps (spaCy GPE/LOC -> Presidio
LOCATION, spaCy ORG -> Presidio ORGANIZATION).

Run standalone: `python scripts/generate_redaction_corpus.py`
Writes: tests/fixtures/redaction_corpus.json
"""

from __future__ import annotations

import json
import random
import re
from pathlib import Path
from typing import TypedDict

CORPUS_SEED = 43
"""Distinct from GOLDEN_DATASET_SEED (42, scripts/generate_golden_dataset.py)
-- this corpus is generated independently and does not share that
script's rng, so changing one never perturbs the other (the exact bug
class scripts/generate_golden_dataset.py's own module docstring now
documents having hit once already, Phase 3 -- see there for the story)."""

REPO_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_PATH = REPO_ROOT / "tests" / "fixtures" / "redaction_corpus.json"

_PLACEHOLDER = re.compile(r"\{(\w+)\}")


class LabelledSpan(TypedDict):
    start: int
    end: int
    entity_type: str


class LabelledDocument(TypedDict):
    id: str
    template_id: str
    text: str
    spans: list[LabelledSpan]


_PERSON_NAMES = [
    "Sarah Chen",
    "Marcus Webb",
    "Priya Patel",
    "James O'Brien",
    "Fatima Al-Rashid",
    "David Kim",
    "Elena Vasquez",
    "Michael Nkosi",
    "Aoife Byrne",
    "Thomas Nguyen",
    "Grace Okonkwo",
    "Liam Fitzgerald",
]
_LOCATIONS = [
    "London",
    "Manchester",
    "Bristol",
    "Glasgow",
    "Leeds",
    "Birmingham",
    "Edinburgh",
    "Cardiff",
]
_ORGANIZATIONS = [
    "Acme Logistics",
    "Meridian Health",
    "Blackwood Partners",
    "Northstar Assurance",
    "Kingsley and Co",
    "Riverside Motors",
]
_PHONES = [
    "+44 7911 123456",
    "020 7946 0958",
    "+44 161 496 0122",
    "07700 900123",
    "+44 141 620 0451",
]
_EMAILS = [
    "s.chen@example.com",
    "m.webb@example.org",
    "p.patel@example.net",
    "j.obrien@example.com",
    "f.alrashid@example.org",
    "d.kim@example.net",
]
"""RFC 2606-reserved example.{com,org,net} -- deliberately NOT
example.test or .invalid, even though both are also IANA-reserved for
non-production use. Verified empirically (see PHASE_4_PLAN.md Step 3's
investigation): Presidio's EmailRecognizer validates the domain suffix
against a real-world TLD list (via its tldextract dependency) and
silently produces ZERO matches for .test/.invalid addresses -- not a
low-confidence match, no match at all. A synthetic corpus built on
.test would have systematically, invisibly undermined every recall
measurement in this phase without ever raising an error."""

# Each template's placeholders are drawn independently, so the SAME
# entity list can appear more than once per document with different
# values -- exercised deliberately (e.g. two different {person} slots).
_TEMPLATES: list[tuple[str, str]] = [
    (
        "simple_person_org",
        "{person} called to report a delayed claim on behalf of {org}.",
    ),
    (
        "multi_entity",
        "{person} from {org} confirmed the address in {location}. "
        "Reach them at {phone} or {email}.",
    ),
    (
        "possessive",
        "{person}'s policy was flagged for manual review after the {org} audit.",
    ),
    (
        "contact_only",
        "Please call {phone} or email {email} to follow up with {person}.",
    ),
    (
        "location_focus",
        "The incident occurred near the {org} branch in {location}, " "witnessed by {person}.",
    ),
    (
        "two_people",
        "{person} spoke with {person2} regarding the {org} settlement.",
    ),
    (
        "no_entities",
        "The claim was processed within the standard five-day window.",
    ),
    (
        "email_and_person_only",
        "{person} can be reached at {email} for further documentation.",
    ),
    (
        "initials_and_org",
        "Adjuster notes: caller ({person}) referred the case to {org} " "for secondary review.",
    ),
    (
        "phone_and_location",
        "A callback was scheduled at {phone} while {person} was travelling " "through {location}.",
    ),
]


def _render(template: str, values: dict[str, tuple[str, str]]) -> tuple[str, list[LabelledSpan]]:
    """values: placeholder name -> (replacement text, Presidio entity_type)."""
    text_parts: list[str] = []
    spans: list[LabelledSpan] = []
    pos = 0
    length_so_far = 0
    for m in _PLACEHOLDER.finditer(template):
        literal = template[pos : m.start()]
        text_parts.append(literal)
        length_so_far += len(literal)

        replacement, entity_type = values[m.group(1)]
        start = length_so_far
        text_parts.append(replacement)
        length_so_far += len(replacement)
        end = length_so_far
        spans.append({"start": start, "end": end, "entity_type": entity_type})

        pos = m.end()
    text_parts.append(template[pos:])
    return "".join(text_parts), spans


def _placeholder_names(template: str) -> list[str]:
    return _PLACEHOLDER.findall(template)


def generate_corpus(rng: random.Random, n_per_template: int = 6) -> list[LabelledDocument]:
    documents: list[LabelledDocument] = []
    for template_id, template in _TEMPLATES:
        placeholders = _placeholder_names(template)
        for i in range(n_per_template):
            values: dict[str, tuple[str, str]] = {}
            for name in placeholders:
                if name in ("person", "person2"):
                    values[name] = (rng.choice(_PERSON_NAMES), "PERSON")
                elif name == "org":
                    values[name] = (rng.choice(_ORGANIZATIONS), "ORGANIZATION")
                elif name == "location":
                    values[name] = (rng.choice(_LOCATIONS), "LOCATION")
                elif name == "phone":
                    values[name] = (rng.choice(_PHONES), "PHONE_NUMBER")
                elif name == "email":
                    values[name] = (rng.choice(_EMAILS), "EMAIL_ADDRESS")
                else:
                    raise ValueError(f"unknown placeholder {name!r} in template {template_id!r}")

            text, spans = _render(template, values)
            documents.append(
                {
                    "id": f"{template_id}_{i}",
                    "template_id": template_id,
                    "text": text,
                    "spans": spans,
                }
            )
    return documents


def main() -> None:
    rng = random.Random(CORPUS_SEED)
    documents = generate_corpus(rng)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(documents, indent=2, sort_keys=False) + "\n")
    total_spans = sum(len(d["spans"]) for d in documents)
    print(f"wrote {OUTPUT_PATH} ({len(documents)} documents, {total_spans} labelled spans)")


if __name__ == "__main__":
    main()
