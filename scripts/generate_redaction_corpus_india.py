"""Labelled free-text corpus for the india_customer pack.

Every value is fabricated. Identifier shapes cannot belong to anyone: Aadhaar
numbers start with 1, PAN holder letter is X, mobile numbers start with 5.
Some formats are deliberately awkward so the measurement can fail.

Run standalone: `python scripts/generate_redaction_corpus_india.py`
Writes: tests/fixtures/redaction_corpus_india.json
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from generate_redaction_corpus import LabelledDocument, _placeholder_names, _render

SEED = 44
OUTPUT_PATH = Path(__file__).resolve().parents[1] / "tests/fixtures/redaction_corpus_india.json"

_PEOPLE = [
    "Priya Sharma", "Rahul Verma", "Ananya Iyer", "Mohammed Farooq", "Harpreet Kaur",
    "Suresh Reddy", "Deepika Nair", "Arjun Mehta", "Lakshmi Subramanian", "Joseph D'Souza",
    "Kavita Joshi", "Sandeep Chatterjee", "Meenakshi Pillai", "Imran Shaikh", "Neha Gupta",
]  # fmt: skip
_PLACES = ["Mumbai", "Delhi", "Bengaluru", "Chennai", "Pune", "Hyderabad", "Kochi", "Indore"]
_ORGS = ["Sahyadri Logistics", "Nilgiri Finance", "Konark Retail", "Aravalli Health"]
_EMAILS = ["priya.s@example.com", "rverma@example.org", "ananya.i@example.net"]

_TEMPLATES = [
    ("kyc", "KYC for {person}: Aadhaar {aadhaar}, PAN {pan}."),
    ("callback", "Please call {person} on {mobile} about the {org} account."),
    ("complaint", "{person} from {place} raised a complaint; contact {email}."),
    ("handover", "{person} handed the file to {person2} at the {place} branch."),
    ("bare_ids", "Documents received: {aadhaar} and {pan}."),
    ("terse", "cust {person} mob {mobile} pan {pan}"),
    ("hinglish", "{person} ji ka phone {mobile} hai, {place} office aayenge."),
    ("none", "The account was reviewed within the usual three-day window."),
]


def _digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789") for _ in range(n))


def _aadhaar(rng: random.Random) -> str:
    d = "1" + _digits(rng, 11)
    groups = (d[:4], d[4:8], d[8:])
    return rng.choice([d, " ".join(groups), "-".join(groups), ".".join(groups)])


def _pan(rng: random.Random) -> str:
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    head = "".join(rng.choice(letters) for _ in range(3))
    pan = f"{head}X{rng.choice(letters)}{_digits(rng, 4)}{rng.choice(letters)}"
    return rng.choice([pan, pan, pan.lower()])


def _mobile(rng: random.Random) -> str:
    d = "5" + _digits(rng, 9)
    return rng.choice(
        [
            d,
            f"+91 {d}",
            f"+91-{d[:5]} {d[5:]}",
            f"{d[:5]} {d[5:]}",
            f"0{d}",
            f"{d[:3]} {d[3:6]} {d[6:]}",
        ]
    )


def generate(rng: random.Random, n_per_template: int = 12) -> list[LabelledDocument]:
    documents: list[LabelledDocument] = []
    for template_id, template in _TEMPLATES:
        for i in range(n_per_template):
            values: dict[str, tuple[str, str]] = {}
            for name in _placeholder_names(template):
                values[name] = {
                    "person": lambda: (rng.choice(_PEOPLE), "PERSON"),
                    "person2": lambda: (rng.choice(_PEOPLE), "PERSON"),
                    "place": lambda: (rng.choice(_PLACES), "LOCATION"),
                    "org": lambda: (rng.choice(_ORGS), "ORGANIZATION"),
                    "email": lambda: (rng.choice(_EMAILS), "EMAIL_ADDRESS"),
                    "aadhaar": lambda: (_aadhaar(rng), "IN_AADHAAR"),
                    "pan": lambda: (_pan(rng), "IN_PAN"),
                    "mobile": lambda: (_mobile(rng), "IN_MOBILE"),
                }[name]()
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
    documents = generate(random.Random(SEED))
    OUTPUT_PATH.write_text(json.dumps(documents, indent=2) + "\n")
    print(
        f"wrote {OUTPUT_PATH.name} ({len(documents)} documents, "
        f"{sum(len(d['spans']) for d in documents)} labelled spans)"
    )


if __name__ == "__main__":
    main()
