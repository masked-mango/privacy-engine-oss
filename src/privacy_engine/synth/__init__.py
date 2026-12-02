"""Synthetic data generation for non-prod fixtures -- PHASE_7_PLAN.md
section 1.

Faker-driven, config-declared (domains/<pack>/fixtures.yaml), and
domain-agnostic: this package contains no hardcoded field name, pattern,
or domain assumption (CLAUDE.md section 2) -- every column and its
generation rule comes from a pack's own fixtures.yaml, so this module
works for any domain pack, including one onboarded after this code was
written.

**Faker output is non-personal by construction**  # noqa: claim-reviewed
-- pure fabrication, no real record ever supplied as input. SDV (an
optional, separate, later capability) is NOT covered by this claim: SDV
trains on real data and its output is personal data until measured
otherwise (docs/adr/0039).
"""

from __future__ import annotations

from privacy_engine.synth.config import FieldFakerSpec, FixturesConfig, load_fixtures_config
from privacy_engine.synth.generator import generate_synthetic_dataset

__all__ = [
    "FieldFakerSpec",
    "FixturesConfig",
    "generate_synthetic_dataset",
    "load_fixtures_config",
]
