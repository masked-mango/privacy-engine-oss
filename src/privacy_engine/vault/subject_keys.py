"""subject id -> Vault transit key name (docs/adr/0027).

The raw subject identifier must never become a literal Vault key name --
`vault list transit/keys` (and every backup/replica of Vault's own
storage backend) would then carry it in the clear, which is exactly the
raw-sensitive-value exposure CLAUDE.md section 1 rule 1 forbids, just
relocated from this engine's own logs into a third-party system's key
listing. So the key name is an HMAC digest of the (canonicalised) subject
id, the same discipline transforms/pseudonymise.py already uses for
values -- deterministic (the same subject always names the same key,
required for erasure to ever find it again) and non-reversible from the
name alone (the name does not leak the subject id back).

SUBJECT_KEY_NAMING_SCHEME_VERSION and verify_subject_key_naming_scheme_
version() below exist for a narrower, more dangerous risk than an
ordinary config error (docs/adr/0037, PHASE_6_PLAN.md section 5's
rollback text): every one of _KEY_NAME_PREFIX, _DIGEST_HEX_LENGTH,
_canonicalise's normalisation rule, and the hash algorithm below is
BAKED INTO the naming function's output. If any of them ever changes
between two deployed images, the SAME subject id resolves to a
DIFFERENT Vault key name -- and create_convergent_key on a name that
does not yet exist is a documented no-op success (core/types.py), so the
engine would silently create a *second*, live key for that subject,
leaving the original orphaned. An erasure against the new name would
then destroy the wrong key while reporting success -- "the worst failure
this system has," in the plan's own words. Nothing about that failure
mode raises an exception on its own; it looks exactly like ordinary,
successful operation. See verify_subject_key_naming_scheme_version()
for the fail-closed check this demands.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import unicodedata

from privacy_engine.core.errors import ConfigurationError

SUBJECT_KEY_NAMING_SCHEME_VERSION = 1
"""Bumped whenever _KEY_NAME_PREFIX, _DIGEST_HEX_LENGTH, _canonicalise's
normalisation, or the hash algorithm changes -- any edit that would move
this function's output for an unchanged (subject_id, key) pair. Never
bumped for a change that leaves every existing output byte-identical
(e.g. a docstring edit, a variable rename)."""

_NAMING_SCHEME_VERSION_ENV_VAR = "PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION"

_KEY_NAME_PREFIX = "subject-"
_DIGEST_HEX_LENGTH = 32
"""128 bits of a 256-bit HMAC-SHA256 digest, left-truncated. Not the same
collision-probability question as pseudonymise's *token* (DEFAULT_TOKEN_
LENGTH=16 hex, 64 bits, docs/adr/0007) -- a COLLIDING key name here does
not merge two subjects' tokens under one weaker umbrella the way a
pseudonymise collision would; Vault's create_convergent_key on an
existing name is a documented no-op (core/types.py's
create_convergent_key docstring), so a collision would mean two subjects
sharing one erasure unit -- erasing one erases both. 128 bits keeps that
probability negligible at any cardinality this engine's domain packs
operate at (docs/spikes/0001-vault-key-destruction.md's own cardinality
test went to 10k), matching MIN_KEY_BYTES's floor-not-ceiling posture in
config/keys.py."""


def _canonicalise(subject_id: str) -> str:
    """Identical normalisation to transforms/pseudonymise.py's
    _canonicalise -- CLAUDE.md section 4: canonicalise once, in one
    place, so the same subject id with a trailing space or different case
    still names the same key."""
    return unicodedata.normalize("NFKC", subject_id).strip().casefold()


def derive_subject_key_name(subject_id: str, *, key: bytes) -> str:
    """subject_id must be non-empty after canonicalisation -- callers
    (transforms/tokenize.py) are responsible for routing a null or blank
    subject identifier to quarantine BEFORE calling this, never here: a
    key name derived from an empty string is a silent, wrong routing
    decision (every blank-subject-id row would collide into ONE shared
    key), not a value this function should paper over.
    """
    canonical = _canonicalise(subject_id)
    if not canonical:
        raise ValueError("subject_id must not be empty or whitespace-only")
    digest = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{_KEY_NAME_PREFIX}{digest[:_DIGEST_HEX_LENGTH]}"


def verify_subject_key_naming_scheme_version() -> None:
    """Called once per run, before any subject key is derived or looked
    up (orchestrator.py's validate_domain_pack_startup, only when a pack
    routes something to reversible_encrypt) -- docs/adr/0037.

    Requires PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION to be set
    to EXACTLY this build's SUBJECT_KEY_NAMING_SCHEME_VERSION. Not a
    minimum floor: the risk runs in both directions (a newer image with
    a changed scheme is exactly as dangerous rolled forward as an older
    one is rolled back into an environment with newer keys), so every
    deployment -- forward or back -- must have an operator explicitly
    re-confirm the value, not merely satisfy a >= check that would let a
    scheme change through silently in one direction.

    The env var is never auto-derived from the running code's own
    constant: that would make this check pass unconditionally and
    defeat its entire purpose (CLAUDE.md section 3's "never a default,
    a constant, or a random per-run fallback" instinct for a required
    startup value, applied here to a value whose whole point is to be
    supplied by a human who has actually verified it, not by the
    process being tested proving itself right).
    """
    raw = os.environ.get(_NAMING_SCHEME_VERSION_ENV_VAR)
    if raw is None:
        raise ConfigurationError(
            key=_NAMING_SCHEME_VERSION_ENV_VAR,
            reason=(
                "required when a domain pack routes to reversible_encrypt -- "
                "an operator must declare the subject-key naming scheme version "
                "they have verified matches the keys already present in Vault "
                "(see the runbook's rollback procedure) before this engine will "
                "derive or look up any subject key"
            ),
        )
    try:
        declared_version = int(raw)
    except ValueError as exc:
        raise ConfigurationError(
            key=_NAMING_SCHEME_VERSION_ENV_VAR, reason=f"must be an integer, got {raw!r}"
        ) from exc
    if declared_version != SUBJECT_KEY_NAMING_SCHEME_VERSION:
        raise ConfigurationError(
            key=_NAMING_SCHEME_VERSION_ENV_VAR,
            reason=(
                f"declared version {declared_version} does not match this build's "
                f"actual subject-key naming scheme version "
                f"{SUBJECT_KEY_NAMING_SCHEME_VERSION} -- refusing to derive or look "
                "up subject keys until this is resolved (see the runbook's rollback "
                "procedure)"
            ),
        )
