"""Vault transit client seam for reversible pseudonymisation (docs/adr/0025,
docs/adr/0026, docs/adr/0027, docs/adr/0028, docs/adr/0029, docs/adr/0030) --
PHASE_5_PLAN.md section 1.1.

transforms/tokenize.py never constructs a client, reads an env var, or
knows a URL: it receives an already-resolved core.types.VaultClient.
resolve_vault_client() is this package's config/keys.py-equivalent -- the
one place credentials are read from the environment, once, at startup.

Detokenisation audit logging (Phase 5's vault/audit.py) moved to
observability/audit.py in Phase 6 -- see docs/adr/0030: one shared,
append-only log for the whole engine, not a second, differently-shaped
one this package owned alone.
"""

from __future__ import annotations

from privacy_engine.vault.config import resolve_vault_client
from privacy_engine.vault.determinism import verify_convergent_v3_or_vestigial
from privacy_engine.vault.detokenise import detokenise
from privacy_engine.vault.erasure import (
    ensure_subject_key,
    erase_subject,
    erase_subject_with_audit,
    rotate_subject_key,
    verify_vault_convergent_encryption_at_startup,
)
from privacy_engine.vault.fake import FakeVaultClient
from privacy_engine.vault.hvac_client import HvacVaultClient
from privacy_engine.vault.subject_keys import (
    derive_subject_key_name,
    verify_subject_key_naming_scheme_version,
)

__all__ = [
    "FakeVaultClient",
    "HvacVaultClient",
    "derive_subject_key_name",
    "detokenise",
    "ensure_subject_key",
    "erase_subject",
    "erase_subject_with_audit",
    "resolve_vault_client",
    "rotate_subject_key",
    "verify_convergent_v3_or_vestigial",
    "verify_subject_key_naming_scheme_version",
    "verify_vault_convergent_encryption_at_startup",
]
