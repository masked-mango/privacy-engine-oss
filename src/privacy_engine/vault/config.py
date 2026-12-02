"""Vault connection resolution -- PHASE_5_PLAN.md section 1.1: credentials
resolve once at startup, in this package, alongside the existing
config/keys.py pattern.

Deliberately GLOBAL (PRIVACY_ENGINE_VAULT_ADDR / _TOKEN), not per-domain-
pack the way config/keys.py's HMAC key is (docs/adr/0007). The HMAC key is
scoped per pack because the pseudonymisation TOKEN must not be linkable
across packs -- Vault credentials are an infrastructure endpoint, not a
cryptographic key, and reversible_encrypt's own separation between
subjects already comes from Vault's per-subject KEY namespacing (ADR
0025), not from which credentials were used to reach Vault. One Vault
instance, one set of credentials, for the whole engine.
"""

from __future__ import annotations

import os

from privacy_engine.core.errors import ConfigurationError
from privacy_engine.core.types import VaultClient
from privacy_engine.vault.hvac_client import DEFAULT_MOUNT_POINT, HvacVaultClient

_VAULT_ADDR_ENV_VAR = "PRIVACY_ENGINE_VAULT_ADDR"
_VAULT_TOKEN_ENV_VAR = "PRIVACY_ENGINE_VAULT_TOKEN"
_VAULT_MOUNT_POINT_ENV_VAR = "PRIVACY_ENGINE_VAULT_MOUNT_POINT"


def resolve_vault_client() -> VaultClient:
    """Fails loudly at startup if either required var is absent -- never a
    default, never a random per-run fallback (CLAUDE.md rule 3, the same
    stance resolve_hmac_key takes). Raises ConfigurationError naming the
    ENV VAR NAME, never the token value."""
    addr = os.environ.get(_VAULT_ADDR_ENV_VAR)
    if not addr:
        raise ConfigurationError(
            key=_VAULT_ADDR_ENV_VAR, reason="required Vault address is not set"
        )
    token = os.environ.get(_VAULT_TOKEN_ENV_VAR)
    if not token:
        raise ConfigurationError(key=_VAULT_TOKEN_ENV_VAR, reason="required Vault token is not set")
    mount_point = os.environ.get(_VAULT_MOUNT_POINT_ENV_VAR) or DEFAULT_MOUNT_POINT
    return HvacVaultClient(url=addr, token=token, mount_point=mount_point)
