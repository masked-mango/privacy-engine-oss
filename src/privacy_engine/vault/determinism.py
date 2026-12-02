"""The startup check docs/adr/0026 specifies -- verifies a transit key is
configured the way reversible_encrypt's determinism contract (CLAUDE.md
section 4) requires, before any data reaches the transform.

Deliberately accepts convergent_encryption_version == 3 OR == -1, not
just 3: PHASE_5_PLAN.md's own plan text says "must be 3," and a check
written literally to that spec would refuse the exact key
docs/spikes/0001-vault-key-destruction.md verified is safe. See ADR  # noqa: claim-reviewed
0026's Context for the full sourced reasoning (Vault's own
lock_manager.go: -1 means "every key version is already >= 3," not "not
configured").
"""

from __future__ import annotations

from privacy_engine.core.errors import VaultKeyConfigurationError
from privacy_engine.core.models import VaultKeyConfig

_SAFE_CONVERGENT_VERSIONS = frozenset({3, -1})


def verify_convergent_v3_or_vestigial(config: VaultKeyConfig) -> None:
    """Raises VaultKeyConfigurationError, naming exactly what failed, if
    the key is not safely configured for reversible_encrypt. Never
    silently proceeds -- an unverified key means an unverified determinism
    contract, and CLAUDE.md section 4 does not have a "probably fine"
    mode."""
    if not config.convergent_encryption:
        raise VaultKeyConfigurationError(
            key_name=config.name, reason="convergent_encryption is not enabled"
        )
    if not config.derived:
        raise VaultKeyConfigurationError(key_name=config.name, reason="derived mode is not enabled")
    if config.convergent_encryption_version not in _SAFE_CONVERGENT_VERSIONS:
        raise VaultKeyConfigurationError(
            key_name=config.name,
            reason=(
                f"convergent_encryption_version={config.convergent_encryption_version} is "
                "neither 3 nor -1 (docs/adr/0026) -- this key's determinism cannot be "
                "verified safe"
            ),
        )
