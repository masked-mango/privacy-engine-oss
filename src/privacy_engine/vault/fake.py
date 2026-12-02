"""FakeVaultClient -- an in-memory VaultClient for fast unit/property
tests (PHASE_5_PLAN.md section 1.4). Not a mock: a real, deterministic
state machine replicating the specific behaviours
docs/spikes/0001-vault-key-destruction.md verified against a real Vault --
determinism per (key, context, plaintext), context separation, version
floors as access control (reversible) vs. trim as genuine destruction
(irreversible, verified by the spike's finding 6), and blast radius  # noqa: claim-reviewed
scoped to the trimmed version only (finding 7).

**Not a security primitive.** The XOR-keystream construction below gives
genuine determinism and reversibility for engine-logic testing -- it is
not cryptographically meaningful, and this module must never be reachable
from anything but tests. Real security properties were verified once,
against a real Vault, in the spike; this fake exists to test THIS
codebase's logic against that verified behaviour cheaply and repeatedly,
not to re-verify Vault's own cryptography.
"""

from __future__ import annotations

import base64
import hashlib
import hmac

from privacy_engine.core.errors import VaultConnectionError
from privacy_engine.core.models import VaultKeyConfig

_FAKE_SEED = b"fake-vault-not-a-real-key-material"
"""Obviously-fake, per CLAUDE.md section 11 -- never resembles a real key."""


class _FakeKeyState:
    def __init__(self, *, convergent_encryption_version: int) -> None:
        self.convergent_encryption = True
        self.derived = True
        self.convergent_encryption_version = convergent_encryption_version
        self.latest_version = 1
        self.min_decryption_version = 1
        self.min_encryption_version = 0
        self.min_available_version = 0
        self.destroyed_versions: set[int] = set()


class FakeVaultClient:
    """In-memory VaultClient. `default_convergent_encryption_version`
    lets a test construct a client whose keys report -1 (the default,
    matching the real Vault the spike ran against) or 3, exercising
    docs/adr/0026's "accept 3 OR -1" startup check on both verified-safe
    values -- and any OTHER value, to exercise the check's rejection
    path."""

    def __init__(self, *, default_convergent_encryption_version: int = -1) -> None:
        self._default_convergent_encryption_version = default_convergent_encryption_version
        self._keys: dict[str, _FakeKeyState] = {}

    def _require_key(self, name: str) -> _FakeKeyState:
        state = self._keys.get(name)
        if state is None:
            raise VaultConnectionError(operation="read_key_config", reason=f"no such key {name!r}")
        return state

    def create_convergent_key(self, *, name: str) -> None:
        # Verified against a real dev Vault: creating a key at a name that
        # already exists is a genuine no-op -- latest_version and every
        # other field of the existing key survive unchanged, not reset.
        # A naive unconditional overwrite here would silently wipe a
        # subject's rotation history the first time ensure_subject_key
        # (vault/erasure.py) is called a second time for the same
        # subject, e.g. from a second reversible_encrypt column in the
        # same run.
        if name in self._keys:
            return
        self._keys[name] = _FakeKeyState(
            convergent_encryption_version=self._default_convergent_encryption_version
        )

    def read_key_config(self, *, name: str) -> VaultKeyConfig:
        state = self._require_key(name)
        return VaultKeyConfig(
            name=name,
            convergent_encryption=state.convergent_encryption,
            derived=state.derived,
            convergent_encryption_version=state.convergent_encryption_version,
            latest_version=state.latest_version,
            min_decryption_version=state.min_decryption_version,
            min_encryption_version=state.min_encryption_version,
            min_available_version=state.min_available_version,
        )

    def _keystream(self, *, name: str, version: int, context: bytes, length: int) -> bytes:
        seed = hmac.new(
            _FAKE_SEED,
            name.encode("utf-8") + str(version).encode("ascii") + context,
            hashlib.sha256,
        ).digest()
        stream = bytearray()
        counter = 0
        while len(stream) < length:
            stream += hmac.new(seed, str(counter).encode("ascii"), hashlib.sha256).digest()
            counter += 1
        return bytes(stream[:length])

    def _tag(self, *, name: str, version: int, context: bytes) -> bytes:
        """A fixed-size, context-dependent tag prepended to every
        ciphertext -- real AES-GCM always produces a context/nonce-
        dependent authentication tag even for an EMPTY plaintext, so a
        pure XOR-keystream (which is itself empty for empty input) would
        make context indistinguishable on empty values, a real fidelity
        gap a property test caught (tests/property/
        test_vault_fake_properties.py). Also gives free wrong-context
        detection on decrypt, matching AEAD's authentication failure
        behaviour -- real Vault refuses to decrypt under the wrong
        context, this fake previously did not."""
        return hmac.new(
            _FAKE_SEED,
            b"tag:" + name.encode("utf-8") + str(version).encode("ascii") + context,
            hashlib.sha256,
        ).digest()[:16]

    def encrypt_batch(self, *, name: str, plaintexts: list[bytes], context: bytes) -> list[str]:
        state = self._require_key(name)
        version = state.latest_version
        results: list[str] = []
        for plaintext in plaintexts:
            keystream = self._keystream(
                name=name, version=version, context=context, length=len(plaintext)
            )
            xored = bytes(p ^ k for p, k in zip(plaintext, keystream, strict=True))
            tag = self._tag(name=name, version=version, context=context)
            encoded = base64.b64encode(tag + xored).decode("ascii")
            results.append(f"vault:v{version}:{encoded}")
        return results

    def decrypt_batch(self, *, name: str, ciphertexts: list[str], context: bytes) -> list[bytes]:
        state = self._require_key(name)
        results: list[bytes] = []
        for ciphertext in ciphertexts:
            version = _parse_version(ciphertext)
            if (
                version < state.min_decryption_version
                or version < state.min_available_version
                or version in state.destroyed_versions
            ):
                raise VaultConnectionError(
                    operation="decrypt_batch",
                    reason=(
                        f"ciphertext version {version} for key {name!r} is disallowed "
                        "by policy (too old)"
                    ),
                )
            encoded = ciphertext.split(":", 2)[2]
            tagged = base64.b64decode(encoded)
            tag, xored = tagged[:16], tagged[16:]
            expected_tag = self._tag(name=name, version=version, context=context)
            if not hmac.compare_digest(tag, expected_tag):
                raise VaultConnectionError(
                    operation="decrypt_batch",
                    reason=f"authentication failed for key {name!r} (wrong context?)",
                )
            keystream = self._keystream(
                name=name, version=version, context=context, length=len(xored)
            )
            plaintext = bytes(x ^ k for x, k in zip(xored, keystream, strict=True))
            results.append(plaintext)
        return results

    def rotate_key(self, *, name: str) -> None:
        state = self._require_key(name)
        state.latest_version += 1

    def update_key_config(
        self,
        *,
        name: str,
        min_decryption_version: int | None = None,
        min_encryption_version: int | None = None,
    ) -> None:
        state = self._require_key(name)
        # Verified against a real dev Vault: neither floor may exceed
        # latest_version ("cannot set min decryption version of 2, latest
        # key version is 1") -- a real bug this fake originally missed,
        # caught by tests/integration/test_vault_integration.py's real-
        # Vault run disagreeing with this fake's earlier, too-permissive
        # behaviour.
        if min_decryption_version is not None and min_decryption_version > state.latest_version:
            raise VaultConnectionError(
                operation="update_key_config",
                reason=(
                    f"cannot set min decryption version of {min_decryption_version}, "
                    f"latest key version is {state.latest_version}"
                ),
            )
        if min_encryption_version is not None and min_encryption_version > state.latest_version:
            raise VaultConnectionError(
                operation="update_key_config",
                reason=(
                    f"cannot set min encryption version of {min_encryption_version}, "
                    f"latest key version is {state.latest_version}"
                ),
            )
        # Verified against the real hvac client (ParamValidationError,
        # client-side, before any request is sent): min_encryption_version
        # must be 0 or strictly greater than min_decryption_version.
        effective_min_decryption = (
            min_decryption_version
            if min_decryption_version is not None
            else state.min_decryption_version
        )
        effective_min_encryption = (
            min_encryption_version
            if min_encryption_version is not None
            else state.min_encryption_version
        )
        if effective_min_encryption != 0 and effective_min_encryption <= effective_min_decryption:
            raise VaultConnectionError(
                operation="update_key_config",
                reason="min_encryption_version must be 0 or > min_decryption_version",
            )
        # Verified against a real dev Vault: cannot lower min_decryption_version
        # below a version already trimmed away (min_available_version).
        if effective_min_decryption < state.min_available_version:
            raise VaultConnectionError(
                operation="update_key_config",
                reason="min decryption version should not be less than min available version",
            )
        if min_decryption_version is not None:
            state.min_decryption_version = min_decryption_version
        if min_encryption_version is not None:
            state.min_encryption_version = min_encryption_version

    def trim_key(self, *, name: str, min_available_version: int) -> None:
        state = self._require_key(name)
        # Verified against a real dev Vault (`vault path-help
        # transit/keys/<name>/trim`): refuses to run while either floor is
        # zero, and min_available_version cannot exceed the lesser of the
        # two floors.
        if state.min_encryption_version == 0 or state.min_decryption_version == 0:
            raise VaultConnectionError(
                operation="trim_key",
                reason=(
                    "trim requires both min_encryption_version and "
                    "min_decryption_version to be set"
                ),
            )
        if min_available_version > min(state.min_decryption_version, state.min_encryption_version):
            raise VaultConnectionError(
                operation="trim_key",
                reason=(
                    "min_available_version cannot exceed min(min_decryption_version, "
                    "min_encryption_version)"
                ),
            )
        state.destroyed_versions |= {
            v for v in range(1, min_available_version) if v not in state.destroyed_versions
        }
        state.min_available_version = min_available_version


def _parse_version(ciphertext: str) -> int:
    # "vault:v3:base64..." -- same shape a real Vault ciphertext string has.
    parts = ciphertext.split(":", 2)
    if len(parts) != 3 or not parts[1].startswith("v"):
        raise VaultConnectionError(
            operation="decrypt_batch", reason=f"malformed ciphertext {ciphertext!r}"
        )
    return int(parts[1][1:])
