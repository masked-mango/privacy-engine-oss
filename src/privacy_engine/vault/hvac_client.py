"""HvacVaultClient -- the real VaultClient implementation, backed by
hvac against a live Vault transit engine.

Every hvac call is wrapped: hvac raises its own exception hierarchy
(hvac.exceptions.VaultError and subclasses, plus occasional connection-
level errors from the underlying requests library), and CLAUDE.md's error
hierarchy discipline means callers must only ever catch this codebase's
own PrivacyEngineError subclasses -- never a raw third-party exception.
Every method below catches broadly at this one boundary and re-raises as
core.errors.VaultConnectionError, naming the operation and the reason,
never leaking anything else about the failure (CLAUDE.md section 1: no
raw sensitive value near a log, and a Vault error message could echo back
a fragment of the request).
"""

from __future__ import annotations

import base64

import hvac

from privacy_engine.core.errors import VaultConnectionError
from privacy_engine.core.models import VaultKeyConfig

DEFAULT_MOUNT_POINT = "transit"


class HvacVaultClient:
    def __init__(self, *, url: str, token: str, mount_point: str = DEFAULT_MOUNT_POINT) -> None:
        self._mount_point = mount_point
        try:
            self._client = hvac.Client(url=url, token=token)
            authenticated = self._client.is_authenticated()
        except Exception as exc:
            raise VaultConnectionError(
                operation="connect", reason=f"could not reach Vault: {exc}"
            ) from exc
        if not authenticated:
            # Never echo the token itself, even on failure.
            raise VaultConnectionError(
                operation="connect", reason="not authenticated to Vault (token rejected)"
            )

    def create_convergent_key(self, *, name: str) -> None:
        # types-hvac's stubs do not cover this specific Transit method
        # (verified: encrypt_data/decrypt_data below ARE typed by the same
        # package, so this is a genuine partial-coverage gap in the third-
        # party stubs, not blanket-ignored via a module override the way
        # presidio/spacy are -- that would regress the methods that DO
        # type-check).
        try:
            self._client.secrets.transit.create_key(  # type: ignore[no-untyped-call]
                name=name,
                convergent_encryption=True,
                derived=True,
                mount_point=self._mount_point,
            )
        except Exception as exc:
            raise VaultConnectionError(operation="create_convergent_key", reason=str(exc)) from exc

    def read_key_config(self, *, name: str) -> VaultKeyConfig:
        try:
            response = self._client.secrets.transit.read_key(  # type: ignore[no-untyped-call]
                name=name, mount_point=self._mount_point
            )
        except Exception as exc:
            raise VaultConnectionError(operation="read_key_config", reason=str(exc)) from exc
        data = response["data"]
        # Verified against a real dev Vault: a key created WITHOUT
        # derived=True (so convergent mode was never possible) omits
        # convergent_encryption/convergent_encryption_version from the
        # response entirely, rather than reporting them false/-1. Default
        # to values that correctly FAIL docs/adr/0026's check (False, 0)
        # rather than KeyError -- a key that never had convergent mode at
        # all is exactly the case that check must reject.
        return VaultKeyConfig(
            name=name,
            convergent_encryption=data.get("convergent_encryption", False),
            derived=data["derived"],
            convergent_encryption_version=data.get("convergent_encryption_version", 0),
            latest_version=data["latest_version"],
            min_decryption_version=data["min_decryption_version"],
            min_encryption_version=data["min_encryption_version"],
            min_available_version=data["min_available_version"],
        )

    def encrypt_batch(self, *, name: str, plaintexts: list[bytes], context: bytes) -> list[str]:
        try:
            results: list[str] = []
            for plaintext in plaintexts:
                response = self._client.secrets.transit.encrypt_data(
                    name=name,
                    plaintext=_b64(plaintext),
                    context=_b64(context),
                    mount_point=self._mount_point,
                )
                results.append(response["data"]["ciphertext"])
            return results
        except Exception as exc:
            raise VaultConnectionError(operation="encrypt_batch", reason=str(exc)) from exc

    def decrypt_batch(self, *, name: str, ciphertexts: list[str], context: bytes) -> list[bytes]:
        try:
            results: list[bytes] = []
            for ciphertext in ciphertexts:
                response = self._client.secrets.transit.decrypt_data(
                    name=name,
                    ciphertext=ciphertext,
                    context=_b64(context),
                    mount_point=self._mount_point,
                )
                results.append(_unb64(response["data"]["plaintext"]))
            return results
        except Exception as exc:
            raise VaultConnectionError(operation="decrypt_batch", reason=str(exc)) from exc

    def rotate_key(self, *, name: str) -> None:
        try:
            self._client.secrets.transit.rotate_key(  # type: ignore[no-untyped-call]
                name=name, mount_point=self._mount_point
            )
        except Exception as exc:
            raise VaultConnectionError(operation="rotate_key", reason=str(exc)) from exc

    def update_key_config(
        self,
        *,
        name: str,
        min_decryption_version: int | None = None,
        min_encryption_version: int | None = None,
    ) -> None:
        try:
            self._client.secrets.transit.update_key_configuration(  # type: ignore[no-untyped-call]
                name=name,
                min_decryption_version=min_decryption_version,
                min_encryption_version=min_encryption_version,
                mount_point=self._mount_point,
            )
        except Exception as exc:
            raise VaultConnectionError(operation="update_key_config", reason=str(exc)) from exc

    def trim_key(self, *, name: str, min_available_version: int) -> None:
        # hvac's typed Transit wrapper has no trim() method and
        # update_key_configuration() does not expose min_available_version
        # as a kwarg -- verified via inspect.signature during the spike
        # (docs/spikes/0001-vault-key-destruction.md, "structural finding").
        # /trim is a /trim-only parameter; the raw write() fallback is the
        # only way to reach it through hvac.
        try:
            # wrap_ttl passed POSITIONALLY, not as a kwarg -- hvac's write()
            # otherwise emits a DeprecationWarning (verified against the
            # real dev Vault): a keyword wrap_ttl is folded into the
            # request body as literal data instead of being treated as the
            # wrap-TTL option.
            self._client.write(
                f"{self._mount_point}/keys/{name}/trim",
                None,
                min_available_version=min_available_version,
            )
        except Exception as exc:
            raise VaultConnectionError(operation="trim_key", reason=str(exc)) from exc


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(encoded: str) -> bytes:
    return base64.b64decode(encoded)
