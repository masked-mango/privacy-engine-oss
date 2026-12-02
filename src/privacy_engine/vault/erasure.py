"""Per-subject key lifecycle: ensure, rotate, erase -- the erasure
mechanism ADR 0025 selected (crypto-shredding), the rotation procedure
ADR 0029 documents, and the startup determinism check applied to a real
key rather than a config value alone (PHASE_5_PLAN.md section 5's risk:
"the engine must verify the key's convergent setting at startup and
refuse otherwise").

ensure_subject_key/erase_subject are the two operations transforms/
tokenize.py and cli.py's `detokenise` command both need; kept here, not
inlined into either caller, because both need the exact same rotate-
then-trim sequence docs/spikes/0001-vault-key-destruction.md verified
against a real Vault (§Q5) -- duplicating it would risk the two call
sites drifting apart on a mechanism where a subtle bug is a false
erasure claim, not a cosmetic difference. rotate_subject_key is the third
-- a much smaller operation, but named and tested for the same reason:
"just call client.rotate_key inline wherever it's needed" is how a
future caller ends up not knowing which of these three genuinely
different operations they meant.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from privacy_engine.core.errors import ErasureAuditRequiredError
from privacy_engine.core.types import VaultClient
from privacy_engine.observability.audit import ErasureAuditEntry, ErasurePayload, write_audit_entry
from privacy_engine.vault.determinism import verify_convergent_v3_or_vestigial
from privacy_engine.vault.subject_keys import derive_subject_key_name

_STARTUP_CANARY_KEY_NAME = "_privacy_engine_startup_canary"
"""A fixed, non-subject key name -- deliberately NOT shaped like
subject_keys.py's "subject-<hex>" names, so it can never collide with a
real subject key and is trivially recognisable in `vault list
transit/keys` as engine bookkeeping, not a data subject. Reused across
runs (create_convergent_key on an existing key is a documented Vault
no-op, core/types.py) rather than created fresh each time -- this check
runs "at startup, before any data is read" (PHASE_5_PLAN.md section 5),
when no real subject id is known yet, so a canary is the only way to
verify the *mechanism* (this Vault's convergent-encryption behaviour)
independently of which subjects a given run happens to touch."""


def verify_vault_convergent_encryption_at_startup(client: VaultClient) -> None:
    """Creates (or reuses) the canary key and runs docs/adr/0026's check
    against it. Raises VaultKeyConfigurationError if this Vault would
    silently break reversible_encrypt's determinism contract -- called
    once per run, before any row is read, exactly like config/keys.py's
    resolve_hmac_key and resolve_subject_key_naming_key."""
    ensure_subject_key(client, key_name=_STARTUP_CANARY_KEY_NAME)
    config = client.read_key_config(name=_STARTUP_CANARY_KEY_NAME)
    verify_convergent_v3_or_vestigial(config)


def ensure_subject_key(client: VaultClient, *, key_name: str) -> None:
    """Idempotent from the caller's perspective even though
    VaultClient.create_convergent_key's own docstring declines to promise
    that in the abstract: real Vault Transit's create-on-existing-name is
    a documented no-op returning the key unchanged (core/types.py), which
    is the concrete behaviour both FakeVaultClient and HvacVaultClient
    reproduce (see their respective test suites). Always called before
    the first encrypt for a given key name in a run; cheap on the common
    "key already exists" path since it costs one Vault round trip, not
    two (no separate existence probe)."""
    client.create_convergent_key(name=key_name)


def rotate_subject_key(client: VaultClient, *, key_name: str) -> None:
    """Proactive security hygiene, NOT erasure -- a routine practice
    (limit how much ciphertext any one key version ever protects), never
    a response to a DSAR. Creates one new key version; VaultClient's own
    contract (core/types.py) is that the latest version is always used
    for new encryption, so every reversible_encrypt call for this subject
    made after this returns uses it automatically -- no caller-side
    bookkeeping required. Every version that already exists, and every
    ciphertext already encrypted under it, remains fully decryptable
    afterward: rotation alone never touches min_decryption_version or
    min_encryption_version and never trims -- only erase_subject does
    that. See docs/adr/0029.

    Raises VaultConnectionError if `key_name` does not exist -- rotating
    a key that was never created is a caller bug, the same stance
    erase_subject takes.
    """
    client.rotate_key(name=key_name)


def erase_subject(client: VaultClient, *, key_name: str) -> None:
    """Genuine, backup-surviving cryptographic erasure of every version of
    `key_name` that has ever encrypted data -- docs/spikes/0001's Q5
    sequence, reproduced exactly (and matching tests/unit/
    test_vault_fake.py's test_trim_is_permanent_even_after_lowering_the_
    floor, which pins the same shape): rotate TWICE beyond the highest
    version that could hold real data, so two fresh, never-used versions
    exist above it -- one for min_decryption_version, one (strictly
    higher, per update_key_config's own floor-ordering rule) for
    min_encryption_version, both required non-zero before trim will run
    at all. Then trim below the lower of the two, destroying every prior
    version. After this returns, no ciphertext encrypted under this key
    before the call remains decryptable, anywhere, including backups
    (ADR 0025's Decision).

    Raises VaultConnectionError (systemic, per CLAUDE.md section 1 rule 5)
    if `key_name` does not exist -- erasing a subject who was never
    encrypted is a caller bug, not a value-level condition to paper over
    with a silent no-op that would misreport an erasure as having
    happened.
    """
    config = client.read_key_config(name=key_name)
    client.rotate_key(name=key_name)
    client.rotate_key(name=key_name)
    new_min_decryption = config.latest_version + 1
    new_min_encryption = config.latest_version + 2
    client.update_key_config(
        name=key_name,
        min_decryption_version=new_min_decryption,
        min_encryption_version=new_min_encryption,
    )
    client.trim_key(name=key_name, min_available_version=new_min_decryption)


def erase_subject_with_audit(
    *,
    client: VaultClient,
    naming_key: bytes,
    subject_id: str,
    operator: str | None,
    audit_log_destination: Path,
    now: dt.datetime,
) -> str:
    """The operator-facing erasure entry point (cli.py's `erase-subject`
    command) -- audit-before-erase, always, mirroring vault/detokenise.py's
    detokenise() exactly (docs/adr/0038): the audit entry is written and
    confirmed BEFORE erase_subject is ever called. If the operator identity
    is missing, or the audit write itself fails, this raises
    ErasureAuditRequiredError and never calls erase_subject at all -- there
    is no code path here that destroys key material without a
    corresponding, already-written audit entry.

    Derives key_name from subject_id internally (never accepts a
    pre-derived name) -- the same shape detokenise() uses, so a caller
    supplies exactly the identifiers an operator would actually have
    (domain pack, subject id), never a Vault-internal name they would
    otherwise have to compute themselves and could get wrong.

    Returns the derived key_name (never the raw subject id) so a caller
    can echo it back for the operator's own cross-reference against
    Vault's own key listing -- confirmation, not a new leak surface: the
    name is already non-reversible and already appears in the audit
    entry just written.
    """
    if operator is None or not operator.strip():
        raise ErasureAuditRequiredError(
            "PRIVACY_ENGINE_OPERATOR must be set to identify who is requesting erasure"
        )

    key_name = derive_subject_key_name(subject_id, key=naming_key)
    entry = ErasureAuditEntry(
        recorded_at=now,
        operator=operator,
        payload=ErasurePayload(subject_key_name=key_name),
    )
    try:
        write_audit_entry(entry, destination=audit_log_destination)
    except OSError as exc:
        raise ErasureAuditRequiredError(f"could not write audit log entry: {exc}") from exc

    erase_subject(client, key_name=key_name)
    return key_name
