# 0025 — Reversible pseudonymisation: crypto-shredding via per-subject Vault
transit keys, named `reversible_encrypt`

## Context

`PHASE_5_PLAN.md` §2 deliberately left the erasure architecture unlocked at
freeze time, gated on a real experiment rather than a preference: a token
lookup table erases a subject's mapping in the live table but survives in
every backup, replica, and snapshot until retention expires (§2.1) — a DSAR
response asserting immediate cryptographic erasure on that basis would be
overstating what happened. Destroying a whole shared transit key is
cryptographically real erasure but wrong-grained: it erases every subject
under that key, not one. §2.2 named a fourth option neither locked draft had
— per-subject keys (crypto-shredding) — conditioned on two open questions the
spike alone could answer: is destroying one key version of a *shared* key
actually permanent and scoped to only that version, and is per-subject key
cardinality operationally viable.

The spike (`scripts/spike_vault_key_destruction.py`,
`docs/spikes/0001-vault-key-destruction.md`, run against a real dev-mode
Vault 2.0.4, commit `c9e9d1d4ddd4b55aae79a8949adffa9e96338720`, confirmed
identical to the tag `v2.0.4` source on `github.com/hashicorp/vault`)
answered both:

- **Trimming a key version is genuinely permanent.** After trim, Vault
  refuses to decrypt ciphertext under the trimmed version (step 18), and —
  more decisively than merely refusing a decrypt call — refuses even the
  *attempt* to lower `min_decryption_version` back below the trimmed
  floor (step 19: `"min decryption version should not be less then min
  available version"`). Contrast this with `min_decryption_version` alone
  (steps 9–12): raising it refuses decryption, but lowering it back
  **restores** decryption immediately — that mechanism never touches key
  material and cannot support an erasure claim on its own.
- **Trim is scoped to only the trimmed version.** Step 20: a different
  subject's value, encrypted under a surviving version of the *same shared
  key*, remains decryptable after trim. Destruction does not leak sideways
  to unrelated subjects sharing a key.
- **Per-subject key cardinality shows no wall at n=1,000** (step 21): 0
  creation failures, ~0.4ms/key, sub-millisecond listing. The plan's own
  caveat stands — this is not proof at real production subject counts — but
  nothing here argues against the approach on cost grounds at this order of
  magnitude.

Per §3.2's pre-committed branch table, this is **Branch 1**: destroying a
version makes ciphertext permanently undecryptable, and only that version's
→ crypto-shredding is viable and becomes the leading option, subject to (7).

## Decision — mechanism: per-subject transit keys, erasure via `trim`

Each data subject gets their own Vault transit key
(`convergent_encryption=true, derived=true`), not a shared key with a
per-subject token mapping. Erasing a subject means trimming that subject's
own key down past every version that ever encrypted their data — verified
by the spike to be genuine, backup-surviving cryptographic erasure, not a
row delete and not an access-control gate.

This is **crypto-shredding**, the pattern named in `PHASE_5_PLAN.md` §2.2,
now confirmed rather than assumed. The mechanism operates entirely within
Vault's transit engine; the engine holds no key material itself, matching
§1.1's `VaultClient` protocol seam — the transform never sees a URL,
credential, or raw key.

## Decision — naming: `reversible_encrypt`, not `tokenize`

`PHASE_5_PLAN.md` §2.3 conditioned the action name on which architecture
won, precisely because the two mechanisms make different claims:

```
token → Vault token mapping → original value      (Enterprise tokenization)
ciphertext → Transit key → plaintext              (what transit actually does)
```

Branch 1 selected transit encryption with per-subject keys, not a token
lookup table — the engine does not tokenise in the sense the word implies
(exchange a value for an opaque reference held in a mapping table). It
encrypts, reversibly, under a key scoped to one subject. The action name in
`policy.yaml`, `manifest.py`'s per-column config, and the CLI/log output is
therefore **`reversible_encrypt`**, matching the actual mechanism an
operator or auditor is reading about.

**`transforms/tokenize.py` keeps its filename.** `CLAUDE.md` §5's layout
table reserves that path for the *business capability* (reversible
pseudonymisation for DSAR/erasure), which is what the module provides
regardless of mechanism — same reasoning `identifiers.py` uses for
structured-code formats generically, not per-country. The **action name**
inside the file is `reversible_encrypt`; the **filename** stays
`tokenize.py`. A reader who greps `policy.yaml` for the mechanism gets the
true answer; a reader who greps the repo layout for the capability finds it
at the path `CLAUDE.md` already promised.

## Consequences

- **ADR 0007 (HMAC key scoping for `pseudonymise`) is unaffected, not
  superseded.** `PHASE_5_PLAN.md` §5 flagged it as "predating this
  requirement" — read on inspection, it predates a **different**
  requirement: `pseudonymise`'s one-way HMAC token has never needed to
  support per-subject erasure (a one-way hash cannot be un-hashed for any
  subject regardless of key scoping, so there was never an erasure
  requirement to design against). `reversible_encrypt` introduces a wholly
  separate key architecture (Vault-managed, per-subject transit keys) for
  the one property `pseudonymise` was never asked to have. Both mechanisms
  coexist; a domain pack chooses per field, same as any other action.
- **Registrations required, not yet done** (tracked in
  `PHASE_5_PLAN.md` §4's "noted so they are not rediscovered" list):
  `transforms/registry.py` gains `reversible_encrypt`;
  `orchestrator.py`'s `_STRING_OUTPUT_ACTIONS` gains it (ciphertext is
  always a string column); it is explicitly **excluded** from
  `_QUARANTINE_CAPABLE_ACTIONS` per §1.2 until the fail-closed Vault-failure
  behaviour is built and tested (a quarantined *value* is the wrong
  semantics for a Vault outage, which must abort the whole run, not null
  one cell); `manifest.py`'s `key_version: str = "v1"  # reserved for Phase
  5` becomes real, populated from the subject key's actual Vault version.
- **`_ACTION_RANK` re-spacing is still deferred**, per §4 — now that the
  mechanism is locked, the next work on `transforms/tokenize.py` is where
  `reversible_encrypt`'s rank position gets decided (a reversible operation
  under Vault access control is a different risk profile from
  `pseudonymise`'s one-way hash; they do not necessarily sort adjacently),
  not this ADR.
- **`docs/spikes/0001-vault-key-destruction.md`'s script fix is load-
  bearing**, not incidental cleanup: the original `Q5` precondition
  sequence in `scripts/spike_vault_key_destruction.py` did not match what
  this Vault version actually enforces (`min_available_version` is a
  `/trim`-only parameter, not `/config`; `min_encryption_version` must
  exceed `min_decryption_version`; a second rotation was required before
  trim's preconditions could be satisfied at all). Without the fix the
  spike would have aborted at step 13 with zero evidence for the decisive
  questions (6–8) — the mechanism decision above rests on the corrected
  run, and the fix is committed in the same script for anyone re-running
  the spike against a different Vault version.
- **The equality-leak trade-off inherent to convergent encryption** (same
  plaintext + same context → identical ciphertext, confirmed in the spike,
  step 3) is disclosed separately in
  [ADR 0026](0026-tokenize-determinism-and-convergent-encryption-equality-leak.md),
  the same treatment `pseudonymise`'s deterministic-token property got in
  ADR 0006/0007 — never hidden, always a stated, measured property.

## Alternatives considered

- **Token lookup table** (§2.1): rejected by the spike's own branch table —
  Branch 1's condition (permanent, version-scoped destruction; viable
  cardinality) was met cleanly, and §2.1's standing weakness (backup
  survival) makes the lookup table strictly worse for a DSAR erasure claim
  when the stronger option is available.
- **Shared-key destruction** (all subjects under one key): rejected before
  the spike even ran — §2.1 already established this is the wrong
  granularity for a per-subject requirement, independent of what the spike
  found.
- **Keeping the action name `tokenize`** to match the reserved filename:
  rejected — `CLAUDE.md`'s own claim-vocabulary discipline (the same
  instinct `test_claim_vocabulary.py` now enforces mechanically) is that a
  name should not claim a mechanism the code does not use. An operator
  reading `policy.yaml` deserves the true mechanism name, and the filename
  already carries the capability name.
