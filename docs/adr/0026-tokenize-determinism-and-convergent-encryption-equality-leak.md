# 0026 — `reversible_encrypt` determinism: convergent encryption v3, the
equality-leak trade-off, and the startup check that must not reject a safe key

## Context

`CLAUDE.md` §4 requires same input + same key + same config + same
reference date ⇒ byte-identical output, for every transform. `pseudonymise`
meets this locally (HMAC-SHA256, verified in ADR 0006/0007). `reversible_
encrypt` (ADR 0025) cannot meet it locally at all — the transform holds no
key material; determinism is a property of the *Vault key's configuration*,
not of this codebase. `PHASE_5_PLAN.md` §5 names the risk plainly: "A key
created without [convergent mode] silently breaks §4 with no local
signal," and requires the engine verify the setting at startup and refuse
otherwise — the same fail-closed instinct as Phase 4's `min_redaction_recall`
benchmark-as-precondition check (`policy/validator.py`).

The spike (`docs/spikes/0001-vault-key-destruction.md`) verified both halves
of what that check needs to get right.

## Decision — determinism: convergent encryption is confirmed deterministic

Step 3 (Q2) of the spike: the same plaintext encrypted twice under the same
context, on a freshly created `convergent_encryption=true, derived=true`
key, produced byte-identical ciphertext (`identical: true`), with **no
client-supplied nonce** — Vault derives the nonce internally from the
context via HKDF-SHA256, deterministically. `CLAUDE.md` §4's determinism
requirement is satisfiable through Vault transit, provided the key is
actually configured this way.

## Decision — the startup check must accept `-1`, not just `3`

This is the finding that makes this ADR necessary rather than a one-line
note. `PHASE_5_PLAN.md`'s own plan text says the check should require
`convergent_encryption_version == 3`. **A startup check written literally
to that spec would incorrectly refuse the exact key this spike verified is
safe.**

ADR 0025's Context section, and `docs/spikes/0001-vault-key-destruction.md`
finding 1, establish why: as of the Vault version tested (`2.0.4`, source
confirmed at git tag `v2.0.4`, commit
`c9e9d1d4ddd4b55aae79a8949adffa9e96338720` — identical to the running
binary's build hash), Vault tracks the convergent version **per key
version**, not at the policy level, once every version present is `>= 3`.
The policy-level field the Vault HTTP API reports as
`convergent_encryption_version` is left at `-1` **by Vault's own design** in
exactly that case — verified directly in `sdk/helper/keysutil/lock_manager.go`'s
source comment: *"As of version 3 we store the version within each key, so
we set to -1 to indicate that the value in the policy has no meaning... it
will only be -1 in the case where every key version is >= 3."* A check that
demands the literal value `3` would treat Vault's "fully upgraded" signal
as a "not configured" failure — rejecting the safe case and accepting
nothing, since a freshly created key on this Vault line can never report
`3` at the policy level at all.

**The required startup check, stated precisely for whoever builds
`vault/`'s client wrapper:**

```
read the key's policy via GET transit/keys/<name>
require convergent_encryption == true
require derived == true
require convergent_encryption_version == 3
     OR convergent_encryption_version == -1
otherwise: refuse to start (SystemicError, no partial run) —
never assume, never silently fall back to a weaker mode
```

`-1` is not treated as "unknown, proceed cautiously" — the spike's
three-way-corroborated evidence (source comment, the `currentConvergentVersion
= 3` constant, and the observed no-client-nonce deterministic behaviour)
makes it a **verified-safe** value on this Vault line, not a shrug. A future
Vault major version could, in principle, change what `-1` means again; if
the empirical behavioural check (encrypt twice, same context, no nonce
supplied, compare ciphertext — exactly the spike's Q2) ever disagrees with
what the reported version implies, that is itself grounds to abort, and the
`vault/` package's own test suite should include that live behavioural
check alongside the field read, not trust the field alone. A single
metadata field from an external service is not sufficient evidence on its
own for a determinism guarantee this codebase depends on — CLAUDE.md's
"measured, not asserted" standard, applied to a dependency this project
does not control the versioning of.

## Decision — the equality-leak trade-off is a declared property, not a defect

Convergent encryption is deterministic *by construction*: identical
plaintext under identical context always produces identical ciphertext
(confirmed above). This means an observer with access to the ciphertext
store — without ever decrypting anything, without Vault access at all —
can tell that two records share the same underlying value, whenever they
share a context. This is not a bug introduced by choosing convergent mode;
it is the specific, structural cost of the property that makes the
encryption reversible-and-deterministic-and-analytics-joinable in the first
place, and it is why convergent encryption is not simply "encryption" —
Vault's own name for the feature is a deliberate opt-in, not a default.

**This is exactly the same shape of trade-off `pseudonymise`'s HMAC token
already discloses** (ADR 0006/0007, and `transforms/pseudonymise.py`'s own
determinism property, independently pinned by
`tests/property/test_pseudonymise_properties.py`): a deterministic token
lets two pseudonymised records be joined on equality without recovering the
original value, and lets an observer infer equality without decrypting.
`reversible_encrypt` inherits the identical property from a different
mechanism (Vault transit vs. local HMAC) for the identical reason
(deterministic output is what makes the transform useful for joins and
grouping downstream) — this ADR gives it the same explicit, named
disclosure `pseudonymise` already has, not a new concession.

**Consequence for the manifest, once `transforms/tokenize.py` exists:**
every column resolved to `reversible_encrypt` records, alongside the key
identifier and version §4's "gate blind spot" risk note already requires
(`PHASE_5_PLAN.md` §4, `reversible_tokens_released`), that convergent
encryption was used and therefore equality is inferable from ciphertext
alone. This is audit information, not a warning to suppress — the same
register `min_redaction_recall`'s benchmark citation and
`direct_identifiers_released`'s WARNING line already use in the CLI summary
(`cli.py::_print_validation_summary`), printed at every risk level, never
scored by any check (the composite measures quasi-identifier linkage risk
only, and neither a released direct identifier nor a released reversible
token is one).

**What context derivation should use is deliberately not decided here.**
Whether `reversible_encrypt`'s Vault `context` parameter is derived from
the subject id, a domain-pack-configured field, or something else is a
`transforms/tokenize.py` implementation decision, not an architecture
decision this ADR is positioned to make — same discipline ADR 0025 used to
defer `_ACTION_RANK` re-spacing to the implementation step rather than
guessing at it now.

## Alternatives considered

- **Require `convergent_encryption_version == 3` exactly, per the plan's
  literal wording**: rejected on direct evidence — this would refuse to
  start against the exact key configuration the spike verified is safe, on
  every Vault version that has adopted per-key-version tracking. A
  correctness bug hiding inside a safety check.
- **Trust the reported version field alone, without an independent
  behavioural check in the `vault/` test suite**: rejected — a single
  external-service metadata field is exactly the kind of unverified
  assumption this whole ADR exists to replace with real evidence.
- **Treat the equality leak as disqualifying and reopen the architecture**:
  rejected — `PHASE_5_PLAN.md` §3.2 names this exact outcome ("Convergent
  v3 works but leaks equality (expected)") as the expected case and
  explicitly not a blocker, only a disclosure obligation. `pseudonymise`
  already ships with the identical trade-off, accepted for the identical
  reason.

## Consequences

- The `vault/` package's client wrapper (not yet built) must implement the
  startup check exactly as specified above, and its test suite must include
  the encrypt-twice-compare behavioural check as a second, independent
  signal alongside the metadata read — both against `FakeVaultClient` and
  the real dev-mode integration test §1.4 requires.
- `manifest.py`'s eventual `reversible_tokens_released`-adjacent fields
  (§4's gate-blind-spot note) must record enough for an auditor to know
  equality was inferable — the key identifier and version alone already
  imply "ask whether convergent mode was in use," but the manifest should
  say so directly rather than require that inference.
- Any future codebase reading this ADR for "is convergent_encryption_version
  supposed to be 3" should read ADR 0025's Context and
  `docs/spikes/0001-vault-key-destruction.md` finding 1 first — the answer
  is more precise than a single number.
