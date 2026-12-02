# Data request (DSAR) and erasure guide

**Scope — read this before anything else in this guide.** Everything below applies
only when a domain pack routes a field through `reversible_encrypt`, an optional
capability that is off by default and not part of any shipped domain pack
(`docs/adr/0044`). **The default deployment has no subject-access DSAR capability at
all, by design** — `pseudonymise`'s HMAC output is a one-way token nobody, including
this engine, can reverse, so there is nothing for a `detokenise`-style command to
recover. That is a privacy property of the default product, not a gap this guide
patches over. If your deployment has not deliberately enabled `reversible_encrypt`
with a customer-supplied Vault/OpenBao endpoint, the commands below do not apply to
you, and the correct customer-facing statement for a subject-access request is "this
data was pseudonymised with a one-way token; it cannot be reversed by us or anyone
else" — not the erasure-specific language in §3.

This guide is for whoever handles a data subject access request (DSAR) or an
erasure request against a deployment that HAS enabled `reversible_encrypt` — and, most
importantly, for whoever drafts the customer-facing response template that quotes
what happened. **Read the vocabulary section (§3) before writing that template.** It
exists because this exact sentence is the one most likely to get rounded off by
someone who never read this guide.

---

## 1. Two different requests, two different commands

| Request | Command | Reversible? | Audited? |
|---|---|---|---|
| "Show me what you hold on me" | `detokenise` | Yes — reads, does not destroy | Yes, before the Vault call |
| "Delete my data" | `erase-subject` | **No — irreversible** | Yes, before the Vault call |

Both require `PRIVACY_ENGINE_OPERATOR` set to an identified individual — never `$USER`
or a process-owner fallback. Neither is available over the API (`docs/adr/0034`): both
need a human operator who can be held accountable for the request, not just an API
key.

---

## 2. Access: `detokenise`

```bash
poetry run privacy-engine detokenise \
    --domain-pack tokenisation_demo \
    --subject-id "the-subjects-real-id" \
    --field-name ssn \
    --ciphertext "vault:v2:QzgKJtuto/U/6any+Pu/Hi9woJa2/18V9DbQJtmrqEu59Lnj05Tu" \
    --audit-log-path /var/log/privacy-engine/detokenise-audit.jsonl
```

Recovers the real plaintext for one ciphertext value, for a subject whose data was
protected with `reversible_encrypt` (Phase 5) — not every domain pack uses this
transform, and a field protected with `pseudonymise` instead has no plaintext to
recover at all (that is a one-way token by design, not a retrieval gap).

The audit entry is written and confirmed **before** the Vault decrypt call is made,
never after — even a call that fails partway through is on record. The audit log
never contains the raw subject id, only the derived Vault key name
(`vault/subject_keys.py`'s `derive_subject_key_name`).

---

## 3. Erasure: `erase-subject`, and the vocabulary constraint

```bash
poetry run privacy-engine erase-subject \
    --domain-pack tokenisation_demo \
    --subject-id "the-subjects-real-id" \
    --audit-log-path /var/log/privacy-engine/erasure-audit.jsonl
```

Destroys that subject's Vault Transit key — crypto-shredding (`docs/adr/0025`,
selected after a real Vault spike, `docs/spikes/0001-vault-key-destruction.md`). Every
ciphertext for that subject, everywhere it exists (live tables, replicas, backups,
snapshots, WAL archives), becomes permanently undecryptable the moment the key is
gone. There is no undo, and no `--force` equivalent.

**The exact wording, stated once so it can be copied rather than reworded:**

> The engine may truthfully say *"the live token mapping was deleted"* or, under
> crypto-shredding, that the subject's key was destroyed. It may **not** claim
> cryptographic erasure across backups unless the storage and backup architecture
> actually supports that claim.

This engine implements crypto-shredding, which *does* genuinely support the stronger
claim — confirmed operationally, not assumed: an identical `detokenise` call against
the same ciphertext succeeds before `erase-subject` runs and fails afterward with
Vault's own "ciphertext version disallowed" error (Vault refusing to decrypt below its
own `min_decryption_version` floor — genuine, backup-surviving destruction, not merely
access revocation). So the accurate customer-facing sentence for *this* engine is:

> **"The encryption key protecting your data was permanently destroyed. Every copy of
> your encrypted data — including backups — is now permanently unreadable."**

**Never write, and never let a template soften this to:** "your data was deleted,"
"your record was erased," or "your data was anonymised" (`CLAUDE.md` rule 1.4 —
pseudonymisation is never anonymisation, and the same discipline applies to an
erasure claim: say exactly what happened, never a stronger-sounding paraphrase). The
distinction is not pedantic — "deleted" implies the record is gone; what actually
happened is that the *key* is gone and the ciphertext is now permanently
meaningless. Both statements are true here, but only the key-destruction sentence is
what you can actually prove happened, and it is the sentence a regulator will ask
about if the claim is ever challenged.

---

## 4. Before running `erase-subject` in production: the naming-scheme check

`PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION` must be set, and must match this
build's actual scheme, before any subject key is derived or looked up — checked at
startup, before the Vault client is even created (`docs/adr/0037`). Get this wrong
after a rollback and the failure mode is not a crash: **an erasure derived under the
wrong naming scheme destroys the wrong subject's key while reporting success.** This
is stated in `PHASE_6_PLAN.md` §5 as "the worst failure this system has," and it is
why the check exists at all.

**Before any rollback (forward or back) touching a `reversible_encrypt` pack:**

1. Determine the naming scheme version the Vault instance's *existing* keys were
   actually created under — do not assume, confirm.
2. Set the env var to that exact value on every instance being deployed.
3. If the declared value does not match this build's own scheme, the command
   refuses to start (`configuration error for 'PRIVACY_ENGINE_SUBJECT_KEY_
   NAMING_SCHEME_VERSION': declared version N does not match this build's actual
   subject-key naming scheme version M`) — **stop and reconcile before proceeding**,
   do not deploy anyway.

**What this check cannot do:** it verifies the operator's *declaration* is internally
consistent with the running build; it cannot verify the declaration is factually
correct about Vault's real key population. Step 1 above — confirm against Vault's
actual state, never just copy the previous deployment's value — is what closes that
remaining gap. See `docs/RUNBOOK.md` §6 for the full rollback procedure and both
real failure scenarios captured against a live check.

---

## 5. Quick reference for a customer-facing template

| Say this | Never this |
|---|---|
| "We located and returned the data associated with your request." | "We found your data" (vague about scope/method) |
| "The encryption key protecting your data was permanently destroyed. Every copy — including backups — is now permanently unreadable." | "Your data was deleted" / "erased" / "removed" |
| "This action cannot be undone." | (omitting that erasure is irreversible) |
| — if a field uses `pseudonymise` rather than `reversible_encrypt` — "That field cannot be recovered by anyone, including us; it was replaced with a one-way token at the time of processing." | "Your data was anonymised" (`CLAUDE.md` rule 1.4: pseudonymised data is still personal data under UK/EU GDPR — never claim otherwise) |

If you are drafting a template and unsure which sentence applies to a given field,
check that field's resolved `action` in the run manifest that produced it
(`RunManifest.columns[].action`) before writing the response — do not guess from the
domain pack's general reputation for how it handles a category of data.
