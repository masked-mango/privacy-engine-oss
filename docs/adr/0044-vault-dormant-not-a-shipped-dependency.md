# 0044 — Vault stays in the codebase, leaves the shipped product

## Context

An external readiness review (`AWS_MARKETPLACE_READINESS.md`, not part of this
project's own ADR sequence, produced by a separate assessment pass) flagged the
engine's HashiCorp Vault dependency as a hard stop for packaging this as an AWS
Marketplace container product: Marketplace requires a listing to "include all
container images that a subscriber needs to use the software" and forbids requiring
"any images from outside AWS Marketplace." Phase 5 built `reversible_encrypt`
(crypto-shredding tokenisation) directly against Vault's transit engine, with no
listing-compatible way to bundle Vault itself (a licensing question in its own right —
BUSL's embedding clause).

A follow-up analysis (`VAULT_DECOUPLING_ANALYSIS.md`) asked the sharper question: does
shipping this product actually *require* Vault, or does it only require a decision about
what gets shipped? This ADR records the answer and the verification behind it.

## Decision — Vault becomes a disclosed, optional, customer-provided dependency; no code is removed

The engine already gates every Vault interaction behind one condition
(`orchestrator.py`):

```python
uses_reversible_encrypt = policy_uses_action(policy, "reversible_encrypt")
if uses_reversible_encrypt:
    verify_subject_key_naming_scheme_version()
    vault_client = resolve_vault_client()
    verify_vault_convergent_encryption_at_startup(vault_client)
    subject_key_naming_key = resolve_subject_key_naming_key(domain_pack)
```

Nothing outside that `if` touches Vault. Of the four shipped domain packs, only
`domains/tokenisation_demo/` (Phase 5's own demonstration pack) routes any field
through `reversible_encrypt` — and the Dockerfile has excluded it from the built
image since `docs/adr/0035` Decision 3, for an unrelated reason at the time (keeping
`/ready` green on a first `docker run` with nothing configured). That decision turns
out to already be the correct shape for this one: **the shipped image has never
required Vault to run.**

So the fix is a **packaging and documentation decision, not an engineering
project**: keep `transforms/tokenize.py`, the entire `vault/` package, the
`detokenise`/`rotate-subject-key`/`erase-subject` CLI commands, and
`domains/tokenisation_demo/` exactly as they are (the pack stays in the repo for the
test suite, per `docs/adr/0035`'s original reasoning) — just document plainly that the
capability is dormant by default and requires a customer-supplied Vault or OpenBao
transit endpoint to activate.

## Verification (re-run independently, not taken on the source analysis's word)

```
$ grep -rln "reversible_encrypt" domains/*/policy.yaml
domains/tokenisation_demo/policy.yaml          # the only pack that uses it

$ grep "^COPY domains" Dockerfile
COPY domains/_base ./domains/_base
COPY domains/insurance ./domains/insurance
COPY domains/hr ./domains/hr
COPY domains/healthcare ./domains/healthcare   # tokenisation_demo absent
```

All three shipped packs resolve with zero `PRIVACY_ENGINE_VAULT_*` env vars set:

```
insurance -> uses_reversible_encrypt: False  vault_client: None
hr        -> uses_reversible_encrypt: False  vault_client: None
healthcare -> uses_reversible_encrypt: False  vault_client: None
```

And the fail-closed path fires correctly for a pack that DOES enable it without the
required configuration (`tokenisation_demo`, still runnable from the repo directly,
just not baked into the shipped image):

```
ConfigurationError: configuration error for
'PRIVACY_ENGINE_SUBJECT_KEY_NAMING_SCHEME_VERSION': required when a domain pack
routes to reversible_encrypt -- an operator must declare the subject-key naming
scheme version they have verified matches the keys already present in Vault...
```

Startup abort, named env var, actionable reason, no output written — exactly
CLAUDE.md §1 rule 5's fail-closed contract, exercised on the one path that matters
here.

**One correction to the source analysis's own claim**, made precise here because
this project's discipline is not overclaiming even about its own documentation:
`api/` is not entirely Vault-reference-free — `api/readiness.py` and `api/schemas.py`
mention Vault in comments/docstrings describing the *conditional* `/ready` check
("Vault reachable, only if a served domain pack requires it"). The corrected, verified
claim: **the API never calls Vault, and `/ready` never requires it, unless a served
pack actually routes to `reversible_encrypt`** — a real, verified conditional, not the
stronger and slightly inaccurate "zero references at all."

## Decision — what the shipped product now claims, precisely

**Not:** "removed erasure" or "removed DSAR." Both would overclaim in the direction
this project has spent seven phases refusing to. The accurate breakdown:

- **Subject access** ("what do you hold about me?") requires resolving a token back to
  a subject — this genuinely requires reversibility, and the default, Vault-free
  product does not have it. `pseudonymise`'s HMAC output was never resolvable by
  anyone, including this engine, by design.
- **Erasure** ("forget me") via crypto-shredding requires something reversible to
  shred in the first place. Without `reversible_encrypt`, there is nothing to
  shred — not because erasure was removed, but because there was never a reversible
  token to erase.

**The stated posture: irreversible pseudonymisation by default; controlled
reversibility available as an optional, disclosed, customer-configured capability.**
This is a stronger default security posture than the reversible-by-default shape,
not a weaker one — the Vault-free product is more private by construction, not less.
A customer who needs subject-access DSAR enables `reversible_encrypt` in their own
pack and supplies their own Vault or OpenBao transit endpoint; at that point the
existing `detokenise`/`erase-subject` CLI commands and audit trail apply exactly as
Phase 5 built them.

## Consequences

- No source file under `src/privacy_engine/` changes. No test is deleted. No domain
  pack is deleted (`domains/tokenisation_demo/` stays, for the same reason `docs/adr
  /0035` already gave: the test suite needs it).
- `README.md` gains a stated product posture (irreversible by default) and a
  "Reversible tokenisation (optional)" section documenting: it is off by default, what
  enables it, that the transit endpoint is customer-supplied, and the support
  boundary — the customer's endpoint becomes part of the support surface the moment
  they turn the feature on, even though it was never shipped.
- `docs/guides/dsar_and_erasure.md` gains a precise scope statement at the top: the
  guide's DSAR *access* content (`detokenise`) applies only when `reversible_encrypt`
  is configured; the default deployment has no subject-access capability, by design,
  and that is a privacy property, not a gap.
- If this ships as a paid listing, the external dependency (Vault or OpenBao) must
  remain free to obtain — OpenBao (MPL-2.0) or Vault Community Edition, never Vault
  Enterprise, which would put a cost behind an optional feature. That is a business/
  licensing decision outside this codebase's scope; this ADR records the technical
  precondition it depends on (the `VaultClient` protocol seam makes an OpenBao
  substitution a configuration change, not a rewrite — unchanged from Phase 5).

## Alternatives considered

- **Delete `vault/`, `transforms/tokenize.py`, the three Vault-touching CLI commands,
  and `domains/tokenisation_demo/` entirely.** Rejected — this is what the user's
  first framing of the request ("removing Vault from the product") sounded like, and
  it is a materially larger, riskier, and less reversible change than the problem
  requires. It would delete a fully-tested, 100%-covered-on-its-core-logic capability
  (`vault/erasure.py`, `vault/subject_keys.py`, `vault/determinism.py`,
  `vault/detokenise.py` are all at 100% coverage) to solve a packaging question that a
  packaging decision already solves.
- **Ship Vault inside the listing.** Rejected — collides with the Marketplace
  packaging rule directly and raises the BUSL embedding question the source analysis
  flags as needing legal review; solving a licensing question by not shipping the
  dependency at all is strictly simpler.
- **Silently degrade**: ship the capability without disclosing the dependency.
  Rejected outright — "external dependencies must be disclosed" is an explicit
  Marketplace requirement, and undisclosed optional behavior is exactly the kind of
  surprise this project's whole documentation discipline exists to prevent.
