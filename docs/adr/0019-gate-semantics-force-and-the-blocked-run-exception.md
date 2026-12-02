# 0019 — The risk gate: threshold bands, non-overridable CRITICAL, `--force`, and the blocked-run exception to "outputs together or not at all"

## Context

`CLAUDE.md` §1 rule 7 states the requirement Phase 3 exists to satisfy: "no output
reaches a sink without a validation verdict attached... A `--force` style override,
if one exists at all, must be explicit, logged with the operator identity, and
recorded in the manifest." Turning that sentence into working code required four
separate decisions: how a composite score maps to a named risk level, what each
level actually does to the run, exactly what `--force` requires and refuses, and how
to reconcile "the manifest and the data are written together or not at all"
(`CLAUDE.md` §12) with a run the gate correctly decided must not ship any data.

## Decision — threshold bands: half-open, CRITICAL closed at the top

```
LOW      [0.0,      medium)
MEDIUM   [medium,   high)
HIGH     [high,     critical)
CRITICAL [critical, 1.0]      <- closed at the top
```

Half-open `[lo, hi)` throughout — consistent with `CLAUDE.md` §9's general boundary
rule ("a value exactly on an edge lands in the upper band"), applied here in the
direction that is correct for a *safety* gate: a composite sitting exactly on
`medium` is treated as MEDIUM, not LOW; exactly on `critical` is CRITICAL, not HIGH.
**The top interval is closed**, the one deliberate exception to the half-open rule —
a composite of exactly `1.0` has to land somewhere, and "somewhere" can only be the
most restrictive band. `validate/gate.py`'s `_risk_level` implements this with three
sequential `>=` comparisons from the top down, tested on both sides of every edge
including exactly `0.0` and exactly `1.0`
(`tests/unit/test_gate.py::test_threshold_bands`).

`composite_score` is guaranteed to already lie in `[0, 1]` before this function ever
runs — `core/models.py`'s `CheckResult` rejects an out-of-range score at
construction, and `validate/scorer.py`'s weighted mean over `[0, 1]`-bounded values
with weights summing to `1.0` is a convex combination, itself always in `[0, 1]`. The
threshold function does not need to (and does not) defensively re-clamp.

## Decision — what each level actually does

| Level | Data written? | `gate_decision` |
|---|---|---|
| LOW | yes | `approve` |
| MEDIUM | yes, but flagged prominently | `approve` |
| HIGH | no | `hold` (overridable) |
| CRITICAL | no | `block` (never overridable) |

LOW and MEDIUM share one `GateDecision` value, `approve` — "flagged" is carried
entirely by `risk_level` itself (still recorded as `medium` on the manifest and
printed by the CLI unconditionally, `cli.py`'s `_print_validation_summary`), not by
inventing a second decision value that means the same thing operationally
(data is written either way) but reads as different. `HOLD` and `BLOCK` both mean "no
data file," but are tracked as distinct decisions because they answer different
questions for `--force` (below): HOLD is a risk level an operator might reasonably
choose to override with a documented reason; BLOCK is not a decision `--force` is
ever allowed to touch.

**An unscored run (`composite_score is None` — every enabled check `COULD_NOT_RUN`,
or `validate/scorer.py`'s documented edge case where every enabled check turned out
`NOT_CONFIGURED`, leaving nothing to average) is treated as `BLOCK`, with
`risk_level` left `None`** — never mapped through the threshold bands, since there is
no score to map. This is deliberate, not an oversight: an unscored run is not safer
than a known-CRITICAL one, and CRITICAL is exactly the decision that already carries
"never overridable" — extending that same non-overridability to "we don't know" was
the conservative reading, reached the same way `validate/scorer.py`'s own docstring
reasons through the analogous edge case.

## Decision — `--force`: always both `--force-reason` and `PRIVACY_ENGINE_OPERATOR`, checked before the natural decision is even consulted

`apply_gate` checks `force_reason`/`operator` for presence and non-blankness
**before** looking at whether the natural decision is APPROVE, HOLD, or BLOCK. This
means passing `--force` on a run that turns out LOW still requires a reason and an
operator identity — the requirement is not conditionally waived just because it
happened not to be load-bearing for that particular run. An operator who habitually
passes `--force` defensively cannot train themselves out of supplying a reason by
observing that it "usually doesn't matter."

**`PRIVACY_ENGINE_OPERATOR` is read directly from the environment in `cli.py`
(`os.environ.get`), never through `config/loader.py`'s general `Settings`
file/env/CLI precedence chain**, even though that generic mechanism would have
picked it up automatically (every `Settings` field already maps to
`PRIVACY_ENGINE_<FIELD_NAME>`). Two reasons this needed to be a deliberate
exception, not just the path of least resistance:

- **A `--config` file must never be able to supply an operator identity.** Settings'
  precedence chain lets a file value be overridden by env/CLI, but it can still
  *provide* one — and a committed config file silently "pre-authorising" every
  future override defeats the entire point of requiring an explicit identity per
  invocation.
- **No fallback, ever** — not `$USER`, not `getpass.getuser()`, not a hostname. An
  auto-derived identity is worse than none: it *looks* like accountability in the
  audit trail while actually recording whichever account happened to run the
  process, which in CI is a service account and in a shared environment is nobody in
  particular. `GateOverrideRefusedError`'s own docstring states this reasoning
  directly, mirroring `CLAUDE.md` §3's "if a required key is absent the process fails
  loudly at startup — never a default."

**CRITICAL (and the unscored-BLOCK case) is never overridable — no exception, no
"break-glass" flag.** This goes beyond `CLAUDE.md` §1.7's literal wording, which only
requires that an override *if one exists at all* be explicit and audited; it does not
require that every decision be overridable. The reasoning recorded here: a gate whose
most severe verdict can be waived by a flag has, in practice, one meaningful severity
level fewer than it appears to — an operator under pressure to ship will reach for the
override regardless of the number, and a CRITICAL that yields to `--force` the same
way a HIGH does provides no more protection than a single HOLD level ever did.
Recording this as a decision, not an accident, means a future change to reintroduce
CRITICAL overridability is a deliberate ADR-worthy reversal, not a quiet loosening.

**When `--force` succeeds (HOLD → APPROVE), the manifest records both facts, not
just the outcome:**

```python
class GateOverride(BaseModel):
    operator: str
    reason: str
    original_decision: GateDecision   # HOLD -- always HOLD; APPROVE/BLOCK never reach this constructor
    forced_at: dt.datetime
```

`original_decision` is what a naive "just overwrite `gate_decision` with `approve`"
implementation would have destroyed — an auditor reading the manifest needs to see
both what the engine actually decided and what a human overrode it to, not just the
final number.

## Decision — the blocked-run exception to `CLAUDE.md` §12

`CLAUDE.md` §12 states outputs are produced "together, or not at all," and
`manifest.py`'s own module docstring (pre-Phase-3) asserted "manifest writing is the
last step of orchestrator.py's pipeline, only after the sink's own write has
succeeded" as a stated fact. Phase 3 inverts this: validate and gate now run **before**
`sink.write()`, and on HOLD or BLOCK, `sink.write()` is never called at all — the
manifest is written regardless, with no data file beside it.

This is a **deliberate, stated exception**, not a violation discovered later: a
blocked run is the single most important run to be able to audit — it is the
engine's most consequential decision, and producing no trace of it at all would be
`CLAUDE.md` §1.6's failure mode ("suppression is never silent") one level up, applied
to an entire run instead of one column. The trade-off is real: any external tooling
that treats "a manifest exists" as "the described data exists" breaks, and must
instead gate on `gate_decision == "approve"` (or, for older tooling, on
`pipeline_version` before trusting the older assumption at all). This is mitigated,
not eliminated, by making `gate_decision` a **required** field on `RunManifest` —
never optional, so the check is one key lookup, not a nullable field a caller could
forget to handle.

## Alternatives considered

- **A single `GateDecision.WRITE`/`GateDecision.NO_WRITE`** instead of three values:
  rejected — collapses HOLD and BLOCK, which must stay distinguishable purely for
  `--force`'s sake (one is overridable, the other categorically is not); a caller
  checking only "did it write" loses exactly the distinction that matters for
  understanding *why* it didn't.
- **`--force` overriding CRITICAL with a stronger confirmation gate** (e.g. typing the
  run id back): rejected — see "never overridable," above; any override mechanism,
  however friction-heavy, still makes CRITICAL not truly the ceiling.
- **Falling back to `$USER` when `PRIVACY_ENGINE_OPERATOR` is unset, with a loud
  warning**: rejected — see "no fallback, ever," above; a loud warning next to a
  fabricated identity does not make the identity real.

## Consequences

- Any script or CI pipeline invoking `privacy-engine run` and only checking "exit code
  0" already gets the right signal for free: `_GATE_NOT_APPROVED_EXIT_CODE` (`2`) is
  distinct from both success (`0`) and a genuine crash (`1`), so "ran and wrote data"
  is distinguishable from "ran and correctly refused to" without parsing the
  manifest.
- `--force` on an already-LOW or -MEDIUM run is a documented no-op (still requires
  reason + operator, records nothing, changes nothing) — not an error. Forcing a safe
  run is harmless by construction, not specially rejected.
