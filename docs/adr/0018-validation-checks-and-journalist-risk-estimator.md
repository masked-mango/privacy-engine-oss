# 0018 — The five Phase 3 checks: definitions, the journalist-risk estimator, and the two check states

## Context

`PHASE_BRIEFS.md`'s Phase 3 goal is "the engine proves its own output is safe, and
blocks it when it is not." That requires quantified re-identification risk measures
over the *released* data, computed the same way regardless of domain pack
(`CLAUDE.md` §2). `PHASE_3_PLAN.md` §5 locks five checks — k-anonymity, uniqueness,
prosecutor risk, marketer risk, journalist risk — and flags one of them,
journalist risk, as needing research before implementation (locked decision 3): the
plan's own author states plainly that they had read the secondary sources listed at
the end of that document but not the primary literature (Franconi & Polettini 2004;
El Emam's *Guide to the Anonymization of Personal Health Information*), and that
this ADR, not the plan, should be the citation of record. That caveat is repeated
here rather than quietly dropped: the estimator below is built from secondary
sources (ARX's documentation, the IHSN's disclosure-risk guidance, sdcMicro's
`measure_risk` reference) and should be treated as engineering-adequate, not as a
substitute for consulting the primary statistical literature before this estimator
is extended or trusted for a high-stakes release decision.

All five checks share one computation: `validate/group_sizes.py`'s
`compute_group_sizes`, grouping the released output on the `PHASE_3_PLAN.md` §4.1
quasi-identifier set (classification provenance intersected with columns actually
present in the output — never inferred, ADR-relevant precedent: `CLAUDE.md` §2's
"the format is declared, never inferred" applied to which columns are
quasi-identifiers rather than to a transform's input format).

## Decision — k-anonymity and uniqueness

**k-anonymity.** Group by the resolved QI set; report `groups_total`,
`groups_below_k`, `min_group_size`, `rows_in_violating_groups`, and their rate.
**Score is the fraction of rows in violating groups** (a rate, not a raw count) —
comparable across dataset sizes, so a composite built from it means the same thing
for a 100-row golden fixture and a 10-million-row production run. `k` is read from
`validation.k` if the pack declares one, else falls back to `policy.suppress_rare.k`
(the same threshold already governing `suppress_rare`'s own enforcement, unless the
pack chooses to measure against a different one). If neither is declared, the check
returns `COULD_NOT_RUN` — measuring "how many rows violate k" against an undeclared
`k` is not a measurement, it is a made-up number with a plausible shape.

**Uniqueness.** The share of records whose QI combination is unique (group size 1).
Distinct from k-anonymity evaluated at `k=1` only in *reporting emphasis* — a
1-in-a-million risk figure and "this record is the only one with this age/postcode
combination" read very differently to an operator even though they can be derived
from the same group-size frame. Effectively free once
`compute_group_sizes` has already run for the pack; kept as its own check (rather
than folded into k-anonymity) because it is directly what population-uniqueness
literature (see the journalist-risk discussion below) treats as a distinct disclosure
signal, not a redundant restatement of k-anonymity.

## Decision — prosecutor and marketer risk (linkage risk, sample-only)

**Prosecutor risk** models an attacker who already knows their target is in the
released dataset and wants to single them out: `1 / min(group_size)` over the
released QI groups. ARX's own documentation describes its prosecutor risk measures
as "based on the sample itself" — this is directly computable from the output alone,
with no external assumption. High confidence.

**Marketer risk** models an attacker who wants to re-identify *some* fraction of
records as cheaply as possible, not a specific individual: `mean(1 / group_size)`
over the released QI groups. Also computable from the output alone. High confidence.

Neither of these needs any information beyond the released data itself — a released
group of size 1 is a real prosecutor-risk fact about the sample regardless of how
large the true population is.

## Decision — journalist risk: what the literature actually requires, and what this phase actually builds

**The problem, stated precisely.** The journalist scenario in the literature — an
attacker without prior knowledge of who is in the sample, searching for *any*
identifiable record — depends on **population** uniqueness (`Fk`), not **sample**
uniqueness (`fk`). The IHSN states this directly: sample uniqueness is `fk = 1`;
population uniqueness is the same condition holding in the true population, "though
`Fk` is unknown in surveys." A journalist-risk number computed as if `fk` already
were `Fk` overstates or understates the real risk depending on the sampling
fraction, and does so silently.

**The two approaches the tooling ecosystem actually uses, neither of which this
phase implements:**

- **Per-record sampling weights**, grossing up `fk` to an estimate of `Fk`.
  sdcMicro's `measure_risk` documentation shows this matters enormously in
  practice: the same key variables produce 93 expected re-identifications (2.03%)
  unweighted versus 1.53 (0.03%) weighted on their own worked example — a 60×
  difference from weighting alone. This engine's `Record`/output model carries no
  per-record sampling weight anywhere, and adding one is a real schema change, not a
  parameter.
- **A super-population model.** sdcMicro models `Fk` "given a certain distribution,"
  typically negative binomial, using approximation formulas from Franconi &
  Polettini (2004). This requires fitting a distribution to the observed group-size
  frame — real statistical machinery this codebase does not have and Phase 3's brief
  does not ask for.

**What Phase 3 actually builds: a uniform-sampling-fraction estimator, explicitly
labelled as the crudest of the three options.** Given a declared
`validation.population_size` (call it `N`) and the released row count `n`, the
sampling fraction is `n / N`. Under the (unstated by most callers, stated here)
assumption of a **simple random sample**, population frequency is estimated as
`Fk_hat = fk / (n / N)` for each group, and journalist risk is reported as the
resulting re-identification rate over the released rows. This is deterministic
(`CLAUDE.md` §4), needs no new dependency, and requires no per-record weights the
engine does not carry. It is also, honestly, the weakest of the three
approaches described above, and is labelled as such everywhere it appears.

**The estimator's assumptions travel with the number, always.** `core/models.py`'s
`EstimatorNote` (typed, not a free-text `detail` entry that a refactor could quietly
drop) is attached to the journalist-risk `CheckResult` whenever it runs to
completion: `estimator="uniform_sampling_fraction"`,
`parameters={"population_size": N, "sampling_fraction": n/N}`, and `assumptions`
stating, in the report itself and next to the number:

> "Assumes simple random sampling from a population of `N`. Population frequencies
> are grossed up uniformly; per-record sampling weights are not used. Not comparable
> to weighted or super-population (negative binomial) estimates such as sdcMicro's or
> ARX's."

`EstimatorNote.estimator is None` on every other check (k-anonymity, uniqueness,
prosecutor, marketer) is itself a meaningful signal — those four are computed
directly from the released data under no model, so a reader can tell "measured" from
"estimated" without first knowing which check produced which number.

**Configuration semantics — this is where the two check states (below) earn their
keep.** `population_size` **absent** ⇒ `NOT_CONFIGURED` (excluded from the
composite, renormalised, recorded) — a pack that never declared a population is not
broken, it simply never asked for this measurement, and the run proceeds.
`population_size` **declared but incoherent** (≤ 0, or smaller than the released row
count — a population cannot be smaller than an observed sample of it) ⇒
`COULD_NOT_RUN` ⇒ the run is **blocked**. Without this split, the only honest
implementation would block every run in every pack that has never declared a
population — which is every pack at the moment this ADR is written — making
journalist risk a check nobody could ever leave off.

**Explicitly not done, and why a default would be worse than no check at all:** no
default `population_size` is ever substituted. A default would put a confident,
plausible-looking, and *meaningless* number into a compliance artefact — worse than
`NOT_CONFIGURED`'s honest silence on the question, because a present number invites
trust a made-up input does not deserve. This is the single most attractive shortcut
in this phase and this ADR records the decision not to take it.

## Decision — `COULD_NOT_RUN` vs. `NOT_CONFIGURED`: two states, never collapsed

`core/models.py`'s `CheckStatus` has three members, not two, for a specific reason:
collapsing "we didn't measure this" (`NOT_CONFIGURED`) and "we couldn't measure
this" (`COULD_NOT_RUN`) into one state is the `CLAUDE.md` §8 `weights[k]`-`KeyError`
defect in a new costume — it turns two facts with opposite implications for trust
into the same number.

- **`COULD_NOT_RUN` ⇒ the run is blocked**, before scoring. A check the pack asked
  for (declared `enabled: true` and gave it what it needs to run) that still
  produced no answer means this run's safety on that dimension is *unknown* — there
  is no legitimate composite score for an incomplete measurement, so none is
  computed. (Journalist risk with a declared-but-incoherent `population_size` is the
  worked example above; k-anonymity with neither `validation.k` nor
  `policy.suppress_rare.k` declared is the other.)
- **`NOT_CONFIGURED` ⇒ excluded from the composite and the remaining weights are
  renormalised**, recorded explicitly as `weights_renormalised: true` with the
  effective weights in the manifest. A composite of 0.3 computed over two enabled
  checks must never be indistinguishable, in the manifest, from a 0.3 computed over
  four — an operator comparing two runs needs to know they measured the same thing
  before comparing the numbers at all.

## Decision — weight-sum tolerance is a legitimate use of `math.isclose`, unlike Phase 2's config-equality tolerance

`policy/validator.py` (extended in this phase, `PHASE_3_PLAN.md` §6.3) checks that
enabled checks' weights sum to 1.0, **within a stated float tolerance**. `docs/adr/
0016` explicitly rejected float tolerance for Phase 2's `canonical_config` equality
check, with the reasoning that an approximate comparison would let two genuinely
different band edges resolve as "equal" and silently pick one for the manifest. That
reasoning does not transfer here, and the difference is stated so it does not read as
an inconsistency between the two ADRs:

- **Phase 2's config equality** compares two independently-authored values that are
  each supposed to be *exact* — a band edge, a token length. If they differ, that is
  real information (two rules disagree), and hiding it behind a tolerance would hide
  a genuine authoring conflict.
- **Phase 3's weight sum** is a single value computed by *adding together several
  hand-typed decimals* (`0.4 + 0.3 + 0.2 + 0.1`) that a human is expected to have
  intended to equal exactly `1.0`. Floating-point addition of decimal literals that
  are not exact in binary (`0.1`, `0.3`, ...) can differ from `1.0` by a few
  `ulp`s even when every individual weight is exactly what the author wrote. Refusing
  to start the engine over that would be rejecting *correct* configuration for an
  artefact of IEEE 754, not catching a real authoring mistake.

The tolerance is applied to the *sum of independent decimal literals*, never to a
per-value comparison between two things that are each supposed to be exact — the
same principle underlying both ADRs, applied to two situations that call for
opposite answers.

## Alternatives considered

- **Building the sampling-weight or super-population journalist estimator now**:
  rejected — both require model machinery and/or a schema change (per-record
  weights) this phase's brief does not ask for and this codebase does not have;
  recorded as the recognised, deliberately-deferred alternative rather than silently
  omitted.
- **A single `COULD_NOT_RUN`-shaped state for both "not asked for" and "asked for
  but failed"**: rejected — see the two-state discussion above; this is the exact
  defect class `CLAUDE.md` §8 already names.
- **Defaulting `population_size` to some fraction of the observed row count** (e.g.
  "assume a 1% sample"): rejected — indistinguishable in the report from a real,
  operator-declared population, and therefore worse than refusing to compute the
  check at all.

## Consequences

- A pack that never declares `validation.population_size` never sees journalist risk
  in its composite score — `NOT_CONFIGURED`, renormalised, recorded. This is every
  shipped pack today (insurance, hr, healthcare); journalist risk is proven by
  synthetic tests with a declared population, not by a golden demo, until a real use
  case supplies one.
- Any future work extending journalist risk to per-record sampling weights or a
  super-population model should read Franconi & Polettini (2004) and El Emam's
  guide directly rather than treating the uniform-sampling-fraction estimator here,
  or this ADR's secondary-source citations, as sufficient grounding for that harder
  version of the problem.
- Every report surface (JSON manifest and readable CLI summary) that shows a
  journalist-risk number must show its `EstimatorNote` assumptions immediately next
  to it — tested directly (`PHASE_3_PLAN.md` §9.2, addition 3) so the assumption text
  cannot be quietly dropped from one surface while surviving in the other.

**Sources**

- [ARX — Risk analysis](https://arx.deidentifier.org/anonymization-tool/risk-analysis/)
- [IHSN — Measuring the disclosure risk](https://www.ihsn.org/anonymization-risk-measure)
- [sdcMicro — `measure_risk`: Disclosure Risk for Categorical Variables](https://sdctools.github.io/sdcMicro/reference/measure_risk.html)

Not yet consulted directly — named here so the gap is visible, not implied away:
Franconi, E. & Polettini, S. (2004), the super-population approximation formulas
sdcMicro's own documentation cites; El Emam, K., *Guide to the Anonymization of
Personal Health Information*.
